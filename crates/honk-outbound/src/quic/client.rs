use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::{DirectUdp, QuicClientConfig, QuicConnection, UdpFilter, canonical_direct_peer};
use anyhow::{Context as _, anyhow};
use tokio::sync::Mutex;

use crate::runtime::flow_observation::{TransportError, TransportStatus};
use crate::transport_quality::TransportQuality;

use super::metrics::spawn_quic_client_connection_monitor;
use super::{AdaptiveFlowProfiles, QuicClient, QuicConnState, State, TrackedState, untrack};

struct ConnectionCloseGuard(Option<QuicConnection>);

impl Drop for ConnectionCloseGuard {
    fn drop(&mut self) {
        if let Some(conn) = self.0.take() {
            conn.close(0, b"connection setup cancelled");
        }
    }
}

impl<C: Send + Sync + 'static> QuicClient<C> {
    pub fn new(
        server_host: impl Into<String>,
        server_port: u16,
        config: Arc<QuicClientConfig>,
    ) -> Self {
        Self::for_runtime(server_host, server_port, config, None)
    }

    pub(crate) fn for_runtime(
        server_host: impl Into<String>,
        server_port: u16,
        config: Arc<QuicClientConfig>,
        runtime: Option<(&crate::runtime::QuicRuntime, bool)>,
    ) -> Self {
        Self {
            server_host: server_host.into(),
            server_port,
            config,
            prefix: runtime
                .and_then(|(r, detached)| r.prefix.clone().map(|p| (p, detached.into()))),
            udp_filter_factory: None,
            flow_control_profiles: runtime.map_or_else(
                || Arc::new(AdaptiveFlowProfiles::default()),
                |(r, _)| r.flow_control_profiles(),
            ),
            task_scope: crate::runtime::TaskScope::capture(),
            setup: tokio::sync::Semaphore::new(1),
            connections: Default::default(),
            state: Mutex::new(State {
                network_epoch: crate::util::current_network_epoch(),
                socket: None,
                conn: None,
                quality: None,
                closed: false,
            }),
        }
    }

    pub(crate) fn promote(&self) {
        if let Some((_, detached)) = &self.prefix {
            detached.store(false, Ordering::Release);
        }
    }

    pub fn with_udp_filter_factory(
        mut self,
        factory: impl Fn() -> Box<dyn UdpFilter> + Send + Sync + 'static,
    ) -> Self {
        self.udp_filter_factory = Some(Arc::new(factory));
        self
    }

    pub(crate) async fn enable_metrics(&self, quality: Arc<TransportQuality>)
    where
        C: QuicConnState,
    {
        self.state.lock().await.quality = Some(Arc::clone(&quality));
        let tracked: Vec<_> = self
            .connections
            .lock()
            .values()
            .map(|(monitor, owner)| (Arc::clone(monitor), owner.upgrade()))
            .collect();
        for (monitor, owner) in tracked {
            monitor.enable_metrics(Arc::clone(&quality));
            if let Some(ctx) = owner {
                ctx.enable_telemetry();
            }
        }
    }

    /// Return the shared connection (plus its protocol state), dialing and
    /// running `setup` first when there is no live connection.
    ///
    /// Resolved server addresses are raced until one completes the QUIC
    /// handshake; protocol setup runs exactly once for that winner.
    pub async fn connection_with<F, Fut>(
        &self,
        connect_timeout: Duration,
        setup: F,
    ) -> anyhow::Result<(QuicConnection, Arc<TrackedState<C>>)>
    where
        F: FnOnce(QuicConnection) -> Fut,
        Fut: Future<Output = anyhow::Result<C>>,
    {
        self.task_scope
            .scope(self.connection_with_inner(connect_timeout, setup, |_, _| {}))
            .await
    }

    pub(crate) async fn connection_with_metrics<F, Fut>(
        &self,
        connect_timeout: Duration,
        setup: F,
    ) -> anyhow::Result<(QuicConnection, Arc<TrackedState<C>>)>
    where
        C: QuicConnState,
        F: FnOnce(QuicConnection) -> Fut,
        Fut: Future<Output = anyhow::Result<C>>,
    {
        self.task_scope
            .scope(
                self.connection_with_inner(connect_timeout, setup, |ctx, _| {
                    ctx.enable_telemetry();
                }),
            )
            .await
    }

    async fn connection_with_inner<F, Fut, H>(
        &self,
        connect_timeout: Duration,
        setup: F,
        mut on_publish: H,
    ) -> anyhow::Result<(QuicConnection, Arc<TrackedState<C>>)>
    where
        F: FnOnce(QuicConnection) -> Fut,
        Fut: Future<Output = anyhow::Result<C>>,
        H: FnMut(&C, &QuicConnection),
    {
        let _setup = self
            .setup
            .acquire()
            .await
            .expect("setup admission never closes");
        let epoch = crate::util::current_network_epoch();
        let mut state = self.state.lock().await;
        if state.closed {
            anyhow::bail!("QUIC client is closed");
        }
        if let Some(ctx) = &state.conn
            && state.network_epoch == epoch
            && ctx.monitor.conn.close_reason().is_none()
        {
            let conn = ctx.monitor.conn.clone();
            let ctx = Arc::clone(ctx);
            let metrics_enabled = state.quality.is_some();
            drop(state);
            // The QUIC connection is already admitted and reusable; time the
            // logical stream before its protocol open can block or cancel.
            crate::runtime::start_scoped_dial();
            if self.prefix.is_none()
                && let Some(observer) = crate::runtime::flow_observation::current()
            {
                observer.attached(Some(conn.remote_address()));
            }
            if metrics_enabled {
                on_publish(ctx.as_ref(), &conn);
            }
            return Ok((conn, ctx));
        }
        state.conn = None;
        drop(state);

        // Box the cold dial path so cached connection reuse does not copy it.
        Box::pin(async {
            let (conn, socket, ipv6) = if let Some((prefix, detached)) = &self.prefix {
                self.config.check_packet_ech()?;
                let (remote, domain) = prefix.target(&self.server_host, self.server_port)?;
                crate::runtime::yield_if_physical_dial_fenced().await;
                let packet = prefix
                    .open(
                        remote,
                        domain,
                        connect_timeout,
                        detached.load(Ordering::Acquire),
                    )
                    .await?;
                prefix.live()?;
                crate::runtime::yield_if_physical_dial_fenced().await;
                let filter = self.udp_filter_factory.as_ref().map(|factory| factory());
                let conn = QuicConnection::start_packet(
                    packet,
                    remote,
                    domain,
                    self.config.clone(),
                    filter,
                    prefix.outer_hop(),
                )?
                .handshake(connect_timeout)
                .await
                .map_err(crate::proxy::quic_carrier_error)?;
                (conn, None, remote.is_ipv6())
            } else {
                let discovery = self.config.discover_ech().await?;
                epoch.check()?;
                let host = format!("{}:{}", self.server_host, self.server_port);
                let resolution = crate::bootstrap::resolve(&self.server_host);
                let (resolved, selection) =
                    crate::runtime::flow_observation::observe_resolution(resolution).await;
                let resolved = resolved.with_context(|| format!("resolve {host}"))?;
                let addrs: Vec<SocketAddr> = resolved
                    .iter()
                    .map(|&ip| canonical_direct_peer(SocketAddr::new(ip, self.server_port)))
                    .collect();
                if addrs.is_empty() {
                    anyhow::bail!("resolve {host}: no addresses");
                }

                epoch.check()?;
                let raced = crate::address_race::race_resolved_addrs(
            &addrs,
            |e: &anyhow::Error| crate::util::socket_protection_terminal(e.as_ref()),
            |server_addr| {
                let ipv6 = server_addr.is_ipv6();
                let dial_config = self.config.clone();
                let discovery = &discovery;
                let selection = selection.as_ref();
                let resolved = &resolved;
                async move {
                    // Every dial binds a fresh socket, so a redial does not inherit the
                    // local port of a black-holed flow: middleboxes keep dropping its NAT
                    // mapping for later connections.
                    let (socket, admission) = DirectUdp::bind(server_addr).await?;
                    let socket = Arc::new(socket);
                    // DNS evidence uses the resolver's address, not the socket tuple.
                    if let Some(selection) = selection
                        && let Some(ip) = resolved
                            .iter()
                            .copied()
                            .find(|ip| ip.to_canonical() == server_addr.ip())
                    {
                        selection.selected_ip(ip);
                    }
                    let mut last_error = None;
                    // Keep retries inside one address job: the shared scheduler
                    // races addresses for this node, never protocol attempts or nodes.
                    for attempt in 1..=3u8 {
                        // Retries share the socket and bypass physical admission.
                        crate::runtime::yield_if_physical_dial_fenced().await;
                        let mut observation =
                            crate::runtime::flow_observation::TransportAttempt::start(
                                Some(server_addr),
                                crate::runtime::flow_observation::ResolutionLocation::Unknown,
                            );
                        let connection = QuicConnection::start_direct(
                            socket.clone(),
                            server_addr,
                            dial_config.clone(),
                            discovery,
                            admission,
                            self.udp_filter_factory.as_ref().map(|factory| factory()),
                        )
                        .inspect_err(|_| {
                            if let Some(observation) = observation.as_mut() {
                                observation.finish(
                                    TransportStatus::Failed,
                                    Some(TransportError::QuicConnectFailed),
                                );
                            }
                        })?;
                        match connection.handshake(connect_timeout).await {
                            Err(error) => {
                                let timed_out = matches!(
                                    error.downcast_ref(),
                                    Some(super::ConnectionError::TimedOut)
                                );
                                if let Some(observation) = observation.as_mut() {
                                    observation.finish(
                                        TransportStatus::Failed,
                                        Some(if timed_out {
                                            TransportError::QuicConnectTimeout
                                        } else {
                                            TransportError::QuicConnectFailed
                                        }),
                                    );
                                }
                                last_error = Some(crate::proxy::quic_carrier_error(error).context(
                                    format!("QUIC connect to {server_addr} (attempt {attempt})"),
                                ));
                            }
                            Ok(connection) => {
                                if let Some(observation) = observation.as_mut() {
                                    observation.finish(TransportStatus::Succeeded, None);
                                }
                                return Ok((connection, socket, ipv6));
                            }
                        }
                    }
                    Err(last_error
                        .unwrap_or_else(|| anyhow!("QUIC connect to {server_addr} failed")))
                }
            },
        )
        .await;
                let (conn, socket, ipv6) = match raced {
                    Some(result) => result?,
                    None => anyhow::bail!("resolve {host}: no addresses"),
                };
                (conn, Some(socket), ipv6)
            };
            let mut close_guard = ConnectionCloseGuard(Some(conn.clone()));
            let ctx = match setup(conn.clone()).await {
                Ok(ctx) => ctx,
                Err(error) => {
                    close_guard.0 = None;
                    conn.close(0, b"setup failed");
                    return Err(crate::proxy::quic_carrier_error(error));
                }
            };
            if self.prefix.is_none() {
                crate::runtime::flow_observation::milestone(
                    crate::runtime::flow_observation::Milestone::TransportReady,
                );
            }
            let mut state = self.state.lock().await;
            epoch.check()?;
            if let Some((prefix, _)) = &self.prefix {
                prefix.live()?;
            }
            state.network_epoch = epoch;
            if state.quality.is_some() {
                on_publish(&ctx, &conn);
            }
            close_guard.0 = None;
            let registry = Arc::downgrade(&self.connections);
            let id = conn.stable_id();
            let monitor = Arc::new(spawn_quic_client_connection_monitor(
                conn.clone(),
                Arc::clone(&self.flow_control_profiles),
                ipv6,
                move || untrack(&registry, id),
                state.quality.clone(),
            ));
            let ctx = Arc::new(TrackedState {
                protocol: ctx,
                monitor: Arc::clone(&monitor),
                connections: Arc::downgrade(&self.connections),
                _prefix_tasks: self.prefix.as_ref().and_then(|_| self.task_scope.owner()),
            });
            let previous = self
                .connections
                .lock()
                .insert(id, (monitor, Arc::downgrade(&ctx)));
            drop(previous);
            // A peer close can finish the monitor before its entry is published.
            if conn.close_reason().is_some() {
                untrack(&ctx.connections, id);
            }
            state.socket = socket;
            state.conn = Some(Arc::clone(&ctx));
            Ok((conn, ctx))
        })
        .await
    }

    /// Drop the cached connection if it is `conn`, forcing the next
    /// [`connection_with`](Self::connection_with) call to re-dial. Used when a
    /// stream operation fails on a half-dead connection.
    pub async fn invalidate(&self, conn: &QuicConnection) {
        let mut state = self.state.lock().await;
        if let Some(cached) = &state.conn
            && cached.monitor.conn.stable_id() == conn.stable_id()
        {
            state.conn = None;
        }
    }

    /// Release the reusable holder without closing flows that already own
    /// connection/state clones. A later dial may rebuild this client.
    pub async fn release_cached(&self) {
        let mut state = self.state.lock().await;
        state.conn = None;
        state.socket = None;
    }

    /// Close the cached connection and the latest dial's endpoint, terminating every flow that
    /// still owns a connection clone, and reject future dials. Awaits an
    /// in-flight dial's single-flight section so its late connection is also
    /// closed; a try-lock skip would leak that connection and endpoint driver.
    pub async fn force_close(&self) {
        let _setup = self
            .setup
            .acquire()
            .await
            .expect("setup admission never closes");
        let mut state = self.state.lock().await;
        state.closed = true;
        let cached = state.conn.take();
        state.socket.take();
        let tracked = std::mem::take(&mut *self.connections.lock());
        drop(state);
        for (monitor, _) in tracked.values() {
            monitor.conn.close(0, b"generation shutdown");
        }
        drop(cached);
        for (monitor, _) in tracked.into_values() {
            monitor.conn.shutdown(Duration::from_secs(2)).await;
        }
    }
}
