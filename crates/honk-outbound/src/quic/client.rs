use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};
use std::time::Duration;

use super::{DirectUdp, QuicClientConfig, QuicConnection, UdpFilter, canonical_direct_peer};
use anyhow::{Context as _, anyhow};
use tokio::sync::Mutex;

use crate::runtime::flow_observation::{TransportError, TransportStatus};
use crate::transport_quality::TransportQuality;

use super::metrics::{QuicClientConnectionMonitor, spawn_quic_client_connection_monitor};
use super::{
    AdaptiveFlowProfiles, QUIC_SAMPLE_INTERVAL, QuicClient, QuicConnState, State, TrackedConnection,
};

impl<C> State<C> {
    fn prune_connections(&mut self) {
        self.connections.retain(|tracked| {
            if tracked.state.upgrade().is_some() {
                return true;
            }
            if tracked.connection.close_reason().is_none() {
                tracked.connection.close(0, b"state dropped");
            }
            false
        });
    }
}

fn spawn_tracked_connection_cleanup<C: Send + Sync + 'static>(
    state: Weak<Mutex<State<C>>>,
    id: u64,
    connection: QuicConnection,
    owner: Weak<C>,
    monitor: Arc<QuicClientConnectionMonitor>,
) {
    let _ = crate::runtime::spawn_owned(async move {
        let _monitor = monitor;
        let mut removed = false;
        loop {
            if owner.upgrade().is_none() {
                if connection.close_reason().is_none() {
                    connection.close(0, b"state dropped");
                }
                break;
            }
            tokio::select! {
                _ = connection.closed(), if !removed => {
                    if let Some(state) = state.upgrade() {
                        let mut state = state.lock().await;
                        state.connections.retain(|tracked| tracked.id != id);
                    }
                    removed = true;
                }
                _ = tokio::time::sleep(QUIC_SAMPLE_INTERVAL) => {}
            }
        }
        if !removed && let Some(state) = state.upgrade() {
            let mut state = state.lock().await;
            state.connections.retain(|tracked| tracked.id != id);
        }
    });
}

struct ConnectionCloseGuard(Option<QuicConnection>);

impl ConnectionCloseGuard {
    fn new(conn: QuicConnection) -> Self {
        Self(Some(conn))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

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
        Self {
            server_host: server_host.into(),
            server_port,
            config,
            udp_filter_factory: None,
            flow_control_profiles: Arc::new(AdaptiveFlowProfiles::default()),
            task_scope: crate::runtime::TaskScope::capture(),
            #[cfg(feature = "socket-protect")]
            setup: tokio::sync::Semaphore::new(1),
            state: Arc::new(Mutex::new(State {
                network_epoch: crate::util::current_network_epoch(),
                socket: None,
                conn: None,
                connections: Vec::new(),
                next_connection_id: 1,
                quality: None,
                closed: false,
            })),
        }
    }

    pub(crate) fn with_flow_control_profiles(
        mut self,
        profiles: Option<Arc<AdaptiveFlowProfiles>>,
    ) -> Self {
        if let Some(profiles) = profiles {
            self.flow_control_profiles = profiles;
        }
        self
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
        let mut state = self.state.lock().await;
        state.quality = Some(Arc::clone(&quality));
        for tracked in &state.connections {
            tracked.monitor.enable_metrics(Arc::clone(&quality));
            if let Some(ctx) = tracked.state.upgrade() {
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
    ) -> anyhow::Result<(QuicConnection, Arc<C>)>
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
    ) -> anyhow::Result<(QuicConnection, Arc<C>)>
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
    ) -> anyhow::Result<(QuicConnection, Arc<C>)>
    where
        F: FnOnce(QuicConnection) -> Fut,
        Fut: Future<Output = anyhow::Result<C>>,
        H: FnMut(&C, &QuicConnection),
    {
        #[cfg(feature = "socket-protect")]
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
        state.prune_connections();
        if let Some((conn, ctx)) = &state.conn
            && state.network_epoch == epoch
            && conn.close_reason().is_none()
        {
            let conn = conn.clone();
            let ctx = Arc::clone(ctx);
            let metrics_enabled = state.quality.is_some();
            drop(state);
            // The QUIC connection is already admitted and reusable; time the
            // logical stream before its protocol open can block or cancel.
            crate::runtime::start_scoped_dial();
            if let Some(observer) = crate::runtime::flow_observation::current() {
                observer.publish(
                    crate::runtime::flow_observation::FlowEvent::TransportAttached {
                        server_addr: Some(conn.remote_address()),
                        resolution_location:
                            crate::runtime::flow_observation::ResolutionLocation::Unknown,
                    },
                );
            }
            if metrics_enabled {
                on_publish(ctx.as_ref(), &conn);
            }
            return Ok((conn, ctx));
        }
        state.conn = None;
        #[cfg(feature = "socket-protect")]
        drop(state);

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

        let raced = crate::address_race::race_resolved_addrs(
            &addrs,
            crate::util::has_socket_protection_error,
            |server_addr| {
                let ipv6 = server_addr.is_ipv6();
                let dial_config = self.config.clone();
                let selection = selection.as_ref();
                let resolved = &resolved;
                async move {
                    // Every dial binds a fresh socket, so a redial does not inherit the
                    // local port of a black-holed flow: middleboxes keep dropping its NAT
                    // mapping for later connections.
                    let filter = self.udp_filter_factory.as_ref().map(|factory| factory());
                    let (socket, admission) = DirectUdp::bind(server_addr, filter).await?;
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
                        let mut observation =
                            crate::runtime::flow_observation::TransportAttempt::start(
                                Some(server_addr),
                                crate::runtime::flow_observation::ResolutionLocation::Unknown,
                            );
                        let connection = QuicConnection::start_direct(
                            socket.clone(),
                            server_addr,
                            dial_config.clone(),
                            admission,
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
        let mut close_guard = ConnectionCloseGuard::new(conn.clone());
        let ctx = match setup(conn.clone()).await {
            Ok(ctx) => ctx,
            Err(error) => {
                close_guard.disarm();
                conn.close(0, b"setup failed");
                return Err(crate::proxy::quic_carrier_error(error));
            }
        };
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TransportReady,
        );
        #[cfg(feature = "socket-protect")]
        let mut state = self.state.lock().await;
        epoch.check()?;
        state.network_epoch = epoch;
        let ctx = Arc::new(ctx);
        if state.quality.is_some() {
            on_publish(ctx.as_ref(), &conn);
        }
        close_guard.disarm();
        let id = state.next_connection_id;
        state.next_connection_id = state.next_connection_id.wrapping_add(1).max(1);
        let owner = Arc::downgrade(&ctx);
        let monitor = Arc::new(spawn_quic_client_connection_monitor(
            conn.clone(),
            Arc::clone(&self.flow_control_profiles),
            ipv6,
            owner.clone(),
            state.quality.clone(),
        ));
        state.connections.push(TrackedConnection {
            id,
            connection: conn.clone(),
            state: owner.clone(),
            monitor: Arc::clone(&monitor),
        });
        spawn_tracked_connection_cleanup(
            Arc::downgrade(&self.state),
            id,
            conn.clone(),
            owner,
            monitor,
        );
        state.socket = Some(socket);
        state.conn = Some((conn.clone(), Arc::clone(&ctx)));
        Ok((conn, ctx))
    }

    /// Drop the cached connection if it is `conn`, forcing the next
    /// [`connection_with`](Self::connection_with) call to re-dial. Used when a
    /// stream operation fails on a half-dead connection.
    pub async fn invalidate(&self, conn: &QuicConnection) {
        let mut state = self.state.lock().await;
        if let Some((cached, _)) = &state.conn
            && cached.stable_id() == conn.stable_id()
        {
            state.conn = None;
        }
        state.prune_connections();
    }

    /// Release the reusable holder without closing flows that already own
    /// connection/state clones. A later dial may rebuild this client.
    pub async fn release_cached(&self) {
        let mut state = self.state.lock().await;
        state.conn = None;
        state.socket = None;
        state.prune_connections();
    }

    /// Close the cached connection and the latest dial's endpoint, terminating every flow that
    /// still owns a connection clone, and reject future dials. Awaits an
    /// in-flight dial's single-flight section so its late connection is also
    /// closed; a try-lock skip would leak that connection and endpoint driver.
    pub async fn force_close(&self) {
        #[cfg(feature = "socket-protect")]
        let _setup = self
            .setup
            .acquire()
            .await
            .expect("setup admission never closes");
        let mut state = self.state.lock().await;
        state.closed = true;
        state.conn = None;
        state.socket.take();
        let tracked = std::mem::take(&mut state.connections);
        drop(state);
        for tracked in &tracked {
            tracked.connection.close(0, b"generation shutdown");
        }
        for tracked in tracked {
            tracked.connection.shutdown(Duration::from_secs(2)).await;
        }
    }
}
