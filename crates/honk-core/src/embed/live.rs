use super::{EmbedOptions, EmbedStartError, TunnelConfig, WorkerExited, tunnel::Tunnel};
use crate::{
    control::{
        EnginePhase, ResourceBudget,
        embedded::{Background, Command, Standby},
        udp_endpoint::ReplyIdle,
    },
    ebpf::{PnameSupport, userspace::UserspaceBackend},
    native_api::{
        AdmissionProfile, NativeState,
        config::ConfigCoordinator,
        observation::NativeObservation,
        store::{DatabaseStartup, SourceStore},
    },
    subscription::{SubscriptionSettings, SubscriptionStore, SubscriptionSupervisor},
};
use honk_config::diagnostic::{DetailedDiagnostic, DiagnosticSources};
use honk_outbound::{bootstrap, util::ProtectPolicy};
use std::{
    sync::{Arc, atomic::AtomicBool},
    time::{Instant, SystemTime},
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
};

enum Capture {
    Standby(Standby),
    Running(Tunnel),
}
pub(super) struct Live {
    pub(super) state: Arc<NativeState>,
    capture: Option<Capture>,
    background: Background,
    subscriptions: SubscriptionSupervisor,
    coordinator: ConfigCoordinator,
    pub(super) commands: Commands,
    stop_probes: watch::Sender<bool>,
    probes: JoinHandle<()>,
    pub(super) router: axum::Router,
    fallback: Vec<std::net::SocketAddr>,
    gate: Arc<AtomicBool>,
    pub(super) suppress_client_aaaa: Arc<AtomicBool>,
    udp: (usize, ReplyIdle),
    limit: usize,
    store: Arc<crate::native_api::store::DbStore>,
    tracker: Arc<crate::connection_tracker::ConnectionTracker>,
}

#[derive(Clone)]
pub(super) struct Commands {
    tx: mpsc::Sender<crate::control::ControlCommand>,
    phase: watch::Receiver<EnginePhase>,
}

impl Commands {
    async fn request<T>(
        &self,
        command: impl FnOnce(oneshot::Sender<T>) -> Command,
    ) -> anyhow::Result<T> {
        let (reply, ack) = oneshot::channel();
        let mut phase = self.phase.clone();
        // A reversible packet supervisor returns the receiver in the plane. Neither
        // send nor ack necessarily sees channel closure until stop reclaims it.
        tokio::select! {
            biased;
            _ = phase.wait_for(|p| !p.serves_management()) => anyhow::bail!("embedded control loop stopped"),
            _ = self.tx.closed() => anyhow::bail!("embedded command receiver closed"),
            result = async {
                self.tx.send(crate::control::ControlCommand::Embedded(command(reply)))
                    .await.map_err(|_| anyhow::anyhow!("embedded command receiver closed"))?;
                Ok(ack.await?)
            } => result,
        }
    }

    pub(super) async fn flush(&self) -> anyhow::Result<()> {
        self.request(Command::Flush).await?
    }

    pub(super) async fn uid(
        &self,
        resolver: Option<crate::control::UidResolver>,
    ) -> anyhow::Result<()> {
        self.request(|tx| Command::SetUid(resolver, tx)).await?
    }
}

fn stop_result(
    worker: anyhow::Result<()>,
    cleanup: anyhow::Result<()>,
    usage: anyhow::Result<()>,
    net: anyhow::Result<()>,
) -> anyhow::Result<()> {
    cleanup.and(usage).and(net)?;
    worker.map_err(|error| anyhow::Error::new(WorkerExited(error)))
}

impl Live {
    pub(super) async fn new(
        database: DatabaseStartup,
        mut diagnostics: Vec<DetailedDiagnostic>,
        options: &EmbedOptions,
        tracker: Arc<crate::connection_tracker::ConnectionTracker>,
    ) -> anyhow::Result<Self> {
        let mut config = database.config;
        config.ensure_builtin_nodes();
        let db = database.store.state();
        let auto = SubscriptionSettings::load(Some(db.clone())).await?;
        let store = config
            .global
            .store_subscribe
            .then(|| SubscriptionStore::new(db.clone()));
        let mut subscriptions = SubscriptionSupervisor::prepare_owned(
            &mut config,
            store,
            std::mem::take(&mut diagnostics),
            auto,
            false,
            true,
        )
        .await?;
        let config = config.assemble(honk_config::parser::resolve_group_filters)?;
        let soft = nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE)?.0;
        let mut budget = ResourceBudget::for_nofile(usize::try_from(soft).unwrap_or(usize::MAX));
        budget.wireguard_memory =
            (options.tun_memory_budget_bytes as u64 / 2).clamp(8 << 20, 64 << 20);
        bootstrap::set_global(bootstrap::BootstrapResolver::parse(
            &config.global.bootstrap_resolver,
        ));
        honk_outbound::proxy::wireguard::init_memory_share(budget.wireguard_memory)?;
        let gate = Arc::new(AtomicBool::new(false));
        let backend = UserspaceBackend::new(
            gate.clone(),
            Arc::new(parking_lot::RwLock::new(PnameSupport::Unavailable)),
        );
        let (mut plane, dns) = crate::build_policy_plane(
            config,
            Box::new(backend),
            budget,
            Arc::default(),
            false,
            crate::control::PlaneHost::Embedded(Arc::clone(&tracker)),
        )
        .await?;
        dns.set_published(plane.published().downgrade());
        drop(dns);
        let attach = async {
            plane.init_cache_db(Some(db), None).await;
            plane
                .install_startup_diagnostics(subscriptions.take_startup_diagnostics())
                .await;
            plane.set_mode_state(Arc::new(parking_lot::RwLock::new(
                crate::mode::ModeState::native(),
            )));
            plane.start_datapath_flags_coordinator()?;
            plane
                .ensure_datapath_flags_coordinator()?
                .ensure_initialized(false, false)
                .await?;
            let observation =
                NativeObservation::attach_for(&mut plane, AdmissionProfile::EmbeddedBareTun).await;
            let state = NativeState::with_observation(
                &mut plane,
                observation.clone(),
                ([127, 0, 0, 1], 0).into(),
                SystemTime::now(),
                Instant::now(),
            )
            .await?;
            let background = plane
                .embedded_background(options.thread_hooks.clone())
                .await?;
            Ok::<_, anyhow::Error>((observation, Arc::new(state), background))
        }
        .await;
        let (observation, state, background) = match attach {
            Ok(v) => v,
            Err(e) => {
                let _ = subscriptions.shutdown().await;
                let _ = plane.finish_embedded().await;
                return Err(e);
            }
        };
        let dns_service = plane.dns_service();
        bootstrap::set_node_host_resolver(Some(crate::dns::node_host::resolver(&dns_service)));
        bootstrap::set_ech_resolver(Some(Arc::new(dns_service.clone())));
        subscriptions.route_through(crate::download_route::SharedOutbounds {
            published: plane.published(),
            proxy_registry: plane.proxy_registry(),
        });
        let commands = plane.command_sender();
        let caches = subscriptions.start(commands.clone());
        let handle = subscriptions.handle();
        plane.attach_subscriptions(handle.clone());
        observation.providers.attach(handle.clone(), caches);
        let coordinator = observation
            .configuration
            .start(
                SourceStore::Db(database.store.clone()),
                Some(database.sources),
                options.data_dir.clone(),
                plane.published(),
                plane.log_files(),
                plane.startup_downgrades(),
                commands.clone(),
                handle,
            )
            .await;
        let (stop_probes, rx) = watch::channel(false);
        let probes = observation.probes.start(state.clone(), rx);
        let router = crate::native_api::router_in_process(state.clone());
        Ok(Self {
            state,
            router,
            commands: Commands {
                tx: commands,
                phase: plane.observe_phase(),
            },
            gate,
            suppress_client_aaaa: dns_service.suppress_client_aaaa,
            fallback: options.fallback_dns.clone(),
            store: database.store,
            background,
            capture: Some(Capture::Standby(Standby::start(plane))),
            subscriptions,
            coordinator,
            probes,
            stop_probes,
            udp: (
                options.max_udp_endpoints,
                ReplyIdle {
                    unreplied: options.udp_unreplied_timeout,
                    replied: options.udp_replied_timeout,
                },
            ),
            limit: options.tun_memory_budget_bytes,
            tracker,
        })
    }
    pub(super) fn is_standby(&self) -> bool {
        matches!(self.capture, Some(Capture::Standby(_)))
    }
    pub(super) fn is_running(&self) -> bool {
        matches!(self.capture, Some(Capture::Running(_)))
    }
    pub(super) fn update_fallback(&mut self, servers: Vec<std::net::SocketAddr>) {
        self.fallback = servers;
        bootstrap::set_fallback_resolvers(self.fallback.clone());
    }
    pub(super) async fn start(
        &mut self,
        cfg: TunnelConfig,
        events: Arc<super::TunnelEvents>,
    ) -> Result<(), EmbedStartError> {
        if !matches!(self.capture, Some(Capture::Standby(_))) {
            return Err(EmbedStartError::internal("tunnel is not in Standby"));
        }
        let config = self.state.active_config().await;
        let source = DiagnosticSources::new(Some(self.store.entry().into())).root();
        if let Err(e) = crate::tun::admission::validate_embedded_tun_config(&config, &source) {
            return Err(EmbedStartError::startup(
                &e.into(),
                self.store.cached_head().map(|v| v.0),
                &[],
            ));
        }
        if self.limit == 0 {
            return Err(EmbedStartError::budget(self.limit));
        }
        let preceding = std::mem::replace(&mut self.fallback, cfg.fallback_dns);
        let (_, lease) = ProtectPolicy::Active(cfg.protector)
            .install_lease(cfg.network_resolver, cfg.disable_ipv6);
        let mut protect = Some(lease);
        bootstrap::set_fallback_resolvers(self.fallback.clone());
        let virtual_dns_ips: Arc<[std::net::IpAddr]> = cfg
            .virtual_dns_ips
            .into_iter()
            .map(|ip| ip.to_canonical())
            .collect::<Vec<_>>()
            .into();
        let start = async {
            self.commands
                .flush()
                .await
                .map_err(|_| EmbedStartError::internal("network invalidation failed"))?;
            let Some(Capture::Standby(standby)) = self.capture.take() else {
                unreachable!()
            };
            let mut plane = Some(
                standby
                    .reclaim()
                    .await
                    .map_err(|_| EmbedStartError::internal("Standby command loop failed"))?,
            );
            let start = Tunnel::start(
                &mut plane,
                &mut protect,
                (cfg.tun_fd, cfg.mtu),
                cfg.disable_ipv6
                    .then(|| Arc::clone(&self.suppress_client_aaaa)),
                self.udp,
                self.limit,
                virtual_dns_ips,
                self.gate.clone(),
                Arc::clone(&events),
            )
            .await;
            match start {
                Ok(t) => {
                    self.capture = Some(Capture::Running(t));
                    Ok(())
                }
                Err(e) => {
                    self.capture = plane.map(|p| Capture::Standby(Standby::start(p)));
                    Err(e)
                }
            }
        }
        .await;
        if start.is_err() {
            // Withdraw protection before publishing terminal state if ownership never
            // transferred to the packet supervisor.
            drop(protect.take());
            self.gate.store(false, std::sync::atomic::Ordering::Release);
            self.fallback = preceding;
            bootstrap::set_fallback_resolvers(self.fallback.clone());
            if self.is_standby() {
                events.state.send_replace(super::TunnelState::Idle);
                events.set_state_tag(super::STATE_STANDBY);
            } else {
                events.set_state_tag(super::STATE_FAILED);
            }
            if self.capture.is_some() {
                let _ = self.commands.flush().await;
            }
        }
        start
    }
    pub(super) async fn stop(&mut self) -> anyhow::Result<()> {
        if !matches!(self.capture, Some(Capture::Running(_))) {
            return Ok(());
        }
        let Some(Capture::Running(tunnel)) = self.capture.take() else {
            unreachable!()
        };
        self.coordinator.cancel_geodata_downloads().await;
        let (plane, worker, cleanup) = tunnel.stop().await.inspect_err(|_| {
            self.tracker.app_routes.clear();
        })?;
        self.tracker.app_routes.clear();
        self.capture = Some(Capture::Standby(Standby::start(plane)));
        let usage = self.state.flush_usage().await;
        let net = self.commands.flush().await;
        stop_result(worker, cleanup, usage, net)
    }
    pub(super) async fn shutdown(mut self) -> anyhow::Result<()> {
        self.state.observation.exit_ip.shutdown().await;
        let mut result = self.stop().await;
        self.tracker.app_routes.clear();
        self.coordinator.shutdown().await;
        result = result.and(self.subscriptions.shutdown().await.map(|_| ()));
        let _ = self.stop_probes.send(true);
        result = result.and(self.probes.await.map_err(Into::into));
        result = result.and(self.state.flush_usage().await);
        self.state.observation.logs.shutdown();
        let plane = match self.capture {
            Some(Capture::Standby(owner)) => owner.reclaim().await,
            _ => Err(anyhow::anyhow!("embedded control plane was lost")),
        };
        result = result.and(match plane {
            Ok(mut plane) => {
                plane.publish_phase(EnginePhase::Draining);
                self.background.stop(&mut plane).await
            }
            Err(e) => self.background.abort_without_plane().await.and(Err(e)),
        });
        bootstrap::set_node_host_resolver(None);
        bootstrap::set_ech_resolver(None);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::ControlCommand;
    use crate::embed::EmbeddedRuntime;
    use crate::embed::{
        EmbeddedEngine, Mode, TunnelExitCode, TunnelState,
        tests::{Protect, options, pair},
    };
    use std::io::Read;
    use std::time::Duration;

    #[tokio::test]
    async fn command_waiters_release_life_and_notice_receiver_close() {
        if crate::test_support::run_exact_in_child(
            "HONK_EMBED_CHILD",
            "embed::live::tests::command_waiters_release_life_and_notice_receiver_close",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let engine = EmbeddedEngine::open(options(dir.path())).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            // Hold both replies independently of the real supervisor and its lifecycle flushes.
            let (tx, mut inbox) = mpsc::channel(1);
            let control = {
                let mut life = engine.inner.life.lock().await;
                let Mode::Live(live) = &mut life.mode else {
                    panic!()
                };
                std::mem::replace(&mut live.commands.tx, tx)
            };
            let mut change = std::pin::pin!(engine.network_changed(vec![]));
            assert!(futures::poll!(&mut change).is_pending());
            let Some(ControlCommand::Embedded(Command::Flush(flush))) = inbox.recv().await else {
                panic!()
            };
            assert_eq!(engine.state().await, "standby");
            engine.stop_tunnel().await.unwrap();
            let mut uid = std::pin::pin!(engine.set_uid_resolver(None));
            assert!(futures::poll!(&mut uid).is_pending());
            let Some(ControlCommand::Embedded(Command::SetUid(_, set))) = inbox.recv().await else {
                panic!()
            };
            {
                let mut life = engine.inner.life.lock().await;
                let Mode::Live(live) = &mut life.mode else {
                    panic!()
                };
                live.commands.tx = control.clone();
            }
            let (cfg, _peer) = pair(Protect::new());
            engine.start_tunnel(cfg).await.unwrap();
            assert_eq!(engine.state().await, "running");
            assert!(futures::poll!(&mut change).is_pending());
            assert!(futures::poll!(&mut uid).is_pending());
            inbox.close();
            assert!(change.await.is_err());
            uid.await.unwrap();
            assert!(flush.is_closed() && set.is_closed());
            engine.stop_tunnel().await.unwrap();

            control.send(ControlCommand::Shutdown).await.unwrap();
            control.closed().await;
            assert!(engine.network_changed(vec![]).await.is_err());
            engine.stop_tunnel().await.unwrap();
        })
        .await
        .expect("command send or reply blocked the engine lifecycle");
        engine.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn stopped_packet_loop_reports_endpoint_exit_without_closing_receiver() {
        if crate::test_support::run_exact_in_child(
            "HONK_EMBED_CHILD",
            "embed::live::tests::stopped_packet_loop_reports_endpoint_exit_without_closing_receiver",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let engine = EmbeddedEngine::open(options(dir.path())).await.unwrap();
        let (cfg, _peer) = pair(Protect::new());
        let mut events = engine.subscribe_tunnel_state();
        engine.start_tunnel(cfg).await.unwrap();
        let control = match &engine.inner.life.lock().await.mode {
            Mode::Live(live) => live.commands.tx.clone(),
            _ => panic!(),
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            control.send(ControlCommand::Shutdown).await.unwrap();
            let failed = events
                .wait_for(|state| matches!(state, TunnelState::Failed { .. }))
                .await
                .unwrap()
                .clone();
            assert!(matches!(failed, TunnelState::Failed {
                epoch: 1, code: TunnelExitCode::EndpointClosed, os_errno: None, reason
            } if !reason.is_empty()));
            assert!(!control.is_closed(), "the plane must retain the receiver");
            assert!(engine.network_changed(vec![]).await.is_err());
            // The original worker failure remains visible, but the join restores Standby.
            assert!(engine.stop_tunnel().await.unwrap_err().is::<WorkerExited>());
            assert_eq!(engine.state().await, "standby");
            engine.network_changed(vec![]).await.unwrap();
            engine.stop_tunnel().await.unwrap();
        })
        .await
        .expect("an idle pump or control request failed to observe endpoint exit");
        engine.shutdown().await.unwrap();
    }

    async fn resolve_at(socket: tokio::net::UdpSocket, octet: u8) {
        let server = async {
            // Running health checks share this resolver. Only the two test questions prove the new fallback.
            let mut families = std::collections::HashSet::new();
            while families.len() < 2 {
                let mut buf = [0u8; 512];
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                let test_question =
                    buf.get(12..n.saturating_sub(4)) == Some(b"\x0emobile-network\x07invalid\0");
                let qtype = u16::from_be_bytes([buf[n - 4], buf[n - 3]]);
                if test_question {
                    assert!(matches!(qtype, 1 | 28));
                    families.insert(qtype);
                }
                let mut reply = buf[..n].to_vec();
                reply[2..4].copy_from_slice(&[0x81, 0x80]);
                if test_question && qtype == 1 {
                    reply[7] = 1;
                    reply.extend_from_slice(&[
                        0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 192, 0, 2, octet,
                    ]);
                }
                socket.send_to(&reply, peer).await.unwrap();
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let (answer, ()) = tokio::join!(
                bootstrap::resolve_with(None, "mobile-network.invalid"),
                server
            );
            assert_eq!(
                answer.unwrap(),
                vec![std::net::IpAddr::from([192, 0, 2, octet])]
            );
        })
        .await
        .unwrap();
    }
    #[test]
    fn cleanup_errors_survive_a_failed_worker_join() {
        for failed in 0..3 {
            let [cleanup, usage, net] = [0, 1, 2].map(|index| {
                (index != failed)
                    .then_some(())
                    .ok_or_else(|| anyhow::Error::from(std::io::Error::other("cleanup failed")))
            });
            let error = stop_result(
                Err(anyhow::anyhow!("packet I/O failed")),
                cleanup,
                usage,
                net,
            )
            .unwrap_err();
            assert!(error.downcast_ref::<WorkerExited>().is_none());
            assert!(error.is::<std::io::Error>());
        }
    }

    #[test]
    fn starts_and_network_changes_retire_standby_resources() {
        if crate::test_support::run_exact_in_child(
            "HONK_EMBED_CHILD",
            "embed::live::tests::starts_and_network_changes_retire_standby_resources",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let opts = crate::embed::tests::options(dir.path());
        let rt = EmbeddedRuntime::open(opts).unwrap();
        let exercise = async {
            let engine = rt.engine();
            let (pool, dns, published, store) = {
                let mut slot = engine.inner.life.lock().await;
                let crate::embed::Mode::Live(l) = &mut slot.mode else {
                    panic!()
                };
                let Some(Capture::Standby(s)) = l.capture.take() else {
                    panic!()
                };
                let plane = s.reclaim().await.unwrap();
                let h = (
                    plane.connection_pool(),
                    plane.dns_service(),
                    plane.published(),
                    l.store.clone(),
                );
                l.capture = Some(Capture::Standby(Standby::start(plane)));
                h
            };
            let p = crate::embed::tests::Protect::new();
            let r = engine.api_router();
            crate::embed::tests::update(&r, "before bad runtime").await;
            let orig = published.load().config.clone();
            let mut bad = (*orig).clone();
            bad.routing.default_mark = Some(7);
            published.update_for_test(|g| g.config = Arc::new(bad));
            let (cfg, mut peer) = crate::embed::tests::pair(p.clone());
            let error = engine.start_tunnel(cfg).await.unwrap_err();
            assert!(
                matches!(error,EmbedStartError::ConfigInvalid{ref diagnostics,..} if diagnostics.iter().any(|d|d.code=="unsupported-embedded-tun-setting"))
            );
            assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
            assert_eq!(engine.state().await, "standby");
            assert_ne!(store.cached_head().unwrap().0, 1);
            let op = crate::embed::tests::ok(
                &r,
                axum::http::Method::POST,
                "/api/v1/x-honk/config/revisions/1/activate",
                None,
            )
            .await;
            crate::embed::tests::terminal(&r, op).await;
            assert_eq!(published.load().config.routing.default_mark.unwrap_or(0), 0);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let cache = dns.cache();
            let resources = dns.resources();
            let wire = honk_dns::wire::build_dns_query("before.invalid", 1);
            let question = honk_dns::query::QueryContext::parse(&wire).unwrap();
            let id = resources.pipeline.resolve_cache_id("default").unwrap();
            let key = resources
                .pipeline
                .cache_key(&question, id, Default::default())
                .unwrap();
            let response = honk_dns::response::make_address_response(
                &wire,
                &question,
                &[std::net::IpAddr::from([192, 0, 2, 17])],
                60,
            );
            // Block only DNS persistence, not the embedded engine's own state writer.
            let dns_dir = tempfile::tempdir().unwrap();
            let db = Arc::new(crate::state::cache::CacheDb::in_dir(dns_dir.path()));
            let writer = crate::dns::persist::DnsCachePersister::spawn(db.clone());
            let previous = dns.persistence();
            dns.set_persister(Some(writer.clone()));
            let cached = || cache.peek(&key, tokio::time::Instant::now(), |a| a.template.wire());
            let seed = || {
                crate::dns::fixtures::put(&cache, &key, response.clone());
                assert_eq!(cached().as_deref(), Some(response.as_slice()));
            };
            let wait_for_removal = async || {
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    while cached().is_some() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("DNS invalidation did not reach the persistence fence");
            };
            let (cfg, _peer) = crate::embed::tests::pair(p);
            let mut cfg = Some(cfg);
            for octet in 1..=2 {
                let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let next = vec![socket.local_addr().unwrap()];
                let (client, accepted) =
                    tokio::join!(tokio::net::TcpStream::connect(address), listener.accept());
                let _server = accepted.unwrap();
                assert!(
                    pool.deposit_tcp(
                        honk_outbound::util::current_network_epoch(),
                        "idle",
                        client.unwrap()
                    )
                    .await
                );
                seed();
                let old = published.load().runtime_registry.clone();
                if let Some(mut cfg) = cfg.take() {
                    cfg.fallback_dns = next;
                    engine.start_tunnel(cfg).await.unwrap();
                } else {
                    let held = db.lock_for_test();
                    let mut change = std::pin::pin!(engine.network_changed(next));
                    assert!(futures::poll!(&mut change).is_pending());
                    wait_for_removal().await;
                    assert!(
                        !Arc::ptr_eq(&old, &published.load().runtime_registry),
                        "traffic generation waited for DNS cache cleanup"
                    );
                    assert!(futures::poll!(&mut change).is_pending());
                    drop(held);
                    change.await.unwrap();
                }
                resolve_at(socket, octet).await;
                assert!(old.is_shutdown());
                assert!(pool.acquire_tcp("idle").await.is_none());
                assert!(cached().is_none());
                assert!(!Arc::ptr_eq(&old, &published.load().runtime_registry));
            }
            seed();
            let held = db.lock_for_test();
            let old = published.load().runtime_registry.clone();
            let mut stop = std::pin::pin!(engine.stop_tunnel());
            assert!(futures::poll!(&mut stop).is_pending());
            wait_for_removal().await;
            assert!(
                !Arc::ptr_eq(&old, &published.load().runtime_registry),
                "stop waited for DNS cache cleanup"
            );
            assert!(futures::poll!(&mut stop).is_pending());
            let (_, next) = honk_outbound::util::open_outbound_socket(
                None,
                socket2::Domain::IPV4,
                socket2::Type::DGRAM,
                None,
            )
            .await
            .unwrap();
            assert!(
                !next.uses_protector(),
                "stop kept protecting sockets during DNS cleanup"
            );
            drop(held);
            stop.await.unwrap();
            assert!(cached().is_none());
            dns.set_persister(previous);
            writer.shutdown().await.unwrap();
        };
        rt.handle().block_on(exercise);
        rt.shutdown().unwrap();
    }
}
