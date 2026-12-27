use super::*;
use crate::connection_tracker::CloseOutcome;
use crate::proxy::{ProtocolEntry, ProxyStream, TcpOutbound, socks5::Socks5Handler};
use honk_config::node::{OutboundConfig, Socks5Config};
use honk_config::types::NodeProtocol;
use tokio::net::TcpStream;

const PREFIX: &[u8] = b"GET / HTTP/1.1\r\nHost: queue.example\r\n\r\n";
const BANNER: &[u8] = b"hello";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Path {
    Single,
    Custom,
    Scored,
    Collapsed,
    Sniffed,
    #[cfg(feature = "embedded")]
    Bare,
}

struct CustomSocks;

#[async_trait::async_trait]
impl TcpOutbound for CustomSocks {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        Socks5Handler::new()
            .dial(node, target, domain, timeout)
            .await
    }

    async fn dial_with_tcp(
        &self,
        node: &Node,
        target: SocketAddr,
        domain: Option<&str>,
        tcp: TcpStream,
        timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        Socks5Handler::new()
            .dial_with_tcp(node, target, domain, tcp, timeout)
            .await
    }
}

struct Fixture {
    wire: WorkerWire,
    owner: PacketEndpointOwner,
    handle: ControlPlaneHandle,
    commands: tokio::sync::mpsc::Sender<ControlCommand>,
    listener: TcpListener,
    destination: SocketAddr,
    path: Path,
    node: uuid::Uuid,
    budget: Arc<MemoryBudget>,
    native: Arc<crate::observe::Observation>,
}

struct Open {
    id: FlowId,
    source: SocketAddr,
    connection: String,
    peer: TcpStream,
}

impl Fixture {
    async fn new(plain: bool, path: Path) -> anyhow::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let destination = "192.0.2.11:443".parse()?;
        let mut node = canonical_socks5(
            "queue-socks",
            "127.0.0.1",
            listener.local_addr()?.port(),
            None,
        );
        node.outbound = OutboundConfig::Socks5(Socks5Config {
            username: Some("u".into()),
            password: Some("p".into()),
        });
        node.id = node.derive_id();
        let id = node.id;
        let mut config = config();
        config.global.tcp_check_url.clear();
        config.global.udp_check_dns = Some(vec!["127.0.0.1:9".into()]);
        config.global.udp_warm_node_count = 0;
        if path == Path::Sniffed {
            config.global.dial_mode = "domain+".into();
        }
        if path == Path::Collapsed {
            select_leaf(&mut config, honk_config::config::DIRECT_NODE_ID);
            config.groups[0].exit = Some(node.name.clone());
        } else {
            select_leaf(&mut config, id);
        }
        if path == Path::Scored {
            config.groups[0].policy = honk_config::group::GroupPolicy::Score;
        }
        config.nodes.push(node);
        {
            config.experimental.native_api.enabled = true;
            config.experimental.native_api.allow_anonymous_loopback = true;
            config.experimental.native_api.record_flows = true;
        }
        let registry = if path == Path::Custom {
            let mut registry = ProxyRegistry::new();
            registry.register(ProtocolEntry::new(
                NodeProtocol::Socks5,
                Arc::new(CustomSocks),
            ));
            registry
        } else {
            ProxyRegistry::default_resolver()?
        };
        let plane = plane_with_registry(config, registry)?;
        // A connection to the peer is evidence of a business or pool dial, never a health probe.
        plane.alive_set.shutdown_health_checks().await?;
        let (plane, native) = {
            let mut plane = plane;
            let native = crate::observe::test_support::attach(&mut plane).await;
            native.flows.set_recording(true);
            (plane, native)
        };
        let handle = plane.spawn_handle();
        handle.connection_tracker.enable();
        handle.connection_tracker.enable_native();
        let plan = crate::control::reload::resolve_group_outbound_plan_for_target(
            &handle.published.load().group_manager.clone(),
            MEASURED_SELECTOR,
            &tcp_score_context(destination, None, IpVersion::V4),
        );
        let [ResolvedCandidate { target: winner, .. }] = plan.candidates.as_slice() else {
            panic!("one SOCKS5 winner required")
        };
        assert_eq!(winner.node.id, id);
        assert!(winner.route().is_none());
        assert_eq!(winner.uses_route_evidence(), path == Path::Collapsed);
        let commands = plane.command_sender();
        #[cfg(feature = "embedded")]
        let bare = path == Path::Bare;
        #[cfg(not(feature = "embedded"))]
        let bare = false;
        let (wire, owner, budget) = if bare {
            #[cfg(feature = "embedded")]
            {
                use crate::control::{
                    netstack::capture_scope_with_output, udp_endpoint::ReplyIdle,
                };
                let budget = MemoryBudget::new(CAPTURE_MEMORY);
                let pair = capture_scope_with_output(
                    1500,
                    1,
                    64,
                    1500,
                    honk_netstack::TxCaps::NONE,
                    honk_netstack::CongestionControl::Cubic,
                    &budget,
                )?;
                let idle = ReplyIdle {
                    unreplied: Duration::from_secs(10),
                    replied: Duration::from_secs(30),
                };
                let (endpoints, mut owner, mut drivers) = PacketEndpoints::start_bare(
                    &mut Some(plane),
                    &mut None,
                    pair,
                    (4, idle),
                    Arc::from([]),
                )
                .await?;
                let poller = drivers[0].bind_bare(&budget);
                let mut cfg = honk_netstack::Config::new([61; 32]);
                cfg.local_v4 = Some("10.0.0.2".parse()?);
                owner.bare_ready().await?;
                endpoints.capture_ready()?;
                (
                    WorkerWire {
                        endpoints,
                        driver: drivers.pop().unwrap(),
                        peers: None,
                        poller: Some(poller),
                        client: Stack::new(cfg, Instant::now()),
                        hold_bulk: false,
                        held: None,
                    },
                    owner,
                    budget,
                )
            }
            #[cfg(not(feature = "embedded"))]
            unreachable!()
        } else {
            WorkerWire::start(plane, plain).await?
        };
        Ok(Self {
            wire,
            owner,
            handle,
            commands,
            listener,
            destination,
            path,
            node: id,
            budget,
            native,
        })
    }

    async fn until(&mut self, mut ready: impl FnMut(&mut Self) -> bool) -> anyhow::Result<()> {
        loop {
            self.wire.pump()?;
            if ready(self) {
                return Ok(());
            }
            tokio::task::yield_now().await;
        }
    }

    fn domain(&self) -> Option<&'static str> {
        (self.path == Path::Sniffed).then_some("queue.example")
    }

    async fn start_client(&mut self) -> anyhow::Result<FlowId> {
        let id = self
            .wire
            .client
            .tcp_connect(Instant::now(), self.destination)
            .map_err(|e| anyhow::anyhow!("connect: {e:?}"))?;
        if self.path == Path::Sniffed {
            self.until(|f| f.wire.client.tcp_state(id) == Some(TcpState::Established))
                .await?;
            assert_eq!(self.wire.client.tcp_write(id, PREFIX), Ok(PREFIX.len()));
        }
        Ok(id)
    }

    async fn read_client(&mut self, id: FlowId, want: &[u8]) -> anyhow::Result<()> {
        let mut received = Vec::new();
        self.until(|f| {
            let mut buf = [0; 64];
            match f.wire.client.tcp_read(id, &mut buf) {
                Ok(n) if n > 0 => received.extend_from_slice(&buf[..n]),
                Err(StreamError::WouldBlock) => (),
                other => panic!("premature packet read: {other:?}"),
            };
            received.len() >= want.len()
        })
        .await?;
        assert_eq!(received, want);
        Ok(())
    }

    async fn open(&mut self) -> anyhow::Result<Open> {
        let id = self.start_client().await?;
        let (mut peer, _) = self.wire.driving(self.listener.accept()).await??;
        let domain = self.domain();
        self.wire
            .driving(handshake(&mut peer, self.destination, domain, true))
            .await??;
        self.read_client(id, BANNER).await?;
        let [entry]: [_; 1] = self
            .handle
            .connection_tracker
            .snapshot()
            .try_into()
            .expect("one tracked SOCKS5 winner");
        let source = entry.source.parse()?;
        assert_eq!(entry.proxy, "queue-socks");
        if self.path == Path::Sniffed {
            let mut prefix = vec![0; PREFIX.len()];
            self.wire.driving(peer.read_exact(&mut prefix)).await??;
            assert_eq!(prefix, PREFIX);
        }
        Ok(Open {
            id,
            source,
            connection: entry.id,
            peer,
        })
    }

    async fn finish(mut self) -> anyhow::Result<()> {
        self.wire.endpoints.close();
        self.wire.driving(self.owner.run()).await??;
        assert!(self.handle.connection_tracker.snapshot().is_empty());
        drop((self.wire, self.handle));
        drop(self.native);
        assert_eq!(self.budget.used(), 0);
        Ok(())
    }
}

async fn handshake(
    peer: &mut TcpStream,
    dst: SocketAddr,
    domain: Option<&str>,
    banner: bool,
) -> anyhow::Result<()> {
    let mut hello = [0; 4];
    peer.read_exact(&mut hello).await?;
    assert_eq!(hello, [5, 2, 0, 2]);
    peer.write_all(&[5, 2]).await?;
    let mut auth = [0; 5];
    peer.read_exact(&mut auth).await?;
    assert_eq!(auth, [1, 1, b'u', 1, b'p']);
    peer.write_all(&[1, 0]).await?;
    let mut expected = if let Some(name) = domain {
        let mut r = vec![5, 1, 0, 3, name.len() as u8];
        r.extend(name.bytes());
        r
    } else {
        let std::net::IpAddr::V4(ip) = dst.ip() else {
            panic!("IPv4 fixture")
        };
        let mut r = vec![5, 1, 0, 1];
        r.extend(ip.octets());
        r
    };
    expected.extend(dst.port().to_be_bytes());
    let mut request = vec![0; expected.len()];
    peer.read_exact(&mut request).await?;
    assert_eq!(request, expected);
    // Domain BND.ADDR, port, and the first application bytes in one write.
    let response = b"\x05\x00\x00\x03\x03bnd\x01\xbbhello";
    peer.write_all(if banner { response } else { &response[..10] })
        .await?;
    Ok(())
}

#[tokio::test]
async fn authenticated_socks5_transfers_the_winning_socket() -> anyhow::Result<()> {
    tokio::time::timeout(RELAY_WAIT, async {
        for (plain, path, attach) in [
            (true, Path::Single, true),
            (false, Path::Single, true),
            (true, Path::Custom, false),
            (false, Path::Collapsed, false),
            (true, Path::Sniffed, true),
        ] {
            let mut f = Fixture::new(plain, path).await?;
            let mut s = f.open().await?;
            assert_eq!(
                f.wire.attached(s.source, f.destination),
                attach,
                "SOCKS5 worker attachment after authenticated server-first data"
            );
            assert_eq!(f.wire.client.tcp_write(s.id, b"!"), Ok(1));
            assert_eq!(f.wire.driving(s.peer.read_u8()).await??, b'!');
            let tx = 1 + if path == Path::Sniffed {
                PREFIX.len() as u64
            } else {
                0
            };
            let tracker = f
                .handle
                .stats
                .outbound_tracker(MEASURED_SELECTOR, crate::stats::OutboundKind::Group);
            let counts = tracker.snapshot();
            assert_eq!(
                (counts.tx_bytes, counts.rx_bytes),
                (tx, BANNER.len() as u64)
            );
            let entry = f.handle.connection_tracker.snapshot().pop().unwrap();
            assert_eq!((entry.upload, entry.download), (tx, BANNER.len() as u64));
            if path == Path::Single {
                let mut flow_id = None;
                f.handle
                    .connection_tracker
                    .visit(|e| flow_id = e.has_flow.then(|| e.id.to_string()));
                let flow_id = flow_id.unwrap();
                f.until(|f| {
                    f.native.flows.test_detail(&flow_id)["trace"]["steps"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|s| s["data"]["reason"] == "application_send_accepted")
                })
                .await?;
                let detail = f.native.flows.test_detail(&flow_id);
                let steps = detail["trace"]["steps"].as_array().unwrap();
                let step = |reason: &str| {
                    let mut hits = steps
                        .iter()
                        .enumerate()
                        .filter(|(_, s)| s["data"]["reason"] == reason);
                    let hit = hits.next().unwrap();
                    assert!(hits.next().is_none());
                    hit
                };
                let (ack, ack_step) = step("target_confirmed");
                let (reply, r) = step("response_received");
                let (send, s) = step("application_send_accepted");
                assert!(ack < reply && reply < send);
                assert!(ack_step["data"]["attempt_id"].is_string());
                assert_eq!(ack_step["data"]["attempt_id"], r["data"]["attempt_id"]);
                assert_eq!(r["data"]["attempt_id"], s["data"]["attempt_id"]);
            }
            f.finish().await?;
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn socks5_refill_waits_for_successful_flow_retirement() -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(12), async {
        for (plain, path) in [
            (true, Path::Scored),
            (false, Path::Sniffed),
            #[cfg(feature = "embedded")]
            (true, Path::Bare),
        ] {
            let mut f = Fixture::new(plain, path).await?;
            let key = ConnectionPool::ready_key(
                f.handle.published.load().runtime_registry.generation(),
                f.node,
                f.destination,
                f.domain(),
            );
            assert!(!f.handle.connection_pool.note_target(&key));
            let mut s = f.open().await?;
            assert!(f.wire.attached(s.source, f.destination));
            if path == Path::Scored {
                assert_eq!(f.wire.client.tcp_write(s.id, b"q"), Ok(1));
                assert_eq!(f.wire.driving(s.peer.read_u8()).await??, b'q');
            }
            f.wire.client.tcp_shutdown(s.id).unwrap();
            assert_eq!(f.wire.driving(s.peer.read(&mut [0])).await??, 0);
            f.wire.hold_bulk = true;
            s.peer.write_all(b"tail").await?;
            s.peer.shutdown().await?;
            f.read_client(s.id, b"tail").await?;
            f.until(|f| !f.wire.attached(s.source, f.destination))
                .await?;
            let held = f.wire.held.as_ref().unwrap().flow_id().unwrap();
            tokio::task::yield_now().await;
            assert_eq!(f.handle.stats.tcp_snapshot().active_flows, 1);
            assert!(f.wire.driver.has_binding(held));
            #[cfg(feature = "embedded")]
            let indexed = path != Path::Bare;
            #[cfg(not(feature = "embedded"))]
            let indexed = true;
            assert_eq!(
                f.wire
                    .endpoints
                    .retains(f.wire.driver.scope(), s.source, f.destination, 6),
                indexed
            );
            assert_eq!(f.handle.connection_tracker.snapshot().len(), 1);
            assert!(futures::poll!(std::pin::pin!(f.listener.accept())).is_pending());
            f.wire.held.take().unwrap().release();
            let (mut warm, _) =
                tokio::time::timeout(Duration::from_secs(2), f.wire.driving(f.listener.accept()))
                    .await
                    .expect("post-retire SOCKS5 refill did not dial")??;
            assert!(f.handle.connection_tracker.snapshot().is_empty());
            assert!(!f.wire.driver.has_binding(held));
            assert!(
                !f.wire
                    .endpoints
                    .retains(f.wire.driver.scope(), s.source, f.destination, 6)
            );
            handshake(&mut warm, f.destination, f.domain(), false).await?;
            f.until(|f| f.handle.connection_pool.ready_metrics().entries == 1)
                .await?;
            let mut ready = f
                .handle
                .connection_pool
                .acquire_ready(&key)
                .await
                .expect("ready socket for the original target and generation");
            ready.io_mut().write_all(b"ready").await?;
            let mut bytes = [0; 5];
            warm.read_exact(&mut bytes).await?;
            assert_eq!(&bytes, b"ready");
            if path == Path::Scored {
                let manager = f.handle.published.load().group_manager.clone();
                assert_eq!(
                    manager.score_state().root_business_starts(),
                    1,
                    "the ready refill is not a second business attempt"
                );
                assert!(f.handle.alive_set.store().is_alive_for(
                    f.node,
                    ProbeDomain::Tcp,
                    IpVersion::V4
                ));
            }
            assert!(futures::poll!(std::pin::pin!(f.listener.accept())).is_pending());
            f.finish().await?;
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn full_reactor_returns_the_authenticated_bare_pool_socket_to_copy() -> anyhow::Result<()> {
    tokio::time::timeout(RELAY_WAIT, async {
        let mut f = Fixture::new(true, Path::Single).await?;
        f.wire
            .driver
            .use_one_tun_tcp_slot(f.wire.poller.as_ref().unwrap())?;
        let first = f.open().await?;
        assert!(f.wire.attached(first.source, f.destination));
        let addr = f.listener.local_addr()?;
        let bare = TcpStream::connect(addr).await?;
        let original = bare.local_addr()?;
        let (mut peer, remote) = f.listener.accept().await?;
        assert_eq!(remote, original);
        assert!(
            f.handle
                .connection_pool
                .deposit_tcp(
                    honk_outbound::util::current_network_epoch(),
                    &addr.to_string(),
                    bare
                )
                .await
        );
        let second = f.start_client().await?;
        f.wire
            .driving(handshake(&mut peer, f.destination, None, true))
            .await??;
        f.read_client(second, BANNER).await?;
        assert!(
            !f.handle
                .connection_pool
                .has_live_bare_entry(&addr.to_string())
        );
        let close = f.handle.connection_tracker.clone();
        assert_eq!(
            f.wire.driving(close.close_id(&first.connection)).await?,
            CloseOutcome::Closed
        );
        assert!(
            f.wire.driver.attached_flow().is_none(),
            "the refused connection must still be on the copy relay"
        );
        peer.shutdown().await?;
        f.until(|f| f.wire.client.tcp_read(second, &mut [0]) == Ok(0))
            .await?;
        assert_eq!(f.wire.client.tcp_write(second, b"late"), Ok(4));
        f.wire.client.tcp_shutdown(second).unwrap();
        let mut bytes = Vec::new();
        f.wire.driving(peer.read_to_end(&mut bytes)).await??;
        assert_eq!(bytes, b"late");
        assert!(futures::poll!(std::pin::pin!(f.listener.accept())).is_pending());
        f.finish().await
    })
    .await?
}

#[tokio::test]
async fn socks5_connect_reply_alone_neither_counts_as_payload_nor_warms_on_close()
-> anyhow::Result<()> {
    tokio::time::timeout(RELAY_WAIT, async {
        let mut f = Fixture::new(true, Path::Single).await?;
        let key = ConnectionPool::ready_key(
            f.handle.published.load().runtime_registry.generation(),
            f.node,
            f.destination,
            None,
        );
        assert!(!f.handle.connection_pool.note_target(&key));
        f.start_client().await?;
        let (mut peer, _) = f.wire.driving(f.listener.accept()).await??;
        f.wire
            .driving(handshake(&mut peer, f.destination, None, false))
            .await??;
        f.until(|f| f.wire.driver.attached_flow().is_some()).await?;
        let [entry]: [_; 1] = f.handle.connection_tracker.snapshot().try_into().unwrap();
        assert_eq!((entry.upload, entry.download), (0, 0));
        {
            let detail = f.native.flows.test_detail(&entry.id);
            let steps = detail["trace"]["steps"].as_array().unwrap();
            assert!(
                steps
                    .iter()
                    .any(|s| s["data"]["reason"] == "target_confirmed")
            );
            assert!(
                !steps
                    .iter()
                    .any(|s| s["data"]["milestone"] == "first_reply")
            );
        }
        let tracker = Arc::clone(&f.handle.connection_tracker);
        assert_eq!(
            f.wire.driving(tracker.close_id(&entry.id)).await?,
            CloseOutcome::Closed
        );
        assert!(f.wire.driver.attached_flow().is_none());
        assert!(
            tokio::time::timeout(
                Duration::from_millis(50),
                f.wire.driving(f.listener.accept())
            )
            .await
            .is_err(),
            "cancelled hot target opened a new SOCKS5 socket"
        );
        f.finish().await
    })
    .await?
}

#[tokio::test]
async fn worker_silent_client_retires_direct_and_remote_without_outbound_error()
-> anyhow::Result<()> {
    tokio::time::timeout(RELAY_WAIT * 3, async {
        for (plain, path) in [
            (true, Path::Single),
            (false, Path::Single),
            (false, Path::Custom),
        ] {
            let mut f = Fixture::new(plain, path).await?;
            let mut connection = f.open().await?;
            assert_eq!(
                f.wire.attached(connection.source, f.destination),
                path == Path::Single
            );
            let base = Instant::now() + Duration::from_millis(100);
            for _ in 0..3 {
                f.wire.pump_at(base, true)?;
            }
            assert_eq!(f.handle.stats.tcp_snapshot().active_flows, 1);
            for (at, count) in [
                (3599, 0),
                (3600, 1),
                (3615, 1),
                (3630, 1),
                (3645, 1),
                (3660, 0),
            ] {
                assert_eq!(
                    f.wire.pump_at(base + Duration::from_secs(at), false)?,
                    count,
                    "plain={plain} at {at}s"
                );
            }
            while f.handle.stats.tcp_snapshot().active_flows != 0 {
                f.wire.pump_at(base + Duration::from_secs(3660), true)?;
                tokio::task::yield_now().await;
            }
            assert_eq!(connection.peer.read(&mut [0]).await?, 0);
            assert!(f.handle.connection_tracker.snapshot().is_empty());
            let stats = f
                .handle
                .stats
                .outbound_tracker(MEASURED_SELECTOR, crate::stats::OutboundKind::Group)
                .snapshot();
            assert_eq!(
                (stats.total_conns, stats.active_conns, stats.errors),
                (1, 0, 0)
            );
            f.finish().await?;
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn upstream_reset_before_socks_payload_counts_unless_original_generation_stopped()
-> anyhow::Result<()> {
    tokio::time::timeout(RELAY_WAIT * 2, async {
        for shutdown in [false, true] {
            let mut f = Fixture::new(true, Path::Single).await?;
            let id = f.start_client().await?;
            let (mut peer, _) = f.wire.driving(f.listener.accept()).await??;
            f.wire
                .driving(handshake(&mut peer, f.destination, None, false))
                .await??;
            f.until(|f| f.wire.driver.attached_flow().is_some()).await?;
            f.wire.client.tcp_shutdown(id).unwrap();
            assert_eq!(f.wire.driving(peer.read(&mut [0])).await??, 0);
            if shutdown {
                f.handle
                    .published
                    .load()
                    .runtime_registry
                    .begin_retirement();
            }
            socket2::SockRef::from(&peer).set_linger(Some(Duration::ZERO))?;
            drop(peer);
            f.until(|f| f.handle.connection_tracker.snapshot().is_empty())
                .await?;
            let stats = f
                .handle
                .stats
                .outbound_tracker(MEASURED_SELECTOR, crate::stats::OutboundKind::Group)
                .snapshot();
            assert_eq!((stats.rx_bytes, stats.errors), (0, u32::from(!shutdown)));
            f.finish().await?;
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn cancelled_reset_and_failed_socks5_do_not_warm_the_target() -> anyhow::Result<()> {
    tokio::time::timeout(Duration::from_secs(12), async {
        for (cancel, failed_handshake) in [(false, false), (true, false), (false, true)] {
            let mut f = Fixture::new(true, Path::Single).await?;
            let generation = f.handle.published.load().runtime_registry.generation();
            let key = ConnectionPool::ready_key(generation, f.node, f.destination, None);
            if failed_handshake {
                let id = f.start_client().await?;
                let (mut peer, _) = f.wire.driving(f.listener.accept()).await??;
                let mut greeting = [0; 4];
                f.wire.driving(peer.read_exact(&mut greeting)).await??;
                assert_eq!(greeting, [5, 2, 0, 2]);
                peer.write_all(&[5, 0xff]).await?;
                drop(peer);
                f.until(|f| {
                    matches!(
                        f.wire.client.tcp_read(id, &mut [0]),
                        Ok(0) | Err(StreamError::Stale | StreamError::Reset | StreamError::Closed)
                    )
                })
                .await?;
            } else {
                let mut s = f.open().await?;
                assert!(f.wire.attached(s.source, f.destination));
                if cancel {
                    f.wire.hold_bulk = true;
                    let mut peer = s.peer;
                    peer.write_all(b"hold").await?;
                    f.read_client(s.id, b"hold").await?;
                    let selected = f
                        .handle
                        .connection_tracker
                        .snapshot_close(
                            crate::connection_tracker::ConnectionFilter::network("tcp"),
                            1,
                        )
                        .expect("one tracked flow")
                        .pop()
                        .unwrap();
                    let close = f.handle.connection_tracker.start_close(selected);
                    let mut candidate = (*f.handle.published.load().config.clone()).clone();
                    candidate.groups[0].nodes = vec![honk_config::config::DIRECT_NODE_ID];
                    candidate.nodes.retain(|n| n.id != f.node);
                    let (result, reply) = tokio::sync::oneshot::channel();
                    f.commands
                        .send(ControlCommand::ReloadConfig {
                            request_id: 1,
                            config: Box::new(candidate),
                            diagnostics: vec![],
                            sources: None,
                            expected_group_revision: None,
                            result,
                        })
                        .await
                        .expect("live packet controller");
                    f.until(|f| f.wire.driver.attached_flow().is_none()).await?;
                    assert_eq!(f.handle.connection_tracker.snapshot().len(), 1);
                    assert_eq!(f.handle.stats.tcp_snapshot().active_flows, 1);
                    f.wire.held.take().unwrap().release();
                    assert_eq!(f.wire.driving(close.wait()).await?, CloseOutcome::Closed);
                    assert!(matches!(
                        f.wire.driving(reply).await??.outcome,
                        ReloadOutcome::Committed { .. }
                    ));
                    assert_ne!(
                        generation,
                        f.handle.published.load().runtime_registry.generation()
                    );
                } else {
                    // The packet client must finish its half for the original flow to retire.
                    f.wire.client.tcp_shutdown(s.id).unwrap();
                    assert_eq!(f.wire.driving(s.peer.read(&mut [0])).await??, 0);
                    socket2::SockRef::from(&s.peer).set_linger(Some(Duration::ZERO))?;
                    drop(s.peer);
                    f.until(|f| f.handle.connection_tracker.snapshot().is_empty())
                        .await?;
                    assert_eq!(
                        f.handle
                            .stats
                            .outbound_tracker(MEASURED_SELECTOR, crate::stats::OutboundKind::Group)
                            .snapshot()
                            .errors,
                        0
                    );
                }
            }
            assert!(f.wire.driver.attached_flow().is_none());
            assert!(
                !f.handle.connection_pool.note_target(&key),
                "non-success added target hotness"
            );
            assert!(futures::poll!(std::pin::pin!(f.listener.accept())).is_pending());
            f.finish().await?;
        }
        Ok(())
    })
    .await?
}
