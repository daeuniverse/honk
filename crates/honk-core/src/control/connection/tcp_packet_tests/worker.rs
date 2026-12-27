use super::*;
use crate::control::netstack::{
    CAPTURE_MEMORY, PacketDriver, PhysicalPacket, capture_realm, capture_tun_realm,
};
use crate::control::packet_endpoint::{PacketEndpointOwner, PacketEndpoints};
use crate::test_support::{Socks5Relay, socks5_chain, socks5_relay};
use crate::xdp::{ReturnPath, worker::PeerAuthority};
use honk_datapath::{ScopeId, buffer::TxClass};
use honk_io::epoll::Poller;
use std::future::poll_fn;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

#[path = "worker/socks5.rs"]
mod socks5;

const LAN_PATH: ReturnPath = ReturnPath {
    realm: 1,
    device: 0,
    mac: [2; 6],
    vlan_tci: [0; 2],
    vlan_proto: [0; 2],
    vlan_count: 0,
};

struct WorkerWire {
    endpoints: PacketEndpoints,
    driver: PacketDriver,
    peers: Option<Arc<PeerAuthority>>,
    poller: Option<Poller>,
    client: Stack,
    hold_bulk: bool,
    held: Option<OutputLease>,
}

impl WorkerWire {
    async fn start(
        plane: ControlPlane,
        plain: bool,
    ) -> anyhow::Result<(Self, PacketEndpointOwner, Arc<MemoryBudget>)> {
        let capacity = plane.resource_budget.udp_endpoints.min(4);
        let budget = MemoryBudget::new(CAPTURE_MEMORY);
        let (realm, owners) = if plain {
            capture_tun_realm(
                1500,
                1,
                honk_netstack::TxCaps::NONE,
                honk_netstack::CongestionControl::Cubic,
                &budget,
            )?
        } else {
            capture_realm(1500, 1, 16, 1, 1, &budget)?
        };
        let admission = Arc::new(AtomicBool::new(false));
        realm.install_admission_fence(Arc::clone(&admission))?;
        let (endpoints, mut owner, mut drivers) = PacketEndpoints::start_driven(
            plane,
            vec![(realm, owners)],
            capacity,
            None,
            ScopeId::HOST,
        )
        .await?;
        let mut driver = drivers.pop().unwrap();
        let poller = Some(Poller::new(&budget, 0)?);
        let peers = if plain {
            drop(driver.make_local_tun(1)?);
            None
        } else {
            driver.make_local(1)?;
            Some(PeerAuthority::new(
                Arc::clone(&admission),
                Default::default(),
                &budget,
            )?)
        };
        driver.bind_worker_epoll(poller.as_ref().unwrap().fd.clone(), 0, None)?;
        let mut wire = Self {
            endpoints,
            driver,
            peers,
            poller,
            client: Self::client(Instant::now()),
            hold_bulk: false,
            held: None,
        };
        wire.driving(poll_fn(|cx| owner.poll_ready(cx))).await??;
        admission.store(true, Ordering::Release);
        wire.endpoints.capture_ready()?;
        Ok((wire, owner, budget))
    }

    fn client(epoch: Instant) -> Stack {
        let mut config = honk_netstack::Config::new([61; 32]);
        config.local_v4 = Some("10.0.0.2".parse().unwrap());
        Stack::new(config, epoch)
    }

    fn attached(&self, source: SocketAddr, destination: SocketAddr) -> bool {
        self.driver.local_direct_attached(source, destination)
    }

    fn pump(&mut self) -> anyhow::Result<()> {
        self.pump_at(Instant::now(), true).map(drop)
    }

    fn pump_at(&mut self, now: Instant, respond: bool) -> anyhow::Result<usize> {
        let mut probes = 0;
        let mut cx = Context::from_waker(futures::task::noop_waker_ref());
        if self.endpoints.is_closing() {
            self.driver.service_closing(&mut cx, now);
            return Ok(0);
        }
        let scope = self.driver.scope();
        if let Some(poll) = &self.poller {
            let mut events = [libc::epoll_event { events: 0, u64: 0 }; 32];
            let n = poll.poll_nonblocking(&mut events)?;
            for event in &events[..n] {
                self.driver.direct_socket_ready(event.u64, event.events);
            }
            self.driver.poll_local_io_sync(&mut cx, now)?;
        }
        self.client.handle_timeout(now);
        let mut packet = [0; 2048];
        while let Some(len) = self.client.poll_transmit(now, &mut packet) {
            if let Some(peers) = &self.peers {
                self.endpoints.receive_local_on_timed(
                    &mut self.driver,
                    &PhysicalPacket::parse(&packet[..len]),
                    now,
                    now,
                    false,
                    |source, pending| peers.retain(scope, source, LAN_PATH, now, pending),
                )?;
            } else {
                self.endpoints.receive_local_tun_on(
                    &mut self.driver,
                    &packet[..len],
                    honk_netstack::RxMeta::VERIFY,
                    now,
                )?;
            }
        }
        self.driver.service(&mut cx, now);
        for class in [TxClass::Control, TxClass::Bulk] {
            let mut batch = [None];
            while let Poll::Ready(Some(1)) =
                self.driver.poll_outputs_class(&mut cx, class, &mut batch)
            {
                let output = batch[0].take().unwrap();
                if respond {
                    let _ = self.client.receive(now, output.packet());
                } else {
                    probe_sequence(&output);
                    probes += 1;
                }
                if self.hold_bulk && class == TxClass::Bulk {
                    self.hold_bulk = false;
                    self.held = Some(output);
                } else {
                    output.release();
                }
            }
        }
        while self.client.poll_event().is_some() {}
        Ok(probes)
    }

    async fn driving<T>(&mut self, future: impl Future<Output = T>) -> anyhow::Result<T> {
        let mut future = std::pin::pin!(future);
        loop {
            self.pump()?;
            tokio::select! {
                result = &mut future => return Ok(result),
                () = tokio::time::sleep(Duration::from_millis(1)) => {}
            }
        }
    }
}

#[tokio::test]
async fn physical_tcp_routes_and_sniffs_with_the_first_syn_mac() -> anyhow::Result<()> {
    let mut config = config();
    config.routing = honk_config::parser::parse_dae_config(
        "routing {
            mac(02:02:02:02:02:02) && domain(full:sniff.test) -> direct(must)
            mac(02:02:02:02:02:02) -> direct
            fallback: block
        }",
    )?
    .routing;
    let plane = plane(config)?;
    let handle = plane.spawn_handle();
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let now = Instant::now();
    let mut cfg = honk_netstack::Config::new([61; 32]);
    cfg.local_v4 = Some("192.0.2.1".parse()?);
    let mut client = Stack::new(cfg, now);
    let dst = "198.51.100.1:443".parse()?;
    client.tcp_connect(now, dst).unwrap();
    let mut packet = [0; 128];
    let len = client.poll_transmit(now, &mut packet).unwrap();
    let syn = &packet[..len];
    for members in [2, 1] {
        let (realm, mut owners) = capture_realm(1500, 1, 16, 1, members, &budget)?;
        let scope = realm.owner(0).unwrap();
        let owner = owners.pop().unwrap();
        let mut driver = (members == 1).then(|| owner.hand_off());
        if let Some(driver) = &mut driver {
            driver.make_local(1)?;
        }
        for device in 0..members {
            // Independent learned peers let the retransmit reach TCP instead of the conflict guard.
            let peers = PeerAuthority::test_open(&budget);
            let path = ReturnPath {
                device,
                mac: if device == 0 { LAN_PATH.mac } else { [4; 6] },
                ..LAN_PATH
            };
            let learn = |source, pending| peers.retain(scope.scope(), source, path, now, pending);
            let packet = PhysicalPacket::parse(syn);
            let (rx, _, _) = match &mut driver {
                Some(driver) => {
                    driver.receive_realm_timed(&packet, now, now, &mut None, false, learn)?
                }
                None => scope.receive_realm_timed(&packet, now, now, &mut None, false, learn)?,
            };
            assert_eq!(rx, honk_netstack::Rx::Consumed);
        }
        let (_, flow) = match &mut driver {
            Some(driver) => driver.poll_accept_local()?,
            None => scope.poll_accept(),
        }
        .expect("physical SYN admitted");
        assert_eq!(flow.is_local(), members == 1);
        if members == 2 {
            let latest = scope.peer_hold(flow.peer_addr().ip()).unwrap();
            assert_eq!(latest.original_path().mac, [4; 6]);
        }
        assert_eq!(flow.source_mac(), Some(LAN_PATH.mac));
        let mut snapshot = handle
            .prepare_packet_routing_snapshot(
                Some(flow.packet_scope()),
                flow.peer_addr(),
                dst,
                "tcp",
                flow.dscp(),
                flow.packet_source(),
                Some(&flow),
                (false, Some(&budget)),
            )
            .await?;
        assert_eq!(snapshot.source_mac, Some(LAN_PATH.mac));
        assert_eq!(snapshot.decision.outbound, "direct");
        assert!(!snapshot.decision.must);
        let input = build_connection_info(
            Some("sniff.test".into()),
            dst,
            flow.peer_addr(),
            "tcp",
            None,
        );
        handle
            .route_packet_with_sniffed(
                &mut snapshot,
                DialMode::DomainPlusPlus,
                &input,
                false,
                (false, Some(&budget)),
            )
            .await?;
        assert!(snapshot.decision.reroute_by_sniffed_domain);
        assert!(snapshot.decision.must);
        assert_eq!(snapshot.decision.outbound, "direct");
        assert_eq!(snapshot.source_mac, Some(LAN_PATH.mac));
        drop((snapshot, flow, driver));
        owner.reclaim().await;
        owner.shutdown().await;
    }
    assert_eq!(budget.used(), 0);
    Ok(())
}

async fn early_tcp(plain: bool, port: u16) -> anyhow::Result<()> {
    use crate::observe::flows::read::Filters;

    let mut config = config();
    config.experimental.native_api.record_flows = true;
    config.global.tcp_check_url.clear();
    config.global.udp_check_dns = Some(vec!["127.0.0.1:9".into()]);
    config.global.dial_mode = "domain++".into();
    config.dns.routing.request.fallback = honk_config::dns::DnsRequestAction::Reject;
    let mut plane = plane(config)?;
    let native = crate::observe::test_support::attach(&mut plane).await;
    native.flows.set_recording(true);
    let tracker = Arc::clone(&plane.connection_tracker);
    tracker.enable();
    let (mut wire, owner, budget) = WorkerWire::start(plane, plain).await?;
    let dst = SocketAddr::from(([198, 51, 100, 53], port));
    let id = wire.client.tcp_connect(Instant::now(), dst).unwrap();
    // Stop after the first SYN so the local owner is still waiting for the ACK.
    wire.pump()?;
    let flow_id = loop {
        let filter = Filters::new("tcp".into(), "all".into(), None, false, 1);
        let page = native.flows.page(filter, None).unwrap();
        if let Some(row) = page.flows.first() {
            break row.summary.id.clone();
        }
        tokio::task::yield_now().await;
    };
    let expected = (!plain).then_some("02:02:02:02:02:02");
    if port == 53 {
        while wire.client.tcp_state(id) != Some(TcpState::Established) {
            wire.pump()?;
            tokio::task::yield_now().await;
        }
        let query = dns_query_payload();
        let frame = [&(query.len() as u16).to_be_bytes()[..], &query].concat();
        assert_eq!(wire.client.tcp_write(id, &frame), Ok(frame.len()));
        let mut response = [0; 512];
        let mut received = 0;
        while received < 6 {
            wire.pump()?;
            match wire.client.tcp_read(id, &mut response[received..]) {
                Ok(0) => panic!("DNS controller closed before replying"),
                Ok(n) => received += n,
                Err(StreamError::WouldBlock) => tokio::task::yield_now().await,
                Err(error) => panic!("DNS controller reply: {error:?}"),
            }
        }
        assert_eq!(response[2..4], query[..2]);
        assert_ne!(response[4] & 0x80, 0);
        assert!(tracker.snapshot().is_empty());
        wire.client.tcp_shutdown(id).unwrap();
        while !native
            .flows
            .get(&flow_id)
            .unwrap()
            .summary
            .state
            .is_terminal()
        {
            wire.pump()?;
            tokio::task::yield_now().await;
        }
    } else {
        let pending = native.flows.test_detail(&flow_id);
        assert_eq!(pending["state"], "observed");
        assert_eq!(pending["input"]["src_mac"].as_str(), expected);
    }
    wire.endpoints.close();
    wire.driving(owner.run()).await??;
    let detail = native.flows.test_detail(&flow_id);
    if port == 53 {
        assert!(
            detail["trace"]["steps"]
                .as_array()
                .unwrap()
                .iter()
                .any(|step| step["data"]["reason"] == "dns_intercept_completed")
        );
    } else {
        assert_eq!(detail["state"], "failed");
    }
    assert!(tracker.snapshot().is_empty());
    assert!(detail["connection_id"].is_null());
    assert_eq!(detail["input"]["src_mac"].as_str(), expected);
    drop((wire, native, tracker));
    assert_eq!(budget.used(), 0);
    Ok(())
}

#[tokio::test]
async fn tcp_dns_intercept_records_only_physical_mac() -> anyhow::Result<()> {
    tokio::time::timeout(RELAY_WAIT, async {
        early_tcp(false, 53).await?;
        early_tcp(true, 53).await
    })
    .await?
}

#[tokio::test]
async fn tcp_cancel_before_handshake_keeps_physical_mac() -> anyhow::Result<()> {
    tokio::time::timeout(RELAY_WAIT, early_tcp(false, 443)).await?
}

#[derive(Clone, Copy)]
enum WorkerRoute<'a> {
    Direct,
    Chain(&'a Socks5Relay, &'a Socks5Relay),
    DirectRefused,
}

#[tokio::test]
async fn local_worker_stock_direct_transfers_the_dialed_socket() -> anyhow::Result<()> {
    tokio::time::timeout(RELAY_WAIT, worker_route(WorkerRoute::Direct, false, b"")).await?
}

#[tokio::test]
async fn local_worker_direct_leaf_relays_through_both_socks5_exits() -> anyhow::Result<()> {
    tokio::time::timeout(RELAY_WAIT, async {
        let front = socks5_relay().await;
        let land = socks5_relay().await;
        worker_route(WorkerRoute::Chain(&front, &land), false, b"").await
    })
    .await?
}

#[tokio::test]
async fn local_worker_refused_direct_relays_the_original_socket() -> anyhow::Result<()> {
    tokio::time::timeout(
        RELAY_WAIT,
        worker_route(WorkerRoute::DirectRefused, false, b""),
    )
    .await?
}

#[tokio::test]
async fn plain_tun_relay_keeps_consumed_prefix_and_both_proxy_hops() -> anyhow::Result<()> {
    tokio::time::timeout(RELAY_WAIT, async {
        worker_route(
            WorkerRoute::Direct,
            true,
            b"GET / HTTP/1.1\r\nHost: prefix.example\r\n\r\n",
        )
        .await?;
        let front = socks5_relay().await;
        let land = socks5_relay().await;
        worker_route(WorkerRoute::Chain(&front, &land), true, b"").await
    })
    .await?
}

#[tokio::test]
async fn plain_tun_stock_direct_attaches_and_joins() -> anyhow::Result<()> {
    tokio::time::timeout(RELAY_WAIT, worker_route(WorkerRoute::Direct, true, b"")).await?
}

#[tokio::test]
async fn plain_tun_refusal_relays_once_with_one_first_reply() -> anyhow::Result<()> {
    tokio::time::timeout(
        RELAY_WAIT,
        worker_route(WorkerRoute::DirectRefused, true, b""),
    )
    .await?
}

async fn worker_route(route: WorkerRoute<'_>, plain: bool, prefix: &[u8]) -> anyhow::Result<()> {
    let direct_attached = matches!(route, WorkerRoute::Direct);
    let exits = match route {
        WorkerRoute::Chain(front, land) => Some((front, land)),
        _ => None,
    };
    let application = TcpListener::bind("127.0.0.1:0").await?;
    let destination = application.local_addr()?;
    let mut config = config();
    if !prefix.is_empty() {
        config.global.dial_mode = "domain+".into();
    }
    select_leaf(&mut config, honk_config::config::DIRECT_NODE_ID);
    if let Some((front, land)) = exits {
        let [_, front_node, land_node] = socks5_chain(front, land);
        config.groups[0].nodes.clear();
        config.groups[0].groups.push("inner".into());
        config.groups[0].exit = Some(land_node.name.clone());
        config.groups.push(Group {
            name: "inner".into(),
            nodes: vec![honk_config::config::DIRECT_NODE_ID],
            exit: Some(front_node.name.clone()),
            ..Default::default()
        });
        config.nodes.extend([front_node, land_node]);
    }
    {
        config.experimental.native_api.enabled = true;
        config.experimental.native_api.allow_anonymous_loopback = true;
        config.experimental.native_api.record_flows = true;
    }
    let plane = plane(config)?;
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
    let [
        ResolvedCandidate {
            target: selected, ..
        },
    ] = plan.candidates.as_slice()
    else {
        panic!("expected one selected target");
    };
    assert_eq!(
        selected.node.protocol(),
        honk_config::types::NodeProtocol::Direct
    );
    assert_eq!(selected.route().is_some(), exits.is_some());
    assert_eq!(
        handle
            .proxy_registry
            .can_handoff_packet_direct(&handle.published.load().runtime_registry.clone(), selected),
        exits.is_none(),
        "validate Direct authorization before establishing the packet flow"
    );

    let (mut wire, owner, budget) = WorkerWire::start(plane, plain).await?;
    let id = wire
        .client
        .tcp_connect(Instant::now(), destination)
        .map_err(|error| anyhow::anyhow!("packet client connect: {error:?}"))?;
    if matches!(route, WorkerRoute::DirectRefused) {
        if plain {
            wire.driver.close_local_direct();
        } else {
            while !wire.driver.has_submitted_direct() {
                wire.pump()?;
                tokio::task::yield_now().await;
            }
            wire.driver.close_local_direct();
        }
    }
    if !prefix.is_empty() {
        while wire.client.tcp_state(id) != Some(TcpState::Established) {
            wire.pump()?;
            tokio::task::yield_now().await;
        }
        assert_eq!(wire.client.tcp_write(id, prefix), Ok(prefix.len()));
    }
    let (mut upstream, _) = wire.driving(application.accept()).await??;
    let connection = loop {
        if let Some(connection) = handle.connection_tracker.snapshot().pop() {
            break connection;
        }
        wire.driving(tokio::time::sleep(Duration::from_millis(1)))
            .await?;
    };
    if !prefix.is_empty() {
        let mut received = vec![0; prefix.len()];
        wire.driving(upstream.read_exact(&mut received)).await??;
        assert_eq!(received, prefix);
    }
    let source = connection.source.parse()?;
    if let Some((front, land)) = exits {
        assert_eq!(*front.requests.lock(), [land.addr]);
        assert_eq!(*land.requests.lock(), [destination]);
        assert!(!wire.attached(source, destination));
    } else if direct_attached {
        while !wire.attached(source, destination) {
            wire.driving(tokio::time::sleep(Duration::from_millis(1)))
                .await?;
        }
    }

    assert_eq!(wire.client.tcp_write(id, b"s"), Ok(1));
    assert_eq!(wire.driving(upstream.read_u8()).await??, b's');
    upstream.write_all(b"r").await?;
    let mut received = [0];
    loop {
        match wire.client.tcp_read(id, &mut received) {
            Ok(1) => break,
            Err(StreamError::WouldBlock) => {
                wire.driving(tokio::time::sleep(Duration::from_millis(1)))
                    .await?;
            }
            result => panic!("packet client read: {result:?}"),
        }
    }
    assert_eq!(&received, b"r");
    assert_eq!(handle.stats.tcp_snapshot().active_flows, 1);
    assert_eq!(wire.attached(source, destination), direct_attached);
    let tracker = handle
        .stats
        .outbound_tracker(MEASURED_SELECTOR, crate::stats::OutboundKind::Group);
    let bytes = tracker.snapshot();
    assert_eq!(
        (bytes.tx_bytes, bytes.rx_bytes),
        (1 + prefix.len() as u64, 1)
    );
    assert!(
        futures::poll!(std::pin::pin!(application.accept())).is_pending(),
        "redialed the upstream"
    );
    let flow_id = {
        let mut id = None;
        handle.connection_tracker.visit(|entry| {
            assert_eq!(entry.src_mac, (!plain).then_some(LAN_PATH.mac));
            id = entry.has_flow.then(|| entry.id.to_string());
        });
        id.expect("recorded worker flow")
    };
    let filter = crate::connection_tracker::ConnectionFilter {
        mac: Some(LAN_PATH.mac),
        ..Default::default()
    };
    let rows = handle.connection_tracker.snapshot_close(filter, 1).unwrap();
    assert_eq!(rows.len(), usize::from(!plain));
    drop(rows);
    wire.endpoints.close();
    wire.driving(owner.run()).await??;
    assert!(handle.connection_tracker.snapshot().is_empty());
    assert_eq!(handle.stats.tcp_snapshot().active_flows, 0);
    {
        let detail = native.flows.test_detail(&flow_id);
        assert_eq!(
            detail["input"]["src_mac"].as_str(),
            (!plain).then_some("02:02:02:02:02:02")
        );
        assert_eq!(
            detail["trace"]["steps"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|step| {
                    step["stage"] == "connection" && step["data"]["milestone"] == "first_reply"
                })
                .count(),
            1
        );
    }
    drop((wire, handle));
    drop(native);
    assert_eq!(budget.used(), 0);
    Ok(())
}

#[tokio::test]
async fn plain_tun_direct_permit_follows_both_eofs_not_retirement() -> anyhow::Result<()> {
    for path in [
        "xdp", "fallback", "timeout", "cancel", "shutdown", "direct", "reopen",
    ] {
        tokio::time::timeout(RELAY_WAIT, direct_permit(path)).await??;
    }
    Ok(())
}

async fn direct_permit(path: &str) -> anyhow::Result<()> {
    use crate::connection_tracker::{CloseOutcome, ConnectionFilter};
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let dst = listener.local_addr()?;
    let mut plane = plane(config())?;
    // No idle non-TCP headroom to borrow from the descriptor scaler.
    let resources = &mut plane.resource_budget;
    resources.active_tcp_flows = 1;
    resources.tcp_pool_entries = 0;
    resources.udp_endpoints = 1;
    resources.fixed_reserve = 0;
    resources.transient_dials = 1;
    resources.dns_sockets = 0;
    resources.vless_carriers = 0;
    plane.tcp_admission_target.store(1, Ordering::Relaxed);
    let permits = Arc::new(tokio::sync::Semaphore::new(1));
    plane.concurrency_limit = permits.clone();
    let drain = plane.drain_tracker.clone();
    let generation = plane.published().load().runtime_registry.clone();
    let tracker = plane.connection_tracker.clone();
    tracker.enable();
    let stats = plane.stats_handle();
    let outbound = stats.outbound_tracker("direct", crate::stats::OutboundKind::Builtin);
    let admission = || {
        (
            permits.available_permits(),
            stats.tcp_snapshot().active_flows,
        )
    };
    let (mut wire, owner, budget) = WorkerWire::start(plane, path != "xdp").await?;
    if path == "fallback" {
        wire.driver.close_local_direct();
    }
    let id = wire.client.tcp_connect(Instant::now(), dst).unwrap();
    let (mut peer, _) = wire.driving(listener.accept()).await??;
    wire.hold_bulk = true;
    peer.write_all(b"d").await?;
    peer.shutdown().await?;
    let mut data = Vec::new();
    loop {
        wire.pump()?;
        let mut byte = [0];
        match wire.client.tcp_read(id, &mut byte) {
            Ok(0) => break,
            Ok(1) => data.push(byte[0]),
            Err(StreamError::WouldBlock) => tokio::task::yield_now().await,
            result => panic!("{path}: {result:?}"),
        }
    }
    assert_eq!(data, b"d");
    let held = wire.held.take().unwrap();
    let original = held.flow_id().unwrap();
    assert_eq!(
        wire.driver.attached_flow(),
        (path != "fallback").then_some(original)
    );
    assert_eq!(admission(), (0, 1), "{path}: upstream FIN alone");
    let close = || {
        let entry = tracker
            .snapshot_close(ConnectionFilter::network("tcp"), 1)
            .unwrap()
            .pop()
            .unwrap();
        tracker.start_close(entry).wait()
    };
    let mut fin = [0; 128];
    let mut late_fin = &[][..];
    if path == "timeout" {
        wire.pump_at(Instant::now() + crate::relay::splice::DRAIN_DEADLINE, true)?;
    } else {
        wire.client.tcp_shutdown(id).unwrap();
        if path == "direct" {
            let now = Instant::now();
            let n = wire.client.poll_transmit(now, &mut fin).unwrap();
            late_fin = &fin[..n];
            wire.endpoints.receive_local_tun_on(
                &mut wire.driver,
                late_fin,
                honk_netstack::RxMeta::VERIFY,
                now,
            )?;
        }
        wire.pump()?;
        wire.pump()?;
    }
    assert!(wire.driver.attached_flow().is_none(), "{path}: detached");
    // Race an already published terminal with cancellation before the worker polls.
    let cancelled = (path == "cancel").then(close);
    if path == "shutdown" {
        generation.begin_retirement();
    }
    assert_eq!(wire.driving(peer.read(&mut [0])).await??, 0);
    tokio::task::yield_now().await;
    assert_eq!(drain.active_count(), 1);
    assert_eq!(outbound.snapshot().active_conns, 1);
    assert!(wire.driver.has_binding(original));
    assert_eq!(tracker.snapshot().len(), 1);
    if matches!(path, "direct" | "reopen") {
        let scope = wire.driver.owner_scope().clone();
        let time_wait = || scope.stats().unwrap().timewait_entries;
        assert_eq!(time_wait(), 1);
        let source = tracker.snapshot()[0].source.clone();
        if path == "reopen" {
            // The same port sequence with a newer ISN and timestamp.
            wire.client = WorkerWire::client(Instant::now() - RELAY_WAIT);
        }
        let mut closing = std::pin::pin!(close());
        assert!(futures::poll!(&mut closing).is_pending());
        let next = wire.client.tcp_connect(Instant::now(), dst).unwrap();
        let before_syn = admission();
        wire.pump()?;
        assert_eq!(
            wire.client.tcp_state(next),
            Some(TcpState::Established),
            "one permit, before SYN: {before_syn:?}"
        );
        assert_eq!(before_syn, (1, 0));
        let (_next_peer, _) = wire.driving(listener.accept()).await??;
        while wire.driver.attached_flow().is_none() {
            wire.pump()?;
            tokio::task::yield_now().await;
        }
        assert_ne!(wire.driver.attached_flow(), Some(original));
        assert_eq!(admission(), (0, 1));
        assert_eq!(drain.active_count(), 2);
        let active = tracker.snapshot();
        assert_eq!(active.len(), 2);
        assert_eq!(
            active.iter().all(|entry| entry.source == source),
            path == "reopen"
        );
        if path == "direct" {
            let now = Instant::now();
            let late = now + Duration::from_secs(55);
            wire.endpoints.receive_local_tun_on(
                &mut wire.driver,
                late_fin,
                honk_netstack::RxMeta::VERIFY,
                late,
            )?;
            let mut cx = Context::from_waker(std::task::Waker::noop());
            wire.driver.service(&mut cx, late);
            let ack = wire.driver.take_output(&mut cx).expect("late FIN ACK");
            assert_eq!(ack.flow_id(), Some(original));
            ack.release();
            wire.pump_at(now + Duration::from_secs(65), true)?;
            assert_eq!(time_wait(), 1, "late FIN renewed the original timer");
            wire.pump_at(late + Duration::from_secs(65), true)?;
        }
        assert_eq!(time_wait(), 0);
        assert!(futures::poll!(&mut closing).is_pending());
        let waiting = budget.used();
        held.release();
        assert_eq!(wire.driving(closing).await?, CloseOutcome::Closed);
        while drain.active_count() != 1 {
            tokio::task::yield_now().await;
        }
        assert!(waiting >= budget.used() + crate::control::TASK_BOOKKEEPING);
        assert_eq!(tracker.snapshot().len(), 1);
        assert_eq!(admission(), (0, 1), "old output cannot refund the new flow");
    } else {
        assert_eq!(admission(), (0, 1), "{path}: premature refund");
        held.release();
        drop(cancelled);
    }
    wire.endpoints.close();
    wire.driving(owner.run()).await??;
    assert_eq!(admission(), (1, 0));
    assert_eq!(drain.active_count(), 0);
    assert!(tracker.snapshot().is_empty());
    drop(wire);
    assert_eq!(budget.used(), 0);
    Ok(())
}
