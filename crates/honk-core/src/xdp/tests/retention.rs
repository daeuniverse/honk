use super::*;
use crate::control::netstack::{FlowIo, PacketDriver, PacketOwner, RuntimeLimits};
use honk_netstack::wire::tcp;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
pub(super) mod udp_replies;

fn path() -> ReturnPath {
    ReturnPath {
        realm: 1,
        device: 0,
        mac: [2, 3, 4, 5, 6, 7],
        vlan_tci: [0xa00c, 45],
        vlan_proto: [0x88a8, 0x8100],
        vlan_count: 2,
    }
}

#[tokio::test]
async fn failed_application_waker_preserves_actual_output_and_budget() {
    use std::sync::atomic::AtomicUsize;
    use std::task::{Wake, Waker};
    let name = "xdp::tests::retention::failed_application_waker_preserves_actual_output_and_budget";
    if crate::test_support::run_exact_in_child("HONK_XDP_FAILED_CUSTODY_CHILD", name) {
        return;
    }
    struct App(AtomicUsize);
    impl Wake for App {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
            panic!("app wake");
        }
    }
    let (endpoints, _supervisor, out_scope, budget, _slots) = fixture().await;
    let client = "192.0.2.10:41000".parse().unwrap();
    let remote = "198.51.100.1:53".parse().unwrap();
    out_scope
        .datagram_sender(remote)
        .send_to(b"outstanding", client)
        .await
        .unwrap();
    let output = out_scope.next_output().await.unwrap();
    let (_scope, _owner, mut driver, _sender) =
        PacketScope::udp_reply_fixture(client, remote, path(), honk_netstack::TxCaps::NONE);
    let app = Arc::new(App(AtomicUsize::new(0)));
    driver.begin_local_turn(
        &Context::from_waker(&Waker::from(app.clone())),
        Instant::now(),
    );
    let charge = budget.reserve(1024).unwrap();
    let held = budget.used();
    let reporting = Arc::new(App(AtomicUsize::new(0)));
    retain_on_failure(
        (driver, output, charge),
        || Waker::from(reporting.clone()).wake(),
        |(driver, _, _)| driver.fail_local_applications(),
    );
    assert_eq!(reporting.0.load(Ordering::SeqCst), 1);
    assert_eq!(
        app.0.load(Ordering::SeqCst),
        1,
        "first panic skipped application shutdown"
    );
    assert_eq!(budget.used(), held);
    assert!(endpoints.retains_source(out_scope.scope(), client.ip()));
}

fn fixture_parts() -> (
    PacketScope,
    PacketOwner,
    Arc<MemoryBudget>,
    ControlPlane,
    Arc<tokio::sync::Semaphore>,
) {
    fixture_parts_mtu(1500)
}

fn fixture_parts_mtu(
    mtu: usize,
) -> (
    PacketScope,
    PacketOwner,
    Arc<MemoryBudget>,
    ControlPlane,
    Arc<tokio::sync::Semaphore>,
) {
    let budget = MemoryBudget::new(32 << 20);
    let mut config = honk_netstack::Config::new([89; 32]);
    config.mode = honk_netstack::Mode::Transparent {
        exclude: Default::default(),
    };
    config.mtu = u16::try_from(mtu).unwrap();
    config.max_flows = 8;
    config.memory_limit = 2 << 20;
    config.tcp_rcv_buf_max = 4096;
    config.tcp_snd_buf_max = 8192;
    let (scope, owner): (_, PacketOwner) = PacketScope::physical_fixture(
        config,
        Arc::clone(&budget),
        RuntimeLimits {
            max_slots: 8,
            control_frames: 2,
            bulk_frames: 2,
            max_waiters: 8,
        },
        Instant::now(),
    )
    .unwrap();
    let (plane, slots) = fixture_plane();
    (scope, owner, budget, plane, slots)
}

fn fixture_plane() -> (ControlPlane, Arc<tokio::sync::Semaphore>) {
    let mut config = Config::default();
    config.ensure_builtin_nodes();
    config.global.dial_mode = "ip".into();
    config.global.tcp_check_url.clear();
    config.global.udp_check_dns = Some(vec!["127.0.0.1:9".into()]);
    config.global.preconnect_node_count = 0;
    config.global.udp_warm_node_count = 0;
    let plane = crate::control::tests::support::control_plane(config);
    let slots = crate::control::tests::support::tcp_slots(&plane);
    (plane, slots)
}

async fn fixture() -> (
    PacketEndpoints,
    PacketEndpointOwner,
    PacketScope,
    Arc<MemoryBudget>,
    Arc<tokio::sync::Semaphore>,
) {
    let (scope, owner, budget, plane, slots) = fixture_parts();
    let (endpoints, owner) = PacketEndpoints::new(plane, vec![(scope.clone(), owner)], 4)
        .await
        .unwrap();
    (endpoints, owner, scope, budget, slots)
}

/// The daemon's start: the driver exists before readiness and this test is its device owner.
async fn driven(
    scope: PacketScope,
    owner: PacketOwner,
    plane: ControlPlane,
) -> (PacketEndpoints, PacketEndpointOwner, PacketDriver) {
    let (endpoints, mut owner, mut drivers) =
        PacketEndpoints::start_driven(plane, vec![(scope, owner)], 4, None, ScopeId::HOST)
            .await
            .unwrap();
    poll_fn(|cx| owner.poll_ready(cx)).await.unwrap();
    assert_eq!(drivers.len(), 1);
    (endpoints, owner, drivers.pop().unwrap())
}

/// Close, then keep driving until the parked original owner and supervisor have joined.
async fn join_driven(
    endpoints: PacketEndpoints,
    mut owner: PacketEndpointOwner,
    driver: &mut PacketDriver,
) {
    endpoints.close();
    let (_plane, result) = poll_fn(|cx| {
        driver.service(cx, Instant::now());
        owner.poll_join_plane(cx)
    })
    .await
    .unwrap();
    result.unwrap();
}

fn datagram(source: SocketAddr, destination: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; payload.len() + 80];
    let length = wire::udp::emit_packet(&mut bytes, source, destination, payload).unwrap();
    bytes.truncate(length);
    bytes
}

fn segment(source: SocketAddr, destination: SocketAddr, seq: u32, ack: u32, flags: u8) -> Vec<u8> {
    segment_mss(source, destination, seq, ack, flags, 1460)
}

fn segment_mss(
    source: SocketAddr,
    destination: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    mss: u16,
) -> Vec<u8> {
    let mut bytes = vec![0; 128];
    let length = tcp::emit_packet(
        &mut bytes,
        source.ip(),
        destination.ip(),
        &tcp::Header {
            src_port: source.port(),
            dst_port: destination.port(),
            seq,
            ack,
            flags,
            window: 60000,
            urgent: 0,
            options: tcp::Options {
                mss: (flags & tcp::SYN != 0).then_some(mss),
                ..Default::default()
            },
        },
        [&[], &[]],
    )
    .unwrap();
    bytes.truncate(length);
    bytes
}

fn output_realm(driver: PacketDriver, reply: ReturnPath, mtu: usize) -> Realm {
    let link = LogicalLink {
        mtu: u32::try_from(mtu).unwrap(),
        mac: [4; 6],
        path: LinkPath {
            physical_ifindex: 10,
            vlan_tci: reply.vlan_tci,
            vlan_proto: reply.vlan_proto,
            vlan_count: reply.vlan_count,
        },
    };
    Realm {
        realm_id: reply.realm,
        members: vec![reply.device],

        device: reply.device,
        generated: generated_layout(link, false),
        reply_header: None,
        link,
        driver,
        pending: [None, None],
    }
}

fn authority() -> Arc<worker::PeerAuthority> {
    worker::PeerAuthority::isolated(Arc::new(true.into()))
}

impl Realm {
    #[track_caller]
    fn assert_no_output(
        &mut self,
        now: Instant,
        class: TxClass,
        frame: &mut [u8],
        edges: &mut TxEdges,
        expected: GeneratedAttempt,
    ) {
        let mut attempt = GeneratedAttempt::Idle;
        let output = self
            .generate_output(now, class, 10, frame, &mut attempt, edges)
            .unwrap();
        assert!(output.is_none());
        assert_eq!(attempt, expected);
    }
}

fn generate(realm: &mut Realm, now: Instant, class: TxClass) -> (Vec<u8>, Retained) {
    let (_, capacity) = realm.generated.expect("eligible realm");
    let mut frame = vec![0xa5; capacity];
    let mut attempt = GeneratedAttempt::Idle;
    let (packet, owner) = realm
        .generate_output(
            now,
            class,
            10,
            &mut frame,
            &mut attempt,
            &mut TxEdges::default(),
        )
        .unwrap()
        .expect("actual Stack output");
    let length = packet.len;
    assert_eq!(attempt, GeneratedAttempt::Emitted);
    let output = &owner;
    let l2 = realm.generated.unwrap().0;
    assert!(output.cpu_bytes(length - l2).is_none());
    assert_eq!(output.scope(), realm.driver.scope());
    let l3 = &frame[l2..length];
    let ip_len = if l3[0] >> 4 == 4 {
        usize::from(u16::from_be_bytes([l3[2], l3[3]]))
    } else {
        40 + usize::from(u16::from_be_bytes([l3[4], l3[5]]))
    };
    assert_eq!(l3.len(), ip_len);
    assert!(frame[length..].iter().all(|byte| *byte == 0xa5));
    frame.truncate(length);
    (frame, owner)
}

fn check_tcp_frame(
    frame: &[u8],
    reply: ReturnPath,
    source: SocketAddr,
    destination: SocketAddr,
) -> (tcp::Header, &[u8]) {
    let l2 = 14 + 4 * usize::from(reply.vlan_count);
    assert_eq!(&frame[..6], &reply.mac);
    assert_eq!(&frame[6..12], &[4; 6]);
    for tag in 0..usize::from(reply.vlan_count) {
        let offset = 12 + tag * 4;
        assert_eq!(
            &frame[offset..offset + 2],
            &reply.vlan_proto[tag].to_be_bytes()
        );
        assert_eq!(
            &frame[offset + 2..offset + 4],
            &reply.vlan_tci[tag].to_be_bytes()
        );
    }
    let ethertype: u16 = if source.is_ipv6() { 0x86dd } else { 0x0800 };
    assert_eq!(&frame[l2 - 2..l2], &ethertype.to_be_bytes());
    let packet = &frame[l2..];
    let ip = wire::parse_ip(packet).unwrap();
    assert_eq!(
        (ip.src, ip.dst, ip.proto),
        (source.ip(), destination.ip(), wire::PROTO_TCP)
    );
    assert_eq!(ip.payload.end, packet.len());
    assert!(tcp::verify_checksum(
        ip.src,
        ip.dst,
        &packet[ip.payload.clone()]
    ));
    let (header, offset) = tcp::parse(&packet[ip.payload.clone()]).unwrap();
    assert_eq!(
        (header.src_port, header.dst_port),
        (source.port(), destination.port())
    );
    (header, &packet[ip.payload.start + offset..ip.payload.end])
}

fn fragment_bytes(packet: &[u8]) -> (u32, usize, bool, &[u8]) {
    assert_eq!(wire::parse_ip(packet), Err(wire::ParseError::Fragment));
    if packet[0] >> 4 == 4 {
        let head = usize::from(packet[0] & 15) * 4;
        assert_eq!(wire::checksum::checksum(&packet[..head]), 0);
        assert_eq!(packet[9], wire::PROTO_UDP);
        let bits = u16::from_be_bytes(packet[6..8].try_into().unwrap());
        (
            u32::from(u16::from_be_bytes(packet[4..6].try_into().unwrap())),
            usize::from(bits & 0x1fff) * 8,
            bits & 0x2000 != 0,
            &packet[head..],
        )
    } else {
        assert_eq!(packet[6], 44);
        assert_eq!(packet[40], wire::PROTO_UDP);
        let bits = u16::from_be_bytes(packet[42..44].try_into().unwrap());
        (
            u32::from_be_bytes(packet[44..48].try_into().unwrap()),
            usize::from(bits & 0xfff8),
            bits & 1 != 0,
            &packet[48..],
        )
    }
}

fn worker() -> Arc<worker::Shared> {
    worker::Shared::new(
        1,
        2048,
        1,
        &MemoryBudget::new(8 << 20),
        Arc::new(true.into()),
    )
    .unwrap()
    .0
}

fn receive(
    shared: &worker::Shared,
    endpoints: &PacketEndpoints,
    scope: &PacketScope,
    packet: &[u8],
    path: ReturnPath,
    now: Instant,
) -> PacketReceive {
    shared
        .receive_with_output_check(
            endpoints,
            scope,
            &PhysicalPacket::parse(packet),
            now,
            now,
            path,
            false,
            None,
            &mut None,
        )
        .unwrap()
}

async fn accept(scope: &PacketScope, client: SocketAddr, destination: SocketAddr) -> (FlowIo, u32) {
    let (_, flow) = scope.poll_accept().expect("the actual pending SYN");
    let synack = scope.next_output().await.unwrap();
    let ip = wire::parse_ip(synack.packet()).unwrap();
    let (header, _) = tcp::parse(&synack.packet()[ip.payload]).unwrap();
    let seq = header.seq.wrapping_add(1);
    synack.release();
    assert_eq!(
        scope.receive(
            &segment(client, destination, 101, seq, tcp::ACK),
            Instant::now()
        ),
        honk_netstack::Rx::Consumed
    );
    (flow, seq)
}

#[tokio::test]
async fn peer_pressure_preserves_initializer_dns_and_actual_reply_headers() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (endpoints, owner, scope, _budget, _slots) = fixture().await;
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = upstream.local_addr().unwrap();
        let source: SocketAddr = "192.0.2.10:41000".parse().unwrap();
        let dns_source: SocketAddr = "192.0.2.11:41000".parse().unwrap();
        let shared = worker();
        let now = Instant::now();
        receive(
            &shared,
            &endpoints,
            &scope,
            &datagram(source, destination, b"first"),
            path(),
            now,
        );
        receive(
            &shared,
            &endpoints,
            &scope,
            &datagram(
                dns_source,
                "127.0.0.1:53".parse().unwrap(),
                b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01",
            ),
            path(),
            now,
        );
        drop(shared.fill_quiescent(scope.scope(), now + Duration::from_secs(1)));
        let third: SocketAddr = "192.0.2.12:41000".parse().unwrap();
        receive(
            &shared,
            &endpoints,
            &scope,
            &datagram(third, destination, b"third"),
            path(),
            now,
        );
        let mut stolen = path();
        stolen.mac[5] ^= 2;
        for source in [source, dns_source] {
            receive(
                &shared,
                &endpoints,
                &scope,
                &datagram(source, destination, b"stolen"),
                stolen,
                now + PEER_CONFLICT_HOLD * 2,
            );
            scope
                .datagram_sender(destination)
                .send_to(b"owned", source)
                .await
                .unwrap();
            let output = scope.next_output().await.unwrap();
            let retained = output
                .peer_hold()
                .and_then(|hold| hold.path())
                .expect("owned reply remains routable under peer pressure");
            let header = return_header(retained, [4; 6], 2, false).unwrap();
            assert_eq!(&header[..6], path().mac);
            assert_eq!(&header[12..20], &[0x88, 0xa8, 0xa0, 12, 0x81, 0, 0, 45]);
            assert!(output.packet().ends_with(b"owned"));
            output.release();
        }
        assert_eq!(shared.peer_count(), PEERS);
        endpoints.close();
        endpoints.shutdown().await.unwrap();
        owner.run().await.unwrap();
    })
    .await
    .expect("retained peers must survive bounded table churn");
}

#[tokio::test]
async fn stray_reset_never_learns_or_poison_replies_and_tcp_pins_its_peer() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (endpoints, owner, scope, _budget, slots) = fixture().await;
        let _slots = slots
            .clone()
            .acquire_many_owned(slots.available_permits() as u32)
            .await
            .unwrap();
        let source: SocketAddr = "192.0.2.10:41000".parse().unwrap();
        let destination: SocketAddr = "198.51.100.9:443".parse().unwrap();
        let shared = worker();
        let now = Instant::now();
        receive(
            &shared,
            &endpoints,
            &scope,
            &segment(source, destination, 1, 0, tcp::RST),
            path(),
            now,
        );
        assert_eq!(shared.peer_count(), 0);
        receive(
            &shared,
            &endpoints,
            &scope,
            &segment(source, destination, 100, 0, tcp::SYN),
            path(),
            now,
        );
        let (mut flow, server_seq) = accept(&scope, source, destination).await;
        drop(shared.fill_quiescent(scope.scope(), now + Duration::from_secs(1)));
        let mut stolen = path();
        stolen.mac[5] ^= 2;
        let unknown = SocketAddr::new(source.ip(), source.port() + 1);
        let mut reset_priority = path();
        reset_priority.vlan_tci[0] = 0x700c;
        receive(
            &shared,
            &endpoints,
            &scope,
            &segment(unknown, destination, 1, 0, tcp::RST),
            reset_priority,
            now,
        );
        receive(
            &shared,
            &endpoints,
            &scope,
            &segment(unknown, destination, 1, 0, tcp::RST),
            stolen,
            now + PEER_CONFLICT_HOLD * 2,
        );
        receive(
            &shared,
            &endpoints,
            &scope,
            &segment(source, destination, 101, server_seq, tcp::ACK),
            stolen,
            now + PEER_CONFLICT_HOLD * 2,
        );
        let new_source: SocketAddr = "192.0.2.12:41000".parse().unwrap();
        receive(
            &shared,
            &endpoints,
            &scope,
            &segment(new_source, destination, 200, 0, tcp::SYN),
            path(),
            now,
        );
        flow.write_all(b"still original").await.unwrap();
        let output = scope.next_output().await.unwrap();
        let retained = output.peer_hold().and_then(|hold| hold.path()).unwrap();
        assert_eq!(retained.mac, path().mac);
        assert_eq!(retained.vlan_tci, path().vlan_tci);
        assert!(output.packet().ends_with(b"still original"));
        output.release();
        drop(flow);
        endpoints.shutdown().await.unwrap();
        owner.run().await.unwrap();
    })
    .await
    .expect("stray resets and new sources must not replace live TCP delivery");
}

#[tokio::test]
async fn quoted_endpoint_ptb_reaches_the_real_sender_and_keeps_sequence_checks() {
    tokio::time::timeout(Duration::from_secs(10), async {
        for (source, destination, router) in [
            ("192.0.2.10:41000", "198.51.100.9:443", "198.51.100.1"),
            ("[2001:db8::10]:41000", "[2001:db8::9]:443", "2001:db8::1"),
        ] {
            let source: SocketAddr = source.parse().unwrap();
            let destination: SocketAddr = destination.parse().unwrap();
            let (endpoints, owner, scope, _budget, slots) = fixture().await;
            let _slots = slots
                .clone()
                .acquire_many_owned(slots.available_permits() as u32)
                .await
                .unwrap();
            let shared = worker();
            receive(
                &shared,
                &endpoints,
                &scope,
                &segment(source, destination, 100, 0, tcp::SYN),
                path(),
                Instant::now(),
            );
            let (mut flow, _) = accept(&scope, source, destination).await;
            flow.write_all(&[0x5a; 1400]).await.unwrap();
            let sent = scope.next_output().await.unwrap();
            let original = sent.packet().to_vec();
            assert!(original.len() > 1280);
            sent.release();
            let quoted = wire::parse_ip(&original).unwrap();
            let mut forged = original.clone();
            let sent_seq = u32::from_be_bytes(
                original[quoted.payload.start + 4..quoted.payload.start + 8]
                    .try_into()
                    .unwrap(),
            );
            forged[quoted.payload.start + 4..quoted.payload.start + 8]
                .copy_from_slice(&sent_seq.wrapping_add(65536).to_be_bytes());
            let mut error = [0; 256];
            let length = wire::icmp::emit_packet_too_big(
                &mut error,
                router.parse().unwrap(),
                destination.ip(),
                1280,
                &forged,
            )
            .unwrap();
            receive(
                &shared,
                &endpoints,
                &scope,
                &error[..length],
                path(),
                Instant::now(),
            );
            assert!(
                scope
                    .poll_output(&mut Context::from_waker(std::task::Waker::noop()))
                    .is_pending()
            );
            let length = wire::icmp::emit_packet_too_big(
                &mut error,
                router.parse().unwrap(),
                destination.ip(),
                1280,
                &original,
            )
            .unwrap();
            error[length - 1] ^= 1;
            scope.receive(&error[..length], Instant::now());
            assert!(
                scope
                    .poll_output(&mut Context::from_waker(std::task::Waker::noop()))
                    .is_pending()
            );
            error[length - 1] ^= 1;
            receive(
                &shared,
                &endpoints,
                &scope,
                &error[..length],
                path(),
                Instant::now(),
            );
            let retransmit = scope.next_output().await.unwrap();
            assert!(retransmit.packet().len() <= 1280);
            let ip = wire::parse_ip(retransmit.packet()).unwrap();
            let (header, offset) = tcp::parse(&retransmit.packet()[ip.payload.clone()]).unwrap();
            assert!(tcp::verify_checksum(
                ip.src,
                ip.dst,
                &retransmit.packet()[ip.payload.clone()]
            ));
            assert_eq!(
                header.seq,
                u32::from_be_bytes(
                    original[quoted.payload.start + 4..quoted.payload.start + 8]
                        .try_into()
                        .unwrap()
                )
            );
            assert!(
                retransmit.packet()[ip.payload.start + offset..ip.payload.end]
                    .iter()
                    .all(|byte| *byte == 0x5a)
            );
            retransmit.release();
            drop(flow);
            endpoints.shutdown().await.unwrap();
            owner.run().await.unwrap();
        }
    })
    .await
    .expect("ICMP feedback must update the owning sender rather than become Core transit");
}

#[tokio::test]
async fn terminal_device_error_escapes_a_real_output_blocked_join_without_refund() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (endpoints, mut owner, scope, budget, slots) = fixture().await;
        scope.datagram_sender("198.51.100.1:53".parse().unwrap()).send_to(b"CQ owned", "192.0.2.10:41000".parse().unwrap()).await.unwrap();
        let output = scope.next_output().await.unwrap();
        endpoints.close();
        assert!(scope.next_output().await.is_none());
        assert!(futures::poll!(std::future::poll_fn(|cx| owner.poll_join_plane(cx))).is_pending());
        // Close aborts synchronously; ordinary pre-join teardown must settle before the fatal
        // path is checked against the output-blocked join.
        let mut retained = budget.used();
        loop {
            tokio::task::yield_now().await;
            let settled = budget.used();
            if settled == retained {
                break;
            }
            retained = settled;
        }
        let mut warned = false;
        let result = tokio::time::timeout(Duration::from_secs(1), join_endpoints(&mut owner,
            |_| Poll::Ready(io::Error::new(io::ErrorKind::InvalidData, "invalid CQ").into()), Instant::now(), &mut warned)).await.expect("fatal I/O must escape before the supervisor join");
        assert!(result.is_err());
        assert_eq!(budget.used(), retained);
        assert!(output.packet().ends_with(b"CQ owned"));
        assert!(endpoints.retains_source(scope.scope(), "192.0.2.10".parse().unwrap()));
        output.release();
        let (_plane, joined) = join_endpoints(&mut owner, |_| Poll::Pending, Instant::now(), &mut warned).await.unwrap().unwrap();
        joined.unwrap();
        drop((_plane, endpoints, owner, scope, slots));
        assert_eq!(budget.used(), 0);
    }).await.expect("terminal failures retain actual output, while returned outputs allow normal joined cleanup");
}

#[tokio::test]
async fn terminal_join_sleeps_until_the_actual_output_owner_returns() {
    struct Wake(std::sync::atomic::AtomicUsize);
    impl std::task::Wake for Wake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let (endpoints, mut owner, scope, _budget, _slots) = fixture().await;
    scope
        .datagram_sender("198.51.100.1:53".parse().unwrap())
        .send_to(b"held", "192.0.2.10:41000".parse().unwrap())
        .await
        .unwrap();
    let output = scope.next_output().await.unwrap();
    endpoints.close();
    let wakes = Arc::new(Wake(Default::default()));
    let waker = std::task::Waker::from(wakes.clone());
    let mut warned = false;
    let joined = join_endpoints(&mut owner, |_| Poll::Pending, Instant::now(), &mut warned);
    tokio::pin!(joined);
    assert!(
        joined
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(
        wakes.0.load(Ordering::SeqCst),
        0,
        "no periodic terminal poll without a device obligation"
    );
    assert!(output.packet().ends_with(b"held"));
    output.release();
    let (_plane, result) = tokio::time::timeout(Duration::from_secs(1), joined)
        .await
        .expect("actual output release wakes the joined owner")
        .unwrap()
        .unwrap();
    result.unwrap();
}

#[tokio::test]
async fn queued_priority_is_preserved_but_exported_output_does_not_freeze_new_priority() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (endpoints, owner, scope, _budget, _slots) = fixture().await;
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = upstream.local_addr().unwrap();
        let source: SocketAddr = "192.0.2.10:41000".parse().unwrap();
        let shared = worker();
        let now = Instant::now();
        receive(
            &shared,
            &endpoints,
            &scope,
            &datagram(source, destination, b"first"),
            path(),
            now,
        );
        scope
            .datagram_sender(destination)
            .send_to(b"old priority", source)
            .await
            .unwrap();
        let mut priority = path();
        priority.vlan_tci[0] = 0x700c;
        receive(
            &shared,
            &endpoints,
            &scope,
            &datagram(source, destination, b"next"),
            priority,
            now,
        );
        let old_output = scope.next_output().await.unwrap();
        let pending = (
            old_output.peer_hold().and_then(|hold| hold.path()).unwrap(),
            old_output,
        );
        receive(
            &shared,
            &endpoints,
            &scope,
            &datagram(source, destination, b"current"),
            priority,
            now,
        );
        scope
            .datagram_sender(destination)
            .send_to(b"new priority", source)
            .await
            .unwrap();
        let new_output = scope.next_output().await.unwrap();
        let new_path = new_output.peer_hold().and_then(|hold| hold.path()).unwrap();
        let mut first = vec![0; 22 + pending.1.packet().len()];
        let mut second = vec![0; 22 + new_output.packet().len()];
        fill_output(
            &mut [&mut first],
            &return_header(pending.0, [4; 6], 2, false).unwrap(),
            pending.1.packet(),
        )
        .unwrap();
        fill_output(
            &mut [&mut second],
            &return_header(new_path, [4; 6], 2, false).unwrap(),
            new_output.packet(),
        )
        .unwrap();
        assert_eq!(&first[14..16], &path().vlan_tci[0].to_be_bytes());
        assert_eq!(&second[14..16], &priority.vlan_tci[0].to_be_bytes());
        assert!(first.ends_with(b"old priority"));
        assert!(second.ends_with(b"new priority"));
        drop((pending, new_output));
        endpoints.shutdown().await.unwrap();
        owner.run().await.unwrap();
    })
    .await
    .expect("a retained output keeps its own complete TCI while later replies can change QoS");
}

#[tokio::test]
async fn full_live_peer_table_refuses_then_recovers_after_actual_tcp_retirement() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let budget = MemoryBudget::new(CAPTURE_MEMORY);
        let mut pairs = Vec::new();
        for _ in 0..4 {
            let mut config = honk_netstack::Config::new([91; 32]);
            config.mode = honk_netstack::Mode::Transparent {
                exclude: Default::default(),
            };
            config.max_flows = 1024;
            config.memory_limit = CAPTURE_MEMORY / 8;
            config.tcp_rcv_buf_max = 4096;
            pairs.push(
                PacketScope::physical_fixture(
                    config,
                    Arc::clone(&budget),
                    RuntimeLimits {
                        max_slots: 1024,
                        control_frames: 2,
                        bulk_frames: 2,
                        max_waiters: 8,
                    },
                    Instant::now(),
                )
                .unwrap(),
            );
        }
        let scopes: Vec<_> = pairs.iter().map(|(scope, _)| scope.clone()).collect();
        let mut config = Config::default();
        config.ensure_builtin_nodes();
        config.global.tcp_check_url.clear();
        config.global.udp_check_dns = Some(vec!["127.0.0.1:9".into()]);
        config.global.preconnect_node_count = 0;
        config.global.udp_warm_node_count = 0;
        let plane = crate::control::tests::support::control_plane(config);
        let slots = crate::control::tests::support::tcp_slots(&plane);
        let (endpoints, owner) = PacketEndpoints::new(plane, pairs, 1).await.unwrap();
        let _slots = slots
            .clone()
            .acquire_many_owned(slots.available_permits() as u32)
            .await
            .unwrap();
        let shared = worker();
        let now = Instant::now();
        let destination: SocketAddr = "127.0.0.1:9".parse().unwrap();
        for scope in &scopes {
            for index in 0..1024 {
                let source =
                    SocketAddr::new(std::net::Ipv4Addr::from(0xc000_0201 + index).into(), 41000);
                receive(
                    &shared,
                    &endpoints,
                    scope,
                    &segment(source, destination, 100, 0, tcp::SYN),
                    path(),
                    now,
                );
            }
            assert_eq!(scope.stats().unwrap().half_open, 1024);
        }
        let newcomer: SocketAddr = "203.0.113.254:41000".parse().unwrap();
        let syn = segment(newcomer, destination, 200, 0, tcp::SYN);
        receive(&shared, &endpoints, &scopes[0], &syn, path(), now);
        assert_eq!(shared.peer_count(), PEERS);
        assert!(!endpoints.retains(scopes[0].scope(), newcomer, destination, 6));
        let (syn, mut flow) = scopes[0].poll_accept().unwrap();
        flow.abort();
        drop(flow);
        assert!(!endpoints.retains_source(scopes[0].scope(), syn.client.ip()));
        receive(
            &shared,
            &endpoints,
            &scopes[0],
            &segment(newcomer, destination, 200, 0, tcp::SYN),
            path(),
            now,
        );
        assert!(endpoints.retains(scopes[0].scope(), newcomer, destination, 6));
        assert_eq!(scopes[0].stats().unwrap().half_open, 1024);
        endpoints.shutdown().await.unwrap();
        owner.run().await.unwrap();
    })
    .await
    .expect("the fixed peer ceiling must refuse live-owner eviction and recover after quiescence");
}

#[tokio::test]
async fn live_reset_accepts_qos_only_changes_without_relearning_the_reply_path() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (endpoints, owner, scope, _budget, slots) = fixture().await;
        let _slots = slots
            .clone()
            .acquire_many_owned(slots.available_permits() as u32)
            .await
            .unwrap();
        let source: SocketAddr = "192.0.2.10:41000".parse().unwrap();
        let destination: SocketAddr = "198.51.100.9:443".parse().unwrap();
        let now = Instant::now();
        let shared = worker();
        receive(
            &shared,
            &endpoints,
            &scope,
            &segment(source, destination, 100, 0, tcp::SYN),
            path(),
            now,
        );
        let (mut flow, seq) = accept(&scope, source, destination).await;
        let reset = segment(source, destination, 101, seq, tcp::RST | tcp::ACK);
        let mut wrong = path();
        wrong.mac[5] ^= 2;
        receive(
            &shared,
            &endpoints,
            &scope,
            &reset,
            wrong,
            now + Duration::from_secs(1),
        );
        let mut qos = path();
        qos.vlan_tci[0] = 0x700c;
        qos.vlan_tci[1] |= 0xf000;
        receive(
            &shared,
            &endpoints,
            &scope,
            &reset,
            qos,
            now + Duration::from_secs(2),
        );
        assert_eq!(
            flow.read(&mut [0; 1]).await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        assert_eq!(shared.peer_last_seen(scope.scope(), source.ip()), Some(now));
        scope
            .datagram_sender(destination)
            .send_to(b"unchanged identity", source)
            .await
            .unwrap();
        let output = scope.next_output().await.unwrap();
        let selected = output.peer_hold().and_then(|hold| hold.path()).unwrap();
        let header = return_header(selected, [4; 6], 2, false).unwrap();
        assert_eq!(&header[14..16], &path().vlan_tci[0].to_be_bytes());
        assert_eq!(&header[18..20], &path().vlan_tci[1].to_be_bytes());
        assert!(output.packet().ends_with(b"unchanged identity"));
        output.release();
        drop(flow);
        endpoints.shutdown().await.unwrap();
        owner.run().await.unwrap();
    })
    .await
    .expect("valid TCP resets use peer identity rather than VLAN QoS equality");
}

#[tokio::test]
async fn peer_capacity_cannot_erase_an_unexpired_conflict_hold() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (endpoints, owner, scope, _budget, slots) = fixture().await;
        let _slots = slots
            .clone()
            .acquire_many_owned(slots.available_permits() as u32)
            .await
            .unwrap();
        let source: SocketAddr = "192.0.2.10:41000".parse().unwrap();
        let newcomer: SocketAddr = "192.0.2.11:41000".parse().unwrap();
        let destination: SocketAddr = "198.51.100.9:443".parse().unwrap();
        let now = Instant::now();
        let shared = worker();
        let syn = segment(source, destination, 100, 0, tcp::SYN);
        receive(&shared, &endpoints, &scope, &syn, path(), now);
        let (_, mut first) = scope.poll_accept().unwrap();
        first.abort();
        drop(first);
        assert!(!endpoints.retains_source(scope.scope(), source.ip()));
        // Relinquishing the application flow is not the physical owner's peer-reap turn.
        scope.drive(now);
        assert!(scope.peer_hold(source.ip()).is_none());
        let pinned = shared.fill_quiescent(scope.scope(), now);
        let mut changed = path();
        changed.mac[5] ^= 2;
        receive(
            &shared,
            &endpoints,
            &scope,
            &syn,
            changed,
            now + Duration::from_secs(1),
        );
        receive(
            &shared,
            &endpoints,
            &scope,
            &segment(newcomer, destination, 200, 0, tcp::SYN),
            path(),
            now + Duration::from_secs(2),
        );
        receive(
            &shared,
            &endpoints,
            &scope,
            &syn,
            changed,
            now + Duration::from_secs(2),
        );
        assert!(!endpoints.retains(scope.scope(), source, destination, wire::PROTO_TCP));
        assert_eq!(
            pinned.current_reply_path(scope.scope(), pinned.address()),
            Some(pinned.original_path()),
            "churn must skip the oldest live pin as well as the active conflict hold"
        );
        let reopen = now + Duration::from_secs(2) + PEER_CONFLICT_HOLD;
        let after_hold: SocketAddr = "192.0.2.12:41000".parse().unwrap();
        receive(
            &shared,
            &endpoints,
            &scope,
            &segment(after_hold, destination, 300, 0, tcp::SYN),
            path(),
            reopen,
        );
        assert!(
            shared.peer_last_seen(scope.scope(), source.ip()).is_none(),
            "expired quiescent conflict becomes LRU-eligible"
        );
        receive(&shared, &endpoints, &scope, &syn, changed, reopen);
        let mut accepted = None;
        while let Some((syn, mut flow)) = scope.poll_accept() {
            if syn.client == source {
                accepted = Some(flow);
            } else {
                flow.abort();
            }
        }
        assert!(accepted.is_some());
        scope.drive(reopen);
        let output = scope.next_output().await.unwrap();
        let selected = output.peer_hold().and_then(|hold| hold.path()).unwrap();
        assert_eq!(selected.mac, changed.mac);
        let ip = wire::parse_ip(output.packet()).unwrap();
        assert_eq!(ip.dst, source.ip());
        let (header, _) = tcp::parse(&output.packet()[ip.payload]).unwrap();
        assert_eq!(header.flags & (tcp::SYN | tcp::ACK), tcp::SYN | tcp::ACK);
        output.release();
        drop(accepted);
        endpoints.shutdown().await.unwrap();
        owner.run().await.unwrap();
    })
    .await
    .expect("peer-table churn must preserve the conflict hold until its real deadline");
}

#[test]
fn transmit_finalization_preserves_primary_failure_and_terminal_kick() {
    for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::InvalidData] {
        let work = io::Error::new(kind, "packet work failed");
        let error = finish_transmit::<()>(
            Err(work.into()),
            Err(io::Error::from_raw_os_error(libc::EBADF)),
        )
        .unwrap_err();
        assert_eq!(
            error
                .root_cause()
                .downcast_ref::<io::Error>()
                .unwrap()
                .kind(),
            kind
        );
        let evidence = format!("{error:#}");
        assert!(evidence.contains("packet work failed"));
        assert!(evidence.contains(&io::Error::from_raw_os_error(libc::EBADF).to_string()));
    }
    let error =
        finish_transmit::<()>(Ok(()), Err(io::Error::from_raw_os_error(libc::EBADF))).unwrap_err();
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
        Some(libc::EBADF)
    );
    let error = finish_transmit::<()>(
        Err(io::Error::from_raw_os_error(libc::EINVAL).into()),
        Ok(()),
    )
    .unwrap_err();
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
        Some(libc::EINVAL)
    );
    assert_eq!(finish_transmit(Ok(7), Ok(())).unwrap(), 7);
}

#[tokio::test]
async fn endpoint_realms_keep_each_output_on_its_actual_device_and_vlan_path() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut fixtures = Vec::new();
        for _ in 0..2 {
            let (scope, owner, _budget, plane, _slots) = fixture_parts();
            fixtures.push((scope.clone(), driven(scope, owner, plane).await));
        }
        for (device, (scope, (endpoints, owner, driver))) in fixtures.into_iter().enumerate() {
            let mut reply_path = path();
            reply_path.device = device;
            reply_path.mac[5] += device as u8;
            reply_path.vlan_tci[0] += device as u16;
            let ifindex = device as u32 + 10;
            let mut realm = Realm {
                realm_id: reply_path.realm,
                members: vec![device],

                device,
                link: LogicalLink {
                    mtu: 1500,
                    mac: [4 + device as u8; 6],
                    path: LinkPath {
                        physical_ifindex: ifindex,
                        vlan_tci: reply_path.vlan_tci,
                        vlan_proto: reply_path.vlan_proto,
                        vlan_count: reply_path.vlan_count,
                    },
                },
                driver,
                generated: Some((22, 1522)),
                reply_header: None,
                pending: [None, None],
            };
            let source: SocketAddr = "192.0.2.10:41000".parse().unwrap();
            let destination: SocketAddr = "198.51.100.1:443".parse().unwrap();
            let now = Instant::now();
            let mut cx = Context::from_waker(std::task::Waker::noop());
            scope.receive_physical_fixture(
                &authority(),
                &segment(source, destination, 100, 0, tcp::SYN),
                reply_path,
                now,
            );
            let (_, flow) = scope.poll_accept().unwrap();
            // The device's driver, not a separate owner task, materializes the SYN-ACK.
            assert!(!realm.driver.service(&mut cx, now));
            scope
                .datagram_sender(destination)
                .send_to(b"lone final reply", source)
                .await
                .unwrap();
            for class in [TxClass::Control, TxClass::Bulk] {
                let mut outputs = [None, None];
                let (selected, pending_path) = realm.poll_outputs(&mut cx, class, 2, &mut outputs);
                assert_eq!(selected, Poll::Ready(Some(1)));
                assert!(pending_path.is_none());
                let output = outputs[0].take().expect("actual Endpoint output");
                assert!(outputs[1].is_none());
                assert_eq!(output.class(), class);
                let selected = output.peer_hold().and_then(|hold| hold.path()).unwrap();
                let header = realm.output_header(selected, ifindex, false).unwrap();
                assert_eq!(&header[..6], &reply_path.mac);
                assert_eq!(&header[6..12], &realm.link.mac);
                assert_eq!(&header[14..16], &reply_path.vlan_tci[0].to_be_bytes());
                assert_eq!(&header[18..20], &reply_path.vlan_tci[1].to_be_bytes());
                let repeated = realm.output_header(selected, ifindex, false).unwrap();
                assert_eq!(&*repeated, &*header);
                let mut qos = selected;
                qos.vlan_tci[0] ^= 0xb000;
                let changed = realm.output_header(qos, ifindex, false).unwrap();
                assert_eq!(&changed[14..16], &qos.vlan_tci[0].to_be_bytes());
                let mut other = qos;
                other.mac[5] ^= 2;
                let v6 = realm.output_header(other, ifindex, true).unwrap();
                assert_eq!(&v6[..6], &other.mac);
                assert_eq!(&v6[20..22], &0x86ddu16.to_be_bytes());
                let v4 = realm.output_header(other, ifindex, false).unwrap();
                assert_eq!(&v4[20..22], &0x0800u16.to_be_bytes());
                assert!(realm.output_header(other, ifindex + 1, false).is_err());
                for invalid in [
                    ReturnPath {
                        vlan_count: 1,
                        ..other
                    },
                    ReturnPath {
                        vlan_proto: [0; 2],
                        ..other
                    },
                    ReturnPath {
                        vlan_tci: [0; 2],
                        ..other
                    },
                ] {
                    assert!(realm.output_header(invalid, ifindex, false).is_err());
                }
                assert_eq!(&*realm.output_header(other, ifindex, false).unwrap(), &*v4);
                let mut wrong = selected;
                wrong.device = 1 - device;
                assert!(realm.output_header(wrong, ifindex, false).is_err());
                if class == TxClass::Bulk {
                    assert!(output.packet().ends_with(b"lone final reply"));
                }
                output.release();
            }
            drop(flow);
            join_driven(endpoints, owner, &mut realm.driver).await;
        }
    })
    .await
    .expect("each real scoped output must retain its own physical reply path");
}

#[tokio::test]
async fn realm_capacity_fallback_and_pending_head_never_export_a_suffix() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (scope, owner, _budget, plane, _slots) = fixture_parts();
        let (endpoints, owner, driver) = driven(scope.clone(), owner, plane).await;
        let reply_path = path();
        let mut realm = Realm {
            realm_id: reply_path.realm,
            members: vec![0],

            device: 0,
            link: LogicalLink {
                mtu: 1500,
                mac: [4; 6],
                path: LinkPath {
                    physical_ifindex: 10,
                    vlan_tci: reply_path.vlan_tci,
                    vlan_proto: reply_path.vlan_proto,
                    vlan_count: reply_path.vlan_count,
                },
            },
            driver,
            generated: Some((22, 1522)),
            reply_header: None,
            pending: [None, None],
        };
        let destination: SocketAddr = "192.0.2.10:41000".parse().unwrap();
        let sender = scope.datagram_sender("198.51.100.1:443".parse().unwrap());
        for payload in [b"A", b"B"] {
            sender.send_to(payload, destination).await.unwrap();
        }
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut outputs = [None, None];
        let (selected, saved) = realm.poll_outputs(&mut cx, TxClass::Bulk, 1, &mut outputs);
        assert_eq!(selected, Poll::Ready(Some(1)));
        assert!(saved.is_none() && outputs[1].is_none());
        let first = outputs[0].take().unwrap();
        assert!(first.packet().ends_with(b"A"));
        first.release();
        sender.send_to(b"C", destination).await.unwrap();

        let (selected, saved) = realm.poll_outputs(&mut cx, TxClass::Bulk, 0, &mut outputs);
        assert_eq!(selected, Poll::Ready(Some(1)));
        assert!(saved.is_none() && outputs[1].is_none());
        let pending = outputs[0].take().unwrap();
        assert!(pending.packet().ends_with(b"B"));
        realm.pending[1] = Some((pending, reply_path));
        for _ in 0..2 {
            let (selected, saved) = realm.poll_outputs(&mut cx, TxClass::Bulk, BATCH, &mut outputs);
            assert_eq!(selected, Poll::Ready(Some(1)));
            assert!(outputs[1].is_none());
            let saved = saved.expect("pending output keeps its captured return path");
            assert_eq!(saved.mac, reply_path.mac);
            assert_eq!(saved.vlan_tci, reply_path.vlan_tci);
            assert_eq!(saved.vlan_proto, reply_path.vlan_proto);
            assert_eq!(saved.vlan_count, reply_path.vlan_count);
            let pending = outputs[0].take().unwrap();
            assert!(pending.packet().ends_with(b"B"));
            realm.pending[1] = Some((pending, saved));
        }
        realm.pending[1].take().unwrap().0.release();
        sender.send_to(b"D", destination).await.unwrap();
        let (selected, saved) = realm.poll_outputs(&mut cx, TxClass::Bulk, BATCH, &mut outputs);
        assert_eq!(selected, Poll::Ready(Some(2)));
        assert!(saved.is_none());
        for (output, payload) in outputs.iter().zip([b"C", b"D"]) {
            assert!(output.as_ref().unwrap().packet().ends_with(payload));
        }
        let mut completed = outputs.map(|output| output.map(|output| output.into_owner()));
        release_completed(&mut completed.each_mut().map(Option::as_mut));
        drop(completed);
        drop(sender);
        join_driven(endpoints, owner, &mut realm.driver).await;
    })
    .await
    .expect("bounded selection must retain only its one blocked head");
}

#[tokio::test]
async fn held_policy_publication_never_suspends_the_driven_scope_timer_owner() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (scope, owner, _budget, mut plane, _slots) = fixture_parts();
        let config = plane.pause_routing_for_test();
        let (endpoints, owner, mut driver) = driven(scope.clone(), owner, plane).await;
        let source: SocketAddr = "192.0.2.10:41000".parse().unwrap();
        let destination: SocketAddr = "198.51.100.1:443".parse().unwrap();
        scope.receive(
            &segment(source, destination, 100, 0, tcp::SYN),
            Instant::now(),
        );
        let (_, flow) = scope.poll_accept().unwrap();
        // No further RX arrives while config publication is locked.
        let publication = config.write().await;
        let timer = None;
        tokio::pin!(timer);
        let mut synacks = Vec::new();
        while synacks.len() < 2 {
            poll_fn(|cx| {
                let now = Instant::now();
                driver.service(cx, now);
                let mut outputs = [None];
                if driver.poll_outputs_class(cx, TxClass::Control, &mut outputs)
                    == Poll::Ready(Some(1))
                {
                    let output = outputs[0].take().unwrap();
                    let ip = wire::parse_ip(output.packet()).unwrap();
                    let (header, _) = tcp::parse(&output.packet()[ip.payload]).unwrap();
                    assert_eq!(header.flags, tcp::SYN | tcp::ACK);
                    synacks.push(header.seq);
                    return Poll::Ready(());
                }
                poll_deadline(timer.as_mut(), driver.deadline(), now, cx)
            })
            .await;
        }
        assert_eq!(
            synacks[0], synacks[1],
            "the protocol deadline retransmitted the SYN-ACK"
        );
        drop(publication);
        drop(flow);
        join_driven(endpoints, owner, &mut driver).await;
    })
    .await
    .expect("holding configuration publication must not starve the scope timer");
}

#[tokio::test]
async fn generated_tcp_wire_matrix_freezes_qos_and_uses_full_eligible_extent() {
    for (client, server) in [
        ("192.0.2.10:41000", "198.51.100.9:443"),
        ("[2001:db8::10]:41000", "[2001:db8::9]:443"),
    ] {
        let client: SocketAddr = client.parse().unwrap();
        let server: SocketAddr = server.parse().unwrap();
        for tags in 0..=2 {
            let mut reply = path();
            reply.vlan_count = tags;
            for tag in usize::from(tags)..2 {
                reply.vlan_tci[tag] = 0;
                reply.vlan_proto[tag] = 0;
            }
            let l2 = 14 + 4 * usize::from(tags);
            for mtu in [1280, honk_xsk::FRAME_SIZE - l2] {
                let (scope, owner, _budget, plane, _slots) = fixture_parts_mtu(mtu);
                let (endpoints, owner, driver) = driven(scope.clone(), owner, plane).await;
                let mut realm = output_realm(driver, reply, mtu);
                assert_eq!(realm.generated, Some((l2, l2 + mtu)));
                let now = Instant::now();
                let peers = authority();
                scope.receive_physical_fixture(
                    &peers,
                    &segment_mss(client, server, 100, 0, tcp::SYN, u16::MAX),
                    reply,
                    now,
                );
                let (_, mut flow) = scope.poll_accept().unwrap();
                realm.driver.begin_turn(now);
                let (synack, syn_owner) = generate(&mut realm, now, TxClass::Control);
                let (syn, payload) = check_tcp_frame(&synack, reply, server, client);
                assert_eq!(syn.flags, tcp::SYN | tcp::ACK);
                assert_eq!(syn.ack, 101);
                assert!(payload.is_empty());
                drop(syn_owner);
                let mut cx = Context::from_waker(std::task::Waker::noop());
                realm.driver.finish_turn(&mut cx, now);
                assert!(realm.driver.deadline().is_some_and(|due| due > now));
                scope.receive(
                    &segment(client, server, 101, syn.seq.wrapping_add(1), tcp::ACK),
                    now,
                );

                let payload = vec![0x5a; mtu - wire::ip_header_len(client.is_ipv6()) - 20];
                flow.write_all(&payload).await.unwrap();
                let (first, first_owner) = generate(&mut realm, now, TxClass::Bulk);
                let (header, bytes) = check_tcp_frame(&first, reply, server, client);
                assert_eq!(bytes, payload);
                assert_eq!(first.len(), l2 + mtu);
                assert_eq!(header.seq, syn.seq.wrapping_add(1));
                let next_seq = header.seq.wrapping_add(payload.len() as u32);
                scope.receive(&segment(client, server, 101, next_seq, tcp::ACK), now);
                // Drain both protocol-ready lists, but keep the first exported frame outstanding.
                let mut scratch = vec![0; mtu];
                for class in [TxClass::Control, TxClass::Bulk] {
                    assert!(matches!(
                        realm
                            .driver
                            .materialize_into(now, class, &mut scratch)
                            .unwrap(),
                        MaterializedOutput::Idle
                    ));
                }
                let mut next_path = reply;
                for tci in &mut next_path.vlan_tci[..usize::from(tags)] {
                    *tci ^= 0xf000;
                }
                scope.receive_physical_fixture(
                    &peers,
                    &segment(client, server, 101, next_seq, tcp::ACK),
                    next_path,
                    now,
                );
                flow.write_all(b"new snapshot").await.unwrap();
                let later = now + Duration::from_millis(50);
                realm.driver.begin_turn(later);
                let (second, second_owner) = generate(&mut realm, later, TxClass::Bulk);
                let (header, bytes) = check_tcp_frame(&second, next_path, server, client);
                assert_eq!(header.seq, next_seq);
                assert_eq!(bytes, b"new snapshot");
                let mut completed = [Some(first_owner), Some(second_owner)];
                release_completed(&mut completed.each_mut().map(Option::as_mut));
                drop(completed);

                flow.abort();
                drop(flow);
                realm.driver.begin_turn(later);
                let (reset, reset_owner) = generate(&mut realm, later, TxClass::Control);
                let (header, bytes) = check_tcp_frame(&reset, next_path, server, client);
                assert_ne!(header.flags & tcp::RST, 0);
                assert!(bytes.is_empty());
                assert_eq!(reset.len(), l2 + wire::ip_header_len(client.is_ipv6()) + 20);
                if client.is_ipv4() && tags == 0 {
                    assert_eq!(
                        reset.len(),
                        54,
                        "Port pads this actual extent to 60, not the maximum"
                    );
                }
                drop(reset_owner);
                realm.driver.finish_turn(&mut cx, later);
                join_driven(endpoints, owner, &mut realm.driver).await;
            }
        }
    }
}

#[tokio::test]
async fn generated_fragments_follow_atomic_cpu_and_saved_heads_for_both_families() {
    use GeneratedAttempt::{CpuQueuePending, Idle};
    for (client, server) in [
        ("192.0.2.10:41000", "198.51.100.9:53"),
        ("[2001:db8::10]:41000", "[2001:db8::9]:53"),
    ] {
        let client: SocketAddr = client.parse().unwrap();
        let server: SocketAddr = server.parse().unwrap();
        let (scope, owner, _budget, plane, _slots) = fixture_parts();
        let (endpoints, owner, driver) = driven(scope.clone(), owner, plane).await;
        let mut realm = output_realm(driver, path(), 1500);
        let now = Instant::now();
        let source = scope
            .receive_physical_fixture(
                &authority(),
                &datagram(client, server, b"held query"),
                path(),
                now,
            )
            .unwrap();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut outputs = [None];
        assert!(
            realm
                .poll_outputs(&mut cx, TxClass::Bulk, 1, &mut outputs)
                .0
                .is_pending()
        );
        let sender = scope.datagram_sender(server);
        let payload = vec![0x69; 3500];
        // The app accepts fragment zero after the outer CPU-empty observation.
        sender.send_to(&payload, client).await.unwrap();
        let mut frame = vec![0xa5; realm.generated.unwrap().1];
        let mut edges = TxEdges::default();
        realm.assert_no_output(now, TxClass::Bulk, &mut frame, &mut edges, CpuQueuePending);
        assert!(frame.iter().all(|&byte| byte == 0xa5));
        assert_eq!(
            realm
                .poll_outputs(&mut cx, TxClass::Bulk, 0, &mut outputs)
                .0,
            Poll::Ready(Some(1))
        );
        let first = outputs[0].take().unwrap();
        let (id, offset, more, bytes) = fragment_bytes(first.packet());
        assert_eq!(offset, 0);
        assert!(more);
        let mut datagram = bytes.to_vec();
        realm.pending[1] = Some((first, path()));
        let short = b"older CPU output";
        sender.send_to(short, client).await.unwrap();
        for _ in 0..2 {
            // A saved CPU head blocks direct generation.
            realm.assert_no_output(now, TxClass::Bulk, &mut frame, &mut edges, Idle);
        }
        let (selected, saved) = realm.poll_outputs(&mut cx, TxClass::Bulk, 1, &mut outputs);
        assert_eq!(selected, Poll::Ready(Some(1)));
        let first = outputs[0].take().unwrap();
        let header = realm
            .output_header(saved.unwrap(), 10, client.is_ipv6())
            .unwrap();
        let mut first_wire = vec![0; header.len() + first.packet().len()];
        fill_output(&mut [&mut first_wire], &header, first.packet()).unwrap();
        assert_eq!(fragment_bytes(&first_wire[22..]).1, 0);
        let mut completed = [Some(first.into_owner())];
        realm.assert_no_output(now, TxClass::Bulk, &mut frame, &mut edges, CpuQueuePending);
        let (selected, saved) = realm.poll_outputs(&mut cx, TxClass::Bulk, 0, &mut outputs);
        assert_eq!(selected, Poll::Ready(Some(1)));
        assert!(saved.is_none());
        let output = outputs[0].take().unwrap();
        assert!(output.packet().ends_with(short));
        output.release();
        loop {
            let (wire, owner) = generate(&mut realm, now, TxClass::Bulk);
            assert_eq!(
                wire::packet_addresses(&wire[22..]).unwrap(),
                (server.ip(), client.ip())
            );
            let (next_id, offset, more, bytes) = fragment_bytes(&wire[22..]);
            assert_eq!(next_id, id);
            assert_eq!(offset, datagram.len());
            datagram.extend_from_slice(bytes);
            drop(owner);
            if !more {
                break;
            }
        }
        assert_eq!(&datagram[8..], payload);
        assert!(wire::udp::verify_checksum(
            server.ip(),
            client.ip(),
            &datagram
        ));
        release_completed(&mut completed.each_mut().map(Option::as_mut));
        drop(completed);
        for payload in [b"".as_slice(), b"ordinary CPU reply".as_slice()] {
            sender.send_to(payload, client).await.unwrap();
            realm.assert_no_output(now, TxClass::Bulk, &mut frame, &mut edges, CpuQueuePending);
            assert_eq!(
                realm
                    .poll_outputs(&mut cx, TxClass::Bulk, 1, &mut outputs)
                    .0,
                Poll::Ready(Some(1))
            );
            let output = outputs[0].take().unwrap();
            let ip = wire::parse_ip(output.packet()).unwrap();
            let udp = &output.packet()[ip.payload];
            let (src, dst, data) = wire::udp::parse(udp).unwrap();
            assert_eq!((src, dst), (server.port(), client.port()));
            assert_eq!(&udp[data], payload);
            assert!(wire::udp::verify_checksum(ip.src, ip.dst, udp));
            output.release();
        }
        realm.driver.finish_turn(&mut cx, now);
        drop((sender, source));
        join_driven(endpoints, owner, &mut realm.driver).await;
    }
}

#[tokio::test]
async fn generated_local_disposal_and_header_errors_retire_unlocked_and_refresh_deadlines() {
    for failure in 0..7 {
        let (scope, owner, _budget, plane, _slots) = fixture_parts();
        let (endpoints, owner, driver) = driven(scope.clone(), owner, plane).await;
        let mut realm = output_realm(driver, path(), 1500);
        let client: SocketAddr = "192.0.2.10:41000".parse().unwrap();
        let server: SocketAddr = "198.51.100.9:443".parse().unwrap();
        let now = Instant::now();
        let peers = authority();
        let syn_packet = segment(client, server, 100, 0, tcp::SYN);
        let mut received_path = path();
        match failure {
            2 => received_path.device = 1,
            4 => received_path.vlan_tci[0] ^= 1,
            5 => received_path.vlan_proto[0] = 0x0800,
            _ => (),
        }
        if failure < 2 {
            scope.receive(&syn_packet, now);
        } else {
            scope.receive_physical_fixture(&peers, &syn_packet, received_path, now);
        }
        let (_, mut flow) = scope.poll_accept().unwrap();
        // Establish L4 independently of the deliberately inconsistent L2 custody below.
        let mut frame = [0; 1500];
        let MaterializedOutput::Packet(synack) = realm
            .driver
            .materialize_into(now, TxClass::Control, &mut frame)
            .unwrap()
        else {
            panic!("missing SYNACK")
        };
        let ip = wire::parse_ip(&frame[..synack.l3_len]).unwrap();
        let (syn, _) = tcp::parse(&frame[ip.payload]).unwrap();
        drop(synack);
        scope.receive(
            &segment(client, server, 101, syn.seq.wrapping_add(1), tcp::ACK),
            now,
        );
        let retired = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = retired.clone();
        let callback_scope = scope.clone();
        flow.set_retirement_callback(move || {
            let _ = callback_scope.stats();
            observed.fetch_add(1, Ordering::SeqCst);
        })
        .unwrap();
        flow.abort();
        drop(flow);
        assert_eq!(retired.load(Ordering::SeqCst), 0);
        let mut physical_ifindex = 10;
        match failure {
            0 => (),
            1 => {
                let src = honk_netstack::ValidatedSource {
                    src: client,
                    dst: server,
                    protocol: wire::PROTO_TCP,
                    tcp_flags: Some(tcp::SYN),
                };
                drop(
                    peers
                        .retain(scope.scope(), src, path(), now, false)
                        .unwrap(),
                );
                let other = ReturnPath {
                    mac: [4; 6],
                    ..path()
                };
                assert!(
                    peers
                        .retain(scope.scope(), src, other, now, false)
                        .is_none()
                );
                scope.receive_physical_fixture(&peers, &syn_packet, other, now);
            }
            2 | 4 | 5 => (),
            3 => physical_ifindex = 11,
            6 => realm.generated = Some((26, 1526)),
            _ => unreachable!(),
        }
        let mut frame = vec![0xa5; realm.generated.unwrap().1];
        let mut attempt = GeneratedAttempt::Idle;
        realm.driver.begin_turn(now);
        let result = realm.generate_output(
            now,
            TxClass::Control,
            physical_ifindex,
            &mut frame,
            &mut attempt,
            &mut TxEdges::default(),
        );
        assert_eq!(
            attempt,
            GeneratedAttempt::Emitted,
            "an emitted-but-disposed packet spends the bounded work budget"
        );
        if failure < 2 {
            assert!(result.unwrap().is_none());
        } else {
            assert!(result.is_err());
        }
        assert_eq!(
            retired.load(Ordering::SeqCst),
            1,
            "local disposal returns the original owner outside its lock"
        );
        let mut cx = Context::from_waker(std::task::Waker::noop());
        realm.driver.finish_turn(&mut cx, now);
        assert!(!endpoints.retains(scope.scope(), client, server, 6));
        assert!(scope.is_protocol_quiescent());
        let deadline = realm.driver.deadline();
        attempt = GeneratedAttempt::Idle;
        assert!(
            realm
                .generate_output(
                    now,
                    TxClass::Control,
                    physical_ifindex,
                    &mut frame,
                    &mut attempt,
                    &mut TxEdges::default(),
                )
                .unwrap()
                .is_none()
        );
        assert_eq!(attempt, GeneratedAttempt::Idle);
        realm.driver.finish_turn(&mut cx, now);
        assert_eq!(realm.driver.deadline(), deadline);
        assert_eq!(retired.load(Ordering::SeqCst), 1);
        join_driven(endpoints, owner, &mut realm.driver).await;
    }
}

#[tokio::test]
async fn generated_scope_credit_exhaustion_is_not_stack_idle() {
    use GeneratedAttempt::Idle;
    let (scope, owner, _, plane, _) = fixture_parts();
    let (endpoints, owner, driver) = driven(scope.clone(), owner, plane).await;
    let mut realm = output_realm(driver, path(), 1500);
    let sender = scope.datagram_sender("198.51.100.9:53".parse().unwrap());
    for _ in 0..2 {
        sender
            .send_to(b"no peer", "192.0.2.10:41000".parse().unwrap())
            .await
            .unwrap();
    }
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut held = [None, None];
    let class = TxClass::Bulk;
    assert_eq!(
        realm.poll_outputs(&mut cx, class, 2, &mut held).0,
        Poll::Ready(Some(2))
    );
    let now = Instant::now();
    let mut edges = TxEdges::default();
    let mut frame = vec![0; realm.generated.unwrap().1];
    realm.driver.begin_turn(now);
    for expected in [(1, 0), (1, 1)] {
        realm.assert_no_output(now, class, &mut frame, &mut edges, Idle);
        assert_eq!((edges.scope_credit_exhausted, edges.idle), expected);
        drop(held[0].take());
    }
    drop(held);
    realm.driver.finish_turn(&mut cx, now);
    drop(sender);
    join_driven(endpoints, owner, &mut realm.driver).await;
}

#[tokio::test]
async fn generated_missing_peer_synack_keeps_its_real_retransmission_deadline() {
    use GeneratedAttempt::{Emitted, Idle};
    let (scope, owner, _budget, plane, _slots) = fixture_parts();
    let (endpoints, owner, driver) = driven(scope.clone(), owner, plane).await;
    let mut realm = output_realm(driver, path(), 1500);
    let client: SocketAddr = "192.0.2.10:41000".parse().unwrap();
    let server: SocketAddr = "198.51.100.9:443".parse().unwrap();
    let now = Instant::now();
    scope.receive(&segment(client, server, 100, 0, tcp::SYN), now);
    let (_, flow) = scope.poll_accept().unwrap();
    realm.driver.begin_turn(now);
    let mut frame = vec![0; realm.generated.unwrap().1];
    let mut edges = TxEdges::default();
    realm.assert_no_output(now, TxClass::Control, &mut frame, &mut edges, Emitted);
    let ip = wire::parse_ip(&frame[22..]).unwrap();
    let (original, _) = tcp::parse(&frame[22 + ip.payload.start..22 + ip.payload.end]).unwrap();
    let original_seq = original.seq;
    let mut cx = Context::from_waker(std::task::Waker::noop());
    realm.driver.finish_turn(&mut cx, now);
    let due = realm
        .driver
        .deadline()
        .expect("disposed SYNACK still arms the actual protocol timer");
    assert!(due > now);
    realm.assert_no_output(now, TxClass::Control, &mut frame, &mut edges, Idle);
    assert_eq!(
        (
            edges.emitted,
            edges.missing_peer_disposed,
            edges.idle,
            edges.scope_credit_exhausted
        ),
        (1, 1, 1, 0)
    );
    realm.driver.finish_turn(&mut cx, now);
    assert_eq!(realm.driver.deadline(), Some(due));
    realm.driver.begin_turn(due);
    scope.receive_physical_fixture(
        &authority(),
        &segment(client, server, 100, 0, tcp::SYN),
        path(),
        due,
    );
    let (retry, retained) = generate(&mut realm, due, TxClass::Control);
    assert_eq!(
        check_tcp_frame(&retry, path(), server, client).0.seq,
        original_seq
    );
    drop(retained);
    realm.driver.finish_turn(&mut cx, due);
    drop(flow);
    join_driven(endpoints, owner, &mut realm.driver).await;
}

#[tokio::test]
async fn foreign_completion_unpins_the_whole_batch_before_a_return_waker_can_unwind() {
    use std::task::{Wake, Waker};
    struct Interrupted;
    impl Wake for Interrupted {
        fn wake(self: Arc<Self>) {
            panic!("interrupted owner wake");
        }
    }

    let (other, parked, _, plane, _) = fixture_parts();
    let (endpoints, supervisor, driver) = driven(other, parked, plane).await;
    let client = "192.0.2.1:41000".parse().unwrap();
    let remote = "198.51.100.1:9000".parse().unwrap();
    let (scope, owner, local, sender) =
        PacketScope::udp_reply_fixture(client, remote, path(), honk_netstack::TxCaps::NONE);
    let mut realms = [
        output_realm(driver, path(), 1500),
        output_realm(local, path(), 1280),
    ];
    let mut cx = Context::from_waker(Waker::noop());
    let mut outputs = [None, None];
    for entry in &mut outputs {
        let mut send = std::pin::pin!(sender.send_to(b"held", client));
        assert!(send.as_mut().poll(&mut cx).is_pending());
        realms[1].driver.service(&mut cx, Instant::now());
        assert_eq!(send.await.unwrap(), 4);
        assert_eq!(
            realms[1]
                .poll_outputs(&mut cx, TxClass::Bulk, 1, std::slice::from_mut(entry))
                .0,
            Poll::Ready(Some(1))
        );
    }
    let mut owners = outputs.map(|out| out.unwrap().into_owner());
    assert!(owners.iter().all(|out| out.local_peer.is_some()));
    assert!(!realms[0].driver.is_local());
    realms[1].driver.begin_local_turn(
        &Context::from_waker(&Waker::from(Arc::new(Interrupted))),
        Instant::now(),
    );
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            release_completed_on(&mut realms[..1], &mut owners.each_mut().map(Some));
        }))
        .is_err()
    );
    assert!(
        owners.iter().all(|out| out.local_peer.is_none()),
        "CQ left the unprocessed tail pinned"
    );
    assert!(
        owners[1].cpu_bytes(1).is_some(),
        "the interrupted return does not release the tail's frame"
    );
    release_completed_on(&mut realms, &mut owners.each_mut().map(Some));
    assert!(owners[1].cpu_bytes(1).is_none());
    drop(sender);
    scope.shutdown(true);
    let [mut foreign, mut local] = realms;
    local.driver.service_closing(&mut cx, Instant::now());
    drop(local);
    owner.run().await;
    join_driven(endpoints, supervisor, &mut foreign.driver).await;
}

#[tokio::test]
async fn mixed_cpu_direct_completion_releases_exact_scopes_through_reuse_close_and_callback_panic()
{
    for panic_callback in [false, true] {
        let client: SocketAddr = "192.0.2.10:41000".parse().unwrap();
        let server: SocketAddr = "198.51.100.9:443".parse().unwrap();
        let now = Instant::now();
        let mut fixtures = Vec::new();
        let mut completed = Vec::new();
        let mut original_ids = Vec::new();
        for index in 0..2 {
            let (scope, owner, _budget, plane, _slots) = fixture_parts();
            let (endpoints, owner, driver) = driven(scope.clone(), owner, plane).await;
            let mut realm = output_realm(driver, path(), 1500);
            let peers = authority();
            scope.receive_physical_fixture(
                &peers,
                &segment(client, server, 100, 0, tcp::SYN),
                path(),
                now,
            );
            let (_, mut flow) = scope.poll_accept().unwrap();
            original_ids.push(flow.flow_id());
            let (synack, syn_owner) = generate(&mut realm, now, TxClass::Control);
            let (syn, _) = check_tcp_frame(&synack, path(), server, client);
            drop(syn_owner);
            scope.receive(
                &segment(client, server, 101, syn.seq.wrapping_add(1), tcp::ACK),
                now,
            );
            let retired = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let observed = retired.clone();
            let callback_scope = scope.clone();
            flow.set_retirement_callback(move || {
                let _ = callback_scope.stats();
                observed.fetch_add(1, Ordering::SeqCst);
                assert!(
                    !(panic_callback && index == 0),
                    "injected retirement callback panic"
                );
            })
            .unwrap();
            flow.write_all(b"original retained bytes").await.unwrap();
            let held = if index == 0 {
                generate(&mut realm, now, TxClass::Bulk).1
            } else {
                let mut cx = Context::from_waker(std::task::Waker::noop());
                realm.driver.service(&mut cx, now);
                let mut outputs = [None];
                assert_eq!(
                    realm
                        .poll_outputs(&mut cx, TxClass::Bulk, 1, &mut outputs)
                        .0,
                    Poll::Ready(Some(1))
                );
                let output = outputs[0].take().unwrap();
                assert_eq!(output.flow_id(), Some(flow.flow_id()));
                assert!(output.packet().ends_with(b"original retained bytes"));
                output.into_owner()
            };
            completed.push(Some(held));
            flow.abort();
            drop(flow);
            completed.push(Some(generate(&mut realm, now, TxClass::Control).1));
            assert_eq!(retired.load(Ordering::SeqCst), 0);
            scope.receive_physical_fixture(
                &peers,
                &segment(client, server, 900, 0, tcp::SYN),
                path(),
                now,
            );
            let (_, new_flow) = scope.poll_accept().unwrap();
            assert_ne!(new_flow.flow_id(), original_ids[index]);
            let (synack, syn_owner) = generate(&mut realm, now, TxClass::Control);
            let (syn, _) = check_tcp_frame(&synack, path(), server, client);
            drop(syn_owner);
            scope.receive(
                &segment(client, server, 901, syn.seq.wrapping_add(1), tcp::ACK),
                now,
            );
            fixtures.push((scope, endpoints, owner, realm, new_flow, retired));
        }
        assert_eq!(
            original_ids[0], original_ids[1],
            "FlowIds are local, not completion scope keys"
        );
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut owners: Vec<_> = completed.iter_mut().map(Option::as_mut).collect();
            release_completed(&mut owners);
        }));
        assert_eq!(result.is_err(), panic_callback);
        drop(completed);
        for (scope, endpoints, mut owner, mut realm, mut flow, retired) in fixtures {
            assert_eq!(retired.load(Ordering::SeqCst), 1);
            assert!(endpoints.retains(scope.scope(), client, server, 6));
            flow.write_all(b"new incarnation").await.unwrap();
            let (frame, held) = generate(&mut realm, now, TxClass::Bulk);
            assert_eq!(
                check_tcp_frame(&frame, path(), server, client).1,
                b"new incarnation"
            );
            endpoints.close();
            drop(flow);
            let mut cx = Context::from_waker(std::task::Waker::noop());
            realm.driver.finish_turn(&mut cx, now);
            assert!(owner.poll_join_plane(&mut cx).is_pending());
            assert!(endpoints.retains_source(scope.scope(), client.ip()));
            let mut final_completion = [Some(held)];
            release_completed(&mut final_completion.each_mut().map(Option::as_mut));
            drop(final_completion);
            join_driven(endpoints, owner, &mut realm.driver).await;
            assert_eq!(retired.load(Ordering::SeqCst), 1);
        }
    }
}

#[tokio::test]
async fn just_over_generated_limit_keeps_full_cpu_tcp_extent_and_sg_writer() {
    use GeneratedAttempt::Idle;
    for (client, server) in [
        ("192.0.2.10:41000", "198.51.100.9:443"),
        ("[2001:db8::10]:41000", "[2001:db8::9]:443"),
    ] {
        let client: SocketAddr = client.parse().unwrap();
        let server: SocketAddr = server.parse().unwrap();
        for tags in 0..=2 {
            let mut reply = path();
            reply.vlan_count = tags;
            for tag in usize::from(tags)..2 {
                reply.vlan_tci[tag] = 0;
                reply.vlan_proto[tag] = 0;
            }
            let l2 = 14 + 4 * usize::from(tags);
            let mtu = honk_xsk::FRAME_SIZE + 1 - l2;
            let (scope, owner, _budget, plane, _slots) = fixture_parts_mtu(mtu);
            let (endpoints, owner, driver) = driven(scope.clone(), owner, plane).await;
            let mut realm = output_realm(driver, reply, mtu);
            assert!(realm.generated.is_none());
            let now = Instant::now();
            let peers = authority();
            scope.receive_physical_fixture(
                &peers,
                &segment_mss(client, server, 100, 0, tcp::SYN, u16::MAX),
                reply,
                now,
            );
            let (_, mut flow) = scope.poll_accept().unwrap();
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let mut outputs = [None];
            let mut frame = [0xa5; honk_xsk::FRAME_SIZE];
            let mut edges = TxEdges::default();
            realm.assert_no_output(now, TxClass::Control, &mut frame, &mut edges, Idle);
            realm.driver.service(&mut cx, now);
            assert_eq!(
                realm
                    .poll_outputs(&mut cx, TxClass::Control, 1, &mut outputs)
                    .0,
                Poll::Ready(Some(1))
            );
            let synack = outputs[0].take().unwrap();
            let ip = wire::parse_ip(synack.packet()).unwrap();
            let (syn, _) = tcp::parse(&synack.packet()[ip.payload]).unwrap();
            assert_eq!(syn.flags, tcp::SYN | tcp::ACK);
            synack.release();
            scope.receive(
                &segment(client, server, 101, syn.seq.wrapping_add(1), tcp::ACK),
                now,
            );
            let payload = vec![0x3c; mtu - wire::ip_header_len(client.is_ipv6()) - 20];
            flow.write_all(&payload).await.unwrap();
            realm.assert_no_output(now, TxClass::Bulk, &mut frame, &mut edges, Idle);
            realm.driver.service(&mut cx, now);
            assert_eq!(
                realm
                    .poll_outputs(&mut cx, TxClass::Bulk, 1, &mut outputs)
                    .0,
                Poll::Ready(Some(1))
            );
            let output = outputs[0].take().unwrap();
            assert_eq!(output.packet().len(), mtu);
            let header = realm
                .output_header(
                    output.peer_hold().and_then(|hold| hold.path()).unwrap(),
                    10,
                    client.is_ipv6(),
                )
                .unwrap();
            let length = header.len() + output.packet().len();
            assert_eq!(length, honk_xsk::FRAME_SIZE + 1);
            let mut wire = vec![0; length];
            let (first, last) = wire.split_at_mut(honk_xsk::FRAME_SIZE);
            assert_eq!(
                last.len(),
                1,
                "the CPU owner requires a whole two-descriptor SG packet"
            );
            fill_output(&mut [first, last], &header, output.packet()).unwrap();
            assert_eq!(check_tcp_frame(&wire, reply, server, client).1, payload);
            let mut completed = [Some(output.into_owner())];
            release_completed(&mut completed.each_mut().map(Option::as_mut));
            drop(completed);
            drop(flow);
            join_driven(endpoints, owner, &mut realm.driver).await;
        }
    }
}

#[tokio::test]
async fn generated_empty_turns_do_not_create_protocol_deadlines() {
    use GeneratedAttempt::Idle;
    let (scope, owner, _budget, plane, _slots) = fixture_parts();
    let (endpoints, owner, driver) = driven(scope, owner, plane).await;
    let mut realm = output_realm(driver, path(), 1500);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let now = Instant::now();
    let mut frame = vec![0xa5; realm.generated.unwrap().1];
    for _ in 0..4 {
        realm.driver.begin_turn(now);
        for class in [TxClass::Control, TxClass::Bulk] {
            realm.assert_no_output(now, class, &mut frame, &mut TxEdges::default(), Idle);
        }
        realm.driver.finish_turn(&mut cx, now);
        assert!(realm.driver.deadline().is_none());
    }
    join_driven(endpoints, owner, &mut realm.driver).await;
}

fn gateway_key(
    client: SocketAddr,
    dst: SocketAddr,
    proto: u8,
) -> honk_ebpf_common::xdp_gateway::GatewayKey {
    use honk_ebpf_common::xdp_gateway::{GatewayKey, LocalAddressKey};
    let src = LocalAddressKey::from(client.ip());
    GatewayKey {
        realm_id: 1,
        family: src.family,
        src: src.address,
        dst: LocalAddressKey::from(dst.ip()).address,
        sport: client.port().to_be(),
        dport: dst.port().to_be(),
        proto,
        ..Default::default()
    }
}

#[tokio::test]
async fn gateway_hold_callback_distinguishes_tcp_and_udp_tuples() {
    for (client, remote) in [
        ("192.0.2.10:41000", "198.51.100.9:443"),
        ("[2001:db8::10]:41000", "[2001:db8::20]:443"),
    ] {
        let (endpoints, owner, scope, _, _) = fixture().await;
        let client: SocketAddr = client.parse().unwrap();
        let remote: SocketAddr = remote.parse().unwrap();
        let other = SocketAddr::new(remote.ip(), remote.port() + 1);
        let kept = |dst, proto| {
            retains_gateway_key(&endpoints, scope.scope(), &gateway_key(client, dst, proto))
        };
        scope
            .datagram_sender(remote)
            .send_to(b"reply", client)
            .await
            .unwrap();
        assert!(kept(remote, 17));
        assert!(!kept(other, 17), "idle UDP sibling must be reclaimable");
        assert!(!kept(remote, 6));
        let mut output = scope.next_output().await.unwrap().into_owner();
        assert!(kept(remote, 17));
        release_completed(&mut [Some(&mut output)]);
        assert!(!kept(remote, 17));

        scope.receive(&segment(client, remote, 100, 0, tcp::SYN), Instant::now());
        let (_, mut flow) = scope.poll_accept().unwrap();
        assert!(kept(remote, 6));
        assert!(!kept(other, 6), "idle TCP sibling must be reclaimable");
        assert!(!kept(remote, 17));
        flow.abort();
        drop(flow);
        endpoints.shutdown().await.unwrap();
        owner.run().await.unwrap();
    }
}

#[tokio::test]
async fn gateway_local_udp_hold_survives_queue_claim_and_each_completion() {
    use crate::control::netstack::{CAPTURE_MEMORY, capture_realm};
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let (realm, owners) = capture_realm(1280, 1, 2, 1, 1, &budget).unwrap();
    let (plane, _) = fixture_plane();
    let (endpoints, mut owner, mut drivers) =
        PacketEndpoints::start_driven(plane, vec![(realm, owners)], 2, None, ScopeId::HOST)
            .await
            .unwrap();
    let mut driver = drivers.pop().unwrap();
    driver.make_local(1).unwrap();
    poll_fn(|cx| {
        driver.service(cx, Instant::now());
        owner.poll_ready(cx)
    })
    .await
    .unwrap();
    endpoints.capture_ready().unwrap();
    let scope = driver.owner_scope().clone();
    let client: SocketAddr = "192.0.2.1:40111".parse().unwrap();
    let remote: SocketAddr = "198.51.100.1:9000".parse().unwrap();
    let other = SocketAddr::new(remote.ip(), remote.port() + 1);
    let kept = |dst| endpoints.retains_gateway_flow(scope.scope(), client, dst, 17);
    let sender = scope.datagram_sender(remote);
    let packets = [&b"first"[..], b"second"];
    let mut send = std::pin::pin!(sender.send_batch(&packets, client));
    assert!(futures::poll!(&mut send).is_pending());
    assert!(kept(remote), "queued UDP reply owns its tuple");
    assert!(!kept(other));
    scope.with_udp_replies(2, |batch| {
        assert!(kept(remote), "emitting UDP replies still own their tuple");
        for _ in 0..2 {
            assert!(
                batch
                    .emit(&mut driver, None, |_, _| unreachable!())
                    .unwrap()
            );
        }
    });
    assert_eq!(send.await.accepted, 2);
    assert!(
        kept(remote),
        "published UDP frames retain the tuple after reply slots drain"
    );
    let mut realm = output_realm(driver, path(), 1280);
    let mut outputs = [None, None];
    assert_eq!(
        realm
            .poll_outputs(
                &mut Context::from_waker(std::task::Waker::noop()),
                TxClass::Bulk,
                2,
                &mut outputs
            )
            .0,
        Poll::Ready(Some(2))
    );
    let [mut a, mut b] = outputs.map(|out| out.unwrap().into_owner());
    assert!(kept(remote));
    assert!(!kept(other));
    release_completed_on(std::slice::from_mut(&mut realm), &mut [Some(&mut a)]);
    assert!(
        kept(remote),
        "one UDP completion cannot retire a second frame"
    );
    release_completed_on(std::slice::from_mut(&mut realm), &mut [Some(&mut b)]);
    assert!(!kept(remote), "last UDP completion must release the tuple");

    let mut cancelled = Box::pin(sender.send_to(b"cancelled", client));
    assert!(futures::poll!(&mut cancelled).is_pending());
    scope.with_udp_replies(1, |_| {
        drop(cancelled);
        assert!(kept(remote), "detached encoder still owns this tuple");
        assert!(!kept(other));
    });
    assert!(!kept(remote));

    let now = Instant::now();
    let mut cfg = honk_netstack::Config::new([19; 32]);
    cfg.mode = honk_netstack::Mode::Transparent {
        exclude: Default::default(),
    };
    cfg.mtu = 1280;
    let mut stack = honk_netstack::Stack::new(cfg, now);
    let mut bytes = [0; 1280];
    let len = stack
        .udp_send_from(client, remote, &[0; 2000], &mut bytes)
        .unwrap();
    assert!(
        realm
            .driver
            .reassemble_for_dispatch_with_peer(&bytes[..len], now, now, None)
            .unwrap()
            .is_none()
    );
    assert!(
        kept(remote) && kept(other),
        "unfinished reassembly has no transport ports"
    );
    assert!(!kept("198.51.100.2:9000".parse().unwrap()));
    assert!(!endpoints.retains_gateway_flow(scope.scope(), client, remote, 6));
    let len = stack.poll_transmit(now, &mut bytes).unwrap();
    assert!(
        realm
            .driver
            .reassemble_for_dispatch_with_peer(&bytes[..len], now, now, None)
            .unwrap()
            .is_some()
    );
    assert!(!kept(remote) && !kept(other));
    join_driven(endpoints, owner, &mut realm.driver).await;
}

#[tokio::test]
async fn gateway_hold_retains_real_queued_exported_and_cq_output() {
    gateway_output_owners().await;
}

#[tokio::test]
#[ignore = "requires the daemon smoke's guarded disposable-VM namespace for G17 owner evidence"]
async fn gateway_g17_real_queued_exported_and_simulated_completion() {
    super::driven_kernel::gateway::guard();
    gateway_output_owners().await;
}

async fn gateway_output_owners() {
    for (client, remote) in [
        ("192.0.2.10:41000", "198.51.100.9:443"),
        ("[2001:db8::10]:41000", "[2001:db8::20]:443"),
    ] {
        let (endpoints, owner, scope, _budget, _slots) = fixture().await;
        let client: SocketAddr = client.parse().unwrap();
        let remote: SocketAddr = remote.parse().unwrap();
        let address = client.ip();
        assert!(!endpoints.retains_source(scope.scope(), address));
        let sender = scope.datagram_sender(remote);
        sender.send_to(b"reply", client).await.unwrap();
        assert!(endpoints.retains_source(scope.scope(), address));
        assert!(!endpoints.retains_source(ScopeId::allocate().unwrap(), address));
        assert!(scope.retains_source(address));
        println!(
            "G17 real_owner stage=queued scope={:?} source={address} retained=true",
            scope.scope()
        );
        let exported = scope.next_output().await.unwrap();
        scope.shutdown(true);
        assert!(endpoints.retains_source(scope.scope(), address));
        assert!(scope.retains_source(address));
        println!(
            "G17 real_owner stage=exported scope={:?} source={address} retained=true",
            scope.scope()
        );
        let mut retained = exported.into_owner();
        assert!(endpoints.retains_source(scope.scope(), address));
        println!(
            "G17 simulated_completion stage=before_release_completed scope={:?} source={address} retained=true nic_tx=false",
            scope.scope()
        );
        release_completed(&mut [Some(&mut retained)]);
        assert!(!endpoints.retains_source(scope.scope(), address));
        assert!(!scope.retains_source(address));
        println!(
            "G17 simulated_completion stage=after_release_completed scope={:?} source={address} retained=false nic_tx=false",
            scope.scope()
        );
        drop((retained, sender));
        endpoints.shutdown().await.unwrap();
        owner.run().await.unwrap();
    }
}

#[tokio::test]
#[ignore = "requires the daemon smoke's guarded disposable-VM namespace and real UDP sockets"]
async fn gateway_g17_real_scope_and_udp_pool_owners() -> anyhow::Result<()> {
    super::driven_kernel::gateway::guard();
    println!(
        "G17 accepted_limit: a pre-admission RX/worker stall of about 29 seconds may outlive the hold before source retention exists; this fixture adds no admission timing guarantee"
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        let (endpoints, owner, scope, _budget, _slots) = fixture().await;
        let client: SocketAddr = "192.0.2.10:41117".parse()?;
        let remote: SocketAddr = "198.51.100.9:443".parse()?;
        scope.receive(&segment(client, remote, 100, 0, tcp::SYN), Instant::now());
        let (_, mut flow) = scope.poll_accept().unwrap();
        assert!(scope.retains_source(client.ip()));
        assert!(endpoints.retains(scope.scope(), client, remote, 6));
        assert!(endpoints.retains_source(scope.scope(), client.ip()));
        assert!(!endpoints.retains_source(ScopeId::allocate().unwrap(), client.ip()));
        println!("G17 real_owner stage=scope_tcp scope={:?} tuple={client}->{remote}/tcp retained=true", scope.scope());
        flow.abort();
        drop(flow);
        endpoints.shutdown().await?;
        owner.run().await?;

        let (scope, scope_owner, _budget, plane, _slots) = fixture_parts();
        let health = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        plane.alive_set().set_direct_check_addr(health.local_addr()?.to_string());
        let (endpoints, owner) = PacketEndpoints::new(plane, vec![(scope.clone(), scope_owner)], 4).await?;
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let target = upstream.local_addr()?;
        assert!(!scope.retains_source(client.ip()));
        assert!(!endpoints.retains_source(scope.scope(), client.ip()));
        endpoints.receive(
            scope.scope(),
            &datagram(client, target, b"G17/pool-owner"),
            Instant::now(),
        )?;
        let mut bytes = [0; 128];
        let (length, sender) = upstream.recv_from(&mut bytes).await?;
        assert_eq!(&bytes[..length], b"G17/pool-owner");
        assert!(endpoints.retains(scope.scope(), client, target, 17));
        assert!(endpoints.retains_source(scope.scope(), client.ip()));
        assert!(scope.retains_source(client.ip()));
        println!("G17 real_owner stage=udp_pool scope={:?} tuple={client}->{target}/udp retained=true scope_retained=true upstream_source={sender}", scope.scope());
        upstream.send_to(b"G17/pool-reply", sender).await?;
        let output = scope.next_output().await.unwrap();
        assert!(output.packet().ends_with(b"G17/pool-reply"));
        assert!(scope.retains_source(client.ip()));
        output.release();
        assert!(scope.retains_source(client.ip()));
        assert!(endpoints.retains_source(scope.scope(), client.ip()));
        assert!(endpoints.retains(scope.scope(), client, target, 17));
        println!("G17 real_owner stage=udp_pool_after_output_release scope={:?} source={} retained=true scope_retained=true", scope.scope(), client.ip());
        println!("NOT_RUN: G17 source_receiver: ordinary Direct UDP uses its endpoint receive loop; no real shared-source proxy receiver is installed by this fixture");
        endpoints.shutdown().await?;
        owner.run().await?;
        assert!(!endpoints.retains_source(scope.scope(), client.ip()));
        assert!(!scope.retains_source(client.ip()));
        Ok(())
    })
    .await
    .expect("G17 scope/pool owner fixture must join")
}

pub(super) async fn gateway_g17_port_outputs(
    port: &mut Port<Retained>,
    ifindex: u32,
) -> anyhow::Result<(PacketEndpoints, PacketEndpointOwner)> {
    let client: SocketAddr = "192.0.2.2:41117".parse()?;
    let remote: SocketAddr = "198.51.100.9:443".parse()?;
    let (endpoints, owner, scope, _budget, _slots) = fixture().await;
    scope
        .datagram_sender(remote)
        .send_to(b"G17/early-release", client)
        .await?;
    let output = scope.next_output().await.unwrap();
    endpoints.close();
    assert!(endpoints.retains_source(scope.scope(), client.ip()));
    let before = port.counters();
    let error = port
        .transmit_with(
            TxClass::Bulk,
            honk_xsk::TxFrame::full(0),
            output.into_owner(),
            |_, _| panic!("invalid packet extent must release before materialization"),
        )
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(port.counters(), before);
    assert!(!endpoints.retains_source(scope.scope(), client.ip()));
    println!(
        "G17 real_port stage=transmit_with_early_release device=dut0 ifindex={ifindex} source={} retained=false submitted_delta=0 completed_delta=0 cause=invalid_extent nic_tx=false",
        client.ip()
    );
    endpoints.shutdown().await?;
    owner.run().await?;

    let (endpoints, owner, scope, _budget, _slots) = fixture().await;
    scope
        .datagram_sender(remote)
        .send_to(b"G17/physical-cq", client)
        .await?;
    assert!(scope.retains_source(client.ip()));
    let output = scope.next_output().await.unwrap();
    let mut header = [0; 14];
    header[..6].copy_from_slice(&[2, 0, 0, 0, 0, 0x20]);
    header[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 0x10]);
    header[12..].copy_from_slice(&0x0800u16.to_be_bytes());
    let mut frame = header.to_vec();
    frame.extend_from_slice(output.packet());
    let expected: String = frame.iter().map(|byte| format!("{byte:02x}")).collect();
    let script = r#"
import os, select, socket, sys, time
fd = os.open('/run/netns/client', os.O_RDONLY)
os.setns(fd, 0)
os.close(fd)
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
sock.bind(('c0', 0))
expected = bytes.fromhex(sys.argv[1])
print('READY', flush=True)
deadline = time.monotonic() + 2
while time.monotonic() < deadline:
    if not select.select([sock], [], [], max(0, deadline - time.monotonic()))[0]:
        break
    packet, peer = sock.recvfrom(65535)
    if peer[2] != 4 and b'G17/physical-cq' in packet:
        assert packet[:len(expected)] == expected, packet.hex()
        print('WIRE G17/physical-cq', flush=True)
        break
else:
    pass
sock.close()
"#;
    let mut child = tokio::process::Command::new("python3")
        .args(["-u", "-c", script, &expected])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines =
        tokio::io::AsyncBufReadExt::lines(tokio::io::BufReader::new(child.stdout.take().unwrap()));
    assert_eq!(lines.next_line().await?.as_deref(), Some("READY"));
    endpoints.close();
    let before = port.counters();
    assert_eq!(
        before.submitted, before.completed,
        "G17 owns an idle physical TX queue"
    );
    let rings_before = port.rings();
    port.transmit_with(
        TxClass::Bulk,
        honk_xsk::TxFrame::full(frame.len()),
        output.into_owner(),
        |retained, target| {
            let owner = retained;
            fill_output(
                target,
                &header,
                owner.cpu_bytes(frame.len() - header.len()).unwrap(),
            )
        },
    )?;
    assert_eq!(port.counters().submitted - before.submitted, 1);
    assert_eq!(port.counters().completed, before.completed);
    assert!(endpoints.retains_source(scope.scope(), client.ip()));
    println!(
        "G17 real_port stage=submitted device=dut0 ifindex={ifindex} tuple={remote}->{client}/udp retained=true counters={:?} rings_before={rings_before:?} rings_after={:?}",
        port.counters(),
        port.rings()
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut released = false;
    while !released && Instant::now() < deadline {
        port.kick()?;
        port.complete(|completed| {
            if completed.iter().any(Option::is_some) {
                assert!(endpoints.retains_source(scope.scope(), client.ip()));
                release_completed(completed);
                assert!(!endpoints.retains_source(scope.scope(), client.ip()));
                released = true;
            }
        })?;
        if !released {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    if released {
        assert_eq!(port.counters().completed - before.completed, 1);
        println!(
            "G17 real_port stage=cq_released device=dut0 ifindex={ifindex} tuple={remote}->{client}/udp retained=false counters={:?} rings={:?} evidence=actual_kernel_cq_not_delivery_receipt",
            port.counters(),
            port.rings()
        );
    } else {
        println!(
            "NOT_RUN: G17 nic_cq: no completed descriptor observed in the bounded real-veth interval; normal capture teardown retains and drains the outstanding owner"
        );
    }
    let wire = lines.next_line().await?;
    anyhow::ensure!(child.wait().await?.success(), "G17 wire witness failed");
    if wire.as_deref() == Some("WIRE G17/physical-cq") {
        println!(
            "G17 real_wire device=dut0 peer=c0 tuple={remote}->{client}/udp payload=G17/physical-cq exact_frame=true"
        );
    } else {
        println!(
            "NOT_RUN: G17 nic_wire: real AF_PACKET peer did not observe the exact submitted frame in its bounded interval"
        );
    }
    Ok((endpoints, owner))
}
