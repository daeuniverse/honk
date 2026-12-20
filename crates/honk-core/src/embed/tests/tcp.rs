use super::*;
use honk_netstack::wire::{self, tcp};
use std::net::SocketAddr;

pub(super) fn segment(
    fd: &mut UnixStream,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    data: &[u8],
) {
    fd.write_all(&tcp_packet(41689, dst, seq, ack, flags, data))
        .unwrap();
}

fn tcp_packet(port: u16, dst: SocketAddr, seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut packet = vec![0; 1500];
    let length = tcp::emit_packet(
        &mut packet,
        if dst.is_ipv4() {
            "192.0.2.7"
        } else {
            "2001:db8::7"
        }
        .parse()
        .unwrap(),
        dst.ip(),
        &tcp::Header {
            src_port: port,
            dst_port: dst.port(),
            seq,
            ack,
            flags,
            window: u16::MAX,
            urgent: 0,
            options: Default::default(),
        },
        [data, &[]],
    )
    .unwrap();
    packet.truncate(length);
    packet
}

fn exchange(mut peer: UnixStream, target: SocketAddr) -> UnixStream {
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    segment(&mut peer, target, 100, 0, tcp::SYN, b"");
    let mut buf = [0; 1500];
    let n = peer.read(&mut buf).unwrap();
    let ip = wire::parse_ip(&buf[..n]).unwrap();
    let (syn, _) = tcp::parse(&buf[ip.payload]).unwrap();
    assert_eq!(
        syn.flags & (tcp::SYN | tcp::ACK | tcp::RST),
        tcp::SYN | tcp::ACK
    );
    assert_eq!(syn.ack, 101);
    let ack = syn.seq.wrapping_add(1);
    segment(&mut peer, target, 101, ack, tcp::ACK, b"hello");
    loop {
        let n = peer.read(&mut buf).unwrap();
        let ip = wire::parse_ip(&buf[..n]).unwrap();
        let data = &buf[ip.payload];
        let (h, offset) = tcp::parse(data).unwrap();
        assert_eq!(h.flags & tcp::RST, 0, "flow reset before the TCP reply");
        if !data[offset..].is_empty() {
            assert_eq!(&data[offset..], b"world");
            segment(&mut peer, target, 106, h.seq.wrapping_add(5), tcp::ACK, b"");
            return peer;
        }
    }
}

#[tokio::test]
async fn bare_tcp_replies_and_accounts_final_bytes() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::tcp::bare_tcp_replies_and_accounts_final_bytes",
    ) {
        return;
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dst = listener.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let engine = EmbeddedEngine::open(options(dir.path())).await.unwrap();
    let _guard = engine.enable_connection_tracking();
    let (cfg, peer) = pair(Protect::new());
    engine.start_tunnel(cfg).await.unwrap();
    let server = async {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut b = [0; 5];
        s.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"hello");
        s.write_all(b"world").await.unwrap();
    };
    let (peer, ()) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(
            tokio::task::spawn_blocking(move || exchange(peer, dst)),
            server
        )
    })
    .await
    .unwrap();
    let _peer = peer.unwrap();
    engine.sample_traffic_now().await.unwrap();
    let sampled = ok(
        &engine.api_router(),
        Method::GET,
        "/api/v1/x-honk/runtime/usage",
        None,
    )
    .await;
    let connections = |usage: &Value| {
        usage["buckets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["connections"].as_str().unwrap().parse::<u64>().unwrap())
            .sum::<u64>()
    };
    assert_eq!(connections(&sampled), 1);
    engine.sample_usage_now().await.unwrap();
    engine.stop_tunnel().await.unwrap();
    engine.flush_usage().await.unwrap();
    let usage = ok(
        &engine.api_router(),
        Method::GET,
        "/api/v1/x-honk/runtime/usage",
        None,
    )
    .await;
    assert_eq!(connections(&usage), 1);
    assert!(
        usage["buckets"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |row| ["upload_bytes", "download_bytes"].iter().all(|k| row[*k]
                    .as_str()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
                    >= 5)
            ),
        "{usage}"
    );
    engine.shutdown().await.unwrap();
}

struct Refuse(AtomicUsize);
impl honk_outbound::util::SocketProtector for Refuse {
    fn protect(&self, fd: RawFd) -> std::io::Result<()> {
        assert_eq!(
            nix::sys::socket::getpeername::<nix::sys::socket::SockaddrStorage>(fd).unwrap_err(),
            nix::errno::Errno::ENOTCONN
        );
        self.0.fetch_add(1, Ordering::Relaxed);
        Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
    }
}

#[tokio::test]
async fn chain_refusal_precedes_first_physical_connect() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::tcp::chain_refusal_precedes_first_physical_connect",
    ) {
        return;
    }
    let ip = physical_ip();
    let listener = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
    let front = honk_config::node::Node::from_share_link(&format!(
        "socks5://{}#front",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let exit = honk_config::node::Node::from_share_link("socks5://127.0.0.1:2081#exit").unwrap();
    let chain = honk_config::node::Node::chain_from_nodes("via", &[&front, &exit]).unwrap();
    let id = chain.id;
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build(&[chain, front, exit]).unwrap(),
    );
    let registry = honk_outbound::proxy::ProxyRegistry::default_resolver().unwrap();
    let protector = Arc::new(Refuse(AtomicUsize::new(0)));
    set_protect_policy(ProtectPolicy::Active(protector.clone()));
    let result = registry
        .dial_runtime(
            generation.clone(),
            id,
            "192.0.2.9:80".parse().unwrap(),
            None,
            Duration::from_secs(2),
        )
        .await;
    set_protect_policy(ProtectPolicy::Inactive);
    assert!(result.is_err());
    assert!(protector.0.load(Ordering::Relaxed) > 0);
    assert!(
        tokio::time::timeout(Duration::from_millis(80), listener.accept())
            .await
            .is_err()
    );
    generation.shutdown().await;
}

#[tokio::test]
async fn bare_tcp_admission_is_shared_across_details_and_epochs() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::tcp::bare_tcp_admission_is_shared_across_details_and_epochs",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let engine = EmbeddedEngine::open(options(dir.path())).await.unwrap();
    let router = engine.api_router();
    let check = async |pre: u64, post: u64| {
        let want = crate::stats::TcpAdmissionSnapshot {
            pre_accept_capacity_drops: pre,
            post_accept_budget_aborts: post,
        };
        for detail in ["", "?detail=summary", "?detail=full"] {
            let data = ok(
                &router,
                Method::GET,
                &format!("/api/v1/datapath{detail}"),
                None,
            )
            .await;
            assert_eq!(
                data["x-honk"]["tcp_admission"],
                json!({"pre_accept_capacity_drops":pre.to_string(),"post_accept_budget_aborts":post.to_string()})
            );
            assert_eq!(engine.tcp_admission().await, Some(want));
        }
    };
    check(0, 0).await;
    let state = match &engine.inner.life.lock().await.mode {
        Mode::Live(l) => l.state.clone(),
        _ => unreachable!(),
    };
    let stats = state.test_stats();
    stats.record_pre_accept_drop();
    check(1, 0).await;
    stats.record_post_accept_abort();
    check(1, 1).await;
    stats.seed_tcp_admission();
    stats.record_pre_accept_drop();
    stats.record_post_accept_abort();
    stats.record_post_accept_abort();
    drop(state);
    for _ in 0..2 {
        let (cfg, _peer) = pair(Protect::new());
        engine.start_tunnel(cfg).await.unwrap();
        check((1 << 53) + 1, u64::MAX).await;
        engine.stop_tunnel().await.unwrap();
        check((1 << 53) + 1, u64::MAX).await;
    }
    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn bare_ipv6_direct_is_denied_only_in_the_disabled_capture() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::tcp::bare_ipv6_direct_is_denied_only_in_the_disabled_capture",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let engine = EmbeddedEngine::open(options(dir.path())).await.unwrap();
    let tcp_listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
    let udp = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
    let target = tcp_listener.local_addr().unwrap();
    let mut datagram = [0u8; 256];
    let len = wire::udp::emit_packet(
        &mut datagram,
        "[2001:db8::7]:44003".parse().unwrap(),
        udp.local_addr().unwrap(),
        b"bare6",
    )
    .unwrap();
    for disabled in [true, false] {
        let (mut cfg, mut peer) = pair(Protect::new());
        cfg.disable_ipv6 = disabled;
        engine.start_tunnel(cfg).await.unwrap();
        let peer = tokio::task::spawn_blocking(move || {
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            peer.write_all(&datagram[..len]).unwrap();
            segment(&mut peer, target, 100, 0, tcp::SYN, &[]);
            let mut buf = [0; 1500];
            let n = peer.read(&mut buf).unwrap();
            let ip = wire::parse_ip(&buf[..n]).unwrap();
            let (h, _) = tcp::parse(&buf[ip.payload]).unwrap();
            assert_eq!(
                h.flags & (tcp::SYN | tcp::ACK | tcp::RST),
                tcp::SYN | tcp::ACK
            );
            segment(
                &mut peer,
                target,
                101,
                h.seq.wrapping_add(1),
                tcp::ACK,
                b"bare6",
            );
            if disabled {
                loop {
                    let n = peer.read(&mut buf).unwrap();
                    let ip = wire::parse_ip(&buf[..n]).unwrap();
                    let (h, _) = tcp::parse(&buf[ip.payload]).unwrap();
                    if h.flags & (tcp::FIN | tcp::RST) != 0 {
                        break;
                    }
                }
            }
            peer
        })
        .await
        .unwrap();
        let mut payload = [0; 32];
        if disabled {
            tokio::select! {
                r=tcp_listener.accept()=>panic!("IPv6 TCP connected: {r:?}"),
                r=udp.recv_from(&mut payload)=>panic!("IPv6 UDP escaped: {r:?}"),
                ()=tokio::time::sleep(Duration::from_millis(150))=>(),
            }
        } else {
            tokio::time::timeout(Duration::from_secs(3), async {
                let (mut stream, _) = tcp_listener.accept().await.unwrap();
                stream.read_exact(&mut payload[..5]).await.unwrap();
                assert_eq!(&payload[..5], b"bare6");
                let (n, _) = udp.recv_from(&mut payload).await.unwrap();
                assert_eq!(&payload[..n], b"bare6");
            })
            .await
            .unwrap();
        }
        engine.stop_tunnel().await.unwrap();
        drop(peer);
    }
    engine.shutdown().await.unwrap();
}

fn physical_ip() -> std::net::Ipv4Addr {
    // Loopback peers intentionally skip protection. Bind the machine's own non-loopback address; no remote peer is used.
    nix::ifaddrs::getifaddrs()
        .unwrap()
        .filter_map(|entry| entry.address?.as_sockaddr_in().map(|v| v.ip()))
        .find(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .expect("test host requires a local non-loopback address")
}

mod app {
    use super::*;
    use SocketPurpose::{AppDirect, RuleDirect};
    use honk_netstack::wire::udp;
    use tokio::{
        net::{TcpListener, TcpStream, UdpSocket, UnixDatagram as Tun},
        sync::mpsc,
        time::timeout,
    };

    const A: u32 = 10_001;
    const B: u32 = 10_002;
    const WAIT: Duration = Duration::from_secs(4);
    const CLIENT: &str = "192.0.2.7";

    struct Bind {
        events: mpsc::UnboundedSender<SocketPurpose>,
        refuse: AtomicBool,
        pause: parking_lot::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }
    impl honk_outbound::util::SocketProtector for Bind {
        fn protect(&self, _: RawFd) -> std::io::Result<()> {
            panic!("missing purpose")
        }
        fn protect_for(&self, _: RawFd, purpose: SocketPurpose) -> std::io::Result<()> {
            // Refuse autonomous control probes independently. Only application sockets
            // may reach the real local fixtures, and both direct purposes are asserted.
            if purpose == SocketPurpose::ProxyOrControl {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            self.events.send(purpose).unwrap();
            if let Some(gate) = self.pause.lock().take() {
                let _ = gate.recv_timeout(WAIT);
            }
            if self.refuse.load(Ordering::Relaxed) {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            Ok(())
        }
    }

    fn bypass() -> AppRoutingPolicy {
        AppRoutingPolicy {
            uids: HashSet::from([A]),
            ..Default::default()
        }
    }

    struct Device {
        fd: Tun,
        bind: Arc<Bind>,
        events: mpsc::UnboundedReceiver<SocketPurpose>,
    }
    impl Device {
        async fn start(e: &EmbeddedEngine) -> Self {
            let (events, rx) = mpsc::unbounded_channel();
            let bind = Arc::new(Bind {
                events,
                refuse: false.into(),
                pause: Default::default(),
            });
            let (mut cfg, fd) = pair(Protect::new());
            cfg.protector = bind.clone();
            fd.set_nonblocking(true).unwrap();
            e.start_tunnel(cfg).await.unwrap();
            Self {
                // SOCK_SEQPACKET short reads mean end-of-record, not an empty receive queue.
                fd: Tun::from_std(std::os::fd::OwnedFd::from(fd).into()).unwrap(),
                bind,
                events: rx,
            }
        }
        async fn purpose(&mut self, expected: SocketPurpose) {
            assert_eq!(
                timeout(WAIT, self.events.recv())
                    .await
                    .expect("no physical socket admission"),
                Some(expected)
            );
        }
        async fn recv(&mut self, proto: u8, port: u16) -> Vec<u8> {
            timeout(WAIT, async {
                let mut packet = [0; 1500];
                loop {
                    let n = self.fd.recv(&mut packet).await.unwrap();
                    let ip = wire::parse_ip(&packet[..n]).unwrap();
                    let data = &packet[ip.payload];
                    if ip.proto == proto && data[2..4] == port.to_be_bytes() {
                        return data.to_vec();
                    }
                }
            })
            .await
            .unwrap_or_else(|_| panic!("missing TUN response for {proto}/{port}"))
        }
        async fn syn(&self, port: u16, dst: SocketAddr) {
            self.fd
                .send(&tcp_packet(port, dst, 100, 0, tcp::SYN, b""))
                .await
                .unwrap();
        }
        async fn connect(&mut self, port: u16, dst: SocketAddr, bytes: &[u8]) -> u32 {
            self.syn(port, dst).await;
            let (syn, _) = tcp::parse(&self.recv(6, port).await).unwrap();
            assert_eq!(
                (syn.flags & (tcp::SYN | tcp::ACK), syn.ack),
                (tcp::SYN | tcp::ACK, 101)
            );
            let ack = syn.seq.wrapping_add(1);
            self.fd
                .send(&tcp_packet(port, dst, 101, ack, tcp::ACK, bytes))
                .await
                .unwrap();
            ack
        }
        async fn send(&mut self, port: u16, dst: SocketAddr, bytes: &[u8]) {
            let mut packet = [0; 1500];
            let n = udp::emit_packet(
                &mut packet,
                (CLIENT.parse::<std::net::IpAddr>().unwrap(), port).into(),
                dst,
                bytes,
            )
            .unwrap();
            self.fd.send(&packet[..n]).await.unwrap();
        }
        async fn echo(&mut self, port: u16, server: &UdpSocket) -> SocketAddr {
            self.send(port, server.local_addr().unwrap(), b"hello")
                .await;
            let mut buf = [0; 20];
            let (n, peer) = timeout(WAIT, server.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"hello");
            server.send_to(b"reply", peer).await.unwrap();
            assert!(self.recv(17, port).await.ends_with(b"reply"));
            peer
        }
        async fn open(
            &mut self,
            server: &TcpListener,
            port: u16,
            purpose: SocketPurpose,
        ) -> (TcpStream, u32) {
            let ack = self.connect(port, server.local_addr().unwrap(), b"a").await;
            self.purpose(purpose).await;
            let (mut stream, _) = timeout(WAIT, server.accept()).await.unwrap().unwrap();
            assert_eq!(
                timeout(WAIT, stream.read_u8()).await.unwrap().unwrap(),
                b'a'
            );
            (stream, ack)
        }
    }

    #[tokio::test]
    async fn bare_wide_rules_survive_save_and_match_tls_and_projected_udp() {
        if crate::test_support::run_exact_in_child(
            "HONK_EMBED_CHILD",
            "embed::tests::tcp::app::bare_wide_rules_survive_save_and_match_tls_and_projected_udp",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let opts = options(dir.path());
        let ip = physical_ip();
        std::fs::write(
            dir.path().join("hosts.rules"),
            format!("full:predicate300.test {ip}\n"),
        )
        .unwrap();
        let document = |count| {
            format!(
                "global {{\n data_dir: '{}'\n dial_mode: 'domain++'\n}}\ndns {{ use_host: 'hosts.rules'\n routing {{ request {{ fallback: reject }} }} }}\n{}",
                dir.path().display(),
                crate::routing::tests::domain_rules(count)
            )
        };
        let text = document(300);
        std::fs::write(&opts.initial_config, &text).unwrap();
        let engine = EmbeddedEngine::open(opts).await.unwrap();
        let _tracking = engine.enable_connection_tracking();
        let router = engine.api_router();
        let check_info = |body: &Value| {
            let items = body["diagnostics"].as_array().unwrap();
            assert_eq!(
                items
                    .iter()
                    .filter(
                        |d| d["code"] == "datapath-nfqueue-auto-disabled" && d["level"] == "info"
                    )
                    .count(),
                1,
                "{items:?}"
            );
        };
        let initial = ok(&router, Method::GET, "/api/v1/config", None).await;
        check_info(&initial);
        let validate = async |content: &str| {
            ok(
                &router,
                Method::POST,
                "/api/v1/config/validate",
                Some(json!({"mode":"full","sources":[{"id":"main","content":content}]})),
            )
            .await
        };
        let valid = validate(&text).await;
        assert_eq!(valid["valid"], true, "{valid}");
        check_info(&valid);
        let mut tun = Device::start(&engine).await;
        let epoch = engine.subscribe_tunnel_state().borrow().clone();
        let listener = TcpListener::bind((ip, 0)).await.unwrap();
        let name = "predicate300.test";
        let hello = crate::control::quic::test_utils::build_client_hello(Some(name));
        let record = [
            &[0x16, 3, 1][..],
            &(hello.len() as u16).to_be_bytes(),
            &hello,
        ]
        .concat();
        tun.connect(43100, listener.local_addr().unwrap(), &record)
            .await;
        tun.purpose(RuleDirect).await;
        let (mut stream, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
        let mut received = vec![0; record.len()];
        timeout(WAIT, stream.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, record);
        let matched = |network: &str| {
            engine
                .inner
                .tracker
                .snapshot()
                .iter()
                .any(|r| r.network == network && r.rule_payload == name)
        };
        assert!(
            matched("tcp"),
            "TLS SNI must select predicate 300 before DNS"
        );
        tun.send(
            43101,
            "198.51.100.53:53".parse().unwrap(),
            &honk_dns::wire::build_dns_query(name, 1),
        )
        .await;
        assert!(tun.recv(17, 43101).await.ends_with(&ip.octets()));
        // Move the learned name to another word; the new generation must rematch
        // stored DNS owners rather than reading stale bits from the previous router.
        let replacement = document(350)
            .replace("predicate300.test", "temporary.test")
            .replace("predicate350.test", name)
            .replace("temporary.test", "predicate350.test");
        let source = &initial["sources"][0];
        let (status, op) = send(
            &router,
            Method::PUT,
            &format!("/api/v1/config/sources/{}", source["id"].as_str().unwrap()),
            Some(json!({"content":replacement})),
            source["content_sha256"].as_str(),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{op}");
        terminal(&router, op).await;
        let after = ok(&router, Method::GET, "/api/v1/config", None).await;
        assert_ne!(after["generation_id"], initial["generation_id"]);
        check_info(&after);
        assert_eq!(*engine.subscribe_tunnel_state().borrow(), epoch);
        let echo = UdpSocket::bind((ip, 0)).await.unwrap();
        tun.echo(43102, &echo).await;
        assert!(
            matched("udp"),
            "projected IP must select predicate 350 without SNI"
        );
        engine.stop_tunnel().await.unwrap();
        engine.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn hot_switch_drains_only_changed_owners_without_reopening_tun() {
        if crate::test_support::run_exact_in_child(
            "HONK_EMBED_CHILD",
            "embed::tests::tcp::app::hot_switch_drains_only_changed_owners_without_reopening_tun",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let e = EmbeddedEngine::open(options(dir.path())).await.unwrap();
        let _tracking = e.enable_connection_tracking();
        let flows = match &e.inner.life.lock().await.mode {
            Mode::Live(l) => l.state.observation.core.flows.clone(),
            _ => unreachable!(),
        };
        flows.set_recording(true);
        let (slow, mut pending) = mpsc::unbounded_channel();
        let calls = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let record = calls.clone();
        e.set_uid_resolver(Some(Arc::new(move |proto, src, dst| {
            assert_eq!(thread::current().name(), Some("honk-uid"));
            record.lock().push((proto, src.port(), dst));
            match src.port() {
                40002 | 44002 => Some(B),
                40003 => None,
                40004 => Some(u32::MAX),
                40005 => {
                    let (release, wait) = std::sync::mpsc::channel();
                    slow.send(release).unwrap();
                    wait.recv_timeout(WAIT).ok()
                }
                _ => Some(A),
            }
        })))
        .await;
        assert_eq!(
            e.replace_app_routing_policy(Some(bypass())).await.unwrap(),
            1
        );
        let mut tun = Device::start(&e).await;
        let state = e.subscribe_tunnel_state();
        let epoch = state.borrow().clone();
        let ip = physical_ip();
        let tcp = TcpListener::bind((ip, 0)).await.unwrap();
        let udp = UdpSocket::bind((ip, 0)).await.unwrap();
        let (mut b, ack) = tun.open(&tcp, 40002, RuleDirect).await;
        let peer = tun.echo(40002, &udp).await;
        tun.purpose(RuleDirect).await;
        let rows = |uid| {
            e.inner
                .tracker
                .snapshot()
                .into_iter()
                .filter(|r| r.owner_uid == Some(uid))
                .map(|r| r.id)
                .collect::<HashSet<_>>()
        };
        let b_ids = rows(B);
        assert_eq!(b_ids.len(), 2);
        for (index, purpose, policy) in [
            (0, AppDirect, Some(AppRoutingPolicy::default())),
            (
                1,
                RuleDirect,
                Some(AppRoutingPolicy {
                    mode: AppRoutingMode::ProxyOnlyListed,
                    uids: HashSet::from([B]),
                    ..Default::default()
                }),
            ),
            (2, AppDirect, None),
        ] {
            let (mut a, _) = tun.open(&tcp, 41000 + index, purpose).await;
            tun.echo(40001, &udp).await;
            tun.purpose(purpose).await;
            let active = rows(A);
            assert_eq!(active.len(), 2);
            for id in active {
                assert_eq!(flows.test_detail(&id)["input"]["uid"], A);
            }
            assert_eq!(
                e.replace_app_routing_policy(policy).await.unwrap(),
                u64::from(index) + 2
            );
            assert!(rows(A).is_empty(), "stale UID A after replacement");
            assert_eq!(rows(B), b_ids);
            assert_eq!(*state.borrow(), epoch);
            assert_eq!(timeout(WAIT, a.read(&mut [0])).await.unwrap().unwrap(), 0);
            assert_eq!(tun.echo(40002, &udp).await, peer);
            tun.fd
                .send(&tcp_packet(
                    40002,
                    tcp.local_addr().unwrap(),
                    102 + u32::from(index),
                    ack,
                    tcp::ACK,
                    b"b",
                ))
                .await
                .unwrap();
            assert_eq!(timeout(WAIT, b.read_u8()).await.unwrap().unwrap(), b'b');
            assert!(tun.events.try_recv().is_err());
        }
        assert_eq!(calls.lock().len(), 8, "only one UID lookup per new owner");
        // Disabled: observation stays asynchronous. Enabling must reuse this in-flight result.
        tun.send(40005, udp.local_addr().unwrap(), b"pending").await;
        let release = timeout(WAIT, pending.recv()).await.unwrap().unwrap();
        assert_eq!(
            timeout(WAIT, udp.recv(&mut [0; 16]))
                .await
                .unwrap()
                .unwrap(),
            7
        );
        tun.purpose(RuleDirect).await;
        let mut switch = Box::pin(e.replace_app_routing_policy(Some(bypass())));
        assert!(
            timeout(Duration::from_millis(30), &mut switch)
                .await
                .is_err()
        );
        // Cancellation of the host waiter cannot abandon the publication or drain.
        drop(switch);
        release.send(A).unwrap();
        assert_eq!(
            e.replace_app_routing_policy(Some(bypass())).await.unwrap(),
            6
        );
        assert!(rows(A).is_empty());
        for port in [40003, 40004] {
            tun.echo(port, &udp).await;
            tun.purpose(RuleDirect).await;
        }
        // The blocking resolver is parked, but a live owner still gets both pump turns.
        tun.send(40005, udp.local_addr().unwrap(), b"slow").await;
        let release = timeout(WAIT, pending.recv()).await.unwrap().unwrap();
        assert_eq!(
            timeout(Duration::from_secs(1), tun.echo(40002, &udp))
                .await
                .unwrap(),
            peer
        );
        assert!(tun.events.try_recv().is_err());
        release.send(A).unwrap();
        tun.purpose(AppDirect).await;
        assert_eq!(
            timeout(WAIT, udp.recv(&mut [0; 16]))
                .await
                .unwrap()
                .unwrap(),
            4
        );
        assert_eq!(calls.lock().len(), 12);
        // A global block overrides B's ordinary direct route but not A's bypass.
        let target = json!({"kind":"node","id":honk_config::config::BLOCK_NODE_ID});
        let mode = ok(
            &e.api_router(),
            Method::PUT,
            "/api/v1/x-honk/runtime/mode",
            Some(json!({"mode":"global","target":target})),
        )
        .await;
        assert_eq!(mode["mode"], "global");
        tun.connect(44002, tcp.local_addr().unwrap(), b"b").await;
        timeout(WAIT, async {
            loop {
                if tcp::parse(&tun.recv(6, 44002).await).unwrap().0.flags & tcp::RST != 0 {
                    break;
                }
            }
        })
        .await
        .unwrap();
        let (_a, _) = tun.open(&tcp, 44001, AppDirect).await;
        assert_eq!(*state.borrow(), epoch);
        // A 53 lookup has a task but no UDP lease yet. Stop must cancel that task too.
        tun.send(
            40005,
            (ip, 53).into(),
            &honk_dns::wire::build_dns_query("pending.test", 1),
        )
        .await;
        let release = timeout(WAIT, pending.recv()).await.unwrap().unwrap();
        let (first, second, stop) = timeout(Duration::from_secs(10), async {
            tokio::join!(
                e.replace_app_routing_policy(None),
                e.replace_app_routing_policy(Some(bypass())),
                e.stop_tunnel()
            )
        })
        .await
        .unwrap();
        if let (Ok(first), Ok(second)) = (&first, &second) {
            assert_ne!(first, second);
        }
        stop.unwrap(); // includes the zero-budget postcondition
        release.send(A).unwrap();
        assert!(e.inner.tracker.snapshot().is_empty());
        e.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn bypass_precedes_rules_and_both_dns_interceptors_and_never_retries_unbound() {
        if crate::test_support::run_exact_in_child(
            "HONK_EMBED_CHILD",
            "embed::tests::tcp::app::bypass_precedes_rules_and_both_dns_interceptors_and_never_retries_unbound",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let opts = options(dir.path());
        let config = std::fs::read_to_string(&opts.initial_config)
            .unwrap()
            .replace("fallback: direct", "dport(53) -> direct\n fallback: block");
        std::fs::write(
            &opts.initial_config,
            format!("{config}\ndns {{ routing {{ request {{ fallback: reject }} }} }}\n"),
        )
        .unwrap();
        let e = EmbeddedEngine::open(opts).await.unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let lookups = calls.clone();
        e.set_uid_resolver(Some(Arc::new(move |_, src, _| {
            lookups.fetch_add(1, Ordering::Relaxed);
            Some(if src.port() % 2 == 1 { A } else { B })
        })))
        .await;
        let mut tun = Device::start(&e).await;
        e.replace_app_routing_policy(Some(bypass())).await.unwrap();
        let ip = physical_ip();
        let udp = UdpSocket::bind((ip, 0)).await.unwrap();
        let tcp = TcpListener::bind((ip, 0)).await.unwrap();
        let (_live, _) = tun.open(&tcp, 41001, AppDirect).await;
        tun.echo(41001, &udp).await;
        tun.purpose(AppDirect).await;
        // Same destinations, but B still hits the fallback block.
        tun.send(41002, udp.local_addr().unwrap(), b"blocked").await;
        tun.connect(41002, tcp.local_addr().unwrap(), b"blocked")
            .await;
        let dst = (ip, 53).into();
        let query = honk_dns::wire::build_dns_query("policy.test", 1);
        let frame = [&(query.len() as u16).to_be_bytes()[..], &query].concat();
        tun.send(42002, dst, &query).await;
        let packet = tun.recv(17, 42002).await;
        let (from, to, payload) = udp::parse(&packet).unwrap();
        assert_eq!((from, to), (53, 42002));
        assert_eq!(&packet[payload][..2], &query[..2]);
        assert_ne!(packet[10] & 128, 0);
        tun.connect(42002, dst, &frame).await;
        loop {
            let packet = tun.recv(6, 42002).await;
            let (head, n) = tcp::parse(&packet).unwrap();
            assert_eq!(head.flags & tcp::RST, 0);
            if packet.len() > n {
                assert_eq!(&packet[n + 2..n + 4], &query[..2]);
                assert_ne!(packet[n + 4] & 128, 0);
                break;
            }
        }
        assert!(tun.events.try_recv().is_err());
        tun.bind.refuse.store(true, Ordering::Relaxed);
        // Valid DNS from A reaches physical admission, not the local rejector.
        tun.send(42001, dst, &query).await;
        tun.purpose(AppDirect).await;
        tun.syn(42001, dst).await;
        tun.purpose(AppDirect).await;
        tun.send(43001, udp.local_addr().unwrap(), b"refused").await;
        tun.purpose(AppDirect).await;
        tun.syn(43001, tcp.local_addr().unwrap()).await;
        tun.purpose(AppDirect).await;
        let mut buf = [0; 1500];
        tokio::select! {
            result=udp.recv_from(&mut buf)=>panic!("bypassed block/bind refusal: {result:?}"),
            result=tcp.accept()=>panic!("bypassed block/bind refusal: {result:?}"),
            event=tun.events.recv()=>panic!("unexpected retry {event:?}"),
            _=tokio::time::sleep(Duration::from_millis(100))=>{}
        }
        assert_eq!(calls.load(Ordering::Relaxed), 10);
        e.stop_tunnel().await.unwrap();
        e.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn completed_app_tcp_does_not_hold_policy_through_time_wait() {
        if crate::test_support::run_exact_in_child(
            "HONK_EMBED_CHILD",
            "embed::tests::tcp::app::completed_app_tcp_does_not_hold_policy_through_time_wait",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let e = EmbeddedEngine::open(options(dir.path())).await.unwrap();
        let _tracking = e.enable_connection_tracking();
        let flows = match &e.inner.life.lock().await.mode {
            Mode::Live(l) => l.state.observation.core.flows.clone(),
            _ => unreachable!(),
        };
        flows.set_recording(true);
        e.set_uid_resolver(Some(Arc::new(|_, _, _| Some(A)))).await;
        e.replace_app_routing_policy(Some(bypass())).await.unwrap();
        let mut tun = Device::start(&e).await;
        let tcp = TcpListener::bind((physical_ip(), 0)).await.unwrap();
        let dst = tcp.local_addr().unwrap();
        let (mut peer, _) = tun.open(&tcp, 41001, AppDirect).await;
        let row = e.inner.tracker.snapshot().pop().unwrap();
        assert_eq!(row.owner_uid, Some(A));
        peer.shutdown().await.unwrap();
        let ack = loop {
            let (h, _) = tcp::parse(&tun.recv(6, 41001).await).unwrap();
            assert_eq!(h.flags & tcp::RST, 0);
            if h.flags & tcp::FIN != 0 {
                break h.seq.wrapping_add(1);
            }
        };
        let fin = tcp_packet(41001, dst, 102, ack, tcp::FIN | tcp::ACK, b"");
        // A duplicate FIN is still answered by the original TIME_WAIT entry after the switch.
        for duplicate in [false, true] {
            if duplicate {
                timeout(WAIT, async {
                    while flows.test_detail(&row.id)["state"] != "closed" {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
                timeout(Duration::from_secs(1), e.replace_app_routing_policy(None))
                    .await
                    .expect("policy waited for TIME_WAIT")
                    .unwrap();
                assert_eq!(e.inner.tracker.snapshot()[0].id, row.id);
            }
            tun.fd.send(&fin).await.unwrap();
            let (h, _) = tcp::parse(&tun.recv(6, 41001).await).unwrap();
            assert_eq!(
                (h.flags & (tcp::RST | tcp::FIN | tcp::ACK), h.ack),
                (tcp::ACK, 103)
            );
        }
        e.stop_tunnel().await.unwrap();
        e.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn udp53_reuses_app_owner_until_policy_retirement() {
        if crate::test_support::run_exact_in_child(
            "HONK_EMBED_CHILD",
            "embed::tests::tcp::app::udp53_reuses_app_owner_until_policy_retirement",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let opts = options(dir.path());
        writeln!(
            std::fs::OpenOptions::new()
                .append(true)
                .open(&opts.initial_config)
                .unwrap(),
            "dns {{ routing {{ request {{ fallback: reject }} }} }}"
        )
        .unwrap();
        let e = EmbeddedEngine::open(opts).await.unwrap();
        let _tracking = e.enable_connection_tracking();
        let calls = Arc::new(AtomicUsize::new(0));
        let lookups = calls.clone();
        let dst: SocketAddr = "127.0.0.77:53".parse().unwrap();
        e.set_uid_resolver(Some(Arc::new(move |proto, src, target| {
            assert_eq!((proto, src.port(), target), (17, 42001, dst));
            lookups.fetch_add(1, Ordering::Relaxed);
            Some(A)
        })))
        .await;
        e.replace_app_routing_policy(Some(bypass())).await.unwrap();
        let mut tun = Device::start(&e).await;
        let query = honk_dns::wire::build_dns_query("reuse.test", 1);
        // An unconnected loopback UDP sender does not require a privileged DNS listener.
        let mut owner = None;
        for count in 1..=3 {
            tun.send(42001, dst, &query).await;
            let row = timeout(WAIT, async {
                loop {
                    if let [row] = &e.inner.tracker.snapshot()[..]
                        && row.upload >= count * query.len() as u64
                    {
                        assert_eq!(row.rule, "AppDirect");
                        assert_eq!(row.owner_uid, Some(A));
                        break row.id.clone();
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("UDP/53 must forward the query through one direct endpoint");
            assert_eq!(owner.get_or_insert_with(|| row.clone()), &row);
            assert_eq!(
                calls.load(Ordering::Relaxed),
                1,
                "UDP/53 follower re-resolved UID"
            );
        }
        e.replace_app_routing_policy(Some(AppRoutingPolicy::default()))
            .await
            .unwrap();
        assert!(e.inner.tracker.snapshot().is_empty());
        tun.send(42001, dst, &query).await;
        let response = tun.recv(17, 42001).await;
        assert_ne!(response[10] & 128, 0);
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        e.stop_tunnel().await.unwrap();
        e.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn reversing_a_binding_initializer_fences_its_first_send() {
        if crate::test_support::run_exact_in_child(
            "HONK_EMBED_CHILD",
            "embed::tests::tcp::app::reversing_a_binding_initializer_fences_its_first_send",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let e = EmbeddedEngine::open(options(dir.path())).await.unwrap();
        e.set_uid_resolver(Some(Arc::new(|_, _, _| Some(A)))).await;
        let mut tun = Device::start(&e).await;
        e.replace_app_routing_policy(Some(bypass())).await.unwrap();
        let udp = UdpSocket::bind((physical_ip(), 0)).await.unwrap();
        let (release, hold) = std::sync::mpsc::channel();
        *tun.bind.pause.lock() = Some(hold);
        for _ in 0..2 {
            tun.send(41001, udp.local_addr().unwrap(), b"stale").await;
        }
        tun.purpose(AppDirect).await;
        timeout(WAIT, e.replace_app_routing_policy(None))
            .await
            .unwrap()
            .unwrap();
        release.send(()).unwrap();
        tun.echo(41001, &udp).await;
        tun.purpose(RuleDirect).await;
        assert!(
            timeout(Duration::from_millis(100), udp.recv(&mut [0; 32]))
                .await
                .is_err()
        );
        e.stop_tunnel().await.unwrap();
        e.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn stop_tunnel_does_not_wait_for_8s_app_policy_drain() {
        if crate::test_support::run_exact_in_child(
            "HONK_EMBED_CHILD",
            "embed::tests::tcp::app::stop_tunnel_does_not_wait_for_8s_app_policy_drain",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let e = EmbeddedEngine::open(options(dir.path())).await.unwrap();
        let (slow_tx, mut slow_rx) = mpsc::unbounded_channel();
        e.set_uid_resolver(Some(Arc::new(move |_, src, _| {
            if src.port() == 45001 {
                let (release, wait) = std::sync::mpsc::channel();
                let _ = slow_tx.send(release);
                // Hold the UID lookup for up to 10s so replace_app_routing_policy stalls in drain.
                wait.recv_timeout(Duration::from_secs(10)).ok()
            } else {
                Some(A)
            }
        })))
        .await;
        let mut tun = Device::start(&e).await;
        let tcp = TcpListener::bind((physical_ip(), 0)).await.unwrap();
        // Open a flow while policy is None so its UID lookup parks on the slow resolver.
        let (_server_stream, _) = tun.open(&tcp, 45001, RuleDirect).await;
        let mut swap = Box::pin(e.replace_app_routing_policy(Some(bypass())));
        // Poll swap first so replace_app_routing_policy is spawned, subscribed to tunnel_stop,
        // and genuinely stalled inside the 8s UID retirement drain (non-masked).
        assert!(
            timeout(Duration::from_millis(50), &mut swap).await.is_err(),
            "replace_app_routing_policy returned instead of stalling inside 8s UID drain"
        );
        let release = timeout(WAIT, slow_rx.recv())
            .await
            .expect("slow resolver did not receive flow 45001 lookup")
            .unwrap();

        // While replace_app_routing_policy is stalled in the 8s drain, stop_tunnel() must return
        // promptly (< 500ms) and abort the in-flight policy swap with Err.
        let started = Instant::now();
        let stop_res = timeout(Duration::from_secs(2), e.stop_tunnel())
            .await
            .expect("stop_tunnel blocked behind 8s app policy drain");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "stop_tunnel waited {elapsed:?} for app policy drain"
        );
        stop_res.unwrap();
        let swap_err = timeout(Duration::from_secs(1), swap)
            .await
            .expect("aborted policy swap did not finish promptly")
            .unwrap_err();
        assert!(
            swap_err.to_string().contains("tunnel stopped"),
            "unexpected policy abort error: {swap_err:#}"
        );
        let _ = release.send(A);
        e.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn stop_tunnel_aborts_policy_swap_racing_exit_ip_drain() {
        if crate::test_support::run_exact_in_child(
            "HONK_EMBED_CHILD",
            "embed::tests::tcp::app::stop_tunnel_aborts_policy_swap_racing_exit_ip_drain",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let e = EmbeddedEngine::open(options(dir.path())).await.unwrap();
        let (slow_tx, mut slow_rx) = mpsc::unbounded_channel();
        e.set_uid_resolver(Some(Arc::new(move |_, src, _| {
            if src.port() == 45002 {
                let (release, wait) = std::sync::mpsc::channel();
                let _ = slow_tx.send(release);
                wait.recv_timeout(Duration::from_secs(10)).ok()
            } else {
                Some(A)
            }
        })))
        .await;
        let mut tun = Device::start(&e).await;
        let tcp = TcpListener::bind((physical_ip(), 0)).await.unwrap();
        let (_server_stream, _) = tun.open(&tcp, 45002, RuleDirect).await;

        let state = match &e.inner.life.lock().await.mode {
            Mode::Live(l) => Arc::clone(&l.state),
            _ => panic!("expected live mode"),
        };
        let drain_hold =
            crate::native_api::exit_ip::tests::hold_drain(&state.observation.exit_ip).await;
        let before_stop = *e.inner.tunnel_stop.borrow();
        let mut stop_watch = e.inner.tunnel_stop.subscribe();

        // Start stop_tunnel(): it bumps tunnel_stop once and then parks inside
        // exit_ip.cancel_and_drain() waiting on `drain_hold`.
        let stop_task = tokio::spawn({
            let inner = Arc::clone(&e.inner);
            async move { EmbeddedEngine { inner }.stop_tunnel().await }
        });
        timeout(WAIT, stop_watch.wait_for(|&v| v != before_stop))
            .await
            .expect("stop_tunnel did not issue initial tunnel_stop bump")
            .unwrap();

        // Now race replace_app_routing_policy() AFTER the first tunnel_stop bump while
        // stop_tunnel() is still parked in exit_ip.cancel_and_drain().
        let mut swap = Box::pin(e.replace_app_routing_policy(Some(bypass())));
        assert!(
            timeout(Duration::from_millis(50), &mut swap).await.is_err(),
            "replace_app_routing_policy should be parked in flow 45002 drain"
        );
        let release = timeout(WAIT, slow_rx.recv())
            .await
            .expect("slow resolver did not receive flow 45002 lookup")
            .unwrap();

        // Release exit_ip drain: stop_tunnel() re-acquires `life`, bumps tunnel_stop a second
        // time, and runs live.stop() which clears app_routes. The racing swap must return Err.
        drop(drain_hold);
        timeout(WAIT, stop_task)
            .await
            .expect("stop_tunnel did not finish")
            .unwrap()
            .unwrap();
        let swap_err = timeout(WAIT, swap)
            .await
            .expect("racing policy swap did not finish")
            .unwrap_err();
        assert!(
            swap_err.to_string().contains("tunnel stopped"),
            "racing policy swap must fail cleanly instead of returning Ok for a wiped policy: {swap_err:#}"
        );
        let _ = release.send(A);
        e.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn live_stop_clears_app_routes_and_caps_embedded_wireguard_memory() {
        if crate::test_support::run_exact_in_child(
            "HONK_EMBED_CHILD",
            "embed::tests::tcp::app::live_stop_clears_app_routes_and_caps_embedded_wireguard_memory",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let opts = options(dir.path());
        // Default tun_memory_budget_bytes is 24 MiB -> targeted wireguard_memory cap is 12 MiB.
        let expected_wg_mem = (opts.tun_memory_budget_bytes as u64 / 2).clamp(8 << 20, 64 << 20);
        let e = EmbeddedEngine::open(opts).await.unwrap();
        // B4: init_memory_share is a OnceLock that returns Ok(()) iff called with the exact installed cap.
        assert!(
            honk_outbound::proxy::wireguard::init_memory_share(expected_wg_mem).is_ok(),
            "embedded Live::new did not apply targeted wireguard_memory cap ({expected_wg_mem})"
        );
        e.set_uid_resolver(Some(Arc::new(|_, _, _| Some(A)))).await;
        e.replace_app_routing_policy(Some(bypass())).await.unwrap();

        // Session 1: UID A is bypassed (AppDirect).
        let mut tun1 = Device::start(&e).await;
        let udp = UdpSocket::bind((physical_ip(), 0)).await.unwrap();
        tun1.echo(46001, &udp).await;
        tun1.purpose(AppDirect).await;
        e.stop_tunnel().await.unwrap();
        drop(tun1);

        // H-NEW-4: Live::stop() must clear process-wide app_routes before any next session starts.
        // Session 2 without re-installing policy: UID A must route as RuleDirect, NOT AppDirect.
        let mut tun2 = Device::start(&e).await;
        tun2.echo(46002, &udp).await;
        tun2.purpose(RuleDirect).await;
        e.stop_tunnel().await.unwrap();
        e.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn app_direct_virtual_tun_dns_forwards_udp_and_tcp_wire_to_fallback_dns() {
        if crate::test_support::run_exact_in_child(
            "HONK_EMBED_CHILD",
            "embed::tests::tcp::app::app_direct_virtual_tun_dns_forwards_udp_and_tcp_wire_to_fallback_dns",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let opts = options(dir.path());
        // Reject ALL proxy DNS rules so any AppDirect DNS leak into honk's DNS engine would fail.
        writeln!(
            std::fs::OpenOptions::new()
                .append(true)
                .open(&opts.initial_config)
                .unwrap(),
            "dns {{ routing {{ request {{ fallback: reject }} }} }}"
        )
        .unwrap();
        let e = EmbeddedEngine::open(opts).await.unwrap();
        e.set_uid_resolver(Some(Arc::new(|_, _, _| Some(A)))).await;
        e.replace_app_routing_policy(Some(bypass())).await.unwrap();

        let ip = physical_ip();
        // Bind mock UDP + TCP DNS server on the exact same physical (ip, port).
        let (mock_tcp, mock_udp) = {
            let mut bound = None;
            for _ in 0..32 {
                let tcp = TcpListener::bind((ip, 0)).await.unwrap();
                let addr = tcp.local_addr().unwrap();
                if let Ok(udp) = UdpSocket::bind(addr).await {
                    bound = Some((tcp, udp));
                    break;
                }
            }
            bound.expect("failed to bind paired UDP+TCP mock fallback DNS server")
        };
        let fallback_addr = mock_tcp.local_addr().unwrap();
        let virtual_dns_ip: std::net::IpAddr = "172.19.0.2".parse().unwrap();

        let build_reply = |query: &[u8], qtype: u16, rdata: &[u8]| -> Vec<u8> {
            let mut resp = query.to_vec();
            resp[2] = 0x81;
            resp[3] = 0x80;
            resp[6] = 0x00;
            resp[7] = 0x01;
            resp.extend_from_slice(&[0xc0, 0x0c]);
            resp.extend_from_slice(&qtype.to_be_bytes());
            resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x3c]);
            resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            resp.extend_from_slice(rdata);
            resp
        };

        let udp_server = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, peer) = mock_udp.recv_from(&mut buf).await.unwrap();
            let reply = build_reply(&buf[..n], 16, b"\x07ok-txt!");
            mock_udp.send_to(&reply, peer).await.unwrap();
        });
        let tcp_server = tokio::spawn(async move {
            let (mut stream, _) = mock_tcp.accept().await.unwrap();
            let len = stream.read_u16().await.unwrap() as usize;
            let mut query = vec![0u8; len];
            stream.read_exact(&mut query).await.unwrap();
            let reply = build_reply(&query, 65, &[0x00, 0x01, 0x00]);
            stream.write_u16(reply.len() as u16).await.unwrap();
            stream.write_all(&reply).await.unwrap();
        });

        let (events, rx) = mpsc::unbounded_channel();
        let bind = Arc::new(Bind {
            events,
            refuse: false.into(),
            pause: Default::default(),
        });
        let (mut cfg, fd) = pair(Protect::new());
        cfg.protector = bind.clone();
        cfg.fallback_dns = vec![fallback_addr];
        cfg.virtual_dns_ips = vec![virtual_dns_ip];
        fd.set_nonblocking(true).unwrap();
        e.start_tunnel(cfg).await.unwrap();
        let mut tun = Device {
            fd: Tun::from_std(std::os::fd::OwnedFd::from(fd).into()).unwrap(),
            bind,
            events: rx,
        };

        // 1. AppDirect UDP/53 TXT query to virtual TUN DNS IP forwards raw wire to fallback_dns.
        let txt_query = honk_dns::wire::build_dns_query("txt.appdirect.test", 16);
        tun.send(47100, (virtual_dns_ip, 53).into(), &txt_query)
            .await;
        tun.purpose(AppDirect).await;
        let udp_reply_pkt = tun.recv(17, 47100).await;
        let (src_port, dst_port, payload) = udp::parse(&udp_reply_pkt).unwrap();
        assert_eq!((src_port, dst_port), (53, 47100));
        let dns_udp = &udp_reply_pkt[payload];
        assert_eq!(&dns_udp[..2], &txt_query[..2]);
        assert_eq!(dns_udp[3] & 0x0f, 0, "expected NOERROR TXT reply");
        assert!(
            dns_udp.windows(7).any(|w| w == b"ok-txt!"),
            "TXT rdata lost in AppDirect virtual UDP DNS forward"
        );
        timeout(WAIT, udp_server).await.unwrap().unwrap();

        // 2. AppDirect TCP/53 HTTPS query to virtual TUN DNS IP forwards RFC 7766 wire to fallback_dns.
        let https_query = honk_dns::wire::build_dns_query("https.appdirect.test", 65);
        let tcp_frame = [&(https_query.len() as u16).to_be_bytes()[..], &https_query].concat();
        tun.connect(47101, (virtual_dns_ip, 53).into(), &tcp_frame)
            .await;
        tun.purpose(AppDirect).await;
        let mut tcp_buf = Vec::new();
        let dns_tcp = loop {
            let pkt = tun.recv(6, 47101).await;
            let (head, offset) = tcp::parse(&pkt).unwrap();
            assert_eq!(head.flags & tcp::RST, 0);
            tcp_buf.extend_from_slice(&pkt[offset..]);
            if tcp_buf.len() >= 2 {
                let dns_len = u16::from_be_bytes([tcp_buf[0], tcp_buf[1]]) as usize;
                if tcp_buf.len() >= 2 + dns_len {
                    break tcp_buf[2..2 + dns_len].to_vec();
                }
            }
        };
        assert_eq!(&dns_tcp[..2], &https_query[..2]);
        assert_eq!(dns_tcp[3] & 0x0f, 0, "expected NOERROR HTTPS reply");
        assert_eq!(dns_tcp[7], 1, "expected 1 HTTPS answer record");
        timeout(WAIT, tcp_server).await.unwrap().unwrap();

        // 3. AppDirect non-53 TCP/80 to virtual TUN DNS IP receives local RST with zero WAN sockets.
        tun.syn(47102, (virtual_dns_ip, 80).into()).await;
        let rst_pkt = tun.recv(6, 47102).await;
        let (rst_head, _) = tcp::parse(&rst_pkt).unwrap();
        assert_ne!(
            rst_head.flags & tcp::RST,
            0,
            "expected local TCP RST on virtual_dns_ip:80"
        );
        assert!(
            tun.events.try_recv().is_err(),
            "non-53 TCP to virtual DNS leaked to physical socket"
        );

        // 4. AppDirect non-53 UDP/80 to virtual TUN DNS IP refuses locally (ICMP Port Unreachable) with zero WAN sockets.
        tun.send(47103, (virtual_dns_ip, 80).into(), b"nope").await;
        timeout(WAIT, async {
            let mut packet = [0u8; 1500];
            loop {
                let n = tun.fd.recv(&mut packet).await.unwrap();
                let ip_hdr = wire::parse_ip(&packet[..n]).unwrap();
                if ip_hdr.proto == 1 {
                    let icmp = &packet[ip_hdr.payload];
                    assert_eq!((icmp[0], icmp[1]), (3, 3), "expected ICMP Port Unreachable");
                    break;
                }
            }
        })
        .await
        .expect("expected local ICMP Port Unreachable for non-53 UDP to virtual DNS IP");
        assert!(
            tun.events.try_recv().is_err(),
            "non-53 UDP to virtual DNS leaked to physical socket"
        );

        // 5. Empty fallback_dns returns RFC 1035 SERVFAIL on both UDP/53 and TCP/53 without dialing virtual_dns_ip.
        e.network_changed(vec![]).await.unwrap();
        let sf_udp_q = honk_dns::wire::build_dns_query("servfail.udp.test", 1);
        tun.send(47104, (virtual_dns_ip, 53).into(), &sf_udp_q)
            .await;
        let sf_udp_pkt = tun.recv(17, 47104).await;
        let (_, _, sf_payload) = udp::parse(&sf_udp_pkt).unwrap();
        let sf_udp = &sf_udp_pkt[sf_payload];
        assert_eq!(&sf_udp[..2], &sf_udp_q[..2]);
        assert_eq!(
            sf_udp[3] & 0x0f,
            2,
            "expected SERVFAIL when fallback_dns is empty (UDP)"
        );
        assert!(
            tun.events.try_recv().is_err(),
            "empty fallback_dns UDP query dialed physical socket"
        );

        let sf_tcp_q = honk_dns::wire::build_dns_query("servfail.tcp.test", 1);
        let sf_tcp_frame = [&(sf_tcp_q.len() as u16).to_be_bytes()[..], &sf_tcp_q].concat();
        tun.connect(47105, (virtual_dns_ip, 53).into(), &sf_tcp_frame)
            .await;
        let mut sf_buf = Vec::new();
        let sf_tcp = loop {
            let pkt = tun.recv(6, 47105).await;
            let (head, offset) = tcp::parse(&pkt).unwrap();
            assert_eq!(head.flags & tcp::RST, 0);
            sf_buf.extend_from_slice(&pkt[offset..]);
            if sf_buf.len() >= 2 {
                let dns_len = u16::from_be_bytes([sf_buf[0], sf_buf[1]]) as usize;
                if sf_buf.len() >= 2 + dns_len {
                    break sf_buf[2..2 + dns_len].to_vec();
                }
            }
        };
        assert_eq!(&sf_tcp[..2], &sf_tcp_q[..2]);
        assert_eq!(
            sf_tcp[3] & 0x0f,
            2,
            "expected SERVFAIL when fallback_dns is empty (TCP)"
        );
        assert!(
            tun.events.try_recv().is_err(),
            "empty fallback_dns TCP query dialed physical socket"
        );

        // 6. External non-virtual IP still bypasses directly over AppDirect unchanged.
        let external_udp = UdpSocket::bind((ip, 0)).await.unwrap();
        tun.echo(47106, &external_udp).await;
        tun.purpose(AppDirect).await;

        e.stop_tunnel().await.unwrap();
        e.shutdown().await.unwrap();
    }
}
