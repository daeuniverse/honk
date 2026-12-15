use super::*;
use honk_netstack::wire::{self, tcp};
use std::net::SocketAddr;

fn segment(fd: &mut UnixStream, dst: SocketAddr, seq: u32, ack: u32, flags: u8, data: &[u8]) {
    let mut packet = [0; 1500];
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
            src_port: 41689,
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
    fd.write_all(&packet[..length]).unwrap();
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
    // Loopback peers intentionally skip protection. Bind the machine's own non-loopback address; no remote peer is used.
    let ip = nix::ifaddrs::getifaddrs()
        .unwrap()
        .filter_map(|entry| entry.address?.as_sockaddr_in().map(|v| v.ip()))
        .find(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .expect("test host requires a local non-loopback address");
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
