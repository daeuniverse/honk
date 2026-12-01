use super::*;
use crate::proxy::direct::DirectHandler;
use crate::proxy::{DirectMark, ProxyStream, TcpOutbound};
use crate::util::{bypass_mark, connect_outbound, init_dae_socket_mark, marked_udp_socket};
use honk_config::node::Node;
use honk_ebpf_common::DAE_BYPASS_MARK;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const TIMEOUT: Duration = Duration::from_secs(2);

fn tcp_mark(stream: &ProxyStream) -> u32 {
    let socket = stream
        .stream
        .as_ref()
        .as_any()
        .downcast_ref::<TcpStream>()
        .unwrap();
    socket2::SockRef::from(socket).mark().unwrap()
}

#[tokio::test]
async fn direct_udp_refusal_preserves_cookie_and_loser_releases_port() {
    use crate::group::OwnedTarget;
    use crate::proxy::ProxyRegistry;
    use crate::runtime::OutboundRuntimeRegistry;
    let mut config = honk_config::Config::default();
    config.ensure_builtin_nodes();
    let direct = OwnedTarget::node(
        config
            .nodes
            .iter()
            .find(|node| node.protocol() == honk_config::types::NodeProtocol::Direct)
            .unwrap()
            .clone(),
    );
    let registry = ProxyRegistry::default_resolver().unwrap();
    let generation = Arc::new(OutboundRuntimeRegistry::build(&config.nodes).unwrap());
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = echo.local_addr().unwrap();
    let prepare = || registry.prepare_direct_udp(generation.clone(), &direct, target, None);
    let first = prepare().await.unwrap().unwrap();
    let loser = prepare().await.unwrap().unwrap();
    let loser_bind = loser.socket().local_addr().unwrap();
    assert!(std::net::UdpSocket::bind(loser_bind).is_err());
    drop(loser);
    let _rebound = std::net::UdpSocket::bind(loser_bind).unwrap();
    let cookie = socket2::SockRef::from(first.socket()).cookie().unwrap();
    let port = first.socket().local_addr().unwrap().port();
    let fallback = first.into_transport().unwrap();
    assert_eq!(
        socket2::SockRef::from(fallback.socket.as_ref())
            .cookie()
            .unwrap(),
        cookie,
        "refusal must preserve the socket cookie"
    );
    assert_eq!(
        fallback.socket.peer_addr().unwrap_err().kind(),
        std::io::ErrorKind::NotConnected
    );
    fallback.send_packet(b"").await.unwrap();
    let (n, client) = echo.recv_from(&mut [0; 8]).await.unwrap();
    assert_eq!((n, client.port()), (0, port));
    echo.send_to(b"same fd", client).await.unwrap();
    let mut data = [0; 16];
    let (n, from) = fallback.recv_packet(&mut data).await.unwrap();
    assert_eq!((&data[..n], from), (b"same fd".as_slice(), target));
}

#[test]
#[ignore = "requires real SO_MARK and credential isolation in the disposable VM"]
fn socket_marks_preserve_global_and_direct_flow_isolation() {
    assert!(
        std::fs::read_to_string("/proc/cmdline")
            .unwrap()
            .contains("virtme.")
    );
    const CHILD: &str = "HONK_SOCKET_MARK_CHILD";
    let Some(mark) = std::env::var_os(CHILD) else {
        for mark in [0x200, 0x300] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "proxy::packet::socket_mark_tests::socket_marks_preserve_global_and_direct_flow_isolation",
                    "--ignored",
                    "--nocapture",
                ])
                .env(CHILD, mark.to_string())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        return;
    };
    let mark: u32 = mark.to_str().unwrap().parse().unwrap();
    assert_eq!(bypass_mark(), DAE_BYPASS_MARK);
    let default =
        futures_util::FutureExt::now_or_never(marked_udp_socket("127.0.0.1:0".parse().unwrap()))
            .unwrap()
            .unwrap();
    assert_eq!(
        socket2::SockRef::from(&default).mark().unwrap(),
        DAE_BYPASS_MARK
    );
    let required = mark == 0x300;
    init_dae_socket_mark(mark, required).unwrap();
    init_dae_socket_mark(mark, required).unwrap();
    assert_eq!(
        init_dae_socket_mark(mark + 1, required).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(
        init_dae_socket_mark(mark, !required).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(bypass_mark(), mark);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(TIMEOUT, async {
                for ip in ["127.0.0.1", "::1"] {
                    exercise_marks(ip.parse().unwrap(), mark).await;
                }
            })
            .await
            .expect("marked loopback traffic must complete");
        });
    if required {
        // Only this isolated child drops credentials, after its runtime has stopped.
        assert_eq!(unsafe { libc::setuid(65534) }, 0);
        for kind in [socket2::Type::STREAM, socket2::Type::DGRAM] {
            let socket = socket2::Socket::new(socket2::Domain::IPV4, kind, None).unwrap();
            assert_eq!(
                crate::util::set_mark_best_effort(&socket, mark)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EPERM)
            );
            assert_eq!(
                crate::util::set_mark_verified(&socket, mark)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EPERM)
            );
        }
        assert_eq!(
            futures_util::FutureExt::now_or_never(marked_udp_socket(
                "127.0.0.1:0".parse().unwrap()
            ))
            .unwrap()
            .unwrap_err()
            .raw_os_error(),
            Some(libc::EPERM)
        );
        assert_eq!(
            crate::util::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), Some(mark))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EPERM)
        );
    }
}

async fn exercise_marks(ip: std::net::IpAddr, global: u32) {
    let listener = TcpListener::bind(SocketAddr::new(ip, 0)).await.unwrap();
    let target = listener.local_addr().unwrap();
    let (first, second) = tokio::join!(
        DirectHandler::dial_marked(target, DirectMark::new(0x321), TIMEOUT),
        DirectHandler::dial_marked(target, DirectMark::new(0x456), TIMEOUT),
    );
    let mut first = first.unwrap();
    let second = second.unwrap();
    assert_eq!(tcp_mark(&first), 0x4000_0321);
    assert_eq!(tcp_mark(&second), 0x4000_0456);
    let (mut peer, first_addr) = listener.accept().await.unwrap();
    let (other, _) = listener.accept().await.unwrap();
    let first_socket = first
        .stream
        .as_ref()
        .as_any()
        .downcast_ref::<TcpStream>()
        .unwrap();
    if first_addr != first_socket.local_addr().unwrap() {
        peer = other;
    }
    first.stream.write_all(b"direct tcp").await.unwrap();
    let mut payload = [0; 10];
    peer.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"direct tcp");
    peer.write_all(b"tcp reply!").await.unwrap();
    first.stream.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"tcp reply!");

    // A direct probe and a proxy carrier created while marked flows live stay global.
    let probe = DirectHandler::new()
        .dial(&Node::default(), target, None, TIMEOUT)
        .await
        .unwrap();
    assert_eq!(tcp_mark(&probe), global);
    let carrier = connect_outbound(&target.to_string(), TIMEOUT)
        .await
        .unwrap();
    assert_eq!(socket2::SockRef::from(&carrier).mark().unwrap(), global);
    assert_eq!(tcp_mark(&first), 0x4000_0321);

    let server = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
    let target = server.local_addr().unwrap();
    let first = DirectHandler::dial_udp_marked(target, DirectMark::new(0x321))
        .await
        .unwrap();
    let second = DirectHandler::dial_udp_marked(target, DirectMark::new(0x456))
        .await
        .unwrap();
    let ordinary = DirectHandler::dial_udp_marked(target, None).await.unwrap();
    assert_eq!(
        socket2::SockRef::from(first.socket.as_ref())
            .mark()
            .unwrap(),
        0x4000_0321
    );
    assert_eq!(
        socket2::SockRef::from(second.socket.as_ref())
            .mark()
            .unwrap(),
        0x4000_0456
    );
    assert_eq!(
        socket2::SockRef::from(ordinary.socket.as_ref())
            .mark()
            .unwrap(),
        global
    );
    let carrier = marked_udp_socket(SocketAddr::new(ip, 0)).await.unwrap();
    assert_eq!(socket2::SockRef::from(&carrier).mark().unwrap(), global);
    for (transport, payload) in [
        (&first, b"first".as_slice()),
        (&second, b"second".as_slice()),
    ] {
        transport.send_packet(payload).await.unwrap();
        let mut packet = [0; 64];
        let (len, client) = server.recv_from(&mut packet).await.unwrap();
        assert_eq!(&packet[..len], payload);
        server.send_to(b"udp reply", client).await.unwrap();
        let (len, source) = transport.recv_packet(&mut packet).await.unwrap();
        assert_eq!(&packet[..len], b"udp reply");
        assert_eq!(source, target);
    }
    assert_eq!(
        socket2::SockRef::from(first.socket.as_ref())
            .mark()
            .unwrap(),
        0x4000_0321
    );
}

#[cfg(feature = "socket-protect")]
#[tokio::test]
async fn network_epoch_binds_direct_udp_evidence_to_socket() {
    if crate::bootstrap::run_global_test_in_child(
        "proxy::packet::socket_mark_tests::network_epoch_binds_direct_udp_evidence_to_socket",
    ) {
        return;
    }
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c = calls.clone();
    crate::util::protect_tests::install(move |_| {
        c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    });
    let mut cfg = honk_config::Config::default();
    cfg.ensure_builtin_nodes();
    let direct = crate::group::OwnedTarget::node(
        cfg.nodes
            .iter()
            .find(|n| n.protocol() == honk_config::types::NodeProtocol::Direct)
            .unwrap()
            .clone(),
    );
    let g = Arc::new(crate::runtime::OutboundRuntimeRegistry::build(&cfg.nodes).unwrap());
    let registry = crate::proxy::ProxyRegistry::default_resolver().unwrap();
    let target = "192.0.2.1:53".parse().unwrap();
    let d = registry
        .prepare_direct_udp(g.clone(), &direct, target, None)
        .await
        .unwrap()
        .unwrap();
    assert!(d.verified_for(&g));
    assert!(
        d.check_handoff(&g, "127.0.0.1:53".parse().unwrap())
            .is_err()
    );
    crate::util::advance_network_epoch();
    assert!(!d.verified_for(&g));
    assert!(d.into_transport().is_err());
    let _opened = DirectHandler::dial_udp_marked(target, None).await.unwrap();
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
}
