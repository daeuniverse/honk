use super::*;
use std::os::fd::RawFd;
use std::sync::Arc;
use std::time::Duration;

pub(crate) fn install(f: impl Fn(RawFd) -> std::io::Result<()> + Send + Sync + 'static) {
    struct Protect<F>(F);
    impl<F: Fn(RawFd) -> std::io::Result<()> + Send + Sync + 'static> SocketProtector for Protect<F> {
        fn protect(&self, fd: RawFd) -> std::io::Result<()> {
            (self.0)(fd)
        }
    }
    set_protect_policy(ProtectPolicy::Active(Arc::new(Protect(f))));
}

#[tokio::test]
async fn mark_none_refuses_before_connect() {
    if crate::bootstrap::run_global_test_in_child(
        "util::protect_tests::mark_none_refuses_before_connect",
    ) {
        return;
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = SocketAddr::from(([0, 0, 0, 0], listener.local_addr().unwrap().port()));
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&calls);
    install(move |_| {
        count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Err(io::Error::from_raw_os_error(libc::EPERM))
    });
    let error = connect_marked_addr(target, None, Duration::from_secs(1))
        .await
        .expect_err("unmarked non-loopback peer must be refused");
    assert!(socket_protection_refused(&error));
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(
        crate::socket_error::PhysicalSocketError::extract(&error),
        None
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn loopback_exempts_only_a_known_physical_peer() {
    if crate::bootstrap::run_global_test_in_child(
        "util::protect_tests::loopback_exempts_only_a_known_physical_peer",
    ) {
        return;
    }
    install(|_| Err(io::Error::from_raw_os_error(libc::EPERM)));
    for ip in ["127.24.8.1", "::1", "::ffff:127.0.0.1"] {
        let peer = SocketAddr::new(ip.parse().unwrap(), 53);
        let bind: SocketAddr = if peer.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        }
        .parse()
        .unwrap();
        let socket = udp_bind_for_peer(bind, peer).await.unwrap();
        assert_ne!(socket.local_addr().unwrap().port(), 0);
        assert!(socket_protection_refused(
            &marked_udp_socket(bind).await.unwrap_err()
        ));
    }
    assert!(socket_protection_refused(
        &udp_bind_for_peer(
            "0.0.0.0:0".parse().unwrap(),
            "192.0.2.1:53".parse().unwrap()
        )
        .await
        .unwrap_err()
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocking_protect_releases_workers_and_rejects_a_late_fd() {
    if crate::bootstrap::run_global_test_in_child(
        "util::protect_tests::blocking_protect_releases_workers_and_rejects_a_late_fd",
    ) {
        return;
    }
    let (enter, mut entered) = tokio::sync::mpsc::unbounded_channel();
    let pair = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let barrier = pair.clone();
    install(move |_| {
        enter.send(()).unwrap();
        let (lock, cv) = &*barrier;
        let (_guard, timer) = cv
            .wait_timeout_while(lock.lock().unwrap(), Duration::from_secs(3), |open| !*open)
            .unwrap();
        assert!(!timer.timed_out(), "Tokio workers stalled inside protect");
        std::thread::sleep(Duration::from_millis(50));
        Ok(())
    });
    let dial = || tokio::spawn(marked_udp_socket("0.0.0.0:0".parse().unwrap()));
    let (first, second) = (dial(), dial());
    for _ in 0..2 {
        entered.recv().await.unwrap();
    }
    tokio::time::timeout(
        Duration::from_millis(100),
        tokio::spawn(async { tokio::task::yield_now().await }),
    )
    .await
    .unwrap()
    .unwrap();
    advance_network_epoch();
    *pair.0.lock().unwrap() = true;
    pair.1.notify_all();
    for fd in [first, second] {
        assert!(socket_protection_refused(&fd.await.unwrap().unwrap_err()));
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn purpose_reaches_only_the_admitted_socket_and_app_refusal_is_final() {
    use crate::proxy::{PacketOutbound, SocketPurpose, TcpOutbound, direct::DirectHandler};
    use SocketPurpose::{AppDirect, ProxyOrControl, RuleDirect};
    use std::sync::atomic::{AtomicBool, Ordering};
    if crate::bootstrap::run_global_test_in_child(
        "util::protect_tests::purpose_reaches_only_the_admitted_socket_and_app_refusal_is_final",
    ) {
        return;
    }
    #[derive(Default)]
    struct Recorder {
        calls: parking_lot::Mutex<Vec<SocketPurpose>>,
        reject: AtomicBool,
    }
    impl SocketProtector for Recorder {
        fn protect(&self, _: RawFd) -> io::Result<()> {
            panic!("untyped admission")
        }
        fn protect_for(&self, fd: RawFd, purpose: SocketPurpose) -> io::Result<()> {
            assert!(fd >= 0);
            self.calls.lock().push(purpose);
            if self.reject.load(Ordering::Relaxed) && purpose == AppDirect {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(())
        }
    }
    let recorder = Arc::new(Recorder::default());
    set_protect_policy(ProtectPolicy::Active(recorder.clone()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer = SocketAddr::from(([0, 0, 0, 0], listener.local_addr().unwrap().port()));
    let bind = "0.0.0.0:0".parse().unwrap();
    let timeout = Duration::from_secs(1);
    let handler = DirectHandler::new();
    let direct = honk_config::Config::builtin_direct_node();
    let tcp = || handler.dial(&direct, peer, None, timeout);
    let udp = || handler.dial_udp_transport(&direct, peer, None, timeout);
    drop(connect_outbound(&peer.to_string(), timeout).await.unwrap());
    drop(udp_bind_for_peer(bind, peer).await.unwrap());
    drop(tcp().await.unwrap());
    drop(udp().await.unwrap());
    drop(AppDirect.scope(tcp()).await.unwrap());
    drop(AppDirect.scope(udp()).await.unwrap());
    for _ in 0..3 {
        drop(listener.accept().await.unwrap());
    }
    assert_eq!(
        *recorder.calls.lock(),
        [
            ProxyOrControl,
            ProxyOrControl,
            RuleDirect,
            RuleDirect,
            AppDirect,
            AppDirect
        ]
    );
    // The bare packet reactor takes an unregistered Direct UDP candidate.
    // Both it and Tokio fallback must carry the original purpose on one fd.
    let generation = Arc::new(
        crate::runtime::OutboundRuntimeRegistry::build(std::slice::from_ref(&direct)).unwrap(),
    );
    let registry = crate::proxy::ProxyRegistry::default_resolver().unwrap();
    let winner = crate::group::OwnedTarget::node(direct.clone());
    let prepare = || registry.prepare_direct_udp(generation.clone(), &winner, peer, None);
    let candidate = AppDirect.scope(prepare()).await.unwrap().unwrap();
    assert!(candidate.verified_for(&generation));
    drop(candidate.into_transport().unwrap());
    drop(prepare().await.unwrap().unwrap());
    assert_eq!(&recorder.calls.lock()[6..], &[AppDirect, RuleDirect]);
    recorder.reject.store(true, Ordering::Relaxed);
    assert!(has_socket_protection_error(
        &AppDirect.scope(prepare()).await.err().unwrap()
    ));
    assert!(has_socket_protection_error(
        &AppDirect.scope(tcp()).await.err().unwrap()
    ));
    assert!(has_socket_protection_error(
        &AppDirect.scope(udp()).await.err().unwrap()
    ));
    // A Direct DNS dial can carry the same explicit authority without a proxy handler.
    let error = AppDirect
        .scope(connect_marked_resolved(
            &[peer, listener.local_addr().unwrap()],
            None,
            timeout,
        ))
        .await
        .unwrap_err();
    assert!(socket_protection_refused(&error));
    assert!(socket_protection_refused(
        &AppDirect
            .scope(udp_bind_for_peer(bind, peer))
            .await
            .unwrap_err()
    ));
    assert_eq!(&recorder.calls.lock()[8..], &[AppDirect; 5]);
    assert!(
        tokio::time::timeout(Duration::from_millis(40), listener.accept())
            .await
            .is_err()
    );
    install(|_| Ok(()));
    assert!(
        has_socket_protection_error(&AppDirect.scope(tcp()).await.err().unwrap()),
        "legacy protector did not bind"
    );
    set_protect_policy(ProtectPolicy::Inactive);
    assert!(has_socket_protection_error(
        &AppDirect.scope(udp()).await.err().unwrap()
    ));
}

#[tokio::test]
async fn ipv6_gate_precedes_physical_socket_creation_for_all_purposes() {
    use crate::proxy::SocketPurpose;
    if crate::bootstrap::run_global_test_in_child(
        "util::protect_tests::ipv6_gate_precedes_physical_socket_creation_for_all_purposes",
    ) {
        return;
    }
    struct Never;
    impl SocketProtector for Never {
        fn protect(&self, _: RawFd) -> io::Result<()> {
            panic!("IPv6 socket already exists")
        }
    }
    ProtectPolicy::Active(Arc::new(Never)).install(None, true);
    let addr = "[2001:db8::1]:443".parse().unwrap();
    for purpose in [
        SocketPurpose::ProxyOrControl,
        SocketPurpose::RuleDirect,
        SocketPurpose::AppDirect,
    ] {
        for error in [
            purpose
                .scope(connect_marked_addr(addr, None, Duration::from_secs(1)))
                .await
                .unwrap_err(),
            purpose
                .scope(udp_bind_for_peer("[::]:0".parse().unwrap(), addr))
                .await
                .unwrap_err(),
        ] {
            assert!(socket_protection_refused(&error));
            assert!(
                error.to_string().contains("IPv6 outbound sockets disabled"),
                "{error}"
            );
        }
    }
    let err = connect_proxy("[::1]:443", Duration::from_secs(1))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("Ipv4Only"), "{err}");
    assert!(socket_protection_refused(&err));
    assert!(!socket_protection_terminal(&err));
    assert_eq!(
        crate::fault::local_refusal(&err),
        Some(crate::fault::LocalRefusal::SocketProtection)
    );
    // IPv6-first resolved list still falls back to IPv4 when disable_ipv6 is set.
    let v4_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v4_addr = v4_listener.local_addr().unwrap();
    let stream = connect_marked_resolved(&[addr, v4_addr], None, Duration::from_secs(1))
        .await
        .expect("IPv6-disabled gate must not abort IPv4 fallback");
    assert_eq!(stream.peer_addr().unwrap(), v4_addr);
    // IPv6-first bootstrap resolvers filter to IPv4 instead of aborting lookup.
    let v4_dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let v4_dns_addr = v4_dns.local_addr().unwrap();
    let dns_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, peer) = v4_dns.recv_from(&mut buf).await.unwrap();
        let mut resp = Vec::from(&buf[..n]);
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6..8].copy_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
        v4_dns.send_to(&resp, peer).await.unwrap();
    });
    crate::bootstrap::set_fallback_resolvers(vec![
        "[2001:db8::53]:53".parse().unwrap(),
        v4_dns_addr,
    ]);
    let records = crate::bootstrap::resolve_records(
        crate::bootstrap::BootstrapResolver::parse("udp://[2001:db8::54]:53"),
        "v4-fallback.invalid",
        honk_config::dns::DnsStrategy::Both,
        None,
        || std::future::ready(Ok(())),
        &|| Ok(()),
    )
    .await
    .expect("IPv6 bootstrap server must fall back to IPv4");
    dns_task.await.unwrap();
    assert_eq!(
        records.ips,
        vec!["192.0.2.7".parse::<std::net::IpAddr>().unwrap()]
    );
    crate::bootstrap::set_fallback_resolvers(Vec::new());
    assert!(socket_protection_refused(
        &marked_udp_socket("[::]:0".parse().unwrap())
            .await
            .unwrap_err()
    ));
    set_protect_policy(ProtectPolicy::Inactive);
    marked_udp_socket("[::]:0".parse().unwrap()).await.unwrap();
}

#[tokio::test]
async fn protect_lease_withdraws_on_drop_and_ignores_stale_generation() {
    use socket2::{Domain, Type};
    use std::sync::atomic::{AtomicUsize, Ordering};
    if crate::bootstrap::run_global_test_in_child(
        "util::protect_tests::protect_lease_withdraws_on_drop_and_ignores_stale_generation",
    ) {
        return;
    }
    struct Counter(Arc<AtomicUsize>);
    impl SocketProtector for Counter {
        fn protect(&self, _: RawFd) -> io::Result<()> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }
    let first_calls = Arc::new(AtomicUsize::new(0));
    let (epoch1, lease1) =
        ProtectPolicy::Active(Arc::new(Counter(first_calls.clone()))).install_lease(None, true);
    let (_, admission) = open_outbound_socket(None, Domain::IPV4, Type::DGRAM, None)
        .await
        .unwrap();
    assert!(admission.uses_protector());
    assert_eq!(first_calls.load(Ordering::Relaxed), 1);
    assert!(socket_protection_refused(
        &open_outbound_socket(None, Domain::IPV6, Type::DGRAM, None)
            .await
            .unwrap_err()
    ));
    drop(lease1);
    assert_ne!(current_network_epoch(), epoch1);
    let (_, after_drop) = open_outbound_socket(None, Domain::IPV4, Type::DGRAM, None)
        .await
        .unwrap();
    assert!(!after_drop.uses_protector());
    assert_eq!(first_calls.load(Ordering::Relaxed), 1);
    let (_, v6_after_drop) = open_outbound_socket(None, Domain::IPV6, Type::DGRAM, None)
        .await
        .unwrap();
    assert!(!v6_after_drop.uses_protector());

    let stale_calls = Arc::new(AtomicUsize::new(0));
    let active_calls = Arc::new(AtomicUsize::new(0));
    let (_, stale) =
        ProtectPolicy::Active(Arc::new(Counter(stale_calls.clone()))).install_lease(None, true);
    let (epoch_active, active) =
        ProtectPolicy::Active(Arc::new(Counter(active_calls.clone()))).install_lease(None, false);
    drop(stale);
    assert_eq!(current_network_epoch(), epoch_active);
    let (_, v4_active) = open_outbound_socket(None, Domain::IPV4, Type::DGRAM, None)
        .await
        .unwrap();
    let (_, v6_active) = open_outbound_socket(None, Domain::IPV6, Type::DGRAM, None)
        .await
        .unwrap();
    assert!(v4_active.uses_protector() && v6_active.uses_protector());
    assert_eq!(stale_calls.load(Ordering::Relaxed), 0);
    assert_eq!(active_calls.load(Ordering::Relaxed), 2);
    active.withdraw();
    assert_ne!(current_network_epoch(), epoch_active);
    let (_, final_admission) = open_outbound_socket(None, Domain::IPV4, Type::DGRAM, None)
        .await
        .unwrap();
    assert!(!final_admission.uses_protector());
}
