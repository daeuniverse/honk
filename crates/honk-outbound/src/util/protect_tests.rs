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
