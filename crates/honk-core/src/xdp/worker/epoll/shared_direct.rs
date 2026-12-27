use super::TEST_TOKEN;
use crate::control::direct_io::tcp::{TOKEN_DIRECT_BIT, tests::*};
use honk_io::epoll::{Poller, WaitCause};
use honk_netstack::MemoryBudget;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Waker};
use std::time::{Duration, Instant};

fn wait_for_direct_event(worker: &Poller, token: u64, flag: u32, missing: &str) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
    loop {
        let now = Instant::now();
        let count = worker
            .wait(
                Some((deadline, WaitCause::Driver)),
                now,
                &mut events,
                &mut Default::default(),
            )
            .unwrap();
        for event in &events[..count] {
            if event.u64 == token && event.events & flag != 0 {
                return event.events;
            }
        }
        assert!(count != 0 && now < deadline, "{missing}");
    }
}

#[test]
fn shared_dispatch_preserves_other_sources_and_rejects_stale_tokens() {
    let (mut left_client, left_client_id, mut left_stack, left_id, now) = connected();
    let (mut right_client, right_client_id, mut right_stack, right_id, _) = connected();
    let budget = MemoryBudget::new(1 << 20);
    let worker = Poller::new(&budget, 1).unwrap();
    let mut left = new_reactor(1, &budget);
    let mut right = new_reactor(1, &budget);
    left.bind_worker_epoll(Arc::clone(&worker.fd), 3).unwrap();
    right
        .bind_worker_epoll(Arc::clone(&worker.fd), 127)
        .unwrap();
    let left_tag = TOKEN_DIRECT_BIT | (3 << 56);
    let right_tag = TOKEN_DIRECT_BIT | (127 << 56);

    let (old, _, mut old_peer, _) = attach_with_live_observation(&budget, false);
    old_peer.write_all(b"x").unwrap();
    let old_handle = attach_flow(&mut left, left_id, old, now);
    let old_token = left_tag | (1 << 32);
    let old_events = wait_for_direct_event(
        &worker,
        old_token,
        libc::EPOLLIN as u32,
        "old Direct socket did not report its read edge",
    );
    left.abort(old_handle);

    let (attach, _, mut left_peer, left_counts) = attach_with_live_observation(&budget, false);
    let left_socket = attachment_fd(&attach);
    assert!(left.attach(left_id, attach, now).is_ok());
    let (attach, _, mut right_peer, right_counts) = attach_with_live_observation(&budget, false);
    let right_socket = attachment_fd(&attach);
    assert!(right.attach(right_id, attach, now).is_ok());
    left_peer.write_all(b"l").unwrap();
    right_peer.write_all(b"r").unwrap();
    wait_for_fd(left_socket, libc::POLLIN);
    wait_for_fd(right_socket, libc::POLLIN);
    let (watch, writer) = std::os::unix::net::UnixStream::pair().unwrap();
    worker
        .add_fd(
            watch.as_raw_fd(),
            (libc::EPOLLIN | libc::EPOLLET) as u32,
            TEST_TOKEN,
        )
        .unwrap();
    drop(writer);
    Waker::from(Arc::clone(&worker.wake)).wake();

    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    assert!(left.poll_ready(&mut cx).unwrap());
    assert!(left.service(&mut left_stack, now).unwrap());
    assert!(!left.poll_ready(&mut cx).unwrap());
    assert!(!left.service(&mut left_stack, now).unwrap());
    assert!(right.service(&mut right_stack, now).unwrap());
    left.socket_ready(old_token, old_events);
    right.socket_ready(old_token, old_events);
    assert!(!left.has_pending_work());
    assert!(!right.has_pending_work());
    assert_eq!(left_counts.download.load(Ordering::Relaxed), 0);
    assert_eq!(right_counts.download.load(Ordering::Relaxed), 0);
    assert_eq!(left.epoll_waiters(), 1);
    assert_eq!(right.epoll_waiters(), 1);
    assert!(
        worker.wake.is_pending(),
        "Shared Direct consumed a running worker wake"
    );
    worker.wake.drain().unwrap();

    let left_token = left_tag | (2 << 32);
    let right_token = right_tag | (1 << 32);
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 3];
    let mut saw_topology = false;
    for _ in 0..3 {
        let count = worker
            .wait(
                Some((deadline, WaitCause::Driver)),
                Instant::now(),
                &mut events,
                &mut Default::default(),
            )
            .unwrap();
        assert_ne!(count, 0, "Shared Direct consumed a worker source");
        for event in &events[..count] {
            let token = event.u64;
            match token {
                TEST_TOKEN => {
                    assert_ne!(event.events & libc::EPOLLIN as u32, 0);
                    saw_topology = true;
                }
                token if token == left_token => left.socket_ready(token, event.events),
                token if token == right_token => right.socket_ready(token, event.events),
                _ => panic!("unexpected worker token {token:#x}"),
            }
        }
        if saw_topology && left.has_pending_work() && right.has_pending_work() {
            break;
        }
    }
    assert!(saw_topology);
    assert_eq!(left.epoll_waiters(), 0);
    assert_eq!(right.epoll_waiters(), 0);
    assert!(left.service(&mut left_stack, now).unwrap());
    assert!(right.service(&mut right_stack, now).unwrap());
    let ack_at = now + Duration::from_millis(10);
    transfer(&mut left_stack, &mut left_client, ack_at);
    transfer(&mut right_stack, &mut right_client, ack_at);
    let mut bytes = [0];
    assert_eq!(left_client.tcp_read(left_client_id, &mut bytes), Ok(1));
    assert_eq!(&bytes, b"l");
    assert_eq!(right_client.tcp_read(right_client_id, &mut bytes), Ok(1));
    assert_eq!(&bytes, b"r");
}
