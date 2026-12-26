use super::*;
use nix::sys::epoll::{Epoll, EpollCreateFlags, EpollEvent};
use std::sync::atomic::AtomicBool;
use std::task::{Wake, Waker};

const FULL_CREDIT: [u8; 4096] = [0x7e; 4096];

fn shared_epoll(budget: &Arc<MemoryBudget>) -> (Epoll, Arc<BudgetedEpollFd>) {
    let epoll = Epoll::new(EpollCreateFlags::EPOLL_CLOEXEC).unwrap();
    let fd = BudgetedEpollFd::new(epoll.0.try_clone().unwrap(), budget.reserve(1024).unwrap());
    (epoll, Arc::new(fd))
}

fn wait_for_direct_event(epoll: &Epoll, token: u64, flag: u32, missing: &str) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut events = [EpollEvent::empty(); BATCH];
    loop {
        let ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u16;
        let count = epoll.wait(&mut events, ms).unwrap();
        for event in &events[..count] {
            let flags = event.events().bits() as u32;
            if event.data() == token && flags & flag != 0 {
                return flags;
            }
        }
        assert!(count != 0, "{missing}");
    }
}

fn constrained_socket(
    budget: &Arc<MemoryBudget>,
) -> (DirectAttach, DirectObserver, TcpStream, RelayProgress) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    socket2::SockRef::from(&listener)
        .set_recv_buffer_size(FULL_CREDIT.len())
        .unwrap();
    let pair = attach_to(&listener, budget, false);
    socket2::SockRef::from(&pair.0.socket)
        .set_send_buffer_size(FULL_CREDIT.len())
        .unwrap();
    pair
}

fn drive_until_write_wait(
    reactor: &mut DirectReactor,
    client: &mut Stack,
    server: &mut Stack,
    handle: DirectHandle,
    now: &mut Instant,
    mut on_finish: impl FnMut(&mut Stack, FlowId),
) {
    for _ in 0..BATCH {
        *now += Duration::from_millis(10);
        transfer(client, server, *now);
        reactor.mark_ready(handle);
        reactor
            .service_with_finish(server, *now, &mut on_finish)
            .unwrap();
        if reactor.slots[handle.index]
            .pump
            .as_ref()
            .is_none_or(Pump::wants_write_epoll)
        {
            return;
        }
        transfer(server, client, *now);
    }
    panic!("loopback fixture did not exhaust the peer's receive window");
}

#[test]
fn queued_input_reaches_client_on_first_waiter_with_a_pre_origin_turn() {
    for observe_live in [false, true] {
        let (mut client, client_id, mut server, id, now) = connected();
        let budget = MemoryBudget::new(1 << 20);
        let mut reactor = new_reactor(1, &budget);
        let before_origin = Instant::now();
        let (attach, mut observer, mut peer, counters) =
            attach_with_live_observation(&budget, observe_live);
        let after_origin = Instant::now();
        let turn = before_origin - Duration::from_secs(1);
        peer.write_all(b"r").unwrap();
        wait_for_fd(attach.socket.as_raw_fd(), libc::POLLIN);

        let handle = attach_flow(&mut reactor, id, attach, turn);
        let (accepted, outcome) = expect_update(&mut observer);
        assert!(accepted.attached && outcome.is_none());
        assert_eq!(accepted.download, 0);
        wait_for_fd(reactor.epoll.as_raw_fd(), libc::POLLIN);
        // The first waiter must drain the inner fd before the outer driver is polled.
        reactor.service(&mut server, turn).unwrap();
        transfer(&mut server, &mut client, now + Duration::from_millis(10));
        let mut response = [0];
        assert_eq!(client.tcp_read(client_id, &mut response), Ok(1));
        assert_eq!(&response, b"r");
        assert_eq!(counters.download.load(Ordering::Relaxed), 1);
        assert_eq!(
            counters.outbound.unwrap().rx_bytes.load(Ordering::Relaxed),
            1
        );

        let check_times = |snapshot: DirectSnapshot| {
            let first = snapshot.first_response.expect("response time");
            assert!((before_origin..=after_origin).contains(&first));
            assert_eq!(snapshot.last_download, Some(first));
            assert_eq!(snapshot.download, 1);
        };
        let mut cx = Context::from_waker(futures::task::noop_waker_ref());
        if observe_live {
            let (snapshot, outcome) = expect_update(&mut observer);
            assert!(outcome.is_none());
            check_times(snapshot);
        } else {
            assert!(observer.poll_update(&mut cx).is_pending());
        }
        assert!(reactor.deadline().is_none());
        reactor.abort(handle);
        let (snapshot, outcome) = expect_update(&mut observer);
        check_times(snapshot);
        assert!(matches!(outcome, Some(DirectOutcome::Cancelled)));
        assert!(observer.poll_update(&mut cx).is_pending());
    }
}

async fn wait_readable(reactor: &DirectReactor) {
    let edge = owned_notification(reactor).readable();
    drop(
        tokio::time::timeout(Duration::from_secs(2), edge)
            .await
            .unwrap()
            .unwrap(),
    );
}

async fn hold_download_credit(
    reactor: &mut DirectReactor,
    stack: &mut Stack,
    id: FlowId,
    attach: DirectAttach,
    peer: &mut TcpStream,
    now: Instant,
) -> (RawFd, DirectHandle) {
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    assert!(!reactor.poll_ready(&mut cx).unwrap());
    let socket = attach.socket.as_raw_fd();
    assert_eq!(stack.tcp_write(id, &FULL_CREDIT), Ok(FULL_CREDIT.len()));
    peer.write_all(b"r").unwrap();
    wait_for_fd(socket, libc::POLLIN);
    let handle = attach_flow(reactor, id, attach, now);
    wait_readable(reactor).await;
    assert!(reactor.poll_ready(&mut cx).unwrap());
    reactor.service(stack, now).unwrap();
    assert_eq!(reactor.epoll_waiters, 0);
    assert!(!reactor.has_pending_work());
    (socket, handle)
}

#[tokio::test]
async fn queued_output_resumes_an_upload_without_an_outer_poll() {
    let (mut client, client_id, mut server, id, mut now) = connected();
    let budget = MemoryBudget::new(1 << 20);
    let mut reactor = new_reactor(1, &budget);
    let (attach, _, mut peer, counters) = constrained_socket(&budget);
    let (socket, handle) =
        hold_download_credit(&mut reactor, &mut server, id, attach, &mut peer, now).await;
    peer.write_all(b"s").unwrap();
    wait_for_fd(reactor.epoll.as_raw_fd(), libc::POLLIN);

    // Leave the peer unread to exhaust its window. Keep the Stack send ring full
    // as ACKs return credit so only the upload can become a waiter.
    let request: Vec<u8> = (0..(64 << 10)).map(|i| (i % 251) as u8).collect();
    assert_eq!(client.tcp_write(client_id, &request), Ok(request.len()));
    for _ in 0..BATCH {
        now += Duration::from_millis(10);
        transfer(&mut client, &mut server, now);
        reactor.mark_ready(handle);
        reactor.service(&mut server, now).unwrap();
        if reactor.epoll_waiters != 0 {
            break;
        }
        transfer(&mut server, &mut client, now);
        transfer(&mut client, &mut server, now);
        assert!(matches!(
            server.tcp_write(id, &FULL_CREDIT),
            Ok(_) | Err(StreamError::WouldBlock)
        ));
    }
    assert_eq!(reactor.epoll_waiters, 1);
    assert_eq!(counters.download.load(Ordering::Relaxed), 0);
    assert!(
        server
            .tcp_peek_rx(id, 1)
            .is_ok_and(|(_, count, _)| count == 1)
    );
    let sent = counters.upload.load(Ordering::Relaxed) as usize;
    assert!(sent > 0 && sent < request.len());
    let mut received = vec![0; sent + 1];
    peer.read_exact(&mut received[..sent]).unwrap();
    wait_for_fd(socket, libc::POLLOUT);
    wait_for_fd(reactor.epoll.as_raw_fd(), libc::POLLIN);
    reactor.service(&mut server, now).unwrap();
    peer.read_exact(&mut received[sent..]).unwrap();
    assert_eq!(received.as_slice(), &request[..sent + 1]);
}

#[tokio::test]
async fn queued_error_after_forwarded_fin_reaches_terminal_observer() {
    let (mut client, client_id, mut server, id, mut now) = connected();
    let budget = MemoryBudget::new(1 << 20);
    let mut reactor = new_reactor(1, &budget);
    let (attach, mut observer, mut peer, _) = attach(&budget);
    let (socket, handle) =
        hold_download_credit(&mut reactor, &mut server, id, attach, &mut peer, now).await;

    peer.shutdown(Shutdown::Write).unwrap();
    wait_for_fd(socket, libc::POLLRDHUP);
    wait_for_fd(reactor.epoll.as_raw_fd(), libc::POLLIN);
    assert!(!reactor.service(&mut server, now).unwrap());
    // ACK the full Stack send ring without servicing the reactor's pending FIN.
    for _ in 0..8 {
        now += Duration::from_millis(10);
        transfer(&mut server, &mut client, now);
        transfer(&mut client, &mut server, now);
    }
    let mut received = [0; FULL_CREDIT.len()];
    assert_eq!(
        client.tcp_read(client_id, &mut received),
        Ok(FULL_CREDIT.len())
    );
    assert_eq!(received, FULL_CREDIT);
    reactor.mark_ready(handle);
    reactor.service(&mut server, now).unwrap();

    now += Duration::from_millis(10);
    transfer(&mut server, &mut client, now);
    let mut response = [0];
    assert_eq!(client.tcp_read(client_id, &mut response), Ok(1));
    assert_eq!(&response, b"r");
    assert_eq!(client.tcp_read(client_id, &mut response), Ok(0));
    let (before_reset, outcome) = expect_update(&mut observer);
    assert_eq!(before_reset.download, 1);
    assert!(outcome.is_none());

    socket2::SockRef::from(&peer)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(peer);
    wait_for_fd(socket, libc::POLLERR);
    wait_for_fd(reactor.epoll.as_raw_fd(), libc::POLLIN);
    reactor.service(&mut server, now).unwrap();
    let (snapshot, outcome) = expect_update(&mut observer);
    let Some(DirectOutcome::Finished(Err(error))) = outcome else {
        panic!("lost the reset after upstream FIN");
    };
    assert!(!error.is::<crate::relay::ClientIoError>());
    // Linux tcp_reset sets SO_ERROR to EPIPE after the peer FIN entered CLOSE_WAIT.
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
        Some(libc::EPIPE)
    );
    assert_eq!(snapshot.download, 1);
    assert!(!reactor.has_pending_work());
    assert!(reactor.deadline().is_none());
}

#[test]
fn full_batches_keep_draining_until_the_last_waiter_is_satisfied() {
    let mut stack = client();
    let budget = MemoryBudget::new(1 << 20);
    let mut reactor = new_reactor(2 * BATCH, &budget);
    let mut peers = Vec::with_capacity(2 * BATCH);
    for _ in 0..2 * BATCH {
        let (attach, _, mut peer, _) = attach(&budget);
        peer.write_all(b"r").unwrap();
        wait_for_fd(attach.socket.as_raw_fd(), libc::POLLIN);
        assert!(
            reactor
                .attach(connect(&mut stack), attach, Instant::now())
                .is_ok()
        );
        peers.push(peer);
    }
    assert_eq!(reactor.collect_events().unwrap(), BATCH);
    assert!(owned_kernel_ready(&reactor));
    assert_eq!(reactor.epoll_waiters, BATCH);
    assert_eq!(reactor.collect_events().unwrap(), BATCH);
    assert_eq!(reactor.epoll_waiters, 0);
    assert!(!owned_kernel_ready(&reactor));
    assert!(reactor.has_pending_work());
    assert_eq!(reactor.collect_events().unwrap(), 0);
}

#[test]
fn shared_watch_generation_wraps_after_proven_removal() {
    let (_, _, mut stack, id, now) = connected();
    let budget = MemoryBudget::new(1 << 20);
    let (epoll, shared) = shared_epoll(&budget);
    let mut reactor = new_reactor(1, &budget);
    assert_eq!(
        reactor
            .bind_worker_epoll(Arc::clone(&shared), 128)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    reactor.bind_worker_epoll(Arc::clone(&shared), 0).unwrap();
    reactor.slots[0].watch_generation = POISONED_WATCH_GENERATION - 2;

    let (attach, _, mut peer, _) = attach_with_live_observation(&budget, false);
    peer.write_all(b"x").unwrap();
    let old_handle = attach_flow(&mut reactor, id, attach, now);
    let old_token = TOKEN_DIRECT_BIT | (u64::from(POISONED_WATCH_GENERATION - 1) << 32);
    let old_events = wait_for_direct_event(
        &epoll,
        old_token,
        libc::EPOLLIN as u32,
        "last valid Direct generation was not registered",
    );
    reactor.abort(old_handle);

    let (attach, _, mut peer, _) = attach_with_live_observation(&budget, false);
    let mut duplicate = attach.socket.try_clone().unwrap();
    let new_handle = attach_flow(&mut reactor, id, attach, now);
    assert_eq!(new_handle.index, old_handle.index);
    assert_eq!(new_handle.generation, old_handle.generation + 1);
    assert_eq!(reactor.live_index(old_handle), None);
    assert_eq!(reactor.live_index(new_handle), Some(new_handle.index));
    reactor.service(&mut stack, now).unwrap();
    assert!(reactor.watched_pump(old_token).is_none());
    reactor.socket_ready(old_token, old_events);
    assert!(!reactor.has_pending_work());

    peer.write_all(b"y").unwrap();
    let new_events = wait_for_direct_event(
        &epoll,
        TOKEN_DIRECT_BIT | (1 << 32),
        libc::EPOLLIN as u32,
        "Direct generation did not wrap to one",
    );
    reactor.socket_ready(TOKEN_DIRECT_BIT | (1 << 32), new_events);
    assert!(reactor.has_pending_work());
    let mut byte = [0];
    duplicate.read_exact(&mut byte).unwrap();
    assert_eq!(&byte, b"y");
    drop(reactor);
    peer.write_all(b"z").unwrap();
    wait_for_fd(duplicate.as_raw_fd(), libc::POLLIN);
    let mut events = [EpollEvent::empty()];
    assert_eq!(epoll.wait(&mut events, 0u8).unwrap(), 0);
}

#[test]
fn shared_unblocked_upload_leaves_epollout_unarmed() {
    let (mut client, client_id, mut server, id, now) = connected();
    let budget = MemoryBudget::new(1 << 20);
    let (epoll, shared) = shared_epoll(&budget);
    let mut reactor = new_reactor(1, &budget);
    reactor.bind_worker_epoll(Arc::clone(&shared), 0).unwrap();
    let (attach, _, mut peer, _) = attach_with_live_observation(&budget, false);
    let socket = attach.socket.as_raw_fd();
    wait_for_fd(socket, libc::POLLOUT);
    let handle = attach_flow(&mut reactor, id, attach, now);
    let mut events = [EpollEvent::empty()];
    assert_eq!(epoll.wait(&mut events, 0u8).unwrap(), 0);

    assert_eq!(client.tcp_write(client_id, b"request"), Ok(7));
    deliver_client_turn(
        &mut client,
        &mut server,
        &mut reactor,
        (id, handle),
        now + Duration::from_millis(10),
    );
    let mut received = [0; 7];
    peer.read_exact(&mut received).unwrap();
    assert_eq!(&received, b"request");
    assert!(!reactor.slots[0].epoll_out_armed);
    assert_eq!(epoll.wait(&mut events, 0u8).unwrap(), 0);
}

#[tokio::test]
async fn output_ready_before_its_first_watch_resumes_the_upload() {
    let (mut client, client_id, mut server, id, mut now) = connected();
    let budget = MemoryBudget::new(1 << 20);
    let mut reactor = new_reactor(1, &budget);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(!reactor.poll_ready(&mut cx).unwrap());
    let (attach, _observer, mut peer, counts) = constrained_socket(&budget);
    let socket = attach.socket.as_raw_fd();
    let handle = attach_flow(&mut reactor, id, attach, now);
    // A level-triggered report leaves the socket on the inner ready list.
    peer.write_all(b"r").unwrap();
    wait_readable(&reactor).await;
    assert!(reactor.poll_ready(&mut cx).unwrap());
    reactor.service(&mut server, now).unwrap();
    assert_eq!(counts.download.load(Ordering::Relaxed), 1);
    assert!(!reactor.poll_remaining(&mut cx, now, false, false).unwrap());

    let request = [0x5a; 64 << 10];
    assert_eq!(client.tcp_write(client_id, &request), Ok(request.len()));
    for _ in 0..BATCH {
        now += Duration::from_millis(10);
        transfer(&mut client, &mut server, now);
        let pump = reactor.slots[0].pump.as_mut().unwrap();
        pump.drive(&mut server, now, false).unwrap();
        if pump.wants_write_epoll() {
            break;
        }
        transfer(&mut server, &mut client, now);
    }
    // The peer drains the socket after EAGAIN but before EPOLLOUT is requested.
    let snapshot = &reactor.slots[0].pump.as_ref().unwrap().progress.snapshot;
    let sent = snapshot.upload as usize;
    assert!(sent > 0 && sent < request.len());
    peer.read_exact(&mut vec![0; sent]).unwrap();
    wait_for_fd(socket, libc::POLLOUT);
    reactor.mark_ready(handle);
    reactor.service(&mut server, now).unwrap();
    assert!(reactor.slots[0].epoll_out_armed);

    let ready = poll_fn(
        |cx| match reactor.poll_remaining(cx, now, false, false).unwrap() {
            true => Poll::Ready(()),
            false => Poll::Pending,
        },
    );
    tokio::time::timeout(Duration::from_secs(2), ready)
        .await
        .expect("lost writable edge");
    reactor.service(&mut server, now).unwrap();
    peer.read_exact(&mut [0]).unwrap();
}

#[test]
fn shared_second_mod_preserves_epollout_and_resumes_upload() {
    let (mut client, client_id, mut server, id, mut now) = connected();
    let budget = MemoryBudget::new(1 << 20);
    let (epoll, shared) = shared_epoll(&budget);
    let mut reactor = new_reactor(1, &budget);
    reactor.bind_worker_epoll(Arc::clone(&shared), 19).unwrap();
    let (attach, mut observer, mut peer, counters) = constrained_socket(&budget);
    let socket = attach.socket.as_raw_fd();
    let handle = attach_flow(&mut reactor, id, attach, now);
    let request: Vec<u8> = (0..(64 << 10)).map(|i| (i % 251) as u8).collect();
    assert_eq!(client.tcp_write(client_id, &request), Ok(request.len()));
    drive_until_write_wait(
        &mut reactor,
        &mut client,
        &mut server,
        handle,
        &mut now,
        |_, _| {
            panic!("Direct upload ended before the peer opened its window");
        },
    );
    assert!(reactor.slots[0].epoll_out_armed);
    assert!(reactor.slots[0].epoll_et);
    // The second MOD must keep existing writable interest without a new request.
    reactor.slots[0]
        .modify_watch(&mut reactor.epoll, 0, false)
        .unwrap();
    assert!(reactor.slots[0].epoll_out_armed);
    assert!(!reactor.has_pending_work());
    assert!(
        server
            .tcp_peek_rx(id, 1)
            .is_ok_and(|(_, count, _)| count == 1)
    );
    let sent_before_drain = counters.upload.load(Ordering::Relaxed) as usize;
    assert!(sent_before_drain > 0 && sent_before_drain < request.len());

    let token = TOKEN_DIRECT_BIT | (19 << 56) | (1 << 32);
    let mut received = vec![0; request.len()];
    let mut received_len = sent_before_drain;
    peer.read_exact(&mut received[..received_len]).unwrap();
    for _ in 0..BATCH {
        if reactor.slots[0].pump.as_ref().unwrap().wants_write_epoll() {
            wait_for_fd(socket, libc::POLLOUT);
            let ready = wait_for_direct_event(
                &epoll,
                token,
                libc::EPOLLOUT as u32,
                "blocked Direct upload did not receive EPOLLOUT after peer drain",
            );
            reactor.socket_ready(token, ready);
        }
        reactor.service(&mut server, now).unwrap();
        let sent = counters.upload.load(Ordering::Relaxed) as usize;
        assert!(sent > sent_before_drain, "EPOLLOUT did not resume upload");
        peer.read_exact(&mut received[received_len..sent]).unwrap();
        received_len = sent;
        if received_len == request.len() {
            break;
        }
        now += Duration::from_millis(10);
        transfer(&mut server, &mut client, now);
        transfer(&mut client, &mut server, now);
        reactor.mark_ready(handle);
    }
    assert_eq!(received_len, request.len());
    assert_eq!(received, request);

    client.tcp_shutdown(client_id).unwrap();
    deliver_client(
        &mut client,
        &mut server,
        &mut reactor,
        (id, handle),
        &mut now,
    );
    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    peer.shutdown(Shutdown::Write).unwrap();
    let ready = wait_for_direct_event(
        &epoll,
        token,
        libc::EPOLLRDHUP as u32,
        "Direct socket did not receive the peer's FIN after upload",
    );
    reactor.socket_ready(token, ready);
    reactor.service(&mut server, now).unwrap();
    let (snapshot, outcome) = expect_update(&mut observer);
    assert_eq!(snapshot.upload, request.len() as u64);
    assert!(matches!(outcome, Some(DirectOutcome::Finished(Ok(_)))));
    assert_eq!(reactor.epoll_waiters(), 0);
}

#[test]
fn shared_mod_failure_finishes_and_releases_the_absent_watch() {
    let (mut client, client_id, mut server, id, mut now) = connected();
    let budget = MemoryBudget::new(1 << 20);
    let (_epoll, shared) = shared_epoll(&budget);
    let mut reactor = new_reactor(1, &budget);
    reactor.bind_worker_epoll(shared, 0).unwrap();
    let (attach, mut observer, _peer, _) = constrained_socket(&budget);
    let handle = attach_flow(&mut reactor, id, attach, now);
    let socket = &reactor.slots[0].pump.as_ref().unwrap().socket;
    reactor
        .epoll
        .control(libc::EPOLL_CTL_DEL, socket, None)
        .unwrap();
    let request = [0x5a; 64 << 10];
    assert_eq!(client.tcp_write(client_id, &request), Ok(request.len()));
    let slot = &mut reactor.slots[0];
    assert_eq!(
        slot.modify_watch(&mut reactor.epoll, 0, true)
            .unwrap_err()
            .raw_os_error(),
        Some(libc::ENOENT)
    );
    assert!(!slot.epoll_out_armed && !slot.epoll_et);
    let mut closed = None;
    drive_until_write_wait(
        &mut reactor,
        &mut client,
        &mut server,
        handle,
        &mut now,
        |stack, id| {
            assert!(closed.replace(id).is_none());
            stack.tcp_close(id);
        },
    );

    assert_eq!(closed, Some(id));
    let (_, outcome) = expect_update(&mut observer);
    let Some(DirectOutcome::Finished(Err(error))) = outcome else {
        panic!("Direct MOD failure did not reach the terminal observer");
    };
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
        Some(libc::ENOENT)
    );
    assert_eq!(reactor.epoll_waiters(), 0);
    assert!(!reactor.has_pending_work());
    assert_eq!(&reactor.free, &[0]);
}

#[derive(Default)]
struct TerminalWake {
    closed: AtomicBool,
    woken: AtomicBool,
}

impl Wake for TerminalWake {
    fn wake(self: Arc<Self>) {
        assert!(
            self.closed.load(Ordering::Acquire),
            "Direct woke before close"
        );
        self.woken.store(true, Ordering::Release);
    }
}

#[test]
fn finish_callback_precedes_observer_wake_on_success_error_and_drain() {
    for (reset, peer_fin) in [(false, true), (true, false), (false, false)] {
        let (mut client, client_id, mut server, id, mut now) = connected();
        let budget = MemoryBudget::new(1 << 20);
        let (epoll, shared) = shared_epoll(&budget);
        let mut reactor = new_reactor(1, &budget);
        reactor.bind_worker_epoll(Arc::clone(&shared), 0).unwrap();
        let (attach, mut observer, peer, _) = attach_with_live_observation(&budget, false);
        let handle = attach_flow(&mut reactor, id, attach, now);
        assert!(expect_update(&mut observer).0.attached);
        let signal = Arc::new(TerminalWake::default());
        let waker = Waker::from(Arc::clone(&signal));
        let mut cx = Context::from_waker(&waker);
        assert!(observer.poll_update(&mut cx).is_pending());

        if reset {
            client.tcp_abort(client_id);
        } else {
            client.tcp_shutdown(client_id).unwrap();
        }
        now += Duration::from_millis(10);
        transfer(&mut client, &mut server, now);
        reactor.mark_ready(handle);
        if peer_fin {
            peer.shutdown(Shutdown::Write).unwrap();
            let token = TOKEN_DIRECT_BIT | (1 << 32);
            let ready = wait_for_direct_event(
                &epoll,
                token,
                libc::EPOLLRDHUP as u32,
                "Direct socket did not report the peer's FIN",
            );
            reactor.socket_ready(token, ready);
        } else if !reset {
            reactor
                .service_with_finish(&mut server, now, |_, _| panic!("Direct drained early"))
                .unwrap();
            now = reactor.deadline().expect("Direct half-close deadline");
        }
        let mut turn = reactor.begin_service().unwrap();
        let (flow, publish) = reactor.next_finished(&mut server, now, &mut turn).unwrap();
        assert_eq!(flow, id);
        assert_eq!(reactor.live_index(handle), None);
        assert!(!signal.woken.load(Ordering::Acquire));
        server.tcp_close(flow);
        assert!(!signal.closed.swap(true, Ordering::AcqRel));
        publish();

        assert!(signal.woken.load(Ordering::Acquire));
        let (_, outcome) = expect_update(&mut observer);
        let Some(DirectOutcome::Finished(result)) = outcome else {
            panic!("expected terminal Direct observer outcome");
        };
        assert_eq!(result.is_err(), reset);
        assert_eq!(reactor.epoll_waiters(), 0);
    }
}

#[tokio::test]
async fn short_reads_rearm_for_arrivals_before_and_after_the_outer_poll() {
    for before_rearm in [false, true] {
        let (_, _, mut stack, id, now) = connected();
        let budget = MemoryBudget::new(1 << 20);
        let mut reactor = new_reactor(if before_rearm { 1 } else { 2 }, &budget);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(!reactor.poll_ready(&mut cx).unwrap());
        let (a, _observer, mut peer, counts) = attach(&budget);
        let socket = attachment_fd(&a);
        peer.set_nodelay(before_rearm).unwrap();
        let handle = attach_flow(&mut reactor, id, a, now);
        assert!(!owned_kernel_ready(&reactor));
        reactor.service(&mut stack, now).unwrap();
        for n in 1..=3 {
            if !before_rearm {
                assert!(reactor.arm_notification(&mut cx).unwrap());
                peer.write_all(b"x").unwrap();
            } else if n == 1 {
                peer.write_all(b"x").unwrap();
            } else {
                // No other fd or timer can drive the owner between read and rearm.
                std::thread::scope(|scope| {
                    scope.spawn(|| peer.write_all(b"y").unwrap());
                    wait_for_fd(socket, libc::POLLIN);
                });
            }
            let ready = poll_fn(|cx| match reactor.poll_ready(cx).unwrap() {
                true => Poll::Ready(()),
                false => Poll::Pending,
            });
            tokio::time::timeout(Duration::from_secs(2), ready)
                .await
                .expect("lost aggregate edge");
            let before = pump::READS.get();
            reactor.service(&mut stack, now).unwrap();
            assert_eq!(counts.download.load(Ordering::Relaxed), n);
            assert_eq!(
                pump::READS.get() - before,
                1,
                "trailing read after short result"
            );
            assert!(!owned_kernel_ready(&reactor));
            if !before_rearm || n == 3 {
                assert!(!reactor.poll_remaining(&mut cx, now, false, false).unwrap());
            }
        }
        reactor.abort(handle);
        assert!(!reactor.has_pending_work());
    }
}

struct Edge(tokio::sync::Notify);
impl Wake for Edge {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
}

async fn wake_from_sleep(reactor: &mut DirectReactor, trigger: impl FnOnce()) {
    let edge = Arc::new(Edge(tokio::sync::Notify::new()));
    let waker = Waker::from(edge.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(!reactor.arm_for_sleep(&mut cx).unwrap());
    trigger();
    wait_readable(reactor).await;
    assert!(
        futures::FutureExt::now_or_never(edge.0.notified()).is_some(),
        "late edge did not wake owner"
    );
}

#[test]
fn active_inner_poll_is_opt_in_and_never_drives_a_shared_epoll() {
    let budget = MemoryBudget::new(1 << 20);
    let mut reactor = new_reactor(1, &budget);
    assert!(!reactor.active_inner_poll());
    reactor.enable_active_inner_poll();
    assert!(reactor.active_inner_poll());
    let (_epoll, shared) = shared_epoll(&budget);
    reactor.bind_worker_epoll(shared, 0).unwrap();
    reactor.enable_active_inner_poll();
    assert!(!reactor.active_inner_poll());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(!reactor.arm_for_sleep(&mut cx).unwrap());
}

#[tokio::test]
async fn active_inner_poll_recovers_short_reads_and_rearms_after_a_stale_edge() {
    let (_, _, mut stack, id, now) = connected();
    let budget = MemoryBudget::new(1 << 20);
    let mut reactor = new_reactor(1, &budget);
    let mut cx = Context::from_waker(Waker::noop());
    reactor.ensure_notification().unwrap();
    let (attach, _observer, mut peer, counts) = attach(&budget);
    peer.set_nodelay(true).unwrap();
    attach_flow(&mut reactor, id, attach, now);
    reactor.service(&mut stack, now).unwrap();
    peer.write_all(b"a").unwrap();
    wait_for_fd(reactor.epoll.as_raw_fd(), libc::POLLIN);
    let outer = owned_notification(&reactor);
    assert!(outer.poll_read_ready(&mut cx).is_pending());
    assert!(!reactor.service(&mut stack, now).unwrap());
    reactor.enable_active_inner_poll();
    assert!(reactor.service(&mut stack, now).unwrap());
    assert_eq!(counts.download.load(Ordering::Relaxed), 1);
    assert!(!reactor.slots[0].epoll_et);

    peer.write_all(b"b").unwrap();
    wait_readable(&reactor).await;
    reactor.service(&mut stack, now).unwrap();
    assert_eq!(counts.download.load(Ordering::Relaxed), 2);
    let outer = owned_notification(&reactor);
    assert!(outer.poll_read_ready(&mut cx).is_ready());
    wake_from_sleep(&mut reactor, || peer.write_all(b"c").unwrap()).await;
    assert!(reactor.arm_for_sleep(&mut cx).unwrap());
    reactor.service(&mut stack, now).unwrap();
    assert_eq!(counts.download.load(Ordering::Relaxed), 3);
    assert!(!reactor.arm_for_sleep(&mut cx).unwrap());
}

#[tokio::test]
async fn active_inner_poll_resumes_a_blocked_upload_on_one_writable_edge() {
    let (mut client, client_id, mut server, id, mut now) = connected();
    let budget = MemoryBudget::new(1 << 20);
    let mut reactor = new_reactor(1, &budget);
    reactor.enable_active_inner_poll();
    let (attach, _observer, mut peer, counts) = constrained_socket(&budget);
    let handle = attach_flow(&mut reactor, id, attach, now);
    assert_eq!(client.tcp_write(client_id, &[0x5a; 64 << 10]), Ok(64 << 10));
    drive_until_write_wait(
        &mut reactor,
        &mut client,
        &mut server,
        handle,
        &mut now,
        |_, _| panic!("early finish"),
    );
    assert!(reactor.slots[0].epoll_et && reactor.slots[0].epoll_out_armed);
    let sent = counts.upload.load(Ordering::Relaxed);
    assert!(sent > 0 && sent < 64 << 10);
    wake_from_sleep(&mut reactor, || {
        peer.read_exact(&mut vec![0; sent as usize]).unwrap()
    })
    .await;
    reactor.service(&mut server, now).unwrap();
    assert!(counts.upload.load(Ordering::Relaxed) > sent);
}

#[tokio::test]
async fn active_inner_poll_drains_overflow_and_ignores_retired_tokens() {
    let (mut client, _, mut stack, id, mut now) = connected();
    let budget = MemoryBudget::new(1 << 20);
    let mut reactor = new_reactor(BATCH + 1, &budget);
    reactor.enable_active_inner_poll();
    reactor.ensure_notification().unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    let mut peers = Vec::new();
    for _ in 0..=BATCH {
        now += Duration::from_millis(1);
        connect(&mut client);
        transfer(&mut client, &mut stack, now);
        let flow = stack.poll_accept().unwrap().id;
        stack.tcp_accept(flow, AcceptOpts::default()).unwrap();
        transfer(&mut stack, &mut client, now);
        transfer(&mut client, &mut stack, now);
        let (attach, _, peer, counters) = attach(&budget);
        let socket = attachment_fd(&attach);
        let handle = attach_flow(&mut reactor, flow, attach, now);
        peers.push((handle, peer, socket, counters));
    }
    for _ in 0..2 {
        reactor.service(&mut stack, now).unwrap();
    }
    assert!(!reactor.has_pending_work());
    for (_, peer, socket, _) in &mut peers {
        peer.write_all(b"x").unwrap();
        wait_for_fd(*socket, libc::POLLIN);
    }
    assert!(reactor.arm_for_sleep(&mut cx).unwrap());
    assert!(owned_kernel_ready(&reactor));
    for _ in 0..2 {
        reactor.service(&mut stack, now).unwrap();
    }
    assert!(
        peers
            .iter()
            .all(|(_, _, _, c)| c.download.load(Ordering::Relaxed) == 1)
    );
    assert!(!reactor.arm_for_sleep(&mut cx).unwrap());
    let old = peers[0].0;
    let token = reactor
        .epoll
        .token(reactor.slots[old.index].watch_generation, old.index);
    reactor.abort(old);
    reactor.socket_ready(token, libc::EPOLLIN as u32);
    assert!(!reactor.has_pending_work());
    let (attach, _, mut peer, counts) = attach(&budget);
    assert_eq!(attach_flow(&mut reactor, id, attach, now).index, old.index);
    reactor.service(&mut stack, now).unwrap();
    reactor.socket_ready(token, libc::EPOLLIN as u32);
    assert!(!reactor.has_pending_work());
    assert!(!reactor.arm_for_sleep(&mut cx).unwrap());
    peer.write_all(b"y").unwrap();
    wait_for_fd(reactor.epoll.as_raw_fd(), libc::POLLIN);
    assert!(reactor.arm_for_sleep(&mut cx).unwrap());
    reactor.service(&mut stack, now).unwrap();
    assert_eq!(counts.download.load(Ordering::Relaxed), 1);
    assert!(!reactor.arm_for_sleep(&mut cx).unwrap());
}

#[tokio::test]
async fn download_credit_rearms_after_eagain_without_an_empty_turn() {
    for stale in [true, false] {
        let (mut client, _, mut server, id, mut now) = connected();
        let budget = MemoryBudget::new(1 << 20);
        let mut reactor = new_reactor(1, &budget);
        let (a, _observer, mut peer, counts) = attach(&budget);
        peer.set_nodelay(true).unwrap();
        let (_, handle) =
            hold_download_credit(&mut reactor, &mut server, id, a, &mut peer, now).await;
        if stale {
            peer.write_all(b"s").unwrap();
            // Cache the outer edge while the pump still owns read readiness.
            wait_readable(&reactor).await;
        }
        for _ in 0..8 {
            now += Duration::from_millis(10);
            transfer(&mut server, &mut client, now);
            transfer(&mut client, &mut server, now);
        }
        let edge = Arc::new(Edge(tokio::sync::Notify::new()));
        let waker = Waker::from(edge.clone());
        let mut cx = Context::from_waker(&waker);
        let armed = reactor.arm_notification(&mut cx).unwrap();
        assert!(!armed);
        reactor.mark_ready(handle);
        reactor.service(&mut server, now).unwrap();
        let bytes = 1 + u64::from(stale);
        assert_eq!(counts.download.load(Ordering::Relaxed), bytes);
        assert_eq!(reactor.epoll_waiters(), 1);
        assert!(
            !owned_kernel_ready(&reactor),
            "software readiness poisoned epoll"
        );
        assert!(
            !reactor.poll_remaining(&mut cx, now, armed, false).unwrap(),
            "empty turn (stale={stale})"
        );
        peer.write_all(b"x").unwrap();
        tokio::time::timeout(Duration::from_secs(2), edge.0.notified())
            .await
            .expect("lost post-EAGAIN edge");
        assert!(reactor.poll_remaining(&mut cx, now, false, false).unwrap());
        assert!(
            !owned_kernel_ready(&reactor),
            "real edge not dispatched inline"
        );
        reactor.service(&mut server, now).unwrap();
        assert_eq!(counts.download.load(Ordering::Relaxed), bytes + 1);
        reactor.abort(handle);
    }
}

#[tokio::test]
async fn urgent_mark_cannot_strand_the_normal_suffix_of_a_short_read() {
    use nix::sys::socket::{MsgFlags, send};
    let (mut client, client_id, mut server, id, now) = connected();
    let budget = MemoryBudget::new(1 << 20);
    let mut reactor = new_reactor(1, &budget);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(!reactor.poll_ready(&mut cx).unwrap());
    let (a, _observer, mut peer, _) = attach(&budget);
    peer.set_nodelay(true).unwrap();
    peer.write_all(b"a").unwrap();
    assert_eq!(send(peer.as_raw_fd(), b"!", MsgFlags::MSG_OOB).unwrap(), 1);
    peer.write_all(b"b").unwrap();
    wait_for_fd(attachment_fd(&a), libc::POLLPRI);
    let handle = attach_flow(&mut reactor, id, a, now);
    wait_readable(&reactor).await;
    assert!(reactor.poll_ready(&mut cx).unwrap());
    reactor.service(&mut server, now).unwrap();
    transfer(&mut server, &mut client, now + Duration::from_millis(10));
    let mut out = [0; 2];
    assert_eq!(
        client.tcp_read(client_id, &mut out),
        Ok(2),
        "stranded after urgent mark"
    );
    assert_eq!(&out, b"ab");
    reactor.abort(handle);
}

#[tokio::test]
async fn nested_download_quota_keeps_the_unread_suffix_runnable() {
    use nix::sys::socket::{MsgFlags, recv};
    let (mut client, _, mut stack, id, mut now) = connected_with_config(|cfg| {
        cfg.max_flows = 1;
        cfg.tcp_chunk = Some(64 << 10);
        cfg.tcp_snd_buf_max = 512 << 10;
    });
    let budget = MemoryBudget::new(1 << 20);
    let mut reactor = new_reactor(1, &budget);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(!reactor.poll_ready(&mut cx).unwrap());
    let (a, _observer, mut peer, counts) = attach(&budget);
    // Preload one byte beyond the turn, with no subsequent edge to rely on.
    let mut bytes = vec![0x51; (256 << 10) + 1];
    socket2::SockRef::from(&a.socket)
        .set_recv_buffer_size(1 << 20)
        .unwrap();
    peer.write_all(&bytes).unwrap();
    a.socket.set_nonblocking(false).unwrap();
    a.socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    assert_eq!(
        recv(
            attachment_fd(&a),
            &mut bytes,
            MsgFlags::MSG_PEEK | MsgFlags::MSG_WAITALL
        )
        .unwrap(),
        bytes.len()
    );
    a.socket.set_nonblocking(true).unwrap();
    let handle = attach_flow(&mut reactor, id, a, now);
    wait_readable(&reactor).await;
    assert!(reactor.poll_ready(&mut cx).unwrap());
    reactor.service(&mut stack, now).unwrap();
    assert_eq!(counts.download.load(Ordering::Relaxed), 256 << 10);
    assert_eq!(reactor.epoll_waiters(), 0);
    assert!(reactor.poll_remaining(&mut cx, now, false, false).unwrap());
    // Return Stack credit without marking the socket or polling the outer fd.
    for _ in 0..4 {
        now += Duration::from_millis(10);
        transfer(&mut stack, &mut client, now);
        transfer(&mut client, &mut stack, now);
    }
    reactor.service(&mut stack, now).unwrap();
    assert_eq!(counts.download.load(Ordering::Relaxed), bytes.len() as u64);
    assert!(!reactor.poll_remaining(&mut cx, now, false, false).unwrap());
    reactor.abort(handle);
}
