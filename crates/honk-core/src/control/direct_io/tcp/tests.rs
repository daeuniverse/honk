mod download;
mod readiness;
#[cfg(target_os = "linux")]
pub(in crate::control) mod stock;

use super::*;
use crate::relay::RelayProgress;
use honk_netstack::{AcceptOpts, Config, ExcludeSet, Mode, StreamError, TcpState};
use honk_quota::MemoryBudget;
use std::future::poll_fn;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener};
use std::os::fd::RawFd;
use std::sync::atomic::Ordering;

fn client() -> Stack {
    let mut config = Config::new([17; 32]);
    config.local_v4 = Some([192, 0, 2, 1].into());
    Stack::new(config, Instant::now())
}

fn connect(stack: &mut Stack) -> FlowId {
    stack
        .tcp_connect(Instant::now(), "198.51.100.2:443".parse().unwrap())
        .unwrap()
}

pub(crate) fn new_reactor(max_slots: usize, budget: &Arc<MemoryBudget>) -> DirectReactor {
    DirectReactor::new_unbound(max_slots, |bytes| budget.reserve(bytes)).unwrap()
}
pub(super) fn bound_reactor(max_slots: usize, budget: &Arc<MemoryBudget>) -> DirectReactor {
    let epoll = Arc::new(EpollFd::create(budget.reserve(FD_BYTES).unwrap()).unwrap());
    let mut reactor = new_reactor(max_slots, budget);
    reactor.bind_worker_epoll(epoll, 0).unwrap();
    reactor
}

pub(crate) fn attach_flow(
    reactor: &mut DirectReactor,
    id: FlowId,
    attach: DirectAttach,
    now: Instant,
) -> DirectHandle {
    reactor
        .attach(id, attach, now)
        .unwrap_or_else(|_| panic!("Direct fixture attachment refused"))
}

fn attach(budget: &Arc<MemoryBudget>) -> (DirectAttach, DirectObserver, TcpStream, RelayProgress) {
    attach_with_live_observation(budget, true)
}

pub(crate) fn attach_with_live_observation(
    budget: &Arc<MemoryBudget>,
    observe_live: bool,
) -> (DirectAttach, DirectObserver, TcpStream, RelayProgress) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    attach_to(&listener, budget, observe_live)
}

fn attach_to(
    listener: &TcpListener,
    budget: &Arc<MemoryBudget>,
    observe_live: bool,
) -> (DirectAttach, DirectObserver, TcpStream, RelayProgress) {
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let peer = listener.accept().unwrap().0;
    socket.set_nonblocking(true).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let progress = RelayProgress {
        upload: Arc::default(),
        download: Arc::default(),
        outbound: Some(Arc::default()),
        first_response: Some(Arc::new(|| panic!("worker ran shared observer"))),
        on_transfer: Some(Arc::new(|_, _| panic!("worker ran shared observer"))),
    };
    let (attach, observer) = DirectAttach::new(
        socket,
        &progress,
        DirectAttach::credit(|bytes| budget.reserve(bytes)).unwrap(),
        observe_live,
    );
    (attach, observer, peer, progress)
}

pub(crate) fn attachment_fd(attach: &DirectAttach) -> RawFd {
    attach.socket.as_raw_fd()
}

pub(crate) fn wait_for_fd(fd: RawFd, event: libc::c_short) {
    let mut descriptor = libc::pollfd {
        fd,
        events: event,
        revents: 0,
    };
    // SAFETY: the caller holds the fd open and the single pollfd is writable.
    assert_eq!(unsafe { libc::poll(&mut descriptor, 1, 2000) }, 1);
    assert_ne!(descriptor.revents & event, 0);
}

fn expect_update(observer: &mut DirectObserver) -> (DirectSnapshot, Option<DirectOutcome>) {
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    let Poll::Ready(update) = observer.poll_update(&mut cx) else {
        panic!("expected Direct observation revision");
    };
    update
}

use honk_io::epoll::FD_BYTES;
pub(super) fn dispatch(reactor: &mut DirectReactor) -> usize {
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; BATCH];
    let n = reactor
        .epoll
        .as_ref()
        .unwrap()
        .fd
        .wait_nonblocking(&mut events)
        .unwrap();
    for event in &events[..n] {
        reactor.socket_ready(event.u64, event.events);
    }
    n
}
fn ready(reactor: &mut DirectReactor, cx: &mut Context<'_>) -> bool {
    if reactor.epoll_waiters() != 0 {
        dispatch(reactor);
    }
    if !reactor.has_pending_work() {
        cx.waker().wake_by_ref();
    }
    reactor.has_pending_work()
}
#[test]
fn stale_epoll_ready_and_abort_do_not_schedule_a_reused_slot() {
    let (mut client, old_client, mut stack, old, mut now) = connected();
    let budget = MemoryBudget::new(1 << 20);
    let mut reactor = bound_reactor(1, &budget);
    let (attachment, mut first, mut peer, _) = attach(&budget);
    let stale = attach_flow(&mut reactor, old, attachment, now);
    let token = reactor
        .epoll
        .as_ref()
        .unwrap()
        .token(reactor.slots[stale.index].watch_generation, stale.index);
    reactor.abort(stale);
    assert_eq!(reactor.live_index(stale), None);
    assert_eq!(reactor.epoll_waiters, 0);
    let observed = expect_update(&mut first).1;
    assert!(matches!(observed, Some(DirectOutcome::Cancelled)));
    assert_eq!(peer.read(&mut [0]).unwrap(), 0);

    client.tcp_abort(old_client);
    now += Duration::from_millis(10);
    transfer(&mut client, &mut stack, now);
    stack.tcp_close(old);
    assert!(!stack.tcp_retained(old));
    let new_client = client
        .tcp_connect(now, "198.51.100.2:443".parse().unwrap())
        .unwrap();
    now += Duration::from_millis(10);
    transfer(&mut client, &mut stack, now);
    let new = stack.poll_accept().unwrap().id;
    assert_eq!(new.index(), old.index());
    assert_ne!(new, old);
    stack.tcp_accept(new, AcceptOpts::default()).unwrap();
    transfer(&mut stack, &mut client, now);
    transfer(&mut client, &mut stack, now);
    assert_eq!(stack.tcp_state(new), Some(TcpState::Established));

    let (attachment, mut successor, mut peer, _) = attach(&budget);
    let current = attach_flow(&mut reactor, new, attachment, now);
    assert_eq!(current.index, stale.index);
    assert!(expect_update(&mut successor).0.attached);
    reactor.service(&mut stack, now).unwrap();
    assert!(reactor.ready.is_empty());
    assert_eq!(reactor.live_index(stale), None);
    assert_eq!(reactor.live_index(current), Some(current.index));
    assert!(reactor.watched_pump(token).is_none());
    reactor.socket_ready(token, libc::EPOLLIN as u32);
    reactor.mark_ready(stale);
    reactor.abort(stale);
    assert!(reactor.ready.is_empty());
    assert_eq!(reactor.epoll_waiters, 1);
    assert_eq!(reactor.live_index(current), Some(current.index));

    assert_eq!(client.tcp_write(new_client, b"new"), Ok(3));
    now += Duration::from_millis(10);
    deliver_client_turn(&mut client, &mut stack, &mut reactor, (new, current), now);
    let mut received = [0; 3];
    peer.read_exact(&mut received).unwrap();
    assert_eq!(&received, b"new");
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    assert!(first.poll_update(&mut cx).is_pending());
    reactor.close();
    assert_eq!(reactor.epoll_waiters, 0);
    assert!(!reactor.has_pending_work());
    let observed = expect_update(&mut successor).1;
    assert!(matches!(observed, Some(DirectOutcome::Cancelled)));
}

#[test]
fn exhausted_software_generation_retires_the_slot() {
    let mut stack = client();
    let budget = MemoryBudget::new(1 << 20);
    let mut reactor = bound_reactor(2, &budget);
    let now = Instant::now();
    reactor.slots[0].generation = u64::MAX - 1;
    let (attachment, _, _, _) = attach(&budget);
    let last = attach_flow(&mut reactor, connect(&mut stack), attachment, now);
    assert_eq!(last.index, 0);
    assert_eq!(last.generation, u64::MAX);
    assert_eq!(reactor.live_index(last), Some(0));
    reactor.abort(last);
    assert_eq!(reactor.live_index(last), None);
    assert_eq!(reactor.free, [1]);

    let (attachment, _, _, _) = attach(&budget);
    let next = attach_flow(&mut reactor, connect(&mut stack), attachment, now);
    assert_eq!(next.index, 1);
    assert_eq!(next.generation, 1);
    assert_eq!(reactor.live_index(next), Some(1));
}

#[test]
fn close_discards_ready_entries_and_cancels_the_remaining_pump() {
    let mut stack = client();
    let budget = MemoryBudget::new(1 << 20);
    let mut reactor = bound_reactor(2, &budget);
    let now = Instant::now();
    let old = connect(&mut stack);
    let (first, _, _first_peer, _) = attach(&budget);
    let handle = attach_flow(&mut reactor, old, first, now);

    let (second, mut observer, mut peer, _) = attach(&budget);
    assert!(reactor.attach(connect(&mut stack), second, now).is_ok());
    reactor.abort(handle);
    assert!(expect_update(&mut observer).0.attached);
    assert!(reactor.has_pending_work());
    reactor.close();
    assert!(!reactor.has_pending_work());
    assert!(reactor.slots.iter().all(|slot| !slot.queued));
    let observed = expect_update(&mut observer).1;
    assert!(matches!(observed, Some(DirectOutcome::Cancelled)));
    assert_eq!(peer.read(&mut [0]).unwrap(), 0);
}

pub(crate) fn transfer(from: &mut Stack, to: &mut Stack, now: Instant) {
    let mut packet = [0; 2048];
    from.handle_timeout(now);
    while let Some(len) = from.poll_transmit(now, &mut packet) {
        let _ = to.receive(now, &packet[..len]);
    }
}

pub(crate) fn connected() -> (Stack, FlowId, Stack, FlowId, Instant) {
    connected_with_config(|_| {})
}

fn connected_with_config(
    configure: impl FnOnce(&mut Config),
) -> (Stack, FlowId, Stack, FlowId, Instant) {
    let mut now = Instant::now();
    let mut client = client();
    let mut cfg = Config::new([19; 32]);
    cfg.mode = Mode::Transparent {
        exclude: ExcludeSet::default(),
    };
    cfg.tcp_chunk = Some(4096);
    cfg.tcp_snd_buf_max = 4096;
    configure(&mut cfg);
    let mut server = Stack::new(cfg, now);
    let client_id = connect(&mut client);
    now += Duration::from_millis(1);
    transfer(&mut client, &mut server, now);
    let id = server.poll_accept().unwrap().id;
    server.tcp_accept(id, AcceptOpts::default()).unwrap();
    transfer(&mut server, &mut client, now);
    transfer(&mut client, &mut server, now);
    assert_eq!(server.tcp_state(id), Some(TcpState::Established));
    (client, client_id, server, id, now)
}

fn deliver_client(
    client: &mut Stack,
    server: &mut Stack,
    reactor: &mut DirectReactor,
    binding: (FlowId, DirectHandle),
    now: &mut Instant,
) {
    for _ in 0..8 {
        *now += Duration::from_millis(10);
        deliver_client_turn(client, server, reactor, binding, *now);
    }
}

fn deliver_client_turn(
    client: &mut Stack,
    server: &mut Stack,
    reactor: &mut DirectReactor,
    binding: (FlowId, DirectHandle),
    now: Instant,
) {
    transfer(client, server, now);
    mark_stack_events(server, reactor, binding);
    reactor.service(server, now).unwrap();
    transfer(server, client, now);
}

fn mark_stack_events(
    server: &mut Stack,
    reactor: &mut DirectReactor,
    (flow, handle): (FlowId, DirectHandle),
) {
    while let Some((id, _)) = server.poll_event() {
        if id == flow {
            reactor.mark_ready(handle);
        }
    }
}

#[tokio::test]
async fn half_closed_client_receives_every_byte_across_partial_ring_credits() {
    let (mut cl, cid, mut st, id, mut now) = connected();
    let budget = MemoryBudget::new(1 << 20);
    let mut r = bound_reactor(1, &budget);
    let (a, mut observer, mut peer, counters) = attach(&budget);
    let h = attach_flow(&mut r, id, a, now);
    let request = b"complete request before FIN";
    assert_eq!(cl.tcp_write(cid, request).unwrap(), request.len());
    cl.tcp_shutdown(cid).unwrap();
    deliver_client(&mut cl, &mut st, &mut r, (id, h), &mut now);
    let mut received = Vec::new();
    peer.read_to_end(&mut received).unwrap();
    assert_eq!(received, request);
    assert!(r.deadline().is_some());

    let response = (0..(24 << 10)).map(|i| (i % 193) as u8).collect::<Vec<_>>();
    // Arm the real aggregate AsyncFd before the upstream supplies any response.
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    ready(&mut r, &mut cx);
    peer.write_all(&response).unwrap();
    peer.shutdown(Shutdown::Write).unwrap();
    within(poll_fn(|cx| {
        while ready(&mut r, cx) {
            r.service(&mut st, now).unwrap();
            if counters.download.load(Ordering::Relaxed) > 0 {
                return Poll::Ready(());
            }
        }
        Poll::Pending
    }))
    .await;
    let accepted = counters.download.load(Ordering::Relaxed) as usize;
    assert!(accepted > 0 && accepted <= 4096 && accepted < response.len());
    let mut received = Vec::new();
    let mut eof = false;
    for _ in 0..256 {
        now += Duration::from_millis(10);
        transfer(&mut st, &mut cl, now);
        let mut chunk = [0; 1200];
        loop {
            match cl.tcp_read(cid, &mut chunk) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => received.extend_from_slice(&chunk[..n]),
                Err(StreamError::WouldBlock) => break,
                Err(error) => panic!("client read: {error:?}"),
            }
        }
        transfer(&mut cl, &mut st, now);
        mark_stack_events(&mut st, &mut r, (id, h));
        ready(&mut r, &mut cx);
        r.service(&mut st, now).unwrap();
        if eof {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(eof);
    assert_eq!(received, response);
    let (snapshot, terminal) = poll_fn(|cx| observer.poll_update(cx)).await;
    assert_eq!(snapshot.upload, request.len() as u64);
    assert_eq!(snapshot.download, response.len() as u64);
    assert!(snapshot.first_response >= snapshot.first_upload);
    assert!(
        matches!(terminal, Some(DirectOutcome::Finished(Ok(stats))) if stats.total_bytes == snapshot.upload + snapshot.download)
    );
    assert!(r.deadline().is_none());
}

#[tokio::test]
async fn upstream_fin_allows_client_to_finish_its_request() {
    let (mut cl, cid, mut st, id, mut now) = connected();
    let budget = MemoryBudget::new(1 << 20);
    let mut r = bound_reactor(1, &budget);
    let (a, mut observer, mut peer, _) = attach(&budget);
    peer.shutdown(Shutdown::Write).unwrap();
    let h = attach_flow(&mut r, id, a, now);
    within(poll_fn(|cx| {
        while ready(&mut r, cx) {
            r.service(&mut st, now).unwrap();
            if r.deadline().is_some() {
                return Poll::Ready(());
            }
        }
        Poll::Pending
    }))
    .await;
    transfer(&mut st, &mut cl, now);
    assert_eq!(cl.tcp_read(cid, &mut [0]), Ok(0));
    assert!(r.deadline().is_some());
    let request = b"late request";
    assert_eq!(cl.tcp_write(cid, request).unwrap(), request.len());
    cl.tcp_shutdown(cid).unwrap();
    deliver_client(&mut cl, &mut st, &mut r, (id, h), &mut now);
    let mut bytes = Vec::new();
    peer.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, request);
    let (snapshot, terminal) = poll_fn(|cx| observer.poll_update(cx)).await;
    assert!(matches!(terminal, Some(DirectOutcome::Finished(Ok(_)))));
    assert_eq!(snapshot.upload, request.len() as u64);
    assert!(snapshot.first_response.is_none());
}

#[tokio::test]
async fn preconsumption_refusal_returns_the_same_connected_socket() {
    let mut stack = client();
    let budget = MemoryBudget::new(1 << 20);
    let mut reactor = bound_reactor(1, &budget);
    let (active, _active_observer, _active_peer, _) = attach(&budget);
    let now = Instant::now();
    assert!(reactor.attach(connect(&mut stack), active, now).is_ok());
    let (second, mut observer, mut peer, counters) = attach(&budget);
    let fd = second.socket.as_raw_fd();
    peer.write_all(b"early").unwrap();
    let refused = reactor
        .attach(connect(&mut stack), second, now)
        .unwrap_err();
    refused.reject();
    let (snapshot, outcome) = poll_fn(|cx| observer.poll_update(cx)).await;
    let Some(DirectOutcome::Fallback(mut socket)) = outcome else {
        panic!("socket lost");
    };
    assert!(!snapshot.attached);
    assert_eq!(counters.download.load(Ordering::Relaxed), 0);
    assert_eq!(socket.as_raw_fd(), fd);
    socket.set_nonblocking(false).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut bytes = [0; 5];
    socket.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"early");
}

#[tokio::test]
async fn reset_retains_original_error_and_socket_side() {
    for client_reset in [true, false] {
        let (mut cl, cid, mut st, id, mut now) = connected();
        let budget = MemoryBudget::new(1 << 20);
        let mut r = bound_reactor(1, &budget);
        let (a, mut observer, peer, _) = attach(&budget);
        let h = attach_flow(&mut r, id, a, now);
        if client_reset {
            cl.tcp_abort(cid);
            deliver_client(&mut cl, &mut st, &mut r, (id, h), &mut now);
        } else {
            socket2::SockRef::from(&peer)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
            drop(peer);
        }
        let outcome = within(poll_fn(|cx| {
            while ready(&mut r, cx) {
                r.service(&mut st, now).unwrap();
            }
            loop {
                match observer.poll_update(cx) {
                    Poll::Ready((_, Some(outcome))) => return Poll::Ready(outcome),
                    Poll::Ready((_, None)) => {}
                    Poll::Pending => return Poll::Pending,
                }
            }
        }))
        .await;
        let DirectOutcome::Finished(Err(error)) = outcome else {
            panic!("lost reset");
        };
        assert_eq!(error.is::<crate::relay::ClientIoError>(), client_reset);
        let error = error.downcast_ref::<io::Error>().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        if client_reset {
            assert_eq!(
                error
                    .get_ref()
                    .and_then(|error| error.downcast_ref::<StreamError>()),
                Some(&StreamError::Reset)
            );
        } else {
            assert_eq!(error.raw_os_error(), Some(libc::ECONNRESET));
        }
    }
}

#[test]
fn rate_completion_wakes_immediately() {
    use crate::control::netstack::RemoteProgress;
    use crate::test_support::counting_waker;
    let (mut cl, cid, mut st, id, now) = connected();
    let budget = MemoryBudget::new(1 << 20);
    let mut r = bound_reactor(1, &budget);
    let (a, mut obs, _peer, _) = attach(&budget);
    let start = now.max(Instant::now());
    let at = |ms| start + Duration::from_millis(ms);
    let h = attach_flow(&mut r, id, a, start);
    let writer = &mut r.slots[h.index].pump.as_mut().unwrap().progress;
    let (remote, mut accept) = RemoteProgress::live_writer(id);
    // Last ordinary report at 950 ms, only half an interval before completion.
    for ms in (0..=8).map(|i| i * 100).chain([950]) {
        writer.add(true, 65536, at(ms), None);
        accept(65536, at(ms));
    }
    writer.publish();
    assert_eq!(expect_update(&mut obs).0.upload, 10 * 65536);
    let (direct_wakes, dw) = counting_waker();
    let (remote_wakes, rw) = counting_waker();
    assert!(obs.poll_update(&mut Context::from_waker(&dw)).is_pending());
    let mut cx = Context::from_waker(&rw);
    assert!(remote.poll_changed(&mut cx, remote.accepted()).is_pending());
    accept(4096, at(1000));
    assert_eq!(remote_wakes.load(Ordering::Relaxed), 1);
    let rates = remote.snapshot().3.unwrap();
    assert_eq!(rates.last().unwrap()[2], 10 * 65536 + 4096);
    assert_eq!(cl.tcp_write(cid, &[1; 1024]), Ok(1024));
    deliver_client_turn(&mut cl, &mut st, &mut r, (id, h), at(1000));
    assert_eq!(direct_wakes.load(Ordering::Relaxed), 1);
    let rates = expect_update(&mut obs).0.rates;
    assert_eq!(rates.last().unwrap().3, 10 * 65536 + 1024);
    assert!(r.deadline().is_none());
}

#[test]
fn quiet_flow_reports_accepted_bytes_and_an_idle_half_close_expires() {
    for observe_live in [false, true] {
        let (mut cl, cid, mut st, id, stack_now) = connected();
        let budget = MemoryBudget::new(1 << 20);
        let mut r = bound_reactor(1, &budget);
        let (attach, mut observer, mut peer, counters) =
            attach_with_live_observation(&budget, observe_live);
        let started = stack_now.max(Instant::now());
        let h = attach_flow(&mut r, id, attach, started);
        let (accepted, outcome) = expect_update(&mut observer);
        assert!(accepted.attached && outcome.is_none());
        assert_eq!(accepted.upload, 0);

        let mut cx = Context::from_waker(futures::task::noop_waker_ref());
        let first_at = started + Duration::from_millis(10);
        assert_eq!(cl.tcp_write(cid, b"a"), Ok(1));
        deliver_client_turn(&mut cl, &mut st, &mut r, (id, h), first_at);
        assert_eq!(counters.upload.load(Ordering::Relaxed), 1);
        if observe_live {
            let (first, outcome) = expect_update(&mut observer);
            assert_eq!(first.upload, 1);
            assert_eq!(first.first_upload, Some(first_at));
            assert!(outcome.is_none());
        } else {
            assert!(observer.poll_update(&mut cx).is_pending());
        }
        assert!(r.deadline().is_none());

        let second_at = first_at + Duration::from_millis(10);
        assert_eq!(cl.tcp_write(cid, b"b"), Ok(1));
        deliver_client_turn(&mut cl, &mut st, &mut r, (id, h), second_at);
        let outbound = &counters.outbound.as_ref().unwrap().tx_bytes;
        assert_eq!(counters.upload.load(Ordering::Relaxed), 2);
        assert_eq!(outbound.load(Ordering::Relaxed), 2);
        let report_at = second_at + REPORT_INTERVAL;
        assert_eq!(r.deadline(), observe_live.then_some(report_at));
        r.service(&mut st, report_at - Duration::from_nanos(1))
            .unwrap();
        assert!(observer.poll_update(&mut cx).is_pending());
        r.service(&mut st, report_at).unwrap();
        if observe_live {
            let (updated, outcome) = expect_update(&mut observer);
            assert_eq!(updated.upload, 2);
            assert_eq!(updated.first_upload, Some(first_at));
            assert!(outcome.is_none());
        } else {
            assert!(observer.poll_update(&mut cx).is_pending());
        }
        assert!(r.deadline().is_none());

        let fin_at = report_at + Duration::from_millis(10);
        assert_eq!(cl.tcp_write(cid, b"c"), Ok(1));
        cl.tcp_shutdown(cid).unwrap();
        let earliest_drain = fin_at.max(Instant::now()) + DRAIN_DEADLINE;
        deliver_client_turn(&mut cl, &mut st, &mut r, (id, h), fin_at);
        let latest_drain = fin_at.max(Instant::now()) + DRAIN_DEADLINE;
        let mut request = Vec::new();
        peer.read_to_end(&mut request).unwrap();
        assert_eq!(request, b"abc");
        assert!(observer.poll_update(&mut cx).is_pending());

        let drain_at = r.slots[h.index].timers[DRAIN].deadline.unwrap();
        assert!((earliest_drain..=latest_drain).contains(&drain_at));
        r.service(&mut st, drain_at).unwrap();
        let (snapshot, outcome) = expect_update(&mut observer);
        let Some(DirectOutcome::Finished(Ok(stats))) = outcome else {
            panic!("expected the idle download half to expire");
        };
        assert_eq!(stats.total_bytes, 3);
        assert_eq!(stats.duration_ms, (drain_at - started).as_millis() as u64);
        assert_eq!(snapshot.upload, 3);
        assert_eq!(snapshot.first_upload, Some(first_at));
        assert_eq!(counters.upload.load(Ordering::Relaxed), 3);
        assert_eq!(outbound.load(Ordering::Relaxed), 3);
        assert!(observer.poll_update(&mut cx).is_pending());
        assert!(r.deadline().is_none());
        transfer(&mut st, &mut cl, drain_at);
        assert_eq!(cl.tcp_read(cid, &mut [0]), Ok(0));
    }
}

#[test]
fn drain_arm_and_renewal_allow_full_idle_time_after_an_old_turn() {
    let (mut client, client_id, mut server, id, mut stack_now) = connected();
    let budget = MemoryBudget::new(1 << 20);
    let mut reactor = bound_reactor(1, &budget);
    let (attach, mut observer, mut peer, _) = attach_with_live_observation(&budget, false);
    let old_turn = Instant::now() - Duration::from_secs(1);
    peer.shutdown(Shutdown::Write).unwrap();
    wait_for_fd(attach.socket.as_raw_fd(), libc::POLLRDHUP);
    let handle = attach_flow(&mut reactor, id, attach, old_turn);
    assert!(expect_update(&mut observer).0.attached);

    dispatch(&mut reactor);
    let before_fin = Instant::now();
    reactor.service(&mut server, old_turn).unwrap();
    let after_fin = Instant::now();
    let first_deadline = reactor.deadline().expect("draining after upstream FIN");
    assert!((before_fin + DRAIN_DEADLINE..=after_fin + DRAIN_DEADLINE).contains(&first_deadline));

    stack_now += Duration::from_millis(10);
    transfer(&mut server, &mut client, stack_now);
    assert_eq!(client.tcp_read(client_id, &mut [0]), Ok(0));
    assert_eq!(client.tcp_write(client_id, b"survivor"), Ok(8));
    stack_now += Duration::from_millis(10);
    transfer(&mut client, &mut server, stack_now);
    reactor.mark_ready(handle);

    let before_upload = Instant::now();
    reactor.service(&mut server, old_turn).unwrap();
    let after_upload = Instant::now();
    let renewed = reactor.deadline().expect("draining after surviving upload");
    assert!((before_upload + DRAIN_DEADLINE..=after_upload + DRAIN_DEADLINE).contains(&renewed));
    assert!(renewed > first_deadline);
    let mut request = [0; 8];
    peer.read_exact(&mut request).unwrap();
    assert_eq!(&request, b"survivor");

    reactor.service(&mut server, first_deadline).unwrap();
    assert_eq!(reactor.deadline(), Some(renewed));
    reactor.service(&mut server, renewed).unwrap();
    let (snapshot, outcome) = expect_update(&mut observer);
    assert_eq!(snapshot.upload, 8);
    assert!(matches!(outcome, Some(DirectOutcome::Finished(Ok(stats))) if stats.total_bytes == 8));
}

#[tokio::test]
async fn upstream_reset_while_client_fin_and_stack_credit_held() {
    for release_credit in [false, true] {
        let (mut cl, cid, mut st, id, mut now) = connected();
        let budget = MemoryBudget::new(1 << 20);
        let mut r = bound_reactor(1, &budget);
        let (attach, mut observer, mut peer, counters) = attach(&budget);
        let h = attach_flow(&mut r, id, attach, now);
        cl.tcp_shutdown(cid).unwrap();
        deliver_client(&mut cl, &mut st, &mut r, (id, h), &mut now);
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);

        // The first chunk fits the Stack. Leave the extra byte buffered in the socket.
        let response = [0x5a; 4097];
        peer.write_all(&response).unwrap();
        within(poll_fn(|cx| {
            while ready(&mut r, cx) {
                r.service(&mut st, now).unwrap();
                if counters.download.load(Ordering::Relaxed) == 4096 {
                    return Poll::Ready(());
                }
            }
            Poll::Pending
        }))
        .await;
        assert!(matches!(
            st.tcp_reserve_tx(id, 1, |_| panic!("Stack must be full")),
            Err(StreamError::WouldBlock)
        ));
        let index = h.index;
        let pump = r.slots[index].pump.as_ref().unwrap();
        let mut tail = [0];
        assert_eq!(pump.socket().peek(&mut tail).unwrap(), 1);
        assert_eq!(tail, [0x5a]);
        socket2::SockRef::from(&peer)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(peer);
        // Wait for the real error without clearing SO_ERROR or touching the buffered byte.
        wait_for_fd(pump.socket().as_raw_fd(), libc::POLLERR);
        assert!(!r.service(&mut st, now).unwrap());
        wait_for_fd(r.epoll.as_ref().unwrap().fd.as_raw_fd(), libc::POLLIN);
        assert!(r.live_index(h).is_some());
        if release_credit {
            // A real client ACK restores credit. readv must deliver the tail before the reset.
            deliver_client(&mut cl, &mut st, &mut r, (id, h), &mut now);
        } else {
            // Expire the drain deadline while withholding every client ACK.
            now = r.slots[index].timers[DRAIN].deadline.unwrap();
            r.service(&mut st, now).unwrap();
        }
        let (snapshot, outcome) = within(poll_fn(|cx| observer.poll_update(cx))).await;
        let Some(DirectOutcome::Finished(Err(error))) = outcome else {
            panic!("lost upstream reset");
        };
        assert!(!error.is::<crate::relay::ClientIoError>());
        let observed = error.downcast_ref::<io::Error>().unwrap().raw_os_error();
        assert_eq!(observed, Some(libc::ECONNRESET));
        let expected = if release_credit { 4097 } else { 4096 };
        assert_eq!(snapshot.download, expected);
        assert_eq!(counters.download.load(Ordering::Relaxed), expected);
        assert_eq!(snapshot.upload, 0);
        assert_eq!(r.live_index(h), None);
        assert!(
            observer
                .poll_update(&mut Context::from_waker(futures::task::noop_waker_ref()))
                .is_pending()
        );
    }
}

// XDP's shared-dispatch fixture checks software readiness without consuming another
// realm's kernel events. Only the worker may read this epoll descriptor.
impl DirectReactor {
    pub(crate) fn poll_ready(&self, _: &mut Context<'_>) -> io::Result<bool> {
        self.epoll.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        Ok(self.has_pending_work())
    }
}

#[test]
fn standalone_tun_tso_wave_budget_gates_competing_flows_only() {
    let budget = Arc::new(MemoryBudget::new(4 << 20));
    let mut reactor = bound_reactor(8, &budget);
    let tso = honk_netstack::TxCaps {
        tso4: true,
        csum4: true,
        ..honk_netstack::TxCaps::NONE
    };

    // Not standalone TUN: download_budget stays unlimited and caps are suppressed.
    reactor.ready.push_back(0);
    reactor.ready.push_back(1);
    let non_tun = reactor.begin_service_with_caps(tso).unwrap();
    assert_eq!(non_tun.download_budget, usize::MAX);
    assert!(!non_tun.service.caps.tso4);

    // Standalone TUN with TSO and 2 ready flows: wave budget activates.
    reactor.standalone_tun = true;
    let two_flows = reactor.begin_service_with_caps(tso).unwrap();
    assert_eq!(two_flows.download_budget, TUN_WAVE_BYTES);
    assert!(two_flows.service.caps.tso4);
    assert_eq!(two_flows.service.competing, 2);

    // Without TSO caps: wave budget stays unlimited.
    let no_tso = reactor
        .begin_service_with_caps(honk_netstack::TxCaps::NONE)
        .unwrap();
    assert_eq!(no_tso.download_budget, usize::MAX);

    // Single ready flow after idle finish: pacing and wave budget both stay off.
    reactor.ready.pop_back();
    let mut one_flow = reactor.begin_service_with_caps(tso).unwrap();
    assert_eq!(one_flow.download_budget, usize::MAX);
    assert!(!one_flow.service.caps.tso4);
    assert_eq!(one_flow.service.competing, 1);

    // Budget-hit finish tracks live ready.len() without latching stale peaks.
    one_flow.budget_hit = true;
    reactor.finish_service(&one_flow);
    assert_eq!(reactor.last_bulk_active, 1);
    reactor.ready.clear();
}

#[cfg(target_os = "linux")]
pub(crate) mod ss {
    use super::*;
    use aes_gcm::{Aes128Gcm, KeyInit, Nonce, aead::Aead};
    use honk_config::node::{Node, OutboundConfig};
    use honk_outbound::proxy::ProxyRegistry;
    use io::ErrorKind::{ConnectionReset, InvalidData};
    use md5::{Digest, Md5};
    use socket2::SockRef;
    const SALT: [u8; 16] = [12; 16];
    pub(crate) fn cipher(salt: &[u8]) -> Aes128Gcm {
        let mut key = [0; 16];
        hkdf::Hkdf::<sha1::Sha1>::new(Some(salt), &Md5::digest(b"s"))
            .expand(b"ss-subkey", &mut key)
            .unwrap();
        Aes128Gcm::new_from_slice(&key).unwrap()
    }
    pub(crate) fn wire(salt: &[u8], mut i: u128, parts: &[&[u8]]) -> Vec<u8> {
        let c = cipher(salt);
        let mut out = Vec::new();
        for p in parts {
            for b in [&(p.len() as u16).to_be_bytes()[..], p] {
                let nonce = Nonce::try_from(&i.to_le_bytes()[..12]).unwrap();
                out.extend(c.encrypt(&nonce, b).unwrap());
                i += 1;
            }
        }
        out
    }
    pub(crate) fn node(a: std::net::SocketAddr, legacy: bool) -> Node {
        let mut node = Node {
            name: "ss".into(),
            host: a.ip().to_string(),
            address: a.to_string(),
            port: a.port(),
            outbound: OutboundConfig::Shadowsocks(Default::default()),
            ..Default::default()
        };
        let s = node.shadowsocks_mut().unwrap();
        s.encryption = (!legacy).then(|| "2022-blake3-aes-128-gcm".into());
        let psk = "AAECAwQFBgcICQoLDA0ODw==";
        s.password = Some(if legacy { "s" } else { psk }.into());
        node.id = node.derive_id();
        node
    }
    async fn dial(b: &Arc<MemoryBudget>) -> (DirectAttach, DirectObserver, TcpStream, [u8; 16]) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        SockRef::from(&listener).set_tcp_mss(512).unwrap();
        SockRef::from(&listener).set_recv_buffer_size(2048).unwrap();
        let a = listener.local_addr().unwrap();
        let reg = ProxyRegistry::default_resolver().unwrap();
        let dial = reg
            .dial(&node(a, true), a, None, Duration::from_secs(1))
            .await;
        let p = dial.unwrap();
        assert!(p.is_plain_ss() && !p.is_unowned_tcp());
        let mut peer = listener.accept().unwrap().0;
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut salt = [0; 16];
        peer.read_exact(&mut salt).unwrap();
        peer.read_exact(&mut [0; 41]).unwrap();
        let (a, o) = super::stock::prepare(b, p, honk_config::types::NodeProtocol::SS);
        (a, o, peer, salt)
    }
    fn queue() -> (Arc<MemoryBudget>, DirectReactor) {
        let b = MemoryBudget::new(4 << 20);
        let mut r = bound_reactor(2, &b);
        r.standalone_tun = true;
        (b, r)
    }
    #[tokio::test]
    async fn t1b_scratch_first_last() {
        let (b, mut r) = queue();
        let base = b.used();
        let (_, _, _, id, now) = connected();
        let (a, o, _, _) = dial(&b).await;
        let (other, obs, _, _) = dial(&b).await;
        let batch = 139264 + size_of::<WorkerScratch>();
        let before = b.used();
        let h = attach_flow(&mut r, id, a, now);
        let next = b.used();
        assert_eq!(next - before, batch + DirectAttach::CAP_BYTES);
        let second = attach_flow(&mut r, id, other, now);
        assert_eq!(b.used(), next);
        r.abort(h);
        assert_eq!(b.used(), next);
        r.abort(second);
        assert_eq!(b.used(), next - batch);
        r.close();
        drop((o, obs));
        assert_eq!(b.used(), base);
    }
    async fn ss_harness(
        id: FlowId,
        now: Instant,
    ) -> (
        Arc<MemoryBudget>,
        DirectReactor,
        DirectHandle,
        DirectObserver,
        TcpStream,
        RawFd,
    ) {
        let (b, mut r) = queue();
        let (a, o, peer, _) = dial(&b).await;
        let fd = attachment_fd(&a);
        let h = attach_flow(&mut r, id, a, now);
        (b, r, h, o, peer, fd)
    }
    #[tokio::test]
    async fn t1b_ss_max_rx_carry() {
        let (mut cl, cid, mut st, id, mut now) = connected();
        let (b, mut r, h, mut o, mut peer, fd) = ss_harness(id, now).await;
        let before = b.used();
        let payload = (0..65535).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let bytes = wire(&SALT, 0, &[&payload, b"!"]);
        let (record, tail) = bytes.split_at(65569);
        for part in [&SALT[..], &record[..65536], &record[65536..], tail] {
            peer.write_all(part).unwrap();
            wait_for_fd(fd, libc::POLLIN);
            dispatch(&mut r);
            r.service(&mut st, now).unwrap();
        }
        let snapshot = expect_update(&mut o).0;
        assert_eq!(snapshot.download, 4096);
        assert!(snapshot.first_response.is_some());
        assert_eq!(b.used() - before, 73728);
        let mut out = vec![0; 65536];
        let mut n = 0;
        for _ in 0..200 {
            now += Duration::from_millis(20);
            transfer(&mut st, &mut cl, now);
            n += cl.tcp_read(cid, &mut out[n..]).unwrap_or(0);
            if n == out.len() {
                break;
            }
            transfer(&mut cl, &mut st, now);
            mark_stack_events(&mut st, &mut r, (id, h));
            dispatch(&mut r);
            r.service(&mut st, now).unwrap();
        }
        assert_eq!(n, 65536);
        assert_eq!(out, [payload, vec![b'!']].concat());
        assert_eq!(b.used(), before);
    }
    #[tokio::test]
    async fn t1b_greeting_arrival() -> io::Result<()> {
        let (mut cl, cid, mut st, id, now) = connected();
        let (_budget, mut r, h, mut obs, mut peer, fd) = ss_harness(id, now).await;
        let start = now + Duration::from_secs(5);
        assert_eq!(st.tcp_write(id, &[1; 4096]), Ok(4096));
        peer.write_all(&SALT)?;
        for i in [0, 2] {
            let at = start + Duration::from_secs(i);
            peer.write_all(&wire(&SALT, i.into(), &[&[3; 4096]]))?;
            wait_for_fd(fd, libc::POLLIN);
            dispatch(&mut r);
            r.service(&mut st, at)?;
            if i == 0 {
                let snap = expect_update(&mut obs).0;
                assert_eq!((snap.download, snap.first_response), (0, None));
                assert_eq!(cl.tcp_write(cid, b"q"), Ok(1));
                transfer(&mut cl, &mut st, at);
                r.mark_ready(h);
                r.service(&mut st, at + Duration::from_millis(5))?;
                let snap = expect_update(&mut obs).0;
                assert_eq!((snap.upload, snap.first_response), (1, None));
            }
            let later = at + Duration::from_secs(1);
            transfer(&mut st, &mut cl, at);
            transfer(&mut cl, &mut st, later);
            r.mark_ready(h);
            r.service(&mut st, later)?;
            r.slots[h.index].pump.as_ref().unwrap().progress.publish();
            let snap = expect_update(&mut obs).0;
            assert_eq!(snap.first_response, Some(start));
            assert_eq!(snap.first_after_upload, (i != 0).then_some(at));
            assert_eq!(snap.last_download, Some(later));
        }
        Ok(())
    }
    #[tokio::test]
    async fn t1b_ss_short_write_fin() -> io::Result<()> {
        for reset in [false, true] {
            let (mut cl, cid, mut st, id, mut now) = connected();
            let (b, mut r) = queue();
            let base = b.used();
            let (a, mut obs, mut peer, salt) = dial(&b).await;
            SockRef::from(&*a.socket).set_send_buffer_size(1024)?;
            let fd = attachment_fd(&a);
            let h = attach_flow(&mut r, id, a, now);
            // Grow the initial 16-bit receive window before presenting one full loan.
            let bulk = vec![71; 65536];
            let expect = wire(&salt, 2, &bulk.chunks(16383).collect::<Vec<_>>());
            assert_eq!(expect.len(), 65706);
            for n in [32768, 65536] {
                assert_eq!(cl.tcp_write(cid, &bulk[..n]), Ok(n));
                if n == 65536 && !reset {
                    cl.tcp_shutdown(cid).unwrap();
                }
                for _ in 0..40 {
                    now += Duration::from_millis(10);
                    transfer(&mut cl, &mut st, now);
                    transfer(&mut st, &mut cl, now);
                }
                if n == 32768 {
                    assert_eq!(st.tcp_read(id, &mut vec![0; n]), Ok(n));
                }
            }
            super::FLUSHES.set(0);
            let before = b.used();
            r.service(&mut st, now)?;
            assert!(r.slots[h.index].epoll_out_armed);
            assert!(!r.slots[h.index].queued);
            assert_eq!(super::FLUSHES.get(), 0, "extra tail write");
            let snap = expect_update(&mut obs).0;
            assert_eq!(snap.upload, 65536);
            let retained = b.used() - before;
            assert!((1..65706).contains(&retained));
            if reset {
                cl.tcp_abort(cid);
                deliver_client_turn(&mut cl, &mut st, &mut r, (id, h), now);
                let (end, outcome) = expect_update(&mut obs);
                assert_eq!((end.upload, end.download), (snap.upload, snap.download));
                let Some(DirectOutcome::Finished(Err(e))) = outcome else {
                    panic!("missing reset")
                };
                assert!(e.is::<crate::relay::ClientIoError>());
                assert_eq!(e.downcast::<io::Error>().unwrap().kind(), ConnectionReset);
                assert!(r.scratch.is_none() && r.live_index(h).is_none());
                assert!(r.deadline().is_none());
            } else {
                let reader = std::thread::spawn(move || {
                    let mut got = Vec::new();
                    peer.read_to_end(&mut got).map(|_| got)
                });
                for _ in 0..256 {
                    if !r.slots[h.index]
                        .pump
                        .as_ref()
                        .is_some_and(Pump::wants_write_epoll)
                    {
                        break;
                    }
                    wait_for_fd(fd, libc::POLLOUT);
                    dispatch(&mut r);
                    r.service(&mut st, now)?;
                }
                assert_eq!(reader.join().unwrap()?, expect);
                assert!(r.slots[h.index].timers[DRAIN].deadline.is_some());
                assert_eq!(b.used(), before);
                r.abort(h);
            }
            drop(obs);
            assert_eq!(b.used(), base);
        }
        Ok(())
    }
    #[tokio::test]
    async fn t1b_drain_latched_err() -> io::Result<()> {
        for case in ["bad", "ack", "clean", "rst"] {
            let (bad, ack) = (case != "clean", case == "ack");
            let (mut cl, cid, mut st, id, mut now) = connected();
            let (_budget, mut r, h, mut obs, mut peer, fd) = ss_harness(id, now).await;
            cl.tcp_shutdown(cid).unwrap();
            deliver_client(&mut cl, &mut st, &mut r, (id, h), &mut now);
            let mut packet = SALT.to_vec();
            packet.extend(wire(&SALT, 0, &[&[7; 8192]]));
            packet.resize(packet.len() + 18 * usize::from(bad), 0);
            peer.write_all(&packet)?;
            wait_for_fd(fd, libc::POLLIN);
            dispatch(&mut r);
            r.service(&mut st, now)?;
            assert_eq!(expect_update(&mut obs).0.download, 4096);
            if case == "rst" {
                SockRef::from(&peer).set_linger(Some(Duration::ZERO))?;
                drop(peer);
                wait_for_fd(fd, libc::POLLERR);
            }
            if ack {
                deliver_client(&mut cl, &mut st, &mut r, (id, h), &mut now);
            } else {
                r.service(&mut st, now + DRAIN_DEADLINE + Duration::from_secs(1))?;
            }
            let (snap, end) = expect_update(&mut obs);
            assert_eq!(snap.download, if ack { 8192 } else { 4096 });
            match end.unwrap() {
                DirectOutcome::Finished(Err(e)) if bad => {
                    let e = e.downcast::<io::Error>().unwrap();
                    assert_eq!(e.kind(), InvalidData);
                    use honk_outbound::proxy::NodeFailure;
                    assert!(e.get_ref().unwrap().is::<NodeFailure>());
                }
                DirectOutcome::Cancelled if !bad => (),
                _ => panic!("lost latched error: bad={bad} ack={ack}"),
            }
        }
        Ok(())
    }
    #[tokio::test]
    async fn t1b_ss_latched_err_and_tso() {
        for reset in [false, true] {
            let (mut cl, _, mut st, id, now) =
                connected_with_config(|c| c.tcp_snd_buf_max = 256 << 10);
            let (b, mut r) = queue();
            let (a, mut obs, mut peer, _) = dial(&b).await;
            let h = attach_flow(&mut r, id, a, now);
            let (sibling, mut other, _peer) = sibling(&b, &mut r, &mut cl, &mut st, now).await;
            let mut input = SALT.to_vec();
            input.extend(wire(&SALT, 0, &[&[][..]; 2048]));
            input.extend(wire(&SALT, 4096, &[&[7; 8192]]));
            if !reset {
                input.extend([0; 18]);
            }
            peer.write_all(&input).unwrap();
            if reset {
                SockRef::from(&peer)
                    .set_linger(Some(Duration::ZERO))
                    .unwrap();
                drop(peer);
            }
            dispatch(&mut r);
            r.service(&mut st, now).unwrap();
            assert_eq!(expect_update(&mut obs).0.download, 0);
            assert!(r.slots[h.index].queued);
            assert_eq!(expect_update(&mut other).0.download, 1);
            r.mark_ready(sibling);
            let mut caps = honk_netstack::TxCaps::NONE;
            caps.tso4 = true;
            caps.csum4 = true;
            let mut turn = r.begin_service_with_caps(caps).unwrap();
            assert!(turn.service.caps.tso4);
            super::TSO_LOANS.set(0);
            while r.step(&mut st, now, &mut turn).publish() {}
            assert_eq!(super::TSO_LOANS.get(), 1);
            let (snap, end) = expect_update(&mut obs);
            assert_eq!(snap.download, 8192);
            let Some(DirectOutcome::Finished(Err(err))) = end else {
                panic!("missing terminal error")
            };
            let error = err.downcast_ref::<io::Error>().unwrap();
            let kind = if reset { ConnectionReset } else { InvalidData };
            assert_eq!(error.kind(), kind);
        }
    }
    async fn sibling(
        b: &Arc<MemoryBudget>,
        r: &mut DirectReactor,
        cl: &mut Stack,
        st: &mut Stack,
        now: Instant,
    ) -> (DirectHandle, DirectObserver, TcpStream) {
        let _ = connect(cl);
        transfer(cl, st, now);
        let id = st.poll_accept().unwrap().id;
        st.tcp_accept(id, AcceptOpts::default()).unwrap();
        transfer(st, cl, now);
        transfer(cl, st, now);
        let (a, o, mut peer, _) = dial(b).await;
        peer.write_all(&SALT).unwrap();
        peer.write_all(&wire(&SALT, 0, &[b"y"])).unwrap();
        wait_for_fd(attachment_fd(&a), libc::POLLIN);
        let h = attach_flow(r, id, a, now);
        dispatch(r);
        (h, o, peer)
    }
}
thread_local! {
    pub(super) static REARMS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static PRESSURE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static FLUSHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static TSO_LOANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

async fn within<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(2), f)
        .await
        .unwrap()
}
