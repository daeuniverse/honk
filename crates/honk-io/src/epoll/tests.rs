use super::*;
use std::sync::{Barrier, mpsc};
use std::thread;

const TEST_TOKEN: u64 = 1;

#[test]
fn competing_wakes_survive_eventfd_drain() {
    const PRODUCERS: usize = 4;
    const ROUNDS: usize = 256;
    let worker = Poller::new(&MemoryBudget::new(8192), 0).unwrap();
    let wake = &worker.wake;
    let barrier = Barrier::new(PRODUCERS + 1);
    let mut missing_notification = 0;
    let mut redundant_write = 0;
    let mut missing_state = 0;
    thread::scope(|scope| {
        for _ in 0..PRODUCERS {
            scope.spawn(|| {
                for _ in 0..ROUNDS {
                    barrier.wait();
                    wake.wake_by_ref();
                    barrier.wait();
                }
            });
        }
        for round in 0..ROUNDS {
            let sleeping = round % 2 == 0;
            if sleeping && !wake.try_sleep() {
                missing_state += 1;
            }
            barrier.wait();
            barrier.wait();
            // Sample the actual counter after all producers returned. Multiple sleeping
            // wakes must add exactly one, and all running wakes must leave EAGAIN.
            let counter = take_counter(wake);
            if sleeping && counter != Some(1) {
                missing_notification += 1;
            } else if !sleeping && counter.is_some() {
                redundant_write += 1;
            }
            if !wake.is_pending() || wake.drain().is_err() || wake.is_pending() {
                missing_state += 1;
            }
        }
    });
    assert_eq!(
        missing_notification, 0,
        "sleeping worker missed eventfd notification"
    );
    assert_eq!(redundant_write, 0, "running wake wrote to eventfd");
    assert_eq!(missing_state, 0, "lost a competing wake during drain");
}

fn take_counter(wake: &WakeFd) -> Option<u64> {
    let mut bytes = [0u8; 8];
    loop {
        // SAFETY: the live descriptor writes at most the array's capacity.
        let n = unsafe { libc::read(wake.fd.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len()) };
        if n >= 0 {
            assert_eq!(n, 8);
            return Some(u64::from_ne_bytes(bytes));
        }
        match io::Error::last_os_error() {
            e if e.kind() == io::ErrorKind::Interrupted => continue,
            e if e.kind() == io::ErrorKind::WouldBlock => return None,
            error => panic!("sampling eventfd: {error}"),
        }
    }
}

impl Poller {
    #[track_caller]
    fn wait_driver(
        &self,
        now: Instant,
        due: Instant,
        events: &mut [libc::epoll_event],
        counts: &mut WaitEdges,
    ) -> usize {
        self.wait(Some((due, WaitCause::Driver)), now, events, counts)
            .unwrap()
    }
}

#[test]
fn other_fd_resumes_sleep_before_delayed_notification_write() {
    let worker = Poller::new(&MemoryBudget::new(8192), 1).unwrap();
    let (watched, peer) = std::os::unix::net::UnixStream::pair().unwrap();
    worker
        .add_fd(watched.as_raw_fd(), libc::EPOLLIN as u32, TEST_TOKEN)
        .unwrap();
    let mut events = [libc::epoll_event { events: 0, u64: 0 }];
    let mut counts = WaitEdges::default();
    let count = thread::scope(|scope| {
        let (resumed, resume_write) = mpsc::channel::<()>();
        let wake = Arc::clone(&worker.wake);
        scope.spawn(move || {
            while wake.state.load(Ordering::Acquire) != SLEEPING {
                thread::yield_now();
            }
            assert!(wake.notify());
            drop(peer);
            let _ = resume_write.recv();
            wake.write_counter();
        });
        let result = worker.wait(None, Instant::now(), &mut events, &mut counts);
        drop(resumed);
        result.unwrap()
    });
    assert_eq!(count, 1);
    let token = events[0].u64;
    assert_eq!(token, TEST_TOKEN);
    worker.del_fd(&watched).unwrap();
    assert!(!worker.wake.is_pending());
    worker.wake.wake_by_ref();
    let now = Instant::now();
    assert_eq!(worker.wait_driver(now, now, &mut events, &mut counts), 0);
    assert_eq!((counts.idle_infinite, counts.fd_events), (1, 1));
    assert_eq!((counts.sleep_aborted, counts.timeout), (1, 0));
    worker.wake.drain().unwrap();
    // Draining the running wake does not read the stale count; epoll still sees it.
    assert_eq!(worker.poll_nonblocking(&mut events).unwrap(), 1);
    let token = events[0].u64;
    assert_eq!(token, TOKEN_WAKE);
    assert_eq!(take_counter(&worker.wake), None);
    assert_eq!(worker.poll_nonblocking(&mut events).unwrap(), 0);
}

#[test]
fn blocking_wait_drains_stale_wake_with_other_ready_fd() {
    let worker = Poller::new(&MemoryBudget::new(8192), 1).unwrap();
    let (watched, peer) = std::os::unix::net::UnixStream::pair().unwrap();
    worker
        .add_fd(watched.as_raw_fd(), libc::EPOLLIN as u32, TEST_TOKEN)
        .unwrap();
    drop(peer);
    assert!(worker.wake.try_sleep());
    assert!(worker.wake.notify());
    worker.wake.drain().unwrap();
    worker.wake.write_counter();
    assert!(!worker.wake.is_pending());

    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 2];
    let now = Instant::now();
    let mut counts = WaitEdges::default();
    assert_eq!(worker.wait_driver(now, now, &mut events, &mut counts), 2);
    assert_eq!((counts.wake_eventfd, counts.fd_events), (1, 0));
    assert!(events.iter().any(|event| event.u64 == TOKEN_WAKE));
    assert!(events.iter().any(|event| event.u64 == TEST_TOKEN));
    worker.del_fd(&watched).unwrap();
    assert_eq!(
        worker.poll_nonblocking(&mut events).unwrap(),
        0,
        "stale wake would spin"
    );
    assert_eq!(take_counter(&worker.wake), None);
}

#[test]
fn dominant_wait_sources_reconcile_with_syscalls_not_sleep_attempts() {
    let poll = Poller::new(&MemoryBudget::new(8192), 0).unwrap();
    let mut events = [libc::epoll_event { events: 0, u64: 0 }];
    let mut counts = WaitEdges::default();
    let now = Instant::now();
    let short = Some(now + Duration::from_micros(500));
    let retry = Some(now + Duration::from_millis(1));
    let long = Some(now + Duration::from_millis(2));
    let pressure = Some(now + Duration::from_secs(1));
    poll.wake.wake_by_ref();
    assert_eq!(poll.wait(None, now, &mut events, &mut counts).unwrap(), 0);
    poll.wake.drain().unwrap();
    for (due, cause) in [
        (earliest(short, retry, pressure, None), WaitCause::Driver),
        (earliest(long, retry, pressure, None), WaitCause::Retry),
        (earliest(retry, retry, None, None), WaitCause::Driver),
        (earliest(long, retry, Some(now), None), WaitCause::Pressure),
        (earliest(None, retry, None, Some(now)), WaitCause::Drain),
    ] {
        assert_eq!(due.unwrap().1, cause);
        assert_eq!(poll.wait(due, now, &mut events, &mut counts).unwrap(), 0);
    }
    counts.entering(None, None);
    counts.returned(&Err(io::ErrorKind::Interrupted.into()), false);
    assert_eq!(counts.sleep_aborted, 1);
    assert_eq!(counts.idle_infinite, 1);
    assert_eq!(counts.service_retry_1ms, 1);
    assert_eq!(counts.driver_deadline_sub_ms, 1);
    assert_eq!(counts.driver_deadline_ms_or_more, 1);
    assert_eq!(counts.pressure_1s, 1);
    assert_eq!(counts.drain_deadline, 1);
    assert_eq!((counts.timeout, counts.eintr), (5, 1));
}

#[test]
fn worker_wait_preserves_precision_and_bounds() {
    let worker = Poller::new(&MemoryBudget::new(8192), 1).unwrap();
    let mut events = [libc::epoll_event { events: 0, u64: 0 }];
    let interval = Duration::from_nanos(345_678);
    assert_eq!(
        ceil_millis(Some(Duration::from_nanos(1))),
        1,
        "positive submillisecond waits must round up"
    );
    assert_eq!(ceil_millis(Some(interval)), 1);
    assert_eq!(ceil_millis(Some(Duration::from_millis(1))), 1);
    assert_eq!(ceil_millis(Some(Duration::from_nanos(1_000_001))), 2);
    assert_eq!(ceil_millis(Some(Duration::ZERO)), 0);
    let longest_wait = Duration::from_millis(i32::MAX as u64);
    assert_eq!(ceil_millis(Some(longest_wait)), i32::MAX);
    let beyond_limit = longest_wait + Duration::from_nanos(1);
    assert_eq!(ceil_millis(Some(beyond_limit)), i32::MAX);
    assert_eq!(ceil_millis(Some(Duration::MAX)), i32::MAX);
    assert_eq!(ceil_millis(None), -1);
    #[cfg(target_os = "linux")]
    {
        assert_eq!(kernel_timeout(None), None);
        assert_eq!(kernel_timeout(Some(Duration::ZERO)), Some([0, 0]));
        assert_eq!(kernel_timeout(Some(interval)), Some([0, 345_678]));
        assert_eq!(
            kernel_timeout(Some(Duration::from_secs(1) + interval)),
            Some([1, 345_678])
        );
        assert_eq!(
            kernel_timeout(Some(Duration::MAX)),
            Some([2_147_483, 647_000_000])
        );
    }
    let now = Instant::now();
    let mut counts = WaitEdges::default();
    let due = now + interval;
    assert_eq!(worker.wait_driver(now, due, &mut events, &mut counts), 0);
    assert!(Instant::now() >= due);
    assert_eq!((counts.driver_deadline_sub_ms, counts.timeout), (1, 1));
    worker.wake.write_counter();
    assert_eq!(worker.wait(None, now, &mut events, &mut counts).unwrap(), 1);
    assert_eq!(counts.idle_infinite, counts.eintr + 1);
    assert_eq!(counts.wake_eventfd, 1);
    assert_eq!(take_counter(&worker.wake), None);
    let (watched, peer) = std::os::unix::net::UnixStream::pair().unwrap();
    worker
        .add_fd(watched.as_raw_fd(), libc::EPOLLIN as u32, TEST_TOKEN)
        .unwrap();
    drop(peer);
    for interval in [Duration::ZERO, beyond_limit] {
        let now = Instant::now();
        let due = now + interval;
        assert_eq!(worker.wait_driver(now, due, &mut events, &mut counts), 1);
        let token = events[0].u64;
        assert_eq!(token, TEST_TOKEN);
    }
    assert_eq!((counts.driver_due, counts.fd_events), (1, 2));
}

#[test]
fn fixed_watch_capacity_includes_wake_and_follows_fd_owners() {
    let budget = MemoryBudget::new(2 * FD_BYTES + 3 * WATCH_BYTES);
    assert!(Poller::new(&budget, usize::MAX).is_err());
    assert!(Poller::new(&budget, 3).is_err());
    assert_eq!(budget.used(), 0);
    let worker = Poller::new(&budget, 1).unwrap();
    let shared_fd = Arc::clone(&worker.fd);
    shared_fd.retain_watch_credit(budget.reserve(WATCH_BYTES).unwrap());
    let wake = Arc::clone(&worker.wake);
    let (first, second) = std::os::unix::net::UnixStream::pair().unwrap();
    assert_eq!(budget.used(), budget.limit());
    let add = |fd| worker.add_fd(fd, libc::EPOLLIN as u32, TEST_TOKEN);
    assert!(add(-1).is_err());
    add(first.as_raw_fd()).unwrap();
    assert_eq!(
        add(second.as_raw_fd()).unwrap_err().kind(),
        io::ErrorKind::OutOfMemory
    );
    assert!(worker.del_fd(&second).is_err());
    worker.del_fd(&first).unwrap();
    add(second.as_raw_fd()).unwrap();
    drop(worker);
    assert_eq!(budget.used(), budget.limit());
    // An outstanding waker keeps eventfd open; only explicit DEL detaches it here.
    wake.write_counter();
    let mut events = [libc::epoll_event { events: 0, u64: 0 }];
    assert_eq!(
        shared_fd.wait_nonblocking(&mut events).unwrap(),
        0,
        "wake still registered"
    );
    assert_eq!(take_counter(&wake), Some(1));
    drop(shared_fd);
    assert_eq!(budget.used(), FD_BYTES);
    drop(wake);
    assert_eq!(budget.used(), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn wake_oom_refunds_epoll_and_closes_the_descriptor() {
    // Isolate /proc/self/fd from concurrent tests opening sockets and rings.
    const CHILD: &str = "HONK_IO_FD_COUNT_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .env(CHILD, "1")
            .args([
                "--exact",
                "epoll::tests::wake_oom_refunds_epoll_and_closes_the_descriptor",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}",
            String::from_utf8_lossy(&child.stderr)
        );
        assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
        return;
    }
    let open_fds = || std::fs::read_dir("/proc/self/fd").unwrap().count();
    let before = open_fds();
    // Enough to open epoll with all its watches, one byte short of eventfd.
    let budget = MemoryBudget::new(2 * FD_BYTES + 2 * WATCH_BYTES - 1);
    let result = Poller::new(&budget, 1);
    assert_eq!(
        budget.used(),
        0,
        "failed wake admission retained epoll credit"
    );
    assert_eq!(open_fds(), before, "leaked fd after wake admission failure");
    assert_eq!(result.err().unwrap().kind(), io::ErrorKind::OutOfMemory);
}

#[test]
fn external_registration_cannot_claim_the_wake_token() {
    let poller = Poller::new(&MemoryBudget::new(8192), 1).unwrap();
    let (fd, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
    let add = |token| poller.add_fd(fd.as_raw_fd(), libc::EPOLLIN as u32, token);
    assert_eq!(
        add(TOKEN_WAKE).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    add(TEST_TOKEN).unwrap();
}

#[test]
fn deleting_a_separately_funded_watch_cannot_grow_fixed_capacity() {
    let budget = MemoryBudget::new(2 * FD_BYTES + 2 * WATCH_BYTES);
    let poller = Poller::new(&budget, 0).unwrap();
    let _credit = budget.reserve(WATCH_BYTES).unwrap();
    let (fd, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
    let read = libc::EPOLLIN as u32;
    poller.fd.add(fd.as_raw_fd(), read, TEST_TOKEN).unwrap();
    poller.del_fd(&fd).unwrap();
    assert_eq!(
        poller
            .add_fd(fd.as_raw_fd(), read, TEST_TOKEN)
            .unwrap_err()
            .kind(),
        io::ErrorKind::OutOfMemory
    );
}
