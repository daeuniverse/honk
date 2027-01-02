use super::*;
use crate::control::netstack::{DatagramSender, PacketOwner, PacketScope};
use honk_io::epoll::Poller;
use std::net::SocketAddr;

const BULK_FRAMES: usize = 16;
const FIRST_PORT: u16 = 41000;

/// The turn and sleep decisions of `run_queue`, without the device or the wait.
struct BareWorker {
    driver: PacketDriver,
    poll: Poller,
    output: Output,
    now: Instant,
    more: bool,
}

impl BareWorker {
    fn start() -> (PacketScope, PacketOwner, Self) {
        let (scope, owner, driver, poll) = PacketScope::bare_fixture();
        let mut worker = Self {
            driver,
            poll,
            output: Output::default(),
            // Ahead of the real clock, so a slow host never spends the 1 ms turn budget.
            now: Instant::now() + Duration::from_secs(3600),
            more: false,
        };
        worker.turn(|_| panic!("idle tunnel wrote a packet"));
        worker.run(|_| panic!("idle tunnel wrote a packet"));
        (scope, owner, worker)
    }

    fn turn(&mut self, mut write: impl FnMut(&[u8]) -> io::Result<()>) {
        let waker = Waker::from(self.poll.wake.clone());
        let mut cx = Context::from_waker(&waker);
        self.poll.wake.drain().unwrap();
        self.driver.begin_local_turn(&cx, self.now);
        self.more = self.driver.poll_local_io_sync(&mut cx, self.now).unwrap();
        self.more |= self
            .output
            .turn::<false>(
                &mut self.driver,
                &mut cx,
                self.now,
                || true,
                |packet, _, _| write(packet),
            )
            .unwrap();
    }

    fn due(&self) -> bool {
        self.more
            || self.poll.wake.is_pending()
            || [self.driver.deadline(), self.output.retry]
                .into_iter()
                .flatten()
                .any(|at| at <= self.now)
    }

    fn run(&mut self, mut write: impl FnMut(&[u8]) -> io::Result<()>) -> usize {
        let mut turns = 0;
        while self.due() {
            self.turn(&mut write);
            turns += 1;
            assert!(turns < 64, "worker never sleeps");
        }
        turns
    }
}

fn queue_replies(
    sender: &DatagramSender,
    count: u16,
) -> Vec<Pin<Box<impl Future<Output = io::Result<usize>>>>> {
    let mut cx = Context::from_waker(Waker::noop());
    (0..count)
        .map(|i| {
            let client = SocketAddr::from(([192, 0, 2, 7], FIRST_PORT + i));
            let mut send = Box::pin(sender.send_to(b"reply", client));
            assert!(send.as_mut().poll(&mut cx).is_pending());
            send
        })
        .collect()
}

fn client_port(packet: &[u8]) -> u16 {
    u16::from_be_bytes([packet[22], packet[23]])
}

#[tokio::test]
async fn bare_tun_writes_every_queued_reply_when_bulk_frames_run_out() {
    let (scope, owner, mut worker) = BareWorker::start();
    let sender = scope.datagram_sender("198.51.100.9:53".parse().unwrap());
    let sends = queue_replies(&sender, 20);
    assert!(worker.poll.wake.is_pending());

    let mut written = Vec::new();
    worker.turn(|packet| {
        written.push(client_port(packet));
        Ok(())
    });
    assert_eq!(written.len(), BULK_FRAMES);
    let turns = worker.run(|packet| {
        written.push(client_port(packet));
        Ok(())
    });
    assert_eq!(
        written,
        (FIRST_PORT..FIRST_PORT + 20).collect::<Vec<_>>(),
        "worker slept with replies queued and every bulk frame free"
    );
    assert_eq!(turns, 1, "only the turn that left replies queued may wake");

    drop(sends);
    scope.shutdown(true);
    drop(worker);
    owner.run().await;
}

#[tokio::test]
async fn bare_tun_refused_writes_let_the_worker_sleep_with_replies_queued() {
    let _pressure_lock = crate::stats::lock_tun_write_pressure_drops_for_test().await;
    for (errno, accepted, lost) in [
        (libc::EAGAIN, 3, 0),
        (libc::ENOBUFS, 0, usize::from(ENOBUFS_STREAK_LIMIT)),
    ] {
        let (scope, owner, mut worker) = BareWorker::start();
        let sender = scope.datagram_sender("198.51.100.9:53".parse().unwrap());
        let sends = queue_replies(&sender, 24);

        let mut written = 0;
        let turns = worker.run(|_| {
            if written == accepted {
                return Err(io::Error::from_raw_os_error(errno));
            }
            written += 1;
            Ok(())
        });
        assert_eq!(written, accepted);
        // The second turn refills the freed frames. With output held back, nothing frees more.
        assert_eq!(
            turns, 2,
            "errno {errno}: refused output kept the worker busy"
        );

        match worker.output.retry {
            Some(retry) => worker.now = retry,
            // Stands in for the EPOLLOUT edge that clears `blocked` in `run_queue`.
            None => worker.output = Output::default(),
        }
        let mut write = |_: &[u8]| {
            written += 1;
            Ok(())
        };
        worker.turn(&mut write);
        worker.run(&mut write);
        assert_eq!(written, 24 - lost, "errno {errno}");

        drop(sends);
        scope.shutdown(true);
        drop(worker);
        owner.run().await;
    }
}
