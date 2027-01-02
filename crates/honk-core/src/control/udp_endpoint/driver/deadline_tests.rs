use super::*;
use tokio::time::{Instant as Clock, advance, sleep_until};

#[tokio::test(start_paused = true)]
async fn ready_and_pending_sends_keep_one_absolute_deadline() {
    let start = Clock::now();
    let sentinel = start + Duration::from_secs(99);
    let deadline = start + Duration::from_millis(17);
    let mut timer = std::pin::pin!(sleep_until(sentinel));
    let before = SEND_TIMER_ARMS.get();
    for result in [Ok(3), Err(io::ErrorKind::InvalidData)] {
        assert_eq!(
            send_before_deadline(std::future::ready(result), timer.as_mut(), deadline)
                .await
                .unwrap(),
            result
        );
        assert_eq!(
            timer.deadline(),
            sentinel,
            "ready send touched the deadline"
        );
    }
    assert_eq!(
        SEND_TIMER_ARMS.get() - before,
        0,
        "ready sends armed the timer"
    );
    let (tx, rx) = tokio::sync::oneshot::channel();
    {
        let mut operation = std::pin::pin!(send_before_deadline(rx, timer.as_mut(), deadline));
        assert!(futures::poll!(&mut operation).is_pending());
        advance(Duration::from_millis(9)).await;
        assert!(futures::poll!(&mut operation).is_pending());
        advance(Duration::from_millis(8)).await;
        tx.send(42).unwrap();
        assert_eq!(
            operation.await.unwrap().unwrap(),
            42,
            "send wins simultaneous expiry"
        );
    }
    assert_eq!(SEND_TIMER_ARMS.get() - before, 1);
    assert_eq!(timer.deadline(), deadline);
    let due = Clock::now() + Duration::from_millis(31);
    let mut op = std::pin::pin!(send_before_deadline(
        std::future::pending::<()>(),
        timer.as_mut(),
        due
    ));
    assert!(futures::poll!(&mut op).is_pending());
    advance(Duration::from_millis(30)).await;
    assert!(futures::poll!(&mut op).is_pending());
    advance(Duration::from_millis(1)).await;
    assert_eq!(op.await.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(SEND_TIMER_ARMS.get() - before, 2);
}

#[tokio::test]
async fn first_ack_counts_only_transport_failures() {
    for (mut error, errors) in [
        (PacketRejection::Cancelled.into(), 0),
        (PacketRejection::Policy.into(), 0),
        (PacketRejection::InvalidSize.into(), 0),
        (PacketRejection::Capacity.into(), 0),
        (
            PacketSendFailure::Congestion(io::Error::new(
                io::ErrorKind::TimedOut,
                QUEUED_PACKET_EXPIRED,
            ))
            .into_io_error(),
            0,
        ),
        (io::Error::from_raw_os_error(libc::ENOBUFS), 0),
        (retired_send(None, "test retirement"), 0),
        (io::ErrorKind::TimedOut.into(), 1),
        (io::ErrorKind::ConnectionAborted.into(), 1),
        (io::ErrorKind::ConnectionReset.into(), 1),
    ] {
        let kind = error.kind();
        let (ack, rx) = oneshot::channel();
        let mut handle = UdpDriverHandle {
            first_ack: Some(rx),
            ready: None,
            start: None,
            admission_error: None,
            task: None,
        };
        ack.send(Err(duplicate_send_error(&mut error))).unwrap();
        let tracker = OutboundTracker::new();
        assert_eq!(
            handle
                .confirm_first_send(&tracker)
                .await
                .unwrap_err()
                .kind(),
            kind
        );
        assert_eq!(tracker.snapshot().errors, errors, "{error}");
    }
}

#[cfg(all(target_os = "linux", feature = "embedded"))]
impl DriverLaunch {
    // Keep the production cleanup guard, but let the test control the follower's Waker.
    pub(in crate::control::udp_endpoint) fn run_for_test(
        mut lease: UdpInitLease,
        context: UdpDriverContext,
        first_ack_tx: oneshot::Sender<io::Result<()>>,
    ) -> impl Future<Output = ()> + Send {
        let (start, start_rx) = oneshot::channel();
        let initial = UdpDriverStart {
            first: lease.take_first().unwrap(),
            followers: vec![],
        };
        assert!(start.send(initial).is_ok());
        Self {
            pool: context.pool.clone(),
            key: EndpointKey::new(
                lease.scope(),
                lease.client_addr(),
                lease.original_dst(),
                lease.packet_lineage(),
            ),
            generation: lease.generation(),
            decision_token: lease.decision_token(),
            ready_tx: oneshot::channel().0,
            start_rx,
            first_ack_tx,
            context,
        }
        .run()
    }
}
