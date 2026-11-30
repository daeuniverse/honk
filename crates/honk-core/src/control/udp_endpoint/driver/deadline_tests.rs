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
