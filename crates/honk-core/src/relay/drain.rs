use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::time::{Instant, sleep_until};

use super::DRAIN_DEADLINE;

const CHECK: Duration = Duration::from_millis(100);

#[derive(Default)]
pub(super) struct CopyProgress {
    pub(super) read: AtomicU64,
    pub(super) written: AtomicU64,
}

impl CopyProgress {
    pub(super) fn snapshot(&self) -> (u64, u64) {
        (
            self.read.load(Ordering::Relaxed),
            self.written.load(Ordering::Relaxed),
        )
    }
}

pub(super) async fn drain_idle<T: PartialEq>(progress: impl Fn() -> T) {
    let mut last = progress();
    let mut now = Instant::now();
    let mut deadline = now + DRAIN_DEADLINE;
    loop {
        sleep_until(deadline.min(now + CHECK)).await;
        now = Instant::now();
        let current = progress();
        if current != last {
            last = current;
            deadline = now + DRAIN_DEADLINE;
        } else if now >= deadline {
            tracing::debug!("relay drain stalled; closing both directions");
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[tokio::test(start_paused = true)]
    async fn delayed_poll_expires_without_another_tick() {
        let mut drain = std::pin::pin!(drain_idle(|| 0));
        assert!(futures::poll!(drain.as_mut()).is_pending());
        tokio::time::sleep(DRAIN_DEADLINE + CHECK).await;
        assert!(
            futures::poll!(drain).is_ready(),
            "late poll missed the idle deadline"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn only_new_progress_renews_a_nonzero_baseline() {
        for advanced in [false, true] {
            let bytes = Cell::new(4096u64);
            let mut drain = std::pin::pin!(drain_idle(|| bytes.get()));
            let start = Instant::now();
            assert!(futures::poll!(drain.as_mut()).is_pending());
            sleep_until(start + DRAIN_DEADLINE / 2).await;
            if advanced {
                bytes.set(bytes.get() + 1);
            }
            assert!(futures::poll!(drain.as_mut()).is_pending());
            let deadline = (if advanced { Instant::now() } else { start }) + DRAIN_DEADLINE;
            sleep_until(deadline - Duration::from_millis(10)).await;
            assert!(futures::poll!(drain.as_mut()).is_pending());
            sleep_until(deadline).await;
            assert!(futures::poll!(drain).is_ready(), "advanced={advanced}");
        }
    }
}
