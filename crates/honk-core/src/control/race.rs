use futures::{FutureExt, StreamExt, stream::FuturesUnordered};
use std::sync::atomic::{AtomicBool, Ordering};
use std::{future::Future, panic::AssertUnwindSafe, time::Duration};
use tokio::time::{Instant, sleep_until};

/// Drive released candidates in the parent task. After stopping, only ready results
/// can veto the provisional winner; pending futures and their permits drop here.
pub(super) async fn race_staggered<F: Future, W>(
    count: usize,
    deadline: Instant,
    offset: impl Fn(usize) -> Duration,
    eligible: impl Fn(usize) -> bool,
    start: impl Fn(usize) -> anyhow::Result<F>,
    mut finish: impl FnMut(usize, F::Output, bool) -> anyhow::Result<Option<W>>,
    stop: impl FnOnce(bool),
) -> (anyhow::Result<Option<(usize, W)>>, usize) {
    let epoch = Instant::now();
    let draining = AtomicBool::new(false);
    let mut tasks = FuturesUnordered::new();
    let mut next = 0;
    let mut expired = false;
    let mut outcome = 'race: loop {
        while next < count && tasks.len() < 3 {
            if Instant::now() >= deadline {
                expired = true;
                break 'race Ok(None);
            }
            let index = next;
            if eligible(index) {
                if Instant::now() < epoch + offset(index) {
                    break;
                }
                let task = match start(index) {
                    Ok(task) => task,
                    Err(e) => break 'race Err(e),
                };
                let draining = &draining;
                tasks.push(async move {
                    if draining.load(Ordering::Relaxed) {
                        return std::future::pending().await;
                    }
                    let result = AssertUnwindSafe(task)
                        .catch_unwind()
                        .await
                        .inspect_err(|_| {
                            tracing::error!(
                                candidate_index = index,
                                "staggered dial candidate panicked"
                            );
                        });
                    (index, result)
                });
            }
            next += 1;
        }
        if tasks.is_empty() && next == count {
            break Ok(None);
        }
        tokio::select! {
            biased;
            _ = sleep_until(deadline) => { expired = true; break Ok(None); }
            Some((index, result)) = tasks.next(), if !tasks.is_empty() => {
                if let Ok(value) = result {
                    match finish(index, value, false) {
                        Ok(None) => {},
                        result => break result.map(|winner| winner.map(|w| (index, w))),
                    }
                }
            }
            _ = sleep_until(epoch + offset(next)), if next < count && tasks.len() < 3 => {}
        }
    };
    draining.store(true, Ordering::Relaxed);
    stop(expired);
    while let Some(Some((index, result))) = tasks.next().now_or_never() {
        if let Ok(value) = result
            && let Err(e) = finish(index, value, true)
            && outcome.is_ok()
        {
            outcome = Err(e);
        }
    }
    (outcome, tasks.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use honk_outbound::proxy::PacketRejection;
    use std::cell::Cell;

    #[tokio::test]
    async fn drain_never_polls_unstarted_candidates() {
        let pool = [(); 3].map(|_| Cell::new(Some(1)));
        let (winner, pending) = race_staggered(
            3,
            Instant::now() + Duration::from_secs(5),
            |_| Duration::ZERO,
            |_| true,
            |i| {
                let slot = &pool[i];
                Ok(async move { slot.take().unwrap() })
            },
            |i, value, _| {
                anyhow::ensure!(i == 0, PacketRejection::Policy);
                Ok(Some(value))
            },
            |_| {},
        )
        .await;
        assert_eq!(winner.unwrap(), Some((0, 1)));
        assert_eq!(pending, 2);
        assert_eq!(pool.map(Cell::into_inner), [None, Some(1), Some(1)]);
    }

    #[tokio::test]
    async fn started_ready_refusal_vetoes_the_winner() {
        let release = tokio::sync::Notify::new();
        let (winner, pending) = race_staggered(
            2,
            Instant::now() + Duration::from_secs(5),
            |_| Duration::ZERO,
            |_| true,
            |i| {
                let release = &release;
                Ok(async move {
                    if i == 0 {
                        release.notified().await;
                    }
                })
            },
            |i, (), draining| match i {
                0 => {
                    assert!(draining);
                    Err(PacketRejection::Policy.into())
                }
                _ => Ok(Some(())),
            },
            |_| release.notify_one(),
        )
        .await;
        assert_eq!(
            winner.unwrap_err().downcast_ref::<PacketRejection>(),
            Some(&PacketRejection::Policy)
        );
        assert_eq!(pending, 0);
    }
}
