use futures::{FutureExt, StreamExt, stream::FuturesUnordered};
use honk_outbound::runtime::{DialScope, OutboundRuntimeRegistry};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::{future::Future, panic::AssertUnwindSafe, time::Duration};
use tokio::time::{Instant, sleep_until};

type Started<T> = parking_lot::Mutex<Option<Vec<T>>>;

pub(super) struct DialRace<T> {
    started: Option<Arc<Started<T>>>,
}

impl<T: Send + 'static> DialRace<T> {
    pub(super) fn new(scored: bool) -> Self {
        Self {
            started: scored.then(|| Arc::new(parking_lot::Mutex::new(Some(Vec::new())))),
        }
    }

    pub(super) fn scope(
        &self,
        generation: &OutboundRuntimeRegistry,
        reporter: impl FnOnce() -> Option<T> + Send + 'static,
    ) -> Arc<DialScope> {
        let started = self.started.clone();
        generation.dial_scope(move || {
            if let Some(list) = started
                && let Some(entry) = reporter()
                && let Some(open) = list.lock().as_mut()
            {
                open.push(entry);
            }
        })
    }

    pub(super) fn stop(&self) -> Vec<T> {
        self.started
            .as_ref()
            .and_then(|list| list.lock().take())
            .unwrap_or_default()
    }
}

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
    // Freeze timeout targets now, but settle them only after ready results.
    stop(expired);
    // poll_next can yield early after two self-wakes. Give each started future
    // exactly one final poll; the entry guard still fences unstarted ones.
    let mut pending = tasks.len();
    for task in std::pin::Pin::new(&mut tasks).iter_pin_mut() {
        let Some((index, result)) =
            honk_outbound::runtime::fence_new_physical_dials(|| task.now_or_never())
        else {
            continue;
        };
        pending -= 1;
        if let Ok(value) = result
            && let Err(e) = finish(index, value, true)
            && outcome.is_ok()
        {
            outcome = Err(e);
        }
    }
    (outcome, pending)
}

#[cfg(test)]
mod tests {
    use super::*;
    use honk_outbound::proxy::PacketRejection;
    use std::cell::Cell;

    #[tokio::test]
    async fn drain_skips_unstarted_candidates_but_accepts_started_veto() {
        for veto in [false, true] {
            let pool = [(); 3].map(|_| Cell::new(Some(1)));
            let release = tokio::sync::Notify::new();
            let (winner, pending) = race_staggered(
                if veto { 2 } else { 3 },
                Instant::now() + Duration::from_secs(5),
                |_| Duration::ZERO,
                |_| true,
                |i| {
                    let slot = &pool[i];
                    let release = &release;
                    Ok(async move {
                        if veto {
                            if i == 0 {
                                release.notified().await;
                            } else {
                                release.notify_one();
                            }
                        }
                        slot.take().unwrap()
                    })
                },
                |i, value, draining| {
                    if veto && i == 0 {
                        assert!(draining);
                        return Err(PacketRejection::Policy.into());
                    }
                    anyhow::ensure!(veto || i == 0, PacketRejection::Policy);
                    Ok(Some(value))
                },
                |expired| assert!(!expired),
            )
            .await;
            if veto {
                assert_eq!(
                    winner.unwrap_err().downcast_ref(),
                    Some(&PacketRejection::Policy)
                );
                assert_eq!(pending, 0);
            } else {
                assert_eq!(winner.unwrap(), Some((0, 1)));
                assert_eq!(pending, 2);
                assert_eq!(pool.map(Cell::into_inner), [None, Some(1), Some(1)]);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_drains_ready_failures_before_timing_out_started_siblings() {
        use crate::group::ScoreOutcome;
        let deadline = Instant::now() + Duration::from_millis(10);
        let ready = tokio::sync::Notify::new();
        let started = [(); 4].map(|_| Cell::new(false));
        let snapshot = Cell::new(None);
        let settled = [(); 4].map(|_| Cell::new(None));
        let race = race_staggered(
            4,
            deadline,
            |_| Duration::ZERO,
            |_| true,
            |i| {
                let started = &started[i];
                let ready = &ready;
                Ok(async move {
                    started.set(true);
                    if i >= 2 {
                        std::future::pending::<()>().await;
                    }
                    ready.notified().await;
                    if i == 0 {
                        ScoreOutcome::TargetFailure
                    } else {
                        ScoreOutcome::Rejected
                    }
                })
            },
            |i, cause, draining| {
                assert!(draining && snapshot.get().is_some());
                assert!(
                    settled[i].replace(Some(cause)).is_none(),
                    "ready cause overwritten by deadline"
                );
                if i == 1 {
                    return Err(PacketRejection::Capacity.into());
                }
                Ok(None::<()>)
            },
            |expired| {
                assert!(expired);
                snapshot.set(Some(started.each_ref().map(Cell::get)));
            },
        );
        let mut race = std::pin::pin!(race);
        assert!(futures::poll!(&mut race).is_pending());
        tokio::time::advance(Duration::from_millis(11)).await;
        ready.notify_waiters();
        let (result, pending) = race.await;
        for (active, result) in snapshot.get().unwrap().into_iter().zip(&settled) {
            if active && result.get().is_none() {
                result.set(Some(ScoreOutcome::Timeout));
            }
        }
        assert_eq!(
            result.unwrap_err().downcast_ref::<PacketRejection>(),
            Some(&PacketRejection::Capacity)
        );
        assert_eq!(pending, 1);
        assert_eq!(started.each_ref().map(Cell::get), [true, true, true, false]);
        assert_eq!(
            settled.each_ref().map(Cell::get),
            [
                Some(ScoreOutcome::TargetFailure),
                Some(ScoreOutcome::Rejected),
                Some(ScoreOutcome::Timeout),
                None
            ]
        );
    }
}
