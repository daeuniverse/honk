use futures::{FutureExt, StreamExt, stream::FuturesUnordered};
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
                tasks.push(async move { (index, AssertUnwindSafe(task).catch_unwind().await) });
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
