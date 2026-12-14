//! UDP transport preparation with absolute stagger offsets and an overall deadline.
//!
//! This module deliberately prepares only `PacketTransport`-equivalent values.
//! Lease binding, reply-socket creation, endpoint publication, and the first
//! application send remain in the caller after a winner has been finalized.

use crate::control::race::race_staggered;
use crate::group::SelectionPlanMode;
use crate::stats::StatsManager;
use std::sync::Arc;
use std::time::Duration;

pub(super) struct UdpStaggerCallbacks<A, E, D, S, R> {
    pub(super) on_stop: S,
    pub(super) on_discard: R,
    pub(super) allows_target: A,
    pub(super) is_eligible: E,
    pub(super) on_dial_error: D,
    pub(super) stats: Arc<StatsManager>,
}

fn stagger_offset(index: usize) -> Duration {
    match index {
        0 => Duration::ZERO,
        1 => Duration::from_millis(30),
        index => Duration::from_millis(80 + 80 * (index as u64 - 2)),
    }
}

/// Start cold URLTest preparations at their absolute offsets, up to three at
/// once, and return the first successful still-eligible result.
///
/// Authoritative plans use only their first candidate. At stop, already-started,
/// ready refusals can veto the winner; pending preparations drop without replay.
pub(super) async fn prepare_udp_plan<'a, T, C: 'a, F: Future<Output = anyhow::Result<T>>>(
    mode: SelectionPlanMode,
    candidates: &'a [C],
    deadline: tokio::time::Instant,
    prepare: impl Fn(usize, &'a C) -> F,
    callbacks: UdpStaggerCallbacks<
        impl Fn(&C) -> bool,
        impl Fn(&C) -> bool,
        impl Fn(&C, &anyhow::Error),
        impl FnOnce(bool),
        impl Fn(T, bool),
    >,
) -> anyhow::Result<Option<(usize, T)>> {
    let cold = mode == SelectionPlanMode::ColdUrlTest;
    let count = if cold {
        candidates.len()
    } else {
        candidates.len().min(1)
    };
    let (winner, pending) = race_staggered(
        count,
        deadline,
        stagger_offset,
        |i| (callbacks.is_eligible)(&candidates[i]),
        |i| {
            let row = &candidates[i];
            if !(callbacks.allows_target)(row) {
                return Err(honk_outbound::proxy::PacketRejection::Policy.into());
            }
            if cold {
                callbacks.stats.record_udp_stagger_attempt();
            }
            let prepare = &prepare;
            Ok(async move { prepare(i, row).await })
        },
        |i, result, draining| match result {
            Ok(value) if !draining && (callbacks.is_eligible)(&candidates[i]) => Ok(Some(value)),
            Ok(value) => {
                (callbacks.on_discard)(value, false);
                Ok(None)
            }
            Err(error) if honk_outbound::proxy::is_packet_rejection(&error) => Err(error),
            Err(error) => {
                (callbacks.on_dial_error)(&candidates[i], &error);
                Ok(None)
            }
        },
        callbacks.on_stop,
    )
    .await;
    if cold {
        for _ in 0..pending {
            callbacks.stats.record_udp_stagger_cancellation();
        }
    }
    let Some((index, value)) = winner? else {
        return Ok(None);
    };
    if tokio::time::Instant::now() >= deadline {
        (callbacks.on_discard)(value, true);
        return Ok(None);
    }
    if cold {
        callbacks.stats.record_udp_stagger_winner();
    }
    Ok(Some((index, value)))
}

#[cfg(test)]
mod tests;
