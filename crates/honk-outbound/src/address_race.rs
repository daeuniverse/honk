use crate::socket_error::{PhysicalSocketError, RaceError};
use futures_util::stream::{FuturesUnordered, StreamExt};
use lru::LruCache;
use parking_lot::Mutex;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::{Duration, Instant as StdInstant};

pub(super) const ADDRESS_RACE_DELAY: Duration = Duration::from_millis(250);
const FALLBACK_RACE_DELAY: Duration = Duration::from_millis(150);
const MIN_FAILURE_DELAY: Duration = Duration::from_millis(10);
pub(crate) const MAX_IN_FLIGHT: usize = 6;

const ADDRESS_HEALTH_CAPACITY: usize = 512;
const HEALTHY_TTL: Duration = Duration::from_secs(300);
const PENALTY_BASE: Duration = Duration::from_secs(30);
const PENALTY_MAX: Duration = Duration::from_secs(300);
const MAX_PENALTY_SHIFT: u32 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum AddressKind {
    Tcp,
    TcpTls,
    Quic,
}

#[derive(Clone, Copy, Debug)]
struct AddressEntry {
    last_success: Option<StdInstant>,
    penalized_until: Option<StdInstant>,
    consecutive_failures: u8,
}

struct HealthState {
    generation: u64,
    entries: LruCache<(AddressKind, SocketAddr), AddressEntry>,
}

/// Bounded per-endpoint health state shared across multi-address dials.
///
/// Strict leaf lock: never held across `.await`, logging, or callbacks
/// (`TRANSITION -> POLICY -> ADDRESS_HEALTH`).
struct AddressHealth {
    state: Mutex<HealthState>,
}

static ADDRESS_HEALTH: LazyLock<AddressHealth> = LazyLock::new(AddressHealth::new);

fn canonical_addr(mut addr: SocketAddr) -> SocketAddr {
    addr.set_ip(addr.ip().to_canonical());
    addr
}

fn has_multiple_endpoints(addrs: &[SocketAddr]) -> bool {
    let Some(&first) = addrs.first() else {
        return false;
    };
    let first = canonical_addr(first);
    addrs[1..].iter().any(|&addr| canonical_addr(addr) != first)
}

fn penalty_duration(consecutive_failures: u8) -> Duration {
    let shift = u32::from(consecutive_failures.saturating_sub(1)).min(MAX_PENALTY_SHIFT);
    PENALTY_BASE.saturating_mul(1u32 << shift).min(PENALTY_MAX)
}

fn record_failure_locked(
    entries: &mut LruCache<(AddressKind, SocketAddr), AddressEntry>,
    kind: AddressKind,
    addr: SocketAddr,
    now: StdInstant,
) {
    let key = (kind, canonical_addr(addr));
    let prev_failures = if let Some(entry) = entries.peek_mut(&key) {
        // Concurrent failures during an already-active penalty belong to the
        // same outage window and must not collapse backoff to the cap.
        if entry.penalized_until.is_some_and(|until| now < until) {
            entry.last_success = None;
            return;
        }
        if entry
            .penalized_until
            .is_some_and(|until| now.saturating_duration_since(until) >= PENALTY_MAX)
        {
            0
        } else {
            entry.consecutive_failures
        }
    } else {
        0
    };
    let consecutive_failures = prev_failures.saturating_add(1);
    entries.put(
        key,
        AddressEntry {
            last_success: None,
            penalized_until: Some(now + penalty_duration(consecutive_failures)),
            consecutive_failures,
        },
    );
}

impl AddressHealth {
    fn new() -> Self {
        Self {
            state: Mutex::new(HealthState {
                generation: 0,
                entries: LruCache::new(
                    NonZeroUsize::new(ADDRESS_HEALTH_CAPACITY).expect("non-zero capacity"),
                ),
            }),
        }
    }

    fn clear(&self) {
        let mut state = self.state.lock();
        state.generation = state.generation.wrapping_add(1);
        state.entries.clear();
    }

    fn commit_success_at(
        &self,
        kind: AddressKind,
        winner: SocketAddr,
        stalled_losers: &[SocketAddr],
        generation: u64,
        now: StdInstant,
    ) {
        let mut state = self.state.lock();
        if state.generation != generation {
            return;
        }
        let key = (kind, canonical_addr(winner));
        state.entries.put(
            key,
            AddressEntry {
                last_success: Some(now),
                penalized_until: None,
                consecutive_failures: 0,
            },
        );
        for &loser in stalled_losers {
            record_failure_locked(&mut state.entries, kind, loser, now);
        }
    }

    fn record_failure_at(
        &self,
        kind: AddressKind,
        addr: SocketAddr,
        generation: u64,
        now: StdInstant,
    ) {
        let mut state = self.state.lock();
        if state.generation != generation {
            return;
        }
        record_failure_locked(&mut state.entries, kind, addr, now);
    }

    /// Reorder addresses into three tiers while preserving each element's original index
    /// so all-failed error reporting stays deterministic in caller order:
    /// 1. Proven-healthy addresses (within `HEALTHY_TTL`), interleaved by family.
    /// 2. Unknown / expired addresses, interleaved by family.
    /// 3. Actively penalized addresses, sorted by soonest expiry then interleaved by family.
    fn order_addrs_at(
        &self,
        kind: AddressKind,
        addrs: &[SocketAddr],
        now: StdInstant,
    ) -> (u64, Vec<(usize, SocketAddr)>) {
        let primary_ipv6 = addrs.first().is_some_and(SocketAddr::is_ipv6);
        let mut healthy = Vec::new();
        let mut unknown = Vec::new();
        let mut penalized = Vec::new();

        let generation = {
            let state = self.state.lock();
            for (index, &addr) in addrs.iter().enumerate() {
                let key = (kind, canonical_addr(addr));
                match state.entries.peek(&key) {
                    Some(entry) if entry.penalized_until.is_some_and(|until| now < until) => {
                        penalized.push((
                            entry.penalized_until.unwrap(),
                            entry.consecutive_failures,
                            index,
                            addr,
                        ));
                    }
                    Some(entry)
                        if entry
                            .last_success
                            .is_some_and(|ts| now.saturating_duration_since(ts) < HEALTHY_TTL) =>
                    {
                        healthy.push((index, addr));
                    }
                    _ => unknown.push((index, addr)),
                }
            }
            state.generation
        };

        penalized.sort_by_key(|&(until, failures, index, _)| (until, failures, index));
        let penalized_indexed: Vec<(usize, SocketAddr)> = penalized
            .into_iter()
            .map(|(_, _, index, addr)| (index, addr))
            .collect();

        let mut ordered = Vec::with_capacity(addrs.len());
        interleave_indexed(&healthy, primary_ipv6, &mut ordered);
        interleave_indexed(&unknown, primary_ipv6, &mut ordered);
        interleave_indexed(&penalized_indexed, primary_ipv6, &mut ordered);
        (generation, ordered)
    }
}

/// Deferred winner outcome for multi-address dials whose higher-layer
/// handshake (such as TLS or REALITY) runs after the winning transport opens.
/// Dropping without calling [`Self::record_success`] or [`Self::record_failure`]
/// leaves address health unchanged.
#[derive(Debug)]
pub(crate) struct AddressHealthCommit {
    kind: AddressKind,
    winner: SocketAddr,
    stalled_losers: Vec<SocketAddr>,
    generation: u64,
}

impl AddressHealthCommit {
    pub(crate) fn record_success(self) {
        ADDRESS_HEALTH.commit_success_at(
            self.kind,
            self.winner,
            &self.stalled_losers,
            self.generation,
            StdInstant::now(),
        );
    }

    pub(crate) fn record_failure(self) {
        ADDRESS_HEALTH.record_failure_at(
            self.kind,
            self.winner,
            self.generation,
            StdInstant::now(),
        );
    }
}

pub(crate) fn clear_address_health() {
    ADDRESS_HEALTH.clear();
}

#[cfg(test)]
pub(crate) fn record_failure_for_test(kind: AddressKind, addr: SocketAddr) {
    let mut state = ADDRESS_HEALTH.state.lock();
    record_failure_locked(&mut state.entries, kind, addr, StdInstant::now());
}

fn interleave_indexed(
    items: &[(usize, SocketAddr)],
    primary_ipv6: bool,
    out: &mut Vec<(usize, SocketAddr)>,
) {
    if items.is_empty() {
        return;
    }
    let mut primary = items
        .iter()
        .copied()
        .filter(|(_, a)| a.is_ipv6() == primary_ipv6);
    let mut secondary = items
        .iter()
        .copied()
        .filter(|(_, a)| a.is_ipv6() != primary_ipv6);
    loop {
        let p = primary.next();
        let s = secondary.next();
        if let Some(item) = p {
            out.push(item);
        }
        if let Some(item) = s {
            out.push(item);
        }
        if p.is_none() && s.is_none() {
            break;
        }
    }
}

struct InterleavedAddrs<'a> {
    addrs: &'a [SocketAddr],
    primary_ipv6: bool,
    primary_cursor: usize,
    secondary_cursor: usize,
    primary_turn: bool,
    remaining: usize,
}

impl<'a> InterleavedAddrs<'a> {
    fn new(addrs: &'a [SocketAddr]) -> Self {
        Self {
            addrs,
            primary_ipv6: addrs.first().is_some_and(SocketAddr::is_ipv6),
            primary_cursor: 0,
            secondary_cursor: 0,
            primary_turn: true,
            remaining: addrs.len(),
        }
    }

    fn next_family(
        addrs: &[SocketAddr],
        cursor: &mut usize,
        ipv6: bool,
    ) -> Option<(usize, SocketAddr)> {
        while let Some(addr) = addrs.get(*cursor) {
            let index = *cursor;
            *cursor += 1;
            if addr.is_ipv6() == ipv6 {
                return Some((index, *addr));
            }
        }
        None
    }
}

impl Iterator for InterleavedAddrs<'_> {
    type Item = (usize, SocketAddr);

    fn next(&mut self) -> Option<Self::Item> {
        for _ in 0..2 {
            let primary = self.primary_turn;
            self.primary_turn = !self.primary_turn;
            let ipv6 = if primary {
                self.primary_ipv6
            } else {
                !self.primary_ipv6
            };
            let cursor = if primary {
                &mut self.primary_cursor
            } else {
                &mut self.secondary_cursor
            };
            if let Some(addr) = Self::next_family(self.addrs, cursor, ipv6) {
                self.remaining -= 1;
                return Some(addr);
            }
        }
        None
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for InterleavedAddrs<'_> {}

enum QueuedAddrs<'a> {
    Interleaved(InterleavedAddrs<'a>),
    Ordered(std::vec::IntoIter<(usize, SocketAddr)>),
}

impl QueuedAddrs<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Interleaved(iter) => iter.len(),
            Self::Ordered(iter) => iter.len(),
        }
    }

    fn next(&mut self) -> Option<(usize, SocketAddr)> {
        match self {
            Self::Interleaved(iter) => iter.next(),
            Self::Ordered(iter) => iter.next(),
        }
    }
}

struct InFlightAttempt {
    slot: usize,
    canonical: SocketAddr,
    admitted: Arc<OnceLock<tokio::time::Instant>>,
}

#[derive(Clone, Copy)]
enum WinnerCommit {
    Immediate,
    Deferred,
}

#[derive(Debug)]
struct DeferredOutcome {
    winner: SocketAddr,
    stalled_losers: Vec<SocketAddr>,
    generation: u64,
}

fn collect_stalled_losers(
    in_flight: &[InFlightAttempt],
    winner_canonical: SocketAddr,
    winner_admitted: Option<tokio::time::Instant>,
    won_at: tokio::time::Instant,
    stall_threshold: Duration,
    head_start: Duration,
) -> Vec<SocketAddr> {
    if stall_threshold.is_zero() || head_start.is_zero() {
        return Vec::new();
    }
    let Some(winner_admitted) = winner_admitted else {
        return Vec::new();
    };
    let mut stalled = Vec::new();
    for loser in in_flight {
        if loser.canonical != winner_canonical
            && !stalled.contains(&loser.canonical)
            && let Some(&loser_admitted) = loser.admitted.get()
            && winner_admitted
                .checked_duration_since(loser_admitted)
                .is_some_and(|delta| delta >= head_start)
            && won_at.saturating_duration_since(loser_admitted) >= stall_threshold
        {
            stalled.push(loser.canonical);
        }
    }
    stalled
}

async fn indexed_attempt<T, E, Fut>(
    slot: usize,
    original_index: usize,
    addr: SocketAddr,
    admitted: Arc<OnceLock<tokio::time::Instant>>,
    future: Fut,
) -> (usize, usize, SocketAddr, Result<T, E>)
where
    Fut: Future<Output = Result<T, E>>,
{
    let result = crate::runtime::admit_physical_dial(async move {
        let _ = admitted.set(tokio::time::Instant::now());
        future.await
    })
    .await;
    (slot, original_index, addr, result)
}

pub(crate) async fn race_resolved_addrs_for<T, E, F, Fut>(
    kind: AddressKind,
    addrs: &[SocketAddr],
    terminal: impl Fn(&E) -> bool,
    dial: F,
) -> Option<Result<T, E>>
where
    E: RaceError,
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    let health =
        has_multiple_endpoints(addrs).then_some((&*ADDRESS_HEALTH, kind, WinnerCommit::Immediate));
    race_resolved_addrs_inner(
        addrs,
        ADDRESS_RACE_DELAY,
        FALLBACK_RACE_DELAY,
        health,
        StdInstant::now,
        terminal,
        dial,
    )
    .await
    .map(|res| res.map(|(value, _)| value))
}

pub(crate) async fn race_resolved_addrs_deferred<T, E, F, Fut>(
    kind: AddressKind,
    addrs: &[SocketAddr],
    terminal: impl Fn(&E) -> bool,
    dial: F,
) -> Option<Result<(T, Option<AddressHealthCommit>), E>>
where
    E: RaceError,
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    let health =
        has_multiple_endpoints(addrs).then_some((&*ADDRESS_HEALTH, kind, WinnerCommit::Deferred));
    race_resolved_addrs_inner(
        addrs,
        ADDRESS_RACE_DELAY,
        FALLBACK_RACE_DELAY,
        health,
        StdInstant::now,
        terminal,
        dial,
    )
    .await
    .map(|res| {
        res.map(|(value, deferred)| {
            let commit = deferred.map(|outcome| AddressHealthCommit {
                kind,
                winner: outcome.winner,
                stalled_losers: outcome.stalled_losers,
                generation: outcome.generation,
            });
            (value, commit)
        })
    })
}

pub(super) async fn race_resolved_addrs<T, E, F, Fut>(
    addrs: &[SocketAddr],
    terminal: impl Fn(&E) -> bool,
    dial: F,
) -> Option<Result<T, E>>
where
    E: RaceError,
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    race_resolved_addrs_inner(
        addrs,
        ADDRESS_RACE_DELAY,
        FALLBACK_RACE_DELAY,
        None,
        StdInstant::now,
        terminal,
        dial,
    )
    .await
    .map(|res| res.map(|(value, _)| value))
}

// Compiled into `examples/address_race_bench.rs` via `#[path]` as well as unit tests.
#[allow(dead_code)]
pub(super) async fn race_resolved_addrs_with_stagger<T, E, F, Fut>(
    addrs: &[SocketAddr],
    stagger: Duration,
    terminal: impl Fn(&E) -> bool,
    dial: F,
) -> Option<Result<T, E>>
where
    E: RaceError,
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    race_resolved_addrs_inner(
        addrs,
        stagger,
        stagger,
        None,
        StdInstant::now,
        terminal,
        dial,
    )
    .await
    .map(|res| res.map(|(value, _)| value))
}

async fn race_resolved_addrs_inner<T, E, F, Fut>(
    addrs: &[SocketAddr],
    initial_stagger: Duration,
    fallback_stagger: Duration,
    health: Option<(&AddressHealth, AddressKind, WinnerCommit)>,
    now_clock: impl Fn() -> StdInstant,
    terminal: impl Fn(&E) -> bool,
    mut dial: F,
) -> Option<Result<(T, Option<DeferredOutcome>), E>>
where
    E: RaceError,
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    let (health, mut queued) = match health {
        Some((table, kind, commit)) if addrs.len() > 1 => {
            let (generation, ordered) = table.order_addrs_at(kind, addrs, now_clock());
            (
                Some((table, kind, commit, generation)),
                QueuedAddrs::Ordered(ordered.into_iter()),
            )
        }
        _ => (None, QueuedAddrs::Interleaved(InterleavedAddrs::new(addrs))),
    };
    let first = queued.next()?;
    let mut attempts = FuturesUnordered::new();
    let mut in_flight = Vec::with_capacity(MAX_IN_FLIGHT);
    let mut next_slot = 0usize;

    let mut launch = |attempts: &mut FuturesUnordered<_>,
                      in_flight: &mut Vec<InFlightAttempt>,
                      (index, addr): (usize, SocketAddr)| {
        let slot = next_slot;
        next_slot += 1;
        let admitted = Arc::new(OnceLock::new());
        in_flight.push(InFlightAttempt {
            slot,
            canonical: canonical_addr(addr),
            admitted: Arc::clone(&admitted),
        });
        attempts.push(indexed_attempt(slot, index, addr, admitted, dial(addr)));
    };

    launch(&mut attempts, &mut in_flight, first);
    let mut last_launch = tokio::time::Instant::now();
    let launch_delay = tokio::time::sleep_until(last_launch + initial_stagger);
    tokio::pin!(launch_delay);
    let mut last_error = None;
    let mut best: Option<(PhysicalSocketError, usize)> = None;

    loop {
        let has_queued = queued.len() != 0;
        tokio::select! {
            completed = attempts.next(), if !attempts.is_empty() => {
                let Some((slot, index, addr, result)) = completed else {
                    break;
                };
                let finished = in_flight
                    .iter()
                    .position(|entry| entry.slot == slot)
                    .map(|pos| in_flight.swap_remove(pos));
                match result {
                    Ok(value) => {
                        let deferred = if let Some((table, kind, commit, generation)) = health {
                            let won_at = tokio::time::Instant::now();
                            let winner_canonical = canonical_addr(addr);
                            let winner_admitted =
                                finished.as_ref().and_then(|entry| entry.admitted.get().copied());
                            let stalled_losers = collect_stalled_losers(
                                &in_flight,
                                winner_canonical,
                                winner_admitted,
                                won_at,
                                initial_stagger,
                                fallback_stagger,
                            );
                            match commit {
                                WinnerCommit::Immediate => {
                                    table.commit_success_at(
                                        kind,
                                        winner_canonical,
                                        &stalled_losers,
                                        generation,
                                        now_clock(),
                                    );
                                    None
                                }
                                WinnerCommit::Deferred => Some(DeferredOutcome {
                                    winner: winner_canonical,
                                    stalled_losers,
                                    generation,
                                }),
                            }
                        } else {
                            None
                        };
                        return Some(Ok((value, deferred)));
                    }
                    Err(error) if terminal(&error) => return Some(Err(error)),
                    Err(error) => {
                        if let Some((table, kind, _, generation)) = health {
                            table.record_failure_at(kind, addr, generation, now_clock());
                        }
                        if let Some(fact) = error.fact()
                            && best.is_none_or(|(old, i)| (fact.os_error, index) < (old.os_error, i))
                        {
                            best = Some((fact, index));
                        }
                        if last_error.as_ref().is_none_or(|(last_index, _)| index > *last_index) {
                            last_error = Some((index, error));
                        }
                        if attempts.len() < MAX_IN_FLIGHT && queued.len() != 0 {
                            launch_delay.as_mut().reset(std::cmp::max(
                                tokio::time::Instant::now(),
                                last_launch + MIN_FAILURE_DELAY,
                            ));
                        }
                    }
                }
            }
            () = &mut launch_delay, if has_queued && attempts.len() < MAX_IN_FLIGHT => {
                if let Some(next) = queued.next() {
                    launch(&mut attempts, &mut in_flight, next);
                    last_launch = tokio::time::Instant::now();
                    let next_delay = if attempts.len() <= 1 {
                        initial_stagger
                    } else {
                        fallback_stagger
                    };
                    launch_delay.as_mut().reset(last_launch + next_delay);
                }
            }
        }
        if attempts.is_empty() && queued.len() == 0 {
            break;
        }
    }

    last_error.map(|(_, error)| {
        Err(match best {
            Some((fact, _)) if error.fact().is_none() => error.with_fact(fact),
            _ => error,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn v4(last: u8) -> SocketAddr {
        ([192, 0, 2, last], 443).into()
    }

    fn v6(last: u16) -> SocketAddr {
        (
            std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last),
            443,
        )
            .into()
    }

    #[test]
    fn address_order_interleaves_families_stably() {
        let v4_first = [v4(1), v4(2), v6(1), v6(2)];
        assert_eq!(
            InterleavedAddrs::new(&v4_first).collect::<Vec<_>>(),
            vec![(0, v4(1)), (2, v6(1)), (1, v4(2)), (3, v6(2))]
        );
        let v6_first = [v6(1), v6(2), v4(1)];
        assert_eq!(
            InterleavedAddrs::new(&v6_first).collect::<Vec<_>>(),
            vec![(0, v6(1)), (2, v4(1)), (1, v6(2))]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn all_failed_adds_the_best_fact_to_the_original_control_error_only() {
        use std::io;
        let addrs = [v4(1), v6(1), v4(2), v6(2), v4(3)];
        for (end, expected) in [(libc::ECONNREFUSED, v6(1)), (libc::EHOSTUNREACH, v4(3))] {
            let err = race_resolved_addrs(
                &addrs,
                |_| false,
                |addr| async move {
                    let errno = if addr == addrs[4] {
                        end
                    } else if addr == addrs[0] {
                        libc::ENETUNREACH
                    } else {
                        libc::EACCES
                    };
                    Err::<(), _>(PhysicalSocketError::annotate(
                        addr.ip(),
                        io::Error::from_raw_os_error(errno),
                    ))
                },
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(err.kind(), io::Error::from_raw_os_error(end).kind());
            assert_eq!(
                err.to_string(),
                io::Error::from_raw_os_error(end).to_string()
            );
            assert_eq!(err.fact().unwrap().dialed_ip, expected.ip());
        }
        let run = |terminal| async move {
            race_resolved_addrs(
                &addrs,
                move |_| terminal,
                |addr| async move {
                    if addr == addrs[0] {
                        Err(PhysicalSocketError::annotate(
                            addr.ip(),
                            io::Error::from_raw_os_error(libc::EACCES),
                        ))
                    } else {
                        Ok(addr)
                    }
                },
            )
            .await
            .unwrap()
        };
        assert_eq!(run(false).await.unwrap(), v6(1));
        assert_eq!(
            run(true).await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[tokio::test(start_paused = true)]
    async fn fallback_starts_after_stagger_and_cancels_loser() {
        struct Guard(Arc<AtomicUsize>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let canceled = Arc::new(AtomicUsize::new(0));
        let addrs = [v4(1), v6(1)];
        let started = tokio::time::Instant::now();
        let winner =
            race_resolved_addrs_with_stagger(&addrs, Duration::from_millis(250), |_| false, {
                let canceled = Arc::clone(&canceled);
                move |addr| {
                    let guard = Guard(Arc::clone(&canceled));
                    async move {
                        let _guard = guard;
                        if addr.is_ipv4() {
                            std::future::pending::<std::io::Result<SocketAddr>>().await
                        } else {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            Ok(addr)
                        }
                    }
                }
            })
            .await;
        assert_eq!(winner.unwrap().unwrap(), v6(1));
        assert_eq!(started.elapsed(), Duration::from_millis(270));
        assert_eq!(canceled.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn healthy_first_never_starts_fallback() {
        let starts = Arc::new(AtomicUsize::new(0));
        let addrs = [v4(1), v6(1)];
        let started = tokio::time::Instant::now();
        let result =
            race_resolved_addrs_with_stagger(&addrs, Duration::from_millis(250), |_| false, {
                let starts = Arc::clone(&starts);
                move |addr| {
                    starts.fetch_add(1, Ordering::SeqCst);
                    async move {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Ok::<_, std::io::Error>(addr)
                    }
                }
            })
            .await;
        assert_eq!(result.unwrap().unwrap(), v4(1));
        assert_eq!(started.elapsed(), Duration::from_millis(20));
        assert_eq!(starts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn fast_failure_waits_ten_milliseconds_and_preserves_last_error() {
        let addrs = [v4(1), v4(2), v6(1)];
        let launches = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let started = tokio::time::Instant::now();
        let result =
            race_resolved_addrs_with_stagger(&addrs, Duration::from_millis(250), |_| false, {
                let launches = Arc::clone(&launches);
                move |addr| {
                    launches.lock().push((addr, started.elapsed()));
                    async move {
                        let delay = if addr == v4(1) {
                            5
                        } else if addr == v6(1) {
                            10
                        } else {
                            1
                        };
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                        Err::<(), _>(std::io::Error::other(addr.to_string()))
                    }
                }
            })
            .await;
        assert_eq!(result.unwrap().unwrap_err().to_string(), v6(1).to_string());
        assert_eq!(
            *launches.lock(),
            vec![
                (v4(1), Duration::ZERO),
                (v6(1), Duration::from_millis(10)),
                (v4(2), Duration::from_millis(20)),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn race_respects_max_in_flight_cap() {
        struct Active(Arc<AtomicUsize>);
        impl Drop for Active {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }

        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let addrs = [v4(1), v4(2), v4(3), v4(4), v6(1), v6(2), v6(3), v6(4)];
        let result =
            race_resolved_addrs_with_stagger(&addrs, Duration::from_millis(10), |_| false, {
                let active = Arc::clone(&active);
                let peak = Arc::clone(&peak);
                move |addr| {
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    let guard = Active(Arc::clone(&active));
                    async move {
                        let _guard = guard;
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        Err::<(), _>(std::io::Error::other(addr.to_string()))
                    }
                }
            })
            .await;
        assert_eq!(result.unwrap().unwrap_err().to_string(), v6(4).to_string());
        assert_eq!(peak.load(Ordering::SeqCst), MAX_IN_FLIGHT);
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn multi_blackhole_pool_reaches_healthy_ip_without_waiting_for_connect_timeout() {
        let health = AddressHealth::new();
        let now = StdInstant::now();
        // Two blackhole IPv4s + three blackhole IPv6s ahead of one healthy IPv4:
        // interleaved order puts v4(3) at launch index 4, which would starve for
        // multiple 3 s connect timeouts under a 2-slot cap.
        let addrs = [v4(1), v4(2), v4(3), v6(1), v6(2), v6(3)];
        let started = tokio::time::Instant::now();
        let (winner, _) = race_resolved_addrs_inner(
            &addrs,
            ADDRESS_RACE_DELAY,
            FALLBACK_RACE_DELAY,
            Some((&health, AddressKind::Tcp, WinnerCommit::Immediate)),
            move || now,
            |_| false,
            |addr| async move {
                if addr == v4(3) {
                    tokio::time::sleep(Duration::from_millis(95)).await;
                    Ok(addr)
                } else {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    Err::<SocketAddr, _>(std::io::Error::from(std::io::ErrorKind::TimedOut))
                }
            },
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(winner, v4(3));
        // Launches at 0 (v4(1)), 250 (v6(1)), 400 (v4(2)), 550 (v6(2)), 700 (v4(3)) + 95 ms.
        assert_eq!(started.elapsed(), Duration::from_millis(795));
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_blackhole_is_demoted_and_subsequent_dials_hit_healthy_ips_directly() {
        let health = AddressHealth::new();
        let now = StdInstant::now();
        let blackhole = v4(1);
        let good_a = v4(2);
        let good_b = v4(3);
        let good_c = v4(4);
        let pool = [blackhole, good_a, good_b, v6(1), v6(2), v6(3)];

        // Dial 1: blackhole stalls, v6(1) fails ENETUNREACH immediately, good_a wins.
        let dial1_launches = Arc::new(Mutex::new(Vec::new()));
        let t1 = tokio::time::Instant::now();
        let (winner1, _) = race_resolved_addrs_inner(
            &pool,
            ADDRESS_RACE_DELAY,
            FALLBACK_RACE_DELAY,
            Some((&health, AddressKind::Tcp, WinnerCommit::Immediate)),
            move || now,
            |_| false,
            {
                let dial1_launches = Arc::clone(&dial1_launches);
                move |addr| {
                    dial1_launches.lock().push(addr);
                    async move {
                        if addr.is_ipv6() {
                            Err(std::io::Error::from_raw_os_error(libc::ENETUNREACH))
                        } else if addr == blackhole {
                            std::future::pending::<std::io::Result<SocketAddr>>().await
                        } else {
                            tokio::time::sleep(Duration::from_millis(95)).await;
                            Ok(addr)
                        }
                    }
                }
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner1, good_a);
        assert_eq!(*dial1_launches.lock(), vec![blackhole, v6(1), good_a]);
        assert_eq!(t1.elapsed(), Duration::from_millis(355));

        // Dial 2 with identical DNS order: Tier-0 winner good_a runs alone in 95 ms.
        let dial2_launches = Arc::new(Mutex::new(Vec::new()));
        let t2 = tokio::time::Instant::now();
        let (winner2, _) = race_resolved_addrs_inner(
            &pool,
            ADDRESS_RACE_DELAY,
            FALLBACK_RACE_DELAY,
            Some((&health, AddressKind::Tcp, WinnerCommit::Immediate)),
            move || now,
            |_| false,
            {
                let dial2_launches = Arc::clone(&dial2_launches);
                move |addr| {
                    dial2_launches.lock().push(addr);
                    async move {
                        if addr == blackhole {
                            std::future::pending::<std::io::Result<SocketAddr>>().await
                        } else {
                            tokio::time::sleep(Duration::from_millis(95)).await;
                            Ok(addr)
                        }
                    }
                }
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner2, good_a);
        assert_eq!(*dial2_launches.lock(), vec![good_a]);
        assert_eq!(t2.elapsed(), Duration::from_millis(95));

        // Dial 3 after DNS rotates good_a out: unknown IPv4 good_c (Tier 1) precedes
        // penalized blackhole (Tier 2) and connects alone in 95 ms.
        let rotated = [blackhole, good_c, good_b, v6(1), v6(2), v6(3)];
        let dial3_launches = Arc::new(Mutex::new(Vec::new()));
        let t3 = tokio::time::Instant::now();
        let (winner3, _) = race_resolved_addrs_inner(
            &rotated,
            ADDRESS_RACE_DELAY,
            FALLBACK_RACE_DELAY,
            Some((&health, AddressKind::Tcp, WinnerCommit::Immediate)),
            move || now,
            |_| false,
            {
                let dial3_launches = Arc::clone(&dial3_launches);
                move |addr| {
                    dial3_launches.lock().push(addr);
                    async move {
                        if addr == blackhole {
                            std::future::pending::<std::io::Result<SocketAddr>>().await
                        } else {
                            tokio::time::sleep(Duration::from_millis(95)).await;
                            Ok(addr)
                        }
                    }
                }
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner3, good_c);
        assert_eq!(*dial3_launches.lock(), vec![good_c]);
        assert_eq!(t3.elapsed(), Duration::from_millis(95));
    }

    #[tokio::test(start_paused = true)]
    async fn two_stage_stagger_keeps_initial_delay_after_fast_failure() {
        let health = AddressHealth::new();
        let now = StdInstant::now();
        let addrs = [v6(1), v4(1), v4(2)];
        let launches = Arc::new(Mutex::new(Vec::new()));
        let started = tokio::time::Instant::now();
        let (winner, _) = race_resolved_addrs_inner(
            &addrs,
            ADDRESS_RACE_DELAY,
            FALLBACK_RACE_DELAY,
            Some((&health, AddressKind::Tcp, WinnerCommit::Immediate)),
            move || now,
            |_| false,
            {
                let launches = Arc::clone(&launches);
                move |addr| {
                    launches.lock().push((addr, started.elapsed()));
                    async move {
                        if addr == v6(1) {
                            Err(std::io::Error::from_raw_os_error(libc::ENETUNREACH))
                        } else {
                            // 200 ms exceeds FALLBACK_RACE_DELAY (150 ms) but stays under
                            // ADDRESS_RACE_DELAY (250 ms), so v4(2) must not launch.
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            Ok(addr)
                        }
                    }
                }
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner, v4(1));
        assert_eq!(
            *launches.lock(),
            vec![(v6(1), Duration::ZERO), (v4(1), MIN_FAILURE_DELAY)]
        );
    }

    #[test]
    fn failure_evicts_healthy_entry_and_backoff_escalates_and_resets() {
        let health = AddressHealth::new();
        let base = StdInstant::now();
        let addrs = [v4(1), v4(2)];

        health.commit_success_at(AddressKind::Tcp, v4(1), &[], 0, base);
        assert_eq!(
            health
                .order_addrs_at(AddressKind::Tcp, &[v4(2), v4(1)], base)
                .1,
            vec![(1, v4(1)), (0, v4(2))]
        );

        // Failure immediately evicts v4(1) from Tier 0 and penalizes for 30 s.
        health.record_failure_at(AddressKind::Tcp, v4(1), 0, base);
        assert_eq!(
            health
                .order_addrs_at(AddressKind::Tcp, &addrs, base + Duration::from_secs(29))
                .1,
            vec![(1, v4(2)), (0, v4(1))]
        );

        // Once the 30 s penalty expires, v4(1) returns to Tier 1 (not Tier 0):
        // a Tier-0 healthy peer still precedes it.
        health.commit_success_at(AddressKind::Tcp, v4(2), &[], 0, base);
        assert_eq!(
            health
                .order_addrs_at(AddressKind::Tcp, &addrs, base + Duration::from_secs(30))
                .1,
            vec![(1, v4(2)), (0, v4(1))]
        );

        // Consecutive failures after each penalty expiry escalate 30s -> 60s -> 120s -> 240s -> 300s cap.
        let mut t = base + Duration::from_secs(30);
        for expected in [60, 120, 240, 300, 300] {
            health.record_failure_at(AddressKind::Tcp, v4(1), 0, t);
            assert_eq!(
                health
                    .order_addrs_at(
                        AddressKind::Tcp,
                        &[v4(1), v4(3)],
                        t + Duration::from_secs(expected - 1)
                    )
                    .1,
                vec![(1, v4(3)), (0, v4(1))],
                "penalty must stay active just before {expected}s"
            );
            assert_eq!(
                health
                    .order_addrs_at(
                        AddressKind::Tcp,
                        &[v4(1), v4(3)],
                        t + Duration::from_secs(expected)
                    )
                    .1,
                vec![(0, v4(1)), (1, v4(3))],
                "penalty must expire at {expected}s"
            );
            t += Duration::from_secs(expected);
        }

        // After staying idle >= PENALTY_MAX past expiry, backoff resets to 30 s.
        let stale = t + PENALTY_MAX;
        health.record_failure_at(AddressKind::Tcp, v4(1), 0, stale);
        assert_eq!(
            health
                .order_addrs_at(
                    AddressKind::Tcp,
                    &[v4(1), v4(3)],
                    stale + Duration::from_secs(30)
                )
                .1,
            vec![(0, v4(1)), (1, v4(3))]
        );

        // Network-change clear removes all penalties immediately.
        health.record_failure_at(AddressKind::Tcp, v4(1), 0, stale + Duration::from_secs(30));
        health.clear();
        assert_eq!(
            health
                .order_addrs_at(
                    AddressKind::Tcp,
                    &[v4(1), v4(3)],
                    stale + Duration::from_secs(30)
                )
                .1,
            vec![(0, v4(1)), (1, v4(3))]
        );
    }

    #[test]
    fn burst_failures_during_active_penalty_do_not_collapse_backoff() {
        let health = AddressHealth::new();
        let base = StdInstant::now();
        health.record_failure_at(AddressKind::Tcp, v4(1), 0, base);

        // Concurrent flows failing within the initial 30 s window must not
        // increment consecutive_failures straight to the 300 s ceiling.
        for offset in [1, 5, 10, 20, 29] {
            health.record_failure_at(
                AddressKind::Tcp,
                v4(1),
                0,
                base + Duration::from_secs(offset),
            );
        }
        assert_eq!(
            health
                .order_addrs_at(
                    AddressKind::Tcp,
                    &[v4(1), v4(2)],
                    base + Duration::from_secs(29)
                )
                .1,
            vec![(1, v4(2)), (0, v4(1))]
        );
        assert_eq!(
            health
                .order_addrs_at(
                    AddressKind::Tcp,
                    &[v4(1), v4(2)],
                    base + Duration::from_secs(30)
                )
                .1,
            vec![(0, v4(1)), (1, v4(2))],
            "burst failures inside the active window must keep the 30 s expiry"
        );

        // A failure after expiry escalates to 60 s (step 2), not 300 s.
        let retry = base + Duration::from_secs(30);
        health.record_failure_at(AddressKind::Tcp, v4(1), 0, retry);
        assert_eq!(
            health
                .order_addrs_at(
                    AddressKind::Tcp,
                    &[v4(1), v4(2)],
                    retry + Duration::from_secs(59)
                )
                .1,
            vec![(1, v4(2)), (0, v4(1))]
        );
        assert_eq!(
            health
                .order_addrs_at(
                    AddressKind::Tcp,
                    &[v4(1), v4(2)],
                    retry + Duration::from_secs(60)
                )
                .1,
            vec![(0, v4(1)), (1, v4(2))]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn clear_generation_fence_ignores_stale_in_flight_outcomes() {
        let health = Arc::new(AddressHealth::new());
        let now = StdInstant::now();
        let addrs = [v4(1), v4(2)];

        // A race started before clear() must not poison or promote after clear().
        let err = race_resolved_addrs_inner(
            &addrs,
            ADDRESS_RACE_DELAY,
            FALLBACK_RACE_DELAY,
            Some((&health, AddressKind::Tcp, WinnerCommit::Immediate)),
            move || now,
            |_| false,
            {
                let health = Arc::clone(&health);
                move |addr| {
                    let health = Arc::clone(&health);
                    async move {
                        if addr == v4(1) {
                            health.clear();
                        }
                        Err::<(), _>(std::io::Error::from_raw_os_error(libc::ENETUNREACH))
                    }
                }
            },
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENETUNREACH));
        assert_eq!(health.state.lock().entries.len(), 0);

        // A deferred outcome captured before clear() is also ignored on commit.
        let (winner, deferred) = race_resolved_addrs_inner(
            &addrs,
            ADDRESS_RACE_DELAY,
            FALLBACK_RACE_DELAY,
            Some((&health, AddressKind::TcpTls, WinnerCommit::Deferred)),
            move || now,
            |_| false,
            |addr| async move {
                if addr == v4(1) {
                    std::future::pending::<std::io::Result<SocketAddr>>().await
                } else {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Ok(addr)
                }
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner, v4(2));
        let outcome = deferred.unwrap();
        assert_eq!(outcome.stalled_losers, vec![v4(1)]);
        health.clear();
        health.commit_success_at(
            AddressKind::TcpTls,
            outcome.winner,
            &outcome.stalled_losers,
            outcome.generation,
            now,
        );
        health.record_failure_at(AddressKind::TcpTls, outcome.winner, outcome.generation, now);
        assert_eq!(health.state.lock().entries.len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn protocol_isolation_terminal_and_cancellation_stay_neutral() {
        let health = AddressHealth::new();
        let now = StdInstant::now();
        let addrs = [v4(1), v4(2)];

        // TCP failure must not poison TcpTls or QUIC on the same SocketAddr.
        health.record_failure_at(AddressKind::Tcp, v4(1), 0, now);
        assert_eq!(
            health.order_addrs_at(AddressKind::Tcp, &addrs, now).1,
            vec![(1, v4(2)), (0, v4(1))]
        );
        assert_eq!(
            health.order_addrs_at(AddressKind::TcpTls, &addrs, now).1,
            vec![(0, v4(1)), (1, v4(2))]
        );
        assert_eq!(
            health.order_addrs_at(AddressKind::Quic, &addrs, now).1,
            vec![(0, v4(1)), (1, v4(2))]
        );

        // Terminal error must not record a penalty.
        let err =
            race_resolved_addrs_inner(
                &addrs,
                ADDRESS_RACE_DELAY,
                FALLBACK_RACE_DELAY,
                Some((&health, AddressKind::Quic, WinnerCommit::Immediate)),
                move || now,
                |e: &std::io::Error| e.kind() == std::io::ErrorKind::PermissionDenied,
                |_| async move {
                    Err::<(), _>(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
                },
            )
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            health.order_addrs_at(AddressKind::Quic, &addrs, now).1,
            vec![(0, v4(1)), (1, v4(2))]
        );

        // Dropping an in-flight race must not mutate health.
        let race = race_resolved_addrs_inner(
            &addrs,
            ADDRESS_RACE_DELAY,
            FALLBACK_RACE_DELAY,
            Some((&health, AddressKind::Quic, WinnerCommit::Immediate)),
            move || now,
            |_| false,
            |_| std::future::pending::<std::io::Result<()>>(),
        );
        let _ = tokio::time::timeout(Duration::from_millis(500), race).await;
        assert_eq!(
            health.order_addrs_at(AddressKind::Quic, &addrs, now).1,
            vec![(0, v4(1)), (1, v4(2))]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn duplicate_and_zero_stagger_and_later_losers_are_not_penalized() {
        let health = AddressHealth::new();
        let now = StdInstant::now();

        // Zero-stagger simultaneous race must not mark the non-winning address penalized.
        let (winner, _) = race_resolved_addrs_inner(
            &[v4(1), v4(2)],
            Duration::ZERO,
            Duration::ZERO,
            Some((&health, AddressKind::Tcp, WinnerCommit::Immediate)),
            move || now,
            |_| false,
            |addr| async move {
                if addr == v4(1) {
                    std::future::pending::<std::io::Result<SocketAddr>>().await
                } else {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Ok(addr)
                }
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner, v4(2));
        assert_eq!(
            health
                .order_addrs_at(AddressKind::Tcp, &[v4(1), v4(3)], now)
                .1,
            vec![(0, v4(1)), (1, v4(3))],
            "v4(1) must remain Tier 1 (not penalized)"
        );

        // Duplicate address in addrs must not penalize the winner itself.
        let (winner, _) = race_resolved_addrs_inner(
            &[v4(10), v4(10)],
            ADDRESS_RACE_DELAY,
            FALLBACK_RACE_DELAY,
            Some((&health, AddressKind::Tcp, WinnerCommit::Immediate)),
            move || now,
            |_| false,
            {
                let count = Arc::new(AtomicUsize::new(0));
                move |addr| {
                    let n = count.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if n == 0 {
                            std::future::pending::<std::io::Result<SocketAddr>>().await
                        } else {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            Ok(addr)
                        }
                    }
                }
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner, v4(10));
        assert_eq!(
            health
                .order_addrs_at(AddressKind::Tcp, &[v4(11), v4(10)], now)
                .1,
            vec![(1, v4(10)), (0, v4(11))],
            "winning duplicate must stay Tier 0"
        );

        // When the first-launched healthy IP wins after a fallback started, the later
        // fallback must not be penalized.
        let (winner, _) = race_resolved_addrs_inner(
            &[v4(20), v4(21)],
            ADDRESS_RACE_DELAY,
            FALLBACK_RACE_DELAY,
            Some((&health, AddressKind::Tcp, WinnerCommit::Immediate)),
            move || now,
            |_| false,
            |addr| async move {
                if addr == v4(20) {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    Ok(addr)
                } else {
                    std::future::pending::<std::io::Result<SocketAddr>>().await
                }
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner, v4(20));
        assert_eq!(
            health
                .order_addrs_at(AddressKind::Tcp, &[v4(21), v4(22)], now)
                .1,
            vec![(0, v4(21)), (1, v4(22))],
            "later-started fallback must stay Tier 1"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn healthy_fallback_photo_finish_and_duplicate_stalled_loser() {
        let health = AddressHealth::new();
        let now = StdInstant::now();

        // 1. A healthy fallback admitted at 250 ms whose sibling at 400 ms wins at
        // 420 ms has only waited 170 ms (< initial_stagger 250 ms) and stays Tier 1.
        let (winner, _) = race_resolved_addrs_inner(
            &[v4(1), v4(2), v4(3)],
            ADDRESS_RACE_DELAY,
            FALLBACK_RACE_DELAY,
            Some((&health, AddressKind::Tcp, WinnerCommit::Immediate)),
            move || now,
            |_| false,
            |addr| async move {
                if addr == v4(3) {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Ok(addr)
                } else {
                    std::future::pending::<std::io::Result<SocketAddr>>().await
                }
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner, v4(3));
        assert_eq!(
            health
                .order_addrs_at(AddressKind::Tcp, &[v4(1), v4(4)], now)
                .1,
            vec![(1, v4(4)), (0, v4(1))],
            "v4(1) stalled 420 ms and must be penalized"
        );
        assert_eq!(
            health
                .order_addrs_at(AddressKind::Tcp, &[v4(2), v4(4)], now)
                .1,
            vec![(0, v4(2)), (1, v4(4))],
            "v4(2) only waited 170 ms and must stay Tier 1"
        );

        // 2. Failure-accelerated photo finish: v4(10) fails at 260 ms right after
        // v4(11) starts at 250 ms, launching v4(12) at 260 ms (only 10 ms behind
        // v4(11)). v4(12) wins at 505 ms; v4(11) waited 255 ms but had only a
        // 10 ms head start (< fallback_stagger 150 ms) so it stays Tier 1.
        let (winner, _) = race_resolved_addrs_inner(
            &[v4(10), v4(11), v4(12)],
            ADDRESS_RACE_DELAY,
            FALLBACK_RACE_DELAY,
            Some((&health, AddressKind::Tcp, WinnerCommit::Immediate)),
            move || now,
            |_| false,
            |addr| async move {
                if addr == v4(10) {
                    tokio::time::sleep(Duration::from_millis(260)).await;
                    Err(std::io::Error::from_raw_os_error(libc::ECONNREFUSED))
                } else if addr == v4(12) {
                    tokio::time::sleep(Duration::from_millis(245)).await;
                    Ok(addr)
                } else {
                    tokio::time::sleep(Duration::from_millis(260)).await;
                    Ok(addr)
                }
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner, v4(12));
        assert_eq!(
            health
                .order_addrs_at(AddressKind::Tcp, &[v4(11), v4(13)], now)
                .1,
            vec![(0, v4(11)), (1, v4(13))],
            "photo-finish loser without a full fallback head start must stay Tier 1"
        );

        // 3. Duplicate stalled address in one race is deduplicated and penalized once.
        let (winner, _) = race_resolved_addrs_inner(
            &[v4(50), v4(50), v4(51)],
            ADDRESS_RACE_DELAY,
            FALLBACK_RACE_DELAY,
            Some((&health, AddressKind::Tcp, WinnerCommit::Immediate)),
            move || now,
            |_| false,
            |addr| async move {
                if addr == v4(51) {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    Ok(addr)
                } else {
                    std::future::pending::<std::io::Result<SocketAddr>>().await
                }
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner, v4(51));
        assert_eq!(
            health
                .order_addrs_at(
                    AddressKind::Tcp,
                    &[v4(50), v4(52)],
                    now + Duration::from_secs(29)
                )
                .1,
            vec![(1, v4(52)), (0, v4(50))]
        );
        assert_eq!(
            health
                .order_addrs_at(
                    AddressKind::Tcp,
                    &[v4(50), v4(52)],
                    now + Duration::from_secs(30)
                )
                .1,
            vec![(0, v4(50)), (1, v4(52))],
            "duplicate stalled address must be penalized once (30 s, not 60 s)"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn deferred_commit_isolates_tcptls_and_escalates_backoff() {
        let health = AddressHealth::new();
        let base = StdInstant::now();
        let addrs = [v4(1), v4(2)];

        // Single-endpoint pools (including duplicate canonical endpoints) bypass health.
        let mapped_v4: SocketAddr =
            (std::net::Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped(), 443).into();
        assert!(!has_multiple_endpoints(&[]));
        assert!(!has_multiple_endpoints(&[v4(1)]));
        assert!(!has_multiple_endpoints(&[v4(1), v4(1)]));
        assert!(!has_multiple_endpoints(&[v4(1), mapped_v4]));
        assert!(has_multiple_endpoints(&[v4(1), v4(2)]));

        // Deferred TCP win must not promote winner or demote stalled loser before commit.
        let (winner, deferred) = race_resolved_addrs_inner(
            &addrs,
            ADDRESS_RACE_DELAY,
            FALLBACK_RACE_DELAY,
            Some((&health, AddressKind::TcpTls, WinnerCommit::Deferred)),
            move || base,
            |_| false,
            |addr| async move {
                if addr == v4(1) {
                    std::future::pending::<std::io::Result<SocketAddr>>().await
                } else {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Ok(addr)
                }
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner, v4(2));
        let outcome = deferred.unwrap();
        assert_eq!(outcome.stalled_losers, vec![v4(1)]);
        assert_eq!(
            health.state.lock().entries.len(),
            0,
            "deferred TCP win must not mutate health before TLS outcome"
        );

        // TLS failure on v4(2) demotes ONLY v4(2) and leaves stalled v4(1) untouched.
        health.record_failure_at(
            AddressKind::TcpTls,
            outcome.winner,
            outcome.generation,
            base,
        );
        assert_eq!(
            health
                .order_addrs_at(AddressKind::TcpTls, &[v4(1), v4(3)], base)
                .1,
            vec![(0, v4(1)), (1, v4(3))],
            "failed-TLS peer must not demote slower sibling"
        );

        // Raw Tcp success on v4(2) must not clear its TcpTls penalty.
        health.commit_success_at(AddressKind::Tcp, v4(2), &[], 0, base);
        assert_eq!(
            health
                .order_addrs_at(
                    AddressKind::TcpTls,
                    &[v4(2), v4(3)],
                    base + Duration::from_secs(29)
                )
                .1,
            vec![(1, v4(3)), (0, v4(2))]
        );

        // After 30 s expiry, another TCP SYN-ACK + TLS failure escalates to 60 s
        // because TCP SYN-ACK never reset consecutive_failures.
        let t2 = base + Duration::from_secs(30);
        let (winner2, deferred2) = race_resolved_addrs_inner(
            &[v4(2), v4(3)],
            ADDRESS_RACE_DELAY,
            FALLBACK_RACE_DELAY,
            Some((&health, AddressKind::TcpTls, WinnerCommit::Deferred)),
            move || t2,
            |_| false,
            |addr| async move {
                if addr == v4(2) {
                    Ok(addr)
                } else {
                    std::future::pending::<std::io::Result<SocketAddr>>().await
                }
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner2, v4(2));
        let outcome2 = deferred2.unwrap();
        health.record_failure_at(
            AddressKind::TcpTls,
            outcome2.winner,
            outcome2.generation,
            t2,
        );
        assert_eq!(
            health
                .order_addrs_at(
                    AddressKind::TcpTls,
                    &[v4(2), v4(3)],
                    t2 + Duration::from_secs(59)
                )
                .1,
            vec![(1, v4(3)), (0, v4(2))],
            "second TLS failure must escalate penalty to 60 s"
        );
        assert_eq!(
            health
                .order_addrs_at(
                    AddressKind::TcpTls,
                    &[v4(2), v4(3)],
                    t2 + Duration::from_secs(60)
                )
                .1,
            vec![(0, v4(2)), (1, v4(3))]
        );

        // Successful deferred commit promotes winner AND demotes stalled loser atomically.
        let t3 = t2 + Duration::from_secs(60);
        let (winner3, deferred3) = race_resolved_addrs_inner(
            &[v4(1), v4(3)],
            ADDRESS_RACE_DELAY,
            FALLBACK_RACE_DELAY,
            Some((&health, AddressKind::TcpTls, WinnerCommit::Deferred)),
            move || t3,
            |_| false,
            |addr| async move {
                if addr == v4(1) {
                    std::future::pending::<std::io::Result<SocketAddr>>().await
                } else {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Ok(addr)
                }
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner3, v4(3));
        let outcome3 = deferred3.unwrap();
        health.commit_success_at(
            AddressKind::TcpTls,
            outcome3.winner,
            &outcome3.stalled_losers,
            outcome3.generation,
            t3,
        );
        assert_eq!(
            health
                .order_addrs_at(AddressKind::TcpTls, &[v4(1), v4(4), v4(3)], t3)
                .1,
            vec![(2, v4(3)), (1, v4(4)), (0, v4(1))]
        );
    }

    #[test]
    fn tier2_penalized_addresses_interleave_families() {
        let health = AddressHealth::new();
        let base = StdInstant::now();
        for i in 1..=6 {
            health.record_failure_at(AddressKind::Tcp, v6(i), 0, base);
        }
        // v4(1) failed 1 s later so its expiry is slightly later than all six IPv6s.
        health.record_failure_at(AddressKind::Tcp, v4(1), 0, base + Duration::from_secs(1));

        let v6_first = [v6(1), v6(2), v6(3), v6(4), v6(5), v6(6), v4(1)];
        let ordered = health
            .order_addrs_at(AddressKind::Tcp, &v6_first, base + Duration::from_secs(2))
            .1;
        assert_eq!(
            ordered[1],
            (6, v4(1)),
            "penalized IPv6s must interleave with Tier-2 IPv4 instead of starving it"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn all_failed_preserves_original_index_order_after_health_reordering() {
        use std::io;
        let health = AddressHealth::new();
        let now = StdInstant::now();
        let addrs = [v4(1), v4(2), v6(1)];
        // Demote v4(1) and promote v6(1) so launch order becomes [v6(1), v4(2), v4(1)].
        health.record_failure_at(AddressKind::Tcp, v4(1), 0, now);
        health.commit_success_at(AddressKind::Tcp, v6(1), &[], 0, now);

        let err = race_resolved_addrs_inner(
            &addrs,
            ADDRESS_RACE_DELAY,
            FALLBACK_RACE_DELAY,
            Some((&health, AddressKind::Tcp, WinnerCommit::Immediate)),
            move || now,
            |_| false,
            |addr| async move {
                let errno = if addr == v4(1) {
                    libc::EACCES
                } else if addr == v4(2) {
                    libc::ENETUNREACH
                } else {
                    libc::ECONNREFUSED
                };
                Err::<(), _>(PhysicalSocketError::annotate(
                    addr.ip(),
                    io::Error::from_raw_os_error(errno),
                ))
            },
        )
        .await
        .unwrap()
        .unwrap_err();

        // Original last address is v6(1) (ECONNREFUSED), and best OS error fact is
        // PermissionDenied on original index 0 (v4(1)).
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(err.fact().unwrap().dialed_ip, v4(1).ip());
    }

    #[test]
    fn address_health_lru_stays_bounded() {
        let health = AddressHealth::new();
        let now = StdInstant::now();
        for port in 1..=(ADDRESS_HEALTH_CAPACITY as u16 + 64) {
            let addr: SocketAddr = ([192, 0, 2, 1], port).into();
            health.record_failure_at(AddressKind::Tcp, addr, 0, now);
        }
        assert_eq!(health.state.lock().entries.len(), ADDRESS_HEALTH_CAPACITY);
    }

    #[tokio::test(start_paused = true)]
    async fn permit_queued_loser_is_not_penalized() {
        let health = AddressHealth::new();
        let now = StdInstant::now();
        let registry = Arc::new(
            crate::runtime::OutboundRuntimeRegistry::build_reusing(&[], 2, None)
                .unwrap()
                .0,
        );

        // Hold both generation dial permits externally across ADDRESS_RACE_DELAY
        // so v4(30) queues at 0 ms and v4(31) queues at 250 ms before either is
        // admitted. Releasing both at 300 ms gives them identical admission times:
        // v4(31) wins at 320 ms, and v4(30) must stay Tier 1 (would fail if launch
        // time were measured instead of admission time).
        let acquired = Arc::new(tokio::sync::Barrier::new(3));
        let (release_tx, release_rx) = tokio::sync::watch::channel(false);
        let mut holders = Vec::new();
        for _ in 0..2 {
            let reg = Arc::clone(&registry);
            let acquired = Arc::clone(&acquired);
            let mut rx = release_rx.clone();
            holders.push(tokio::spawn(async move {
                let _ = reg
                    .scope_dials(crate::runtime::admit_physical_dial(async move {
                        acquired.wait().await;
                        let _ = rx.wait_for(|&released| released).await;
                        Ok::<(), std::io::Error>(())
                    }))
                    .await;
            }));
        }
        acquired.wait().await;

        let launched = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(AtomicUsize::new(0));
        let addrs = [v4(30), v4(31)];
        let race = registry.scope_dials(race_resolved_addrs_inner(
            &addrs,
            ADDRESS_RACE_DELAY,
            FALLBACK_RACE_DELAY,
            Some((&health, AddressKind::Tcp, WinnerCommit::Immediate)),
            move || now,
            |_| false,
            {
                let launched = Arc::clone(&launched);
                let entered = Arc::clone(&entered);
                move |addr| {
                    launched.fetch_add(1, Ordering::SeqCst);
                    let entered = Arc::clone(&entered);
                    async move {
                        entered.fetch_add(1, Ordering::SeqCst);
                        if addr == v4(30) {
                            std::future::pending::<std::io::Result<SocketAddr>>().await
                        } else {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            Ok(addr)
                        }
                    }
                }
            },
        ));
        let controller = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(launched.load(Ordering::SeqCst), 2);
            assert_eq!(entered.load(Ordering::SeqCst), 0);
            let _ = release_tx.send(true);
        };
        let (race_result, ()) = tokio::join!(race, controller);
        for holder in holders {
            holder.await.unwrap();
        }
        let (winner, _) = race_result.unwrap().unwrap();
        assert_eq!(winner, v4(31));
        assert_eq!(
            health
                .order_addrs_at(AddressKind::Tcp, &[v4(30), v4(32)], now)
                .1,
            vec![(0, v4(30)), (1, v4(32))],
            "permit-queued loser admitted simultaneously with winner must stay Tier 1"
        );
    }

    #[tokio::test]
    async fn real_tcp_loser_socket_closes_when_fallback_wins() {
        let first_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first_addr = first_listener.local_addr().unwrap();
        let second_addr = second_listener.local_addr().unwrap();
        let addrs = [first_addr, second_addr];

        let winner = race_resolved_addrs_with_stagger(
            &addrs,
            Duration::from_millis(20),
            |_| false,
            move |addr| async move {
                let stream = tokio::net::TcpStream::connect(addr).await?;
                if addr == first_addr {
                    let _stream = stream;
                    std::future::pending::<std::io::Result<tokio::net::TcpStream>>().await
                } else {
                    Ok(stream)
                }
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner.peer_addr().unwrap(), second_addr);

        let (mut first_server, _) = first_listener.accept().await.unwrap();
        let (second_server, _) = second_listener.accept().await.unwrap();
        use tokio::io::AsyncReadExt as _;
        let mut byte = [0];
        let read = tokio::time::timeout(Duration::from_secs(1), first_server.read(&mut byte))
            .await
            .expect("losing TCP socket stayed open")
            .unwrap();
        assert_eq!(read, 0);
        drop((winner, second_server));
    }
}
