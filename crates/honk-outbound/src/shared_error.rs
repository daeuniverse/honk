use crate::alive::route_health::RouteFailureScope;
use parking_lot::Mutex;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Cloneable failure for shared initialization waiters, preserving typed causes.
/// An `Arc<anyhow::Error>` alone becomes an opaque message when re-wrapped.
#[derive(Clone)]
pub struct SharedError(SharedCause);

#[derive(Clone)]
enum SharedCause {
    Single(Arc<anyhow::Error>),
    Fanout(Arc<SharedFailure>),
}

struct SharedFailure {
    error: anyhow::Error,
    id: u64,
    // At most one entry per route-health scope actually charged by this live cause.
    // Dropping the last delivery reference frees every claim.
    scopes: Mutex<BTreeSet<RouteFailureScope>>,
}

impl SharedError {
    pub fn new(error: anyhow::Error) -> Self {
        Self(SharedCause::Single(Arc::new(error)))
    }

    /// One failure delivered to several flows, such as a carrier's terminal cause or a dial all
    /// waiters share; its recipients report a single Score episode.
    pub fn fanout(error: anyhow::Error) -> Self {
        Self(SharedCause::Fanout(Arc::new(SharedFailure {
            error,
            id: next_episode(),
            scopes: Mutex::default(),
        })))
    }

    pub(crate) fn episode(&self) -> Option<u64> {
        match &self.0 {
            SharedCause::Single(_) => None,
            SharedCause::Fanout(cause) => Some(cause.id),
        }
    }

    pub(crate) fn claim_route_failure(&self, scope: RouteFailureScope, recovered: u64) -> bool {
        match &self.0 {
            SharedCause::Single(_) => true,
            SharedCause::Fanout(cause) => cause.id > recovered && cause.scopes.lock().insert(scope),
        }
    }

    fn error(&self) -> &anyhow::Error {
        match &self.0 {
            SharedCause::Single(error) => error,
            SharedCause::Fanout(cause) => &cause.error,
        }
    }
}

/// Shared failures, routed admissions and route-health verdicts use this sequence.
pub(crate) fn next_episode() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// An exact window of 128 episode IDs above a monotone recovery/eviction fence.
/// A very late unseen failure may be suppressed, but replays never become new strikes.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct EpisodeFence {
    floor: u64,
    seen: u128,
}

impl EpisodeFence {
    pub(crate) fn accept(&mut self, id: u64) -> bool {
        if id <= self.floor {
            return false;
        }
        self.fence_recovery(id.saturating_sub(u128::BITS.into()));
        let bit = 1 << (id - self.floor - 1);
        let fresh = self.seen & bit == 0;
        self.seen |= bit;
        fresh
    }

    pub(crate) fn fence_recovery(&mut self, barrier: u64) {
        // A delayed recovery must not forget failures newer than its barrier.
        if barrier > self.floor {
            let shift = (barrier - self.floor).min(u128::BITS.into());
            self.seen = self.seen.checked_shr(shift as u32).unwrap_or(0);
            self.floor = barrier;
        }
    }
}

impl std::fmt::Debug for SharedError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.error(), formatter)
    }
}

impl std::fmt::Display for SharedError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self.error(), formatter)
    }
}

impl std::error::Error for SharedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.error().as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delayed_recovery_preserves_newer_episodes() {
        let mut fence = EpisodeFence::default();
        assert!(fence.accept(100));
        fence.fence_recovery(50);
        assert!(
            !fence.accept(100),
            "partial recovery forgot a newer episode"
        );
        assert!(fence.accept(200));
        for barrier in [50, 72, 99] {
            fence.fence_recovery(barrier);
            assert!(!fence.accept(200), "barrier {barrier} forgot episode 200");
            assert!(!fence.accept(100));
        }
        assert!(!fence.accept(99));
        assert!(fence.accept(101));
        fence.fence_recovery(150);
        assert!(!fence.accept(200));
        assert!(!fence.accept(149));
        assert!(fence.accept(151));
    }

    #[test]
    fn recovery_and_large_gaps_fence_old_ids() {
        assert!(size_of::<EpisodeFence>() < 80);
        let mut fence = EpisodeFence::default();
        assert!(fence.accept(3) && fence.accept(1));
        fence.fence_recovery(50);
        assert!(!fence.accept(50));
        assert!(fence.accept(u64::MAX));
        assert!(!fence.accept(3));
        assert!(fence.accept(u64::MAX - 1));
        assert!(!fence.accept(u64::MAX));
    }
}
