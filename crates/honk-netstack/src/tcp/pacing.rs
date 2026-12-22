//! Token-bucket pacer in the style of quinn's `pacing.rs`, with an integer rate.
//!
//! The controller supplies the rate. The bucket holds a burst: normally 10 segments, but never
//! more than 2 ms worth of traffic at the current rate, and never less than one segment so that a
//! full bucket always admits a packet (the time cap wins over the segment target, as in quinn).

use std::time::{Duration, Instant};

pub const BURST_SEGMENTS: u64 = 10;
const BURST_TIME: Duration = Duration::from_millis(2);

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub struct Pacer {
    tokens: u64,
    last: Instant,
}

impl Pacer {
    pub fn new(now: Instant) -> Pacer {
        Pacer {
            tokens: u64::MAX,
            last: now,
        }
    }

    pub(super) fn time_cap(rate: u64) -> u64 {
        rate / (1_000_000_000 / BURST_TIME.as_nanos() as u64)
    }

    fn capacity(rate: u64, mss: u32, burst: u64) -> u64 {
        (burst * u64::from(mss))
            .min(Self::time_cap(rate))
            .max(u64::from(mss))
    }

    /// Tokens in the bucket as of the last `check`.
    pub fn tokens(&self) -> u64 {
        self.tokens
    }

    /// `None` if `bytes` may leave now; otherwise when enough tokens will have accumulated. The
    /// bucket holds `burst` segments (TSO raises it from [`BURST_SEGMENTS`]), never more than 2 ms
    /// of traffic.
    #[inline]
    pub fn check(
        &mut self,
        now: Instant,
        bytes: u32,
        rate: u64,
        mss: u32,
        burst: u64,
    ) -> Option<Instant> {
        let capacity = Self::capacity(rate, mss, burst);
        // A fresh or idle bucket starts full; a shrunk window never holds more than its capacity.
        self.tokens = self.tokens.min(capacity);
        if now > self.last {
            let elapsed = super::elapsed_ns(self.last, now);
            let added = u128::from(elapsed) * u128::from(rate) / 1_000_000_000;
            if added > 0 {
                self.tokens = (self.tokens + added.min(u128::from(capacity)) as u64).min(capacity);
                self.last = now;
            }
        }
        let need = u64::from(bytes);
        if self.tokens >= need {
            return None;
        }
        // The deficit fits u32. Round up so the promised refill covers the segment.
        let wait = ((need - self.tokens) * 1_000_000_000).div_ceil(rate);
        Some(now.checked_add(Duration::from_nanos(wait)).unwrap_or(now))
    }

    pub fn sent(&mut self, bytes: u32) {
        self.tokens = self.tokens.saturating_sub(u64::from(bytes));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MSS: u32 = 1000;

    #[test]
    fn burst_is_ten_segments_unless_two_milliseconds_hold_fewer() {
        let t = Instant::now();
        // 100 MB/s: 2 ms = 200 kB, so the 10-segment target applies.
        let mut p = Pacer::new(t);
        let mut sent = 0;
        while p.check(t, MSS, 100_000_000, MSS, BURST_SEGMENTS).is_none() {
            p.sent(MSS);
            sent += 1;
            assert!(sent < 100);
        }
        assert_eq!(sent, 10);
        // 2.5 MB/s: 2 ms = 5 kB, the time cap wins.
        let mut p = Pacer::new(t);
        let mut sent = 0;
        while p.check(t, MSS, 2_500_000, MSS, BURST_SEGMENTS).is_none() {
            p.sent(MSS);
            sent += 1;
        }
        assert_eq!(sent, 5);
        // A very slow rate still admits one segment per full bucket.
        let mut p = Pacer::new(t);
        assert!(p.check(t, MSS, 1000, MSS, BURST_SEGMENTS).is_none());
        p.sent(MSS);
        assert!(p.check(t, MSS, 1000, MSS, BURST_SEGMENTS).is_some());
    }

    #[test]
    fn deadline_is_when_the_deficit_has_been_refilled_and_it_then_passes() {
        let t = Instant::now();
        let mut p = Pacer::new(t);
        let rate = 1_000_000;
        while p.check(t, MSS, rate, MSS, BURST_SEGMENTS).is_none() {
            p.sent(MSS);
        }
        let at = p.check(t, MSS, rate, MSS, BURST_SEGMENTS).unwrap();
        assert!(at > t);
        assert!(
            p.check(at, MSS, rate, MSS, BURST_SEGMENTS).is_none(),
            "the promised deadline is sufficient"
        );
        p.sent(MSS);
        let next = p.check(at, MSS, rate, MSS, BURST_SEGMENTS).unwrap();
        assert_eq!(
            next.duration_since(at),
            Duration::from_millis(1),
            "1000 B at 1 MB/s"
        );
    }

    #[test]
    fn idle_time_refills_only_one_burst() {
        let t = Instant::now();
        let mut p = Pacer::new(t);
        while p.check(t, MSS, 100_000_000, MSS, BURST_SEGMENTS).is_none() {
            p.sent(MSS);
        }
        let later = t + Duration::from_secs(60);
        let mut n = 0;
        while p
            .check(later, MSS, 100_000_000, MSS, BURST_SEGMENTS)
            .is_none()
        {
            p.sent(MSS);
            n += 1;
        }
        assert_eq!(n, 10);
    }
}
