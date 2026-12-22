//! Byte-based delivery sampling (draft-ietf-ccwg-bbr-07 §4.1.2). The send scoreboard owns
//! the per-transmission snapshots; an ACK needs just the newest one, even across SACK blocks.

use std::time::Duration;

use super::sent::{APP_LIMITED, Acked, Descriptor, EVER_RETRANS};

#[derive(Default)]
#[cfg_attr(test, derive(Debug, Clone, Copy, PartialEq, Eq))]
pub(super) struct Delivery {
    pub(super) delivered: u64,
    delivered_ts: u64,
    first_tx_ts: u64,
    app_limited_until: u64,
}

#[derive(Default, Debug)]
pub struct RateSample {
    /// Interval totals, not the increments on this ACK.
    pub delivered: u64,
    pub prior_delivered: u64,
    pub lost: u32,
    /// Nanoseconds, like the timestamps in the send scoreboard.
    pub send_elapsed: u64,
    pub ack_elapsed: u64,
    pub interval: u64,
    pub prior_in_flight: u32,
    pub tx_in_flight: u32,
    pub newly_lost: u32,
    pub acked_sacked: u32,
    pub rtt: Option<Duration>,
    pub is_app_limited: bool,
    pub retransmitted: bool,
    /// Minimum RTT after processing this ACK, not the earlier value used by RACK.
    pub min_rtt: Duration,
}

impl Delivery {
    pub fn is_app_limited(&self) -> bool {
        self.app_limited_until != 0
    }

    pub fn app_limited(&mut self, flight: u32) {
        self.app_limited_until = self.delivered.saturating_add(u64::from(flight)).max(1);
    }

    /// Common prefix of a send or retransmission run. Each segment adds its own bytes to pipe.
    pub fn stamp(&mut self, now: u64, pipe: u32, lost: u32) -> Descriptor {
        if pipe == 0 {
            self.first_tx_ts = now;
            self.delivered_ts = now;
        }
        Descriptor {
            end_seq: 0,
            flags: if self.is_app_limited() {
                APP_LIMITED
            } else {
                0
            },
            xmit_ts: now,
            delivered: self.delivered,
            first_tx_ts: self.first_tx_ts,
            delivered_ts: self.delivered_ts,
            tx_in_flight: pipe,
            lost,
        }
    }

    #[inline]
    pub fn sample(
        &mut self,
        info: &Acked,
        prior_in_flight: u32,
        lost_before: u32,
        total_lost: u32,
        rtt: Option<Duration>,
        min_rtt: Duration,
    ) -> RateSample {
        let mut rs = RateSample {
            prior_in_flight,
            newly_lost: total_lost.wrapping_sub(lost_before),
            acked_sacked: info.delivered,
            rtt,
            min_rtt,
            ..RateSample::default()
        };
        let Some(src) = &info.sample else { return rs };
        self.delivered = self.delivered.saturating_add(u64::from(rs.acked_sacked));
        self.delivered_ts = info.now;
        self.first_tx_ts = src.xmit_ts;
        if self.delivered > self.app_limited_until {
            self.app_limited_until = 0;
        }
        rs.prior_delivered = src.delivered;
        rs.delivered = self.delivered.saturating_sub(rs.prior_delivered);
        rs.lost = total_lost.wrapping_sub(src.lost);
        rs.tx_in_flight = src.tx_in_flight;
        rs.is_app_limited = src.flags & APP_LIMITED != 0;
        rs.retransmitted = src.flags & EVER_RETRANS != 0;
        rs.send_elapsed = src.xmit_ts.saturating_sub(src.first_tx_ts);
        rs.ack_elapsed = info.now.saturating_sub(src.delivered_ts);
        rs.interval = rs.send_elapsed.max(rs.ack_elapsed);
        rs
    }
}

impl RateSample {
    /// Bytes per second. A compressed or empty ACK gives no rate, not a zero-rate sample.
    pub fn delivery_rate(&self) -> Option<u64> {
        self.rate_with_floor(self.min_rtt.as_nanos())
    }

    pub(super) fn rate_with_floor(&self, floor_ns: u128) -> Option<u64> {
        if self.delivered == 0 || self.interval == 0 || u128::from(self.interval) < floor_ns {
            return None;
        }
        if let Some(bytes_ns) = self.delivered.checked_mul(1_000_000_000) {
            return Some(bytes_ns / self.interval);
        }
        let rate = u128::from(self.delivered) * 1_000_000_000 / u128::from(self.interval);
        Some(rate.min(u128::from(u64::MAX)) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp::{elapsed_ns, sent::Sent};
    use std::time::Instant;

    const MS: u64 = 1_000_000;
    const RTT: Duration = Duration::from_millis(10);

    fn send(d: &mut Delivery, s: &mut Sent, ms: u64) {
        let pipe = s.pipe();
        s.push(Descriptor {
            end_seq: s.start.wrapping_add(s.outstanding + 1000),
            tx_in_flight: pipe + 1000,
            ..d.stamp(ms * MS, pipe, s.total_lost)
        });
    }

    fn ack(d: &mut Delivery, s: &mut Sent, end: u32, ms: u64) -> RateSample {
        let mut a = Acked::new(ms * MS, RTT);
        let pipe = s.pipe();
        s.ack(end, &mut a);
        d.sample(&a, pipe, s.total_lost, s.total_lost, a.rtt(), RTT)
    }

    #[test]
    fn resegmenting_oversized_data_does_not_charge_loss_to_a_surviving_sample() {
        let (mut d, mut s) = (Delivery::default(), Sent::new(0));
        send(&mut d, &mut s, 0);
        s.push(Descriptor {
            end_seq: 1200,
            tx_in_flight: 1200,
            ..d.stamp(MS, 1000, s.total_lost)
        });
        let before = s.total_lost;
        s.pmtu_changed(500);
        let mut info = Acked::new(12 * MS, RTT);
        let pipe = s.pipe();
        s.sack(1000, 1200, 1200, &mut info);
        let rs = d.sample(&info, pipe, before, s.total_lost, None, RTT);
        assert_eq!(
            (s.lost, rs.acked_sacked, rs.lost, rs.newly_lost),
            (1000, 200, 0, 0)
        );
    }

    #[test]
    fn steady_stream_uses_the_longer_clock_and_excludes_idle_time() {
        let (mut d, mut s) = (Delivery::default(), Sent::new(0));
        send(&mut d, &mut s, 0);
        send(&mut d, &mut s, 5);
        let first = ack(&mut d, &mut s, 1000, 10);
        assert_eq!(first.rtt, Some(RTT));
        assert_eq!(first.delivery_rate(), Some(100_000));
        send(&mut d, &mut s, 20);
        let rs = ack(&mut d, &mut s, 3000, 21);
        assert_eq!(
            (rs.prior_delivered, rs.delivered, rs.acked_sacked),
            (1000, 2000, 2000)
        );
        assert_eq!((rs.send_elapsed, rs.ack_elapsed), (20 * MS, 11 * MS));
        assert_eq!(rs.delivery_rate(), Some(100_000));
        assert!(!rs.is_app_limited);

        d.app_limited(1000);
        send(&mut d, &mut s, 50_000);
        let rs = ack(&mut d, &mut s, 4000, 50_010);
        assert_eq!((rs.interval, rs.delivery_rate()), (10 * MS, Some(100_000)));
        assert!(rs.is_app_limited);
        send(&mut d, &mut s, 50_011);
        assert!(ack(&mut d, &mut s, 5000, 50_021).is_app_limited);
        send(&mut d, &mut s, 50_022);
        let compressed = ack(&mut d, &mut s, 5500, 50_023);
        assert_eq!((compressed.rtt, compressed.interval), (None, MS));
        assert!(!compressed.is_app_limited);
        assert_eq!(compressed.delivery_rate(), None);
    }

    #[test]
    fn sack_loss_and_retransmission_have_distinct_byte_clocks() {
        let (mut d, mut s) = (Delivery::default(), Sent::new(0));
        s.total_lost = u32::MAX - 500;
        for _ in 0..4 {
            send(&mut d, &mut s, 0);
        }
        let mut a = Acked::new(10 * MS, RTT);
        let prior = s.pipe();
        s.sack(2000, 4000, 4000, &mut a);
        s.sack(2000, 4000, 4000, &mut a);
        let before = s.total_lost;
        s.mark_first_lost(|_| {});
        s.mark_first_lost(|_| {});
        let rs = d.sample(&a, prior, before, s.total_lost, a.rtt(), RTT);
        assert_eq!((rs.tx_in_flight, rs.prior_in_flight), (4000, 4000));
        assert_eq!((rs.delivered, rs.acked_sacked, rs.rtt), (2000, 2000, None));
        assert_eq!((rs.lost, rs.newly_lost), (1000, 1000));

        let mut retrans = d.stamp(11 * MS, s.pipe(), s.total_lost);
        s.retransmitted(0, &mut retrans);
        s.mark_retransmission_lost(0, |_| {});
        let rs = ack(&mut d, &mut s, 4000, 21);
        // Segment 1 arrived out of order. The later send was the retransmission of 0.
        assert!(rs.retransmitted);
        assert_eq!((rs.tx_in_flight, rs.prior_in_flight), (2000, 1000));
        assert_eq!((rs.lost, rs.newly_lost), (1000, 0));
        assert_eq!(
            (rs.prior_delivered, rs.delivered, rs.acked_sacked),
            (2000, 2000, 2000)
        );
        assert_eq!(
            rs.rtt,
            Some(Duration::from_millis(21)),
            "only the original is Karn-safe"
        );
        let dup = ack(&mut d, &mut s, 4000, 22);
        assert_eq!((dup.acked_sacked, dup.delivery_rate()), (0, None));
    }

    #[test]
    fn partial_ack_and_timeout_account_each_transmission_once() {
        let (mut d, mut s) = (Delivery::default(), Sent::new(0));
        send(&mut d, &mut s, 1);
        let rs = ack(&mut d, &mut s, 200, 11);
        assert_eq!((rs.delivery_rate(), rs.rtt), (Some(20_000), None));
        s.mark_all_lost(|_| {});
        s.mark_all_lost(|_| {});
        assert_eq!(s.total_lost, 800);
        s.retransmitted(0, &mut d.stamp(100 * MS, 0, s.total_lost));
        s.mark_all_lost(|_| {});
        assert_eq!(s.total_lost, 1600);
        let rs = ack(&mut d, &mut s, 1000, 110);
        assert_eq!(
            (rs.rtt, rs.delivered, rs.acked_sacked, rs.lost),
            (None, 800, 800, 800)
        );
        assert_eq!(rs.delivery_rate(), Some(80_000));
    }

    #[test]
    fn clock_edges_do_not_wrap_or_create_a_rate() {
        let epoch = Instant::now();
        assert_eq!(elapsed_ns(epoch + RTT, epoch), 0);
        if let Some(late) = epoch.checked_add(Duration::from_secs(20_000_000_000)) {
            assert_eq!(elapsed_ns(epoch, late), u64::MAX);
        }
        let empty = RateSample {
            interval: MS,
            ..Default::default()
        };
        assert_eq!(empty.delivery_rate(), None);
        let huge = RateSample {
            delivered: u64::MAX,
            interval: 1,
            ..Default::default()
        };
        assert_eq!(huge.delivery_rate(), Some(u64::MAX));
        let mut a = Acked::new(1, Duration::ZERO);
        a.sample = Some(Descriptor {
            xmit_ts: 2,
            delivered_ts: 3,
            first_tx_ts: 4,
            ..Descriptor::default()
        });
        a.delivered = 1;
        let rs = Delivery::default().sample(&a, 1, 0, 0, None, Duration::ZERO);
        assert_eq!((rs.interval, rs.delivery_rate()), (0, None));
    }
}
