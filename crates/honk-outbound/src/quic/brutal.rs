use std::any::Any;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::{RttEstimator, SpaceId};

const SAMPLE_SECONDS: usize = 5;
const MIN_SAMPLES: u64 = 50;
const PACKET_WORDS: usize = 512;

#[derive(Clone, Copy, Default)]
struct PacketWord {
    tag: u64,
    bits: u64,
    expires_at: u64,
}

#[derive(Clone, Copy, Default)]
struct Outcomes {
    acked: u64,
    lost: u64,
}

#[derive(Clone)]
struct Delivery {
    epoch: Instant,
    second: u64,
    buckets: [Outcomes; SAMPLE_SECONDS],
    sent: Option<Box<[PacketWord]>>,
}

impl Delivery {
    fn new(now: Instant) -> Self {
        Self {
            epoch: now,
            second: 0,
            buckets: Default::default(),
            sent: None,
        }
    }

    fn advance(&mut self, now: Instant) -> bool {
        let second = now.saturating_duration_since(self.epoch).as_secs();
        if second <= self.second {
            return false;
        }
        if second - self.second >= SAMPLE_SECONDS as u64 {
            self.buckets.fill(Outcomes::default());
        } else {
            for second in self.second + 1..=second {
                self.buckets[second as usize % SAMPLE_SECONDS] = Outcomes::default();
            }
        }
        self.second = second;
        true
    }

    fn sent(&mut self, pn: u64, rtt: Duration) {
        let words = self
            .sent
            .get_or_insert_with(|| vec![PacketWord::default(); PACKET_WORDS].into_boxed_slice());
        let tag = pn / u64::BITS as u64;
        let word = &mut words[tag as usize % PACKET_WORDS];
        if word.tag != tag || word.bits == 0 {
            if word.bits != 0 && self.second < word.expires_at {
                return;
            }
            *word = PacketWord {
                tag,
                bits: 0,
                expires_at: self.second.saturating_add(
                    rtt.as_secs()
                        .saturating_mul(4)
                        .max(SAMPLE_SECONDS as u64)
                        .saturating_add(1),
                ),
            };
        }
        word.bits |= 1 << (pn % u64::BITS as u64);
    }

    fn record(&mut self, now: Instant, pn: u64, acked: bool) {
        let Some(words) = &mut self.sent else { return };
        let tag = pn / u64::BITS as u64;
        let word = &mut words[tag as usize % PACKET_WORDS];
        let bit = 1 << (pn % u64::BITS as u64);
        if word.tag != tag || word.bits & bit == 0 {
            return;
        }
        word.bits &= !bit;
        self.advance(now);
        let counts = &mut self.buckets[self.second as usize % SAMPLE_SECONDS];
        if acked {
            counts.acked += 1;
        } else {
            counts.lost += 1;
        }
    }

    fn pacing_rate(&self, base: u64) -> u64 {
        let (acked, total) = self.buckets.iter().fold((0, 0), |(acked, total), slot| {
            (acked + slot.acked, total + slot.acked + slot.lost)
        });
        if total < MIN_SAMPLES || acked == total {
            return base;
        }
        let base = u128::from(base);
        let total = u128::from(total);
        let acked = u128::from(acked);
        (base * 5 * total / (5 * acked).max(4 * total)).min(u128::from(u64::MAX)) as u64
    }
}

/// Hysteria2 Brutal sender, paced at the configured rate divided by the recent ACK ratio.
#[derive(Debug)]
pub struct BrutalConfig {
    bytes_per_second: u64,
}

impl BrutalConfig {
    /// Build a factory for a target rate in bits per second (1 Mbps = 1e6 bps).
    pub fn from_bps(bps: u64) -> Self {
        Self {
            bytes_per_second: bps / 8,
        }
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Brutal::new(
            now,
            current_mtu,
            Rate::Fixed(self.bytes_per_second),
        ))
    }
}

#[derive(Clone)]
enum Rate {
    Fixed(u64),
    Negotiated(Arc<OnceLock<u64>>),
}

#[derive(Clone)]
pub(crate) struct Brutal {
    rate: Rate,
    adjusted_rate: Option<u64>,
    rtt: Duration,
    mtu: u16,
    delivery: Delivery,
}

impl Brutal {
    fn new(now: Instant, mtu: u16, rate: Rate) -> Self {
        Self {
            rate,
            adjusted_rate: None,
            rtt: Duration::from_millis(333),
            mtu,
            delivery: Delivery::new(now),
        }
    }

    pub(crate) fn negotiated(now: Instant, mtu: u16, rate: Arc<OnceLock<u64>>) -> Self {
        Self::new(now, mtu, Rate::Negotiated(rate))
    }

    pub(crate) fn set_rtt(&mut self, rtt: &RttEstimator) {
        self.rtt = rtt.get();
    }

    fn base_rate(&self) -> u64 {
        match &self.rate {
            Rate::Fixed(rate) => *rate,
            Rate::Negotiated(rate) => rate.get().copied().unwrap_or(0),
        }
    }

    fn refresh_rate(&mut self) {
        self.adjusted_rate = Some(self.delivery.pacing_rate(self.base_rate()));
    }

    fn pacing_rate(&self) -> u64 {
        self.adjusted_rate.unwrap_or_else(|| self.base_rate())
    }

    fn window_at(&self, rate: u64) -> u64 {
        let bdp = u128::from(rate)
            .saturating_mul(self.rtt.as_micros())
            .saturating_mul(2)
            / 1_000_000;
        (bdp.min(u128::from(u64::MAX)) as u64).max(self.initial_window())
    }
}

impl Controller for Brutal {
    fn on_ack(&mut self, _: Instant, _: Instant, _: u64, _: bool, rtt: &RttEstimator) {
        self.set_rtt(rtt);
    }

    fn on_packet_sent(&mut self, now: Instant, bytes: u16, pn: u64, space: SpaceId) {
        if space == SpaceId::Data {
            if self.delivery.advance(now) {
                self.refresh_rate();
            }
            if bytes <= self.mtu {
                self.delivery.sent(pn, self.rtt);
            }
        }
    }

    fn on_packet_acked(
        &mut self,
        now: Instant,
        _: Instant,
        _: u16,
        pn: u64,
        space: SpaceId,
        _: bool,
        _: &RttEstimator,
    ) {
        if space == SpaceId::Data {
            self.delivery.record(now, pn, true);
        }
    }

    fn on_end_acks(&mut self, now: Instant, _: u64, _: bool, _: Option<u64>) {
        self.delivery.advance(now);
        self.refresh_rate();
    }

    fn on_packet_lost(&mut self, now: Instant, _: u16, pn: u64, space: SpaceId) {
        if space == SpaceId::Data {
            self.delivery.record(now, pn, false);
        }
    }

    fn on_congestion_event(&mut self, now: Instant, _: Instant, _: bool, lost_bytes: u64) {
        if lost_bytes != 0 {
            self.delivery.advance(now);
            self.refresh_rate();
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
    }

    fn window(&self) -> u64 {
        self.window_at(self.pacing_rate())
    }

    fn metrics(&self) -> ControllerMetrics {
        let rate = self.pacing_rate();
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window_at(rate);
        metrics.pacing_rate = Some(rate.saturating_mul(8));
        metrics.pacer_rate = Some(rate);
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        10 * u64::from(self.mtu)
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
#[path = "brutal_tests.rs"]
mod tests;
