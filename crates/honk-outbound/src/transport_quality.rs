//! Advisory pressure on one node-to-proxy carrier, never business-flow outcomes.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;

pub(crate) mod tcp;

#[cfg(any(target_os = "linux", target_os = "android", feature = "rprx"))]
pub use tcp::PressureMailbox;
pub use tcp::RawObserver;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PressureReason {
    Rtt,
    Loss,
    Both,
}

#[derive(Clone, Copy, Debug)]
pub struct TransportPressure {
    pub observed_at: Instant,
    pub reason: PressureReason,
}

#[derive(Debug, Default)]
pub struct TransportQuality {
    enabled: AtomicBool,
    pending: AtomicBool,
    pressure: Mutex<[Option<TransportPressure>; 2]>,
    wake: Mutex<Option<Arc<tokio::sync::Notify>>>,
}

tokio::task_local! {
    static CURRENT_QUALITY: Arc<TransportQuality>;
}

impl TransportQuality {
    /// Enable collection only when a Score authority binds this runtime.
    pub fn enable(&self) {
        self.enabled.store(true, Ordering::Relaxed);
    }

    pub fn bind_wake(&self, wake: Arc<tokio::sync::Notify>) {
        *self.wake.lock() = Some(Arc::clone(&wake));
        if self.pending.load(Ordering::Acquire) {
            wake.notify_one();
        }
    }

    pub fn has_pending(&self) -> bool {
        self.pending.load(Ordering::Acquire)
    }

    pub fn take_pending(&self) -> bool {
        self.pending.swap(false, Ordering::AcqRel)
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn snapshot(&self) -> [Option<TransportPressure>; 2] {
        *self.pressure.lock()
    }

    /// Bind physical construction, not a logical stream's later I/O polls.
    /// Spawned factories must enter this scope using their captured runtime.
    /// Keep the task-local future direct: carrier setup already nests this scope.
    pub fn scope<F: Future>(self: Arc<Self>, future: F) -> impl Future<Output = F::Output> {
        CURRENT_QUALITY.scope(self, future)
    }

    pub(crate) fn current() -> Option<Arc<Self>> {
        CURRENT_QUALITY.try_with(Arc::clone).ok()
    }

    pub fn report(&self, ipv6: bool, reason: PressureReason, now: Instant) {
        if !self.is_enabled() {
            return;
        }
        {
            let mut slots = self.pressure.lock();
            let slot = &mut slots[usize::from(ipv6)];
            if slot.is_some_and(|previous| {
                now.saturating_duration_since(previous.observed_at) < Duration::from_secs(30)
            }) {
                return;
            }
            *slot = Some(TransportPressure {
                observed_at: now,
                reason,
            });
            self.pending.store(true, Ordering::Release);
        }
        if let Some(wake) = self.wake.lock().as_ref().cloned() {
            wake.notify_one();
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct CarrierSample {
    pub at: Instant,
    pub rtt: Option<Duration>,
    pub snd_mss: Option<u32>,
    pub advmss: Option<u32>,
    pub acknowledged: Option<u64>,
    pub transmitted: Option<u64>,
    pub lost: Option<u64>,
    pub lost_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
    pub rx_bytes: Option<u64>,
    pub tx_datagrams: Option<u64>,
    pub rx_datagrams: Option<u64>,
}

#[derive(Debug, Default)]
struct Episode {
    suspect: u8,
    normal: u8,
    latched: bool,
}

impl Episode {
    fn observe(&mut self, pressure: Option<bool>) -> bool {
        match pressure {
            None => {
                self.suspect = 0;
                self.normal = 0;
            }
            Some(false) => {
                self.suspect = 0;
                self.normal = (self.normal + 1).min(2);
                if self.normal == 2 {
                    self.latched = false;
                }
            }
            Some(true) => {
                self.normal = 0;
                self.suspect = (self.suspect + 1).min(3);
                if self.suspect == 3 && !self.latched {
                    self.latched = true;
                    return true;
                }
            }
        }
        false
    }
}

const LOSS_WINDOW: Duration = Duration::from_secs(30);
const BASELINE_TTL: Duration = Duration::from_secs(120);

#[derive(Debug, Default)]
struct LossWindow {
    start: Option<Instant>,
    tx_bytes: u64,
    tx_datagrams: u64,
    sent: u64,
    lost: u64,
    lost_bytes: u64,
}

#[derive(Debug)]
pub(crate) struct CarrierSampler {
    quality: Arc<TransportQuality>,
    ipv6: bool,
    previous: Option<CarrierSample>,
    last_active: Option<Instant>,
    baseline: Duration,
    trained: u8,
    rtt: Episode,
    loss: Episode,
    window: LossWindow,
    mss: Episode,
}

impl CarrierSampler {
    pub(crate) fn new(quality: Arc<TransportQuality>, ipv6: bool) -> Self {
        Self {
            quality,
            ipv6,
            previous: None,
            last_active: None,
            baseline: Duration::ZERO,
            trained: 0,
            rtt: Episode::default(),
            loss: Episode::default(),
            window: LossWindow::default(),
            mss: Episode::default(),
        }
    }

    pub(crate) fn reset(&mut self) {
        self.previous = None;
        self.last_active = None;
        self.baseline = Duration::ZERO;
        self.trained = 0;
        self.rtt = Episode::default();
        self.loss = Episode::default();
        self.window = LossWindow::default();
        self.mss = Episode::default();
    }

    fn interrupt(&mut self) {
        self.rtt.observe(None);
        self.loss.observe(None);
        self.window = LossWindow::default();
        self.mss.observe(None);
    }

    fn observe_loss(
        &mut self,
        previous: &CarrierSample,
        sample: &CarrierSample,
        tx: u64,
        datagrams: u64,
    ) -> bool {
        let (Some(sent), Some(lost), Some(lost_bytes)) = (
            delta(sample.transmitted, previous.transmitted),
            delta(sample.lost, previous.lost),
            delta(sample.lost_bytes, previous.lost_bytes),
        ) else {
            self.window = LossWindow::default();
            return self.loss.observe(None);
        };
        let w = &mut self.window;
        if w.start
            .is_some_and(|at| sample.at.saturating_duration_since(at) > LOSS_WINDOW)
        {
            *w = LossWindow::default();
            self.loss.observe(None);
        }
        // RX-only ACK traffic is not evidence about payload transmission.
        if tx == 0 && datagrams == 0 {
            if w.start.is_none() {
                self.loss.observe(None);
            }
            return false;
        }
        w.start.get_or_insert(previous.at);
        w.tx_bytes = w.tx_bytes.saturating_add(tx);
        w.tx_datagrams = w.tx_datagrams.saturating_add(datagrams);
        w.sent = w.sent.saturating_add(sent);
        w.lost = w.lost.saturating_add(lost);
        w.lost_bytes = w.lost_bytes.saturating_add(lost_bytes);
        if (w.tx_bytes < 4096 && w.tx_datagrams < 32) || w.sent < 32 {
            // An incomplete bucket must not break a streak of qualified buckets.
            return false;
        }
        let pressure =
            w.lost >= 3 && w.lost_bytes > 0 && u128::from(w.lost) * 100 >= u128::from(w.sent) * 5;
        *w = LossWindow::default();
        self.loss.observe(Some(pressure))
    }

    pub(crate) fn observe(&mut self, sample: CarrierSample) {
        if let Some(reason) = self.detect(sample) {
            self.quality.report(self.ipv6, reason, sample.at);
        }
    }

    fn detect(&mut self, sample: CarrierSample) -> Option<PressureReason> {
        if !self.quality.is_enabled() {
            self.reset();
            return None;
        }
        let Some(previous) = self.previous else {
            self.previous = Some(sample);
            return None;
        };
        let elapsed = sample.at.saturating_duration_since(previous.at);
        if elapsed < Duration::from_secs(1) {
            return None;
        }
        let counters = [
            (sample.acknowledged, previous.acknowledged),
            (sample.transmitted, previous.transmitted),
            (sample.lost, previous.lost),
            (sample.lost_bytes, previous.lost_bytes),
            (sample.tx_bytes, previous.tx_bytes),
            (sample.rx_bytes, previous.rx_bytes),
            (sample.tx_datagrams, previous.tx_datagrams),
            (sample.rx_datagrams, previous.rx_datagrams),
        ];
        if elapsed > BASELINE_TTL
            || self
                .last_active
                .is_some_and(|at| sample.at.saturating_duration_since(at) > BASELINE_TTL)
            || counters
                .iter()
                .any(|(new, old)| new.zip(*old).is_some_and(|(new, old)| new < old))
        {
            self.reset();
            self.previous = Some(sample);
            return None;
        }
        self.previous = Some(sample);
        if elapsed > Duration::from_secs(10) {
            self.interrupt();
            return None;
        }
        let tx = delta(sample.tx_bytes, previous.tx_bytes);
        let rx = delta(sample.rx_bytes, previous.rx_bytes);
        let tx_datagrams = delta(sample.tx_datagrams, previous.tx_datagrams);
        let rx_datagrams = delta(sample.rx_datagrams, previous.rx_datagrams);
        let enough = |tx: Option<u64>, rx: Option<u64>, minimum| {
            tx.is_some_and(|n| n >= minimum)
                || rx.is_some_and(|n| n >= minimum)
                || tx
                    .zip(rx)
                    .is_some_and(|(tx, rx)| tx.saturating_add(rx) >= minimum)
        };
        let active = enough(tx, rx, 4096) || enough(tx_datagrams, rx_datagrams, 32);
        let acknowledged = delta(sample.acknowledged, previous.acknowledged)
            .is_some_and(|acknowledged| acknowledged > 0);
        if !active || !acknowledged {
            self.interrupt();
            return None;
        }
        self.last_active = Some(sample.at);

        let rtt_pressure = sample.rtt.filter(|rtt| !rtt.is_zero()).and_then(|rtt| {
            if self.trained < 4 {
                self.baseline = self
                    .baseline
                    .saturating_mul(u32::from(self.trained))
                    .saturating_add(rtt)
                    / u32::from(self.trained + 1);
                self.trained += 1;
                return None;
            }
            let pressure = rtt >= self.baseline.saturating_add(self.baseline / 2)
                && rtt >= self.baseline.saturating_add(Duration::from_millis(20));
            if !pressure && !self.rtt.latched {
                self.baseline = self.baseline.saturating_mul(3).saturating_add(rtt) / 4;
            }
            Some(pressure)
        });
        // RFC 879's default 536-byte MSS alone is not a collapse.
        let mss_pressure = sample
            .snd_mss
            .zip(sample.advmss)
            .map(|(snd, adv)| snd > 0 && snd < 536 && adv >= 1024 && snd * 2 <= adv);
        let rtt = self.rtt.observe(rtt_pressure);
        let loss = self.observe_loss(
            &previous,
            &sample,
            tx.unwrap_or_default(),
            tx_datagrams.unwrap_or_default(),
        ) | self.mss.observe(mss_pressure);
        match (rtt, loss) {
            (true, true) => Some(PressureReason::Both),
            (true, false) => Some(PressureReason::Rtt),
            (false, true) => Some(PressureReason::Loss),
            (false, false) => None,
        }
    }
}

fn delta(new: Option<u64>, old: Option<u64>) -> Option<u64> {
    new.zip(old).and_then(|(new, old)| new.checked_sub(old))
}

#[cfg(test)]
mod tests;
