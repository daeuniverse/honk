use std::time::Duration;

use super::{QuicConnStats, QuicConnection};

use super::{AdaptiveFlowProfile, AdaptiveFlowProfiles};

const FLOW_CONTROL_MIN_RTT: Duration = Duration::from_millis(80);
const FLOW_CONTROL_COOLDOWN: Duration = Duration::from_secs(5 * 60);
const FLOW_CONTROL_MIN_WINDOW: u64 = 8 << 20;
pub(super) const FLOW_CONTROL_MAX_WINDOW: u64 = 32 << 20;
const FLOW_CONTROL_PROMOTION_SAMPLES: u8 = 3;

impl AdaptiveFlowProfiles {
    pub(super) fn lock(&self) -> parking_lot::MutexGuard<'_, [AdaptiveFlowProfile; 2]> {
        self.0.lock()
    }
}

#[derive(Debug)]
pub(super) struct AdaptiveFlowSampler {
    last_sample_ms: u64,
    last_received_bytes: u64,
    last_stream_data_blocked: u64,
    last_data_blocked: u64,
    receive_rate_ewma: u64,
    connection_receive_high_samples: u8,
}

impl AdaptiveFlowSampler {
    pub(super) fn new(stats: &QuicConnStats, now: u64) -> Self {
        Self {
            last_sample_ms: now,
            last_received_bytes: stats.rx_bytes,
            last_stream_data_blocked: stats.stream_blocked,
            last_data_blocked: stats.data_blocked,
            receive_rate_ewma: 0,
            connection_receive_high_samples: 0,
        }
    }

    pub(super) fn observe(
        &mut self,
        profile: &mut AdaptiveFlowProfile,
        stats: &QuicConnStats,
        now: u64,
    ) {
        let elapsed_ms = now.saturating_sub(self.last_sample_ms);
        if elapsed_ms == 0 {
            return;
        }
        let received = stats.rx_bytes.saturating_sub(self.last_received_bytes);
        let stream_data_blocked = stats
            .stream_blocked
            .saturating_sub(self.last_stream_data_blocked);
        let data_blocked = stats.data_blocked.saturating_sub(self.last_data_blocked);
        self.last_sample_ms = now;
        self.last_received_bytes = stats.rx_bytes;
        self.last_stream_data_blocked = stats.stream_blocked;
        self.last_data_blocked = stats.data_blocked;
        self.receive_rate_ewma = flow_rate_ewma(
            self.receive_rate_ewma,
            bytes_per_second(received, elapsed_ms),
        );
        let receive_bdp = flow_bdp_bytes(self.receive_rate_ewma, stats.rtt);
        let receive_credit_pressured =
            flow_credit_pressured(stats.receive_available, stats.receive_window);
        let receive_near = stats.rtt >= FLOW_CONTROL_MIN_RTT
            && flow_nears_window(receive_bdp, stats.receive_window, receive_credit_pressured);
        // DATA_BLOCKED is direct peer evidence that our advertised window is
        // the constraint: it fires below the RTT gate and independent of the
        // goodput estimate, which is understated exactly while the window
        // throttles the flow. Blocked growth doubles the current window
        // because 2xBDP derived from that throttled rate would be a no-op.
        let receive_blocked = data_blocked != 0;
        update_flow_window(
            &mut self.connection_receive_high_samples,
            &mut profile.connection_receive_floor,
            &mut profile.last_connection_receive_adjust_ms,
            (received != 0 && receive_near) || receive_blocked,
            received == 0 && receive_near && receive_credit_pressured,
            receive_bdp,
            if receive_blocked {
                stats.receive_window.saturating_mul(2)
            } else {
                0
            },
            now,
        );
        update_stream_receive_window(
            &mut profile.stream_receive_floor,
            &mut profile.last_stream_receive_adjust_ms,
            stream_data_blocked != 0,
            stats.stream_window,
            now,
        );
    }
}

fn bytes_per_second(bytes: u64, elapsed_ms: u64) -> u64 {
    (u128::from(bytes) * 1_000 / u128::from(elapsed_ms.max(1))).min(u128::from(u64::MAX)) as u64
}

fn flow_rate_ewma(previous: u64, sample: u64) -> u64 {
    if previous == 0 {
        sample
    } else {
        ((u128::from(previous) * 9 + u128::from(sample)) / 10).min(u128::from(u64::MAX)) as u64
    }
}

fn flow_bdp_bytes(rate: u64, rtt: Duration) -> u64 {
    (u128::from(rate) * rtt.as_nanos() / 1_000_000_000).min(u128::from(u64::MAX)) as u64
}

fn flow_credit_pressured(available: u64, window: u64) -> bool {
    window != 0 && u128::from(available) * 4 <= u128::from(window)
}

pub(super) fn flow_nears_window(bdp: u64, window: u64, credit_pressured: bool) -> bool {
    window != 0
        && (u128::from(bdp) * 4 >= u128::from(window) * 3
            || (credit_pressured && u128::from(bdp) * 2 >= u128::from(window)))
}

pub(super) fn adaptive_window(bdp: u64) -> u64 {
    bdp.saturating_mul(2)
        .clamp(FLOW_CONTROL_MIN_WINDOW, FLOW_CONTROL_MAX_WINDOW)
        .next_multiple_of(1 << 20)
        .min(FLOW_CONTROL_MAX_WINDOW)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn update_flow_window(
    high_samples: &mut u8,
    floor: &mut u64,
    last_adjust_ms: &mut Option<u64>,
    high: bool,
    preserve: bool,
    bdp: u64,
    min_target: u64,
    now: u64,
) {
    if high {
        *high_samples = high_samples
            .saturating_add(1)
            .min(FLOW_CONTROL_PROMOTION_SAMPLES);
    } else if !preserve {
        *high_samples = 0;
    }
    if *high_samples < FLOW_CONTROL_PROMOTION_SAMPLES
        || last_adjust_ms
            .is_some_and(|last| now.saturating_sub(last) < FLOW_CONTROL_COOLDOWN.as_millis() as u64)
    {
        return;
    }
    let target = adaptive_window(bdp)
        .max(min_target)
        .min(FLOW_CONTROL_MAX_WINDOW);
    if target > *floor {
        *floor = target;
        *last_adjust_ms = Some(now);
    }
    *high_samples = 0;
}

fn update_stream_receive_window(
    floor: &mut u64,
    last_adjust_ms: &mut Option<u64>,
    blocked: bool,
    current_window: u64,
    now: u64,
) {
    if !blocked
        || last_adjust_ms
            .is_some_and(|last| now.saturating_sub(last) < FLOW_CONTROL_COOLDOWN.as_millis() as u64)
    {
        return;
    }
    let target = current_window
        .saturating_mul(2)
        .clamp(FLOW_CONTROL_MIN_WINDOW, FLOW_CONTROL_MAX_WINDOW);
    if target > *floor {
        *floor = target;
        *last_adjust_ms = Some(now);
    }
}

pub(super) fn apply_flow_control_profile(
    conn: &QuicConnection,
    stats: &QuicConnStats,
    profile: &AdaptiveFlowProfile,
) {
    if profile.stream_receive_floor > stats.stream_window
        || profile.connection_receive_floor > stats.receive_window
    {
        conn.ensure_recv_window_lower_bound(
            profile.connection_receive_floor,
            profile.stream_receive_floor,
        );
    }
}

pub(super) fn seed_flow_control_profile(profile: &mut AdaptiveFlowProfile, stats: &QuicConnStats) {
    profile.connection_receive_floor = profile.connection_receive_floor.max(stats.receive_window);
    profile.stream_receive_floor = profile.stream_receive_floor.max(stats.stream_window);
}
