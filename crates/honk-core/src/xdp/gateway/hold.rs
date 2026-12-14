use honk_ebpf_common::xdp_gateway::GatewayKey;
use honk_netstack::MemoryBudget;
use honk_xsk::{GATEWAY_HOLD_ENTRIES, GatewayArbitration, GatewayMaps, HoldSweepOutcome};
use std::io;
use std::sync::Arc;
use std::time::Duration;

pub(crate) const HOLD_IDLE: Duration = Duration::from_secs(30);
pub(crate) const HOLD_REFRESH: Duration = Duration::from_secs(1);

const HOLD_CAPACITY: usize = GATEWAY_HOLD_ENTRIES as usize;
const NORMAL_ROW_LIMIT: usize = 2048;
const ELEVATED_ROW_LIMIT: usize = 8192;
const PRESSURE_ROW_LIMIT: usize = 16_384;
const ELEVATED_OCCUPANCY: usize = (HOLD_CAPACITY * 70).div_ceil(100);
const PRESSURE_EXIT_OCCUPANCY: usize = HOLD_CAPACITY * 75 / 100;
const PRESSURE_ENTER_OCCUPANCY: usize = (HOLD_CAPACITY * 85).div_ceil(100);
const PRESSURE_EXIT_QUIET_TICKS: u8 = 3;

const _: () = {
    assert!(HOLD_IDLE.as_nanos() == honk_ebpf_common::xdp_gateway::HOLD_IDLE_NS as u128);
    assert!(HOLD_REFRESH.as_nanos() == honk_ebpf_common::xdp_gateway::HOLD_REFRESH_NS as u128);
};

#[derive(Default)]
pub(crate) struct HoldCollector {
    live: Option<usize>,
    failures: u64,
    // None is normal operation; Some(n) counts consecutive quiet pressure ticks.
    quiet: Option<u8>,
    warned_failures: bool,
}

impl HoldCollector {
    /// Run outside receive callbacks, which already hold the endpoint scope mutex.
    pub(crate) fn sweep(
        &mut self,
        maps: &GatewayMaps,
        now_ns: u64,
        (lan_arbitration, host_arbitration): (
            Option<&GatewayArbitration>,
            Option<&GatewayArbitration>,
        ),
        insert_failed: Option<u64>,
        budget: &Arc<MemoryBudget>,
        retains: &mut dyn FnMut(&GatewayKey) -> bool,
    ) -> io::Result<usize> {
        let mut removed = self.turn(insert_failed, |limit| {
            maps.retire_if_unretained(
                now_ns,
                HOLD_IDLE,
                lan_arbitration,
                budget,
                limit,
                &mut *retains,
            )
        })?;
        if let Some(arbitration) = host_arbitration {
            removed += maps.retire_host_flows(now_ns, arbitration, budget, retains)?;
            maps.request_host_drain(arbitration, now_ns)?;
        }
        Ok(removed)
    }

    fn turn(
        &mut self,
        failures: Option<u64>,
        scan: impl FnOnce(usize) -> io::Result<HoldSweepOutcome>,
    ) -> io::Result<usize> {
        let delta = failures.map(|n| n.saturating_sub(std::mem::replace(&mut self.failures, n)));
        if delta.is_some_and(|n| n != 0) {
            self.live = None;
            self.quiet = Some(0);
        }
        let limit = if self.quiet.is_some() {
            PRESSURE_ROW_LIMIT
        } else if self.live >= Some(ELEVATED_OCCUPANCY) {
            ELEVATED_ROW_LIMIT
        } else {
            NORMAL_ROW_LIMIT
        };
        let outcome = scan(limit)?;
        if let Some(live) = outcome.live_entries {
            let previous = self.live.replace(live);
            if live >= PRESSURE_ENTER_OCCUPANCY {
                self.quiet = Some(0);
                crate::logging::warn_on_entry!(
                    previous < Some(PRESSURE_ENTER_OCCUPANCY),
                    live_entries = live,
                    capacity = HOLD_CAPACITY,
                    scanned = outcome.scanned,
                    "XDP gateway hold table reached pressure watermark"
                );
            }
        }
        if let Some(delta @ 1..) = delta {
            crate::logging::warn_on_entry!(!std::mem::replace(&mut self.warned_failures, true), delta, total = self.failures, live_entries = ?self.live, scanned = outcome.scanned, "XDP gateway hold insert failures increased");
        }
        if let Some(quiet) = &mut self.quiet {
            *quiet = if delta == Some(0) && self.live.is_some_and(|n| n < PRESSURE_EXIT_OCCUPANCY) {
                *quiet + 1
            } else {
                0
            };
            if *quiet == PRESSURE_EXIT_QUIET_TICKS {
                self.quiet = None;
                self.warned_failures = false;
                tracing::info!(live_entries = ?self.live, "XDP gateway hold collector exited pressure mode");
            }
        }
        Ok(outcome.removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hold_collector_escalates_and_requires_three_known_quiet_ticks() {
        let mut collector = HoldCollector::default();
        let mut tick = |failures, live: Option<usize>, expected| {
            collector
                .turn(failures, |limit| {
                    assert_eq!(limit, expected, "wrong hold sweep row limit");
                    Ok(HoldSweepOutcome {
                        scanned: 1,
                        removed: 0,
                        complete: live.is_some(),
                        live_entries: live,
                    })
                })
                .unwrap();
        };
        tick(Some(0), Some(45_875), 2048);
        tick(Some(0), Some(45_876), 2048);
        tick(Some(0), Some(55_705), 8192);
        tick(Some(0), Some(55_706), 8192);
        tick(Some(0), Some(49_152), 16_384);
        tick(Some(0), Some(100), 16_384);
        tick(Some(0), None, 16_384);
        tick(None, None, 16_384);
        tick(Some(1), None, 16_384);
        for _ in 0..3 {
            tick(Some(1), None, 16_384);
        }
        tick(Some(1), Some(100), 16_384);
        tick(Some(1), None, 16_384);
        tick(Some(1), None, 16_384);
        tick(Some(1), None, 2048);
        tick(Some(2), None, 16_384);
    }
}
