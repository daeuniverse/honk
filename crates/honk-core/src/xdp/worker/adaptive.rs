use super::*;
use sha2::{Digest as _, Sha256};

impl Shared {
    pub(in crate::xdp) fn polling_context(
        &self,
        worker: usize,
        context: Result<String, &'static str>,
    ) {
        let mut contexts = self.contexts.lock();
        if contexts[worker].as_ref() == Some(&context) {
            return;
        }
        contexts[worker] = Some(context);
        drop(contexts);
        for slot in &self.slots {
            slot.context_changed.store(true, Ordering::Release);
        }
        self.wake_others(worker);
    }

    pub(in crate::xdp) fn combined_polling_context(&self) -> Result<String, &'static str> {
        let contexts = self.contexts.lock();
        let mut hash = Sha256::new();
        hash.update(b"honk-xdp-fixed-owner-v1");
        hash.update([self.workers]);
        for (worker, context) in contexts.iter().enumerate() {
            let context = context
                .as_ref()
                .ok_or("context_unavailable")?
                .as_ref()
                .map_err(|error| *error)?;
            hash.update((worker as u64).to_le_bytes());
            hash.update(context.as_bytes());
        }
        Ok(crate::configuration::encode_digest(&hash.finalize()))
    }

    pub(in crate::xdp) fn apply_polling_context(&self, worker: usize, polling: &mut AdaptivePoll) {
        if self.slots[worker]
            .context_changed
            .swap(false, Ordering::AcqRel)
        {
            polling.context(self.combined_polling_context());
        }
    }
}

impl WorkerRuntime {
    pub(super) fn rebuild_polling_context(&mut self) {
        if self.context_recheck {
            self.polling_prefix = ContextDigest::platform(&self.polling_budget, self.tokio_workers);
        }
        for device in &mut self.devices {
            if self.shared.is_closing() {
                return;
            }
            device.features = FeatureQuery::new(&device.info, &self.polling_budget).ok();
        }
        if self.shared.is_closing() {
            return;
        }
        self.polling_affinity = None;
        let devices = self.devices.iter().map(|d| {
            (
                d.index,
                &*d.info,
                d.capture.vlan_metadata,
                d.role,
                d.features.as_ref().map(FeatureQuery::context),
                d.queues.as_slice(),
            )
        });
        let context = self.polling_prefix.clone().and_then(|p| {
            p.local(
                self.owner_id,
                self.host_realms_present,
                &mut self.polling_affinity,
                devices,
                &self.realms,
            )
        });
        self.install_local_context(context);
        self.context_revision = self.polling.revision();
        self.context_recheck = false;
    }

    pub(super) fn install_local_context(&mut self, context: Result<String, &'static str>) {
        if self.shared.workers > 1 {
            self.shared.polling_context(self.owner_id, context);
            self.polling.context(self.shared.combined_polling_context());
        } else {
            self.polling.context(context);
        }
    }

    fn observe_round(&mut self) -> bool {
        let (progressed, recheck) = self.polling.observe_ports(
            self.devices
                .iter_mut()
                .flat_map(|device| &mut device.queues),
            &mut self.qualified_rx,
            &mut self.qualification_unavailable,
        );
        if recheck {
            self.context_recheck = true;
        }
        progressed
    }

    pub(super) fn needs_service_retry(&self) -> bool {
        self.devices
            .iter()
            .flat_map(|device| &device.queues)
            .any(|queue| queue.io.get_ref().needs_service_retry())
    }

    pub(super) fn next_deadline(&self, now: Instant, retry: bool) -> Option<Instant> {
        self.realms
            .iter()
            .filter_map(|realm| realm.driver.deadline())
            .chain(retry.then(|| now + Duration::from_millis(1)))
            .chain(
                (!self.closing)
                    .then(|| self.pressure.next_deadline())
                    .flatten(),
            )
            .min()
    }

    pub(super) fn poll_service(
        &mut self,
        cx: &mut Context<'_>,
        turns: &mut TurnBudget,
    ) -> anyhow::Result<bool> {
        if self.shared.is_closing() {
            return Ok(false);
        }
        self.polling.synchronize();
        if self.context_revision != self.polling.revision() || self.context_recheck {
            self.rebuild_polling_context();
        }
        if self.shared.workers > 1 {
            self.shared
                .apply_polling_context(self.owner_id, &mut self.polling);
        }
        if self.polling.adaptive() {
            let had_clock = self.polling.last_clock.is_some();
            self.polling.boundary(0, 0);
            if self.polling.clock_requires_policy_recheck(had_clock) {
                self.context_recheck = true;
                return Ok(true);
            }
        }
        let initial = self.poll(cx, None)?;
        if self.shared.is_closing() {
            return Ok(initial);
        }
        self.observe_round();
        if !self.shared.admission.load(Ordering::Acquire)
            || self.shutdown.requested()
            || self.context_recheck
        {
            self.polling.leave("closing_or_clock_change");
            return Ok(initial);
        }
        if self.host_realms_present || !self.polling.adaptive() || turns.poll_due(&self.realms) {
            return Ok(initial);
        }
        let now = Instant::now();
        let pollable = self.needs_service_retry();
        let deadline = self.next_deadline(now, pollable);
        let deadline_ns = deadline
            .zip(self.polling.last_clock)
            .and_then(|(due, clock)| {
                u64::try_from(due.saturating_duration_since(now).as_nanos())
                    .ok()
                    .and_then(|left| clock.boot_ns.checked_add(left))
            });
        let Some(interval) = self.polling.begin(pollable, deadline_ns) else {
            return Ok(initial);
        };
        let mut failure = None;
        let reason = 'busy: loop {
            if self.shared.is_closing() {
                break "closing";
            }
            if let Some(reason) =
                polling_segment_stop(&self.polling, Some(&interval), &self.shutdown, deadline)
            {
                break reason;
            }
            if polling::owner_affinity().ok() != self.polling_affinity {
                self.context_recheck = true;
                break "calibration_context_mismatch";
            }
            for device in &mut self.devices {
                let stop = || {
                    if self.shared.is_closing() {
                        Some("closing")
                    } else {
                        polling_segment_stop(
                            &self.polling,
                            Some(&interval),
                            &self.shutdown,
                            deadline,
                        )
                    }
                };
                if let Some(reason) = stop() {
                    break 'busy reason;
                }
                let checked = device.features.as_mut().map(|features| features.check());
                if matches!(checked, Some(Err(_))) {
                    device.features = None;
                }
                if let Some(reason) = stop() {
                    break 'busy reason;
                }
                let reason = match checked {
                    Some(Ok(true)) => continue,
                    Some(Ok(false)) => "calibration_context_mismatch",
                    Some(Err(_)) => "offload_query_failed",
                    None => "context_unavailable",
                };
                self.context_recheck = true;
                break 'busy reason;
            }
            if self.shared.is_closing() {
                break "closing";
            }
            self.polling.enter();
            turns.charge();
            if let Err(error) = self.poll(cx, Some(&interval)) {
                failure = Some(error);
                break "device_failure";
            }
            if self.shared.is_closing() {
                break "closing";
            }
            let progressed = self.observe_round();
            if self.context_recheck {
                break "resume_or_clock_discontinuity";
            }
            if self.round_cut_short {
                break "bounded_segment_limit";
            }
            if let Some(reason) = self.polling.probed(progressed) {
                break reason;
            }
            if !self.needs_service_retry() {
                break "no_pollable_work";
            }
            if turns.poll_due(&self.realms) {
                break "bounded_segment_limit";
            }
        };
        let reason = match interval.finish() {
            Ok(record) => {
                self.polling
                    .log_polling_ledger(self.owner_id, &record, reason);
                reason
            }
            Err(_) => {
                self.polling.counter_unavailable();
                "accounting_unknown"
            }
        };
        self.polling.leave(reason);
        failure.map_or(Ok(true), Err)
    }
}
