use super::*;

impl PendingUdpVerdicts {
    pub(in crate::control) async fn activate_direct(
        self: &Arc<Self>,
        identity: PendingUdpIdentity,
        lease: UdpInitLease,
        direct_rule_mark: u32,
    ) -> Result<(), PendingUdpDecisionError> {
        if skb_mark_has_reserved_bits(direct_rule_mark) {
            return Err(PendingUdpDecisionError::ReservedDirectMark);
        }
        if Self::identity_for_lease(&lease) != identity {
            return Err(PendingUdpDecisionError::StaleIdentity);
        }
        let cell = self.matching_cell(identity)?;
        self.commit_pending(
            cell,
            UdpDecisionTransition::ArmDirect(direct_rule_mark),
            Some(lease),
        )
        .await
    }

    pub(super) fn activate_armed_direct(
        &self,
        tc: &mut dyn EbpfBackend,
        cell: &FlowCell,
        direct_rule_mark: u32,
    ) -> commit::Completion {
        let final_mark = direct_rule_mark | CLASSIFIED_MARK;
        let initial = {
            let mut state = cell.state.lock();
            match &mut *state {
                CellState::Pending {
                    armed: true,
                    verdicts,
                    ..
                } => std::mem::take(verdicts),
                _ => {
                    return commit::Completion::Refused(self.fatal_error(
                        "direct verdict",
                        "armed correlator changed phase before activation".into(),
                    ));
                }
            }
        };
        let mut initial = initial.into_iter();
        while let Some(verdict) = initial.next() {
            if let Err(error) = self.accept_one_fatal(verdict, final_mark) {
                let mut remaining: VecDeque<_> = initial.collect();
                if let Some(late) = Self::mark_armed_dead(cell) {
                    remaining.extend(late);
                }
                return commit::Completion::FailedArmed(error, remaining);
            }
        }
        let mut state = cell.state.lock();
        let CellState::Pending {
            armed: true,
            verdicts,
            ..
        } = &mut *state
        else {
            return commit::Completion::Refused(self.fatal_error(
                "activate direct",
                "armed correlator changed phase before backend activation".into(),
            ));
        };
        let error = loop {
            if let Some(verdict) = verdicts.pop_front() {
                if let Err(error) = self.accept_one_fatal(verdict, final_mark) {
                    break error;
                }
                continue;
            }
            match tc.commit_udp_decision(
                &cell.identity.tuples(),
                cell.identity.owner.token,
                UdpDecisionTransition::ActivateDirect(direct_rule_mark),
            ) {
                Ok(UdpDecisionCommitResult::Applied) => {
                    *state = CellState::ActiveDirect {
                        expires_at: Instant::now() + TERMINAL_GRACE,
                        final_mark,
                    };
                    drop(state);
                    cell.changed.notify_waiters();
                    return commit::Completion::DirectActivated;
                }
                Ok(result) => {
                    self.record_commit_mismatch(result);
                    break self.fatal_error(
                        "activate direct",
                        format!("backend rejected armed transition: {result:?}"),
                    );
                }
                Err(error) => break self.fatal_error("activate direct", format!("{error:#}")),
            }
        };
        let remaining = std::mem::take(verdicts);
        *state = CellState::dead();
        drop(state);
        cell.changed.notify_waiters();
        commit::Completion::FailedArmed(error, remaining)
    }

    pub(in crate::control) async fn activate_proxy(
        self: &Arc<Self>,
        identity: PendingUdpIdentity,
        lease: &UdpInitLease,
        final_outbound: u8,
        final_rule_mark: u32,
    ) -> Result<(), PendingUdpDecisionError> {
        if Self::identity_for_lease(lease) != identity {
            return Err(PendingUdpDecisionError::StaleIdentity);
        }
        let cell = self.matching_cell(identity)?;
        self.commit_pending(
            cell,
            UdpDecisionTransition::ActivateProxy(final_outbound, final_rule_mark),
            None,
        )
        .await
    }

    pub(in crate::control) async fn block(
        self: &Arc<Self>,
        identity: PendingUdpIdentity,
        lease: UdpInitLease,
    ) -> Result<(), PendingUdpDecisionError> {
        if Self::identity_for_lease(&lease) != identity {
            return Err(PendingUdpDecisionError::StaleIdentity);
        }
        let cell = self.matching_cell(identity)?;
        self.commit_pending(cell, UdpDecisionTransition::Block, Some(lease))
            .await
    }

    pub(in crate::control) async fn cancel(
        &self,
        identity: PendingUdpIdentity,
    ) -> Result<(), PendingUdpDecisionError> {
        match self.cancel_unarmed(identity).await {
            Err(PendingUdpDecisionError::ArmedInProgress) => {
                let cell = self.matching_cell(identity)?;
                self.wait_armed(&cell).await;
                Ok(())
            }
            result => result,
        }
    }

    pub(super) async fn cancel_unarmed(
        &self,
        identity: PendingUdpIdentity,
    ) -> Result<(), PendingUdpDecisionError> {
        let cell = self.matching_cell(identity)?;
        let deadline = match &*cell.state.lock() {
            CellState::Pending { armed: true, .. } => {
                return Err(PendingUdpDecisionError::ArmedInProgress);
            }
            CellState::Pending { started_at, .. } => *started_at + HARD_HOLD_TIMEOUT,
            _ => return Ok(()),
        };
        let (verdicts, mismatch) = {
            let mut backend = match tokio::time::timeout_at(
                tokio::time::Instant::from_std(deadline),
                self.ebpf.write(),
            )
            .await
            {
                Ok(backend) => backend,
                Err(_) => return Err(self.expire_unarmed_pending(&cell)),
            };
            let mut state = cell.state.lock();
            let CellState::Pending {
                started_at,
                armed,
                verdicts,
                ..
            } = &mut *state
            else {
                return Ok(());
            };
            if *armed {
                return Err(PendingUdpDecisionError::ArmedInProgress);
            }
            if started_at.elapsed() >= HARD_HOLD_TIMEOUT {
                drop(state);
                drop(backend);
                return Err(self.expire_unarmed_pending(&cell));
            }
            let mismatch = self.retire_pending(backend.as_mut(), CleanupRequest::Flow(identity))?;
            if let Some(refusal) = mismatch {
                self.record_commit_mismatch(refusal);
            }
            let verdicts = std::mem::take(verdicts);
            *state = CellState::dead();
            (verdicts, mismatch)
        };
        cell.changed.notify_waiters();
        self.retire_staged_flow(identity, verdicts);
        match mismatch {
            Some(UdpDecisionCommitResult::TokenMismatch) => {
                Err(PendingUdpDecisionError::StaleIdentity)
            }
            Some(UdpDecisionCommitResult::StateMismatch) => Err(self.fatal_error(
                "abort pending flow",
                "backend left Pending while retaining a non-pending token state".into(),
            )),
            None => Ok(()),
            Some(
                UdpDecisionCommitResult::Applied
                | UdpDecisionCommitResult::Missing
                | UdpDecisionCommitResult::Superseded,
            ) => unreachable!("successful abort results are not mismatches"),
        }
    }

    pub(super) async fn wait_armed(&self, cell: &FlowCell) {
        cell::wait_notify(&cell.changed, || {
            !matches!(&*cell.state.lock(), CellState::Pending { armed: true, .. })
        })
        .await;
    }

    pub(super) fn mark_armed_dead(cell: &FlowCell) -> Option<VecDeque<HeldVerdict>> {
        let mut state = cell.state.lock();
        let CellState::Pending {
            armed: true,
            verdicts,
            ..
        } = &mut *state
        else {
            return None;
        };
        let verdicts = std::mem::take(verdicts);
        *state = CellState::dead();
        drop(state);
        cell.changed.notify_waiters();
        Some(verdicts)
    }

    pub(super) fn abort_armed_cell(&self, cell: &FlowCell) {
        if let Some(verdicts) = Self::mark_armed_dead(cell) {
            self.retire_staged_flow(cell.identity, verdicts);
        }
    }
}
