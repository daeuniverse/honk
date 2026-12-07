use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScoreSwitchReason {
    Initial,
    Failover,
    WavePromotion,
    DialPromotion,
    SlowEscape,
    CanaryRollback,
    ReloadEviction,
}

impl ScoreSwitchReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::Failover => "failover",
            Self::WavePromotion => "wave_promotion",
            Self::DialPromotion => "dial_promotion",
            Self::SlowEscape => "slow_escape",
            Self::CanaryRollback => "canary_rollback",
            Self::ReloadEviction => "reload_eviction",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScoreSwitchEvent {
    pub(super) at: Instant,
    pub wall: std::time::SystemTime,
    pub reason: ScoreSwitchReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScoreMemberTelemetry {
    pub probe_rtt: Option<Duration>,
    pub fail_streak: u32,
    pub sustained_bps: [Option<u64>; 2],
    pub avoided_targets: usize,
}

#[derive(Default)]
pub struct ScoreRuntimeTelemetry {
    pub last_switch: Option<ScoreSwitchEvent>,
    pub canary_rollbacks: u64,
    pub budgets: [ScoreBudgetCounters; 2],
    pub verification: Option<ScoreVerificationSnapshot>,
    pub(super) positions: HashMap<Uuid, usize>,
    pub(super) members: Vec<Option<ScoreMemberTelemetry>>,
}

impl ScoreRuntimeTelemetry {
    pub fn member(&self, id: Uuid) -> (Option<&ScoreMemberCoverage>, Option<ScoreMemberTelemetry>) {
        let Some(&i) = self.positions.get(&id) else {
            return (None, None);
        };
        (
            self.verification.as_ref().and_then(|v| v.members.get(i)),
            self.members[i],
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScoreVerificationState {
    Provisional,
    ObservedUsable,
}

/// Which retained response evidence a pairwise comparison reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScoreEvidenceBasis {
    ConfiguredProbe,
    TargetResponse,
    CommonTargets,
}

/// Paired response values within 10% of each other are practically equivalent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScoreRelation {
    SelectedFaster,
    Equivalent,
    ChallengerFaster,
}

/// One fresh qualified response pair between the ordinary selection and an evaluated challenger.
/// It describes measured response time only; it is not a promotion or reliability verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScoreChallenger {
    /// Member display tag, which need not be unique across nested paths.
    pub name: String,
    pub basis: ScoreEvidenceBasis,
    pub relation: ScoreRelation,
    /// Weaker side's distinct retained reporters.
    pub reporters: u8,
    pub valid_for_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScoreValidationAction {
    None,
    NextBusinessFlow,
    Backoff,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ScoreEvidenceQuestion {
    #[default]
    None,
    Availability,
    Response,
    Qualification,
    Recovery,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ScoreWaitReason {
    #[default]
    None,
    Budget,
    ComparableTraffic,
    InFlight,
    Backoff,
}

/// Read-only verification evidence for a candidate leaf and any immediate subgroups routing to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScoreMemberCoverage {
    pub node_id: Uuid,
    pub via_groups: Vec<String>,
    pub evaluated: bool,
    pub pending: bool,
    pub usable: bool,
    pub excluded: bool,
    pub question: ScoreEvidenceQuestion,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScoreVerificationSnapshot {
    pub state: ScoreVerificationState,
    pub next_action: ScoreValidationAction,
    pub question: ScoreEvidenceQuestion,
    pub wait_reason: ScoreWaitReason,
    pub challengers: Vec<ScoreChallenger>,
    /// One row per distinct candidate leaf, in the ordinary decision's order.
    pub members: Vec<ScoreMemberCoverage>,
    pub candidate_count: usize,
    /// Members receiving comparisons; smaller than `candidate_count` when the set is bounded.
    pub evaluated_count: usize,
    pub pending_count: usize,
    pub health_family: IpVersion,
    pub network: SelectionNetwork,
    pub target_family: Option<IpVersion>,
    pub target_specific: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScoreVerificationCounters {
    pub provisional_selections: u64,
    pub usable_selections: u64,
    pub validation_selections: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScoreBudgetCounters {
    pub business_starts: u64,
    pub trial_starts: u64,
    pub cold_trial_starts: u64,
    pub periodic_trial_starts: u64,
    pub recovery_starts: u64,
    pub reserved: u64,
    pub spent: u64,
    pub budget_blocked: u64,
    pub in_flight_blocked: u64,
    pub refunded: u64,
    pub expired: u64,
    pub cold_allowance: u64,
    pub cold_available: u64,
    pub earned_available: u64,
    pub earning_period: u64,
    pub scopes: u64,
    pub trial_success: u64,
    pub trial_failure: u64,
    pub trial_cancelled: u64,
    pub trial_setup_histogram: [u64; 8],
    pub trial_setup_millis: u64,
    pub trial_elapsed_millis: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScoreReasonCounters {
    pub cold_explore: u64,
    pub periodic_explore: u64,
    pub reliability_winner: u64,
    pub performance_winner: u64,
    pub incumbent_held: u64,
    pub insufficient_evidence_held: u64,
    pub directional_tradeoff_held: u64,
    pub incumbent_ineligible: u64,
    pub fresh_failure_bypass: u64,
    pub dead_filtered: u64,
    pub ordinary_switch: u64,
    pub switch_flap: u64,
    pub fail_streak_excluded: u64,
    pub explore_backed_off: u64,
    pub carrier_pressure: u64,
    pub carrier_rtt_pressure: u64,
    pub carrier_loss_pressure: u64,
    pub carrier_validation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScoreReasonGroupSnapshot {
    pub name: String,
    pub tcp: ScoreReasonCounters,
    pub udp: ScoreReasonCounters,
}

/// Occupancy and eviction totals of bounded evidence stores; carries no
/// group, node, or target identity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScoreCacheSnapshot {
    pub exact_cells: usize,
    pub aggregate_cells: usize,
    pub exact_evictions: u64,
    pub aggregate_evictions: u64,
    pub comparison_cells: usize,
    pub comparison_logical_bytes: usize,
    pub comparison_logical_capacity: usize,
    pub comparison_evictions: u64,
    pub comparison_expired: u64,
    pub comparison_rejected: u64,
}
