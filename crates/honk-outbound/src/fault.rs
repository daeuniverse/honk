//! Neutral fault-origin classification shared by Score, health storage, and
//! core observation without introducing reverse crate dependencies.

use std::error::Error;
use std::io;

use crate::group::{ExitCollapse, ScoreOutcome};
use crate::proxy::{
    DialFailureScope, MissingProtocolHandler, PacketRejection, TunnelUnsupported, find_cause,
    is_target_failure, node_failure_episode,
};

/// Typed local refusal that must never be attributed as a node or target fault.
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
pub enum LocalRefusal {
    #[error("stream killed: slow consumer (HOL)")]
    SlowConsumerHol,
    #[error("stream reset: inbound payload budget")]
    InboundBudget,
    #[error("local protocol capability refused")]
    Capability,
    #[error("outbound socket protection refused")]
    SocketProtection,
    #[error("{0}")]
    Packet(#[from] PacketRejection),
}

/// Lifecycle phase used when an unclassified error lacks explicit node/target
/// provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultPhase {
    PreSetup,
    PostSetupNoReply,
    PostReply,
}

impl FaultPhase {
    pub fn after_setup(had_reply: bool) -> Self {
        if had_reply {
            Self::PostReply
        } else {
            Self::PostSetupNoReply
        }
    }
}

/// Coarse kind of an unclassified transport failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmbiguousKind {
    Timeout,
    Io(io::ErrorKind),
    Other,
}

/// Health-store side effect projected from a [`FaultOrigin`] for a bare node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthEffect {
    None,
    TrafficSuccess,
    TrafficFailure { episode: Option<u64> },
}

/// Typed fault provenance shared by Score, health storage and flow observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultOrigin {
    Clean {
        had_reply: bool,
    },
    ClientDisconnect,
    Shutdown,
    PolicyBlock,
    LocalRefusal {
        kind: LocalRefusal,
    },
    RouteFault {
        scope: DialFailureScope,
        collapse: ExitCollapse,
    },
    TargetFault,
    NodeFault {
        episode: Option<u64>,
    },
    Ambiguous {
        phase: FaultPhase,
        kind: AmbiguousKind,
    },
}

/// Recover a typed local refusal from any error chain.
pub fn local_refusal(error: &(dyn Error + 'static)) -> Option<LocalRefusal> {
    if let Some(rejection) = find_cause::<PacketRejection>(error) {
        return Some(LocalRefusal::Packet(*rejection));
    }
    if let Some(refusal) = find_cause::<LocalRefusal>(error) {
        return Some(*refusal);
    }
    if find_cause::<crate::util::ProtectionError>(error).is_some() {
        return Some(LocalRefusal::SocketProtection);
    }
    if find_cause::<MissingProtocolHandler>(error).is_some()
        || find_cause::<TunnelUnsupported>(error).is_some()
    {
        return Some(LocalRefusal::Capability);
    }
    None
}

pub fn is_local_refusal(error: &(dyn Error + 'static)) -> bool {
    local_refusal(error).is_some()
}

/// Attribute a scoped failure to the selected leaf. A configured chain without
/// an exit has no separate route to charge (`leaf_hops == None`).
pub fn score_dial_failure(
    outcome: ScoreOutcome,
    scope: DialFailureScope,
    collapse: ExitCollapse,
    leaf_hops: Option<usize>,
) -> ScoreOutcome {
    use DialFailureScope::*;
    use ScoreOutcome::*;
    if matches!(outcome, Success | Cancelled | Shutdown | Rejected) {
        return outcome;
    }
    match scope {
        Target => TargetFailure,
        LocalRejection => Rejected,
        Hop(i) | Prefix(i) if leaf_hops.is_some_and(|n| i < n) => outcome,
        Hop(0) if collapse == ExitCollapse::Member => outcome,
        Unattributed if collapse == ExitCollapse::Member && outcome.is_node_failure() => outcome,
        _ if leaf_hops.is_none() => outcome,
        _ => RouteFailure,
    }
}

impl FaultOrigin {
    /// Classify an `anyhow::Error` using only typed causes plus the caller's phase.
    pub fn from_error(error: &anyhow::Error, phase: FaultPhase) -> Self {
        Self::from_cause(error.as_ref(), phase)
    }

    pub fn from_cause(error: &(dyn Error + 'static), phase: FaultPhase) -> Self {
        if let Some(kind) = local_refusal(error) {
            return Self::LocalRefusal { kind };
        }
        if is_target_failure(error) {
            return Self::TargetFault;
        }
        if let Some(episode) = node_failure_episode(error) {
            return Self::NodeFault { episode };
        }
        let kind = match find_cause::<io::Error>(error).map(io::Error::kind) {
            Some(io::ErrorKind::TimedOut) => AmbiguousKind::Timeout,
            Some(kind) => AmbiguousKind::Io(kind),
            None => AmbiguousKind::Other,
        };
        Self::Ambiguous { phase, kind }
    }

    pub fn shared_node_failure() -> Self {
        Self::NodeFault {
            episode: Some(crate::shared_error::next_episode()),
        }
    }

    /// Project exhaustively to [`ScoreOutcome`].
    pub const fn to_score_outcome(self) -> ScoreOutcome {
        match self {
            Self::Clean { .. } => ScoreOutcome::Success,
            Self::ClientDisconnect => ScoreOutcome::Cancelled,
            Self::Shutdown => ScoreOutcome::Shutdown,
            Self::PolicyBlock => ScoreOutcome::Rejected,
            Self::LocalRefusal {
                kind: LocalRefusal::Packet(PacketRejection::Cancelled),
            } => ScoreOutcome::Cancelled,
            Self::LocalRefusal { .. } => ScoreOutcome::Rejected,
            Self::RouteFault { .. } => ScoreOutcome::RouteFailure,
            Self::TargetFault => ScoreOutcome::TargetFailure,
            Self::NodeFault { episode: Some(ep) } => ScoreOutcome::SharedNodeFailure(ep),
            Self::NodeFault { episode: None } => ScoreOutcome::NodeFailure,
            Self::Ambiguous {
                kind: AmbiguousKind::Timeout,
                ..
            } => ScoreOutcome::Timeout,
            Self::Ambiguous {
                kind: AmbiguousKind::Io(kind),
                ..
            } => ScoreOutcome::Io(kind),
            Self::Ambiguous {
                kind: AmbiguousKind::Other,
                ..
            } => ScoreOutcome::Other,
        }
    }

    /// Project exhaustively to bare-node [`HealthEffect`] (C2: `Clean` requires
    /// a real reply; local/target/client/shutdown/policy/routed origins stay
    /// health-neutral on bare nodes).
    pub const fn bare_health_effect(self) -> HealthEffect {
        match self {
            Self::Clean { had_reply: true } => HealthEffect::TrafficSuccess,
            Self::Clean { had_reply: false }
            | Self::ClientDisconnect
            | Self::Shutdown
            | Self::PolicyBlock
            | Self::LocalRefusal { .. }
            | Self::RouteFault { .. }
            | Self::TargetFault => HealthEffect::None,
            Self::NodeFault { episode } => HealthEffect::TrafficFailure { episode },
            Self::Ambiguous {
                phase: FaultPhase::PreSetup,
                ..
            } => HealthEffect::TrafficFailure { episode: None },
            Self::Ambiguous {
                phase: FaultPhase::PostSetupNoReply,
                kind: AmbiguousKind::Timeout,
            } => HealthEffect::TrafficFailure { episode: None },
            Self::Ambiguous {
                phase: FaultPhase::PostSetupNoReply | FaultPhase::PostReply,
                ..
            } => HealthEffect::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_protection_error_is_local_refusal() {
        let bare = io::Error::new(
            io::ErrorKind::Interrupted,
            crate::util::ProtectionError {
                source: io::Error::new(io::ErrorKind::Interrupted, "network changed"),
                ipv6_disabled: false,
            },
        );
        let wrapped = anyhow::Error::new(io::Error::other(bare)).context("outer transport");
        assert_eq!(
            local_refusal(wrapped.as_ref()),
            Some(LocalRefusal::SocketProtection)
        );
        let origin = FaultOrigin::from_error(&wrapped, FaultPhase::PreSetup);
        assert_eq!(
            origin,
            FaultOrigin::LocalRefusal {
                kind: LocalRefusal::SocketProtection,
            }
        );
        assert_eq!(origin.to_score_outcome(), ScoreOutcome::Rejected);
        assert_eq!(origin.bare_health_effect(), HealthEffect::None);
        assert_eq!(
            crate::proxy::dial_failure_scope(wrapped.as_ref()),
            DialFailureScope::LocalRejection
        );
        #[cfg(feature = "socket-protect")]
        assert!(crate::util::has_socket_protection_error(&wrapped));
    }
}
