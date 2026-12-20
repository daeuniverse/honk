use std::io;
use std::sync::Arc;

/// A proxy's explicit failure to open the requested target, not its carrier.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct TargetFailure(#[source] pub anyhow::Error);

/// A failure of the shared proxy carrier or its protocol, not one target.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct NodeFailure(#[source] pub anyhow::Error);

/// A routed dial failure with the location it surfaced at. A locator can
/// refer to a target refusal or a path failure as well as a node failure.
#[derive(Debug, thiserror::Error)]
#[error("{error}")]
pub struct ChainHopFailure {
    /// Zero-based hop that failed or that a prefix could not reach.
    pub hop: usize,
    pub node: uuid::Uuid,
    #[source]
    pub error: anyhow::Error,
}

/// A UDP entry can fail before a physical connect is attempted. Its locator
/// identifies the executing hop; attribution still requires a typed cause.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(super) struct UdpEntrySetupFailure(#[source] pub(super) ChainHopFailure);

/// A target refusal from a hop that was asked to reach the next proxy.
#[derive(Debug, thiserror::Error)]
pub(super) enum IntermediateTargetFailure {
    #[error("chain hop {hop} could not reach the next hop: {cause}")]
    Dial {
        hop: usize,
        #[source]
        cause: anyhow::Error,
    },
    #[error("chain hop {hop} could not reach the next hop: {cause}")]
    Io {
        hop: usize,
        #[source]
        cause: Arc<io::Error>,
    },
}

impl IntermediateTargetFailure {
    fn hop(&self) -> usize {
        match self {
            Self::Dial { hop, .. } | Self::Io { hop, .. } => *hop,
        }
    }

    pub(super) fn dial(hop: usize, error: anyhow::Error) -> anyhow::Error {
        if !crate::fault::is_local_refusal(error.as_ref())
            && target_failure(&error)
            && intermediate_target_hop(error.as_ref()).is_none()
            && hop_io_failure(error.as_ref()).is_none()
        {
            Self::Dial { hop, cause: error }.into()
        } else {
            error
        }
    }

    /// Preserve typed causes while the intermediate boundary owns the I/O error.
    pub(super) fn io(hop: usize, error: io::Error) -> io::Error {
        if crate::fault::is_local_refusal(&error) {
            return error;
        }
        if io_target_failure(&error) {
            Self::attach_io(hop, error)
        } else if let Some(cause) = error.get_ref()
            && !cause.is::<crate::SharedError>()
            && !cause.is::<IntermediateTargetFailure>()
            && !cause.is::<Arc<io::Error>>()
            && io_node_failure(&error)
        {
            // TLS and h2 can only borrow this error before reducing it to text.
            // This copyable wrapper adds no episode to an independent failure.
            io::Error::new(error.kind(), Arc::new(error))
        } else {
            error
        }
    }

    fn attach_io(hop: usize, error: io::Error) -> io::Error {
        io::Error::new(
            error.kind(),
            Self::Io {
                hop,
                cause: Arc::new(error),
            },
        )
    }
}

/// A typed carrier fault located at the hop whose codec produced it.
#[derive(Clone, Debug, thiserror::Error)]
#[error("{cause}")]
pub(crate) struct HopIoFailure {
    hop: usize,
    #[source]
    cause: Arc<io::Error>,
}

impl HopIoFailure {
    pub(crate) fn io(hop: usize, error: io::Error, targets_next_hop: bool) -> io::Error {
        if crate::fault::is_local_refusal(&error)
            || intermediate_target_hop(&error).is_some()
            || hop_io_failure(&error).is_some()
            || find_cause::<ChainHopFailure>(&error).is_some()
        {
            return error;
        }
        if io_target_failure(&error) {
            return if targets_next_hop {
                IntermediateTargetFailure::attach_io(hop + 1, error)
            } else {
                error
            };
        }
        if !io_node_failure(&error) {
            return error;
        }
        io::Error::new(
            error.kind(),
            Self {
                hop,
                cause: Arc::new(error),
            },
        )
    }
}

/// A protocol or transport whose handshake cannot run over a stream tunneled
/// through an earlier hop.
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
#[error("{0} cannot run over a tunneled stream")]
pub struct TunnelUnsupported(pub &'static str);

/// Local capability failure. Other candidates can still be tried.
#[derive(Debug, thiserror::Error)]
#[error("No handler for protocol {0:?}")]
pub struct MissingProtocolHandler(pub honk_config::types::NodeProtocol);

pub(crate) fn next_cause<'a>(
    error: &'a (dyn std::error::Error + 'static),
) -> Option<&'a (dyn std::error::Error + 'static)> {
    if let Some(error) = error.downcast_ref::<io::Error>()
        && let Some(source) = error.get_ref()
    {
        return Some(source);
    }
    // Arc's Error::source skips the payload, and h2 exposes no I/O cause there.
    if let Some(error) = error.downcast_ref::<Arc<io::Error>>() {
        return Some(error.as_ref());
    }
    if let Some(error) = error.downcast_ref::<h2::Error>()
        && let Some(source) = error.get_io()
    {
        return Some(source);
    }
    error.source()
}

pub(crate) fn nonphysical_hop(error: &(dyn std::error::Error + 'static)) -> bool {
    error.is::<IntermediateTargetFailure>()
        || error
            .downcast_ref::<ChainHopFailure>()
            .is_some_and(|f| f.hop > 0)
        || error
            .downcast_ref::<HopIoFailure>()
            .is_some_and(|f| f.hop > 0)
}

pub(crate) fn find_cause<'a, T: std::error::Error + 'static>(
    mut error: &'a (dyn std::error::Error + 'static),
) -> Option<&'a T> {
    loop {
        if let Some(cause) = error.downcast_ref::<T>() {
            return Some(cause);
        }
        error = next_cause(error)?;
    }
}

/// The innermost shared fan-out carrying this cause, independent of its scope.
pub(crate) fn shared_failure_cause<'a>(
    error: &'a (dyn std::error::Error + 'static),
) -> Option<&'a crate::SharedError> {
    std::iter::successors(Some(error), |&error| next_cause(error))
        .filter_map(|cause| cause.downcast_ref::<crate::SharedError>())
        .filter(|cause| cause.episode().is_some())
        .last()
}

/// Carrier provenance, with the episode of the innermost fanned-out failure delivering it.
/// Recipients of one fanned-out failure must not report separate node failures, while
/// independently constructed failures stay separate however they settle.
pub(crate) fn node_failure_cause<'a>(
    mut error: &'a (dyn std::error::Error + 'static),
) -> Option<Option<&'a crate::SharedError>> {
    let mut episode = None;
    let mut has_node = false;
    let mut intermediate = false;
    loop {
        // An intermediate target refusal identifies the failing chain prefix.
        intermediate |= error.is::<IntermediateTargetFailure>();
        if error.is::<TargetFailure>() && !intermediate {
            return None;
        }
        has_node |= error.is::<NodeFailure>() || (intermediate && error.is::<TargetFailure>());
        if let Some(fanout) = error
            .downcast_ref::<crate::SharedError>()
            .filter(|cause| cause.episode().is_some())
        {
            episode = Some(fanout);
        }
        let Some(cause) = next_cause(error) else {
            return has_node.then_some(episode);
        };
        error = cause;
    }
}

pub(crate) fn node_failure_episode(
    error: &(dyn std::error::Error + 'static),
) -> Option<Option<u64>> {
    node_failure_cause(error).map(|cause| cause.and_then(crate::SharedError::episode))
}

pub(crate) fn is_target_failure(mut error: &(dyn std::error::Error + 'static)) -> bool {
    loop {
        if error.is::<TargetFailure>() {
            return true;
        }
        if error.is::<IntermediateTargetFailure>() {
            return false;
        }
        let Some(cause) = next_cause(error) else {
            return false;
        };
        error = cause;
    }
}

/// Recover target provenance through anyhow, I/O and shared error wrappers.
pub fn target_failure(error: &anyhow::Error) -> bool {
    is_target_failure(error.as_ref())
}

pub(crate) fn io_target_failure(error: &std::io::Error) -> bool {
    is_target_failure(error)
}

/// The chain hop that failed, through any error wrappers.
pub fn failed_hop(error: &anyhow::Error) -> Option<&ChainHopFailure> {
    find_cause::<ChainHopFailure>(error.as_ref())
}

pub(crate) fn intermediate_target_hop(error: &(dyn std::error::Error + 'static)) -> Option<usize> {
    find_cause::<IntermediateTargetFailure>(error).map(IntermediateTargetFailure::hop)
}

pub(super) fn hop_io_failure(error: &(dyn std::error::Error + 'static)) -> Option<usize> {
    find_cause::<HopIoFailure>(error).map(|failure| failure.hop)
}

/// Failure evidence from setup or relay. Hop indexes are zero-based.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialFailureScope {
    /// An attributable hop fault, including one delivered over a carrier.
    Hop(usize),
    /// An intermediate proxy could not reach this next hop through the prefix.
    Prefix(usize),
    /// The final proxy refused the application target.
    Target,
    /// A local policy, size, admission or cancellation refusal.
    LocalRejection,
    /// The cause cannot identify a failed node or an explicit target refusal.
    Unattributed,
}

/// Classify a dial or relay error through its typed causes.
pub fn dial_failure_scope(error: &(dyn std::error::Error + 'static)) -> DialFailureScope {
    if crate::fault::is_local_refusal(error) {
        DialFailureScope::LocalRejection
    } else if let Some(hop) = intermediate_target_hop(error) {
        DialFailureScope::Prefix(hop)
    } else if let Some(hop) = hop_io_failure(error) {
        DialFailureScope::Hop(hop)
    } else if is_target_failure(error) {
        DialFailureScope::Target
    } else if find_cause::<crate::util::ProxyConnectFailure>(error).is_some() {
        DialFailureScope::Hop(0)
    } else {
        match find_cause::<ChainHopFailure>(error) {
            Some(failure)
                if (failure.hop == 0 && find_cause::<UdpEntrySetupFailure>(error).is_none())
                    || node_failure_episode(error).is_some() =>
            {
                DialFailureScope::Hop(failure.hop)
            }
            _ => DialFailureScope::Unattributed,
        }
    }
}

/// Recover explicit carrier provenance without inferring it from error text.
pub fn node_failure(error: &anyhow::Error) -> bool {
    node_failure_episode(error.as_ref()).is_some()
}

pub(crate) fn io_node_failure(error: &std::io::Error) -> bool {
    node_failure_episode(error).is_some()
}

/// Recover an owned copy of a shareable typed cause from borrowed I/O.
pub(crate) fn retain_typed_io_error(error: &io::Error) -> Option<io::Error> {
    let kind = error.kind();
    let mut source: &(dyn std::error::Error + 'static) = error;
    loop {
        if let Some(cause) = source.downcast_ref::<crate::SharedError>() {
            return Some(io::Error::new(kind, cause.clone()));
        }
        if let Some(cause) = source.downcast_ref::<Arc<io::Error>>()
            && io_node_failure(cause)
        {
            return Some(io::Error::new(kind, Arc::clone(cause)));
        }
        if let Some(IntermediateTargetFailure::Io { hop, cause }) =
            source.downcast_ref::<IntermediateTargetFailure>()
        {
            return Some(io::Error::new(
                kind,
                IntermediateTargetFailure::Io {
                    hop: *hop,
                    cause: Arc::clone(cause),
                },
            ));
        }
        if let Some(failure) = source.downcast_ref::<HopIoFailure>() {
            return Some(io::Error::new(kind, failure.clone()));
        }
        if let Some(rejection) = source.downcast_ref::<PacketRejection>() {
            return Some(io::Error::new(kind, *rejection));
        }
        if let Some(refusal) = source.downcast_ref::<crate::fault::LocalRefusal>() {
            return Some(io::Error::new(kind, *refusal));
        }
        if source
            .downcast_ref::<crate::util::ProtectionError>()
            .is_some()
        {
            return Some(io::Error::new(
                kind,
                crate::fault::LocalRefusal::SocketProtection,
            ));
        }
        source = next_cause(source)?;
    }
}

/// Whether any cause of `error`, including one inside an `io::Error`, is a
/// [`TunnelUnsupported`] refusal.
pub fn tunnel_unsupported(error: &anyhow::Error) -> bool {
    find_cause::<TunnelUnsupported>(error.as_ref()).is_some()
}

fn is_proxy_carrier_loss(error: &(dyn std::error::Error + 'static)) -> bool {
    use crate::quic::ConnectionError::*;
    !crate::fault::is_local_refusal(error)
        && !is_target_failure(error)
        && matches!(
            find_cause::<crate::quic::ConnectionError>(error),
            Some(
                TlsAlert(_)
                    | TimedOut
                    | ApplicationClosed { .. }
                    | TransportError { .. }
                    | CarrierLost(_)
                    | Quic(_)
            )
        )
}

// Only proxy-owned QUIC carriers may add node provenance. End-to-end QUIC
// (for example DoQ through a packet proxy) belongs to the requested target.
pub(crate) fn quic_carrier_error(error: anyhow::Error) -> anyhow::Error {
    if !node_failure(&error) && is_proxy_carrier_loss(error.as_ref()) {
        NodeFailure(error).into()
    } else {
        error
    }
}

pub(crate) fn quic_carrier_io_error(error: std::io::Error) -> std::io::Error {
    if !io_node_failure(&error) && is_proxy_carrier_loss(&error) {
        std::io::Error::new(error.kind(), NodeFailure(error.into()))
    } else {
        error
    }
}

/// Only a causal loss of this proxy connection may initialize its fanout episode.
#[derive(Debug, Default)]
pub(crate) struct QuicCarrierFault(std::sync::OnceLock<crate::SharedError>);

impl QuicCarrierFault {
    pub(crate) fn get(&self) -> Option<crate::SharedError> {
        self.0.get().cloned()
    }

    pub(crate) fn record_stall(&self) {
        self.0.get_or_init(|| {
            crate::SharedError::fanout(NodeFailure(anyhow::anyhow!("QUIC path stalled")).into())
        });
    }

    fn shared(&self, error: &(dyn std::error::Error + 'static)) -> Option<crate::SharedError> {
        let reason = find_cause::<crate::quic::ConnectionError>(error)?;
        if crate::fault::is_local_refusal(error) || is_target_failure(error) {
            return None;
        }
        if matches!(reason, crate::quic::ConnectionError::LocallyClosed) {
            return self.get();
        }
        Some(
            self.0
                .get_or_init(|| match node_failure_cause(reason).flatten() {
                    Some(shared) if node_failure_cause(shared).is_some() => shared.clone(),
                    Some(_) => crate::SharedError::new(NodeFailure(reason.clone().into()).into()),
                    None => crate::SharedError::fanout(NodeFailure(reason.clone().into()).into()),
                })
                .clone(),
        )
    }

    pub(crate) fn classify_error(&self, error: anyhow::Error) -> anyhow::Error {
        self.shared(error.as_ref())
            .map_or(error, anyhow::Error::new)
    }

    pub(crate) fn classify_io_error(&self, error: io::Error) -> io::Error {
        let Some(shared) = self.shared(&error) else {
            return error;
        };
        Self::lost_io(error.kind(), shared)
    }

    fn lost_io(kind: io::ErrorKind, shared: crate::SharedError) -> io::Error {
        let kind = match kind {
            io::ErrorKind::Other => io::ErrorKind::ConnectionAborted,
            kind => kind,
        };
        io::Error::new(kind, shared)
    }

    pub(crate) fn classify_anyhow_io_error(&self, error: anyhow::Error) -> io::Error {
        if let Some(refusal) = crate::fault::local_refusal(error.as_ref()) {
            return match refusal {
                crate::fault::LocalRefusal::Packet(r) => r.into(),
                _ => io::Error::new(
                    find_cause::<io::Error>(error.as_ref())
                        .map_or(io::ErrorKind::Unsupported, io::Error::kind),
                    crate::SharedError::new(error),
                ),
            };
        }
        let kind =
            find_cause::<io::Error>(error.as_ref()).map_or(io::ErrorKind::Other, io::Error::kind);
        match self.shared(error.as_ref()) {
            Some(shared) => Self::lost_io(kind, shared),
            None => io::Error::new(kind, crate::SharedError::new(error)),
        }
    }

    pub(crate) fn classify_demux_closed(
        &self,
        reason: Option<crate::quic::ConnectionError>,
        missing: &'static str,
    ) -> io::Error {
        let kind = io::ErrorKind::ConnectionAborted;
        match reason {
            Some(reason) => self.classify_io_error(io::Error::new(kind, reason)),
            None => io::Error::new(kind, missing),
        }
    }
}

/// A local packet refusal that must not be treated as transport health.
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
pub enum PacketRejection {
    #[error("UDP target rejected by policy")]
    Policy,
    #[error("UDP packet size is invalid")]
    InvalidSize,
    #[error("UDP transport capacity is exhausted")]
    Capacity,
    #[error("UDP transport preparation was cancelled")]
    Cancelled,
}

impl From<PacketRejection> for std::io::Error {
    fn from(rejection: PacketRejection) -> Self {
        let kind = match rejection {
            PacketRejection::Policy => std::io::ErrorKind::PermissionDenied,
            PacketRejection::InvalidSize => std::io::ErrorKind::InvalidInput,
            PacketRejection::Capacity => std::io::ErrorKind::WouldBlock,
            PacketRejection::Cancelled => std::io::ErrorKind::ConnectionAborted,
        };
        Self::new(kind, rejection)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("packet source budget exhausted")]
struct SourceDrained(#[source] PacketRejection);

/// Local retirement, distinguishable from a cancelled view through relay wrappers.
pub fn source_drained() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        SourceDrained(PacketRejection::Cancelled),
    )
}

pub fn is_source_drained(error: &io::Error) -> bool {
    find_cause::<SourceDrained>(error).is_some()
}

/// A frame write on a stream shared by every destination of a source was
/// cancelled or failed partway, so the stream holds a partial frame and no
/// further frame may follow it.
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
#[error("shared stream frame write was interrupted")]
pub struct FrameInterrupted;

impl From<FrameInterrupted> for std::io::Error {
    fn from(interrupted: FrameInterrupted) -> Self {
        Self::new(std::io::ErrorKind::BrokenPipe, interrupted)
    }
}

/// Whether an I/O error reports a stream already torn by an earlier frame.
pub fn is_frame_interrupted(error: &std::io::Error) -> bool {
    find_cause::<FrameInterrupted>(error).is_some()
}

/// Whether an error contains a terminal, health-neutral local refusal.
pub fn is_packet_rejection(error: &anyhow::Error) -> bool {
    packet_rejection(error).is_some()
}

/// Recover local refusal details without losing them through error wrappers.
pub fn packet_rejection(error: &anyhow::Error) -> Option<PacketRejection> {
    find_cause::<PacketRejection>(error.as_ref()).copied()
}

/// Recover a typed packet rejection retained inside an I/O error chain.
pub(crate) fn io_packet_rejection(error: &std::io::Error) -> Option<PacketRejection> {
    find_cause::<PacketRejection>(error).copied()
}

/// A datagram the native UDP send refuses as too large is a local size refusal
/// that must not end a shared association or demote the node.
pub(crate) fn send_size_refusal(error: std::io::Error) -> std::io::Error {
    if error.raw_os_error() == Some(libc::EMSGSIZE) {
        PacketRejection::InvalidSize.into()
    } else {
        error
    }
}

/// Coarse classification for packet-send failures shared with the control plane.
///
/// Congestion is deliberately separate from a dead tunnel: dropping one UDP
/// packet under backpressure must not demote an otherwise live outbound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketErrorClass {
    Congestion,
    Rejected,
    ConnectionDead,
    Other,
}

/// Classify an error returned by a [`super::PacketTransport`] operation.
pub fn packet_error_class(error: &std::io::Error) -> PacketErrorClass {
    if crate::fault::is_local_refusal(error) {
        return PacketErrorClass::Rejected;
    }
    if matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
    ) || error.raw_os_error() == Some(libc::ENOBUFS)
    {
        return PacketErrorClass::Congestion;
    }

    if let Some(quic_error) = find_cause::<crate::quic::SendDatagramError>(error) {
        return match quic_error {
            crate::quic::SendDatagramError::ConnectionLost(_) => PacketErrorClass::ConnectionDead,
            crate::quic::SendDatagramError::TooLarge => PacketErrorClass::Congestion,
            crate::quic::SendDatagramError::UnsupportedByPeer
            | crate::quic::SendDatagramError::Disabled => PacketErrorClass::Other,
        };
    }

    if matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::AddrNotAvailable
    ) {
        PacketErrorClass::ConnectionDead
    } else {
        PacketErrorClass::Other
    }
}

#[cfg(test)]
mod quic_attribution {
    use super::*;
    use crate::quic::{ConnectionError as C, H3Error, StreamError};
    #[test]
    fn proxy_tls_alert_keeps_typed_scope_while_local_refusals_stay_neutral() {
        for cause in [
            C::TlsAlert(48),
            C::TimedOut,
            C::ApplicationClosed {
                error_code: 19,
                reason: bytes::Bytes::from_static(b"closed"),
            },
        ] {
            let target = anyhow::Error::new(H3Error::Connection(cause.clone()));
            assert!(!node_failure(&target));
            let proxy = quic_carrier_error(target);
            assert!(node_failure(&proxy), "{cause:?}");
            let recovered = find_cause::<C>(proxy.as_ref()).unwrap();
            assert!(match (&cause, recovered) {
                (C::TlsAlert(48), C::TlsAlert(48)) | (C::TimedOut, C::TimedOut) => true,
                (
                    C::ApplicationClosed {
                        error_code: a,
                        reason: x,
                    },
                    C::ApplicationClosed {
                        error_code: b,
                        reason: y,
                    },
                ) => a == b && x == y,
                _ => false,
            });
        }
        let rejection =
            quic_carrier_error(C::CarrierLost(Arc::new(PacketRejection::Capacity.into())).into());
        assert_eq!(
            packet_rejection(&rejection),
            Some(PacketRejection::Capacity)
        );
        assert!(!node_failure(&rejection));
        let reset = quic_carrier_io_error(StreamError::Reset(7).into());
        assert!(!io_node_failure(&reset));
        assert_eq!(reset.kind(), io::ErrorKind::ConnectionReset);
    }

    #[test]
    fn protocol_refusals_keep_their_cause_and_do_not_create_carrier_episodes() {
        for cause in [
            anyhow::Error::new(TunnelUnsupported("packet")),
            MissingProtocolHandler(honk_config::types::NodeProtocol::Socks5).into(),
            crate::fault::LocalRefusal::Capability.into(),
        ] {
            let carrier = QuicCarrierFault::default();
            let e = carrier.classify_anyhow_io_error(cause.context("opening packet carrier"));
            assert_eq!(e.kind(), io::ErrorKind::Unsupported);
            assert_eq!(packet_error_class(&e), PacketErrorClass::Rejected);
            assert_eq!(
                crate::fault::local_refusal(&e),
                Some(crate::fault::LocalRefusal::Capability)
            );
            assert!(carrier.get().is_none());
        }
    }

    #[test]
    fn node_failure_cause_preserves_inner_shared_episode_under_outer_node_marker() {
        let inner =
            crate::SharedError::fanout(NodeFailure(anyhow::anyhow!("inner carrier drop")).into());
        let expected_ep = inner.episode().expect("fanout has episode");
        // Outer un-episoded NodeFailure wrapping inner SharedError(ep) must keep ep.
        let wrapped = anyhow::Error::new(NodeFailure(
            anyhow::Error::new(io::Error::new(
                io::ErrorKind::ConnectionReset,
                inner.clone(),
            ))
            .context("outer codec"),
        ));
        assert_eq!(
            node_failure_episode(wrapped.as_ref()),
            Some(Some(expected_ep))
        );
        assert_eq!(
            crate::group::ScoreOutcome::from_error(&wrapped),
            crate::group::ScoreOutcome::SharedNodeFailure(expected_ep)
        );

        // Ordinary TargetFailure takes precedence over lower node/shared causes.
        let target = anyhow::Error::new(TargetFailure(wrapped));
        assert_eq!(node_failure_episode(target.as_ref()), None);
        assert_eq!(
            crate::group::ScoreOutcome::from_error(&target),
            crate::group::ScoreOutcome::TargetFailure
        );

        // Bare SharedError without NodeFailure/IntermediateTargetFailure does not promote.
        let bare_shared = crate::SharedError::fanout(anyhow::anyhow!("bare shared"));
        assert_eq!(node_failure_episode(&bare_shared), None);

        // Standalone NodeFailure without SharedError stays Some(None).
        let plain_node = anyhow::Error::new(NodeFailure(anyhow::anyhow!("plain node")));
        assert_eq!(node_failure_episode(plain_node.as_ref()), Some(None));

        // IntermediateTargetFailure wrapping TargetFailure + SharedError keeps Prefix & episode.
        let intermediate = IntermediateTargetFailure::dial(
            1,
            anyhow::Error::new(TargetFailure(anyhow::Error::new(inner))),
        );
        assert_eq!(
            dial_failure_scope(intermediate.as_ref()),
            DialFailureScope::Prefix(1)
        );
        assert_eq!(
            node_failure_episode(intermediate.as_ref()),
            Some(Some(expected_ep))
        );

        // LocallyClosed is excluded from proxy carrier loss.
        let local_close = quic_carrier_error(C::LocallyClosed.into());
        assert!(!node_failure(&local_close));
        let local_close_io = quic_carrier_io_error(io::Error::from(StreamError::ConnectionLost(
            C::LocallyClosed,
        )));
        assert!(!io_node_failure(&local_close_io));
    }

    #[tokio::test]
    async fn anytls_and_socks5_udp_refused_report_hop0_scope() {
        use crate::proxy::{
            PacketOutbound, TcpOutbound, anytls::AnyTlsHandler, socks5::Socks5Handler,
        };
        use honk_config::node::Node;
        use std::time::Duration;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = listener.local_addr().unwrap();
        drop(listener);
        let target: std::net::SocketAddr = "192.0.2.1:53".parse().unwrap();
        let timeout = Duration::from_secs(2);

        let anytls = Node::from_share_link(&format!("anytls://pw@{closed}")).unwrap();
        let anytls_err = AnyTlsHandler::new()
            .dial(&anytls, target, None, timeout)
            .await
            .expect_err("refused AnyTLS connect");
        assert_eq!(
            dial_failure_scope(anytls_err.as_ref()),
            DialFailureScope::Hop(0),
            "AnyTLS connect must report Hop(0): {anytls_err:#}"
        );

        let socks5 = Node::from_share_link(&format!("socks5://{closed}")).unwrap();
        let Err(socks5_err) = Socks5Handler::new()
            .dial_udp_transport(&socks5, target, None, timeout)
            .await
        else {
            panic!("refused SOCKS5 UDP control connect");
        };
        assert_eq!(
            dial_failure_scope(socks5_err.as_ref()),
            DialFailureScope::Hop(0),
            "SOCKS5 UDP control connect must report Hop(0): {socks5_err:#}"
        );
    }
}
