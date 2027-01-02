//! Shared bounded cancellation, server-pin scoping, and error classification for
//! native diagnostic dials (`probes` and `exit_ip`).

use std::future::Future;
use std::io;

use honk_outbound::proxy::{
    DialFailureScope, MissingProtocolHandler, TunnelUnsupported, dial_failure_scope,
};
use honk_outbound::runtime::{NodeRuntime, OutboundRuntimeRegistry, PinnedServers};
use tokio::sync::watch;
use tokio::time::Instant;

pub(super) async fn bounded<T>(
    deadline: Instant,
    mut cancel: watch::Receiver<bool>,
    future: impl Future<Output = T>,
) -> io::Result<T> {
    if *cancel.borrow() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    tokio::select! {
        biased;
        _ = cancel.changed() => Err(io::ErrorKind::Interrupted.into()),
        result = tokio::time::timeout_at(deadline, future) => {
            result.map_err(|_| io::ErrorKind::TimedOut.into())
        }
    }
}

// A refused physical entry must stay refused across a reload, never dial unpinned.
pub(super) type ServerPins = Result<PinnedServers, honk_outbound::fault::LocalRefusal>;

pub(super) async fn pinned_operation<T>(
    runtime: &NodeRuntime,
    generation: &OutboundRuntimeRegistry,
    pins: ServerPins,
    operation: impl Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    let pins = pins?;
    let operation = std::pin::pin!(operation);
    runtime
        .scope_tasks(generation.scope_server_pins(pins, operation))
        .await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DialClassification {
    ProtocolUnsupported,
    LocalRefusal,
    Cancelled,
    Deadline,
    Timeout,
    Failed,
}

pub(super) fn classify_dial_error(
    error: &anyhow::Error,
    deadline: Instant,
    cancel: &watch::Receiver<bool>,
) -> DialClassification {
    let io_kind = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<io::Error>())
        .map(io::Error::kind);
    if honk_outbound::util::has_socket_protection_error(error) {
        DialClassification::LocalRefusal
    } else if error
        .chain()
        .any(|cause| cause.is::<MissingProtocolHandler>() || cause.is::<TunnelUnsupported>())
    {
        DialClassification::ProtocolUnsupported
    } else if io_kind == Some(io::ErrorKind::Interrupted) && *cancel.borrow() {
        DialClassification::Cancelled
    } else if io_kind == Some(io::ErrorKind::TimedOut) && Instant::now() >= deadline {
        DialClassification::Deadline
    } else if dial_failure_scope(error.as_ref()) == DialFailureScope::LocalRejection
        || io_kind == Some(io::ErrorKind::Interrupted)
    {
        DialClassification::LocalRefusal
    } else if io_kind == Some(io::ErrorKind::TimedOut) {
        DialClassification::Timeout
    } else {
        DialClassification::Failed
    }
}
