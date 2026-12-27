//! Native readiness, completion and socket I/O. Callers own scheduling and delivery receipts.

#[cfg(any(target_os = "linux", target_os = "android"))]
use honk_netstack::MemoryReservation;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod epoll;
pub mod udp;
#[cfg(target_os = "linux")]
mod uring;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerKind {
    NativeThread,
    MigratableTask,
}

/// Preferred backend. A Linux native owner must still create and register its ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BackendKind {
    Epoll,
    #[cfg(target_os = "linux")]
    IoUring,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
/// Root charge and optional simultaneous ceiling; shared cells retain both until last release.
pub type BufferCharge = (MemoryReservation, Option<MemoryReservation>);
