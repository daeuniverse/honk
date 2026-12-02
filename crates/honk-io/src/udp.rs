//! Each payload slice is one logical datagram. A synchronous call borrows its bytes only
//! until return and reports a committed prefix, never a remote delivery receipt. An
//! asynchronous submission must instead take ownership of the payload and its metadata
//! until terminal completion; it cannot retain slices passed to this API.

use socket2::SockAddr;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerKind {
    NativeThread,
    MigratableTask,
}

/// The backend actually available to a readiness owner, not an unfulfilled preference.
/// `io_uring` is a recognized preference but is not an implemented backend in this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BackendKind {
    Epoll,
}

impl BackendKind {
    /// Read once when constructing a queue, never per socket or packet. On error the
    /// caller may report the refusal and keep its existing epoll owner.
    pub fn from_env(owner: OwnerKind) -> io::Result<Self> {
        match std::env::var("HONK_UDP_IO_BACKEND") {
            Ok(value) => Self::resolve(owner, &value),
            Err(std::env::VarError::NotPresent) => Self::resolve(owner, "auto"),
            Err(std::env::VarError::NotUnicode(_)) => Err(io::ErrorKind::InvalidInput.into()),
        }
    }

    fn resolve(owner: OwnerKind, value: &str) -> io::Result<Self> {
        match value {
            "auto" | "epoll" if cfg!(any(target_os = "linux", target_os = "android")) => {
                Ok(Self::Epoll)
            }
            "auto" | "epoll" => Err(io::ErrorKind::Unsupported.into()),
            "io_uring" => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                match owner {
                    OwnerKind::NativeThread => {
                        "io_uring UDP backend is not available in this build"
                    }
                    OwnerKind::MigratableTask => "io_uring UDP backend requires a fixed OS thread",
                },
            )),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected HONK_UDP_IO_BACKEND=auto, epoll, or io_uring",
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpRxMeta {
    pub peer: SocketAddr,
    pub local_ip: Option<IpAddr>,
    pub ifindex: u32,
    pub ecn: Option<u8>,
    pub gro_stride: Option<NonZeroU16>,
}

impl Default for UdpRxMeta {
    fn default() -> Self {
        Self {
            peer: ([0; 4], 0).into(),
            local_ip: None,
            ifindex: 0,
            ecn: None,
            gro_stride: None,
        }
    }
}

#[derive(Debug)]
pub struct UdpTxMeta {
    pub peer: SockAddr,
    pub local_ip: Option<IpAddr>,
    pub ifindex: u32,
    pub ecn: Option<u8>,
    /// If supplied, coalesce only a compatible prefix of this stride; never split a logical datagram.
    pub gso_stride: Option<NonZeroU16>,
    /// The caller arms its timer on `WouldBlock`; no bytes are submitted early.
    pub not_before: Option<Instant>,
}

impl UdpTxMeta {
    pub fn new(peer: SockAddr) -> Self {
        Self {
            peer,
            local_ip: None,
            ifindex: 0,
            ecn: None,
            gso_stride: None,
            not_before: None,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod batch;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod sys;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use batch::{BatchGrant, Buffer, MAX_RECEIVE, MAX_SEND};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_selection_distinguishes_unavailable_from_invalid() {
        for owner in [OwnerKind::NativeThread, OwnerKind::MigratableTask] {
            for value in ["auto", "epoll"] {
                let result = BackendKind::resolve(owner, value);
                if cfg!(any(target_os = "linux", target_os = "android")) {
                    assert_eq!(result.unwrap(), BackendKind::Epoll)
                } else {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Unsupported)
                }
            }
            assert_eq!(
                BackendKind::resolve(owner, "io_uring").unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
            for bad in ["", "EPOLL", "uring", " epoll"] {
                assert_eq!(
                    BackendKind::resolve(owner, bad).unwrap_err().kind(),
                    io::ErrorKind::InvalidInput
                );
            }
        }
    }
}
