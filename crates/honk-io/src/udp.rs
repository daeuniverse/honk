//! Each payload slice is one logical datagram. A synchronous call borrows its bytes only
//! until return and reports a committed prefix, never a remote delivery receipt. An
//! asynchronous submission must instead take ownership of the payload and its metadata
//! until terminal completion; it cannot retain slices passed to this API.

use socket2::SockAddr;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use std::time::Instant;

pub use crate::{BackendKind, OwnerKind};

/// Portable segment count for one kernel UDP segmentation request.
pub const MAX_GSO_SEGMENTS: usize = 64;

/// Longest FIFO prefix representable by one UDP segmentation request, or the scalar head.
pub fn gso_prefix(payloads: &[&[u8]], cap: usize) -> (usize, usize) {
    let Some(first) = payloads.first() else {
        return (0, 0);
    };
    let size = first.len();
    let mut n = 1;
    let mut bytes = size;
    if size != 0 && size <= cap {
        for p in payloads.iter().skip(1).take(MAX_GSO_SEGMENTS - 1) {
            if p.is_empty() || p.len() > size || p.len() > cap - bytes {
                break;
            }
            n += 1;
            bytes += p.len();
            if p.len() != size {
                break;
            }
        }
    }
    (n, bytes)
}

impl BackendKind {
    fn preference() -> io::Result<String> {
        match std::env::var("HONK_UDP_IO_BACKEND") {
            Ok(value) => Ok(value),
            Err(std::env::VarError::NotPresent) => Ok("auto".into()),
            Err(std::env::VarError::NotUnicode(_)) => Err(io::ErrorKind::InvalidInput.into()),
        }
    }

    pub fn from_env(owner: OwnerKind) -> io::Result<Self> {
        Self::resolve(owner, &Self::preference()?)
    }

    fn resolve(owner: OwnerKind, value: &str) -> io::Result<Self> {
        match (owner, value) {
            #[cfg(target_os = "linux")]
            (OwnerKind::NativeThread, "auto" | "io_uring") => Ok(Self::IoUring),
            (_, "auto" | "epoll") if cfg!(any(target_os = "linux", target_os = "android")) => {
                Ok(Self::Epoll)
            }
            (_, "auto" | "epoll" | "io_uring") => Err(io::ErrorKind::Unsupported.into()),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected HONK_UDP_IO_BACKEND=auto, epoll, or io_uring",
            )),
        }
    }

    /// None selects epoll without probing for an explicit epoll or migratable owner.
    /// An explicit unavailable ring reports the original OS error; auto just falls back.
    #[cfg(target_os = "linux")]
    pub fn open_native<T>(
        owner: OwnerKind,
        open: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        Self::activate(owner, &Self::preference()?, open)
    }

    #[cfg(target_os = "linux")]
    fn activate<T>(
        owner: OwnerKind,
        value: &str,
        open: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        match Self::resolve(owner, value)? {
            Self::Epoll => Ok(None),
            Self::IoUring => match open() {
                Ok(ring) => Ok(Some(ring)),
                Err(_) if value == "auto" => Ok(None),
                Err(error) => Err(error),
            },
        }
    }
}

#[cfg(target_os = "linux")]
mod uring;

#[cfg(target_os = "linux")]
pub use uring::{RingEvent, SocketHandle, UdpRing};

/// Linux rejects UDP_SEGMENT without TX checksums but still accepts plain IPv4 datagrams.
#[cfg(all(target_os = "linux", feature = "uring-test-support"))]
pub fn test_reject_gso(socket: &impl std::os::fd::AsFd) {
    sys::set(socket, libc::SOL_SOCKET, libc::SO_NO_CHECK, 1).unwrap();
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
pub use batch::{BatchGrant, Buffer, MAX_RECEIVE, MAX_SEND, ReceiveBatch};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use sys::{RecvRecord, control::Control, recv_records, sendmsg_with_src};

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn unavailable_probe_keeps_epoll_and_strict_requests_report_errno() {
        for errno in [libc::EPERM, libc::ENOSYS, libc::ENOMEM, libc::EINVAL] {
            let fail = || Err::<u8, _>(io::Error::from_raw_os_error(errno));
            assert!(
                matches!(
                    BackendKind::activate(OwnerKind::NativeThread, "auto", fail),
                    Ok(None)
                ),
                "automatic probe refusal must keep epoll"
            );
            assert_eq!(
                BackendKind::activate(OwnerKind::NativeThread, "io_uring", fail)
                    .unwrap_err()
                    .raw_os_error(),
                Some(errno)
            );
        }
        for (o, v) in [
            (OwnerKind::NativeThread, "epoll"),
            (OwnerKind::MigratableTask, "auto"),
            (OwnerKind::MigratableTask, "epoll"),
        ] {
            assert_eq!(
                BackendKind::activate::<()>(o, v, || panic!("must not call setup")).unwrap(),
                None
            );
        }
        assert_eq!(
            BackendKind::activate::<()>(OwnerKind::MigratableTask, "io_uring", || panic!(
                "must not call setup"
            ))
            .unwrap_err()
            .kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn backend_selection_distinguishes_unavailable_from_invalid() {
        for owner in [OwnerKind::NativeThread, OwnerKind::MigratableTask] {
            for value in ["auto", "epoll", "io_uring"] {
                let actual = BackendKind::resolve(owner, value);
                #[cfg(target_os = "linux")]
                if owner == OwnerKind::NativeThread && value != "epoll" {
                    assert_eq!(actual.unwrap(), BackendKind::IoUring);
                    continue;
                }
                if cfg!(any(target_os = "linux", target_os = "android")) && value != "io_uring" {
                    assert_eq!(actual.unwrap(), BackendKind::Epoll);
                } else {
                    assert_eq!(actual.unwrap_err().kind(), io::ErrorKind::Unsupported);
                }
            }
            for bad in ["", "EPOLL", "uring", " epoll"] {
                assert_eq!(
                    BackendKind::resolve(owner, bad).unwrap_err().kind(),
                    io::ErrorKind::InvalidInput
                );
            }
        }
    }
}
