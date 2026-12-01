//! Physical socket admission. A network transition invalidates work begun under the old policy.
use socket2::{Domain, Protocol, Socket, Type};
use std::{io, net::IpAddr};

#[cfg(feature = "socket-protect")]
use std::{
    os::fd::{AsRawFd, RawFd},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

#[cfg(feature = "socket-protect")]
pub trait SocketProtector: Send + Sync + 'static {
    /// Called on a blocking thread with a borrowed, unbound socket. An error refuses the dial.
    fn protect(&self, fd: RawFd) -> io::Result<()>;
}

#[cfg(feature = "socket-protect")]
#[derive(Clone, Default)]
pub enum ProtectPolicy {
    #[default]
    Inactive,
    Active(Arc<dyn SocketProtector>),
}

#[cfg(feature = "socket-protect")]
static POLICY: parking_lot::RwLock<ProtectPolicy> =
    parking_lot::RwLock::new(ProtectPolicy::Inactive);
#[cfg(feature = "socket-protect")]
static EPOCH: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NetworkEpoch(#[cfg(feature = "socket-protect")] u64);

#[inline]
pub fn current_network_epoch() -> NetworkEpoch {
    NetworkEpoch(
        #[cfg(feature = "socket-protect")]
        EPOCH.load(Ordering::Acquire),
    )
}

impl NetworkEpoch {
    #[inline]
    pub fn is_current(self) -> bool {
        self == current_network_epoch()
    }
    #[inline]
    pub fn check(self) -> io::Result<()> {
        if self.is_current() {
            Ok(())
        } else {
            Err(protection_error(io::Error::new(
                io::ErrorKind::Interrupted,
                "network changed during socket setup",
            )))
        }
    }
}

#[cfg(feature = "socket-protect")]
pub fn advance_network_epoch() -> NetworkEpoch {
    let previous = EPOCH
        .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_add(1))
        .expect("network epoch exhausted");
    NetworkEpoch(previous + 1)
}

#[cfg(feature = "socket-protect")]
pub fn set_protect_policy(policy: ProtectPolicy) -> NetworkEpoch {
    let mut state = POLICY.write();
    let old = std::mem::replace(&mut *state, policy);
    let epoch = advance_network_epoch();
    drop(state);
    drop(old);
    epoch
}

#[derive(Debug, thiserror::Error)]
#[error("outbound socket refused: {0}")]
struct ProtectionError(#[source] io::Error);

fn protection_error(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), ProtectionError(error))
}

#[inline]
pub fn socket_protection_refused(error: &io::Error) -> bool {
    #[cfg(feature = "socket-protect")]
    {
        error
            .get_ref()
            .is_some_and(|cause| cause.is::<ProtectionError>())
    }
    #[cfg(not(feature = "socket-protect"))]
    {
        let _ = error;
        false
    }
}

#[inline]
pub fn has_socket_protection_error(error: &anyhow::Error) -> bool {
    #[cfg(feature = "socket-protect")]
    {
        error.chain().any(|e| {
            e.downcast_ref::<io::Error>()
                .is_some_and(socket_protection_refused)
        })
    }
    #[cfg(not(feature = "socket-protect"))]
    {
        let _ = error;
        false
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SocketAdmission {
    pub epoch: NetworkEpoch,
    #[cfg(feature = "socket-protect")]
    protected: bool,
}
impl SocketAdmission {
    #[inline]
    pub fn uses_protector(self) -> bool {
        #[cfg(feature = "socket-protect")]
        {
            self.protected
        }
        #[cfg(not(feature = "socket-protect"))]
        {
            false
        }
    }
}

/// `peer` names the only physical peer; pass `None` for a shared or roaming socket.
#[inline]
pub async fn open_outbound_socket(
    peer: Option<IpAddr>,
    domain: Domain,
    kind: Type,
    protocol: Option<Protocol>,
) -> io::Result<(Socket, SocketAdmission)> {
    #[cfg(feature = "socket-protect")]
    {
        let (policy, epoch) = {
            let state = POLICY.read();
            (state.clone(), current_network_epoch())
        };
        let protected = matches!(policy, ProtectPolicy::Active(_));
        let socket = match policy {
            ProtectPolicy::Inactive => Socket::new(domain, kind, protocol)?,
            ProtectPolicy::Active(protector) => tokio::task::spawn_blocking(move || {
                epoch.check()?;
                let socket = Socket::new(domain, kind, protocol)?;
                if !peer.is_some_and(|ip| ip.to_canonical().is_loopback()) {
                    protector
                        .protect(socket.as_raw_fd())
                        .map_err(protection_error)?;
                }
                Ok::<_, io::Error>(socket)
            })
            .await
            .map_err(|error| protection_error(io::Error::other(error)))??,
        };
        epoch.check()?;
        Ok((socket, SocketAdmission { epoch, protected }))
    }
    #[cfg(not(feature = "socket-protect"))]
    {
        let _ = peer;
        Ok((
            Socket::new(domain, kind, protocol)?,
            SocketAdmission {
                epoch: current_network_epoch(),
            },
        ))
    }
}
