//! Physical socket admission. A network transition invalidates work begun under the old policy.
use socket2::{Domain, Protocol, Socket, Type};
use std::{io, net::IpAddr};

#[cfg(feature = "socket-protect")]
use crate::{bootstrap::NetworkResolver, proxy::SocketPurpose};
#[cfg(feature = "socket-protect")]
use std::{
    os::fd::{AsRawFd, RawFd},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

#[cfg(feature = "socket-protect")]
pub trait SocketProtector: Send + Sync + 'static {
    /// Called on a blocking thread with a borrowed, unbound socket. An error refuses the dial.
    fn protect(&self, fd: RawFd) -> io::Result<()>;

    /// Protect the borrowed fd and, for AppDirect, also bind it to the host's
    /// underlying network. Legacy protectors cannot guarantee such a binding.
    fn protect_for(&self, fd: RawFd, purpose: SocketPurpose) -> io::Result<()> {
        if purpose == SocketPurpose::AppDirect {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "AppDirect requires network binding",
            ));
        }
        self.protect(fd)
    }
}

#[cfg(feature = "socket-protect")]
#[derive(Clone, Default)]
pub enum ProtectPolicy {
    #[default]
    Inactive,
    Active(Arc<dyn SocketProtector>),
}

#[cfg(feature = "socket-protect")]
struct Policy {
    sockets: ProtectPolicy,
    engine: Option<NetworkResolver>,
    tunnel: Option<NetworkResolver>,
    tunnel_generation: u64,
}

#[cfg(feature = "socket-protect")]
static POLICY: parking_lot::RwLock<Policy> = parking_lot::RwLock::new(Policy {
    sockets: ProtectPolicy::Inactive,
    engine: None,
    tunnel: None,
    tunnel_generation: 0,
});
#[cfg(feature = "socket-protect")]
static DISABLE_IPV6: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "socket-protect")]
static EPOCH: AtomicU64 = AtomicU64::new(0);
// Lock order: TRANSITION -> POLICY -> ADDRESS_HEALTH (leaf). A pinned connect
// poll takes the ordinary policy snapshot too. No guard is held while a host
// callback is awaited.
#[cfg(feature = "socket-protect")]
static TRANSITION: parking_lot::RwLock<()> = parking_lot::RwLock::new(());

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
    /// Serialize a short, synchronous action (a connect poll or a sample
    /// publication) with changes of the network that selected its address.
    /// Never wait for I/O or change the policy inside `action`.
    #[inline]
    pub fn with_current<T>(self, action: impl FnOnce() -> T) -> io::Result<T> {
        #[cfg(feature = "socket-protect")]
        let _transition = TRANSITION.read();
        self.check()?;
        Ok(action())
    }

    #[inline]
    pub fn check(self) -> io::Result<()> {
        if self.is_current() {
            Ok(())
        } else {
            Err(protection_error(io::Error::new(
                io::ErrorKind::Interrupted,
                "network changed during outbound setup",
            )))
        }
    }
}

#[cfg(feature = "socket-protect")]
pub fn advance_network_epoch() -> NetworkEpoch {
    advance_locked(TRANSITION.write())
}

#[cfg(feature = "socket-protect")]
fn advance_locked(_transition: parking_lot::RwLockWriteGuard<'_, ()>) -> NetworkEpoch {
    let previous = EPOCH
        .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_add(1))
        .expect("network epoch exhausted");
    crate::address_race::clear_address_health();
    NetworkEpoch(previous + 1)
}

#[cfg(feature = "socket-protect")]
pub fn set_protect_policy(policy: ProtectPolicy) -> NetworkEpoch {
    policy.install(None, false)
}

/// Owned RAII lease for an installed socket protection policy. Dropping or
/// withdrawing restores `ProtectPolicy::Inactive` only if no newer installation
/// superseded it.
#[cfg(feature = "socket-protect")]
#[derive(Debug)]
pub struct ProtectLease {
    generation: u64,
}

#[cfg(feature = "socket-protect")]
impl ProtectLease {
    fn withdraw_inner(&mut self) {
        let generation = std::mem::replace(&mut self.generation, 0);
        if generation == 0 {
            return;
        }
        let transition = TRANSITION.write();
        let mut state = POLICY.write();
        if state.tunnel_generation != generation {
            return;
        }
        DISABLE_IPV6.store(false, Ordering::Release);
        let old = std::mem::replace(&mut state.sockets, ProtectPolicy::Inactive);
        let previous = state.tunnel.take();
        state.tunnel_generation = state
            .tunnel_generation
            .checked_add(1)
            .expect("tunnel generation exhausted");
        advance_locked(transition);
        drop(state);
        drop((old, previous));
    }

    pub fn withdraw(mut self) {
        self.withdraw_inner();
    }
}

#[cfg(feature = "socket-protect")]
impl Drop for ProtectLease {
    fn drop(&mut self) {
        self.withdraw_inner();
    }
}

#[cfg(feature = "socket-protect")]
impl ProtectPolicy {
    /// Install the engine default, inherited unless a tunnel overrides it.
    pub fn set_engine_resolver(resolver: Option<NetworkResolver>) {
        let transition = TRANSITION.write();
        let mut state = POLICY.write();
        let old = std::mem::replace(&mut state.engine, resolver);
        advance_locked(transition);
        drop(state);
        drop(old);
    }

    fn install_inner(
        self,
        resolver: Option<NetworkResolver>,
        disable_ipv6: bool,
    ) -> (NetworkEpoch, u64) {
        let transition = TRANSITION.write();
        let mut state = POLICY.write();
        let active = matches!(self, Self::Active(_));
        DISABLE_IPV6.store(active && disable_ipv6, Ordering::Release);
        let old = std::mem::replace(&mut state.sockets, self);
        let previous = std::mem::replace(&mut state.tunnel, if active { resolver } else { None });
        state.tunnel_generation = state
            .tunnel_generation
            .checked_add(1)
            .expect("tunnel generation exhausted");
        let generation = if active { state.tunnel_generation } else { 0 };
        let epoch = advance_locked(transition);
        drop(state);
        drop((old, previous));
        (epoch, generation)
    }

    /// Switch socket and resolver authority together. Inactive restores the
    /// engine default even when a packet worker exits without an explicit stop.
    pub fn install(self, resolver: Option<NetworkResolver>, disable_ipv6: bool) -> NetworkEpoch {
        self.install_inner(resolver, disable_ipv6).0
    }

    /// Install socket and resolver authority together and return a generation-bound
    /// RAII lease that withdraws protection on drop unless superseded.
    pub fn install_lease(
        self,
        resolver: Option<NetworkResolver>,
        disable_ipv6: bool,
    ) -> (NetworkEpoch, ProtectLease) {
        let (epoch, generation) = self.install_inner(resolver, disable_ipv6);
        (epoch, ProtectLease { generation })
    }

    pub(crate) fn resolver() -> Option<(NetworkResolver, NetworkEpoch)> {
        let state = POLICY.read();
        let resolver = state.tunnel.as_ref().or(state.engine.as_ref())?;
        Some((Arc::clone(resolver), current_network_epoch()))
    }

    #[inline]
    pub(crate) fn ipv4_only() -> bool {
        DISABLE_IPV6.load(Ordering::Acquire)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("outbound socket refused: {source}")]
pub(crate) struct ProtectionError {
    #[source]
    pub(crate) source: io::Error,
    pub(crate) ipv6_disabled: bool,
}

fn protection_error(source: io::Error) -> io::Error {
    io::Error::new(
        source.kind(),
        ProtectionError {
            source,
            ipv6_disabled: false,
        },
    )
}

pub(crate) fn ipv6_disabled_error(source: io::Error) -> io::Error {
    io::Error::new(
        source.kind(),
        ProtectionError {
            source,
            ipv6_disabled: true,
        },
    )
}

#[inline]
pub fn socket_protection_refused(error: &io::Error) -> bool {
    cfg!(feature = "socket-protect") && crate::proxy::find_cause::<ProtectionError>(error).is_some()
}

#[inline]
pub fn has_socket_protection_error(error: &anyhow::Error) -> bool {
    cfg!(feature = "socket-protect")
        && crate::proxy::find_cause::<ProtectionError>(error.as_ref()).is_some()
}

/// True for protector or network-epoch refusals that should abort multi-target
/// fallback, excluding IPv6-only tunnel gates so IPv4 fallbacks still run.
#[inline]
pub fn socket_protection_terminal(error: &(dyn std::error::Error + 'static)) -> bool {
    cfg!(feature = "socket-protect")
        && crate::proxy::find_cause::<ProtectionError>(error).is_some_and(|e| !e.ipv6_disabled)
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
        return self.protected;
        #[cfg(not(feature = "socket-protect"))]
        false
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
            if domain == Domain::IPV6 && DISABLE_IPV6.load(Ordering::Relaxed) {
                return Err(ipv6_disabled_error(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "IPv6 outbound sockets disabled for this tunnel",
                )));
            }
            (state.sockets.clone(), current_network_epoch())
        };
        let purpose = SocketPurpose::current();
        let loopback = peer.is_some_and(|ip| ip.to_canonical().is_loopback());
        let protected = matches!(policy, ProtectPolicy::Active(_));
        let socket = match policy {
            ProtectPolicy::Inactive if purpose == SocketPurpose::AppDirect && !loopback => {
                return Err(protection_error(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "AppDirect requires an active network",
                )));
            }
            ProtectPolicy::Inactive => Socket::new(domain, kind, protocol)?,
            ProtectPolicy::Active(protector) => tokio::task::spawn_blocking(move || {
                epoch.check()?;
                let socket = Socket::new(domain, kind, protocol)?;
                if !loopback {
                    protector
                        .protect_for(socket.as_raw_fd(), purpose)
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
