//! Diagnostics from a failed syscall with an identified physical peer. Never a dial policy.

use std::{error::Error, io, net::IpAddr, sync::OnceLock};

#[derive(
    Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SocketOsError {
    PermissionDenied,
    NetworkUnreachable,
    HostUnreachable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhysicalSocketError {
    pub dialed_ip: IpAddr,
    pub os_error: SocketOsError,
}

impl PhysicalSocketError {
    /// Only call at a physical connect/send boundary, not at a readiness, bind or lookup error.
    pub fn from_syscall(peer: IpAddr, error: &io::Error) -> Option<Self> {
        let os_error = match error.kind() {
            io::ErrorKind::PermissionDenied => SocketOsError::PermissionDenied,
            io::ErrorKind::NetworkUnreachable => SocketOsError::NetworkUnreachable,
            io::ErrorKind::HostUnreachable => SocketOsError::HostUnreachable,
            _ => return None,
        };
        if error.raw_os_error().is_none() || crate::util::socket_protection_refused(error) {
            return None;
        }
        Some(Self {
            dialed_ip: peer.to_canonical(),
            os_error,
        })
    }

    /// Preserve the control error; only a qualifying syscall gets an attached fact.
    pub fn annotate(peer: IpAddr, error: io::Error) -> io::Error {
        match Self::from_syscall(peer, &error) {
            Some(fact) => error.with_fact(fact),
            None => error,
        }
    }

    pub fn extract(mut error: &(dyn Error + 'static)) -> Option<Self> {
        loop {
            if let Some(note) = error.downcast_ref::<SocketNote>() {
                return Some(note.fact);
            }
            if error.is::<Tunneled>() || crate::proxy::nonphysical_hop(error) {
                return None;
            }
            error = crate::proxy::next_cause(error)?;
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{cause}")]
struct SocketNote {
    fact: PhysicalSocketError,
    #[source]
    cause: anyhow::Error,
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Tunneled(#[source] anyhow::Error);

pub(crate) fn at_hop(index: usize, error: anyhow::Error) -> anyhow::Error {
    if index != 0 && PhysicalSocketError::extract(error.as_ref()).is_some() {
        Tunneled(error).into()
    } else {
        error
    }
}

/// Error adapter shared by the address scheduler and its standalone timing harness.
#[doc(hidden)]
pub trait RaceError: Sized {
    fn fact(&self) -> Option<PhysicalSocketError>;
    fn with_fact(self, fact: PhysicalSocketError) -> Self;
}

impl RaceError for io::Error {
    fn fact(&self) -> Option<PhysicalSocketError> {
        PhysicalSocketError::extract(self)
    }
    fn with_fact(self, fact: PhysicalSocketError) -> Self {
        io::Error::new(
            self.kind(),
            SocketNote {
                fact,
                cause: self.into(),
            },
        )
    }
}

impl RaceError for anyhow::Error {
    fn fact(&self) -> Option<PhysicalSocketError> {
        PhysicalSocketError::extract(self.as_ref())
    }
    fn with_fact(self, fact: PhysicalSocketError) -> Self {
        SocketNote { fact, cause: self }.into()
    }
}

/// Installed before traffic, shared by reload successors and DNS forks of just one plane.
#[derive(Default)]
pub struct SocketErrorObserver(OnceLock<Box<dyn Fn(PhysicalSocketError) + Send + Sync>>);

impl SocketErrorObserver {
    pub fn install(&self, observe: impl Fn(PhysicalSocketError) + Send + Sync + 'static) {
        assert!(
            self.0.set(Box::new(observe)).is_ok(),
            "socket observer already installed"
        );
    }

    pub fn report(&self, fact: PhysicalSocketError) {
        if let Some(observe) = self.0.get() {
            observe(fact);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::{ChainHopFailure, DialFailureScope, dial_failure_scope};

    #[test]
    fn chain_only_exposes_the_physical_entry_and_preserves_control_causes() {
        let ip = "::ffff:192.0.2.9".parse().unwrap();
        for index in [0, 1, 2] {
            let source =
                PhysicalSocketError::annotate(ip, io::Error::from_raw_os_error(libc::ENETUNREACH));
            assert_eq!(source.kind(), io::ErrorKind::NetworkUnreachable);
            let error = at_hop(index, anyhow::Error::from(source).context("carrier"));
            let fact = PhysicalSocketError::extract(error.as_ref());
            assert_eq!(
                fact.map(|f| f.dialed_ip),
                (index == 0).then_some(ip.to_canonical())
            );
            assert!(error.chain().any(|e| {
                e.downcast_ref::<io::Error>()
                    .is_some_and(|e| e.raw_os_error() == Some(libc::ENETUNREACH))
            }));
            let located = ChainHopFailure {
                hop: index,
                node: uuid::Uuid::nil(),
                error,
            };
            assert_eq!(PhysicalSocketError::extract(&located), fact);
            assert_eq!(
                dial_failure_scope(&located),
                if index == 0 {
                    DialFailureScope::Hop(0)
                } else {
                    DialFailureScope::Unattributed
                }
            );
        }
        for errno in [
            libc::ETIMEDOUT,
            libc::ENOBUFS,
            libc::EMSGSIZE,
            libc::EAGAIN,
            libc::ECANCELED,
            libc::ECONNREFUSED,
        ] {
            let err = PhysicalSocketError::annotate(ip, io::Error::from_raw_os_error(errno));
            assert_eq!(PhysicalSocketError::extract(&err), None);
            assert_eq!(err.raw_os_error(), Some(errno));
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tcp_broadcast_refusal_is_physical_but_resolver_refusal_is_not() {
        use crate::util::{TcpPeer, connect_marked_addr_observed};
        use std::net::SocketAddr;
        let addr = SocketAddr::from(([255; 4], 443));
        for peer in [TcpPeer::Direct, TcpPeer::Proxy, TcpPeer::Resolver] {
            let e =
                connect_marked_addr_observed(addr, None, std::time::Duration::from_secs(1), peer)
                    .await
                    .unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::NetworkUnreachable);
            assert_eq!(
                PhysicalSocketError::extract(&e).map(|fact| fact.dialed_ip),
                (peer != TcpPeer::Resolver).then_some(addr.ip())
            );
            assert_eq!(
                dial_failure_scope(&e),
                if peer == TcpPeer::Proxy {
                    DialFailureScope::Hop(0)
                } else {
                    DialFailureScope::Unattributed
                }
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn direct_udp_reports_the_denied_send_destination() {
        use crate::proxy::{PacketTransport, UdpSocketTransport};
        let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let target = ([255; 4], 53).into();
        let transport = UdpSocketTransport::new(std::sync::Arc::new(socket), target);
        let err = transport.send_packet(b"test").await.unwrap_err();
        assert_eq!(
            PhysicalSocketError::extract(&err),
            Some(PhysicalSocketError {
                dialed_ip: target.ip(),
                os_error: SocketOsError::PermissionDenied
            })
        );
    }
}
