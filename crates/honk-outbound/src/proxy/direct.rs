//! Bypass handler that connects directly without a proxy.

use async_trait::async_trait;
use honk_config::node::Node;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tracing::debug;

use super::{
    PacketOutbound, PacketTransport, ProbeableOutbound, ProxyStream, TcpOutbound,
    UdpSocketTransport,
};

/// Host-visible purpose of a new physical socket, independent of routing marks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SocketPurpose {
    #[default]
    ProxyOrControl,
    RuleDirect,
    AppDirect,
}

#[cfg(feature = "socket-protect")]
tokio::task_local! { static PURPOSE: SocketPurpose; }

impl SocketPurpose {
    /// Scope the actual dial or bind (including direct DNS), not the routing task.
    /// Spawned tasks must carry and scope their own purpose explicitly.
    #[cfg(feature = "socket-protect")]
    pub async fn scope<F: Future>(self, operation: F) -> F::Output {
        PURPOSE.scope(self, operation).await
    }

    #[cfg(feature = "socket-protect")]
    pub(crate) fn current() -> Self {
        PURPOSE.try_with(|purpose| *purpose).unwrap_or_default()
    }

    #[inline]
    fn direct<F: Future>(operation: F) -> impl Future<Output = F::Output> {
        #[cfg(feature = "socket-protect")]
        let operation = PURPOSE
            .try_with(|purpose| *purpose)
            .unwrap_or(Self::RuleDirect)
            .scope(operation);
        operation
    }
}

/// A direct rule's nonzero policy-routing mark; an unmarked direct flow uses the global mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DirectMark(std::num::NonZeroU32);

impl DirectMark {
    /// `None` for `0`, the configuration's "no mark" value.
    pub fn new(mark: u32) -> Option<Self> {
        std::num::NonZeroU32::new(mark).map(Self)
    }

    /// The configured low-30-bit policy value.
    pub fn get(self) -> u32 {
        self.0.get()
    }

    /// Socket/skb mark: the rule mark plus the datapath's final-classification flag.
    pub fn socket_mark(self) -> u32 {
        self.get() | honk_ebpf_common::CLASSIFIED_MARK
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct DirectUdpCandidate {
    socket: std::net::UdpSocket,
    target: SocketAddr,
    #[cfg(target_os = "linux")]
    mark: u32,
    admission: crate::util::SocketAdmission,
    generation: Arc<crate::runtime::OutboundRuntimeRegistry>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl DirectUdpCandidate {
    pub(super) async fn bind(
        generation: Arc<crate::runtime::OutboundRuntimeRegistry>,
        target: SocketAddr,
        mark: Option<DirectMark>,
    ) -> std::io::Result<Self> {
        let (socket, _mark, admission) = bind_udp(target, mark).await?;
        #[cfg(target_os = "android")]
        if !admission.uses_protector() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Android Direct UDP requires an active socket protector",
            ));
        }
        udp_transport_ready();
        Ok(Self {
            socket,
            target,
            #[cfg(target_os = "linux")]
            mark: _mark,
            admission,
            generation,
        })
    }

    pub fn socket(&self) -> &std::net::UdpSocket {
        &self.socket
    }

    pub fn target(&self) -> SocketAddr {
        self.target
    }

    pub fn verified_for(&self, generation: &Arc<crate::runtime::OutboundRuntimeRegistry>) -> bool {
        Arc::ptr_eq(generation, &self.generation)
            && !generation.is_shutdown()
            && self.admission.epoch.is_current()
            && {
                #[cfg(target_os = "linux")]
                {
                    self.admission.uses_protector()
                        || socket2::SockRef::from(&self.socket).mark().ok() == Some(self.mark)
                }
                #[cfg(not(target_os = "linux"))]
                {
                    self.admission.uses_protector()
                }
            }
    }

    /// A protected candidate cannot fall back to Tokio for a different route or network.
    pub fn check_handoff(
        &self,
        generation: &Arc<crate::runtime::OutboundRuntimeRegistry>,
        target: SocketAddr,
    ) -> std::io::Result<()> {
        self.admission.epoch.check()?;
        if self.admission.uses_protector()
            && (self.target != target
                || !Arc::ptr_eq(generation, &self.generation)
                || generation.is_shutdown())
        {
            return Err(std::io::Error::other(
                "protected UDP socket belongs to a different route",
            ));
        }
        Ok(())
    }

    /// Registration was refused before any send. Move the same file description into Tokio.
    pub fn into_transport(self) -> std::io::Result<Arc<UdpSocketTransport>> {
        self.admission.epoch.check()?;
        udp_transport(self.socket, self.target)
    }
}

async fn bind_udp(
    target: SocketAddr,
    mark: Option<DirectMark>,
) -> std::io::Result<(std::net::UdpSocket, u32, crate::util::SocketAdmission)> {
    debug!("Direct UDP to {}", target);
    let ip = if target.is_ipv4() {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    };
    let mark = mark.map_or_else(crate::util::bypass_mark, DirectMark::socket_mark);
    let (fd, admission) = SocketPurpose::direct(crate::util::marked_udp_socket_with_mark(
        SocketAddr::new(ip, 0),
        Some(target.ip()),
        mark,
    ))
    .await?;
    Ok((fd, mark, admission))
}

fn udp_transport(
    socket: std::net::UdpSocket,
    target: SocketAddr,
) -> std::io::Result<Arc<UdpSocketTransport>> {
    let socket = tokio::net::UdpSocket::from_std(socket)?;
    Ok(Arc::new(UdpSocketTransport::new(Arc::new(socket), target)))
}

fn udp_transport_ready() {
    crate::runtime::flow_observation::milestone(
        crate::runtime::flow_observation::Milestone::TransportReady,
    );
}

#[derive(Default)]
pub struct DirectHandler;

impl DirectHandler {
    pub fn new() -> Self {
        Self
    }

    /// A routed mark replaces, rather than augments, the global bypass mark.
    pub(crate) async fn dial_marked(
        target: SocketAddr,
        mark: Option<DirectMark>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        debug!("Direct dial to {}", target);
        let mark = mark.map_or_else(crate::util::bypass_mark, DirectMark::socket_mark);
        let stream = crate::runtime::admit_physical_dial(SocketPurpose::direct(
            crate::util::connect_marked_addr(target, Some(mark), connect_timeout),
        ))
        .await?;
        {
            crate::runtime::flow_observation::milestone(
                crate::runtime::flow_observation::Milestone::TransportReady,
            );
            crate::runtime::flow_observation::milestone(
                crate::runtime::flow_observation::Milestone::TargetConfirmed,
            );
        }
        Ok(ProxyStream::new(Box::new(stream), target, None))
    }

    /// Create an unpooled direct UDP flow with its mark set before the first send.
    pub(crate) async fn dial_udp_marked(
        target: SocketAddr,
        mark: Option<DirectMark>,
    ) -> anyhow::Result<Arc<UdpSocketTransport>> {
        let (socket, _, _) = bind_udp(target, mark).await?;
        let transport = udp_transport(socket, target)?;
        udp_transport_ready();
        Ok(transport)
    }
}

#[async_trait]
impl TcpOutbound for DirectHandler {
    async fn dial(
        &self,
        _node: &Node,
        target: SocketAddr,
        _target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        Self::dial_marked(target, None, connect_timeout).await
    }

    async fn dial_runtime_marked(
        &self,
        _runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        _target_domain: Option<&str>,
        connect_timeout: Duration,
        mark: DirectMark,
    ) -> anyhow::Result<ProxyStream> {
        Self::dial_marked(target, Some(mark), connect_timeout).await
    }
}

#[async_trait]
impl PacketOutbound for DirectHandler {
    async fn dial_udp_transport(
        &self,
        _node: &Node,
        target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        Ok(Self::dial_udp_marked(target, None).await?)
    }

    async fn dial_udp_transport_runtime_marked(
        &self,
        _runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
        mark: DirectMark,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        Ok(Self::dial_udp_marked(target, Some(mark)).await?)
    }
}

#[async_trait]
impl ProbeableOutbound for DirectHandler {
    async fn test_connectivity(&self, _node: &Node) -> bool {
        // Direct always "works" - connectivity depends on the actual target
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn direct_connect_respects_one_physical_dial_permit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                listener.accept().await.unwrap();
            }
        });
        let generation = Arc::new(
            crate::runtime::OutboundRuntimeRegistry::build_reusing(&[], 1, None)
                .unwrap()
                .0,
        );
        let ready = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let first = tokio::spawn({
            let generation = Arc::clone(&generation);
            let ready = Arc::clone(&ready);
            let release = Arc::clone(&release);
            async move {
                generation
                    .scope_dials(async {
                        let _stream = DirectHandler::new()
                            .dial(&Node::default(), addr, None, Duration::from_secs(1))
                            .await
                            .unwrap();
                        ready.notify_one();
                        release.notified().await;
                    })
                    .await;
            }
        });
        ready.notified().await;

        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                generation.scope_dials(DirectHandler::new().dial(
                    &Node::default(),
                    addr,
                    None,
                    Duration::from_secs(1),
                )),
            )
            .await
            .is_err()
        );

        release.notify_one();
        first.await.unwrap();
        generation
            .scope_dials(DirectHandler::new().dial(
                &Node::default(),
                addr,
                None,
                Duration::from_secs(1),
            ))
            .await
            .unwrap();
        server.await.unwrap();
    }
}
