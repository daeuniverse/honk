use super::{CHUNK_MAX_LEN, FrameBudget, Session, VmessHandler, VmessStream, uuid};
use crate::proxy::uot::{self, stream::StreamUotTransport};
use crate::proxy::{
    AsyncReadWrite, MultiTargetTransport, PacketOutbound, PacketRejection, PacketTransport,
    PreparedUdpTransport, SharedSourceOutbound, TunnelDialOptions, TunnelUnsupported, chain,
    transport,
};
use crate::runtime::NodeRuntime;
use async_trait::async_trait;
use honk_config::node::Node;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// Validate the complete destination before acquiring a carrier. Only the
/// magic-address header is sent at open; setup belongs to the first datagram.
struct UotRequest {
    header: (Vec<u8>, Session),
    target: SocketAddr,
    domain: Option<Box<str>>,
    setup: bytes::Bytes,
}

impl UotRequest {
    fn new(
        node: &Node,
        target: SocketAddr,
        domain: Option<&str>,
        tunneled: bool,
    ) -> anyhow::Result<Self> {
        let setup = uot::request(false, target, domain)?;
        let header = VmessHandler::request_header(
            uuid(node)?.as_bytes(),
            SocketAddr::from(([0; 4], 0)),
            Some(uot::MAGIC_ADDRESS),
            tunneled,
        )?;
        Ok(Self {
            header,
            target,
            domain: domain.map(Into::into),
            setup,
        })
    }

    fn prepare(
        self,
        runtime: Option<&Arc<NodeRuntime>>,
        carrier: Box<dyn AsyncReadWrite>,
        handoff: Option<bool>,
        exit: Option<chain::UdpExit>,
        preparation: transport::TransportPreparation,
    ) -> impl FnOnce() -> anyhow::Result<Arc<StreamUotTransport>> + use<> {
        let commit = NodeRuntime::guard_preparation(runtime, move || {
            self.start(carrier, handoff, exit, preparation)
        });
        move || commit().ok_or(PacketRejection::Cancelled)?
    }

    fn start(
        self,
        carrier: Box<dyn AsyncReadWrite>,
        handoff: Option<bool>,
        exit: Option<chain::UdpExit>,
        preparation: transport::TransportPreparation,
    ) -> anyhow::Result<Arc<StreamUotTransport>> {
        let budget = Arc::new(FrameBudget::new(usize::from(u16::MAX) * CHUNK_MAX_LEN));
        preparation.commit()?;
        let stream = VmessStream::new(carrier, self.header, Some(budget.clone()))?;
        let mut stream: Box<dyn AsyncReadWrite> = Box::new(stream);
        if let Some(exit) = exit {
            stream = chain::hop_carrier(exit.index, stream, true, false);
        }
        Ok(Arc::new(
            StreamUotTransport::new(
                stream,
                self.target,
                self.domain,
                self.setup,
                exit.map(|e| e.tls_handoff).or(handoff),
            )
            .bounded(budget, exit),
        ))
    }
}

impl VmessHandler {
    async fn prepare_uot_stream<T: ?Sized + Send + Sync + 'static>(
        node: &Node,
        runtime: Option<&Arc<NodeRuntime>>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
        project: fn(Arc<StreamUotTransport>) -> Arc<T>,
    ) -> anyhow::Result<PreparedUdpTransport<T>> {
        anyhow::ensure!(
            node.vmess().unwrap().udp_enabled(),
            "UDP not supported for this VMess node"
        );
        let request = UotRequest::new(node, target, domain, false)?;
        let (carrier, preparation) =
            transport::prepare_transport(node, runtime, None, timeout).await?;
        let handoff = chain::native_udp_writer_handoff(node);
        let start = request.prepare(runtime, carrier, handoff, None, preparation);
        Ok(PreparedUdpTransport::new(
            async move { start().map(project) },
        ))
    }

    pub(in crate::proxy) async fn prepare_uot_over(
        node: &Node,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        domain: Option<&str>,
        options: TunnelDialOptions,
        exit: Option<chain::UdpExit>,
    ) -> anyhow::Result<impl FnOnce() -> anyhow::Result<Arc<StreamUotTransport>> + use<>> {
        if !node.supports_tunneled_udp() {
            return Err(TunnelUnsupported("vmess udp").into());
        }
        let request = UotRequest::new(node, target, domain, true)?;
        let carrier = transport::wrap_tunnel(node, carrier, options).await?;
        let preparation = transport::TransportPreparation::none();
        Ok(request.prepare(None, carrier, None, exit, preparation))
    }
}

#[async_trait]
impl PacketOutbound for VmessHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        Self::prepare_uot_stream(node, None, target, domain, timeout, |t| {
            t as Arc<dyn PacketTransport>
        })
        .await?
        .commit()
        .await
    }

    async fn dial_udp_transport_runtime(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        self.dial_udp_transport_speculative_runtime(runtime, target, domain, timeout)
            .await?
            .commit()
            .await
    }

    async fn dial_udp_transport_speculative_runtime(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<PreparedUdpTransport> {
        Self::prepare_uot_stream(
            &runtime.node,
            Some(&runtime),
            target,
            domain,
            timeout,
            |t| t as Arc<dyn PacketTransport>,
        )
        .await
    }

    async fn dial_udp_over(
        &self,
        runtime: Arc<NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let start =
            Self::prepare_uot_over(&runtime.node, carrier, target, domain, options, None).await?;
        Ok(start()?)
    }
}

#[async_trait]
impl SharedSourceOutbound for VmessHandler {
    async fn prepare_shared_source(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
        _speculative: bool,
        _context: crate::proxy::SharedSourceContext,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        Self::prepare_uot_stream(
            &runtime.node,
            Some(&runtime),
            target,
            domain,
            timeout,
            |t| t as Arc<dyn MultiTargetTransport>,
        )
        .await
    }

    async fn prepare_shared_source_over(
        &self,
        runtime: Arc<NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<Arc<dyn MultiTargetTransport>> {
        let start =
            Self::prepare_uot_over(&runtime.node, carrier, target, domain, options, None).await?;
        Ok(start()?)
    }
}
