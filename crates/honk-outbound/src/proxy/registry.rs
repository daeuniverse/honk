use honk_config::node::Node;
use honk_config::types::NodeProtocol;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use super::chain::ChainHandler;
use super::{
    DirectMark, MissingProtocolHandler, MultiTargetTransport, PacketOutbound, PacketRejection,
    PacketTransport, PreparedUdpTransport, ProtocolEntry, ProxyStream, RegisteredProtocol,
    SharedSourceContext, SharedSourceKey, SharedSourceOutbound, TcpOutbound, WarmOutcome,
    WarmRequirement, WarmableOutbound,
};
use crate::descriptor::{PROTOCOL_COUNT, protocol_index};

pub(super) type ProtocolTable = [Option<RegisteredProtocol>; PROTOCOL_COUNT];

pub struct ProxyRegistry {
    entries: ProtocolTable,
}

/// What a runtime-pinned dial goes through: a node of the generation, or a
/// route over the generation's hop runtimes.
#[derive(Clone, Copy, Debug)]
pub enum DialRef<'a> {
    Node(uuid::Uuid),
    Route(&'a honk_config::route::Route),
}

impl ProxyRegistry {
    pub fn new() -> Self {
        Self {
            entries: std::array::from_fn(|_| None),
        }
    }

    pub(crate) const fn builtin_protocol_available(protocol: NodeProtocol) -> bool {
        !matches!(protocol, NodeProtocol::VMess | NodeProtocol::VLess) || cfg!(feature = "rprx")
    }

    pub fn default_resolver() -> anyhow::Result<Self> {
        let mut registry = Self::new();
        RegisteredProtocol::install_stock(&mut registry);
        registry.register_chain();
        for entry in registry.entries.iter().flatten() {
            entry.validate_consistency();
        }
        Ok(registry)
    }

    pub(super) fn install(&mut self, handler: RegisteredProtocol) {
        self.entries[protocol_index(handler.protocol())].get_or_insert(handler);
    }

    pub fn register(&mut self, entry: ProtocolEntry) {
        self.install(RegisteredProtocol::Custom(Arc::new(entry)));
    }

    pub fn has_stock_direct(&self) -> bool {
        matches!(
            self.find(NodeProtocol::Direct),
            Some(RegisteredProtocol::Direct)
        )
    }

    /// The selected TCP dial can transfer its OS socket to a packet Direct worker.
    pub fn can_handoff_packet_direct(
        &self,
        generation: &crate::runtime::OutboundRuntimeRegistry,
        target: &crate::group::OwnedTarget,
    ) -> bool {
        target.route().is_none()
            && target.node.protocol() == NodeProtocol::Direct
            && self.has_stock_direct()
            && generation
                .get_ref(&target.node.id)
                .is_none_or(|runtime| runtime.node.protocol() == NodeProtocol::Direct)
    }

    /// The pinned proxy node whose successful single-hop dial can supply a worker carrier.
    pub fn plain_packet_relay_node<'a>(
        &self,
        generation: &'a crate::runtime::OutboundRuntimeRegistry,
        target: &crate::group::OwnedTarget,
    ) -> Option<&'a Arc<Node>> {
        if target.uses_route_evidence() || generation.is_shutdown() {
            return None;
        }
        let node = &generation.get_ref(&target.node.id)?.node;
        let protocol = node.protocol();
        if protocol != target.node.protocol() {
            return None;
        }
        #[cfg(target_os = "linux")]
        let tcp = || {
            node.transport()
                .is_some_and(|t| matches!(t.transport.as_str(), "" | "tcp"))
                && node
                    .tls()
                    .is_some_and(|t| t.effective_reality_public_key().is_ok())
        };
        match self.find(protocol)? {
            RegisteredProtocol::Socks5 => Some(node),
            #[cfg(target_os = "linux")]
            RegisteredProtocol::Trojan if tcp() && node.trojan() == target.node.trojan() => {
                Some(node)
            }
            #[cfg(all(target_os = "linux", feature = "rprx"))]
            RegisteredProtocol::VMess if tcp() && node.vmess() == target.node.vmess() => Some(node),
            #[cfg(target_os = "linux")]
            RegisteredProtocol::Shadowsocks
                if node.shadowsocks() == target.node.shadowsocks()
                    && node
                        .shadowsocks()
                        .is_some_and(|s| s.plugin.is_none() && s.plugin_opts.is_none()) =>
            {
                Some(node)
            }
            #[cfg(all(target_os = "linux", feature = "rprx"))]
            RegisteredProtocol::VLess(_)
                if node.vless() == target.node.vless()
                    && node.vless().is_some_and(|v| {
                        v.tcp_path() == honk_config::node::VlessTcpPath::Direct
                            && !v.is_encrypted()
                            && tcp()
                    }) =>
            {
                Some(node)
            }
            _ => None,
        }
    }

    pub(super) fn register_chain(&mut self) {
        self.install(RegisteredProtocol::Chain(Arc::new(ChainHandler::new(
            self.entries.clone(),
        ))));
    }

    fn chain(&self) -> Option<&ChainHandler> {
        match self.find(NodeProtocol::Chain)? {
            RegisteredProtocol::Chain(h) => Some(h),
            _ => None,
        }
    }

    pub fn find(&self, protocol: NodeProtocol) -> Option<&RegisteredProtocol> {
        self.entries[protocol_index(protocol)].as_ref()
    }

    /// Preflight the leaf against the installed handlers and return its
    /// packet handler and the node that owns destination-port policy.
    pub fn udp_probe_target<'a>(
        &self,
        generation: &'a crate::runtime::OutboundRuntimeRegistry,
        node: &'a Node,
    ) -> anyhow::Result<(&RegisteredProtocol, &'a Node)> {
        let protocol = node.protocol();
        let packet = self
            .find(protocol)
            .filter(|entry| entry.has_packet())
            .ok_or(MissingProtocolHandler(protocol))?;
        if protocol == NodeProtocol::Chain {
            let runtime = generation.admitted_chain_runtime_ref(node)?;
            let terminal = self
                .chain()
                .ok_or(MissingProtocolHandler(protocol))?
                .udp_terminal(runtime.chain_hops())?;
            return Ok((packet, terminal));
        }
        if !generation.udp_capable(node) {
            return Err(PacketRejection::Policy.into());
        }
        Ok((packet, node))
    }

    /// Resolve the actual framing node and its required handlers before resolving a probe target.
    pub fn udp_framing_node<'a>(
        &self,
        generation: &'a crate::runtime::OutboundRuntimeRegistry,
        target: DialRef<'_>,
    ) -> anyhow::Result<&'a Node> {
        match target {
            DialRef::Node(id) => {
                let runtime = generation.get_ref(&id).ok_or(PacketRejection::Cancelled)?;
                self.udp_probe_target(generation, &runtime.node)
                    .map(|(_, terminal)| terminal)
            }
            DialRef::Route(route) => {
                let runtime = generation
                    .route_runtime(route)
                    .ok_or(PacketRejection::Cancelled)?;
                let terminal = self
                    .chain()
                    .ok_or(MissingProtocolHandler(NodeProtocol::Chain))?
                    .udp_terminal(runtime.hops())?;
                Ok(&generation
                    .get_ref(&terminal.id)
                    .ok_or(PacketRejection::Cancelled)?
                    .node)
            }
        }
    }

    pub async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let protocol = node.protocol();
        let entry = self
            .find(protocol)
            .ok_or(MissingProtocolHandler(protocol))?;

        tracing::debug!(
            "Dialing {}:{} via {} ({})",
            target,
            protocol.as_str(),
            node.name,
            node.host()
        );

        entry
            .dial(node, target, target_domain, connect_timeout)
            .await
    }

    /// Dial through a generation-pinned node runtime, refusing a stream from a
    /// generation retired during the dial.
    pub async fn dial_runtime(
        &self,
        generation: Arc<crate::runtime::OutboundRuntimeRegistry>,
        node_id: uuid::Uuid,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        self.dial_generation(generation, node_id, |runtime, entry| {
            let tcp = entry;
            Ok(async move {
                tcp.dial_runtime(runtime, target, target_domain, connect_timeout)
                    .await
            })
        })
        .await
    }

    /// Dial a node or a route through the captured generation.
    pub async fn dial_ref(
        &self,
        generation: Arc<crate::runtime::OutboundRuntimeRegistry>,
        dial: DialRef<'_>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        match dial {
            DialRef::Node(node_id) => {
                self.dial_runtime(generation, node_id, target, target_domain, connect_timeout)
                    .await
            }
            DialRef::Route(route) => {
                self.dial_route(generation, route, target, target_domain, connect_timeout)
                    .await
            }
        }
    }

    /// After a fresh successful dial, whether its actual handler confirmed the target at open.
    pub fn confirms_target_on_open(
        &self,
        generation: &crate::runtime::OutboundRuntimeRegistry,
        target: DialRef<'_>,
    ) -> bool {
        if generation.is_shutdown() {
            return false;
        }
        match target {
            DialRef::Node(id) => generation
                .get_ref(&id)
                .and_then(|runtime| self.find(runtime.node.protocol()))
                .is_some_and(|entry| entry.confirms_target_on_open()),
            DialRef::Route(route) => {
                let Some(chain) = self.chain() else {
                    return false;
                };
                let mut handlers = route
                    .hops()
                    .iter()
                    .map(|id| chain.handler(generation.get_ref(id)?.node.protocol()));
                handlers
                    .next_back()
                    .flatten()
                    .is_some_and(|handler| handler.confirms_target_on_open())
                    && handlers.all(|handler| handler.is_some())
            }
        }
    }

    pub async fn dial_ephemeral_route_tcp(
        &self,
        guard: &crate::runtime::EphemeralRouteGuard,
        target: SocketAddr,
        timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        self.chain()
            .ok_or(MissingProtocolHandler(NodeProtocol::Chain))?
            .dial_route_tcp(guard.runtime(), target, None, timeout)
            .await
    }

    /// Dial a route over the captured generation's hop runtimes. The dial's
    /// tasks have no owner of their own; each hop scopes its own to its
    /// runtime, as for a configured chain.
    async fn dial_route(
        &self,
        generation: Arc<crate::runtime::OutboundRuntimeRegistry>,
        route: &honk_config::route::Route,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        if generation.is_shutdown() {
            anyhow::bail!("outbound runtime generation is shut down");
        }
        let chain = self
            .chain()
            .ok_or(MissingProtocolHandler(NodeProtocol::Chain))?;
        let runtime = generation
            .route_runtime(route)
            .ok_or_else(|| anyhow::anyhow!("route is not in runtime generation"))?;
        // The two task scopes borrow one dial; nesting its state by value grows every dial_ref.
        let dial =
            std::pin::pin!(chain.dial_route_tcp(&runtime, target, target_domain, connect_timeout));
        let result = generation
            .scope_dials(crate::runtime::scope_owner(None, dial))
            .await?;
        if generation.is_shutdown() {
            anyhow::bail!("outbound runtime generation shut down during dial");
        }
        Ok(result)
    }

    /// Dial a direct flow with a nonzero mark in the captured generation.
    pub async fn dial_runtime_marked(
        &self,
        generation: Arc<crate::runtime::OutboundRuntimeRegistry>,
        node_id: uuid::Uuid,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        mark: DirectMark,
    ) -> anyhow::Result<ProxyStream> {
        self.dial_generation(generation, node_id, |runtime, entry| {
            let tcp = entry;
            Ok(async move {
                tcp.dial_runtime_marked(runtime, target, target_domain, connect_timeout, mark)
                    .await
            })
        })
        .await
    }

    /// Shared admission for every runtime-pinned dial: `dial` validates the
    /// handler before the dial scope opens, and a generation retired while
    /// dialing never publishes its result.
    async fn dial_generation<'a, T, Fut>(
        &'a self,
        generation: Arc<crate::runtime::OutboundRuntimeRegistry>,
        node_id: uuid::Uuid,
        dial: impl FnOnce(
            Arc<crate::runtime::NodeRuntime>,
            &'a RegisteredProtocol,
        ) -> anyhow::Result<Fut>,
    ) -> anyhow::Result<T>
    where
        Fut: Future<Output = anyhow::Result<T>>,
    {
        if generation.is_shutdown() {
            anyhow::bail!("outbound runtime generation is shut down");
        }
        let runtime = generation
            .get(&node_id)
            .ok_or_else(|| anyhow::anyhow!("node {node_id} is not in runtime generation"))?;
        let protocol = runtime.node.protocol();
        let entry = self
            .find(protocol)
            .ok_or(MissingProtocolHandler(protocol))?;
        let quality = runtime.transport_quality();
        let dial = dial(Arc::clone(&runtime), entry)?;
        let result = generation
            .scope_dials(runtime.scope_tasks(quality.scope(dial)))
            .await?;
        if generation.is_shutdown() {
            anyhow::bail!("outbound runtime generation shut down during dial");
        }
        Ok(result)
    }

    async fn warm_retained(
        &self,
        generation: Arc<crate::runtime::OutboundRuntimeRegistry>,
        node_id: uuid::Uuid,
        connect_timeout: Duration,
        reason: crate::runtime::WarmRetention,
    ) -> anyhow::Result<WarmOutcome> {
        if generation.is_shutdown() {
            anyhow::bail!("outbound runtime generation is shut down");
        }
        let runtime = generation
            .get(&node_id)
            .ok_or_else(|| anyhow::anyhow!("node {node_id} is not in runtime generation"))?;
        let protocol = runtime.node.protocol();
        let entry = self
            .find(protocol)
            .ok_or_else(|| anyhow::anyhow!("No handler for protocol {:?}", protocol))?;
        if !entry.has_warmable() {
            return Ok(WarmOutcome::NotApplicable);
        }
        let requirement = match reason {
            crate::runtime::WarmRetention::Selector => WarmRequirement::Session,
            crate::runtime::WarmRetention::Udp => WarmRequirement::Udp,
        };
        if !crate::descriptor::descriptor(protocol).supports_warm(&runtime.node, requirement) {
            return Ok(WarmOutcome::NotApplicable);
        }
        let attempt = runtime.retain_warm(reason).await;
        if let Err(error) = generation
            .scope_dials(runtime.scope_tasks(entry.warm(
                Arc::clone(&runtime),
                connect_timeout,
                requirement,
            )))
            .await
        {
            attempt.rollback().await;
            return Err(error);
        }
        if generation.is_shutdown() {
            attempt.rollback().await;
            anyhow::bail!("outbound runtime generation shut down during warm-up");
        }
        attempt.commit();
        Ok(WarmOutcome::Ready)
    }

    /// Warm a selected node's reusable session in the captured generation.
    pub async fn warm_session(
        &self,
        generation: Arc<crate::runtime::OutboundRuntimeRegistry>,
        node_id: uuid::Uuid,
        connect_timeout: Duration,
    ) -> anyhow::Result<WarmOutcome> {
        self.warm_retained(
            generation,
            node_id,
            connect_timeout,
            crate::runtime::WarmRetention::Selector,
        )
        .await
    }

    /// Warm a UDP-capable node in the explicitly supplied runtime generation.
    pub async fn warm_udp(
        &self,
        generation: Arc<crate::runtime::OutboundRuntimeRegistry>,
        node_id: uuid::Uuid,
        connect_timeout: Duration,
    ) -> anyhow::Result<WarmOutcome> {
        self.warm_retained(
            generation,
            node_id,
            connect_timeout,
            crate::runtime::WarmRetention::Udp,
        )
        .await
    }

    /// Framed UDP transport for a flow, dispatching to the node's packet
    /// capability (see [`PacketOutbound::dial_udp_transport`]).
    pub async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let protocol = node.protocol();
        let entry = self
            .find(protocol)
            .ok_or(MissingProtocolHandler(protocol))?;
        if protocol != NodeProtocol::Block
            && !crate::descriptor::udp_target_allowed(node, target.port())
        {
            return Err(PacketRejection::Policy.into());
        }
        if protocol != NodeProtocol::Block
            && !crate::descriptor::carries_udp(crate::descriptor::UdpPath::Own(node))
        {
            anyhow::bail!("UDP not supported for protocol {}", protocol.as_str());
        }
        anyhow::ensure!(
            entry.has_packet(),
            "UDP not supported for protocol {}",
            protocol.as_str()
        );
        entry
            .dial_udp_transport(node, target, target_domain, connect_timeout)
            .await
    }

    /// Generation-pinned UDP over a route through group exits: its exit
    /// frames UDP over the prefix transport. The exit answers
    /// the destination-port policy, as the node that frames the UDP. A route
    /// never shares a source: its runtime is not a node of the generation.
    pub async fn dial_udp_route(
        &self,
        generation: Arc<crate::runtime::OutboundRuntimeRegistry>,
        route: &honk_config::route::Route,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let prepared = self
            .prepare_udp_route(
                generation.clone(),
                route,
                target,
                target_domain,
                connect_timeout,
                false,
            )
            .await?;
        let transport = prepared.commit().await?;
        if generation.is_shutdown() {
            anyhow::bail!("outbound runtime generation shut down during dial");
        }
        Ok(transport)
    }

    /// Defer publication of a physical carrier until this route wins selection.
    pub async fn prepare_udp_route(
        &self,
        generation: Arc<crate::runtime::OutboundRuntimeRegistry>,
        route: &honk_config::route::Route,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        speculative: bool,
    ) -> anyhow::Result<PreparedUdpTransport> {
        if generation.is_shutdown() {
            anyhow::bail!("outbound runtime generation is shut down");
        }
        let chain = self
            .chain()
            .ok_or(MissingProtocolHandler(NodeProtocol::Chain))?;
        let runtime = generation
            .route_runtime(route)
            .ok_or_else(|| anyhow::anyhow!("route is not in runtime generation"))?;
        let dial = std::pin::pin!(chain.prepare_route_udp(
            &runtime,
            target,
            target_domain,
            connect_timeout,
            speculative
        ));
        let result = generation
            .scope_dials(crate::runtime::scope_owner(None, dial))
            .await?;
        if generation.is_shutdown() {
            anyhow::bail!("outbound runtime generation shut down during dial");
        }
        Ok(result)
    }

    /// Prepare the stock per-flow UDP socket without registering it on a Tokio reactor.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub async fn prepare_direct_udp(
        &self,
        generation: Arc<crate::runtime::OutboundRuntimeRegistry>,
        winner: &crate::group::OwnedTarget,
        target: SocketAddr,
        mark: Option<DirectMark>,
    ) -> anyhow::Result<Option<super::direct::DirectUdpCandidate>> {
        if !self.has_stock_direct()
            || winner.node.protocol() != NodeProtocol::Direct
            || winner.uses_route_evidence()
            || winner.node.chain_hops().is_some()
            || self.has_shared_source(NodeProtocol::Direct)
        {
            return Ok(None);
        }
        self.dial_generation(Arc::clone(&generation), winner.node.id, |runtime, entry| {
            anyhow::ensure!(
                runtime.node.protocol() == NodeProtocol::Direct
                    && runtime.node.chain_hops().is_none(),
                "Direct UDP node differs from captured runtime"
            );
            Self::packet_for_runtime(&runtime, entry, target.port())?;
            Ok(async move {
                Ok(Some(
                    super::direct::DirectUdpCandidate::bind(generation, target, mark).await?,
                ))
            })
        })
        .await
    }

    /// Generation-pinned framed UDP transport for an authoritative flow.
    pub async fn dial_udp_transport_runtime(
        &self,
        generation: Arc<crate::runtime::OutboundRuntimeRegistry>,
        node_id: uuid::Uuid,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        self.dial_generation(generation, node_id, |runtime, entry| {
            let packet = Self::packet_for_runtime(&runtime, entry, target.port())?;
            Ok(async move {
                packet
                    .dial_udp_transport_runtime(runtime, target, target_domain, connect_timeout)
                    .await
            })
        })
        .await
    }

    /// Generation-pinned direct UDP flow with a nonzero rule mark.
    pub async fn dial_udp_transport_runtime_marked(
        &self,
        generation: Arc<crate::runtime::OutboundRuntimeRegistry>,
        node_id: uuid::Uuid,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        mark: DirectMark,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        self.dial_generation(generation, node_id, |runtime, entry| {
            let packet = Self::packet_for_runtime(&runtime, entry, target.port())?;
            Ok(async move {
                packet
                    .dial_udp_transport_runtime_marked(
                        runtime,
                        target,
                        target_domain,
                        connect_timeout,
                        mark,
                    )
                    .await
            })
        })
        .await
    }

    /// Speculatively prepare a framed UDP transport for a Cold URLTest
    /// candidate. Ordinary dial behavior remains available through
    /// [`Self::dial_udp_transport`] for authoritative paths.
    pub async fn dial_udp_transport_speculative(
        &self,
        generation: Arc<crate::runtime::OutboundRuntimeRegistry>,
        node_id: uuid::Uuid,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<PreparedUdpTransport> {
        let (runtime, packet) = self.packet_runtime(&generation, node_id, target.port())?;
        let prepared = generation
            .scope_dials(runtime.scope_tasks(runtime.transport_quality().scope(
                packet.dial_udp_transport_speculative_runtime(
                    Arc::clone(&runtime),
                    target,
                    target_domain,
                    connect_timeout,
                ),
            )))
            .await?;
        if generation.is_shutdown() {
            anyhow::bail!("outbound runtime generation shut down during UDP preparation");
        }
        Ok(prepared)
    }

    /// Whether `protocol`'s registered entry serves the core `Shared` source
    /// transport, so one association carries every destination of a source.
    pub fn has_shared_source(&self, protocol: NodeProtocol) -> bool {
        self.find(protocol).is_some_and(|entry| entry.has_shared())
    }

    /// [`Self::has_shared_source`] for a captured runtime. A chain shares
    /// one association only through an exit with a compatible shared source.
    pub fn has_shared_source_for(&self, runtime: &crate::runtime::NodeRuntime) -> bool {
        let protocol = runtime.node.protocol();
        if protocol != NodeProtocol::Chain {
            return self.has_shared_source(protocol)
                && runtime.node.vmess().is_none_or(|v| v.udp_enabled());
        }
        runtime.udp_capable
            && runtime.chain_hops().last().is_some_and(|exit| {
                if exit.node.protocol() == NodeProtocol::SS {
                    return self.chain().is_some_and(|chain| {
                        chain.udp_handlers(runtime.chain_hops(), true).is_ok()
                    });
                }
                self.find(exit.node.protocol())
                    .is_some_and(|entry| entry.has_tunneled_shared())
            })
    }

    pub fn shared_source_key(
        &self,
        runtime: &crate::runtime::NodeRuntime,
        port: u16,
    ) -> Option<SharedSourceKey> {
        if runtime.node.protocol() == NodeProtocol::Chain && !self.has_shared_source_for(runtime) {
            return None;
        }
        self.find(runtime.node.protocol())?
            .leaf_shared_source_key(&runtime.node, port)
    }

    /// Shared-source association for a captured runtime. The caller owns the
    /// generation dial scope (see `dial_udp_transport_speculative`); this
    /// applies the packet capability and policy checks of ordinary UDP dials.
    pub async fn prepare_shared_source(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        speculative: bool,
        context: SharedSourceContext,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        let protocol = runtime.node.protocol();
        let entry = self
            .find(protocol)
            .ok_or(MissingProtocolHandler(protocol))?;
        Self::packet_for_runtime(&runtime, entry, target.port())?;
        let shared = entry.has_shared().then_some(entry).ok_or_else(|| {
            anyhow::anyhow!(
                "shared UDP source not supported for protocol {}",
                protocol.as_str()
            )
        })?;
        shared
            .prepare_shared_source(
                runtime,
                target,
                target_domain,
                connect_timeout,
                speculative,
                context,
            )
            .await
    }

    fn packet_runtime(
        &self,
        generation: &Arc<crate::runtime::OutboundRuntimeRegistry>,
        node_id: uuid::Uuid,
        target_port: u16,
    ) -> anyhow::Result<(Arc<crate::runtime::NodeRuntime>, &RegisteredProtocol)> {
        if generation.is_shutdown() {
            anyhow::bail!("outbound runtime generation is shut down");
        }
        let runtime = generation
            .get(&node_id)
            .ok_or_else(|| anyhow::anyhow!("node {node_id} is not in runtime generation"))?;
        let protocol = runtime.node.protocol();
        let entry = self
            .find(protocol)
            .ok_or(MissingProtocolHandler(protocol))?;
        let packet = Self::packet_for_runtime(&runtime, entry, target_port)?;
        Ok((runtime, packet))
    }

    pub(super) fn packet_for_runtime<'a>(
        runtime: &crate::runtime::NodeRuntime,
        entry: &'a RegisteredProtocol,
        target_port: u16,
    ) -> anyhow::Result<&'a RegisteredProtocol> {
        let protocol = runtime.node.protocol();
        if protocol != NodeProtocol::Block
            && !crate::descriptor::udp_target_allowed(&runtime.node, target_port)
        {
            return Err(PacketRejection::Policy.into());
        }
        if protocol != NodeProtocol::Block && !runtime.udp_capable {
            if protocol == NodeProtocol::Chain {
                return Err(PacketRejection::Policy.into());
            }
            anyhow::bail!("UDP not supported for protocol {}", protocol.as_str());
        }
        entry
            .has_packet()
            .then_some(entry)
            .ok_or_else(|| anyhow::anyhow!("UDP not supported for protocol {}", protocol.as_str()))
    }

    pub fn handler_count(&self) -> usize {
        self.entries.iter().flatten().count()
    }
}

impl Default for ProxyRegistry {
    fn default() -> Self {
        Self::new()
    }
}
