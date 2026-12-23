use super::chain::ChainHandler;
use super::{
    AsyncReadWrite, DirectMark, MultiTargetTransport, PacketOutbound, PacketTransport,
    PreparedUdpTransport, ProbeableOutbound, ProxyStream, SharedSourceContext,
    SharedSourceOutbound, TcpOutbound, TunnelDialOptions, TunnelUnsupported, WarmRequirement,
    WarmableOutbound,
};
use crate::runtime::NodeRuntime;
use futures_util::future::BoxFuture;
use honk_config::{node::Node, types::NodeProtocol};
use std::{net::SocketAddr, sync::Arc, time::Duration};

/// Explicit capabilities supplied by an external handler. Built-ins do not allocate these slots.
pub struct ProtocolEntry {
    protocol: NodeProtocol,
    tcp: Arc<dyn TcpOutbound>,
    packet: Option<Arc<dyn PacketOutbound>>,
    /// Frames packets on a stream already opened by the preceding hop.
    tunneled_packet: Option<Arc<dyn PacketOutbound>>,
    warmable: Option<Arc<dyn WarmableOutbound>>,
    probeable: Option<Arc<dyn ProbeableOutbound>>,
    shared: Option<Arc<dyn SharedSourceOutbound>>,
    /// Shares one association per client source when this protocol is a
    /// chain's exit; only a handler implementing
    /// [`SharedSourceOutbound::prepare_shared_source_over`] registers it.
    tunneled_shared: Option<Arc<dyn SharedSourceOutbound>>,
}

impl ProtocolEntry {
    pub fn new<T: TcpOutbound + 'static>(protocol: NodeProtocol, handler: Arc<T>) -> Self {
        Self {
            protocol,
            tcp: handler,
            packet: None,
            tunneled_packet: None,
            warmable: None,
            probeable: None,
            shared: None,
            tunneled_shared: None,
        }
    }

    pub fn with_packet<T: PacketOutbound + 'static>(mut self, handler: Arc<T>) -> Self {
        self.packet = Some(handler);
        self
    }

    #[cfg(test)]
    pub(super) fn with_tunneled_packet<T: PacketOutbound + 'static>(
        mut self,
        handler: Arc<T>,
    ) -> Self {
        self.tunneled_packet = Some(handler);
        self
    }

    pub fn with_warmable<T: WarmableOutbound + 'static>(mut self, handler: Arc<T>) -> Self {
        self.warmable = Some(handler);
        self
    }

    pub fn with_probeable<T: ProbeableOutbound + 'static>(mut self, handler: Arc<T>) -> Self {
        self.probeable = Some(handler);
        self
    }

    pub fn with_shared<T: SharedSourceOutbound + 'static>(mut self, handler: Arc<T>) -> Self {
        self.shared = Some(handler);
        self
    }

    pub fn with_tunneled_shared<T: SharedSourceOutbound + 'static>(
        mut self,
        handler: Arc<T>,
    ) -> Self {
        self.tunneled_shared = Some(handler);
        self
    }
}

// One catalog supplies construction, capability checks and the concrete receiver of each call.
macro_rules! catalog {
    ($emit:ident $args:tt) => { with_rprx!{$emit $args {
        Direct => Direct, &super::direct::DirectHandler, [packet probeable];
        Block => Block, &super::block::BlockHandler, [packet probeable];
        Socks5 => Socks5, &super::socks5::Socks5Handler, [packet shared probeable tunneled_tcp];
        Shadowsocks => SS, &super::shadowsocks::ShadowsocksHandler, [packet shared probeable tunneled_tcp];
        Trojan => Trojan, &super::trojan::TrojanHandler, [packet shared probeable warmable tunneled_tcp tunneled_packet tunneled_shared];
        Hysteria2 => Hysteria2, &super::hysteria2::Hysteria2Handler, [packet shared probeable warmable quic];
        Tuic => Tuic, &super::tuic::TuicHandler, [packet shared probeable warmable quic];
        Juicity => Juicity, &super::juicity::JuicityHandler, [packet shared probeable warmable quic];
        AnyTls => AnyTLS, &super::anytls::AnyTlsHandler, [packet shared probeable warmable];
        WireGuard => WireGuard, &super::wireguard::WireGuardHandler, [packet shared probeable warmable];
    }} };
}
#[cfg(feature = "rprx")]
macro_rules! with_rprx {
    (chain $($code:tt)*) => { $($code)* };
    ($emit:ident $args:tt {$($rows:tt)*}) => { $emit!{$args {$($rows)*
        VLess(backend: Arc<super::vless::VLessHandler>) => VLess, backend.as_ref(), [packet shared probeable warmable tunneled_tcp tunneled_packet];
        VMess => VMess, &super::vmess::VmessHandler, [packet shared warmable probeable tunneled_tcp tunneled_packet tunneled_shared];
    }} };
}
#[cfg(not(feature = "rprx"))]
macro_rules! with_rprx {
    (chain $($code:tt)*) => {};
    ($emit:ident $args:tt $rows:tt) => {
        $emit! {$args $rows}
    };
}
macro_rules! declare {
    (() {$($variant:ident $(($b:ident: $ty:ty))? => $node:ident, $handler:expr, $caps:tt;)*}) => {
        #[derive(Clone)]
        pub enum RegisteredProtocol {
            $($variant $(($ty))?,)*
            Chain(Arc<ChainHandler>),
            Custom(Arc<ProtocolEntry>),
        }
        impl RegisteredProtocol {
            pub fn protocol(&self) -> NodeProtocol {
                match self {
                    $(Self::$variant $(($b))? => { $(let _ = $b;)? NodeProtocol::$node },)*
                    Self::Chain(_) => NodeProtocol::Chain,
                    Self::Custom(entry) => entry.protocol,
                }
            }
            pub(super) fn install_stock(registry: &mut super::ProxyRegistry) {
                $(registry.install(Self::$variant $( (<$ty>::default()) )?);)*
            }
        }
    };
}
catalog!(declare());

macro_rules! if_cap {
    (quic [quic $($tail:ident)*], $yes:expr, $no:expr) => { $yes };
    (tcp $caps:tt, $yes:expr, $no:expr) => { $yes };
    (packet [packet $($tail:ident)*], $yes:expr, $no:expr) => { $yes };
    (shared [shared $($tail:ident)*], $yes:expr, $no:expr) => { $yes };
    (probeable [probeable $($tail:ident)*], $yes:expr, $no:expr) => { $yes };
    (warmable [warmable $($tail:ident)*], $yes:expr, $no:expr) => { $yes };
    (tunneled_tcp [tunneled_tcp $($tail:ident)*], $yes:expr, $no:expr) => { $yes };
    (tunneled_packet [tunneled_packet $($tail:ident)*], $yes:expr, $no:expr) => { $yes };
    (tunneled_shared [tunneled_shared $($tail:ident)*], $yes:expr, $no:expr) => { $yes };
    ($cap:ident [$_head:ident $($tail:ident)*], $yes:expr, $no:expr) => { if_cap!($cap [$($tail)*], $yes, $no) };
    ($cap:ident [], $yes:expr, $no:expr) => { $no };
}
macro_rules! custom {
    (tcp, $e:expr, $h:ident, $yes:expr, $no:expr) => {{
        let $h = $e.tcp.as_ref();
        $yes
    }};
    (quic, $e:expr, $h:ident, $yes:expr, $no:expr) => {
        $no
    };
    (tunneled_tcp, $e:expr, $h:ident, $yes:expr, $no:expr) => {
        $no
    };
    ($cap:ident, $e:expr, $h:ident, $yes:expr, $no:expr) => {
        match $e.$cap.as_deref() {
            Some($h) => $yes,
            None => $no,
        }
    };
}
macro_rules! visit {
    (($e:expr, $cap:ident, |$h:ident| $yes:expr, $no:expr) {$($v:ident $(($b:ident: $ty:ty))? => $node:ident, $handler:expr, $caps:tt;)*}) => {
        match $e {
            $(RegisteredProtocol::$v $(($b))? => { $(let _ = $b;)? if_cap!($cap $caps, { let $h = $handler; $yes }, $no) },)*
            RegisteredProtocol::Chain(_chain) => if_cap!($cap [packet shared], {let $h = _chain.as_ref(); $yes}, $no),
            RegisteredProtocol::Custom(_entry) => custom!($cap, _entry, $h, $yes, $no),
        }
    };
}
impl RegisteredProtocol {
    pub(super) fn dial_stream_entry<'a>(
        &'a self,
        hop: Arc<NodeRuntime>,
        target: SocketAddr,
        domain: Option<&'a str>,
        timeout: Duration,
        speculative: bool,
    ) -> BoxFuture<'a, anyhow::Result<ProxyStream>> {
        if speculative {
            catalog!(visit(
                self,
                quic,
                |handler| return Box::pin(handler.dial_detached_tcp(hop, target, domain, timeout)),
                ()
            ));
        }
        self.dial_runtime(hop, target, domain, timeout)
    }

    pub(super) fn dial_packet_entry<'a>(
        &'a self,
        hop: Arc<NodeRuntime>,
        target: SocketAddr,
        domain: Option<&'a str>,
        timeout: Duration,
        speculative: bool,
    ) -> BoxFuture<'a, anyhow::Result<Arc<dyn PacketTransport>>> {
        if speculative {
            catalog!(visit(
                self,
                quic,
                |handler| return Box::pin(
                    handler.dial_detached_packet(hop, target, domain, timeout)
                ),
                ()
            ));
        }
        self.dial_udp_transport_runtime(hop, target, domain, timeout)
    }

    pub(super) fn dial_chain_stream<'a>(
        &'a self,
        runtime: Arc<NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        domain: Option<&'a str>,
        options: TunnelDialOptions,
        routed: bool,
    ) -> BoxFuture<'a, anyhow::Result<ProxyStream>> {
        with_rprx! { chain if routed && matches!(self, Self::VMess) {
            return Box::pin(super::vmess::VmessHandler::dial_hop(runtime, carrier, target, domain, options, true));
        } }
        let _ = routed;
        self.dial_over(runtime, carrier, target, domain, options)
    }

    pub(super) async fn prepare_chain_packet(
        &self,
        hop: Arc<NodeRuntime>,
        carrier: Option<Box<dyn AsyncReadWrite>>,
        (target, domain): (SocketAddr, Option<&str>),
        options: TunnelDialOptions,
        exit: super::chain::UdpExit,
        speculative: bool,
    ) -> anyhow::Result<PreparedUdpTransport> {
        // Only authoritative QUIC needs the existing generation client. Even
        // an authoritative XHTTP or VMess carrier must wait for UDP commit.
        let timeout = options.connect_timeout;
        let packet = match carrier {
            Some(stream) => self.dial_chain_packet(hop, stream, target, domain, options, exit),
            None if !speculative && hop.node.datagram_ingress() => {
                self.dial_udp_transport_runtime(hop, target, domain, timeout)
            }
            None => {
                return self
                    .dial_udp_transport_speculative_runtime(hop, target, domain, timeout)
                    .await;
            }
        };
        packet.await.map(PreparedUdpTransport::ready)
    }

    pub(super) fn dial_chain_packet<'a>(
        &'a self,
        runtime: Arc<NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        domain: Option<&'a str>,
        options: TunnelDialOptions,
        exit: super::chain::UdpExit,
    ) -> BoxFuture<'a, anyhow::Result<Arc<dyn PacketTransport>>> {
        with_rprx! { chain if let Self::VLess(handler) = self {
            return Box::pin(handler.dial_udp_hop(runtime, carrier, target, domain, options, Some(exit)));
        } }
        with_rprx! { chain if matches!(self, Self::VMess) {
            return Box::pin(async move {
                let packet = super::vmess::VmessHandler::open_uot_over(
                    &runtime.node, carrier, target, domain, options, Some(exit),
                ).await?;
                Ok(packet as Arc<dyn PacketTransport>)
            });
        } }
        if matches!(self, Self::Trojan) {
            return Box::pin(async move {
                Ok(super::trojan::TrojanHandler::open_udp_over(
                    &runtime.node,
                    carrier,
                    target,
                    domain,
                    options,
                    Some(exit),
                )
                .await? as Arc<dyn PacketTransport>)
            });
        }
        self.dial_udp_over(runtime, carrier, target, domain, options)
    }

    pub(super) fn prepare_chain_source<'a>(
        &'a self,
        runtime: Arc<NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        domain: Option<&'a str>,
        options: TunnelDialOptions,
        exit: super::chain::UdpExit,
    ) -> BoxFuture<'a, anyhow::Result<Arc<dyn MultiTargetTransport>>> {
        with_rprx! { chain if matches!(self, Self::VMess) {
            return Box::pin(async move {
                let open = super::vmess::VmessHandler::open_uot_over(
                    &runtime.node, carrier, target, domain, options, Some(exit),
                );
                let source = crate::runtime::flow_observation::without_target_milestones(open).await?;
                Ok(source as Arc<dyn MultiTargetTransport>)
            });
        } }
        if matches!(self, Self::Trojan) {
            return Box::pin(async move {
                Ok(crate::runtime::flow_observation::without_target_milestones(
                    super::trojan::TrojanHandler::open_udp_over(
                        &runtime.node,
                        carrier,
                        target,
                        domain,
                        options,
                        Some(exit),
                    ),
                )
                .await? as Arc<dyn MultiTargetTransport>)
            });
        }
        self.prepare_shared_source_over(runtime, carrier, target, domain, options)
    }

    pub fn leaf_shared_source_key(&self, node: &Node, port: u16) -> Option<super::SharedSourceKey> {
        use super::SharedSourceKey;
        if !self.has_shared() || node.vmess().is_some_and(|v| !v.udp_enabled()) {
            return None;
        }
        if let Some(config) = node.vless() {
            use honk_config::node::VlessUdpPath::*;
            return match config.udp_path(port)? {
                Native => None,
                path @ (Xudp | CoolShared | CoolSeparate) => Some(SharedSourceKey::Vless(path)),
                UotV2 | H2 => Some(SharedSourceKey::Shared),
            };
        }
        Some(SharedSourceKey::Shared)
    }

    pub fn has_packet(&self) -> bool {
        catalog!(visit(self, packet, |_h| true, false))
    }
    pub fn has_shared(&self) -> bool {
        catalog!(visit(self, shared, |_h| true, false))
    }
    pub fn has_probeable(&self) -> bool {
        catalog!(visit(self, probeable, |_h| true, false))
    }
    pub fn has_warmable(&self) -> bool {
        catalog!(visit(self, warmable, |_h| true, false))
    }
    pub fn has_tunneled_tcp(&self) -> bool {
        catalog!(visit(self, tunneled_tcp, |_h| true, false))
    }
    pub fn has_tunneled_packet(&self) -> bool {
        catalog!(visit(self, tunneled_packet, |_h| true, false))
    }
    pub fn has_tunneled_shared(&self) -> bool {
        catalog!(visit(self, tunneled_shared, |_h| true, false))
    }
    pub(super) fn validate_consistency(&self) {
        let protocol = self.protocol();
        let default_node = Node {
            outbound: honk_config::node::OutboundConfig::from_protocol(protocol),
            ..Default::default()
        };
        if crate::descriptor::carries_udp(crate::descriptor::UdpPath::Own(&default_node))
            && !self.has_packet()
        {
            panic!(
                "protocol {} declares UDP without a packet handler",
                protocol.as_str()
            );
        }
        if (self.has_shared() || self.has_tunneled_shared()) && !self.has_packet() {
            panic!(
                "protocol {} declares a shared source without a packet handler",
                protocol.as_str()
            );
        }
        if crate::descriptor::carries_udp(crate::descriptor::UdpPath::Tunneled {
            exit: &default_node,
        }) {
            assert!(
                (default_node.datagram_ingress()
                    || matches!(self, Self::Shadowsocks)
                    || self.has_tunneled_packet())
                    && self.has_packet(),
                "protocol {} declares tunneled UDP without a packet handler",
                protocol.as_str(),
            );
        }
        if default_node.supports_tunneled_dial() {
            assert!(
                self.has_tunneled_tcp(),
                "protocol {} declares tunneled TCP without a handler",
                protocol.as_str(),
            );
        }
        if crate::descriptor::descriptor(protocol).generation_runtime
            != crate::runtime::GenerationRuntime::None
            && !self.has_warmable()
        {
            panic!(
                "protocol {} declares a generation runtime without a warm handler",
                protocol.as_str()
            );
        }
    }
}

macro_rules! forward {
    ($cap:ident, $method:ident [$($lt:lifetime),*] ($($arg:ident: $ty:ty),*) -> $out:ty, $missing:expr) => {
        fn $method<'s, $($lt,)* 'async_trait>(&'s self, $($arg: $ty),*) -> BoxFuture<'async_trait, $out>
        where 's: 'async_trait, $($lt: 'async_trait,)* Self: 'async_trait {
            catalog!(visit (self, $cap, |handler| handler.$method($($arg),*), $missing))
        }
    };
}
impl TcpOutbound for RegisteredProtocol {
    forward!(tcp, dial ['a, 'b] (node: &'a Node, target: SocketAddr, target_domain: Option<&'b str>, connect_timeout: Duration) -> anyhow::Result<ProxyStream>, unreachable!());
    forward!(tcp, dial_with_tcp ['a, 'b] (node: &'a Node, target: SocketAddr, target_domain: Option<&'b str>, tcp: tokio::net::TcpStream, connect_timeout: Duration) -> anyhow::Result<ProxyStream>, unreachable!());
    forward!(tcp, dial_runtime ['a] (runtime: Arc<NodeRuntime>, target: SocketAddr, target_domain: Option<&'a str>, connect_timeout: Duration) -> anyhow::Result<ProxyStream>, unreachable!());
    forward!(tcp, dial_runtime_marked ['a] (runtime: Arc<NodeRuntime>, target: SocketAddr, target_domain: Option<&'a str>, connect_timeout: Duration, mark: DirectMark) -> anyhow::Result<ProxyStream>, unreachable!());
    forward!(tcp, dial_over ['a] (runtime: Arc<NodeRuntime>, carrier: Box<dyn AsyncReadWrite>, target: SocketAddr, target_domain: Option<&'a str>, options: TunnelDialOptions) -> anyhow::Result<ProxyStream>, unreachable!());
    fn confirms_target_on_open(&self) -> bool {
        catalog!(visit(
            self,
            tcp,
            |handler| handler.confirms_target_on_open(),
            false
        ))
    }
}
impl PacketOutbound for RegisteredProtocol {
    forward!(packet, dial_udp_transport ['a, 'b] (node: &'a Node, target: SocketAddr, target_domain: Option<&'b str>, connect_timeout: Duration) -> anyhow::Result<Arc<dyn PacketTransport>>, Box::pin(std::future::ready(Err(super::PacketRejection::Policy.into()))));
    forward!(packet, dial_udp_transport_runtime ['a] (runtime: Arc<NodeRuntime>, target: SocketAddr, target_domain: Option<&'a str>, connect_timeout: Duration) -> anyhow::Result<Arc<dyn PacketTransport>>, Box::pin(std::future::ready(Err(super::PacketRejection::Policy.into()))));
    forward!(packet, dial_udp_transport_runtime_marked ['a] (runtime: Arc<NodeRuntime>, target: SocketAddr, target_domain: Option<&'a str>, connect_timeout: Duration, mark: DirectMark) -> anyhow::Result<Arc<dyn PacketTransport>>, Box::pin(std::future::ready(Err(super::PacketRejection::Policy.into()))));
    forward!(packet, dial_udp_transport_speculative_runtime ['a] (runtime: Arc<NodeRuntime>, target: SocketAddr, target_domain: Option<&'a str>, connect_timeout: Duration) -> anyhow::Result<PreparedUdpTransport>, Box::pin(std::future::ready(Err(super::PacketRejection::Policy.into()))));
    forward!(tunneled_packet, dial_udp_over ['a] (runtime: Arc<NodeRuntime>, carrier: Box<dyn AsyncReadWrite>, target: SocketAddr, target_domain: Option<&'a str>, options: TunnelDialOptions) -> anyhow::Result<Arc<dyn PacketTransport>>, Box::pin(std::future::ready(Err(TunnelUnsupported(runtime.node.protocol().as_str()).into()))));
}
impl WarmableOutbound for RegisteredProtocol {
    forward!(warmable, warm [] (runtime: Arc<NodeRuntime>, connect_timeout: Duration, requirement: WarmRequirement) -> anyhow::Result<()>, Box::pin(std::future::ready(Err(super::PacketRejection::Policy.into()))));
}
impl ProbeableOutbound for RegisteredProtocol {
    forward!(probeable, test_connectivity ['a] (node: &'a Node) -> bool, Box::pin(std::future::ready(false)));
}

impl SharedSourceOutbound for RegisteredProtocol {
    forward!(shared, prepare_shared_source ['a] (runtime: Arc<NodeRuntime>, target: SocketAddr, target_domain: Option<&'a str>, connect_timeout: Duration, speculative: bool, context: SharedSourceContext) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>>, Box::pin(std::future::ready(Err(super::PacketRejection::Policy.into()))));
    forward!(tunneled_shared, prepare_shared_source_over ['a] (runtime: Arc<NodeRuntime>, carrier: Box<dyn AsyncReadWrite>, target: SocketAddr, target_domain: Option<&'a str>, options: TunnelDialOptions) -> anyhow::Result<Arc<dyn MultiTargetTransport>>, Box::pin(std::future::ready(Err(TunnelUnsupported(runtime.node.protocol().as_str()).into()))));
}
