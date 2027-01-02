//! Per-protocol facts: UDP support, pooling behavior, generation runtime
//! ownership, and share-link schemes.

use honk_config::node::{MAX_CHAIN_HOPS, Node, VlessTcpPath, VlessUdpPath};
use honk_config::types::NodeProtocol;

use crate::proxy::WarmRequirement;
use crate::runtime::GenerationRuntime;

/// Predicate fields cover per-node conditions:
/// VLESS, Trojan, and AnyTLS gate UDP on `node.network`, while Trojan
/// ready-stream pooling additionally depends on its transport.
pub struct ProtocolDescriptor {
    pub protocol: NodeProtocol,
    pub supports_udp: fn(&Node) -> bool,
    pub pool_ready_streams: fn(&Node) -> bool,
    pub pool_bare_tcp: fn(&Node) -> bool,
    supports_warm: fn(&Node, WarmRequirement) -> bool,
    pub generation_runtime: GenerationRuntime,
    pub share_link_schemes: &'static [&'static str],
}

impl ProtocolDescriptor {
    pub fn supports_warm(&self, node: &Node, requirement: WarmRequirement) -> bool {
        (self.supports_warm)(node, requirement)
    }
}

/// The dial-time network gate shared by capability predicates and UDP dial
/// paths: no `network` restriction means UDP is allowed; otherwise the list
/// must contain "udp".
pub(crate) fn network_allows_udp(node: &Node) -> bool {
    node.network().is_none_or(|network| {
        network
            .split(',')
            .any(|entry| entry.trim().eq_ignore_ascii_case("udp"))
    })
}

fn never(_: &Node) -> bool {
    false
}

fn always(_: &Node) -> bool {
    true
}

fn stream_pool_bare_tcp(node: &Node) -> bool {
    // A bare connection would bypass the explicit owner's pre-dial DNS admission.
    !node.is_xhttp()
        && !node
            .tls()
            .is_some_and(|tls| tls.ech_query_server_name.is_some())
}

fn stream_supports_warm(node: &Node, requirement: WarmRequirement) -> bool {
    node.is_xhttp()
        && (requirement == WarmRequirement::Session
            || (descriptor(node.protocol()).supports_udp)(node))
}

fn pooled_supports_warm(node: &Node, requirement: WarmRequirement) -> bool {
    requirement == WarmRequirement::Session || (descriptor(node.protocol()).supports_udp)(node)
}

fn no_warm(_: &Node, _: WarmRequirement) -> bool {
    false
}

fn vless_supports_warm(node: &Node, requirement: WarmRequirement) -> bool {
    let vless = node
        .vless()
        .expect("VLESS descriptor requires VLESS config");
    stream_supports_warm(node, requirement)
        || match requirement {
            WarmRequirement::Session => {
                matches!(vless.tcp_path(), VlessTcpPath::H2 | VlessTcpPath::Cool)
            }
            WarmRequirement::Udp => matches!(
                vless.udp_path(0),
                Some(VlessUdpPath::H2 | VlessUdpPath::CoolShared | VlessUdpPath::CoolSeparate)
            ),
        }
}

fn vless_supports_udp(node: &Node) -> bool {
    node.vless().unwrap().udp_enabled()
}

fn vless_pool_bare_tcp(node: &Node) -> bool {
    stream_pool_bare_tcp(node) && node.vless().unwrap().tcp_path() == VlessTcpPath::Direct
}

/// Poolable only on the plain TCP transport: `dial()` completes the TLS
/// handshake (if enabled) and writes the one-shot request header; Trojan
/// defines no server handshake reply, so the stream is then a target-bound
/// data channel. WebSocket/gRPC transports add a bridge task / HTTP/2
/// framing state whose idle liveness cannot be probed at the fd level, so
/// they stay on bare-TCP pooling. XHTTP instead owns its physical session pool.
fn trojan_pool_ready_streams(node: &Node) -> bool {
    matches!(node.transport().unwrap().transport.as_str(), "" | "tcp")
}

static DESCRIPTORS: [ProtocolDescriptor; PROTOCOL_COUNT] = [
    ProtocolDescriptor {
        protocol: NodeProtocol::SS,
        supports_udp: always,
        pool_ready_streams: never,
        pool_bare_tcp: always,
        supports_warm: no_warm,
        generation_runtime: GenerationRuntime::None,
        share_link_schemes: &["ss"],
    },
    ProtocolDescriptor {
        protocol: NodeProtocol::Trojan,
        supports_udp: network_allows_udp,
        pool_ready_streams: trojan_pool_ready_streams,
        pool_bare_tcp: stream_pool_bare_tcp,
        supports_warm: stream_supports_warm,
        generation_runtime: GenerationRuntime::None,
        share_link_schemes: &["trojan"],
    },
    ProtocolDescriptor {
        protocol: NodeProtocol::VMess,
        supports_udp: |node| node.vmess().unwrap().udp_enabled(),
        pool_ready_streams: never,
        pool_bare_tcp: stream_pool_bare_tcp,
        supports_warm: stream_supports_warm,
        generation_runtime: GenerationRuntime::None,
        share_link_schemes: &["vmess"],
    },
    ProtocolDescriptor {
        protocol: NodeProtocol::VLess,
        supports_udp: vless_supports_udp,
        pool_ready_streams: never,
        pool_bare_tcp: vless_pool_bare_tcp,
        supports_warm: vless_supports_warm,
        generation_runtime: GenerationRuntime::Vless,
        share_link_schemes: &["vless"],
    },
    // After the greeting (+ optional RFC 1929 auth) and a successful CONNECT
    // reply, the connection is a pure data channel bound to the requested
    // target — the server sends nothing of its own first, so a fully-dialed
    // stream is safe to pool and reuse directly.
    ProtocolDescriptor {
        protocol: NodeProtocol::Socks5,
        supports_udp: always,
        pool_ready_streams: always,
        pool_bare_tcp: always,
        supports_warm: no_warm,
        generation_runtime: GenerationRuntime::None,
        share_link_schemes: &["socks5", "socks4", "socks4a"],
    },
    // QUIC-based (hy2/tuic/juicity): a pooled bare TCP is unusable — their
    // `dial_with_tcp` fails — so preconnect warmup must not deposit one (it
    // would poison the first flow).
    ProtocolDescriptor {
        protocol: NodeProtocol::Hysteria2,
        supports_udp: always,
        pool_ready_streams: never,
        pool_bare_tcp: never,
        supports_warm: pooled_supports_warm,
        generation_runtime: GenerationRuntime::Quic,
        share_link_schemes: &["hysteria2", "hysteria", "hy2"],
    },
    ProtocolDescriptor {
        protocol: NodeProtocol::Tuic,
        supports_udp: always,
        pool_ready_streams: never,
        pool_bare_tcp: never,
        supports_warm: pooled_supports_warm,
        generation_runtime: GenerationRuntime::Quic,
        share_link_schemes: &["tuic"],
    },
    ProtocolDescriptor {
        protocol: NodeProtocol::Juicity,
        supports_udp: always,
        pool_ready_streams: never,
        pool_bare_tcp: never,
        supports_warm: pooled_supports_warm,
        generation_runtime: GenerationRuntime::Quic,
        share_link_schemes: &["juicity"],
    },
    // Multiplexed: the node-owned session pool already keeps reusable
    // connections. Bare-TCP or ready-stream pooling would bypass that owner,
    // creating an untracked TLS/auth session outside its lifecycle.
    ProtocolDescriptor {
        protocol: NodeProtocol::AnyTLS,
        supports_udp: network_allows_udp,
        pool_ready_streams: never,
        pool_bare_tcp: never,
        supports_warm: pooled_supports_warm,
        generation_runtime: GenerationRuntime::AnyTls,
        share_link_schemes: &["anytls"],
    },
    // The tunnel is shared per control plane and UDP-only: a pooled bare TCP is meaningless, and
    // the runtime slot only caches/holds the plane registry's tunnel. Warming completes the handshake.
    ProtocolDescriptor {
        protocol: NodeProtocol::WireGuard,
        supports_udp: network_allows_udp,
        pool_ready_streams: never,
        pool_bare_tcp: never,
        supports_warm: pooled_supports_warm,
        generation_runtime: GenerationRuntime::WireGuard,
        share_link_schemes: &["wireguard", "wg"],
    },
    // Each direct flow owns a socket carrying its own rule or global mark; a
    // pooled socket would hand one flow another flow's mark.
    ProtocolDescriptor {
        protocol: NodeProtocol::Direct,
        supports_udp: always,
        pool_ready_streams: never,
        pool_bare_tcp: never,
        supports_warm: no_warm,
        generation_runtime: GenerationRuntime::None,
        share_link_schemes: &[],
    },
    ProtocolDescriptor {
        protocol: NodeProtocol::Block,
        supports_udp: never,
        pool_ready_streams: never,
        pool_bare_tcp: always,
        supports_warm: no_warm,
        generation_runtime: GenerationRuntime::None,
        share_link_schemes: &[],
    },
    // Reusable sessions belong to the physical hops. UDP capability comes
    // from the captured exit rather than the chain declaration.
    ProtocolDescriptor {
        protocol: NodeProtocol::Chain,
        supports_udp: never,
        pool_ready_streams: never,
        pool_bare_tcp: never,
        supports_warm: no_warm,
        generation_runtime: GenerationRuntime::None,
        share_link_schemes: &[],
    },
];

/// How a node's UDP leaves: over its own protocol, or tunneled by `exit`,
/// the last hop of a configured chain or a multi-hop route.
#[derive(Clone, Copy, Debug)]
pub enum UdpPath<'a> {
    Own(&'a Node),
    Tunneled { exit: &'a Node },
}

/// Whether the configured protocol can carry UDP on this path. Destination-port
/// policy and installed handler availability are checked separately.
#[inline]
pub fn carries_udp(path: UdpPath<'_>) -> bool {
    match path {
        UdpPath::Own(node) => (descriptor(node.protocol()).supports_udp)(node),
        UdpPath::Tunneled { exit } => {
            (exit.protocol() == NodeProtocol::SS
                || exit.datagram_ingress() && exit.accepts_chain_ingress()
                || exit.supports_tunneled_udp())
                && (descriptor(exit.protocol()).supports_udp)(exit)
        }
    }
}

/// Whether built-in handlers can carry UDP for `node` or its bound chain.
#[inline]
pub fn node_carries_udp<'a>(
    node: &Node,
    lookup: impl FnMut(&uuid::Uuid) -> Option<&'a Node>,
) -> bool {
    if node.protocol() == NodeProtocol::Chain {
        return node
            .resolved_chain_hops()
            .is_some_and(|hops| builtin_tunneled_udp_available(hops, lookup));
    }
    builtin_udp_available(UdpPath::Own(node))
}

/// The last non-SS hop (or the physical entry) owns the UDP association.
/// Each following SS server wraps a packet addressed to the next server.
pub(crate) fn udp_carrier_index<'hops, 'node, T>(
    hops: &'hops [T],
    mut lookup: impl FnMut(&'hops T) -> Option<&'node Node>,
) -> Option<usize> {
    if !(2..=MAX_CHAIN_HOPS).contains(&hops.len()) {
        return None;
    }
    let entry = lookup(&hops[0])?;
    let (mut prior, mut packet_chain) = (entry, false);
    // End the array lifetime before the non-SS capability tail call.
    {
        let mut nodes = [entry; MAX_CHAIN_HOPS];
        for i in 1..hops.len() {
            let node = lookup(&hops[i])?;
            if !node.accepts_chain_from(prior, i == 1) {
                return None;
            }
            nodes[i] = node;
            packet_chain |= node.datagram_ingress();
            prior = node;
        }
        if prior.protocol() == NodeProtocol::SS {
            return ss_carrier_index(&nodes[..hops.len()], packet_chain);
        }
    }
    ((packet_chain || entry.supports_tunneled_dial())
        && (packet_chain && prior.datagram_ingress() && prior.accepts_chain_ingress()
            || prior.supports_tunneled_udp())
        && carries_udp(UdpPath::Own(prior)))
    .then_some(hops.len() - 1)
}

#[inline(never)]
fn ss_carrier_index(nodes: &[&Node], packet_chain: bool) -> Option<usize> {
    use NodeProtocol::*;
    use VlessUdpPath::*;
    let entry = nodes[0];
    let carrier = nodes.iter().rposition(|n| n.protocol() != SS).unwrap_or(0);
    let port = nodes[carrier + 1].port;
    if carrier == 0 {
        // The physical carrier must honor checked first sends to the first SS server.
        let checked = match entry.protocol() {
            SS | Socks5 | Hysteria2 | Tuic | Juicity => true,
            Trojan | VMess => !entry.is_xhttp(),
            VLess => entry.vless().is_some_and(|v| match v.udp_path(port) {
                Some(Xudp) => true,
                Some(Native | UotV2) => !entry.is_xhttp() && !v.is_vision() && !v.is_encrypted(),
                Some(H2 | CoolShared | CoolSeparate) | None => false,
            }),
            AnyTLS | WireGuard | Direct | Block | Chain => false,
        };
        return (checked && carries_udp(UdpPath::Own(entry))).then_some(0);
    }
    // For an SS suffix, QUIC dials detached and direct Vision needs no pooled session.
    let can_dial = packet_chain
        || entry.supports_tunneled_dial()
        || entry.datagram_ingress()
        || entry.vless().is_some_and(|v| {
            v.is_vision()
                && !entry.is_xhttp()
                && !v.is_encrypted()
                && v.tcp_path() == VlessTcpPath::Direct
        });
    let exit = nodes[carrier];
    (can_dial && carries_udp(UdpPath::Tunneled { exit }) && udp_target_allowed(exit, port))
        .then_some(carrier)
}

/// Statically filter synthesized or configured UDP routes in the default build.
/// A caller-provided registry still checks its actual slots before I/O.
pub(crate) fn builtin_tunneled_udp_available<'a>(
    hops: &[uuid::Uuid],
    mut lookup: impl FnMut(&uuid::Uuid) -> Option<&'a Node>,
) -> bool {
    udp_carrier_index(hops, |hop| {
        lookup(hop)
            .filter(|node| crate::proxy::ProxyRegistry::builtin_protocol_available(node.protocol()))
    })
    .is_some()
}

pub(crate) fn builtin_udp_available(path: UdpPath<'_>) -> bool {
    let node = match path {
        UdpPath::Own(node) | UdpPath::Tunneled { exit: node } => node,
    };
    crate::proxy::ProxyRegistry::builtin_protocol_available(node.protocol()) && carries_udp(path)
}

/// Target policy only; absent UDP capability is handled separately by callers.
pub fn udp_target_allowed(node: &Node, port: u16) -> bool {
    node.vless()
        .is_none_or(|vless| !vless.udp_enabled() || vless.udp_path(port).is_some())
}

pub(crate) const PROTOCOL_COUNT: usize = 13;

pub(crate) const fn protocol_index(protocol: NodeProtocol) -> usize {
    match protocol {
        NodeProtocol::SS => 0,
        NodeProtocol::Trojan => 1,
        NodeProtocol::VMess => 2,
        NodeProtocol::VLess => 3,
        NodeProtocol::Socks5 => 4,
        NodeProtocol::Hysteria2 => 5,
        NodeProtocol::Tuic => 6,
        NodeProtocol::Juicity => 7,
        NodeProtocol::AnyTLS => 8,
        NodeProtocol::WireGuard => 9,
        NodeProtocol::Direct => 10,
        NodeProtocol::Block => 11,
        NodeProtocol::Chain => 12,
    }
}

pub fn descriptor(protocol: NodeProtocol) -> &'static ProtocolDescriptor {
    &DESCRIPTORS[protocol_index(protocol)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_protocol_has_a_descriptor() {
        for protocol in [
            NodeProtocol::SS,
            NodeProtocol::Trojan,
            NodeProtocol::VMess,
            NodeProtocol::VLess,
            NodeProtocol::Socks5,
            NodeProtocol::Hysteria2,
            NodeProtocol::Tuic,
            NodeProtocol::Juicity,
            NodeProtocol::AnyTLS,
            NodeProtocol::WireGuard,
            NodeProtocol::Direct,
            NodeProtocol::Block,
            NodeProtocol::Chain,
        ] {
            assert_eq!(descriptor(protocol).protocol, protocol);
        }
    }

    #[test]
    fn explicit_ech_disables_only_bare_stream_pooling() {
        for protocol in [
            NodeProtocol::Trojan,
            NodeProtocol::VMess,
            NodeProtocol::VLess,
        ] {
            let descriptor = descriptor(protocol);
            let mut node = Node {
                outbound: honk_config::node::OutboundConfig::from_protocol(protocol),
                ..Default::default()
            };
            let tls = node.tls_mut().unwrap();
            tls.enabled = true;
            tls.ech_enabled = true;
            assert!((descriptor.pool_bare_tcp)(&node));
            node.tls_mut().unwrap().ech_query_server_name = Some("owner.test".into());
            assert!(!(descriptor.pool_bare_tcp)(&node));
            assert_eq!(
                (descriptor.pool_ready_streams)(&node),
                protocol == NodeProtocol::Trojan
            );
        }
    }

    #[test]
    fn vless_capabilities_follow_selected_paths() {
        use honk_config::node::{Udp443Policy, VlessMultiplex, VlessUdpMux};
        use std::num::NonZeroU16;

        let descriptor = descriptor(NodeProtocol::VLess);
        let limit = NonZeroU16::new(8).unwrap();
        for (multiplex, bare, warm_tcp, warm_udp) in [
            (VlessMultiplex::Off, true, false, false),
            (VlessMultiplex::H2 { padding: false }, false, true, true),
            (
                VlessMultiplex::Xray {
                    tcp: Some(limit),
                    udp: VlessUdpMux::SharedTcp,
                    udp443: Udp443Policy::Reject,
                },
                false,
                true,
                true,
            ),
            (
                VlessMultiplex::Xray {
                    tcp: None,
                    udp: VlessUdpMux::Separate(limit),
                    udp443: Udp443Policy::Reject,
                },
                true,
                false,
                true,
            ),
        ] {
            let node = Node {
                outbound: honk_config::node::OutboundConfig::Vless(
                    honk_config::node::VlessConfig {
                        multiplex,
                        ..Default::default()
                    },
                ),
                ..Default::default()
            };
            assert!((descriptor.supports_udp)(&node));
            assert_eq!((descriptor.pool_bare_tcp)(&node), bare);
            assert_eq!(
                descriptor.supports_warm(&node, WarmRequirement::Session),
                warm_tcp
            );
            assert_eq!(
                descriptor.supports_warm(&node, WarmRequirement::Udp),
                warm_udp
            );
        }
    }

    #[test]
    fn xhttp_owns_warming_without_bare_or_ready_tcp_competition() {
        for protocol in [
            NodeProtocol::Trojan,
            NodeProtocol::VMess,
            NodeProtocol::VLess,
        ] {
            let mut node = Node {
                outbound: honk_config::node::OutboundConfig::from_protocol(protocol),
                ..Default::default()
            };
            node.transport_mut().unwrap().transport = "xhttp".into();
            let descriptor = descriptor(protocol);
            assert!(!(descriptor.pool_bare_tcp)(&node));
            assert!(!(descriptor.pool_ready_streams)(&node));
            assert!(descriptor.supports_warm(&node, WarmRequirement::Session));
            assert_eq!(
                descriptor.supports_warm(&node, WarmRequirement::Udp),
                (descriptor.supports_udp)(&node),
            );
            match protocol {
                NodeProtocol::Trojan => node.trojan_mut().unwrap().network = Some("tcp".into()),
                NodeProtocol::VLess => node.vless_mut().unwrap().network = Some("tcp".into()),
                _ => {}
            }
            assert!(!descriptor.supports_warm(&node, WarmRequirement::Udp));
        }
    }

    #[test]
    fn udp_capability_follows_the_network_gate() {
        let mut base = Node {
            outbound: honk_config::node::OutboundConfig::Trojan(Default::default()),
            ..Default::default()
        };
        let trojan = descriptor(NodeProtocol::Trojan).supports_udp;
        assert!(trojan(&base), "no network restriction allows UDP");
        base.trojan_mut().unwrap().network = Some("ws".to_string());
        assert!(!trojan(&base));
        base.trojan_mut().unwrap().network = Some("tcp, udp".to_string());
        assert!(trojan(&base));

        let anytls = descriptor(NodeProtocol::AnyTLS).supports_udp;
        let ws_only = Node {
            outbound: honk_config::node::OutboundConfig::AnyTls(honk_config::node::AnyTlsConfig {
                network: Some("ws".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(!anytls(&ws_only));

        let vless = descriptor(NodeProtocol::VLess).supports_udp;
        let tcp_only = Node {
            outbound: honk_config::node::OutboundConfig::Vless(honk_config::node::VlessConfig {
                multiplex: honk_config::node::VlessMultiplex::H2 { padding: false },
                network: Some("tcp".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(!vless(&tcp_only));

        let ss = descriptor(NodeProtocol::SS).supports_udp;
        let node = Node::default();
        assert!(ss(&node), "SS UDP is not network-gated");
    }

    #[test]
    fn wireguard_is_a_warmable_udp_tunnel_without_tcp_pools() {
        let descriptor = descriptor(NodeProtocol::WireGuard);
        let mut node = Node {
            outbound: honk_config::node::OutboundConfig::WireGuard(Default::default()),
            ..Node::default()
        };
        assert!((descriptor.supports_udp)(&node));
        node.wireguard_mut().unwrap().network = Some("tcp".into());
        assert!(!(descriptor.supports_udp)(&node));
        node.wireguard_mut().unwrap().network = Some("TCP, UDP".into());
        assert!((descriptor.supports_udp)(&node));
        assert!(!(descriptor.pool_ready_streams)(&node));
        assert!(!(descriptor.pool_bare_tcp)(&node));
        assert!(descriptor.supports_warm(&node, WarmRequirement::Session));
        assert!(descriptor.supports_warm(&node, WarmRequirement::Udp));
        node.wireguard_mut().unwrap().network = Some("tcp".into());
        assert!(descriptor.supports_warm(&node, WarmRequirement::Session));
        assert!(!descriptor.supports_warm(&node, WarmRequirement::Udp));
        assert_eq!(descriptor.generation_runtime, GenerationRuntime::WireGuard);
        let registry = crate::proxy::ProxyRegistry::default_resolver().unwrap();
        let entry = registry.find(NodeProtocol::WireGuard).unwrap();
        assert!(entry.has_packet() && entry.has_shared());
        assert!(entry.has_warmable() && entry.has_probeable());
    }

    #[test]
    fn vless_udp_443_policy_is_path_scoped() {
        use honk_config::node::{Udp443Policy, VlessMultiplex, VlessUdpMux};
        use std::num::NonZeroU16;

        let mut node = Node {
            outbound: honk_config::node::OutboundConfig::Vless(honk_config::node::VlessConfig {
                multiplex: VlessMultiplex::Xray {
                    tcp: Some(NonZeroU16::new(8).unwrap()),
                    udp: VlessUdpMux::SharedTcp,
                    udp443: Udp443Policy::Reject,
                },
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(udp_target_allowed(&node, 53));
        assert!(!udp_target_allowed(&node, 443));

        let VlessMultiplex::Xray { udp443, .. } = &mut node.vless_mut().unwrap().multiplex else {
            unreachable!()
        };
        *udp443 = Udp443Policy::Allow;
        assert!(udp_target_allowed(&node, 443));
        assert!(udp_target_allowed(&Node::default(), 443));
    }
}
