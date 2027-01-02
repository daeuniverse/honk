use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};

use honk_config::node::{VlessConfig, VlessMultiplex, VlessTcpPath, VlessUdpMux, VlessUdpPath};

use super::{NodeRuntime, ProtocolRuntime, WarmRetention};
use crate::proxy::WarmRequirement;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PoolKind {
    H2,
    SharedCool,
    SeparateCool,
}

#[derive(Debug)]
pub struct VlessRuntime {
    h2: Option<Arc<crate::proxy::vless::mux::VlessMuxPool>>,
    shared_cool: Option<Arc<crate::proxy::vless::cool::VlessCoolPool>>,
    separate_cool: Option<Arc<crate::proxy::vless::cool::VlessCoolPool>>,
    tcp_warm: Option<PoolKind>,
    udp_warm: Option<PoolKind>,
    source_key: OnceLock<[u8; 32]>,
}

impl VlessRuntime {
    pub(super) fn new(config: &VlessConfig) -> Self {
        let (h2, shared_cool, separate_cool) = match &config.multiplex {
            VlessMultiplex::Off => (None, None, None),
            VlessMultiplex::H2 { .. } => (
                Some(Arc::new(crate::session::SessionPool::new(
                    crate::proxy::vless::mux::session_pool_config(),
                ))),
                None,
                None,
            ),
            VlessMultiplex::Xray { tcp, udp, .. } => (
                None,
                tcp.map(|limit| {
                    Arc::new(crate::session::SessionPool::new(
                        crate::proxy::vless::cool::session_pool_config(limit.get() as usize),
                    ))
                }),
                match udp {
                    VlessUdpMux::Separate(limit) => {
                        Some(Arc::new(crate::session::SessionPool::new(
                            crate::proxy::vless::cool::session_pool_config(limit.get() as usize),
                        )))
                    }
                    VlessUdpMux::Protocol | VlessUdpMux::SharedTcp => None,
                },
            ),
        };
        let tcp_warm = match config.tcp_path() {
            VlessTcpPath::Direct => None,
            VlessTcpPath::H2 => Some(PoolKind::H2),
            VlessTcpPath::Cool => Some(PoolKind::SharedCool),
        };
        let udp_warm = match config.udp_path(0) {
            Some(VlessUdpPath::H2) => Some(PoolKind::H2),
            Some(VlessUdpPath::CoolShared) => Some(PoolKind::SharedCool),
            Some(VlessUdpPath::CoolSeparate) => Some(PoolKind::SeparateCool),
            Some(VlessUdpPath::Native | VlessUdpPath::Xudp | VlessUdpPath::UotV2) | None => None,
        };
        Self {
            h2,
            shared_cool,
            separate_cool,
            tcp_warm,
            udp_warm,
            source_key: OnceLock::new(),
        }
    }

    pub(super) fn private(&self) -> anyhow::Result<Self> {
        Ok(Self {
            h2: self.h2.as_ref().map(|p| p.private()).transpose()?,
            shared_cool: self.shared_cool.as_ref().map(|p| p.private()).transpose()?,
            separate_cool: self
                .separate_cool
                .as_ref()
                .map(|p| p.private())
                .transpose()?,
            tcp_warm: self.tcp_warm,
            udp_warm: self.udp_warm,
            source_key: OnceLock::new(),
        })
    }

    pub(crate) fn h2_pool(&self) -> anyhow::Result<Arc<crate::proxy::vless::mux::VlessMuxPool>> {
        self.h2
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| anyhow::anyhow!("VLESS H2 path has no runtime pool"))
    }

    pub(crate) fn shared_cool_pool(
        &self,
    ) -> anyhow::Result<Arc<crate::proxy::vless::cool::VlessCoolPool>> {
        self.shared_cool
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| anyhow::anyhow!("VLESS shared Cool path has no runtime pool"))
    }

    pub(crate) fn separate_cool_pool(
        &self,
    ) -> anyhow::Result<Arc<crate::proxy::vless::cool::VlessCoolPool>> {
        self.separate_cool
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| anyhow::anyhow!("VLESS separate Cool path has no runtime pool"))
    }

    pub(super) fn sync_warm_retention(&self, retention: u8) {
        let retained = |kind| {
            (retention & WarmRetention::Selector.bit() != 0 && self.tcp_warm == Some(kind))
                || (retention & WarmRetention::Udp.bit() != 0 && self.udp_warm == Some(kind))
        };
        if let Some(pool) = &self.h2 {
            pool.set_warm_retained(retained(PoolKind::H2));
        }
        if let Some(pool) = &self.shared_cool {
            pool.set_warm_retained(retained(PoolKind::SharedCool));
        }
        if let Some(pool) = &self.separate_cool {
            pool.set_warm_retained(retained(PoolKind::SeparateCool));
        }
    }

    pub(super) fn shutdown(&self) {
        if let Some(pool) = &self.h2 {
            pool.shutdown();
        }
        if let Some(pool) = &self.shared_cool {
            pool.shutdown();
        }
        if let Some(pool) = &self.separate_cool {
            pool.shutdown();
        }
    }

    pub(super) fn retire(&self) {
        if let Some(pool) = &self.h2 {
            pool.retire();
        }
        if let Some(pool) = &self.shared_cool {
            pool.retire();
        }
        if let Some(pool) = &self.separate_cool {
            pool.retire();
        }
    }

    pub(super) fn is_warm_or_stateless_for(&self, requirement: WarmRequirement) -> bool {
        match requirement {
            WarmRequirement::Session => self.tcp_warm,
            WarmRequirement::Udp => self.udp_warm,
        }
        .is_none_or(|kind| self.pool_has_usable_session(kind))
    }

    pub(super) fn reap_unretained_idle(&self) -> usize {
        self.h2
            .iter()
            .map(|pool| pool.reap_unretained_idle())
            .chain(
                self.shared_cool
                    .iter()
                    .map(|pool| pool.reap_unretained_idle()),
            )
            .chain(
                self.separate_cool
                    .iter()
                    .map(|pool| pool.reap_unretained_idle()),
            )
            .sum()
    }

    fn pool_has_usable_session(&self, kind: PoolKind) -> bool {
        match kind {
            PoolKind::H2 => self
                .h2
                .as_ref()
                .is_some_and(|pool| pool.has_usable_session()),
            PoolKind::SharedCool => self
                .shared_cool
                .as_ref()
                .is_some_and(|pool| pool.has_usable_session()),
            PoolKind::SeparateCool => self
                .separate_cool
                .as_ref()
                .is_some_and(|pool| pool.has_usable_session()),
        }
    }

    pub(super) fn live_session_count(&self) -> usize {
        self.h2
            .iter()
            .map(|pool| pool.live_session_count())
            .chain(
                self.shared_cool
                    .iter()
                    .map(|pool| pool.live_session_count()),
            )
            .chain(
                self.separate_cool
                    .iter()
                    .map(|pool| pool.live_session_count()),
            )
            .sum()
    }

    #[cfg(test)]
    pub(super) fn pool_is_warm_retained(&self, kind: VlessUdpPath) -> bool {
        match kind {
            VlessUdpPath::H2 => self.h2.as_ref().is_some_and(|pool| pool.is_warm_retained()),
            VlessUdpPath::CoolShared => self
                .shared_cool
                .as_ref()
                .is_some_and(|pool| pool.is_warm_retained()),
            VlessUdpPath::CoolSeparate => self
                .separate_cool
                .as_ref()
                .is_some_and(|pool| pool.is_warm_retained()),
            VlessUdpPath::Native | VlessUdpPath::Xudp | VlessUdpPath::UotV2 => false,
        }
    }

    pub(super) fn source_id(
        &self,
        scope: u64,
        client: SocketAddr,
        path: VlessUdpPath,
        reply_destination: Option<SocketAddr>,
        packet_source: Option<[u8; 16]>,
    ) -> [u8; 8] {
        let key = self.source_key.get_or_init(rand::random);
        let mut hash = blake3::Hasher::new_keyed(key);
        hash.update(b"honk-vless-xudp-source-v2");
        hash.update(&scope.to_be_bytes());
        hash_socket(&mut hash, normalize_socket(client));
        hash.update(&[match path {
            VlessUdpPath::Native => 1,
            VlessUdpPath::Xudp => 2,
            VlessUdpPath::UotV2 => 3,
            VlessUdpPath::H2 => 4,
            VlessUdpPath::CoolShared => 5,
            VlessUdpPath::CoolSeparate => 6,
        }]);
        match reply_destination {
            None => {
                hash.update(&[0]);
            }
            Some(destination) => {
                hash.update(&[1]);
                hash_socket(&mut hash, normalize_socket(destination));
            }
        };
        if let Some(source) = packet_source {
            hash.update(b"\0packet-source-v1\0");
            hash.update(&source);
        }
        let mut id = [0; 8];
        id.copy_from_slice(&hash.finalize().as_bytes()[..8]);
        if id == [0; 8] {
            id[7] = 1;
        }
        id
    }
}

fn normalize_socket(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(address) => address
            .ip()
            .to_ipv4_mapped()
            .map_or(SocketAddr::V6(address), |ip| {
                SocketAddr::new(IpAddr::V4(ip), address.port())
            }),
        address => address,
    }
}

fn hash_socket(hash: &mut blake3::Hasher, address: SocketAddr) {
    match address.ip() {
        IpAddr::V4(ip) => {
            hash.update(&[4]);
            hash.update(&ip.octets());
        }
        IpAddr::V6(ip) => {
            hash.update(&[6]);
            hash.update(&ip.octets());
        }
    }
    hash.update(&address.port().to_be_bytes());
}

pub(super) type Carriers = Arc<tokio::sync::Semaphore>;

pub(super) fn carriers(limit: usize) -> Carriers {
    Arc::new(tokio::sync::Semaphore::new(limit))
}

pub(super) fn standalone() -> Carriers {
    static CARRIERS: std::sync::LazyLock<Carriers> = std::sync::LazyLock::new(|| carriers(128));
    Arc::clone(&CARRIERS)
}

pub(super) fn build(node: &honk_config::node::Node) -> ProtocolRuntime {
    ProtocolRuntime::Vless(VlessRuntime::new(
        node.vless().expect("VLESS runtime requires VLESS config"),
    ))
}

fn acquire(carriers: &Carriers) -> anyhow::Result<tokio::sync::OwnedSemaphorePermit> {
    Arc::clone(carriers)
        .try_acquire_owned()
        .map_err(|_| crate::proxy::PacketRejection::Capacity.into())
}

pub(super) fn permit(
    carriers: &Carriers,
    node: &honk_config::node::Node,
) -> anyhow::Result<Option<tokio::sync::OwnedSemaphorePermit>> {
    (node.protocol() == honk_config::types::NodeProtocol::VLess)
        .then(|| acquire(carriers))
        .transpose()
}

impl NodeRuntime {
    pub(crate) fn vless_h2_pool(
        &self,
    ) -> anyhow::Result<Arc<crate::proxy::vless::mux::VlessMuxPool>> {
        let ProtocolRuntime::Vless(runtime) = &self.runtime else {
            anyhow::bail!("node '{}' has no VLESS runtime", self.node.name);
        };
        runtime.h2_pool()
    }

    pub(crate) fn vless_shared_cool_pool(
        &self,
    ) -> anyhow::Result<Arc<crate::proxy::vless::cool::VlessCoolPool>> {
        let ProtocolRuntime::Vless(runtime) = &self.runtime else {
            anyhow::bail!("node '{}' has no VLESS runtime", self.node.name);
        };
        runtime.shared_cool_pool()
    }

    pub(crate) fn vless_separate_cool_pool(
        &self,
    ) -> anyhow::Result<Arc<crate::proxy::vless::cool::VlessCoolPool>> {
        let ProtocolRuntime::Vless(runtime) = &self.runtime else {
            anyhow::bail!("node '{}' has no VLESS runtime", self.node.name);
        };
        runtime.separate_cool_pool()
    }

    pub fn vless_source_id(
        &self,
        scope: u64,
        client: std::net::SocketAddr,
        path: honk_config::node::VlessUdpPath,
        reply_destination: Option<std::net::SocketAddr>,
        packet_source: Option<[u8; 16]>,
    ) -> anyhow::Result<[u8; 8]> {
        let ProtocolRuntime::Vless(runtime) = &self.runtime else {
            anyhow::bail!("node '{}' has no VLESS runtime", self.node.name);
        };
        Ok(runtime.source_id(scope, client, path, reply_destination, packet_source))
    }

    pub(crate) fn acquire_vless_carrier(
        &self,
    ) -> anyhow::Result<tokio::sync::OwnedSemaphorePermit> {
        acquire(&self.vless_carriers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_source_extends_only_the_legacy_hash_suffix() {
        let key = [3; 32];
        let runtime = VlessRuntime {
            h2: None,
            shared_cool: None,
            separate_cool: None,
            tcp_warm: None,
            udp_warm: None,
            source_key: OnceLock::from(key),
        };
        let client = "192.0.2.1:53000".parse().unwrap();
        let mut bytes = b"honk-vless-xudp-source-v2".to_vec();
        bytes.extend_from_slice(&42u64.to_be_bytes());
        bytes.extend_from_slice(&[4, 192, 0, 2, 1]);
        bytes.extend_from_slice(&53000u16.to_be_bytes());
        bytes.extend_from_slice(&[2, 0]);
        for source in [None, Some([9; 16])] {
            let mut input = bytes.clone();
            if let Some(source) = source {
                input.extend_from_slice(b"\0packet-source-v1\0");
                input.extend_from_slice(&source);
            }
            let hash = blake3::keyed_hash(&key, &input);
            let mut expected: [u8; 8] = hash.as_bytes()[..8].try_into().unwrap();
            if expected == [0; 8] {
                expected[7] = 1;
            }
            assert_eq!(
                runtime.source_id(42, client, VlessUdpPath::Xudp, None, source),
                expected
            );
        }
    }
}
