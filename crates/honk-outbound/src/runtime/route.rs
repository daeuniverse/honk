//! Runtimes for routes through group exits. A route is a selection result,
//! not a configured node, so it has no `NodeRuntime`; it dials over the
//! runtimes its generation already holds for its hops.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Weak};

use honk_config::node::MAX_CHAIN_HOPS;
use honk_config::route::Route;

use super::{NodeRuntime, Ordering};

/// Maximum route runtimes cached per generation. A route past it dials over an
/// uncached runtime.
pub const MAX_ROUTE_RUNTIMES: usize = 4096;

const _: () = assert!(MAX_CHAIN_HOPS == 4);

/// The ordered hop runtimes owned by this generation. Protocol state, tasks
/// and transport evidence stay with each hop.
#[derive(Debug)]
pub struct RouteRuntime {
    hops: RouteHops,
    prefixes: Arc<QuicPrefixes>,
    cached: bool,
}

#[derive(Debug)]
enum RouteHops {
    Two([Arc<NodeRuntime>; 2]),
    Three([Arc<NodeRuntime>; 3]),
    Four([Arc<NodeRuntime>; 4]),
}

#[derive(Debug)]
pub(super) struct QuicPrefixes {
    slots: parking_lot::RwLock<HashMap<Box<[uuid::Uuid]>, Arc<NodeRuntime>>>,
    retired: Arc<std::sync::atomic::AtomicBool>,
    owner: std::sync::LazyLock<Arc<super::TaskOwner>>,
}

impl Default for QuicPrefixes {
    fn default() -> Self {
        Self {
            slots: Default::default(),
            retired: Default::default(),
            owner: std::sync::LazyLock::new(|| Arc::new(super::TaskOwner::production())),
        }
    }
}

impl QuicPrefixes {
    pub(super) fn with_owner(owner: Arc<super::TaskOwner>) -> Self {
        Self {
            owner: owner.into(),
            ..Self::default()
        }
    }

    pub(super) fn reap(&self) {
        if let Some(owner) = std::sync::LazyLock::get(&self.owner) {
            owner.reap();
        }
    }

    pub(super) fn retire(&self) {
        let _gate = self.slots.write();
        self.retired
            .store(true, std::sync::atomic::Ordering::Release);
    }

    pub(super) async fn close(&self, force: bool) {
        self.retire();
        if force && let Some(owner) = std::sync::LazyLock::get(&self.owner) {
            owner.abort();
        }
        let nodes: Vec<_> = self.slots.read().values().cloned().collect();
        for node in nodes {
            let super::ProtocolRuntime::Quic(slot) = &node.runtime else {
                unreachable!()
            };
            if force {
                slot.force_close().await
            } else {
                slot.release_warm().await
            }
        }
        if force && let Some(owner) = std::sync::LazyLock::get(&self.owner) {
            owner.close().await;
        }
    }
}

impl RouteRuntime {
    /// `None` when any hop is missing from `nodes`.
    pub(super) fn build(
        ids: &[uuid::Uuid],
        nodes: &HashMap<uuid::Uuid, Arc<NodeRuntime>>,
        prefixes: Arc<QuicPrefixes>,
        cached: bool,
    ) -> Option<Self> {
        Self::with_hops(ids, |id| nodes.get(id).cloned(), prefixes, cached)
    }

    pub(super) fn with_hops(
        ids: &[uuid::Uuid],
        get: impl Fn(&uuid::Uuid) -> Option<Arc<NodeRuntime>>,
        prefixes: Arc<QuicPrefixes>,
        cached: bool,
    ) -> Option<Self> {
        let hops = match ids {
            [a, b] => RouteHops::Two([get(a)?, get(b)?]),
            [a, b, c] => RouteHops::Three([get(a)?, get(b)?, get(c)?]),
            [a, b, c, d] => RouteHops::Four([get(a)?, get(b)?, get(c)?, get(d)?]),
            _ => unreachable!("routes contain two to four hops"),
        };
        Some(Self {
            hops,
            prefixes,
            cached,
        })
    }

    pub(crate) fn quic_hop(
        &self,
        index: usize,
        prefix: impl FnOnce(Arc<std::sync::atomic::AtomicBool>) -> crate::proxy::PacketPrefix,
    ) -> anyhow::Result<Arc<NodeRuntime>> {
        let mut key = [uuid::Uuid::nil(); MAX_CHAIN_HOPS];
        let ids = &mut key[..=index];
        for (id, hop) in ids.iter_mut().zip(self.hops()) {
            *id = hop.node.id;
        }
        let table = &self.prefixes;
        let mut slots = table.slots.write();
        anyhow::ensure!(
            !table.retired.load(std::sync::atomic::Ordering::Acquire),
            "QUIC prefix generation is retired"
        );
        if self.cached
            && let Some(node) = slots.get(&*ids)
        {
            return Ok(node.clone());
        }
        let node =
            self.hops()[index].quic_over(prefix(table.retired.clone()), Arc::clone(&table.owner));
        if self.cached {
            slots.insert(Box::from(&*ids), node.clone());
        }
        Ok(node)
    }

    // Later QUIC hops share a generation-private owner even when every bare hop moves.
    pub(crate) fn hop_liveness(&self, used: usize) -> impl Fn() -> bool + use<> {
        let hops = self.hops();
        let flags = std::array::from_fn::<_, MAX_CHAIN_HOPS, _>(|i| {
            hops.get(i).map(|hop| hop.transport_quality.closed.clone())
        });
        let uses_prefix = hops[1..used].iter().any(|h| h.node.datagram_ingress());
        let prefix = uses_prefix
            .then(|| LazyLock::get(&self.prefixes.owner).map_or_else(Weak::new, Arc::downgrade));
        move || {
            flags.iter().flatten().all(|f| !f.load(Ordering::Acquire))
                && prefix
                    .as_ref()
                    .is_none_or(|p| p.upgrade().is_some_and(|o| !o.is_closed()))
        }
    }

    pub(super) fn retire_private(&self) {
        self.prefixes.retire();
    }

    pub(super) async fn close_private(&self) {
        self.prefixes.close(true).await;
    }

    /// Intrinsic UDP capability of the entire captured hop sequence.
    pub fn udp_capable(&self) -> bool {
        crate::descriptor::udp_carrier_index(self.hops(), |hop| Some(hop.node.as_ref())).is_some()
    }

    /// The hop runtimes, entry first.
    pub fn hops(&self) -> &[Arc<NodeRuntime>] {
        match &self.hops {
            RouteHops::Two(hops) => hops,
            RouteHops::Three(hops) => hops,
            RouteHops::Four(hops) => hops,
        }
    }
}

/// A generation's route runtimes, each built once on first use. The lock is a
/// leaf: no other lock is taken and nothing is awaited while it is held.
#[derive(Debug, Default)]
pub(super) struct RouteRuntimes {
    routes: parking_lot::RwLock<HashMap<Route, Arc<RouteRuntime>>>,
    pub(super) prefixes: Arc<QuicPrefixes>,
    full_warned: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub(super) builds: std::sync::atomic::AtomicUsize,
}

impl RouteRuntimes {
    pub(super) fn retire(&self, terminal: &std::sync::atomic::AtomicBool) {
        let _routes = self.routes.write();
        self.prefixes.retire();
        terminal.store(true, std::sync::atomic::Ordering::Release);
    }

    pub(super) fn tasks_failed(&self) -> bool {
        std::sync::LazyLock::get(&self.prefixes.owner).is_some_and(|owner| owner.has_failed())
    }

    pub(super) fn get_or_build(
        &self,
        route: &Route,
        nodes: &HashMap<uuid::Uuid, Arc<NodeRuntime>>,
    ) -> Option<Arc<RouteRuntime>> {
        if let Some(runtime) = self.routes.read().get(route) {
            return Some(Arc::clone(runtime));
        }
        let mut routes = self.routes.write();
        if let Some(runtime) = routes.get(route) {
            return Some(Arc::clone(runtime));
        }
        if self
            .prefixes
            .retired
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return None;
        }
        let runtime = Arc::new(RouteRuntime::build(
            route.hops(),
            nodes,
            self.prefixes.clone(),
            routes.len() < MAX_ROUTE_RUNTIMES,
        )?);
        #[cfg(test)]
        self.builds
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if routes.len() < MAX_ROUTE_RUNTIMES {
            routes.insert(*route, Arc::clone(&runtime));
        } else if !self
            .full_warned
            .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            tracing::warn!(
                limit = MAX_ROUTE_RUNTIMES,
                "route runtime cache is full; further routes dial without caching"
            );
        }
        Some(runtime)
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.routes.read().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::{ProxyRegistry, TcpOutbound};
    use crate::runtime::OutboundRuntimeRegistry;
    use crate::transport_quality::PressureReason;
    use honk_config::node::Node;
    use std::time::{Duration, Instant};

    fn chain() -> (OutboundRuntimeRegistry, Node, tokio::net::TcpSocket) {
        // Reserve the entry without listening: the real dial builds the prefix but cannot leave loopback.
        let entry = tokio::net::TcpSocket::new_v4().unwrap();
        entry.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let front =
            Node::from_share_link(&format!("socks5://{}#front", entry.local_addr().unwrap()))
                .unwrap();
        let exit = Node::from_share_link("hy2://test@later.invalid:443#exit").unwrap();
        let chain = Node::chain_from_nodes("via", &[&front, &exit]).unwrap();
        (
            OutboundRuntimeRegistry::build(&[chain.clone(), front, exit]).unwrap(),
            chain,
            entry,
        )
    }

    async fn prefix(chain: Arc<NodeRuntime>) -> Arc<NodeRuntime> {
        let registry = ProxyRegistry::default_resolver().unwrap();
        registry
            .find(chain.node.protocol())
            .unwrap()
            .dial_runtime(
                chain.clone(),
                "192.0.2.1:80".parse().unwrap(),
                None,
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        chain
            .chain_path()
            .unwrap()
            .quic_hop(1, |_| panic!("dial did not populate the prefix"))
            .unwrap()
    }

    async fn fail_child(prefix: &NodeRuntime) {
        let task = prefix
            .task_scope()
            .spawn(async { panic!("prefix child failed") })
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !task.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn prefix_pressure_is_not_bare_node_pressure() {
        let (generation, via, _entry) = chain();
        let chain = generation.get(&via.id).unwrap();
        let bare = chain.chain_hops()[1].transport_quality();
        bare.enable();
        let prefix = prefix(chain).await;
        let quality = prefix.transport_quality();
        quality.enable();
        prefix.quic().unwrap().transport_quality.report(
            false,
            PressureReason::Loss,
            Instant::now(),
        );
        assert_eq!(quality.snapshot()[0].unwrap().reason, PressureReason::Loss);
        assert!(bare.snapshot().iter().all(Option::is_none));
        generation.shutdown().await;
    }

    #[tokio::test]
    async fn private_prefix_failure_reaches_guard_close() {
        let (generation, via, _entry) = chain();
        let mut guard = generation.try_ephemeral_guarded(&via).unwrap();
        let slot = prefix(guard.runtime()).await;
        fail_child(&slot).await;
        assert!(matches!(
            guard.close().await,
            Err(crate::runtime::RuntimeCleanupError)
        ));
        assert!(!generation.tasks_failed());
        generation.shutdown().await;
    }

    #[tokio::test]
    async fn idle_reap_collects_prefix_failure_without_creating_an_owner() {
        let (generation, via, _entry) = chain();
        generation.reap_idle_resources();
        assert!(std::sync::LazyLock::get(&generation.routes.prefixes.owner).is_none());
        let slot = prefix(generation.get(&via.id).unwrap()).await;
        fail_child(&slot).await;
        assert!(!generation.tasks_failed());
        generation.reap_idle_resources();
        assert!(generation.tasks_failed());
        generation.shutdown().await;
    }
}
