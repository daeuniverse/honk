//! Runtimes for routes through group exits. A route is a selection result,
//! not a configured node, so it has no `NodeRuntime`; it dials over the
//! runtimes its generation already holds for its hops.

use std::collections::HashMap;
use std::sync::Arc;

use honk_config::node::MAX_CHAIN_HOPS;
use honk_config::route::Route;

use super::NodeRuntime;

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
        let get = |id: &uuid::Uuid| nodes.get(id).cloned();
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

    pub(super) async fn close_private(&self) {
        self.prefixes.close(true).await;
    }

    /// Intrinsic UDP capability of the entire captured hop sequence.
    pub fn udp_capable(&self) -> bool {
        crate::descriptor::tunneled_hops_carry_udp(self.hops(), |hop| Some(hop.node.as_ref()))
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
