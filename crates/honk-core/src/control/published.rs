use super::{Config, GroupManager, Router};
use crate::config_diagnostics::{DiagnosticBuckets, DiagnosticUpdate};
use crate::observe::catalog::CatalogIdentity;
use honk_outbound::runtime::OutboundRuntimeRegistry;
use parking_lot::RwLock;
use std::sync::{Arc, Weak};

#[derive(Clone)]
pub struct PublishedGeneration {
    pub generation: u64,
    pub config: Arc<Config>,
    pub router: Arc<Router>,
    pub group_manager: Arc<GroupManager>,
    pub runtime_registry: Arc<OutboundRuntimeRegistry>,
    pub diagnostics: Arc<DiagnosticBuckets>,
    pub(crate) catalog: Option<Arc<CatalogIdentity>>,
}

// A Ready mapping can outlive many publications. Weak identities prevent address
// reuse without keeping the old routing objects alive. Diagnostics are not routing.
#[cfg(all(feature = "embedded", packet_datapath))]
pub(super) struct WeakRoutingIdentity {
    generation: u64,
    config: Weak<Config>,
    router: Weak<Router>,
    group_manager: Weak<GroupManager>,
    runtime_registry: Weak<OutboundRuntimeRegistry>,
}

impl PublishedGeneration {
    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(super) fn weak_routing_identity(&self) -> WeakRoutingIdentity {
        WeakRoutingIdentity {
            generation: self.generation,
            config: Arc::downgrade(&self.config),
            router: Arc::downgrade(&self.router),
            group_manager: Arc::downgrade(&self.group_manager),
            runtime_registry: Arc::downgrade(&self.runtime_registry),
        }
    }

    pub(crate) fn same_routing_identity(&self, other: &Self) -> bool {
        self.generation == other.generation
            && Arc::ptr_eq(&self.config, &other.config)
            && Arc::ptr_eq(&self.router, &other.router)
            && Arc::ptr_eq(&self.group_manager, &other.group_manager)
            && Arc::ptr_eq(&self.runtime_registry, &other.runtime_registry)
    }

    pub(super) fn updated_diagnostics(&self, update: DiagnosticUpdate) -> Arc<DiagnosticBuckets> {
        let buckets = match update {
            DiagnosticUpdate::Preserve => return Arc::clone(&self.diagnostics),
            DiagnosticUpdate::Replace(buckets) => buckets,
            update => {
                let mut buckets = self.diagnostics.as_ref().clone();
                buckets.apply(update);
                buckets
            }
        };
        if buckets == *self.diagnostics {
            Arc::clone(&self.diagnostics)
        } else {
            Arc::new(buckets)
        }
    }
}

#[derive(Clone)]
pub struct PublishedGenerationHandle(Arc<RwLock<Arc<PublishedGeneration>>>);

#[derive(Clone)]
pub struct WeakPublishedGeneration(Weak<RwLock<Arc<PublishedGeneration>>>);

impl PublishedGenerationHandle {
    pub(super) fn new(initial: PublishedGeneration) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(initial))))
    }

    pub fn load(&self) -> Arc<PublishedGeneration> {
        Arc::clone(&self.0.read())
    }

    // A passive-open commit cannot wait for publication under the packet scope lock.
    pub(super) fn routing_current(&self, pinned: &PublishedGeneration) -> bool {
        self.0
            .try_read()
            .is_some_and(|p| p.same_routing_identity(pinned))
    }

    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(super) fn routing_live(&self, id: &WeakRoutingIdentity) -> bool {
        self.0.try_read().is_some_and(|p| {
            p.generation == id.generation
                && Arc::as_ptr(&p.config) == id.config.as_ptr()
                && Arc::as_ptr(&p.router) == id.router.as_ptr()
                && Arc::as_ptr(&p.group_manager) == id.group_manager.as_ptr()
                && Arc::as_ptr(&p.runtime_registry) == id.runtime_registry.as_ptr()
                && !p.runtime_registry.is_shutdown()
        })
    }

    pub fn downgrade(&self) -> WeakPublishedGeneration {
        WeakPublishedGeneration(Arc::downgrade(&self.0))
    }

    pub(super) fn publish(&self, next: impl Into<Arc<PublishedGeneration>>) {
        let next = next.into();
        let old = std::mem::replace(&mut *self.0.write(), next);
        drop(old);
    }
}

impl WeakPublishedGeneration {
    pub fn upgrade(&self) -> Option<Arc<PublishedGeneration>> {
        Some(Arc::clone(&self.0.upgrade()?.read()))
    }
}

#[cfg(test)]
impl PublishedGenerationHandle {
    pub(crate) fn leaf_unlocked_for_test(&self) -> bool {
        self.0.try_write().is_some()
    }

    pub(crate) fn fixture(
        config: Arc<Config>,
        router: Arc<Router>,
        group_manager: Arc<GroupManager>,
        runtime_registry: Arc<OutboundRuntimeRegistry>,
    ) -> Self {
        Self::new(PublishedGeneration {
            generation: 0,
            config,
            router,
            group_manager,
            runtime_registry,
            diagnostics: Arc::default(),
            catalog: None,
        })
    }

    pub(crate) fn for_config(config: Config) -> Self {
        let router = Arc::new(Router::from_config(&config.routing).unwrap());
        let groups = Arc::new(GroupManager::new(&config.groups, &config.nodes));
        let registry = Arc::new(OutboundRuntimeRegistry::build(&config.nodes).unwrap());
        Self::fixture(Arc::new(config), router, groups, registry)
    }

    pub(crate) fn update_for_test<R>(
        &self,
        update: impl FnOnce(&mut PublishedGeneration) -> R,
    ) -> R {
        let mut next = (*self.load()).clone();
        let result = update(&mut next);
        self.publish(next);
        result
    }
}
