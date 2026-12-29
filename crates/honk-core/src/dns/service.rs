use std::future::Future;
use std::sync::Arc;

use tokio::sync::watch;

use super::DnsResources;
use super::runtime::{DnsServiceProvider, RuntimeLease};
use honk_dns::{
    cache::DnsCacheService,
    executor::{CacheAccess, DnsOutcome},
    outcome::RouteSource,
    query::{DnsRequestMeta, IngressProfile},
};

pub(crate) mod cache_control;
pub(crate) mod name_resolution;

#[derive(Clone)]
pub struct DnsService {
    backend: Arc<DnsServiceBackend>,
    flush_generation: watch::Sender<u64>,
    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(crate) suppress_client_aaaa: Arc<std::sync::atomic::AtomicBool>,
    pub(crate) controls: Arc<cache_control::CacheControl>,
    pub(crate) observer: crate::observe::DnsObserver,
    pub(crate) audit: crate::audit::DnsAudit,
}

enum DnsServiceBackend {
    Runtime(Arc<DnsServiceProvider>),
    Standalone(Arc<DnsResources>),
}

struct OperationToken {
    generation: u64,
    updates: watch::Receiver<u64>,
}

#[derive(Debug, thiserror::Error)]
#[error("DNS operation cancelled by cache flush at generation {generation}")]
struct OperationCancelled {
    generation: u64,
    #[source]
    reason: honk_outbound::proxy::PacketRejection,
}

impl OperationToken {
    async fn run<T>(
        &mut self,
        operation: impl Future<Output = T>,
    ) -> Result<T, OperationCancelled> {
        let cancelled = OperationCancelled {
            generation: self.generation,
            reason: honk_outbound::proxy::PacketRejection::Cancelled,
        };
        if *self.updates.borrow() != self.generation {
            return Err(cancelled);
        }
        tokio::pin!(operation);
        // Operation first avoids a watch waiter per ready query; a flush
        // published before completion was observed still cancels it.
        tokio::select! {
            biased;
            result = &mut operation => match self.updates.has_changed() {
                Ok(false) => Ok(result),
                Ok(true) | Err(_) => Err(cancelled),
            },
            _ = self.updates.changed() => Err(cancelled),
        }
    }
}

impl DnsService {
    pub fn standalone(resources: Arc<DnsResources>) -> Self {
        let (flush_generation, _) = watch::channel(0);
        Self {
            backend: Arc::new(DnsServiceBackend::Standalone(resources)),
            flush_generation,
            #[cfg(all(feature = "embedded", packet_datapath))]
            suppress_client_aaaa: Arc::default(),
            controls: Arc::default(),
            observer: Default::default(),
            audit: Default::default(),
        }
    }

    pub(crate) fn with_provider(provider: Arc<DnsServiceProvider>) -> Self {
        let (flush_generation, _) = watch::channel(0);
        Self {
            backend: Arc::new(DnsServiceBackend::Runtime(provider)),
            flush_generation,
            #[cfg(all(feature = "embedded", packet_datapath))]
            suppress_client_aaaa: Arc::default(),
            controls: Arc::default(),
            observer: Default::default(),
            audit: Default::default(),
        }
    }

    pub async fn resolve(
        &self,
        raw_query: &[u8],
        ingress: IngressProfile,
    ) -> anyhow::Result<Vec<u8>> {
        let metadata = if ingress == IngressProfile::Api {
            DnsRequestMeta::EMPTY.with_origin(honk_dns::query::DnsRequestOrigin::Api)
        } else {
            DnsRequestMeta::EMPTY
        };
        self.resolve_with_context(raw_query, metadata, ingress)
            .await
    }

    pub async fn resolve_with_context(
        &self,
        raw_query: &[u8],
        metadata: DnsRequestMeta,
        ingress: IngressProfile,
    ) -> anyhow::Result<Vec<u8>> {
        let mut operation = self.operation();
        let lease = self.provider().map(|p| p.try_acquire()).transpose()?;
        let resources = lease
            .as_ref()
            .map_or_else(|| self.resources(), |l| l.runtime().resources().clone());
        let query = crate::observe::DnsTelemetry::new(raw_query, ingress, false);
        let resolve = std::pin::pin!(resources.resolve(
            &query,
            metadata,
            None,
            CacheAccess::Normal,
            false,
            false,
            None,
            None
        ));
        Ok(operation
            .run(self.observer.run(lease.as_ref(), resolve))
            .await???
            .rendered)
    }

    pub(crate) async fn resolve_client_outcome_with_runtime(
        &self,
        runtime: &RuntimeLease,
        query: &crate::observe::DnsTelemetry<'_>,
        metadata: DnsRequestMeta,
        evidence: Option<&mut RouteSource>,
    ) -> anyhow::Result<DnsOutcome> {
        #[cfg(all(feature = "embedded", packet_datapath))]
        let suppress_client_aaaa = self
            .suppress_client_aaaa
            .load(std::sync::atomic::Ordering::Relaxed);
        #[cfg(not(all(feature = "embedded", packet_datapath)))]
        let suppress_client_aaaa = false;
        let resolve = std::pin::pin!(runtime.runtime().resources().resolve(
            query,
            metadata,
            None,
            CacheAccess::Normal,
            false,
            suppress_client_aaaa,
            None,
            evidence,
        ));
        self.operation()
            .run(self.observer.run(Some(runtime), resolve))
            .await??
            .map_err(Into::into)
    }

    #[cfg(feature = "socket-protect")]
    pub async fn invalidate_for_network_change(&self) -> anyhow::Result<()> {
        self.resources()
            .pool
            .invalidate_for_network_change()
            .await?;
        self.flush_cache().await?;
        Ok(())
    }

    pub async fn flush_cache(&self) -> anyhow::Result<bool> {
        Ok(self
            .invalidate_cache(cache_control::CacheInvalidation::All)
            .await?
            .persistent)
    }

    pub fn cache(&self) -> Arc<DnsCacheService> {
        self.resources().cache.clone()
    }

    pub(crate) fn provider(&self) -> Option<Arc<DnsServiceProvider>> {
        match self.backend.as_ref() {
            DnsServiceBackend::Runtime(provider) => Some(Arc::clone(provider)),
            DnsServiceBackend::Standalone(_) => None,
        }
    }

    pub(crate) fn try_acquire_runtime(
        &self,
    ) -> Result<RuntimeLease, super::runtime::DnsUnavailable> {
        match self.backend.as_ref() {
            DnsServiceBackend::Runtime(provider) => provider.try_acquire(),
            DnsServiceBackend::Standalone(_) => {
                unreachable!("runtime admission requires a runtime DNS service")
            }
        }
    }

    pub fn resources(&self) -> Arc<DnsResources> {
        match self.backend.as_ref() {
            DnsServiceBackend::Runtime(provider) => Arc::clone(provider.current().resources()),
            DnsServiceBackend::Standalone(forwarder) => Arc::clone(forwarder),
        }
    }

    fn operation(&self) -> OperationToken {
        let updates = self.flush_generation.subscribe();
        let generation = *updates.borrow();
        OperationToken {
            generation,
            updates,
        }
    }
}

impl honk_outbound::bootstrap::EchResolver for DnsService {
    fn required(&self) -> std::io::Result<bool> {
        match self.backend.as_ref() {
            DnsServiceBackend::Runtime(provider) => {
                provider.ech_required().map_err(std::io::Error::other)
            }
            DnsServiceBackend::Standalone(resources) => Ok(resources.ech_upstream.is_some()),
        }
    }

    fn lookup(&self, host: &str) -> std::io::Result<Option<honk_outbound::bootstrap::EchLookup>> {
        use std::io;

        let mut operation = self.operation();
        let (lease, resources) = match self.backend.as_ref() {
            DnsServiceBackend::Runtime(provider) => {
                let Some(lease) = provider.try_acquire_ech().map_err(io::Error::other)? else {
                    return Ok(None);
                };
                let resources = lease.runtime().resources().clone();
                (Some(lease), resources)
            }
            DnsServiceBackend::Standalone(resources) if resources.ech_upstream.is_some() => {
                (None, Arc::clone(resources))
            }
            DnsServiceBackend::Standalone(_) => return Ok(None),
        };
        let observer = self.observer.clone();
        let host =
            honk_config::node::ech_discovery_name(host).ok_or(io::ErrorKind::InvalidInput)?;
        let name = name_resolution::normalize_domain(host)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        Ok(Some(Box::pin(async move {
            let exchange = std::pin::pin!(resources.exchange_ech(&name));
            operation
                .run(observer.run(lease.as_ref(), exchange))
                .await
                .map_err(io::Error::other)?
                .map_err(io::Error::other)?
        })))
    }
}
