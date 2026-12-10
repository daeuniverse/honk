use std::future::Future;
use std::sync::Arc;

use tokio::sync::{Mutex, watch};

use super::cache::DnsCache;
use super::forwarder::DnsForwarder;
use super::outcome::DnsOutcome;
use super::query::{DnsRequestMeta, IngressProfile};
use super::runtime::{DnsServiceProvider, RuntimeLease};

mod cache_control;
pub(crate) mod name_resolution;

#[derive(Clone)]
pub struct DnsService {
    backend: Arc<DnsServiceBackend>,
    flush_generation: watch::Sender<u64>,
    pub(crate) observer: crate::observe::DnsObserver,
    pub(crate) audit: crate::audit::DnsAudit,
}

enum DnsServiceBackend {
    Runtime(Arc<DnsServiceProvider>),
    Standalone(Arc<DnsForwarder>),
}

struct OperationToken {
    generation: u64,
    updates: watch::Receiver<u64>,
}

#[derive(Debug, thiserror::Error)]
#[error("DNS operation cancelled by cache flush at generation {generation}")]
struct OperationCancelled {
    generation: u64,
}

impl OperationToken {
    async fn run<T>(
        &mut self,
        operation: impl Future<Output = T>,
    ) -> Result<T, OperationCancelled> {
        if *self.updates.borrow() != self.generation {
            return Err(OperationCancelled {
                generation: self.generation,
            });
        }
        tokio::pin!(operation);
        // Operation first avoids a watch waiter per ready query; a flush
        // published before completion was observed still cancels it.
        tokio::select! {
            biased;
            result = &mut operation => match self.updates.has_changed() {
                Ok(false) => Ok(result),
                Ok(true) | Err(_) => Err(OperationCancelled {
                    generation: self.generation,
                }),
            },
            _ = self.updates.changed() => Err(OperationCancelled {
                generation: self.generation,
            }),
        }
    }
}

impl DnsService {
    pub fn with_forwarder(forwarder: Arc<DnsForwarder>) -> Self {
        let (flush_generation, _) = watch::channel(0);
        Self {
            backend: Arc::new(DnsServiceBackend::Standalone(forwarder)),
            flush_generation,
            observer: Default::default(),
            audit: Default::default(),
        }
    }

    pub(crate) fn with_provider(provider: Arc<DnsServiceProvider>) -> Self {
        let (flush_generation, _) = watch::channel(0);
        Self {
            backend: Arc::new(DnsServiceBackend::Runtime(provider)),
            flush_generation,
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
            DnsRequestMeta::EMPTY.with_origin(crate::dns::query::DnsRequestOrigin::Api)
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
        let forwarder = lease
            .as_ref()
            .map_or_else(|| self.forwarder(), |l| Arc::clone(l.runtime().forwarder()));
        let resolve = std::pin::pin!(
            forwarder.resolve_outcome_with_context_and_profile(raw_query, metadata, ingress)
        );
        Ok(operation
            .run(self.observer.run(lease.as_ref(), resolve))
            .await???
            .into_rendered())
    }

    pub(crate) async fn resolve_client_outcome_with_runtime(
        &self,
        runtime: &RuntimeLease,
        query: &crate::observe::DnsTelemetry<'_>,
        metadata: DnsRequestMeta,
        evidence: Option<&mut crate::dns::outcome::RouteSource>,
    ) -> anyhow::Result<DnsOutcome> {
        let options = crate::dns::forwarder::ResolveOptions::default();
        let resolve = std::pin::pin!(runtime.runtime().forwarder().resolve_inner(
            query,
            metadata,
            &options,
            crate::dns::forwarder::ResolveMode::Strict,
            evidence
        ));
        self.operation()
            .run(self.observer.run(Some(runtime), resolve))
            .await??
            .map_err(Into::into)
    }

    #[cfg(feature = "socket-protect")]
    pub async fn invalidate_for_network_change(&self) -> anyhow::Result<()> {
        self.forwarder()
            .upstream_pool
            .invalidate_for_network_change()
            .await?;
        self.flush_cache().await?;
        Ok(())
    }

    pub async fn flush_cache(&self) -> anyhow::Result<bool> {
        Ok(self
            .invalidate_cache(crate::dns::cache::CacheInvalidation::All)
            .await?
            .persistent)
    }

    pub fn cache(&self) -> Arc<Mutex<DnsCache>> {
        match self.backend.as_ref() {
            DnsServiceBackend::Runtime(provider) => provider.current().cache(),
            DnsServiceBackend::Standalone(forwarder) => forwarder.cache(),
        }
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

    pub fn forwarder(&self) -> Arc<DnsForwarder> {
        match self.backend.as_ref() {
            DnsServiceBackend::Runtime(provider) => Arc::clone(provider.current().forwarder()),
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
