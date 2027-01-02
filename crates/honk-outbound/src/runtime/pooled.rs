use std::sync::Arc;

use super::{CapturedDialAdmission, NodeRuntime, Ordering, ProtocolRuntime, WarmRetention};

macro_rules! protocol_pool {
    ($slot:expr, $v:ident => $vless:expr, $($rest:tt)*) => {
        match $slot {
            #[cfg(feature = "rprx")]
            ProtocolRuntime::Vless($v) => $vless,
            $($rest)*
        }
    };
}

impl NodeRuntime {
    /// QUIC handshakes need a live prefix before selection. Lease the original
    /// pools' capacity and keep the plane's single WireGuard peer.
    pub(crate) fn private_prefix(
        &self,
        speculative: bool,
    ) -> anyhow::Result<Option<super::EphemeralRuntimeGuard>> {
        if !speculative
            || self.node.datagram_ingress()
            || (matches!(self.runtime, ProtocolRuntime::None) && self.xhttp.is_none())
        {
            return Ok(None);
        }
        let owner = Arc::new(super::TaskOwner::default());
        super::tasks::sync_scope_owner(Some(Arc::downgrade(&owner)), || {
            let runtime = protocol_pool!(&self.runtime, v => ProtocolRuntime::Vless(v.private()?),
                ProtocolRuntime::AnyTls(v) => ProtocolRuntime::AnyTls(super::AnyTlsRuntime {
                    pool: Arc::new(v.pool.private()?), tls: Default::default(),
                }),
                ProtocolRuntime::WireGuard(wg) => ProtocolRuntime::WireGuard(super::WireGuardRuntime::new(wg.registry().clone())),
                ProtocolRuntime::None => ProtocolRuntime::None,
                ProtocolRuntime::Quic(_) | ProtocolRuntime::Chain(_) => unreachable!(),
            );
            let runtime = Arc::new(Self {
                node: self.node.clone(),
                udp_capable: self.udp_capable,
                runtime,
                xhttp: self.xhttp.as_ref().map(|x| x.private()).transpose()?,
                transport_quality: Default::default(),
                ephemeral: true,
                task_owner: Some(owner),
                warm_retention: Default::default(),
                vless_carriers: self.vless_carriers.clone(),
            });
            Ok(Some(super::EphemeralRuntimeGuard {
                runtime: Some(runtime),
            }))
        })
    }

    fn sync_pooled_retention(&self, retention: u8, was_unretained: bool) {
        if let Some(xhttp) = &self.xhttp {
            xhttp.set_warm_retained(retention != 0);
        }
        protocol_pool!(&self.runtime, v => v.sync_warm_retention(retention),
            ProtocolRuntime::AnyTls(v) => { if retention == 0 || was_unretained { v.pool.set_warm_retained(retention != 0); } },
            ProtocolRuntime::WireGuard(v) => v.set_retained(retention != 0),
            ProtocolRuntime::None | ProtocolRuntime::Quic(_) | ProtocolRuntime::Chain(_) => (),
        );
    }

    pub(super) fn bind_dial_admission(&self, admission: &CapturedDialAdmission) {
        if let Some(xhttp) = &self.xhttp {
            xhttp.set_dial_admission(admission.clone());
        }
        if let ProtocolRuntime::AnyTls(v) = &self.runtime {
            v.pool.set_dial_admission(admission.clone());
        }
    }

    pub(super) fn shutdown_pools(&self) {
        if let Some(xhttp) = &self.xhttp {
            xhttp.shutdown();
        }
        protocol_pool!(&self.runtime, v => v.shutdown(),
            ProtocolRuntime::AnyTls(v) => v.pool.shutdown(),
            ProtocolRuntime::WireGuard(v) => v.shutdown(),
            ProtocolRuntime::None | ProtocolRuntime::Quic(_) | ProtocolRuntime::Chain(_) => (),
        );
    }

    #[cfg(feature = "socket-protect")]
    pub(super) async fn release_network_holds(&self) {
        let mut retention = self.warm_retention.lock().await;
        *retention = 0;
        self.sync_pooled_retention(0, false);
    }

    pub(super) fn retire_pools(&self) {
        if let Some(xhttp) = &self.xhttp {
            xhttp.retire();
        }
        protocol_pool!(&self.runtime, v => v.retire(),
            ProtocolRuntime::AnyTls(v) => {v.pool.retire(); v.tls.close();},
            ProtocolRuntime::WireGuard(v) => v.set_retained(false),
            ProtocolRuntime::None | ProtocolRuntime::Quic(_) | ProtocolRuntime::Chain(_) => (),
        );
    }

    pub(super) fn pooled_session_count(&self) -> usize {
        let protocol = protocol_pool!(&self.runtime, v => v.live_session_count(),
            ProtocolRuntime::AnyTls(v) => v.pool.live_session_count(),
            _ => 0,
        );
        protocol
            + self
                .xhttp
                .iter()
                .flat_map(|x| x.pools())
                .map(|p| p.live_session_count())
                .sum::<usize>()
    }

    pub(super) fn pools_are_warm_for(&self, _requirement: crate::proxy::WarmRequirement) -> bool {
        self.xhttp
            .iter()
            .flat_map(|x| x.pools())
            .all(|p| p.has_usable_session())
            && protocol_pool!(&self.runtime, v => v.is_warm_or_stateless_for(_requirement),
                ProtocolRuntime::AnyTls(v) => v.pool.has_usable_session(),
                ProtocolRuntime::WireGuard(v) => v.is_warm(),
                ProtocolRuntime::None | ProtocolRuntime::Quic(_) | ProtocolRuntime::Chain(_) => true,
            )
    }

    pub(crate) async fn retain_warm(self: &Arc<Self>, reason: WarmRetention) -> WarmAttempt {
        let mut retention = Arc::clone(&self.warm_retention).lock_owned().await;
        let bit = reason.bit();
        let inserted = *retention & bit == 0;
        let was_unretained = *retention == 0;
        *retention |= bit;
        if inserted {
            self.sync_pooled_retention(*retention, was_unretained);
        }
        WarmAttempt {
            runtime: Arc::clone(self),
            retention: Some(retention),
            reason,
            inserted,
        }
    }

    async fn release_warm_state(&self) {
        self.sync_pooled_retention(0, false);
        if let ProtocolRuntime::Quic(runtime) = &self.runtime {
            runtime.release_warm().await;
        }
    }

    async fn release_warm_locked(
        self: &Arc<Self>,
        mut retention: tokio::sync::OwnedMutexGuard<u8>,
        reason: WarmRetention,
    ) {
        let bit = reason.bit();
        if *retention & bit == 0 {
            return;
        }
        *retention &= !bit;
        self.sync_pooled_retention(*retention, false);
        if *retention != 0 {
            return;
        }
        if matches!(&self.runtime, ProtocolRuntime::Quic(_)) {
            drop(retention);
            let runtime = Arc::clone(self);
            // Spawn before awaiting so cancellation of the releasing caller
            // cannot strand a client after the ownership bit reached zero.
            let (finished, done) = tokio::sync::oneshot::channel();
            let _ = self.task_scope().spawn(async move {
                runtime.release_if_unretained().await;
                let _ = finished.send(());
            });
            let _ = done.await;
        }
    }

    /// Finish cancellation-driven QUIC cleanup after the owned guard drops.
    /// A successor may have retained the runtime meanwhile, so zero is
    /// revalidated under the same lock before releasing the client slot.
    async fn release_if_unretained(self: Arc<Self>) {
        let retention = Arc::clone(&self.warm_retention).lock_owned().await;
        if *retention == 0 {
            self.release_warm_state().await;
        }
    }

    /// Release one policy's warm ownership. A later selection may warm this
    /// runtime again; active logical flows are never cut.
    pub async fn release_warm(self: &Arc<Self>, reason: WarmRetention) {
        let retention = Arc::clone(&self.warm_retention).lock_owned().await;
        self.release_warm_locked(retention, reason).await;
    }

    fn owned_runtimes(&self) -> impl Iterator<Item = &Self> {
        // A generation registry closes its physical entries separately, including
        // when it transfers ownership of an entry across a reload.
        let hops = if self.ephemeral {
            self.chain_hops()
        } else {
            &[]
        };
        std::iter::once(self).chain(hops.iter().map(Arc::as_ref))
    }

    pub(super) fn request_close(&self) {
        if let Some(owner) = &self.task_owner {
            owner.abort();
        }
        for node in self.owned_runtimes() {
            node.transport_quality.closed.store(true, Ordering::Release);
            node.shutdown_pools();
        }
    }

    /// Close every session-layer resource this runtime owns: AnyTLS or VLESS
    /// mux pool sessions (connections + drivers), or one cached QUIC client
    /// (connection + endpoint driver). Terminal for the runtime; idempotent.
    pub async fn close(&self) {
        self.request_close();
        self.finish_close().await;
    }

    pub(super) async fn finish_close(&self) {
        for runtime in self.owned_runtimes() {
            match &runtime.runtime {
                ProtocolRuntime::AnyTls(runtime) => runtime.tls.close(),
                ProtocolRuntime::Quic(runtime) => runtime.force_close().await,
                ProtocolRuntime::Chain(path) if self.ephemeral => path.close_private().await,
                _ => {}
            }
        }
        if let Some(owner) = &self.task_owner {
            owner.close().await;
        }
    }
}
/// Warm establishment transaction. Cancellation rolls back only a bit this
/// attempt inserted; QUIC cleanup rechecks the bitmap after reacquiring the
/// lock so it cannot dismantle a successor attempt's client.
pub(crate) struct WarmAttempt {
    runtime: Arc<NodeRuntime>,
    retention: Option<tokio::sync::OwnedMutexGuard<u8>>,
    reason: WarmRetention,
    inserted: bool,
}

impl WarmAttempt {
    pub(crate) fn commit(mut self) {
        self.retention.take();
    }

    pub(crate) async fn rollback(mut self) {
        let retention = self
            .retention
            .take()
            .expect("live warm attempt owns the retention lock");
        if self.inserted {
            self.runtime
                .release_warm_locked(retention, self.reason)
                .await;
        }
    }
}

impl Drop for WarmAttempt {
    fn drop(&mut self) {
        if !self.inserted {
            return;
        }
        let Some(mut retention) = self.retention.take() else {
            return;
        };
        *retention &= !self.reason.bit();
        self.runtime.sync_pooled_retention(*retention, false);
        if *retention == 0 && matches!(&self.runtime.runtime, ProtocolRuntime::Quic(_)) {
            drop(retention);
            if tokio::runtime::Handle::try_current().is_ok() {
                let runtime = Arc::clone(&self.runtime);
                let _ = self
                    .runtime
                    .task_scope()
                    .spawn(async move { runtime.release_if_unretained().await });
            }
        }
    }
}

impl super::OutboundRuntimeRegistry {
    pub(super) fn reap_session_pools(&self) -> usize {
        let protocol = self
            .nodes
            .values()
            .map(|n| protocol_pool!(&n.runtime, v => v.reap_unretained_idle(), _ => 0))
            .sum::<usize>();
        protocol
            + self
                .nodes
                .values()
                .filter_map(|n| n.xhttp.as_ref())
                .flat_map(|x| x.pools())
                .map(|p| p.reap_unretained_idle())
                .sum::<usize>()
    }
}
