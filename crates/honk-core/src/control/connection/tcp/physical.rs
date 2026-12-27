use super::*;
use crate::observe::meter::CoreFlowMeter;
use honk_netstack::MemoryReservation;

pub(super) struct WorkerRemote<'a> {
    pub(super) accounting: &'a mut Option<RemoteAccounting>,
    pub(super) copy_credit: MemoryReservation,
    pub(super) meter: Option<&'a CoreFlowMeter>,
    #[cfg(target_os = "linux")]
    pub(super) direct_fallback: Option<DirectFallback<'a>>,
}

#[cfg(target_os = "linux")]
pub(super) struct DirectFallback<'a> {
    stats: &'a crate::stats::StatsManager,
    bound: bool,
}

#[cfg(target_os = "linux")]
impl<'a> DirectFallback<'a> {
    pub(super) fn new(stats: &'a crate::stats::StatsManager) -> Self {
        Self {
            stats,
            bound: false,
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for DirectFallback<'_> {
    fn drop(&mut self) {
        self.stats.record_direct_attach_fallback(self.bound);
    }
}

pub(super) struct RemoteAccounting {
    progress: crate::control::netstack::RemoteProgress,
    score: Option<crate::observe::meter::CoreFlowMeter>,
    accepted: u64,
}

impl RemoteAccounting {
    pub(super) fn publish(&mut self) {
        let Some(score) = &self.score else { return };
        let (accepted, first, last_at) = self.progress.snapshot();
        let bytes = accepted - self.accepted;
        if bytes != 0 {
            if self.accepted == 0 {
                score.transfer_at(0, 1, first.unwrap());
            }
            let tail = bytes - u64::from(self.accepted == 0);
            if tail != 0 {
                score.transfer_at(0, tail, last_at.unwrap());
            }
            self.accepted = accepted;
        }
    }
}

pub(super) async fn wait_for_worker_close(
    close: Option<&Arc<CloseSignal>>,
    policy: Option<&Arc<CloseSignal>>,
) {
    tokio::select! {
        biased;
        () = wait_for_close(close) => (),
        () = wait_for_close(policy) => (),
    }
}

impl TcpFlow {
    pub(super) fn policy_stop(&self) -> Option<Arc<CloseSignal>> {
        #[cfg(feature = "embedded")]
        {
            let bare = self.packet_stream()?.bare.as_ref()?;
            bare.app
                .lock()
                .0
                .as_ref()
                .map(|app| app.decision.stop.clone())
        }
        #[cfg(not(feature = "embedded"))]
        None
    }

    pub(super) fn local(&self) -> Option<&crate::control::netstack::local::LocalFlow> {
        self.packet_stream().and_then(FlowIo::local)
    }

    pub(super) async fn relay_worker_remote(
        &mut self,
        proxy: Box<dyn honk_outbound::proxy::AsyncReadWrite>,
        endpoints: (SocketAddr, SocketAddr),
        progress: relay::RelayProgress,
        close: Option<&Arc<CloseSignal>>,
        remote: WorkerRemote<'_>,
    ) -> RelayCompletion {
        let policy = self.policy_stop();
        let mut cancelled = std::pin::pin!(wait_for_worker_close(close, policy.as_ref()));
        let Self::Packet(packet) = self else {
            unreachable!("only the worker flow can bind a remote stream");
        };
        let counters = crate::control::netstack::RemoteCounters::for_relay(&progress, remote.meter);
        let mut observe_live = counters.observe_live;
        let attached = tokio::select! {
            biased;
            () = &mut cancelled => {
                packet.stream.abort();
                return RelayCompletion::Closed;
            }
            result = packet.stream.attach_remote_with(Some(counters)) => result,
        };
        #[cfg(target_os = "linux")]
        if let Some(mut fallback) = remote.direct_fallback {
            fallback.bound = attached.is_ok();
        }
        if let Err(error) = attached {
            if error.kind() == std::io::ErrorKind::OutOfMemory && packet.stream.bare.is_some() {
                packet.stream.record_budget_abort();
            }
            if error.kind() == std::io::ErrorKind::ConnectionAborted {
                return RelayCompletion::Closed;
            }
            return RelayCompletion::LocalError(error);
        }
        packet.stream.mark_rx_admitted();
        let accounting = remote.accounting.insert(RemoteAccounting {
            progress: packet
                .stream
                .remote_progress()
                .expect("bound remote stream"),
            score: remote.meter.filter(|m| m.has_score()).cloned(),
            accepted: 0,
        });
        let mut result = 'relay: {
            let client = match packet.stream.split_remote_mut() {
                Ok(halves) => halves,
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionAborted => {
                    break 'relay RelayCompletion::Closed;
                }
                Err(error) => break 'relay RelayCompletion::LocalError(error),
            };
            let (client_rd, client_wr) = client;
            let client = (client_rd, client_wr.funded_download(remote.copy_credit));
            let accepted_download = accounting.progress.clone();
            let operation = relay::relay_remote_tcp(client, proxy, endpoints, &progress, || {
                accepted_download.accepted()
            });
            tokio::pin!(operation);
            loop {
                tokio::select! {
                    biased;
                    () = &mut cancelled => break RelayCompletion::Closed,
                    result = &mut operation => break RelayCompletion::Relayed(result),
                    () = std::future::poll_fn(|cx| {
                        accounting.progress.poll_changed(cx, accounting.accepted)
                    }), if observe_live => {
                        observe_live = !accounting.progress.finished();
                        accounting.publish();
                    }
                }
            }
        };
        if matches!(&result, RelayCompletion::Relayed(Err(error)) if error.is::<relay::DrainExpired>())
        {
            result = RelayCompletion::Closed;
        }
        if let RelayCompletion::Relayed(Ok(stats)) = &result {
            let upload = progress.upload.load(std::sync::atomic::Ordering::Relaxed);
            if stats.client_to_proxy == upload
                && stats.proxy_to_client == accounting.progress.accepted()
            {
                accounting.publish();
                return result;
            }
            result = RelayCompletion::Closed;
        }
        packet.stream.abort();
        std::future::poll_fn(|cx| accounting.progress.poll_finished(cx)).await;
        accounting.publish();
        result
    }
}
