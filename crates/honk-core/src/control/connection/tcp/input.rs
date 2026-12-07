use super::*;
use crate::control::netstack::{DirectRelayOwner, FlowIo};
#[cfg(packet_datapath)]
use crate::observe::meter::CoreFlowMeter;
use honk_netstack::{MemoryBudget, MemoryReservation};
use honk_outbound::ProxyStream;
use honk_outbound::runtime::flow_observation::{self, FlowObserver};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

// Boxing the packet stream would allocate for each packet-backed TCP flow.
#[allow(clippy::large_enum_variant)]
pub(super) enum TcpInput {
    Kernel(TcpStream),
    Packet(FlowIo),
}

// Bound what each shared connection future carries, including non-Host connections.
#[cfg(all(packet_datapath, target_pointer_width = "64"))]
const _: () = assert!(size_of::<TcpFlow>() <= 448);

pub(super) enum TcpFlow {
    Kernel(super::super::handoff::TcpFlowGuard),
    Packet(PacketFlow),
}

pub(super) struct PacketFlow {
    stream: FlowIo,
    tracker: Arc<ConnectionTracker>,
    tracker_id: Option<uuid::Uuid>,
    completion_installed: bool,
}

struct PacketCompletion {
    tracked: Option<(Arc<ConnectionTracker>, uuid::Uuid)>,
    ack: RetireAck,
}

impl PacketCompletion {
    fn finish(self) {
        if let Some((tracker, id)) = self.tracked {
            tracker.remove(&id);
        }
        finish_packet_ack(self.ack);
    }
}

fn finish_packet_ack(ack: RetireAck) {
    drop(ack.outbound);
    if let Some(close) = ack.close {
        close.0.finish(true);
    }
}

impl DirectRelayOwner {
    pub(in crate::control) fn with_completion_credit(
        &self,
        budget: &Arc<MemoryBudget>,
    ) -> Option<(Self, MemoryReservation)> {
        // The optional parent must not spend the bytes its original flow needs to retire.
        let credit = budget.reserve(size_of::<PacketCompletion>())?;
        Some((self.clone(), credit))
    }
}

#[cfg(packet_datapath)]
impl FlowIo {
    pub(in crate::control) fn worker_completion_credit(&self) -> Option<MemoryReservation> {
        self.try_reserve_memory(size_of::<PacketCompletion>())
    }
}

impl PacketFlow {
    fn install_completion(
        &mut self,
        ack: RetireAck,
        id: Option<uuid::Uuid>,
        credit: Option<MemoryReservation>,
    ) -> std::io::Result<()> {
        if credit.is_none() && id.is_none() {
            return self
                .stream
                .set_retirement_callback(move || finish_packet_ack(ack));
        }
        #[cfg(target_os = "linux")]
        let on_failure = id
            .and(self.stream.local())
            .and(ack.close.as_ref())
            .map(|close| Arc::clone(&close.0));
        #[cfg(not(target_os = "linux"))]
        let on_failure = None;
        let completion = PacketCompletion {
            tracked: id.map(|id| (Arc::clone(&self.tracker), id)),
            ack,
        };
        self.stream
            .set_retirement_callback_with_credit(credit, on_failure, move || completion.finish())
    }
}

#[cfg(target_os = "linux")]
pub(super) struct WorkerRemote<'a> {
    pub(super) accounting: &'a mut Option<RemoteAccounting>,
    pub(super) copy_credit: MemoryReservation,
    pub(super) meter: Option<&'a CoreFlowMeter>,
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

#[cfg(packet_datapath)]
impl crate::control::netstack::RemoteCounters {
    pub(in crate::control) fn for_relay(
        progress: &relay::RelayProgress,
        meter: Option<&CoreFlowMeter>,
    ) -> Self {
        Self {
            download: Arc::clone(&progress.download),
            outbound: progress.outbound.clone(),
            // Recording observes accepted uploads in the relay, not remote download progress.
            observe_live: meter.is_some_and(CoreFlowMeter::has_score),
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) struct RemoteAccounting {
    progress: crate::control::netstack::RemoteProgress,
    score: Option<crate::observe::meter::CoreFlowMeter>,
    accepted: u64,
}

#[cfg(target_os = "linux")]
impl RemoteAccounting {
    pub(super) fn publish(&mut self) {
        let Some(score) = &self.score else { return };
        let (accepted, _, last_at) = self.progress.snapshot();
        let bytes = accepted - self.accepted;
        if bytes != 0 {
            score.transfer_at(0, bytes, last_at.expect("accepted download time"));
            self.accepted = accepted;
        }
    }
}

impl TcpFlow {
    pub(super) fn packet(mut stream: FlowIo, tracker: Arc<ConnectionTracker>) -> Self {
        stream.arm_retirement();
        Self::Packet(PacketFlow {
            stream,
            tracker,
            tracker_id: None,
            completion_installed: false,
        })
    }

    #[cfg(packet_datapath)]
    pub(super) fn packet_stream(&self) -> Option<&FlowIo> {
        match self {
            Self::Packet(p) => Some(&p.stream),
            Self::Kernel(_) => None,
        }
    }

    #[cfg(packet_datapath)]
    pub(super) fn is_local(&self) -> bool {
        self.packet_stream().is_some_and(FlowIo::is_local)
    }

    pub(super) fn is_kernel(&self) -> bool {
        matches!(self, Self::Kernel(_))
    }

    pub(super) fn packet_source(&self) -> Option<&crate::control::netstack::SourceWork> {
        match self {
            Self::Kernel(_) => None,
            Self::Packet(flow) => flow.stream.packet_source(),
        }
    }

    pub(super) fn packet_memory_budget(&self) -> Option<&Arc<MemoryBudget>> {
        match self {
            Self::Kernel(_) => None,
            Self::Packet(flow) => Some(flow.stream.memory_budget()),
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn local(&self) -> Option<&crate::control::netstack::local::LocalFlow> {
        match self {
            Self::Kernel(_) => None,
            Self::Packet(flow) => flow.stream.local(),
        }
    }

    pub(super) async fn sniff(&mut self) -> std::io::Result<sniffing::SniffResult> {
        #[cfg(target_os = "linux")]
        if let Some(local) = self.local() {
            return local.sniff().await;
        }
        Ok(sniffing::sniff_tcp(self).await)
    }

    pub(super) fn mark_packet_rx_admitted(&self) {
        if let Self::Packet(flow) = self {
            #[cfg(target_os = "linux")]
            if flow.stream.local().is_some() {
                return;
            }
            flow.stream.mark_rx_admitted();
        }
    }

    pub(super) async fn serve_dns(
        &mut self,
        controller: &crate::control::dns_control::DnsController,
        client: SocketAddr,
        destination: SocketAddr,
    ) -> anyhow::Result<bool> {
        match self {
            Self::Kernel(flow) => {
                controller
                    .handle_tcp_dns(flow.stream_mut(), client, destination)
                    .await
            }
            Self::Packet(flow) => {
                #[cfg(target_os = "linux")]
                if flow.stream.local().is_some() {
                    flow.stream.attach_remote().await?;
                }
                let scope = flow.stream.scope();
                controller
                    .handle_packet_tcp_dns(&mut flow.stream, client, destination, scope)
                    .await
            }
        }
    }

    pub(super) fn hold_packet_completion(
        &mut self,
        close: &mut Option<CloseCompletion>,
        outbound: &mut Option<crate::stats::ActiveConnectionGuard>,
        observed_id: Option<uuid::Uuid>,
        credit: Option<MemoryReservation>,
    ) -> std::io::Result<()> {
        let Self::Packet(flow) = self else {
            return Ok(());
        };
        let tracker_id = flow
            .tracker
            .is_enabled()
            .then(|| observed_id.unwrap_or_else(uuid::Uuid::new_v4));
        let ack = RetireAck {
            close: close.take(),
            outbound: outbound.take(),
        };
        flow.install_completion(ack, tracker_id, credit)?;
        flow.tracker_id = tracker_id;
        flow.completion_installed = true;
        Ok(())
    }

    pub(super) fn track_if_enabled(
        &mut self,
        observed_id: Option<uuid::Uuid>,
        make_entry: impl FnOnce(uuid::Uuid) -> crate::connection_tracker::ConnectionEntry,
        owner: ConnectionOwner,
    ) -> Option<uuid::Uuid> {
        match self {
            Self::Kernel(flow) => flow.track_if_enabled(
                || make_entry(observed_id.unwrap_or_else(uuid::Uuid::new_v4)),
                owner,
            ),
            Self::Packet(flow) => {
                if !flow.tracker.is_enabled() {
                    return None;
                }
                let id = flow.tracker_id?;
                Some(flow.tracker.register_owned(make_entry(id), owner))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn relay_owned(
        mut self,
        direct: Option<&mut DirectRelay<'_>>,
        mut proxy: ProxyStream,
        client: SocketAddr,
        destination: SocketAddr,
        progress: relay::RelayProgress,
        prefix: SniffPrefix,
        close: Option<&Arc<CloseSignal>>,
        #[cfg(target_os = "linux")] worker: Option<WorkerRemote<'_>>,
        #[cfg(target_os = "linux")] buffered_tun: bool,
        observer: Option<&FlowObserver>,
    ) -> Option<(Self, RelayCompletion)> {
        #[cfg(target_os = "linux")]
        if let Some(worker) = worker {
            debug_assert!(
                prefix.bytes.is_empty(),
                "local sniff leaves its prefix in Stack"
            );
            let operation = self.relay_worker_remote(
                proxy.stream,
                (client, destination),
                progress,
                close,
                worker,
            );
            let operation = observe_relay(observer, operation);
            let result = operation.await;
            return Some((self, result));
        }

        let on_owner = move |mut flow: PacketFlow, proxy: ProxyStream, progress, prefix| {
            let stream = proxy.stream;
            let close = close.cloned();
            let observer = observer.cloned().or_else(flow_observation::current);
            async move {
                let operation = async {
                    let socket = match stream.into_any().downcast::<TcpStream>() {
                        Ok(socket) => *socket,
                        Err(_) => unreachable!("relay admission proved a raw TCP socket"),
                    };
                    // into_std deregisters through the socket's original registration.
                    let mut upstream = match socket.into_std().and_then(TcpStream::from_std) {
                        Ok(upstream) => upstream,
                        Err(error) => return RelayCompletion::LocalError(error),
                    };
                    if let Err(early) =
                        write_prefix(&mut upstream, &prefix, &progress, close.as_ref()).await
                    {
                        return early;
                    }
                    drop(prefix);
                    // Each copy turn consumes Tokio's socket budget on upstream reads or writes.
                    relay_until_close(
                        close.as_ref(),
                        relay::splice::relay_auto(
                            &mut flow.stream,
                            upstream,
                            client,
                            destination,
                            Some(progress),
                        ),
                    )
                    .await
                };
                let operation = observe_relay(observer.as_ref(), operation);
                let result = operation.await;
                (Self::Packet(flow), result)
            }
        };

        if let Some(direct) = direct
            && let Self::Packet(flow) = &self
            && let Some((memory, join_lease)) =
                direct.reserve(&flow.stream, &proxy, &prefix, &on_owner)
        {
            let Self::Packet(flow) = self else {
                unreachable!("only a packet flow can transfer its relay");
            };
            return direct
                .run(memory, join_lease, on_owner(flow, proxy, progress, prefix))
                .await;
        }

        let operation = async {
            if let Err(early) = write_prefix(&mut *proxy.stream, &prefix, &progress, close).await {
                return early;
            }
            drop(prefix);
            #[cfg(target_os = "linux")]
            if buffered_tun && let Self::Packet(flow) = &mut self {
                let relay = relay::relay_plain_proxy(
                    &mut flow.stream,
                    proxy,
                    client,
                    destination,
                    progress,
                );
                return relay_until_close(close, relay).await;
            }
            relay_until_close(close, self.relay(proxy, client, destination, progress)).await
        };
        let operation = observe_relay(observer, operation);
        let result = operation.await;
        Some((self, result))
    }

    #[cfg(target_os = "linux")]
    pub(super) async fn relay_worker_remote(
        &mut self,
        proxy: Box<dyn honk_outbound::proxy::AsyncReadWrite>,
        endpoints: (SocketAddr, SocketAddr),
        progress: relay::RelayProgress,
        close: Option<&Arc<CloseSignal>>,
        remote: WorkerRemote<'_>,
    ) -> RelayCompletion {
        let Self::Packet(packet) = self else {
            unreachable!("only the worker flow can bind a remote stream");
        };
        let counters = crate::control::netstack::RemoteCounters::for_relay(&progress, remote.meter);
        let observe_live = counters.observe_live;
        let attached = tokio::select! {
            biased;
            () = wait_for_close(close) => {
                packet.stream.abort();
                return RelayCompletion::Closed;
            }
            result = packet.stream.attach_remote_with(Some(counters)) => result,
        };
        if let Some(mut fallback) = remote.direct_fallback {
            fallback.bound = attached.is_ok();
        }
        if let Err(error) = attached {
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
            let operation = relay_until_close(
                close,
                relay::relay_remote_tcp(client, proxy, endpoints, &progress, || {
                    accepted_download.accepted()
                }),
            );
            if observe_live {
                tokio::pin!(operation);
                loop {
                    accounting.publish();
                    tokio::select! {
                        result = &mut operation => break result,
                        () = std::future::poll_fn(|cx| {
                            accounting.progress.poll_changed(cx, accounting.accepted)
                        }), if !accounting.progress.finished() => {}
                    }
                }
            } else {
                operation.await
            }
        };
        if matches!(&result, RelayCompletion::Relayed(Err(error)) if error.is::<relay::DrainExpired>())
        {
            result = RelayCompletion::Closed;
        }
        accounting.publish();
        if let RelayCompletion::Relayed(Ok(stats)) = &result {
            let upload = progress.upload.load(std::sync::atomic::Ordering::Relaxed);
            if stats.client_to_proxy == upload
                && stats.proxy_to_client == accounting.progress.accepted()
            {
                return result;
            }
            result = RelayCompletion::Closed;
        }
        packet.stream.abort();
        std::future::poll_fn(|cx| accounting.progress.poll_finished(cx)).await;
        accounting.publish();
        result
    }

    pub(super) async fn relay(
        &mut self,
        proxy: ProxyStream,
        client: SocketAddr,
        destination: SocketAddr,
        progress: relay::RelayProgress,
    ) -> anyhow::Result<relay::RelayStats> {
        match self {
            Self::Kernel(flow) => {
                relay::relay_proxy(flow.stream_mut(), proxy, client, destination, progress).await
            }
            Self::Packet(flow) => {
                relay::splice::relay_auto(
                    &mut flow.stream,
                    proxy.stream,
                    client,
                    destination,
                    Some(progress),
                )
                .await
            }
        }
    }

    pub(super) async fn retire(self, ack: RetireAck, credit: Option<MemoryReservation>) -> bool {
        match self {
            Self::Kernel(flow) => flow.retire(ack).await,
            Self::Packet(mut flow) => {
                if !flow.completion_installed
                    && let Err(error) = flow.install_completion(ack, None, credit)
                {
                    error!(%error, "packet TCP completion reservation failed");
                    return false;
                }
                if let Err(error) = flow.stream.retire().await {
                    error!(%error, "packet TCP application retirement failed");
                    return false;
                }
                true
            }
        }
    }
}

pub(super) async fn relay_until_close(
    close: Option<&Arc<CloseSignal>>,
    relay: impl Future<Output = anyhow::Result<relay::RelayStats>>,
) -> RelayCompletion {
    tokio::select! {
        biased;
        _ = wait_for_close(close) => RelayCompletion::Closed,
        result = relay => RelayCompletion::Relayed(result),
    }
}

pub(super) async fn observe_relay<T>(
    observer: Option<&FlowObserver>,
    operation: impl Future<Output = T>,
) -> T {
    match observer {
        Some(observer) => observer.scope(operation).await,
        None => operation.await,
    }
}

impl AsyncRead for TcpFlow {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Kernel(flow) => Pin::new(flow.stream_mut()).poll_read(cx, buffer),
            Self::Packet(flow) => Pin::new(&mut flow.stream).poll_read(cx, buffer),
        }
    }
}

impl AsyncWrite for TcpFlow {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Kernel(flow) => Pin::new(flow.stream_mut()).poll_write(cx, buffer),
            Self::Packet(flow) => Pin::new(&mut flow.stream).poll_write(cx, buffer),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Kernel(flow) => Pin::new(flow.stream_mut()).poll_flush(cx),
            Self::Packet(flow) => Pin::new(&mut flow.stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Kernel(flow) => Pin::new(flow.stream_mut()).poll_shutdown(cx),
            Self::Packet(flow) => Pin::new(&mut flow.stream).poll_shutdown(cx),
        }
    }
}
