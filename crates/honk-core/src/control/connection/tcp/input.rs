use super::*;
use crate::control::netstack::{DirectRelayOwner, FlowIo};
#[cfg(packet_datapath)]
use crate::observe::meter::CoreFlowMeter;
use honk_netstack::{MemoryBudget, MemoryReservation};
use honk_outbound::ProxyStream;
use honk_outbound::runtime::flow_observation::{self, FlowObserver};

// Boxing the packet stream would allocate for each packet-backed TCP flow.
#[allow(clippy::large_enum_variant)]
pub(super) enum IngressStream<K = TcpStream, P = FlowIo> {
    Kernel(K),
    Packet(P),
}

// Bound what each shared connection future carries, including non-Host connections.
#[cfg(all(packet_datapath, target_pointer_width = "64"))]
const _: () = assert!(size_of::<TcpFlow>() <= 448);

pub(super) type TcpFlow = IngressStream<super::super::handoff::TcpFlowGuard, PacketFlow>;

pub(super) struct PacketFlow {
    pub(super) stream: FlowIo,
    tracker: Arc<ConnectionTracker>,
    tracker_id: Option<uuid::Uuid>,
    completion_installed: bool,
}

type DeferredRefill = (dial::TcpPoolRefill, Arc<Node>, tokio::runtime::Handle);
// The sniffed hostname limit; IP-only targets have no additional allocation.
const REFILL_DOMAIN: usize = 253;

// One pre-funded cell shared only by the original stream and its exact
// callback. Never retain the scope or application buffers in the callback.
pub(in crate::control) struct BareTcp {
    shutdown: Arc<ShutdownIntent>,
    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(super) app: parking_lot::Mutex<(Option<uid::app::AppFlow>, MemoryReservation)>,
    launch: Option<(
        (MemoryReservation, Option<MemoryReservation>),
        MemoryReservation,
    )>,
    ack: parking_lot::Mutex<Option<PacketCompletion>>,
    refill: parking_lot::Mutex<Option<DeferredRefill>>,
    _memory: MemoryReservation,
}

impl std::fmt::Debug for BareTcp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BareTcp")
    }
}

impl BareTcp {
    pub(in crate::control) fn current(&self) -> bool {
        #[cfg(all(feature = "embedded", packet_datapath))]
        if !self
            .app
            .try_lock()
            .is_some_and(|app| app.0.as_ref().is_some_and(uid::app::AppFlow::current))
        {
            return false;
        }
        !self.shutdown.requested()
    }

    fn finish(&self) {
        if let Some(completion) = self.ack.lock().take() {
            completion.finish();
        }
        if let Some((refill, node, runtime)) = self.refill.lock().take() {
            let _entered = runtime.enter();
            refill.deposit(node, dial::PoolDemand::RelaySuccess);
        }
    }
}

impl FlowIo {
    pub(in crate::control) fn fund_bare(&mut self, shutdown: &Arc<ShutdownIntent>) -> Option<()> {
        let reserve = |n| self.try_reserve_memory(n);
        let buffers = if self.is_local() {
            #[cfg(packet_datapath)]
            {
                (
                    reserve(crate::control::netstack::remote::LOOKAHEAD_MEMORY)?,
                    None,
                )
            }
            #[cfg(not(packet_datapath))]
            unreachable!()
        } else {
            (
                reserve(relay::COPY_BUFFER_BASE)?,
                Some(reserve(sniffing::SNIFF_MEMORY)?),
            )
        };
        let callback = reserve(size_of::<(Arc<BareTcp>, TcpLifetime)>())?;
        let bytes = size_of::<BareTcp>() + 2 * size_of::<usize>() + REFILL_DOMAIN;
        self.bare = Some(Arc::new(BareTcp {
            shutdown: Arc::clone(shutdown),
            #[cfg(all(feature = "embedded", packet_datapath))]
            app: parking_lot::Mutex::new((None, reserve(uid::app::FLOW_BYTES)?)),
            launch: Some((buffers, callback)),
            ack: Default::default(),
            refill: Default::default(),
            _memory: reserve(bytes)?,
        }));
        Some(())
    }

    // First poll, after TaskRegistry owns both the real future charge and slot.
    pub(in crate::control) fn prepare_bare(
        &mut self,
        admission: &mut TcpAdmissionGuard,
    ) -> Option<(MemoryReservation, Option<MemoryReservation>)> {
        let bare = self.bare.as_mut()?;
        let (buffers, credit) = Arc::get_mut(bare)?.launch.take()?;
        let bare = Arc::clone(bare);
        let lifetime = admission.lifetime.take()?;
        let installed = self.set_retirement_callback_with_credit(Some(credit), None, move || {
            let _lifetime = lifetime;
            bare.finish();
        });
        if installed.is_err() || self.bare.as_ref()?.shutdown.requested() {
            self.drop_syn(false);
            return None;
        }
        Some(buffers)
    }
}

pub(super) enum Retirement {
    Exact,
    Transferred,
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
        if self.stream.bare.is_none() && credit.is_none() && id.is_none() {
            return self
                .stream
                .set_retirement_callback(move || finish_packet_ack(ack));
        }
        let on_failure = id
            .filter(|_| self.stream.is_local())
            .and(ack.close.as_ref())
            .map(|close| Arc::clone(&close.0));
        let completion = PacketCompletion {
            tracked: id.map(|id| (Arc::clone(&self.tracker), id)),
            ack,
        };
        if let Some(bare) = &self.stream.bare {
            *bare.ack.lock() = Some(completion);
            return Ok(());
        }
        self.stream
            .set_retirement_callback_with_credit(credit, on_failure, move || completion.finish())
    }
}

#[cfg(packet_datapath)]
impl crate::control::netstack::remote::RemoteCounters {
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
        self.packet_stream().and_then(FlowIo::packet_source)
    }

    pub(super) fn bare_stream(&self) -> Option<&FlowIo> {
        self.packet_stream().filter(|s| s.bare.is_some())
    }

    pub(super) fn packet_memory_budget(&self) -> Option<&Arc<MemoryBudget>> {
        self.packet_stream().map(FlowIo::memory_budget)
    }

    pub(super) async fn sniff(&mut self) -> std::io::Result<sniffing::SniffResult> {
        #[cfg(packet_datapath)]
        if let Some(local) = self.local() {
            if !local.is_established() {
                local.wait_established().await?;
            }
            return local.sniff().await;
        }
        Ok(match self {
            Self::Kernel(flow) => sniffing::sniff_tcp(flow.stream_mut()).await,
            Self::Packet(flow) => sniffing::sniff_tcp(&mut flow.stream).await,
        })
    }

    pub(super) fn mark_packet_rx_admitted(&self) {
        if let Some(stream) = self.packet_stream().filter(|stream| !stream.is_local()) {
            stream.mark_rx_admitted();
        }
    }

    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(super) async fn serve_app_direct_virtual_dns(
        &mut self,
        auxiliary: Option<&AuxiliaryWork>,
    ) -> anyhow::Result<bool> {
        let Self::Packet(flow) = self else {
            return Ok(false);
        };
        if flow.stream.is_local() {
            flow.stream.attach_remote().await?;
        }
        crate::control::dns_control::serve_app_direct_tcp_dns(&mut flow.stream, &|| {
            auxiliary.is_some_and(|w| !w.is_active())
        })
        .await
    }

    pub(super) async fn serve_dns(
        &mut self,
        controller: &crate::control::dns_control::DnsController,
        client: SocketAddr,
        destination: SocketAddr,
        auxiliary: Option<&AuxiliaryWork>,
    ) -> anyhow::Result<bool> {
        match self {
            Self::Kernel(flow) => {
                controller
                    .handle_tcp_dns(flow.stream_mut(), client, destination)
                    .await
            }
            Self::Packet(flow) => {
                #[cfg(packet_datapath)]
                if flow.stream.local().is_some() {
                    flow.stream.attach_remote().await?;
                }
                let project_dns = flow.stream.packet_scope().project_dns();
                controller
                    .handle_packet_tcp_dns(
                        &mut flow.stream,
                        client,
                        destination,
                        project_dns,
                        &|| auxiliary.is_some_and(|w| !w.is_active()),
                    )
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
    pub(super) async fn relay(
        mut self,
        direct: Option<&mut DirectRelay<'_>>,
        mut proxy: ProxyStream,
        client: SocketAddr,
        destination: SocketAddr,
        progress: relay::RelayProgress,
        prefix: SniffPrefix,
        close: Option<&Arc<CloseSignal>>,
        #[cfg(packet_datapath)] worker: Option<super::physical::WorkerRemote<'_>>,
        #[cfg(packet_datapath)] buffered_tun: bool,
        observer: Option<&FlowObserver>,
    ) -> Option<(Self, RelayCompletion)> {
        #[cfg(packet_datapath)]
        if let Some(worker) = worker {
            debug_assert!(
                prefix.bytes.is_empty(),
                "local sniff leaves its prefix in Stack"
            );
            let operation = self.relay_worker_remote(
                proxy.into_boxed_io(),
                (client, destination),
                progress,
                close,
                worker,
            );
            let result = observe_relay(observer, operation).await;
            return Some((self, result));
        }

        let on_owner = move |mut flow: PacketFlow, proxy: ProxyStream, progress, prefix| {
            let socket = proxy
                .into_tcp_stream()
                .expect("relay admission proved an unowned TCP socket");
            let close = close.cloned();
            let observer = observer.cloned().or_else(flow_observation::current);
            async move {
                let operation = async {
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
                    let budget = flow.stream.bare_budget();
                    // Each copy turn consumes Tokio's socket budget on upstream reads or writes.
                    relay_until_close(
                        close.as_ref(),
                        relay::splice::relay_auto(
                            &mut flow.stream,
                            upstream,
                            client,
                            destination,
                            Some(progress),
                            budget.as_ref(),
                        ),
                    )
                    .await
                };
                let result = observe_relay(observer.as_ref(), operation).await;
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
            if let Err(early) = write_prefix(proxy.io_mut(), &prefix, &progress, close).await {
                return early;
            }
            drop(prefix);
            #[cfg(packet_datapath)]
            if buffered_tun && let Self::Packet(flow) = &mut self {
                let budget = flow.stream.bare_budget();
                let relay = relay::relay_tun_proxy(
                    &mut flow.stream,
                    proxy,
                    client,
                    destination,
                    progress,
                    budget.as_ref(),
                );
                return relay_until_close(close, relay).await;
            }
            relay_until_close(close, self.relay_io(proxy, client, destination, progress)).await
        };
        let result = observe_relay(observer, operation).await;
        Some((self, result))
    }

    pub(super) async fn relay_io(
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
                let budget = flow.stream.bare_budget();
                relay::splice::relay_auto(
                    &mut flow.stream,
                    proxy.into_boxed_io(),
                    client,
                    destination,
                    Some(progress),
                    budget.as_ref(),
                )
                .await
            }
        }
    }

    pub(super) async fn retire<N: std::borrow::Borrow<Node> + Send + 'static>(
        self,
        ack: RetireAck,
        credit: Option<MemoryReservation>,
        settled: bool,
        refill: Option<(dial::TcpPoolRefill, N)>,
    ) -> anyhow::Result<Retirement> {
        match self {
            Self::Kernel(flow) => anyhow::ensure!(flow.retire(ack).await, "TCP retirement failed"),
            Self::Packet(mut flow) => {
                if !flow.completion_installed {
                    flow.install_completion(ack, None, credit)?;
                }
                if settled
                    && let Some(bare) = &flow.stream.bare
                    && flow.stream.can_commit_application()
                {
                    // Never move an unpriced owned Node or oversized string into the callback.
                    let deferred = refill.as_ref().and_then(|(r, n)| {
                        let node = &r.generation.get_ref(&n.borrow().id)?.node;
                        r.target
                            .1
                            .as_ref()
                            .is_none_or(|d| d.capacity() <= REFILL_DOMAIN)
                            .then(|| Arc::clone(node))
                    });
                    if refill.is_none() || deferred.is_some() {
                        if let (Some((r, _)), Some(node)) = (refill, deferred) {
                            *bare.refill.lock() =
                                Some((r, node, tokio::runtime::Handle::current()));
                        }
                        // TIME_WAIT retains the exact callback, not a finished relay's
                        // policy or its credit. Aborts keep both until exact retirement.
                        #[cfg(all(feature = "embedded", packet_datapath))]
                        {
                            let (owner, credit) = &mut *bare.app.lock();
                            owner.take();
                            credit.shrink_to(0);
                        }
                        flow.stream.commit_application();
                        return Ok(Retirement::Transferred);
                    }
                }
                flow.stream.retire().await?;
            }
        }
        if let Some((r, node)) = refill {
            r.deposit(node, dial::PoolDemand::RelaySuccess);
        }
        Ok(Retirement::Exact)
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
