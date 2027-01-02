#[cfg(target_os = "linux")]
use super::physical::DirectFallback;
use super::physical::{RemoteAccounting, WorkerRemote, wait_for_worker_close};
use super::*;
use crate::control::direct_io::tcp::{DirectAttach, DirectObserver, DirectOutcome, DirectSnapshot};
use crate::control::netstack::FlowRetirement;
use crate::control::netstack::local::LocalFlow;
use crate::control::packet_endpoint::DirectCompletion;
use crate::control::task_registry::TASK_BOOKKEEPING;
use crate::group::ScoreOutcome;
use crate::stats::{OutboundKind, StatsManager};
use honk_outbound::ProxyStream;
use honk_quota::MemoryReservation;
use std::future::poll_fn;
use std::io;
use tokio::sync::mpsc;

type Admission = crate::control::TcpAdmissionGuard;

pub(super) struct WorkerTcp<'a> {
    pub(super) completion_credit: Option<MemoryReservation>,
    completions: &'a mpsc::UnboundedSender<DirectCompletion>,
    admission: Option<Admission>,
    remote: Option<RemoteAccounting>,
    pub(super) handed_off: bool,
}

impl<'a> WorkerTcp<'a> {
    pub(super) fn complete_on_worker(
        &mut self,
        job: WorkerDirect,
        credit: MemoryReservation,
    ) -> anyhow::Result<()> {
        let admission = self.admission.take().expect("one worker admission");
        self.completions
            .send(Box::pin(job.finish(admission, credit)))
            .map_err(|_| anyhow::anyhow!("packet Direct completion owner closed"))?;
        self.handed_off = true;
        Ok(())
    }

    pub(super) fn remote<'b>(
        &'b mut self,
        copy_credit: MemoryReservation,
        meter: Option<&'b crate::observe::meter::CoreFlowMeter>,
        #[cfg(target_os = "linux")] direct_fallback: Option<DirectFallback<'b>>,
    ) -> WorkerRemote<'b> {
        WorkerRemote {
            accounting: &mut self.remote,
            copy_credit,
            meter,
            #[cfg(target_os = "linux")]
            direct_fallback,
        }
    }
}

impl ControlPlaneHandle {
    pub(in crate::control) async fn serve_worker_packet_connection(
        &self,
        stream: FlowIo,
        (completion_credit, copy_credit): (Option<MemoryReservation>, MemoryReservation),
        cancel: AbortRegistration,
        completions: mpsc::UnboundedSender<DirectCompletion>,
        admission: Admission,
    ) -> anyhow::Result<()> {
        let client = stream.peer_addr();
        let destination = stream.local_addr();
        let mut retirement = stream.retirement();
        let mut worker = WorkerTcp {
            completion_credit,
            completions: &completions,
            admission: Some(admission),
            remote: None,
            handed_off: false,
        };
        let result = std::panic::AssertUnwindSafe(async {
            let stop = Abortable::new(std::future::pending::<()>(), cancel);
            tokio::select! {
                biased;
                _ = stop => None,
                result = self.serve_tcp_input(
                    IngressStream::Packet(stream),
                    (client, destination),
                    TcpOwner::Worker(&mut worker, copy_credit),
                ) => Some(result),
            }
        })
        .catch_unwind()
        .await;
        let retired = if worker.handed_off {
            retirement.transfer();
            Ok(())
        } else {
            if !matches!(&result, Ok(Some(Ok(())))) {
                retirement.abort();
            }
            let retired = retirement.wait().await;
            if let Some(accounting) = &mut worker.remote {
                accounting.publish();
            }
            retired
        };
        match result {
            Ok(result) => result
                .unwrap_or(Ok(()))
                .and_then(|()| retired.map_err(Into::into)),
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }
}

#[allow(
    clippy::large_enum_variant,
    reason = "the unsubmitted original flow and socket must be returned without allocating"
)]
pub(super) enum ReactorHandoff {
    HandedOff(TcpFlow, DirectObserver, MemoryReservation),
    Relay(TcpFlow, ProxyStream),
    Closed(TcpFlow),
}

fn reactor_ingress<'a>(local: Option<&'a LocalFlow>, prefix: &[u8]) -> Option<&'a LocalFlow> {
    local.filter(|_| prefix.is_empty())
}

impl TcpFlow {
    pub(super) fn try_handoff_reactor(
        self,
        socket: ProxyStream,
        (selected, prefix): (Option<honk_config::types::NodeProtocol>, &[u8]),
        progress: &relay::RelayProgress,
        observe_live: bool,
        close: Option<&Arc<CloseSignal>>,
        refused: impl FnOnce(),
    ) -> io::Result<ReactorHandoff> {
        use honk_config::types::NodeProtocol;
        let Some(local) = reactor_ingress(self.local(), prefix) else {
            return Ok(ReactorHandoff::Relay(self, socket));
        };
        match selected {
            Some(NodeProtocol::Direct | NodeProtocol::Socks5) if socket.is_unowned_tcp() => (),
            #[cfg(feature = "rprx")]
            Some(NodeProtocol::VLess) if local.epoll_tun() && socket.is_plain_vless() => (),
            #[cfg(target_os = "linux")]
            Some(NodeProtocol::SS) if local.epoll_tun() && socket.is_plain_ss() => (),
            _ => return Ok(ReactorHandoff::Relay(self, socket)),
        }
        let flow = self.packet_stream().expect("reactor-owned packet ingress");
        let fallback = |flow: TcpFlow, socket| {
            refused();
            Ok(ReactorHandoff::Relay(flow, socket))
        };
        if close.is_some_and(|signal| signal.is_closing()) {
            flow.retirement().abort();
            return Ok(ReactorHandoff::Closed(self));
        }
        let Some(job_credit) = reserve_job(flow, WorkerDirect::finish) else {
            return fallback(self, socket);
        };
        let Some(socket_credit) =
            flow.try_reserve_memory(DirectAttach::required_bytes(observe_live))
        else {
            return fallback(self, socket);
        };
        let (attach, observer) = match selected {
            Some(NodeProtocol::VLess | NodeProtocol::SS) => {
                let Some(extra) = honk_quota::reserve_with_cap(
                    flow.memory_budget(),
                    None,
                    DirectAttach::proxy_bytes() + socket.packet_extra(),
                ) else {
                    return fallback(self, socket);
                };
                let (socket, codec) = socket.into_packet_tcp()?;
                DirectAttach::proxy(socket, codec, progress, socket_credit, observe_live, extra)
            }
            _ => {
                let socket = socket.into_tcp_stream().unwrap().into_std()?;
                DirectAttach::new(socket, progress, socket_credit, observe_live)
            }
        };
        if let Err(error) = local.submit_direct(attach) {
            match error.kind() {
                io::ErrorKind::WouldBlock => (),
                io::ErrorKind::ConnectionAborted => return Ok(ReactorHandoff::Closed(self)),
                _ => return Err(error),
            }
        }
        Ok(ReactorHandoff::HandedOff(self, observer, job_credit))
    }
}

fn reserve_job<F: Future<Output = ()>>(
    flow: &FlowIo,
    _finish: impl FnOnce(WorkerDirect, Admission, MemoryReservation) -> F,
) -> Option<MemoryReservation> {
    // Includes the boxed future, ready-list node and completion channel cell.
    flow.try_reserve_memory(size_of::<F>() + TASK_BOOKKEEPING)
}

pub(super) struct WorkerDirect {
    pub(super) stock_direct: bool,
    pub(super) runtime_generation: Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
    pub(super) refill: Option<(dial::TcpPoolRefill, Arc<Node>)>,

    pub(super) flow: TcpFlow,
    pub(super) observer: DirectObserver,
    pub(super) close: Option<Arc<CloseSignal>>,
    pub(super) meter: Option<crate::observe::meter::CoreFlowMeter>,
    pub(super) bare_health: Option<(
        Arc<honk_outbound::alive::AliveDialerSet>,
        uuid::Uuid,
        IpVersion,
    )>,
    pub(super) observation: ConnectionObservation,
    pub(super) relay_observer: Option<honk_outbound::runtime::flow_observation::FlowObserver>,
    pub(super) stats: Arc<StatsManager>,
    pub(super) outbound: (String, OutboundKind),
    pub(super) endpoints: (SocketAddr, SocketAddr),
}

impl WorkerDirect {
    async fn finish(self, mut admission: Admission, _credit: MemoryReservation) {
        let mut retirement = self
            .flow
            .packet_stream()
            .expect("packet direct flow")
            .retirement();
        let complete = self.complete(&retirement, || admission.release_descriptor());
        if let Err(panic) = std::panic::AssertUnwindSafe(complete).catch_unwind().await {
            retirement.abort();
            let _ = retirement.wait().await;
            std::panic::resume_unwind(panic);
        }
        retirement.transfer();
    }

    async fn complete(mut self, retirement: &FlowRetirement, release_descriptor: impl FnOnce()) {
        let local = self.flow.local().expect("worker packet flow").clone();
        let close = self.close.take();
        let policy = self.flow.policy_stop();
        let mut cancelled = std::pin::pin!(wait_for_worker_close(close.as_ref(), policy.as_ref()));
        let mut closing = false;
        let mut observed = (0, 0);
        let mut empty_fin = false;
        let mut tun_eof = false;
        let completion = loop {
            let (update, outcome) = tokio::select! {
                biased;
                () = &mut cancelled, if !closing => {
                    closing = true;
                    local.cancel_direct();
                    continue;
                }
                result = poll_fn(|cx| self.observer.poll_update(cx)) => result,
            };
            if let Some(meter) = &self.meter {
                update.observe(observed, meter);
            }
            observed = (update.upload, update.download);
            empty_fin |= update.download == 0 && update.last_download.is_some();
            match outcome {
                Some(DirectOutcome::TunEof(stats)) => {
                    tun_eof = true;
                    break RelayCompletion::Relayed(Ok(stats));
                }
                Some(DirectOutcome::Finished(Err(error)))
                    if error.downcast_ref::<io::Error>().is_some_and(|e| {
                        e.kind() == io::ErrorKind::OutOfMemory
                            && e.get_ref()
                                .is_some_and(|cause| cause.is::<honk_outbound::LocalRefusal>())
                    }) =>
                {
                    local.record_budget_abort();
                    break RelayCompletion::LocalError(error.downcast().unwrap());
                }
                Some(DirectOutcome::Finished(result)) => break RelayCompletion::Relayed(result),
                Some(DirectOutcome::Cancelled) => break RelayCompletion::Closed,
                Some(socket) if !update.attached => {
                    if closing {
                        #[cfg(target_os = "linux")]
                        self.stats.record_direct_attach_fallback(false);
                        break RelayCompletion::Closed;
                    }
                    let error = match self.fallback(&local, socket, close.as_ref()) {
                        // The remote relay must abort and publish the final accepted bytes on close.
                        Ok(copy) => break copy.await,
                        Err(error) => error,
                    };
                    if error.kind() == io::ErrorKind::OutOfMemory
                        && !self.runtime_generation.is_shutdown()
                    {
                        local.record_budget_abort();
                    }
                    break RelayCompletion::LocalError(error);
                }
                Some(_) => {
                    break RelayCompletion::LocalError(io::Error::other(
                        "registered Direct socket returned before retirement",
                    ));
                }
                None => {}
            }
        };
        // Finished may have won the race with the reactor's cancellation,
        // even on an attached socket. The endpoint still belongs to us.
        #[cfg(feature = "embedded")]
        let policy_closed = policy.as_ref().is_some_and(|p| p.is_closing());
        #[cfg(not(feature = "embedded"))]
        let policy_closed = false;
        closing |= policy_closed;
        if policy_closed || matches!(completion, RelayCompletion::LocalError(_)) {
            retirement.abort();
        }
        let terminal = completion.terminal();
        let relay_succeeded = !closing && matches!(completion, RelayCompletion::Relayed(Ok(_)));
        if let Some((alive, id, family)) = &self.bare_health {
            completion.bare_health(
                alive,
                *id,
                *family,
                closing
                    || self.runtime_generation.is_shutdown()
                    || close.as_deref().is_some_and(CloseSignal::is_closing),
                self.observer.received_reply(),
            );
        }
        let outcome = match completion {
            RelayCompletion::Closed => ScoreOutcome::Cancelled,
            RelayCompletion::LocalError(error) => {
                debug!(%error, "preparing packet Direct relay");
                ScoreOutcome::Rejected
            }
            RelayCompletion::Relayed(Ok(_)) => ScoreOutcome::Success,
            RelayCompletion::Relayed(Err(error)) => {
                let (client, destination) = self.endpoints;
                debug!(%error, %client, %destination, "packet Direct relay ended");
                if should_record_outbound_relay_error(
                    &error,
                    closing || self.runtime_generation.is_shutdown(),
                    self.observer.received_reply(),
                ) {
                    self.stats.record_error(&self.outbound.0, self.outbound.1);
                }
                tcp_relay_score_outcome(&error)
            }
            RelayCompletion::PrefixFailed(_) => unreachable!("local sniff leaves bytes in Stack"),
        };
        if let Some(score) = self.meter.as_ref() {
            if empty_fin {
                score.upstream_eof();
            }
            score.finish(if self.runtime_generation.is_shutdown() {
                ScoreOutcome::Shutdown
            } else if closing {
                ScoreOutcome::Cancelled
            } else {
                outcome
            });
        }
        // Close may have been claimed after select polled it Pending. This final
        // read decides whether the claim preceded the early permit return.
        if tun_eof
            && self.stock_direct
            && relay_succeeded
            && !self.runtime_generation.is_shutdown()
            && !close.as_deref().is_some_and(CloseSignal::is_closing)
        {
            release_descriptor();
        }
        let retire = self.flow.retire(
            RetireAck::default(),
            None,
            relay_succeeded,
            self.refill.filter(|_| relay_succeeded),
        );
        // A committed application returns immediately. Otherwise keep the
        // exact retirement waiter (and its output receipts) through an abort.
        let retired = if policy.is_some() && !policy_closed {
            tokio::pin!(retire);
            tokio::select! {
                biased;
                () = wait_for_close(policy.as_ref()) => {
                    retirement.abort();
                    retire.await
                }
                result = &mut retire => result,
            }
        } else {
            retire.await
        }
        .is_ok();
        {
            let (state, reason) = if retired {
                terminal
            } else {
                TcpTerminal::ConnectionFailed
            }
            .outcome();
            self.observation.finish(state, reason);
        }
    }

    fn fallback<'a>(
        &'a mut self,
        local: &LocalFlow,
        socket: DirectOutcome,
        close: Option<&'a Arc<CloseSignal>>,
    ) -> io::Result<impl Future<Output = RelayCompletion> + Send + 'a> {
        #[cfg(target_os = "linux")]
        let direct_fallback = DirectFallback::new(&self.stats);
        let copy_credit = local
            .reserve(crate::control::netstack::remote::LOOKAHEAD_MEMORY)
            .ok_or(io::ErrorKind::OutOfMemory)?;
        #[cfg(test)]
        crate::control::packet_endpoint::worker_copy_tests::observe(&copy_credit);
        let bytes = match &socket {
            DirectOutcome::FallbackProxy(p) => p.codec.restored_bytes(),
            _ => size_of::<TcpStream>(),
        };
        let mut credit = local.reserve(bytes).ok_or(io::ErrorKind::OutOfMemory)?;
        let socket: Box<dyn honk_outbound::proxy::AsyncReadWrite> = match socket {
            DirectOutcome::Fallback(socket) => Box::new(TcpStream::from_std(socket)?),
            DirectOutcome::FallbackProxy(payload) => {
                payload.codec.restore_packet(payload.socket)?
            }
            _ => unreachable!(),
        };
        let progress = self.copy_progress();
        let meter = self.meter.as_ref();
        let flow = &mut self.flow;
        let endpoints = self.endpoints;
        let observer = self.relay_observer.as_ref();
        let copy = async move {
            let mut accounting = None;
            let remote = WorkerRemote {
                accounting: &mut accounting,
                copy_credit,
                meter,
                #[cfg(target_os = "linux")]
                direct_fallback: Some(direct_fallback),
            };
            let relay = flow.relay_worker_remote(socket, endpoints, progress, close, remote);
            let relay = input::observe_relay(observer, relay);
            match std::panic::AssertUnwindSafe(relay).catch_unwind().await {
                Ok(completion) => completion,
                Err(panic) => {
                    let local = flow.local().expect("worker fallback owns a local flow");
                    local.abort();
                    local.close();
                    let _ = local.wait().await;
                    if let Some(accounting) = &mut accounting {
                        accounting.publish();
                    }
                    std::panic::resume_unwind(panic);
                }
            }
        };
        // Only the refused socket pays for the larger copy future and its boxed socket.
        if !credit.try_grow(size_of_val(&copy)) {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        let copy = Box::pin(copy);
        Ok(async move {
            let _credit = credit;
            copy.await
        })
    }

    fn copy_progress(&self) -> relay::RelayProgress {
        let meter = self.meter.as_ref();
        let mut progress = self.observer.copy_progress();
        progress.first_response = super::first_response(meter, None);
        progress.on_transfer = super::accepted_transfer(meter);
        progress
    }
}

impl DirectSnapshot {
    pub(in crate::control) fn observe(
        &self,
        (upload, download): (u64, u64),
        meter: &crate::observe::meter::CoreFlowMeter,
    ) {
        let send = upload == 0 && self.upload != 0;
        let read = download == 0 && self.download != 0;
        if read && self.first_response != self.first_after_upload {
            meter.first_response();
        }
        if send {
            meter.accepted_send();
        }
        if read && self.first_response == self.first_after_upload {
            meter.first_response();
        }
        meter.direct_progress(
            self.first_upload.filter(|_| send),
            self.download - download,
            self.first_after_upload.filter(|_| self.download > download),
            self.rates
                .iter()
                .filter(|&&(end, ..)| end > upload + download)
                .map(|&(_, at, dir, rate)| (dir, rate, at.unwrap())),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::netstack::{CAPTURE_MEMORY, capture_realm};
    use crate::control::packet_endpoint::worker_copy_tests::{
        COPY_BYTES, CopyPressure, accept_local_syn,
    };
    use crate::observe::Observation;
    use crate::relay::RelayProgress;
    use honk_quota::MemoryBudget;
    use std::task::{Context, Waker};
    use std::time::{Duration, Instant};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    fn counters() -> RelayProgress {
        RelayProgress {
            upload: Arc::default(),
            download: Arc::default(),
            outbound: None,
            first_response: None,
            on_transfer: None,
        }
    }

    fn hold_close(flow: &mut TcpFlow, close: &Arc<CloseSignal>) {
        let mut ack = Some(CloseCompletion(close.clone()));
        flow.hold_packet_completion(&mut ack, &mut None, None, None)
            .unwrap();
    }
    fn direct_job(flow: FlowIo, observer: DirectObserver) -> WorkerDirect {
        let flow = TcpFlow::packet(flow, Arc::new(ConnectionTracker::new()));
        worker_job(flow, observer, None)
    }
    fn worker_job(flow: TcpFlow, obs: DirectObserver, rec: Option<&Observation>) -> WorkerDirect {
        let stream = flow.packet_stream().unwrap();
        let (src, dst) = (stream.peer_addr(), stream.local_addr());
        let tcp = crate::observe::vocab::Network::Tcp;
        use honk_outbound::runtime::OutboundRuntimeRegistry as Registry;
        WorkerDirect {
            stock_direct: true,
            runtime_generation: Arc::new(Registry::build(&[]).unwrap()),
            refill: None,
            flow,
            observer: obs,
            close: None,
            meter: None,
            bare_health: None,
            observation: ConnectionObservation::begin_in(rec, tcp, src, dst, None),
            relay_observer: None,
            stats: Arc::new(StatsManager::new()),
            outbound: ("direct".into(), OutboundKind::Builtin),
            endpoints: (src, dst),
        }
    }

    fn score_meter() -> crate::observe::meter::CoreFlowMeter {
        use crate::observe::meter::tests::{admitted, score_pair};
        let (gm, [id, _], ctx) = score_pair();
        admitted(&gm, id, &ctx)
    }

    #[cfg(target_os = "linux")]
    use crate::control::netstack::{PacketDriver, PacketOwner, PacketRealm, capture_tun_realm};
    #[cfg(target_os = "linux")]
    use honk_netstack::{FlowId, RxMeta, Stack};
    #[cfg(target_os = "linux")]
    fn transmit(driver: &mut PacketDriver, client: &mut Stack, now: Instant, ingress: Ingress) {
        use crate::control::netstack::PhysicalPacket;
        let mut packet = [0; 128];
        while let Some(n) = client.poll_transmit(now, &mut packet) {
            let bytes = &packet[..n];
            if ingress == Ingress::Physical {
                let frame = PhysicalPacket::parse(bytes);
                let peer = crate::xdp::routing_input::test_peer(1, 0, [2; 6], 7);
                let source = |_, _| Some(peer.clone());
                driver
                    .receive_realm_timed(&frame, now, now, &mut None, false, source)
                    .unwrap();
            } else {
                let meta = RxMeta::VERIFY;
                driver.receive_tun_local(bytes, meta, now, now).unwrap();
            }
        }
    }
    #[cfg(target_os = "linux")]
    use honk_io::epoll::Poller;
    #[cfg(target_os = "linux")]
    type TunPeer = (Stack, FlowId, FlowIo);
    #[cfg(target_os = "linux")]
    type TunFlow = (PacketRealm, PacketOwner, PacketDriver, Poller, TunPeer);
    #[cfg(target_os = "linux")]
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Ingress {
        #[cfg(feature = "embedded")]
        Bare,
        Bound,
        EpollTun,
        Unbound,
        Physical,
        NonLocal,
    }
    #[cfg(target_os = "linux")]
    type Driven = (PacketRealm, PacketOwner, PacketDriver);
    #[cfg(target_os = "linux")]
    fn driver_for(budget: &Arc<MemoryBudget>, ingress: Ingress) -> Driven {
        use Ingress::*;
        use honk_netstack::{CongestionControl, TxCaps};
        let (realm, mut owners) = if ingress == Physical {
            capture_realm(1280, 1, 2, 1, 1, budget)
        } else {
            capture_tun_realm(1500, 1, TxCaps::NONE, CongestionControl::Cubic, budget)
        }
        .unwrap();
        let owner = owners.pop().unwrap();
        let mut driver = owner.hand_off();
        match ingress {
            Physical => driver.make_local(1).unwrap(),
            NonLocal => (),
            _ => drop(driver.make_local_tun(1).unwrap()),
        }
        driver.owner_scope().open_admission_if(|| true).unwrap();
        (realm, owner, driver)
    }
    #[cfg(target_os = "linux")]
    fn tun_flow(budget: &Arc<MemoryBudget>, ingress: Ingress) -> TunFlow {
        let (realm, owner, mut driver) = driver_for(budget, ingress);
        let poll = Poller::new(budget, 1).unwrap();
        if ingress != Ingress::Unbound {
            use crate::control::{netstack::DirectRelayFence, udp_endpoint::direct::UdpRingBudget};
            // Bound alone follows the ambient backend for the consumer gate.
            let epoll = matches!(ingress, Ingress::EpollTun | Ingress::Physical);
            let udp = epoll.then(|| {
                let ring = UdpRingBudget {
                    allow_uring: false,
                    ..Default::default()
                };
                (DirectRelayFence::new(budget).unwrap(), ring)
            });
            driver.bind_worker_epoll(poll.fd.clone(), 0, udp).unwrap();
            if epoll {
                assert_eq!(driver.udp_backend(), Some(honk_io::BackendKind::Epoll));
            }
        }
        let peer = open(&mut driver, 1, ingress);
        (realm, owner, driver, poll, peer)
    }
    #[cfg(target_os = "linux")]
    fn open(driver: &mut PacketDriver, host: u8, ingress: Ingress) -> TunPeer {
        let mut config = honk_netstack::Config::new([61; 32]);
        config.local_v4 = Some([192, 0, 2, host].into());
        let now = Instant::now();
        let mut client = Stack::new(config, now);
        let dst = "203.0.113.9:443".parse().unwrap();
        let id = client.tcp_connect(now, dst).unwrap();
        if ingress == Ingress::NonLocal {
            let scope = driver.owner_scope();
            let mut syn = [0; 128];
            let n = client.poll_transmit(now, &mut syn).unwrap();
            scope.receive(&syn[..n], now);
            return (client, id, scope.poll_accept().unwrap().1);
        }
        let mut cx = Context::from_waker(Waker::noop());
        transmit(driver, &mut client, now, ingress);
        let (_, flow) = driver.poll_accept_local().unwrap().unwrap();
        #[cfg(feature = "embedded")]
        if ingress == Ingress::Bare {
            return (client, id, flow);
        }
        driver.service(&mut cx, now);
        let syn_ack = driver.take_output(&mut cx).unwrap();
        client.receive(now, syn_ack.packet());
        syn_ack.release();
        if ingress == Ingress::Physical {
            client.tcp_write(id, b"q").unwrap();
        }
        transmit(driver, &mut client, now, ingress);
        driver.service(&mut cx, now);
        (client, id, flow)
    }
    struct Flag(std::sync::atomic::AtomicBool);
    impl std::task::Wake for Flag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
    #[cfg(target_os = "linux")]
    const SEC: Duration = Duration::from_secs(1);
    #[cfg(target_os = "linux")]
    async fn stop(mut driver: PacketDriver, owner: PacketOwner) -> anyhow::Result<()> {
        let mut cx = Context::from_waker(Waker::noop());
        driver.owner_scope().shutdown(true);
        for _ in 0..3 {
            driver.service_closing(&mut cx, Instant::now() + 65 * SEC);
        }
        drop(driver);
        owner.reclaim().await;
        owner.run().await;
        Ok(())
    }
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn t1b_ss_worker() -> anyhow::Result<()> {
        use crate::control::direct_io::tcp::tests::{ss, wait_for_fd};
        use honk_outbound::proxy::{NodeFailure, ProxyRegistry};
        use std::os::fd::AsRawFd;
        use tokio::{io::AsyncWriteExt, time::timeout};
        for (reject, valid) in [(true, true), (true, false), (false, false)] {
            let b = MemoryBudget::new(CAPTURE_MEMORY);
            let (_realm, owner, mut driver, poll, (_, _, flow)) = tun_flow(&b, Ingress::EpollTun);
            let l = TcpListener::bind("127.0.0.1:0").await?;
            let n = ss::node(l.local_addr()?, valid);
            let dst = flow.local_addr();
            let reg = ProxyRegistry::default_resolver()?;
            let mut p = reg.dial(&n, dst, None, SEC).await?;
            let mut peer = l.accept().await?.0;
            peer.write_u8(32).await?;
            assert!(timeout(SEC / 50, p.io_mut().read_u8()).await.is_err());
            let (socket, c) = p.into_packet_tcp()?;
            let fd = socket.as_raw_fd();
            if reject {
                poll.add_fd(fd, libc::EPOLLIN as u32, 13)?;
            }
            let mut p = ProxyStream::new(c.restore_packet(socket)?, dst, None);
            p.io_mut().write_all(b"first").await?;
            let flow = TcpFlow::packet(flow, Arc::new(ConnectionTracker::new()));
            let sel = (Some(n.protocol()), &[][..]);
            let handoff =
                flow.try_handoff_reactor(p, sel, &counters(), false, None, || panic!())?;
            let ReactorHandoff::HandedOff(flow, mut obs, _credit) = handoff else {
                panic!()
            };
            let w = Waker::from(Arc::new(Flag(false.into())));
            let mut cx = Context::from_waker(&w);
            if valid {
                peer.write_all(&[32; 15]).await?;
                peer.write_all(&ss::wire(&[32; 16], 0, &[b"!"])).await?;
            } else {
                peer.write_all(&[0; 58]).await?;
            }
            wait_for_fd(fd, libc::POLLIN);
            for _ in 0..3 {
                driver.poll_worker(&poll, &mut cx, Instant::now());
            }
            let (snap, end) = timeout(SEC, std::future::poll_fn(|cx| obs.poll_update(cx))).await?;
            assert_ne!(snap.attached, reject);
            let failed = |e: io::Error| assert!(e.get_ref().unwrap().is::<NodeFailure>());
            match end.unwrap() {
                DirectOutcome::FallbackProxy(mut p) => {
                    assert_eq!(p.socket.as_raw_fd(), fd);
                    assert!(p.codec.ss().unwrap().tail());
                    let mut io = p.codec.restore_packet(p.socket)?;
                    if valid {
                        assert_eq!(timeout(SEC, io.read_u8()).await??, b'!');
                        io.write_all(b"second").await?;
                        io.shutdown().await?;
                        let mut got = Vec::new();
                        timeout(SEC, peer.read_to_end(&mut got)).await??;
                        use aes_gcm::{Nonce, aead::Aead};
                        let cipher = ss::cipher(&got[..16]);
                        // Salt + address record: 57 bytes. Body nonces are 2/3 and 4/5.
                        assert_eq!(&got[57..], ss::wire(&got[..16], 2, &[b"first", b"second"]));
                        let mut nonce = Nonce::default();
                        nonce[0] = 5;
                        assert_eq!(cipher.decrypt(&nonce, &got[114..]).unwrap(), b"second");
                    } else {
                        failed(timeout(SEC, io.read_u8()).await?.unwrap_err());
                    }
                }
                DirectOutcome::Finished(Err(e)) => failed(e.downcast()?),
                _ => panic!(),
            };
            drop(flow);
            stop(driver, owner).await?;
        }
        Ok(())
    }
    #[cfg(all(feature = "rprx", target_os = "linux"))]
    mod steady {
        use super::*;
        use crate::connection_tracker::CloseOutcome;
        use crate::control::direct_io::tcp::tests::{attach_with_live_observation, wait_for_fd};
        use Case::*;
        use Ingress::*;
        use honk_io::BackendKind::{Epoll, IoUring};
        use honk_outbound::{
            alive::AliveDialerSet, proxy::ProxyRegistry, transport_quality::TransportQuality,
        };
        use std::{os::fd::AsRawFd, sync::atomic::Ordering::Relaxed, task::Poll::Ready};
        use tokio::io::AsyncWriteExt;
        #[derive(PartialEq, Copy, Clone, Debug)]
        enum Case {
            Cancel,
            Clock,
            Reset,
            Finish,
            Busy,
            Full,
            Add,
            Excluded(Ingress),
            Tracked(bool, Order),
            Drain,
            Eof,
        }
        #[derive(PartialEq, Copy, Clone, Debug)]
        enum Order {
            Ack,
            Result,
            Claim,
            Late,
            ZeroWindow(End),
        }
        #[derive(PartialEq, Copy, Clone, Debug)]
        enum End {
            Timeout,
            Invalid,
            Reset,
        }

        fn plain(addr: SocketAddr) -> Node {
            let mut node = Node {
                name: "plain".into(),
                host: addr.ip().to_string(),
                port: addr.port(),
                address: addr.to_string(),
                outbound: honk_config::node::OutboundConfig::Vless(Default::default()),
                ..Default::default()
            };
            node.vless_mut().unwrap().uuid = Some(uuid::Uuid::new_v4().to_string());
            node.id = node.derive_id();
            node
        }
        #[cfg(feature = "embedded")]
        #[tokio::test]
        async fn t1a_remote_policy_stop() -> anyhow::Result<()> {
            tokio::time::timeout(5 * SEC, control(false, false)).await??;
            tokio::time::timeout(5 * SEC, control(true, false)).await?
        }
        #[cfg(feature = "embedded")]
        #[tokio::test]
        async fn t1a_selector_handoff() -> anyhow::Result<()> {
            tokio::time::timeout(5 * SEC, control(false, true)).await?
        }
        #[cfg(feature = "embedded")]
        async fn control(switch: bool, funded: bool) -> anyhow::Result<()> {
            use crate::control::netstack::PacketScope;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let node = plain(listener.local_addr()?);
            let mut cfg = Config::default();
            cfg.ensure_builtin_nodes();
            cfg.global.dial_mode = "ip".into();
            cfg.routing.default_outbound = "proxy".into();
            cfg.groups.push(Group {
                name: "proxy".into(),
                nodes: vec![node.id],
                ..Default::default()
            });
            cfg.nodes.push(node.clone());
            let router = crate::routing::Router::from_config(&cfg.routing)?;
            let backend = Box::new(crate::ebpf::mock::MockEbpfBackend::new());
            let registry = Arc::new(ProxyRegistry::default_resolver()?);
            let plane = ControlPlane::new(cfg, backend, router, registry)?;
            let mut h = plane.spawn_handle();
            h.alive_set = Arc::new(AliveDialerSet::new()); // No registration grace.
            let tracker = &h.connection_tracker;
            tracker.enable();
            let budget = MemoryBudget::new(24 << 20);
            let (scope, owner) = PacketScope::bare_tun(1500, &budget)?;
            scope.prepare_endpoint(Some(h.stats.clone()))?;
            let mut driver = owner.hand_off();
            let poll = driver.bind_bare(&budget);
            scope.open_admission_if(|| true)?;
            let (mut client, id, mut flow) = open(&mut driver, 1, Bare);
            let local = flow.local().unwrap().clone();
            assert!(local.epoll_tun());
            let server_id = flow.flow_id();
            flow.fund_bare(&plane.shutdown_intent()).unwrap();
            let permit = plane.concurrency_limit.clone().try_acquire_owned()?;
            let mut guard = Admission::new(permit, &plane);
            let (copy, _) = flow.prepare_bare(&mut guard).unwrap();
            let (tx, mut rx) = mpsc::unbounded_channel();
            let (_cancel, reg) = futures::future::AbortHandle::new_pair();
            let op = h.serve_worker_packet_connection(flow, (None, copy), reg, tx, guard);
            let op = Box::pin(op);
            let mut work = std::pin::pin!(async {
                op.await?;
                if funded {
                    rx.try_recv()?.await;
                }
                assert!(rx.is_empty());
                anyhow::Ok(())
            });
            let policy = AppRoutingPolicy {
                unknown_uid: AppAction::Direct,
                ..Default::default()
            };
            let mut change = Box::pin(tracker.app_routes.replace(Some(policy), None));
            let mut cx = Context::from_waker(Waker::noop());
            let (mut sent, mut aborted) = (false, false);
            let server = async {
                let mut peer = listener.accept().await.unwrap().0;
                let mut bytes = [0; 27];
                peer.read_exact(&mut bytes).await.unwrap();
                assert_eq!(bytes[26], 42);
                peer.write_all(&[9, 0]).await.unwrap();
                peer
            };
            let (mut queued, mut attached) = (false, false);
            let drive = async {
                loop {
                    // Deny reserve_job only while polling the task, never the packet driver.
                    let pressure = (sent && !funded)
                        .then(|| budget.reserve(budget.available() - 4096).unwrap());
                    let result = futures::poll!(&mut work);
                    drop(pressure);
                    queued |= driver.has_submitted_direct();
                    if let Ready(result) = result {
                        break result;
                    }
                    if !funded && !aborted && local.aborting() {
                        assert_eq!(tracker.snapshot().len(), 1);
                        assert!(!switch || futures::poll!(&mut change).is_pending());
                        aborted = true;
                    }
                    let now = Instant::now();
                    driver.poll_worker(&poll, &mut cx, now);
                    // Direct admission requires binding.remote.is_none().
                    attached |= driver.attached_flow() == Some(server_id);
                    while let Some(out) = driver.take_output(&mut cx) {
                        client.receive(now, out.packet());
                        out.release();
                        if !sent {
                            client.tcp_write(id, &[42]).unwrap();
                            sent = true;
                        }
                    }
                    transmit(&mut driver, &mut client, now, Bare);
                    let _ = owner.reclaim().now_or_never();
                    tokio::task::yield_now().await;
                }
            };
            tokio::join!(drive, server).0?;
            if switch {
                change.await?;
            }
            assert_eq!((queued, attached, aborted), (funded, funded, !funded));
            assert!(tracker.snapshot().is_empty());
            let s = &h.stats.snapshot()["proxy"];
            assert_eq!((s.tx_bytes, s.rx_bytes), (1, 0));
            assert_eq!((s.active_conns, s.errors), (0, 1));
            let store = h.alive_set.store();
            let counts = store.failure_counts(node.id, ProbeDomain::Tcp, IpVersion::V4);
            assert_eq!(counts, (0, u32::from(!switch)), "switch={switch}");
            stop(driver, owner).await
        }
        async fn run(case: Case) -> anyhow::Result<()> {
            tokio::time::timeout(SEC * 8, scenario(case)).await?
        }
        async fn scenario(case: Case) -> anyhow::Result<()> {
            let budget = MemoryBudget::new(CAPTURE_MEMORY);
            let ingress = if let Excluded(i) = case { i } else { EpollTun };
            let (_realm, owner, mut driver, poll, (mut client, id, flow)) =
                tun_flow(&budget, ingress);
            let dst = flow.local_addr();
            let memory = flow.memory_budget().clone();
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            socket2::SockRef::from(&listener).set_tcp_mss(400)?;
            let node = plain(listener.local_addr()?);
            let registry = ProxyRegistry::default_resolver()?;
            let q = Arc::new(TransportQuality::default());
            q.enable();
            let dial = registry.dial(&node, dst, None, SEC);
            let proxy = q.clone().scope(dial).await?;
            let mut peer = listener.accept().await?.0;
            let mut request = [0; 26];
            peer.read_exact(&mut request).await?;
            assert_eq!(request[18], 1);
            let (socket, codec) = proxy.into_steady()?;
            let fd = socket.as_raw_fd();
            let pressure = matches!(case, Cancel | Reset | Finish);
            let probe = pressure || case == Tracked(true, Order::Late);
            let tx = probe.then(|| socket.try_clone()).transpose()?;
            let mut proxy = ProxyStream::new(codec.restore(socket)?, dst, None);
            let mut cx = Context::from_waker(Waker::noop());
            let mut occupied = None;
            if case == Full {
                driver.use_one_tun_tcp_slot(&poll)?;
                let (_, _, other) = open(&mut driver, 2, ingress);
                let (attach, obs, peer, _) = attach_with_live_observation(&budget, false);
                other.local().unwrap().submit_direct(attach)?;
                driver.poll_worker(&poll, &mut cx, Instant::now());
                assert!(driver.attached_flow().is_some());
                occupied = Some((other, obs, peer));
            }
            if matches!(case, Add | Tracked(true, _)) {
                poll.add_fd(fd, libc::EPOLLIN as u32, 13)?;
            }
            let refusal = matches!(case, Busy | Full | Add);
            if refusal {
                peer.write_all(&[0, 2, 77]).await?;
                let read = tokio::time::timeout(SEC / 40, proxy.io_mut().read_u8());
                assert!(read.await.is_err());
            }
            let tracker = Arc::new(ConnectionTracker::new());
            tracker.enable();
            let mut flow = TcpFlow::packet(flow, tracker.clone());
            let progress = counters();
            let protocol = Some(node.protocol());
            if let Excluded(i) = case {
                let epoll = i == Bound && driver.udp_backend() == Some(Epoll);
                eprintln!("{i:?} backend={:?}", driver.udp_backend());
                peer.write_all(&[0, 1, 7, 42]).await?;
                wait_for_fd(fd, libc::POLLIN);
                let inputs = &[(protocol, &b""[..]), (protocol, b"x"), (None, b"")];
                let cases = if epoll { 1..3 } else { 0..1 };
                for &sel in &inputs[cases] {
                    let check =
                        flow.try_handoff_reactor(proxy, sel, &progress, false, None, || panic!())?;
                    let ReactorHandoff::Relay(f, s) = check else {
                        panic!("excluded {i:?} handed off")
                    };
                    assert!(!driver.has_submitted_direct() && driver.attached_flow().is_none());
                    assert!(s.is_plain_vless());
                    (flow, proxy) = (f, s);
                }
                let expected = (i != NonLocal).then_some(epoll);
                assert_eq!(flow.local().map(LocalFlow::epoll_tun), expected);
                let (socket, codec) = proxy.into_steady()?;
                assert_eq!(socket.as_raw_fd(), fd);
                assert_eq!(codec.restore(socket)?.read_u8().await?, 42);
                drop(flow);
                return stop(driver, owner).await;
            }
            let local = flow.local().unwrap().clone();
            let close = CloseSignal::new();
            let before_close = memory.used();
            hold_close(&mut flow, &close);
            let callback = memory.used() - before_close;
            let mut pending = std::pin::pin!(local.sniff());
            if case == Busy {
                assert!(futures::poll!(&mut pending).is_pending());
            }
            let sel = (protocol, &[][..]);
            let live = matches!(case, Finish | Clock);
            let handoff =
                flow.try_handoff_reactor(proxy, sel, &progress, live, None, || panic!())?;
            let ReactorHandoff::HandedOff(mut flow, mut obs, credit) = handoff else {
                panic!("not handed off")
            };
            let now = Instant::now();
            driver.poll_worker(&poll, &mut cx, now);
            let attached = !matches!(case, Busy | Add | Tracked(true, _));
            assert_eq!(driver.attached_flow().is_some(), attached);
            assert!(flow.packet_stream().unwrap().remote_progress().is_none());
            let retirement = flow.packet_stream().unwrap().retirement();
            if refusal {
                let update = obs.poll_update(&mut cx);
                let Ready((snap, Some(DirectOutcome::FallbackProxy(p)))) = update else {
                    panic!()
                };
                drop(flow);
                assert!(!snap.attached);
                assert_eq!(p.socket.as_raw_fd(), fd);
                let charged = memory.used();
                let mut io = {
                    let p = *p;
                    p.codec.restore(p.socket)?
                };
                peer.write_all(b"!body").await?;
                peer.shutdown().await?;
                let mut body = [0; 4];
                io.read_exact(&mut body).await?;
                assert_eq!(&body, b"body");
                assert_eq!(io.read(&mut request).await?, 0);
                io.shutdown().await?;
                assert_eq!(peer.read(&mut request).await?, 0);
                drop((io, obs));
                let bytes = DirectAttach::required_bytes(live) + DirectAttach::proxy_bytes();
                assert_eq!(charged - memory.used(), bytes);
            } else if let Tracked(fallback, order) = case {
                let reg = crate::control::connection::context::FlowRegistration {
                    #[cfg(feature = "embedded")]
                    app: None,
                    endpoints: (flow.packet_stream().unwrap().peer_addr(), dst),
                    src_mac: None,
                    network: "tcp",
                    flow: None,
                    tracker: &tracker,
                };
                let target = OwnedTarget::node(node.clone());
                let bytes = (progress.upload.clone(), progress.download.clone());
                let entry =
                    |id| reg.entry(id, &target, vec![], None, None, "plain", None, None, bytes);
                let owner_info = ConnectionOwner {
                    signal: close.clone(),
                    action: CloseAction::Tcp,
                    groups: vec![],
                };
                let key = flow.track_if_enabled(None, entry, owner_info).unwrap();
                assert_eq!(tracker.snapshot()[0].id, key.to_string());
                let native = crate::observe::test_support::observation(&Config::default());
                native
                    .flows
                    .set_recording(matches!(order, Order::ZeroWindow(_)));
                let mut job = worker_job(flow, obs, Some(&native));
                let alive = Arc::new(AliveDialerSet::new());
                job.stock_direct = false;
                job.close = Some(close.clone());
                job.bare_health = Some((alive.clone(), node.id, IpVersion::V4));
                let store = alive.store();
                let counts = || store.failure_counts(node.id, ProbeDomain::Tcp, IpVersion::V4);
                client.tcp_shutdown(id).unwrap();
                if let Order::ZeroWindow(end) = order {
                    use honk_netstack::wire::{parse_ip, tcp};
                    let mut wire = [0; 128];
                    let n = client.poll_transmit(now, &mut wire).unwrap();
                    let ip = parse_ip(&wire[..n]).unwrap();
                    let (mut fin, _) = tcp::parse(&wire[ip.payload]).unwrap();
                    assert_ne!(fin.flags & tcp::FIN, 0);
                    fin.window = 0;
                    let n = tcp::emit_packet(&mut wire, ip.src, ip.dst, &fin, [b"q", &[]]).unwrap();
                    driver.receive_tun_local(&wire[..n], RxMeta::VERIFY, now, now)?;
                    driver.poll_worker(&poll, &mut cx, now);
                    let held = driver.take_output(&mut cx).unwrap();
                    assert_eq!(held.flow_id(), driver.attached_flow());
                    assert_eq!(peer.read_u8().await?, b'q');
                    assert_eq!(peer.read(&mut request).await?, 0);
                    let body = if end == End::Invalid { 0 } else { 4 };
                    if body != 0 {
                        peer.write_all(b"\0\0body").await?;
                        wait_for_fd(fd, libc::POLLIN);
                        driver.poll_worker(&poll, &mut cx, now);
                    }
                    assert_eq!(progress.download.load(Relaxed), body);
                    assert!(driver.take_output(&mut cx).is_none());
                    let (at, expected) = match end {
                        End::Timeout => (now + SEC, "intentional_retirement"),
                        End::Invalid => {
                            peer.write_all(&[9, 0]).await?;
                            wait_for_fd(fd, libc::POLLIN);
                            (now, "relay_failed")
                        }
                        End::Reset => {
                            socket2::SockRef::from(&peer).set_linger(Some(Duration::ZERO))?;
                            drop(peer);
                            wait_for_fd(fd, libc::POLLERR);
                            (now, "relay_failed")
                        }
                    };
                    let permits = Arc::new(tokio::sync::Semaphore::new(1));
                    let plane = crate::control::tests::support::control_plane(Default::default());
                    let admission = Admission::new(permits.clone().try_acquire_owned()?, &plane);
                    let trace = job.observation.flow().unwrap().key.to_string();
                    let refill = Arc::new(node.clone());
                    let probe = Arc::downgrade(&refill);
                    job.refill = Some((
                        dial::TcpPoolRefill {
                            pool: plane.connection_pool.clone(),
                            registry: Arc::new(registry),
                            generation: job.runtime_generation.clone(),
                            target: (dst, None),
                            connect_timeout: SEC,
                        },
                        refill,
                    ));
                    let charges = credit.bytes()
                        + DirectAttach::required_bytes(live)
                        + DirectAttach::proxy_bytes()
                        + DirectAttach::CAP_BYTES;
                    let stats = job.stats.clone();
                    let (name, kind) = job.outbound.clone();
                    stats.outbound_tracker(&name, kind);
                    let mut finish = Box::pin(job.finish(admission, credit));
                    driver.poll_worker(&poll, &mut cx, at);
                    assert!(driver.attached_flow().is_none());
                    while let Some(out) = driver.take_output(&mut cx) {
                        out.release();
                    }
                    driver.service(&mut cx, at);
                    let _ = owner.reclaim().now_or_never();
                    let pinned = memory.used();
                    assert!(futures::poll!(&mut finish).is_pending());
                    assert!(close.completed().now_or_never().is_none());
                    assert_eq!(tracker.snapshot()[0].id, key.to_string());
                    assert_eq!(permits.available_permits(), 0);
                    assert_eq!(memory.used(), pinned);
                    assert!(probe.upgrade().is_none(), "retained refill");
                    held.release();
                    driver.service(&mut cx, at);
                    let _ = owner.reclaim().now_or_never();
                    assert!(futures::poll!(&mut finish).is_ready(), "pinned TX");
                    assert!(local.wait().now_or_never().unwrap().is_ok());
                    assert!(tracker.snapshot().is_empty());
                    assert_eq!(permits.available_permits(), 1);
                    assert_eq!(memory.used(), pinned - charges - callback);
                    assert_eq!(progress.upload.load(Relaxed), 1);
                    assert_eq!(progress.download.load(Relaxed), body);
                    let failures = u32::from(end == End::Invalid);
                    assert_eq!(counts(), (0, failures));
                    assert_eq!(stats.snapshot()[&name].errors, failures, "{end:?}");
                    let steps = &native.flows.test_detail(&trace)["trace"]["steps"];
                    let reason = &steps.as_array().unwrap().last().unwrap()["data"]["reason"];
                    assert_eq!(reason, expected);
                    driver.service(&mut cx, at + 30 * SEC);
                    assert!(driver.take_output(&mut cx).is_none());
                    retirement.transfer();
                    return stop(driver, owner).await;
                }
                transmit(&mut driver, &mut client, now, ingress);
                peer.write_all(&[9, 0]).await?;
                wait_for_fd(fd, libc::POLLIN);
                let mut reply = [0; 2];
                if let Some(t) = &tx {
                    assert_eq!(t.peek(&mut reply)?, 2);
                    assert_eq!(reply, [9, 0]);
                }
                let mut completion = std::pin::pin!(job.complete(&retirement, || panic!()));
                // Fallback must poll through the copy error before holding the result.
                let mut wait_ack = order == Order::Ack && !fallback;
                let mut done = false;
                for step in 0..1000 {
                    driver.poll_worker(&poll, &mut cx, Instant::now());
                    if order == Order::Claim && step == 0 {
                        assert!(close.claim());
                    }
                    if order != Order::Result || counts().1 > 0 {
                        let _ = owner.reclaim().now_or_never();
                    }
                    let retired = close.completed().now_or_never().is_some();
                    if !done && (!wait_ack || retired) {
                        done = futures::poll!(&mut completion).is_ready();
                        wait_ack = order == Order::Ack && local.aborting();
                        if order == Order::Late && local.aborting() && !close.is_closing() {
                            // The copy consumed the malformed reply and now awaits abort completion.
                            assert!(!done && !retired && counts() == (0, 0));
                            let err = tx.as_ref().unwrap().peek(&mut reply).unwrap_err();
                            assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
                            assert!(close.claim());
                        }
                    }
                    if done && retired {
                        break;
                    }
                    while let Some(out) = driver.take_output(&mut cx) {
                        client.receive(now, out.packet());
                        out.release();
                    }
                    transmit(&mut driver, &mut client, now, ingress);
                    tokio::task::yield_now().await;
                }
                let claimed = matches!(order, Order::Late | Order::Claim);
                assert_eq!(close.is_closing(), claimed);
                assert_eq!(counts(), (0, u32::from(!claimed)), "{case:?}");
                assert!(done && tracker.snapshot().is_empty());
                assert_eq!(close.completed().await, CloseOutcome::Closed);
            } else {
                assert!(matches!(obs.poll_update(&mut cx), Ready((s,None)) if s.attached));
                client.tcp_write(id, b"q").unwrap();
                transmit(&mut driver, &mut client, now, ingress);
                let mut turn = |driver: &mut PacketDriver, at| {
                    wait_for_fd(fd, libc::POLLIN);
                    driver.poll_worker(&poll, &mut cx, at);
                };
                if case == Clock {
                    let meter = score_meter();
                    meter.setup_succeeded_tcp(Duration::ZERO, true);
                    tokio::time::sleep(SEC / 10).await;
                    peer.write_all(b"\0\0!").await?;
                    turn(&mut driver, now);
                    let Ready((snap, None)) = obs.poll_update(&mut cx) else {
                        panic!()
                    };
                    assert_eq!((snap.upload, snap.download), (1, 1));
                    snap.observe((0, 0), &meter);
                    let delay = crate::observe::meter::tests::reply_delay(&meter).unwrap();
                    assert!(delay < SEC / 40, "stale turn: {delay:?}");
                    local.cancel_direct();
                    drop(flow);
                    return stop(driver, owner).await;
                }
                peer.write_u8(0).await?;
                turn(&mut driver, now);
                assert_eq!(peer.read_u8().await?, b'q');
                assert_eq!(progress.download.load(Relaxed), 0);
                let mut last = now;
                if let Some(mut tx) = tx {
                    peer.write_all(&[255; 256]).await?;
                    let wake = Arc::new(Flag(false.into()));
                    // Turn 3 advances by 1001 ms without sleeping; turn 4 does the reverse.
                    for (ms, delay) in [(1, true), (1002, true), (2003, false), (2004, true)] {
                        std::io::Write::write_all(&mut tx, &[1; 4096])?;
                        peer.read_exact(&mut [0; 4096]).await?;
                        if delay {
                            tokio::time::sleep(SEC).await;
                        }
                        wake.0.store(false, Relaxed);
                        obs.register_reader(&Waker::from(wake.clone()));
                        peer.write_u8(42).await?;
                        last = Instant::now();
                        turn(&mut driver, now + Duration::from_millis(ms));
                        if !live || ms == 2004 {
                            assert_eq!(wake.0.load(Relaxed), ms == 2004, "{case:?}:{ms}");
                        }
                    }
                    assert_eq!(progress.download.load(Relaxed), 4);
                    match case {
                        Finish => {
                            client.tcp_shutdown(id).unwrap();
                            transmit(&mut driver, &mut client, now, ingress);
                            peer.shutdown().await?;
                        }
                        Reset => {
                            socket2::SockRef::from(&peer).set_linger(Some(Duration::ZERO))?;
                            drop(peer);
                        }
                        _ => local.cancel_direct(),
                    }
                } else {
                    peer.write_all(if case == Drain { &[0] } else { &[] })
                        .await?;
                    peer.shutdown().await?;
                    turn(&mut driver, now);
                }
                driver.poll_worker(&poll, &mut cx, now + 5 * SEC);
                drop(flow);
                assert!(!q.has_pending());
                let Ready((snap, outcome)) = obs.poll_update(&mut cx) else {
                    panic!()
                };
                use DirectOutcome::*;
                match case {
                    Finish => assert!(matches!(outcome, Some(TunEof(_)))),
                    Reset => assert!(matches!(outcome, Some(Finished(Err(_))))),
                    _ => assert!(matches!(outcome, Some(Cancelled)), "proxy was not closed"),
                }
                if pressure {
                    assert!(snap.first_response.is_some());
                    assert!(q.snapshot()[0].unwrap().observed_at >= last);
                }
            }
            drop((occupied, retirement, credit));
            stop(driver, owner).await
        }
        #[tokio::test]
        async fn t1a_consumer_gate() -> anyhow::Result<()> {
            use crate::control::netstack::local::tun_status;
            assert_eq!(tun_status(false, Some(IoUring)), 0);
            for i in [Unbound, Physical, NonLocal, Bound] {
                run(Excluded(i)).await?;
            }
            Ok(())
        }
        #[tokio::test]
        async fn t1a_gate_and_no_remote() -> anyhow::Result<()> {
            tokio::try_join!(run(Finish), run(Cancel), run(Reset))?;
            Ok(())
        }
        #[tokio::test]
        async fn t1a_proxy_drain_abort() -> anyhow::Result<()> {
            run(Tracked(false, Order::ZeroWindow(End::Timeout))).await
        }
        #[tokio::test]
        async fn t1a_proxy_err_abort_invalid() -> anyhow::Result<()> {
            run(Tracked(false, Order::ZeroWindow(End::Invalid))).await
        }
        #[tokio::test]
        async fn t1a_proxy_err_abort_reset() -> anyhow::Result<()> {
            run(Tracked(false, Order::ZeroWindow(End::Reset))).await
        }
        #[tokio::test]
        async fn t1a_first_upload_clock() -> anyhow::Result<()> {
            run(Clock).await
        }
        #[tokio::test]
        async fn t1a_preclaim_refusal() -> anyhow::Result<()> {
            tokio::try_join!(run(Busy), run(Full), run(Add))?;
            Ok(())
        }
        #[tokio::test]
        async fn t1a_pressure_and_alive() -> anyhow::Result<()> {
            for order in [Order::Ack, Order::Result, Order::Claim] {
                tokio::try_join!(run(Tracked(false, order)), run(Tracked(true, order)))?;
            }
            run(Tracked(true, Order::Late)).await?;
            run(Drain).await?;
            run(Eof).await
        }
    }
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tracker_claim_between_close_poll_and_tun_eof_keeps_permit() {
        use crate::control::direct_io::tcp::tests::{
            attach_with_live_observation, attachment_fd, wait_for_fd,
        };
        use honk_netstack::RxMeta;
        use parking_lot::Mutex;
        use std::task::Wake;

        // poll_update replaces the reader waker after select polled close Pending,
        // but before it polls the terminal receiver. Run the last owner turn there.
        struct LastFin {
            close: Arc<CloseSignal>,
            driver: Arc<Mutex<PacketDriver>>,
            packet: Vec<u8>,
        }
        impl Wake for LastFin {
            fn wake(self: Arc<Self>) {
                panic!("expected reader replacement, not a progress wake");
            }
        }
        impl Drop for LastFin {
            fn drop(&mut self) {
                let mut driver = self.driver.lock();
                assert!(driver.attached_flow().is_some());
                assert!(self.close.claim());
                let now = Instant::now();
                driver
                    .receive_tun_local(&self.packet, RxMeta::VERIFY, now, now)
                    .unwrap();
                driver
                    .poll_local_io_sync(&mut Context::from_waker(Waker::noop()), now)
                    .unwrap();
                assert!(driver.attached_flow().is_none());
            }
        }

        let budget = MemoryBudget::new(CAPTURE_MEMORY);
        let (realm, owner, mut driver, poll, (mut client, id, flow)) =
            tun_flow(&budget, Ingress::Bound);
        let scope = driver.owner_scope().clone();
        let mut cx = Context::from_waker(Waker::noop());
        let now = Instant::now();
        let mut packet = [0; 128];
        let (attach, observer, peer, _) = attach_with_live_observation(&budget, true);
        let fd = attachment_fd(&attach);
        flow.local().unwrap().submit_direct(attach).unwrap();
        driver.poll_worker(&poll, &mut cx, now);
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        wait_for_fd(fd, libc::POLLIN);
        driver.poll_worker(&poll, &mut cx, now);
        let held = driver.take_output(&mut cx).unwrap();
        client.receive(now, held.packet());
        assert_eq!(client.tcp_read(id, &mut [0]), Ok(0));
        client.tcp_shutdown(id).unwrap();
        let n = client.poll_transmit(now, &mut packet).unwrap();
        let driver = Arc::new(Mutex::new(driver));
        let close = CloseSignal::new();
        observer.register_reader(&Waker::from(Arc::new(LastFin {
            close: close.clone(),
            driver: driver.clone(),
            packet: packet[..n].to_vec(),
        })));
        let credit = reserve_job(&flow, WorkerDirect::finish).unwrap();
        let mut job = direct_job(flow, observer);
        job.close = Some(close.clone());
        hold_close(&mut job.flow, &close);
        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        let plane = crate::control::tests::support::control_plane(Default::default());
        let admission = Admission::new(permits.clone().try_acquire_owned().unwrap(), &plane);
        let active = || plane.stats.tcp_snapshot().active_flows;
        let counts = || (permits.available_permits(), active());
        let mut completion = std::pin::pin!(job.finish(admission, credit));
        assert!(completion.as_mut().poll(&mut cx).is_pending());
        assert!(close.cancelled().now_or_never().is_some());
        assert_eq!(counts(), (0, 1), "tracker claimed before the terminal");
        assert!(close.completed().now_or_never().is_none());
        let mut driver = Arc::try_unwrap(driver).ok().unwrap().into_inner();
        let expired = Instant::now() + Duration::from_secs(65);
        driver.service(&mut cx, expired);
        while let Some(out) = driver.take_output(&mut cx) {
            out.release();
        }
        held.release();
        scope.shutdown(true);
        driver.service_closing(&mut cx, expired);
        assert!(owner.reclaim().await);
        owner.run().await;
        completion.await;
        assert_eq!(counts(), (1, 0));
        drop((driver, scope, realm, poll));
        assert_eq!(budget.used(), 0);
    }

    type Attached = (DirectAttach, DirectObserver, TcpStream, RelayProgress);
    async fn physical_attach(listener: &TcpListener, flow: &FlowIo, live: bool) -> Attached {
        let dst = listener.local_addr().unwrap();
        let tcp = TcpStream::connect(dst).await.unwrap();
        let peer = listener.accept().await.unwrap().0;
        let progress = counters();
        let credit = flow.local().unwrap().reserve_direct().unwrap();
        let (attach, obs) = DirectAttach::new(tcp.into_std().unwrap(), &progress, credit, live);
        (attach, obs, peer, progress)
    }
    async fn stop_physical(_realm: PacketRealm, owner: PacketOwner, mut driver: PacketDriver) {
        driver.owner_scope().shutdown(true);
        driver.service_closing(&mut Context::from_waker(Waker::noop()), Instant::now());
        assert!(owner.reclaim().await);
        owner.run().await;
    }
    #[tokio::test]
    async fn worker_fallback_close_publishes_last_accepted_reply() {
        use honk_netstack::wire::{self, tcp};
        use std::sync::atomic::Ordering::Relaxed;
        use tokio::io::AsyncWriteExt;

        tokio::time::timeout(Duration::from_secs(3), async {
            let budget = MemoryBudget::new(CAPTURE_MEMORY);
            let (realm, owner, mut driver) = driver_for(&budget, Ingress::Physical);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (_, _, flow) = open(&mut driver, 1, Ingress::Physical);
            let mut cx = Context::from_waker(Waker::noop());
            assert!(flow.local().unwrap().is_established());
            let (attach, observer, mut peer, progress) =
                physical_attach(&listener, &flow, true).await;
            attach.reject();
            let meter = score_meter();
            let close = CloseSignal::new();
            let mut job = direct_job(flow, observer);
            job.close = Some(close.clone());
            job.meter = Some(meter.clone());
            hold_close(&mut job.flow, &close);
            let retirement = job.flow.packet_stream().unwrap().retirement();
            {
                let mut completion = std::pin::pin!(
                    job.complete(&retirement, || panic!("fallback released a descriptor"))
                );
                let mut replied = false;
                // Run the owner separately: the last accepted reply and close must
                // both be ready before the next poll of the fallback copy.
                while progress.download.load(Relaxed) == 0 {
                    assert!(futures::poll!(&mut completion).is_pending());
                    if !replied && progress.upload.load(Relaxed) == 1 {
                        assert_eq!(peer.read_u8().await.unwrap(), b'q');
                        peer.write_all(b"r").await.unwrap();
                        replied = true;
                    }
                    tokio::task::yield_now().await;
                    driver.service(&mut cx, Instant::now());
                    while let Some(out) = driver.take_output(&mut cx) {
                        out.release();
                    }
                }
                assert!(!meter.confirmed_reply());
                assert!(close.claim());
                assert!(futures::poll!(&mut completion).is_pending());
                let mut reclaim = std::pin::pin!(owner.reclaim());
                let mut reset = false;
                while futures::poll!(&mut completion).is_pending() {
                    driver.service(&mut cx, Instant::now());
                    while let Some(out) = driver.take_output(&mut cx) {
                        let ip = wire::parse_ip(out.packet()).unwrap();
                        let (h, _) = tcp::parse(&out.packet()[ip.payload]).unwrap();
                        assert_eq!(h.flags & tcp::FIN, 0, "close sent FIN instead of reset");
                        reset |= h.flags & tcp::RST != 0;
                        out.release();
                    }
                    assert!(futures::poll!(&mut reclaim).is_pending());
                    tokio::task::yield_now().await;
                }
                assert!(reset);
                assert_eq!(progress.download.load(Relaxed), 1);
                assert!(
                    meter.confirmed_reply(),
                    "cancelled before publishing accepted download"
                );
            }
            retirement.transfer();
            stop_physical(realm, owner, driver).await;
            assert_eq!(budget.used(), 0);
        })
        .await
        .expect("fallback retirement waited for the client");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn worker_direct_fallback_copy_budget_boundary() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for headroom in [COPY_BYTES - 1, COPY_BYTES] {
                let budget = MemoryBudget::new(CAPTURE_MEMORY);
                let (realm, owner, mut driver) = driver_for(&budget, Ingress::Physical);
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let destination = listener.local_addr().unwrap();
                let flow = accept_local_syn(&mut driver, destination);
                let local = flow.local().unwrap().clone();
                let (attach, mut observer, mut peer, _) = physical_attach(&listener, &flow, false).await;
                attach.reject();
                let (snapshot, outcome) = poll_fn(|cx| observer.poll_update(cx)).await;
                assert!(!snapshot.attached);
                let Some(DirectOutcome::Fallback(socket)) = outcome else {
                    panic!("Direct refusal must return the original socket");
                };
                let mut job = direct_job(flow, observer);

                // The original socket and observer are already live. The boxed fallback
                // future and Tokio socket get their separate grant after the copy grant.
                let baseline = budget.used();
                let (grant, metadata) = {
                    let pressure = CopyPressure::new(&budget, headroom);
                    let close = CloseSignal::new();
                    let fallback = job.fallback(&local, DirectOutcome::Fallback(socket), Some(&close));
                    let grant = pressure.granted();
                    assert_eq!(grant, (headroom == COPY_BYTES).then_some(COPY_BYTES));
                    drop(pressure);
                    let metadata = match fallback {
                        Err(error) => {
                            assert_eq!(headroom, COPY_BYTES - 1);
                            assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
                            0
                        }
                        Ok(copy) => {
                            assert_eq!(headroom, COPY_BYTES);
                            let metadata = budget.used().checked_sub(baseline + COPY_BYTES).unwrap();
                            assert!(metadata > size_of::<TcpStream>());
                            assert!(close.claim());
                            close.finish(true);
                            assert!(matches!(copy.await, RelayCompletion::Closed));
                            metadata
                        }
                    };
                    (grant, metadata)
                };
                assert_eq!(budget.used(), baseline);
                assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);

                drop((job, local));
                stop_physical(realm, owner, driver).await;
                assert_eq!(budget.used(), 0);
                eprintln!(
                    "worker_fallback_copy_budget headroom={headroom} grant={grant:?} metadata={metadata} final_used=0"
                );
            }
        })
        .await
        .expect("refused Direct socket and Worker flow must retire and refund");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn direct_and_selector_without_recording_keep_meter_none_and_zero_progress_wakeups() {
        use crate::control::netstack::RemoteCounters;
        use crate::observe::meter::CoreFlowMeter;
        let unrecorded_meter = CoreFlowMeter::assemble(None, None);
        assert!(unrecorded_meter.is_none());

        let direct_attach_live = unrecorded_meter.is_some();
        assert!(!direct_attach_live);

        let budget = MemoryBudget::new(CAPTURE_MEMORY);
        let (realm, owner, mut driver) = driver_for(&budget, Ingress::Physical);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = listener.local_addr().unwrap();
        let flow = accept_local_syn(&mut driver, destination);
        let local = flow.local().unwrap().clone();
        let (attach, mut observer, _peer, progress) =
            physical_attach(&listener, &flow, direct_attach_live).await;
        assert!(!RemoteCounters::for_relay(&progress, unrecorded_meter.as_ref()).observe_live);
        let wakes = Arc::new(Flag(false.into()));
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(observer.poll_update(&mut cx).is_pending());
        assert!(!wakes.0.load(std::sync::atomic::Ordering::Relaxed));
        attach.reject();
        drop((observer, local, flow));
        stop_physical(realm, owner, driver).await;

        let reporter = score_meter();
        let score_only = CoreFlowMeter::assemble(Some(reporter.clone()), None);
        assert!(score_only.is_some());
        assert!(RemoteCounters::for_relay(&progress, score_only.as_ref()).observe_live);
        reporter.finish(ScoreOutcome::Cancelled);

        let observation = crate::observe::test_support::observation(&Config::default());
        observation.flows.set_recording(true);
        let guard = observation
            .flows
            .begin(
                crate::observe::vocab::Network::Tcp,
                "127.0.0.1:10000".parse().unwrap(),
                destination,
            )
            .expect("recording flow guard");
        let recording_only = CoreFlowMeter::assemble(None, Some(Arc::new(guard)));
        assert!(recording_only.is_some());
        assert!(!RemoteCounters::for_relay(&progress, recording_only.as_ref()).observe_live);
    }
}
