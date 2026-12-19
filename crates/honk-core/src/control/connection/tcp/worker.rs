#[cfg(target_os = "linux")]
use super::physical::{DirectFallback, RemoteAccounting, WorkerRemote};
use super::*;
use crate::control::direct_io::tcp::{DirectAttach, DirectObserver, DirectOutcome, DirectSnapshot};
#[cfg(target_os = "linux")]
use crate::control::netstack::local::LocalFlow;
use crate::control::netstack::{DirectRelayLease, FlowRetirement};
use crate::control::packet_endpoint::DirectCompletion;
use crate::control::task_registry::TASK_BOOKKEEPING;
use crate::group::ScoreOutcome;
use crate::stats::{OutboundKind, StatsManager};
use honk_netstack::MemoryReservation;
use honk_outbound::ProxyStream;
use std::future::poll_fn;
use std::io;
use tokio::sync::mpsc;

type Admission = crate::control::TcpAdmissionGuard;

pub(super) struct WorkerTcp<'a> {
    pub(super) completion_credit: Option<MemoryReservation>,
    copy_credit: Option<MemoryReservation>,
    sniff_credit: Option<MemoryReservation>,
    completions: &'a mpsc::UnboundedSender<DirectCompletion>,
    admission: Option<Admission>,
    #[cfg(target_os = "linux")]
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
        drop(self.sniff_credit.take());
        drop(self.copy_credit.take());
        self.completions
            .send(Box::pin(job.finish(admission, credit)))
            .map_err(|_| anyhow::anyhow!("packet Direct completion owner closed"))?;
        self.handed_off = true;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(super) fn remote<'b>(
        &'b mut self,
        meter: Option<&'b crate::observe::meter::CoreFlowMeter>,
        direct_fallback: Option<DirectFallback<'b>>,
    ) -> WorkerRemote<'b> {
        WorkerRemote {
            accounting: &mut self.remote,
            copy_credit: self
                .copy_credit
                .take()
                .expect("one worker copy reservation"),
            meter,
            direct_fallback,
        }
    }

    pub(super) fn release_sniff_credit(&mut self) {
        drop(self.sniff_credit.take());
    }

    pub(super) fn release_copy_credit(&mut self) {
        drop(self.copy_credit.take());
    }
}

impl ControlPlaneHandle {
    pub(in crate::control) async fn serve_worker_packet_connection(
        &self,
        stream: FlowIo,
        (completion_credit, copy_credit, sniff_credit): (
            Option<MemoryReservation>,
            MemoryReservation,
            Option<MemoryReservation>,
        ),
        cancel: AbortRegistration,
        completions: mpsc::UnboundedSender<DirectCompletion>,
        admission: Admission,
    ) -> anyhow::Result<()> {
        let client = stream.peer_addr();
        let destination = stream.local_addr();
        let mut retirement = stream.retirement();
        let mut worker = WorkerTcp {
            completion_credit,
            copy_credit: Some(copy_credit),
            sniff_credit,
            completions: &completions,
            admission: Some(admission),
            #[cfg(target_os = "linux")]
            remote: None,
            handed_off: false,
        };
        let result = std::panic::AssertUnwindSafe(async {
            let stop = Abortable::new(std::future::pending::<()>(), cancel);
            tokio::select! {
                biased;
                _ = stop => None,
                result = self.serve_tcp_input(
                    IngressStream::Packet(stream), (client, destination), TcpOwner::Worker(&mut worker),
                ) => Some(result),
            }
        })
        .catch_unwind()
        .await;
        worker.release_sniff_credit();
        worker.release_copy_credit();
        let retired = if worker.handed_off {
            retirement.transfer();
            Ok(())
        } else {
            if !matches!(&result, Ok(Some(Ok(())))) {
                retirement.abort();
            }
            let retired = retirement.wait().await;
            #[cfg(target_os = "linux")]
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
    HandedOff(
        TcpFlow,
        DirectObserver,
        MemoryReservation,
        Option<DirectRelayLease>,
    ),
    Relay(TcpFlow, ProxyStream),
    Closed(TcpFlow),
}

impl TcpFlow {
    pub(super) fn try_handoff_reactor(
        self,
        socket: ProxyStream,
        selected: bool,
        progress: &relay::RelayProgress,
        observe_live: bool,
        close: Option<&Arc<CloseSignal>>,
        refused: impl FnOnce(bool),
    ) -> io::Result<ReactorHandoff> {
        if !selected || !socket.is_unowned_tcp() {
            return Ok(ReactorHandoff::Relay(self, socket));
        }
        let flow = self.packet_stream().expect("reactor-owned packet ingress");
        let fallback = |flow: TcpFlow, socket| {
            refused(flow.is_local());
            Ok(ReactorHandoff::Relay(flow, socket))
        };
        if close.is_some_and(|signal| signal.cancelled().now_or_never().is_some()) {
            flow.retirement().abort();
            return Ok(ReactorHandoff::Closed(self));
        }
        let Some(job_credit) = reserve_job(flow, WorkerDirect::finish) else {
            return fallback(self, socket);
        };
        let Some(socket_credit) = DirectAttach::credit(|n| flow.try_reserve_memory(n)) else {
            return fallback(self, socket);
        };
        let lease = if !flow.is_local() {
            let Some(fence) = flow.tun_direct_fence() else {
                return fallback(self, socket);
            };
            let Some(lease) = fence.try_join_lease() else {
                return Ok(ReactorHandoff::Closed(self));
            };
            Some(lease)
        } else {
            None
        };
        let socket = match socket.into_tcp_stream() {
            Ok(socket) => socket.into_std()?,
            Err(socket) => return fallback(self, socket),
        };
        #[cfg(target_os = "linux")]
        if let Some(local) = flow.local() {
            let (attach, observer) =
                DirectAttach::new(socket, progress, socket_credit, observe_live);
            if let Err(error) = local.submit_direct(attach) {
                match error.kind() {
                    io::ErrorKind::WouldBlock => (),
                    io::ErrorKind::ConnectionAborted => return Ok(ReactorHandoff::Closed(self)),
                    _ => return Err(error),
                }
            }
            return Ok(ReactorHandoff::HandedOff(self, observer, job_credit, None));
        }
        let (attach, observer) =
            DirectAttach::new_with_ack(socket, progress, socket_credit, observe_live, true);
        flow.submit_tun_direct(attach);
        Ok(ReactorHandoff::HandedOff(self, observer, job_credit, lease))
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
    pub(super) runtime_generation: Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
    pub(super) refill: Option<(dial::TcpPoolRefill, Arc<Node>)>,
    pub(super) tun_lease: Option<DirectRelayLease>,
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
    async fn finish(self, _admission: Admission, _credit: MemoryReservation) {
        let mut retirement = self
            .flow
            .packet_stream()
            .expect("packet direct flow")
            .retirement();
        if let Err(panic) = std::panic::AssertUnwindSafe(self.complete(&retirement))
            .catch_unwind()
            .await
        {
            retirement.abort();
            let _ = retirement.wait().await;
            std::panic::resume_unwind(panic);
        }
        retirement.transfer();
    }

    async fn complete(mut self, retirement: &FlowRetirement) {
        #[cfg(target_os = "linux")]
        let captured_local = self.flow.local().cloned();
        #[cfg(target_os = "linux")]
        let local = captured_local.as_ref();
        let close = self.close.take();
        #[cfg(feature = "embedded")]
        let policy = self
            .flow
            .packet_stream()
            .and_then(|s| s.bare.as_ref())
            .and_then(|b| b.app.lock().0.as_ref().map(|app| app.decision.stop.clone()));
        #[cfg(not(feature = "embedded"))]
        let policy = None;
        let lease = self.tun_lease.take();
        let mut cancelled = std::pin::pin!(async {
            tokio::select! {
                ()=wait_for_close(close.as_ref())=>(),
                ()=wait_for_close(policy.as_ref())=>(),
                ()=async { if let Some(l)=&lease {l.wait_closed().await} else {std::future::pending().await} }=>(),
            }
        });
        let mut closing = false;
        let mut observed = DirectSnapshot::default();
        let completion = loop {
            let (update, outcome) = tokio::select! {
                biased;
                () = &mut cancelled, if !closing => {
                    closing = true;
                    #[cfg(target_os="linux")]
                    if let Some(local)=local { local.cancel_direct();continue; }
                    retirement.cancel_tun_direct();
                    continue;
                }
                result = poll_fn(|cx| self.observer.poll_update(cx)) => result,
            };
            self.observe(&observed, &update);
            observed = update;
            match outcome {
                Some(DirectOutcome::Finished(result)) => break RelayCompletion::Relayed(result),
                Some(DirectOutcome::Cancelled) => break RelayCompletion::Closed,
                Some(DirectOutcome::Fallback(socket)) if !update.attached => {
                    if closing {
                        #[cfg(target_os = "linux")]
                        self.stats.record_direct_attach_fallback(false);
                        break RelayCompletion::Closed;
                    }
                    #[cfg(target_os = "linux")]
                    if let Some(local) = local {
                        break match self.fallback(local, socket, close.as_ref()) {
                            Ok(copy) => copy.await,
                            Err(e) => RelayCompletion::LocalError(e),
                        };
                    }
                    break match self.tun_fallback(socket) {
                        Ok(copy) => {
                            tokio::select! { biased; ()=&mut cancelled=>RelayCompletion::Closed, result=copy=>result }
                        }
                        Err(e) => RelayCompletion::LocalError(e),
                    };
                }
                Some(DirectOutcome::Fallback(_)) => {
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
        if let Some((alive, node_id, ipver)) = &self.bare_health
            && self.observer.received_reply()
        {
            alive.apply_signal(honk_outbound::alive::HealthSignal::TrafficSuccess(
                *node_id,
                ProbeDomain::Tcp,
                *ipver,
            ));
        }
        if let Some(score) = self.meter.as_ref() {
            if observed.download == 0 && observed.last_download.is_some() {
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

    fn tun_fallback(
        &mut self,
        socket: std::net::TcpStream,
    ) -> io::Result<impl Future<Output = RelayCompletion> + Send + '_> {
        fn frame_bytes<'a, F: Future>(_: fn(&'a mut WorkerDirect, TcpStream) -> F) -> usize {
            size_of::<F>()
        }
        let stream = self.flow.packet_stream().expect("packet direct flow");
        let copy_bytes = if stream.bare.is_some() {
            crate::relay::COPY_BUFFER_BASE
        } else {
            crate::relay::COPY_BUFFER_MEMORY
        };
        let Some(metadata) = stream
            .try_reserve_memory(copy_bytes + frame_bytes(Self::copy_tun) + size_of::<TcpStream>())
        else {
            if !self.runtime_generation.is_shutdown() {
                stream.record_budget_abort();
            }
            return Err(io::ErrorKind::OutOfMemory.into());
        };
        let copy = Box::pin(self.copy_tun(TcpStream::from_std(socket)?));
        Ok(async move {
            let _metadata = metadata;
            copy.await
        })
    }

    async fn copy_tun(&mut self, socket: TcpStream) -> RelayCompletion {
        #[cfg(target_os = "linux")]
        self.stats.record_direct_attach_fallback(true);
        let progress = self.copy_progress();
        let (client, destination) = self.endpoints;
        let proxy = ProxyStream::new(Box::new(socket), destination, None);
        let relay = self.flow.relay_io(proxy, client, destination, progress);
        let relay = input::observe_relay(self.relay_observer.as_ref(), relay);
        RelayCompletion::Relayed(relay.await)
    }

    #[cfg(target_os = "linux")]
    fn fallback<'a>(
        &'a mut self,
        local: &LocalFlow,
        socket: std::net::TcpStream,
        close: Option<&'a Arc<CloseSignal>>,
    ) -> io::Result<impl Future<Output = RelayCompletion> + Send + 'a> {
        let direct_fallback = DirectFallback::new(&self.stats);
        let copy_credit = local
            .reserve(crate::control::netstack::remote::LOOKAHEAD_MEMORY)
            .ok_or(io::ErrorKind::OutOfMemory)?;
        #[cfg(test)]
        crate::control::packet_endpoint::worker_copy_tests::observe(&copy_credit);
        let socket = TcpStream::from_std(socket)?;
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
                direct_fallback: Some(direct_fallback),
            };
            let relay =
                flow.relay_worker_remote(Box::new(socket), endpoints, progress, close, remote);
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
        let credit = local
            .reserve(size_of_val(&copy) + size_of::<TcpStream>())
            .ok_or(io::ErrorKind::OutOfMemory)?;
        let copy = Box::pin(copy);
        Ok(async move {
            let _credit = credit;
            copy.await
        })
    }

    fn copy_progress(&self) -> relay::RelayProgress {
        let meter = self.meter.as_ref();
        let mut progress = self.observer.copy_progress();
        progress.first_response = self.observation.first_response(None);
        progress.on_transfer = super::accepted_transfer(meter);
        progress
    }

    fn observe(&self, previous: &DirectSnapshot, update: &DirectSnapshot) {
        let mut first_send = update.first_upload.filter(|_| previous.upload == 0);
        let mut first_reply = update.first_response.filter(|_| previous.download == 0);
        let mut events = [
            (first_send, 1, 0),
            (first_reply, 0, 1),
            (
                update.last_upload,
                update.upload - previous.upload - u64::from(first_send.is_some()),
                0,
            ),
            (
                update.last_download,
                0,
                update.download - previous.download - u64::from(first_reply.is_some()),
            ),
        ];
        events.sort_by_key(|e| e.0);
        for (at, up, down) in events {
            let Some(at) = at.filter(|_| up + down != 0) else {
                continue;
            };
            if down != 0 && first_reply.take().is_some() {
                self.observation.tcp_first_response();
            }
            if let Some(m) = &self.meter {
                m.transfer_at(up, down, at);
                if up != 0 && first_send.take().is_some() {
                    m.accepted_send();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::netstack::{CAPTURE_MEMORY, capture_realm};
    use crate::control::packet_endpoint::worker_copy_tests::{
        COPY_BYTES, CopyPressure, accept_local_syn,
    };
    use honk_netstack::MemoryBudget;
    use std::task::{Context, Waker};
    use std::time::{Duration, Instant};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[test]
    fn boxed_tun_fallback_does_not_embed_the_copy_future() {
        fn boxed_bytes<'a, F: Future>(
            _: fn(&'a mut WorkerDirect, std::net::TcpStream) -> io::Result<F>,
        ) -> usize {
            size_of::<F>()
        }
        fn inline_bytes<'a, F: Future>(_: fn(&'a mut WorkerDirect, TcpStream) -> F) -> usize {
            size_of::<F>()
        }
        let boxed = boxed_bytes(WorkerDirect::tun_fallback);
        let inline = inline_bytes(WorkerDirect::copy_tun);
        assert!(
            boxed <= 128 && boxed < inline,
            "TUN fallback {boxed} bytes vs inline copy {inline}"
        );
        println!("TUN_FALLBACK_FRAME boxed={boxed} inline={inline}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn worker_direct_fallback_copy_budget_boundary() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for headroom in [COPY_BYTES - 1, COPY_BYTES] {
                let budget = MemoryBudget::new(CAPTURE_MEMORY);
                let (realm, mut owners) = capture_realm(1280, 1, 2, 1, 1, &budget).unwrap();
                let scope = realm.owner(0).unwrap().clone();
                let owner = owners.pop().unwrap();
                let mut driver = owner.hand_off();
                driver.make_local(1).unwrap();
                scope.open_admission_if(|| true).unwrap();

                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let destination = listener.local_addr().unwrap();
                let flow = accept_local_syn(&mut driver, destination);
                let endpoints = (flow.peer_addr(), destination);
                let local = flow.local().unwrap().clone();
                let dialed = TcpStream::connect(destination).await.unwrap();
                let (mut peer, _) = listener.accept().await.unwrap();
                let progress = relay::RelayProgress {
                    upload: Arc::default(),
                    download: Arc::default(),
                    outbound: None,
                    first_response: None,
                    on_transfer: None,
                };
                let (attach, mut observer) = DirectAttach::new(
                    dialed.into_std().unwrap(),
                    &progress,
                    local.reserve_direct().unwrap(),
                    false,
                );
                attach.reject();
                let (snapshot, outcome) = poll_fn(|cx| observer.poll_update(cx)).await;
                assert!(!snapshot.attached);
                let Some(DirectOutcome::Fallback(socket)) = outcome else {
                    panic!("Direct refusal must return the original socket");
                };
                let mut job = WorkerDirect {
                    runtime_generation: Arc::new(honk_outbound::runtime::OutboundRuntimeRegistry::build(&[]).unwrap()),
                    refill: None,
                    tun_lease: None,
                    flow: TcpFlow::packet(flow, Arc::new(ConnectionTracker::new())),
                    observer,
                    close: None,
                    meter: None,
                    bare_health: None,
                    observation: ConnectionObservation::begin_in(
                        None,
                        crate::observe::vocab::Network::Tcp,
                        endpoints.0,
                        endpoints.1, None),
                    relay_observer: None,
                    stats: Arc::new(StatsManager::new()),
                    outbound: ("direct".into(), OutboundKind::Builtin),
                    endpoints,
                };

                // The original socket and observer are already live. The boxed fallback
                // future and Tokio socket get their separate grant after the copy grant.
                let baseline = budget.used();
                let (grant, metadata) = {
                    let pressure = CopyPressure::new(&budget, headroom);
                    let close = CloseSignal::new();
                    let fallback = job.fallback(&local, socket, Some(&close));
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
                scope.shutdown(true);
                driver.service_closing(&mut Context::from_waker(Waker::noop()), Instant::now());
                assert!(owner.reclaim().await);
                owner.run().await;
                drop((driver, scope, realm));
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
        use honk_config::node::{Group, GroupPolicy};
        use honk_outbound::group::{GroupManager, ScoreSelectionContext, SelectionNetwork};

        let unrecorded_meter = CoreFlowMeter::assemble(None, None);
        assert!(unrecorded_meter.is_none());

        let direct_attach_live = unrecorded_meter.is_some();
        assert!(!direct_attach_live);

        let budget = MemoryBudget::new(CAPTURE_MEMORY);
        let (realm, mut owners) = capture_realm(1280, 1, 2, 1, 1, &budget).unwrap();
        let scope = realm.owner(0).unwrap().clone();
        let owner = owners.pop().unwrap();
        let mut driver = owner.hand_off();
        driver.make_local(1).unwrap();
        scope.open_admission_if(|| true).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = listener.local_addr().unwrap();
        let flow = accept_local_syn(&mut driver, destination);
        let local = flow.local().unwrap().clone();
        let dialed = TcpStream::connect(destination).await.unwrap();
        let (_peer, _) = listener.accept().await.unwrap();
        let progress = relay::RelayProgress {
            upload: Arc::default(),
            download: Arc::default(),
            outbound: None,
            first_response: None,
            on_transfer: None,
        };
        assert!(!RemoteCounters::for_relay(&progress, unrecorded_meter.as_ref()).observe_live);
        let (attach, mut observer) = DirectAttach::new(
            dialed.into_std().unwrap(),
            &progress,
            local.reserve_direct().unwrap(),
            direct_attach_live,
        );
        let wakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        struct CountWaker(Arc<std::sync::atomic::AtomicUsize>);
        impl std::task::Wake for CountWaker {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let waker = Waker::from(Arc::new(CountWaker(Arc::clone(&wakes))));
        let mut cx = Context::from_waker(&waker);
        assert!(observer.poll_update(&mut cx).is_pending());
        assert_eq!(wakes.load(std::sync::atomic::Ordering::Relaxed), 0);
        attach.reject();
        drop((observer, local, flow));
        scope.shutdown(true);
        driver.service_closing(&mut Context::from_waker(Waker::noop()), Instant::now());
        assert!(owner.reclaim().await);
        owner.run().await;
        drop((driver, scope, realm));

        let node = honk_config::config::Config::builtin_direct_node();
        let group = Group {
            name: "score".into(),
            policy: GroupPolicy::Score,
            nodes: vec![node.id],
            ..Group::default()
        };
        let gm = GroupManager::new(&[group], std::slice::from_ref(&node));
        let ctx = ScoreSelectionContext::aggregate(
            SelectionNetwork::Tcp,
            ProbeDomain::Tcp,
            IpVersion::V4,
        );
        let reporter = crate::observe::meter::CoreFlowMeter::admit(
            &(gm.score_route_for_node(node.id, ctx)
                .expect("score feedback")),
        )
        .unwrap();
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
