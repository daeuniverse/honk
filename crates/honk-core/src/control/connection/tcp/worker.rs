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
use honk_netstack::MemoryReservation;
use honk_outbound::ProxyStream;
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

impl TcpFlow {
    pub(super) fn try_handoff_reactor(
        self,
        socket: ProxyStream,
        selected: bool,
        progress: &relay::RelayProgress,
        observe_live: bool,
        close: Option<&Arc<CloseSignal>>,
        refused: impl FnOnce(),
    ) -> io::Result<ReactorHandoff> {
        if !selected || !socket.is_unowned_tcp() {
            return Ok(ReactorHandoff::Relay(self, socket));
        }
        let flow = self.packet_stream().expect("reactor-owned packet ingress");
        let fallback = |flow: TcpFlow, socket| {
            refused();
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
        let socket = match socket.into_tcp_stream() {
            Ok(socket) => socket.into_std()?,
            Err(socket) => return fallback(self, socket),
        };
        let local = flow.local().expect("worker packet flow");
        let (attach, observer) = DirectAttach::new(socket, progress, socket_credit, observe_live);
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
        let mut observed = DirectSnapshot::default();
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
            self.observe(&observed, &update);
            observed = update;
            match outcome {
                Some(DirectOutcome::TunEof(stats)) => {
                    tun_eof = true;
                    break RelayCompletion::Relayed(Ok(stats));
                }
                Some(DirectOutcome::Finished(result)) => break RelayCompletion::Relayed(result),
                Some(DirectOutcome::Cancelled) => break RelayCompletion::Closed,
                Some(DirectOutcome::Fallback(socket)) if !update.attached => {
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
        socket: std::net::TcpStream,
        close: Option<&'a Arc<CloseSignal>>,
    ) -> io::Result<impl Future<Output = RelayCompletion> + Send + 'a> {
        #[cfg(target_os = "linux")]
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
                #[cfg(target_os = "linux")]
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

    fn direct_job(flow: FlowIo, observer: DirectObserver) -> WorkerDirect {
        let endpoints = (flow.peer_addr(), flow.local_addr());
        WorkerDirect {
            stock_direct: true,
            runtime_generation: Arc::new(
                honk_outbound::runtime::OutboundRuntimeRegistry::build(&[]).unwrap(),
            ),
            refill: None,
            flow: TcpFlow::packet(flow, Arc::new(ConnectionTracker::new())),
            observer,
            close: None,
            meter: None,
            bare_health: None,
            observation: ConnectionObservation::begin_in(
                None,
                crate::observe::vocab::Network::Tcp,
                endpoints.0,
                endpoints.1,
                None,
            ),
            relay_observer: None,
            stats: Arc::new(StatsManager::new()),
            outbound: ("direct".into(), OutboundKind::Builtin),
            endpoints,
        }
    }

    fn score_meter() -> crate::observe::meter::CoreFlowMeter {
        use honk_config::node::{Group, GroupPolicy};
        use honk_outbound::group::{GroupManager, ScoreSelectionContext, SelectionNetwork};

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
        crate::observe::meter::CoreFlowMeter::admit(
            &(gm.score_route_for_node(node.id, ctx)
                .expect("score feedback")),
        )
        .unwrap()
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tracker_claim_between_close_poll_and_tun_eof_keeps_permit() {
        use crate::control::direct_io::tcp::tests::{
            attach_with_live_observation, attachment_fd, wait_for_fd,
        };
        use crate::control::netstack::{PacketDriver, capture_tun_realm};
        use honk_netstack::{CongestionControl, RxMeta, Stack, TxCaps};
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
        let (realm, mut owners) =
            capture_tun_realm(1500, 1, TxCaps::NONE, CongestionControl::Cubic, &budget).unwrap();
        let owner = owners.pop().unwrap();
        let mut driver = owner.hand_off();
        drop(driver.make_local_tun(1).unwrap());
        let poll = honk_io::epoll::Poller::new(&budget, 1).unwrap();
        driver.bind_worker_epoll(poll.fd.clone(), 0, None).unwrap();
        let scope = driver.owner_scope().clone();
        scope.open_admission_if(|| true).unwrap();
        let mut config = honk_netstack::Config::new([61; 32]);
        config.local_v4 = Some([192, 0, 2, 1].into());
        let now = Instant::now();
        let mut client = Stack::new(config, now);
        let id = client
            .tcp_connect(now, "203.0.113.9:443".parse().unwrap())
            .unwrap();
        let mut packet = [0; 128];
        let mut cx = Context::from_waker(Waker::noop());
        let mut send = |client: &mut Stack, driver: &mut PacketDriver| {
            let n = client.poll_transmit(now, &mut packet).unwrap();
            driver
                .receive_tun_local(&packet[..n], RxMeta::VERIFY, now, now)
                .unwrap();
        };
        send(&mut client, &mut driver);
        let (_, flow) = driver.poll_accept_local().unwrap().unwrap();
        driver.service(&mut cx, now);
        let syn_ack = driver.take_output(&mut cx).unwrap();
        client.receive(now, syn_ack.packet());
        syn_ack.release();
        send(&mut client, &mut driver);
        driver.service(&mut cx, now);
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
        job.flow
            .hold_packet_completion(
                &mut Some(CloseCompletion(close.clone())),
                &mut None,
                None,
                None,
            )
            .unwrap();
        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        let plane = crate::control::tests::support::control_plane(Default::default());
        let admission = Admission::new(permits.clone().try_acquire_owned().unwrap(), &plane);
        let counts = || {
            (
                permits.available_permits(),
                plane.stats.tcp_snapshot().active_flows,
            )
        };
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

    #[tokio::test]
    async fn worker_fallback_close_publishes_last_accepted_reply() {
        use crate::control::netstack::PhysicalPacket;
        use honk_netstack::wire::{self, tcp};
        use std::sync::atomic::Ordering::Relaxed;
        use tokio::io::AsyncWriteExt;

        tokio::time::timeout(Duration::from_secs(3), async {
            let budget = MemoryBudget::new(CAPTURE_MEMORY);
            let (realm, mut owners) = capture_realm(1280, 1, 2, 1, 1, &budget).unwrap();
            let scope = realm.owner(0).unwrap().clone();
            let owner = owners.pop().unwrap();
            let mut driver = owner.hand_off();
            driver.make_local(1).unwrap();
            scope.open_admission_if(|| true).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dst = listener.local_addr().unwrap();
            let flow = accept_local_syn(&mut driver, dst);
            let client = flow.peer_addr();
            let mut cx = Context::from_waker(Waker::noop());
            driver.service(&mut cx, Instant::now());
            let syn_ack = driver.take_output(&mut cx).unwrap();
            let packet = syn_ack.packet();
            let ip = wire::parse_ip(packet).unwrap();
            let (syn, _) = tcp::parse(&packet[ip.payload]).unwrap();
            syn_ack.release();
            let mut packet = [0; 128];
            let n = tcp::emit_packet(
                &mut packet,
                client.ip(),
                dst.ip(),
                &tcp::Header {
                    src_port: client.port(),
                    dst_port: dst.port(),
                    seq: 101,
                    ack: syn.seq.wrapping_add(1),
                    flags: tcp::ACK,
                    window: 4096,
                    urgent: 0,
                    options: Default::default(),
                },
                [b"q", &[]],
            )
            .unwrap();
            let now = Instant::now();
            driver
                .receive_realm_timed(
                    &PhysicalPacket::parse(&packet[..n]),
                    now,
                    now,
                    &mut None,
                    false,
                    |_, _| Some(crate::xdp::routing_input::test_peer(1, 0, [2; 6], 7)),
                )
                .unwrap();
            driver.service(&mut cx, now);
            assert!(flow.local().unwrap().is_established());
            let dialed = TcpStream::connect(dst).await.unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let progress = relay::RelayProgress {
                upload: Arc::default(),
                download: Arc::default(),
                outbound: None,
                first_response: None,
                on_transfer: None,
            };
            let (attach, observer) = DirectAttach::new(
                dialed.into_std().unwrap(),
                &progress,
                flow.local().unwrap().reserve_direct().unwrap(),
                true,
            );
            attach.reject();
            let meter = score_meter();
            meter.setup_succeeded();
            let close = CloseSignal::new();
            let mut job = direct_job(flow, observer);
            job.close = Some(close.clone());
            job.meter = Some(meter.clone());
            job.flow
                .hold_packet_completion(
                    &mut Some(CloseCompletion(close.clone())),
                    &mut None,
                    None,
                    None,
                )
                .unwrap();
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
            scope.shutdown(true);
            driver.service_closing(&mut cx, Instant::now());
            assert!(owner.reclaim().await);
            owner.run().await;
            drop((driver, scope, realm));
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
                let mut job = direct_job(flow, observer);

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
