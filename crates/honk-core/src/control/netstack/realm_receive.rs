use super::*;

impl PacketScope {
    pub(in crate::control) fn after_receive(&self) {
        self.0.with(|_| ());
    }

    pub(crate) fn reassemble_for_dispatch(
        &self,
        packet: &[u8],
        ingress_at: Instant,
        service_at: Instant,
    ) -> Result<Option<honk_netstack::OwnedPacket>, DropReason> {
        if self.worker() != 0 {
            return Err(DropReason::NotForUs);
        }
        self.0
            .with(|inner| {
                if inner.custody.aborted
                    || inner
                        .custody
                        .capture_admission
                        .as_ref()
                        .is_some_and(|admission| {
                            !admission.load(std::sync::atomic::Ordering::Acquire)
                        })
                {
                    return Err(DropReason::Stale);
                }
                inner
                    .stack
                    .as_mut()
                    .ok_or(DropReason::Stale)?
                    .reassemble_for_dispatch(ingress_at, service_at, packet)
                    .map(|report| report.packet)
                    .map_err(|error| error.reason)
            })
            .unwrap_or(Err(DropReason::Stale))
    }
}

impl Inner {
    #[cfg(any(test, all(target_os = "linux", feature = "packet-ebpf")))]
    pub(super) fn bind_host_process(
        &mut self,
        rx: Rx,
        report: honk_netstack::ReceiveReport,
        lookup: impl FnOnce(&Self, honk_netstack::ValidatedSource) -> io::Result<ProcessMeta>,
    ) -> (Rx, super::super::packet_endpoint::PacketReceive) {
        if let honk_netstack::ReceiveOutcome::TcpNew(id) = report.outcome {
            let source = report
                .source
                .expect("new TCP admission has a validated tuple");
            match lookup(self, source) {
                Ok(process) => self.register_tcp_new(&report, &mut None, Some(process)),
                Err(error) => {
                    self.protocol
                        .stack
                        .as_mut()
                        .expect("new TCP flow")
                        .tcp_refuse(id, honk_netstack::Refuse::Drop);
                    tracing::debug!(%error, "gateway Host TCP admission refused");
                    return (Rx::Dropped(DropReason::Stale), Default::default());
                }
            }
        }
        (rx, self.receive_result(report))
    }

    pub(super) fn register_tcp_new(
        &mut self,
        report: &honk_netstack::ReceiveReport,
        admission: &mut Option<super::super::packet_endpoint::EndpointAdmission>,
        process: Option<ProcessMeta>,
    ) {
        let honk_netstack::ReceiveOutcome::TcpNew(id) = report.outcome else {
            return;
        };
        let vacant = self.slots.iter().position(Option::is_none);
        self.bind_new_flow(id, report, Some(admission), vacant, process);
    }

    pub(super) fn receive_checked(
        &mut self,
        packet: &[u8],
        meta: RxMeta,
        ingress_at: Instant,
        service_at: Instant,
        routing: Option<&mut Option<super::super::packet_endpoint::EndpointAdmission>>,
        mut on_source: impl FnMut(honk_netstack::ValidatedSource) -> bool,
    ) -> (Rx, honk_netstack::ReceiveReport) {
        if self.custody.aborted
            || self
                .custody
                .capture_admission
                .as_ref()
                .is_some_and(|admission| !admission.load(std::sync::atomic::Ordering::Acquire))
        {
            return (Rx::Dropped(DropReason::Stale), Default::default());
        }
        if self.custody.resources.is_none() {
            let Some(stack) = &mut self.protocol.stack else {
                return (Rx::Dropped(DropReason::Stale), Default::default());
            };
            let (rx, report) = stack.receive_reported(
                packet,
                ReceiveOptions::new(ingress_at, meta),
                |source, _| on_source(source),
            );
            // Reassembly capacity failures have no verified TCP header. A verified
            // TCP capacity drop on an open stack can only come from passive_open.
            if let Some(stats) = &self.bare_stats
                && matches!(rx, Rx::Dropped(DropReason::Capacity | DropReason::HalfOpen))
                && report.source.is_some_and(|s| s.tcp_flags.is_some())
                && stack.accepting()
            {
                stats.record_pre_accept_drop();
            }
            if (routing.is_some() || self.bare_stats.is_some() || self.local_owner)
                && let honk_netstack::ReceiveOutcome::TcpNew(id) = report.outcome
            {
                let vacant = self.protocol.slots.iter().position(Option::is_none);
                self.bind_new_flow(id, &report, routing, vacant, None);
                if self.bare_stats.is_some()
                    && let Some(index) = vacant
                {
                    self.protocol.slots[index].as_mut().unwrap().syn = Some(BareSyn::Pending(
                        ingress_at,
                        honk_outbound::util::current_network_epoch(),
                    ));
                }
            }
            return (rx, report);
        }
        self.advance(service_at);
        let resources = self
            .custody
            .resources
            .as_ref()
            .expect("accounted realm resources");
        let track = resources.tracks_tcp();
        let tuple = std::cell::Cell::new(None);
        let mut claim = None;
        let mut grant = None;
        let mut vacant_flow = None;
        let Some(stack) = &mut self.protocol.stack else {
            return (Rx::Dropped(DropReason::Stale), Default::default());
        };
        let (rx, report) = {
            let _unwind = AdmissionUnwind(self.custody.capture_admission.as_deref());
            stack.receive_reported(
                packet,
                ReceiveOptions::new(ingress_at, meta).with_realm(service_at, &mut |address| {
                    let Some(index) = self.protocol.half_open.iter().position(Option::is_none)
                    else {
                        return false;
                    };
                    if track || routing.is_some() || self.local_owner {
                        vacant_flow = self.protocol.slots.iter().position(Option::is_none);
                        if (track || self.local_owner) && vacant_flow.is_none() {
                            return false;
                        }
                    }
                    let Some(hold) = resources.reserve(address) else {
                        return false;
                    };
                    if track {
                        let (src, dst) = tuple.get().expect("checked SYN before passive admission");
                        let Ok(reserved) = resources.reserve_tcp(self.custody.worker, src, dst)
                        else {
                            return false;
                        };
                        claim = reserved;
                    }
                    grant = Some((index, hold));
                    true
                }),
                |source, _| {
                    if track
                        && source
                            .tcp_flags
                            .is_some_and(|flags| flags & honk_netstack::wire::tcp::SYN != 0)
                    {
                        tuple.set(Some((source.src, source.dst)));
                    }
                    on_source(source)
                },
            )
        };
        if let honk_netstack::ReceiveOutcome::TcpNew(id) = report.outcome {
            let (index, hold) = grant.expect("realm passive open has half-open credit");
            self.protocol.half_open[index] = Some((id, hold));
            if let Some(claim) = claim {
                claim.publish(id);
            }
            if track || routing.is_some() || self.local_owner {
                self.bind_new_flow(id, &report, routing, vacant_flow, None);
            }
        }
        (rx, report)
    }

    fn bind_new_flow(
        &mut self,
        id: FlowId,
        report: &honk_netstack::ReceiveReport,
        routing: Option<&mut Option<super::super::packet_endpoint::EndpointAdmission>>,
        vacant: Option<usize>,
        process: Option<ProcessMeta>,
    ) {
        let source = report
            .source
            .expect("new TCP admission has a validated tuple");
        let Some(index) = vacant else {
            if let Some(stats) = &self.bare_stats {
                stats.record_pre_accept_drop();
            }
            self.stack
                .as_mut()
                .expect("live scope stack")
                .tcp_refuse(id, honk_netstack::Refuse::Drop);
            return;
        };
        self.slots[index] = Some(FlowSlot {
            routing: routing.and_then(Option::take),
            source: report.source_context,
            process,
            ..FlowSlot::new(id, source.src, source.dst)
        });
        self.slot_index.insert(id, index);
        #[cfg(packet_datapath)]
        if self.local_owner {
            self.protocol.local_pending.push(id);
            #[cfg(target_os = "linux")]
            self.pin_local_tcp(source.src.ip());
            if let Some(tcp) = &self.custody.local_tcp {
                *tcp.lock().entry((source.src, source.dst)).or_default() += 1;
            }
        }
        self.pending_routing += 1;
    }

    pub(super) fn drain_half_open(&mut self) {
        while let Some(id) = self
            .protocol
            .stack
            .as_mut()
            .and_then(Stack::poll_half_open_released)
        {
            if let Some(entry) = self
                .protocol
                .half_open
                .iter_mut()
                .find(|entry| entry.as_ref().is_some_and(|(held, _)| *held == id))
            {
                entry.take();
            }
        }
    }

    pub(super) fn transmit_accounted(
        stack: &mut Stack,
        resources: &Option<Arc<RealmResources>>,
        now: Instant,
        class: TxClass,
        output: &mut [u8],
        caps: TxCaps,
    ) -> Result<Option<(Transmit, Option<honk_netstack::FragmentInfo>)>, io::ErrorKind> {
        use honk_netstack::AccountedTransmit;
        let Some(resources) = resources else {
            return Ok(match class {
                TxClass::Control => stack.poll_control_transmit(now, output),
                TxClass::Bulk => stack.poll_transmit_with(now, output, caps),
            }
            .map(|tx| (tx, None)));
        };
        // Accounted pulls emit independent packets; TUN super-packets use its iov writer.
        let caps = if caps.tso4 || caps.tso6 {
            TxCaps::NONE
        } else {
            caps
        };
        let control = class == TxClass::Control;
        let mut short = false;
        for _ in 0..3 {
            match stack.poll_transmit_accounted(now, output, caps, control, None) {
                AccountedTransmit::Packet(tx) => {
                    return Ok(Some((tx, stack.take_fragment_output())));
                }
                AccountedTransmit::Idle => break,
                AccountedTransmit::BufferTooSmall => {
                    short = true;
                    break;
                }
                AccountedTransmit::NeedsIcmp => {
                    let mut state = resources.icmp.lock();
                    let service_at = Instant::now().max(state.1);
                    state.1 = service_at;
                    match stack.poll_transmit_accounted(
                        service_at,
                        output,
                        caps,
                        control,
                        Some(&mut state.0),
                    ) {
                        AccountedTransmit::Packet(tx) => {
                            return Ok(Some((tx, stack.take_fragment_output())));
                        }
                        AccountedTransmit::BufferTooSmall => short = true,
                        AccountedTransmit::Idle => {}
                        AccountedTransmit::NeedsIcmp => unreachable!("ICMP limiter supplied"),
                    }
                }
            }
        }
        if short {
            Err(io::ErrorKind::InvalidInput)
        } else {
            Ok(None)
        }
    }
}

impl PacketOwner {
    pub(crate) fn owns(&self, scope: &PacketScope) -> bool {
        self.scope.same_owner(scope)
    }
    pub(crate) fn packet_scope(&self) -> &PacketScope {
        &self.scope
    }
}

pub(super) struct AdmissionUnwind<'a>(pub(super) Option<&'a std::sync::atomic::AtomicBool>);
impl Drop for AdmissionUnwind<'_> {
    fn drop(&mut self) {
        if std::thread::panicking()
            && let Some(admission) = self.0
        {
            admission.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
}
