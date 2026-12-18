use super::epoll::WorkerEpoll;
use super::*;
use crate::control::direct_io::epoll::TOKEN_DIRECT_BIT;
use honk_xsk::TxBatchWake;
use std::task::Waker;

impl Shared {
    pub(super) fn dispatch_owner<'a>(
        &self,
        realm: &'a PacketRealm,
        local: usize,
        view: PacketView<'_>,
        ip: &Result<wire::IpPacket, wire::ParseError>,
    ) -> io::Result<(&'a PacketScope, Option<TcpClaim>)> {
        let Ok(ip) = ip else {
            return Ok((&realm.owners()[0], None));
        };
        if realm.owners().len() == 1 {
            return Ok((&realm.owners()[0], None));
        }
        realm
            .dispatch_parsed_owner(local, view, ip)
            .inspect_err(|error| {
                if error.kind() == io::ErrorKind::OutOfMemory
                    && let Some(diag) = self.diagnostics.get()
                {
                    diag.record_dispatch_drop();
                }
            })
    }
}

#[derive(Default)]
struct TurnWake(bool);

impl TurnWake {
    fn finish_rx(
        &mut self,
        (received, kick, deferred): (anyhow::Result<usize>, io::Result<()>, bool),
        drops_before: u64,
        drops_after: u64,
    ) -> anyhow::Result<bool> {
        self.0 |= deferred;
        // A drop-only batch consumed work. A queued but incomplete chain did not.
        Ok(finish_transmit(received, kick)? != 0 || drops_after > drops_before)
    }

    fn output(&mut self) -> TxBatchWake {
        if std::mem::take(&mut self.0) {
            TxBatchWake::Settle
        } else {
            TxBatchWake::Immediate
        }
    }

    fn finish<T>(
        self,
        work: anyhow::Result<T>,
        settle: impl FnOnce() -> io::Result<()>,
    ) -> anyhow::Result<T> {
        if self.0 {
            finish_transmit(work, settle())
        } else {
            work
        }
    }
}

impl WorkerRuntime {
    pub(super) fn run(
        &mut self,
        startup: oneshot::Receiver<StartupGrant>,
        relay_runtime: &mut Option<tokio::runtime::Runtime>,
    ) -> anyhow::Result<()> {
        let watches: usize = self.devices.iter().map(|device| device.queues.len()).sum();
        #[cfg(test)]
        let watches = watches + 1;
        let epoll = WorkerEpoll::new(&self.polling_budget, watches)?;
        #[cfg(test)]
        self.shared
            .test_control(self.owner_id)
            .register_fair(&epoll)?;
        let wake = Waker::from(Arc::clone(&epoll.wake));
        let mut cx = Context::from_waker(&wake);
        for device in &mut self.devices {
            for queue in &mut device.queues {
                if self.shared.is_closing() {
                    break;
                }
                epoll.add_fd(
                    queue.io.as_raw_fd(),
                    READ_EDGE,
                    epoll::TOKEN_XSK_BASE | ((device.index as u64) << 32) | u64::from(queue.id),
                )?;
                let port = &mut queue.io;
                if !self.shared.is_closing() {
                    port.refill()?;
                }
                if !self.shared.is_closing() {
                    port.kick()?;
                }
            }
        }
        self.drive(&epoll, &mut cx, startup, relay_runtime)?;
        futures::executor::block_on(self.shared.join_relay(self.owner_id));
        if self.shared.lifecycle.lock().owners[self.owner_id].rollback {
            Ok(())
        } else {
            self.close_sockets()
        }
    }

    pub(super) fn drain_startup_mailbox(&mut self) {
        self.receiver.close();
        futures::executor::block_on(async {
            while let Some(envelope) = self.receiver.recv().await {
                self.shared.dequeued(self.owner_id, &envelope, true);
            }
        });
    }

    fn drive(
        &mut self,
        epoll: &WorkerEpoll,
        cx: &mut Context<'_>,
        startup: oneshot::Receiver<StartupGrant>,
        relay_runtime: &mut Option<tokio::runtime::Runtime>,
    ) -> anyhow::Result<()> {
        let mut binding = std::pin::pin!(async {
            startup
                .await
                .context("XDP worker startup grant cancelled")?
                .bind(epoll)
                .await
        });
        let mut setup = Some(binding.as_mut());
        self.shared.lifecycle.lock().owners[self.owner_id].queues_registered = true;
        self.shared.wake_coordinator();
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; BATCH];
        let mut ready = 0;
        let mut turns = TurnBudget::native();
        loop {
            #[cfg(test)]
            if self.shared.slots[self.owner_id]
                .close_before_drain
                .swap(false, Ordering::AcqRel)
            {
                self.shared.begin_close();
            }
            // XSK events only wake this pass since it already examines every queue.
            for event in &events[..ready] {
                let token = event.u64;
                #[cfg(test)]
                if token == polling::testing::FAIR_TOKEN {
                    self.shared.test_control(self.owner_id).fair_ready()?;
                    continue;
                }
                if token & TOKEN_DIRECT_BIT != 0 {
                    let index = ((token >> 56) & 0x7f) as usize;
                    if let Some(realm) = self.realms.get_mut(index) {
                        realm.driver.direct_socket_ready(token, event.events);
                    }
                }
            }
            if epoll.wake.is_pending() {
                epoll.wake.drain()?;
            }
            // AtomicWaker::wake takes the registration. Rearm after clearing old wakes,
            // before observing close, quiesce or stop, including when already closing.
            self.shared.slots[self.owner_id].wake.register(cx.waker());
            #[cfg(test)]
            self.shared
                .test_control(self.owner_id)
                .service(|| self.test_snapshot());
            if let Some(permission) = &mut setup
                && let Poll::Ready(permission) = permission.as_mut().poll(cx)
            {
                setup = None;
                self.realms = permission?;
                let now = Instant::now();
                for realm in &mut self.realms {
                    realm.driver.poll_local_io_sync(cx, now)?;
                }
                if !self.shared.is_closing() {
                    *relay_runtime = self.shared.start_relay(self.owner_id)?;
                    self.sample_queues();
                    self.shared.ready(self.owner_id);
                }
            }

            let closing = self.shared.is_closing();
            turns.charge();
            let (progress, outstanding, drain_until) = if closing {
                let (stop, drain_until, rollback) = {
                    let lifecycle = self.shared.lifecycle.lock();
                    let state = &lifecycle.owners[self.owner_id];
                    (state.stop, state.drain.deadline(), state.rollback)
                };
                if rollback {
                    // No admission was published. The coordinator takes the Ports back
                    // and drains their real completions under its common detach deadline.
                    #[cfg(test)]
                    self.shared.test_control(self.owner_id).fail_pending();
                    self.drain_startup_mailbox();
                    return Ok(());
                }
                let draining = drain_until.is_some_and(|deadline| Instant::now() < deadline);
                let (progress, outstanding, mailbox_closed) = self.poll_closing(cx, draining)?;
                if stop && !outstanding && mailbox_closed {
                    return Ok(());
                }
                (progress, outstanding, drain_until)
            } else if setup.is_some() {
                (false, false, None)
            } else {
                (self.poll_service(cx, &mut turns)?, false, None)
            };
            if progress || epoll.wake.is_pending() {
                ready = turns.poll_events(epoll, &self.realms, &mut events)?;
                if turns.exhausted() {
                    turns = TurnBudget::native();
                }
                continue;
            }

            turns = TurnBudget::native();
            let now = Instant::now();
            let retry = if closing {
                outstanding
            } else {
                self.needs_service_retry()
            };
            let deadline = self.next_deadline(
                now,
                retry,
                drain_until.filter(|&deadline| outstanding && now < deadline),
            );
            #[cfg(test)]
            {
                let control = self.shared.test_control(self.owner_id);
                let wait = polling::testing::PendingWait {
                    driver_deadline: self
                        .realms
                        .iter()
                        .filter_map(|realm| realm.driver.protocol_deadline())
                        .min(),
                    armed_deadline: deadline.map(|(at, _)| tokio::time::Instant::from_std(at)),
                    idle_ports: !retry && !self.needs_service_retry(),
                    pending_outputs: self
                        .realms
                        .iter()
                        .any(|realm| realm.pending.iter().any(Option::is_some)),
                };
                control.note_pending(wait);
                control.note_driver_timer_wait(
                    wait.driver_deadline,
                    wait.armed_deadline,
                    !closing && wait.idle_ports,
                    wait.pending_outputs,
                );
            }
            let result = epoll.wait(deadline, now, &mut events, &mut self.edges.epoll);
            #[cfg(test)]
            self.shared.test_control(self.owner_id).clear_pending();
            ready = result?;
        }
    }

    fn poll_closing(
        &mut self,
        cx: &mut Context<'_>,
        draining: bool,
    ) -> anyhow::Result<(bool, bool, bool)> {
        let entering = !self.closing;
        if entering {
            self.closing = true;
            self.receiver.close();
            self.polling.leave("closing");
            for queue in self
                .devices
                .iter_mut()
                .flat_map(|device| &mut device.queues)
            {
                queue.io.close();
            }
        }

        let mut progress = false;
        let mut outstanding = false;
        for device in &mut self.devices {
            for queue in &mut device.queues {
                let port = &mut queue.io;
                let completed = port.complete(|done| release_completed_on(&mut self.realms, done));
                let (made_progress, pending) = drain_queue_tx(
                    self.owner_id,
                    &device.info.name,
                    device.info.ifindex,
                    queue.id,
                    completed,
                    port.tx_descriptor_counts(),
                    || {
                        if draining {
                            port.kick_outstanding_tx()?;
                        }
                        Ok(())
                    },
                )?;
                progress |= made_progress;
                outstanding |= pending;
            }
        }
        #[cfg(test)]
        if draining
            && self
                .polling
                .test_control()
                .armed(polling::testing::Point::BeforeQuiesce)
        {
            self.polling
                .test_control()
                .arrive(polling::testing::Point::BeforeQuiesce, self.test_snapshot());
        }
        if draining && !outstanding {
            self.shared.acknowledge_quiescence(self.owner_id);
        }

        let mut mailbox_closed = false;
        for _ in 0..BATCH {
            match self.receiver.poll_recv(cx) {
                Poll::Ready(Some(envelope)) => {
                    self.shared.dequeued(self.owner_id, &envelope, true);
                    progress = true;
                }
                Poll::Ready(None) => {
                    mailbox_closed = true;
                    break;
                }
                Poll::Pending => break,
            }
        }
        let now = Instant::now();
        for realm in &mut self.realms {
            if entering {
                realm.pending = [None, None];
            }
            realm.driver.begin_local_turn(cx, now);
            progress |= realm.driver.poll_local_io_sync(cx, now)?;
            progress |= realm.driver.service_closing(cx, now);
        }
        Ok((progress, outstanding, mailbox_closed))
    }

    fn close_sockets(&mut self) -> anyhow::Result<()> {
        for device in &self.devices {
            for queue in &device.queues {
                ensure!(
                    queue.io.drain_state().ready_for_backend_teardown(),
                    "XDP worker {} device {} queue {} ownership is not terminal",
                    self.owner_id,
                    device.info.name,
                    queue.id
                );
            }
        }
        self.sample_queues();
        #[cfg(test)]
        self.shared
            .test_control(self.owner_id)
            .finish(Ok(self.test_snapshot()));
        for queue in self
            .devices
            .iter_mut()
            .flat_map(|device| device.queues.drain(..))
        {
            let mut port = queue.io;
            port.close_socket();
        }
        Ok(())
    }

    pub(super) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        interval: Option<&BusyInterval>,
    ) -> anyhow::Result<bool> {
        let now = Instant::now();
        for realm in &mut self.realms {
            realm.driver.begin_local_turn(cx, now);
            if realm.generated.is_some() {
                realm.driver.begin_turn(now);
            }
        }
        for device in &mut self.devices {
            for queue in &mut device.queues {
                queue.io.begin_turn();
            }
        }
        let mut wake = TurnWake::default();
        let work = self.poll_turn(cx, interval, now, &mut wake);
        let result = wake.finish(work, || self.devices[0].queues[0].io.settle_deferred_tx());
        for realm in &mut self.realms {
            if realm.driver.local_turn_open() || realm.generated.is_some() {
                if result.is_err() {
                    realm.driver.interrupt_turn(cx);
                } else {
                    realm.driver.finish_turn(cx, now);
                }
            }
        }
        result
    }

    fn poll_turn(
        &mut self,
        cx: &mut Context<'_>,
        interval: Option<&BusyInterval>,
        now: Instant,
        wake: &mut TurnWake,
    ) -> anyhow::Result<bool> {
        let mut progress = false;
        self.round_cut_short = false;
        let deadline = interval.and_then(|_| {
            self.next_deadline(now, self.needs_service_retry(), None)
                .map(|v| v.0)
        });
        let mut checked = None;
        for _ in 0..BATCH {
            if self.shared.is_closing() {
                return Ok(progress);
            }
            if polling_segment_stop(&self.polling, interval, &self.shutdown, deadline).is_some() {
                self.round_cut_short = true;
                break;
            }
            let envelope = match self.receiver.poll_recv(cx) {
                Poll::Ready(Some(envelope)) => envelope,
                _ => break,
            };
            self.shared.dequeued(self.owner_id, &envelope, false);
            let packet = PhysicalPacket::parse(envelope.ip());
            let ip = packet.ip().clone();
            let ingress = &mut self.edges.ingress;
            ingress.mailbox_received.record(&ip);
            let local = self
                .realms
                .iter_mut()
                .find(|r| r.realm_id == envelope.path.realm && r.driver.is_local())
                .map(|r| &mut r.driver);
            let result = if self.owner_id == 0 && matches!(envelope.payload, Payload::Fragment) {
                self.shared
                    .dispatch_envelope(&self.endpoints, envelope, local)
            } else {
                envelope.receive_endpoint(
                    &self.shared,
                    &self.endpoints,
                    &packet,
                    now,
                    local,
                    &mut checked,
                )
            };
            match result {
                Ok(report) if report.qualified_rx => {
                    qualify_packet(&mut self.qualified_rx, &mut self.qualification_unavailable);
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    ingress.mailbox_would_block.record(&ip)
                }
                Err(error) if error.kind() == io::ErrorKind::OutOfMemory => {
                    ingress.mailbox_out_of_memory.record(&ip)
                }
                Err(error) => return Err(error.into()),
            }
            progress = true;
        }
        let coalesce = interval.is_none()
            && self.polling.config.mode == honk_config::datapath::PollMode::Event
            && matches!((&self.devices[..], &self.realms[..]), ([d],[r]) if d.queues.len()==1 && r.device==d.index && r.members.as_slice()==[d.index]);
        let start_device = self.rx_device.min(self.devices.len().saturating_sub(1));
        'receive: for offset in 0..self.devices.len() {
            let device_index = (start_device + offset) % self.devices.len();
            let device_count = self.devices.len();
            let device = &mut self.devices[device_index];
            let start_queue = if offset == 0 {
                self.rx_queue.min(device.queues.len().saturating_sub(1))
            } else {
                0
            };
            for offset in 0..device.queues.len() {
                if self.shared.is_closing() {
                    return Ok(progress);
                }
                let queue_index = (start_queue + offset) % device.queues.len();
                if polling_segment_stop(&self.polling, interval, &self.shutdown, deadline).is_some()
                {
                    self.rx_queue = queue_index;
                    self.rx_device = device_index;
                    self.round_cut_short = true;
                    break 'receive;
                }
                self.rx_queue = (queue_index + 1) % device.queues.len();
                self.rx_device = if self.rx_queue == 0 {
                    (device_index + 1) % device_count
                } else {
                    device_index
                };
                let queue = &mut device.queues[queue_index];
                let port = &mut queue.io;
                progress |= port
                    .complete(|done| release_completed_on(&mut self.realms, done))
                    .map_err(|e| {
                        queue_error(
                            "CQ",
                            self.owner_id,
                            &device.info.name,
                            device.info.ifindex,
                            queue.id,
                            e,
                            None,
                        )
                    })?
                    != 0;
                if self.shared.admission.load(Ordering::Acquire) && !self.shared.is_closing() {
                    let boundary = if coalesce {
                        TxBatchWake::DeferUnchanged
                    } else {
                        TxBatchWake::Immediate
                    };
                    let drops_before = port.rx_oversize_drops();
                    let batch = port.receive_tx_batch(boundary, |port| {
                        PhysicalRx {
                            shared: &self.shared,
                            endpoints: &self.endpoints,
                            realms: &mut self.realms,
                            staging: &mut self.staging,
                            pressure: &mut self.pressure.counters,
                            edges: &mut self.edges.ingress,
                            qualified: &mut self.qualified_rx,
                            unavailable: &mut self.qualification_unavailable,
                        }
                        .receive(
                            port,
                            (self.owner_id, device.index),
                            &device.info,
                            &device.capture,
                            queue.id,
                            now,
                        )
                    });
                    progress |= wake.finish_rx(batch, drops_before, port.rx_oversize_drops())?;
                }
            }
            self.rx_device = (device_index + 1) % device_count;
            self.rx_queue = 0;
        }
        let realm_count = self.realms.len();
        let start = self.tx_realm.min(realm_count.saturating_sub(1));
        for offset in 0..realm_count {
            if self.shared.is_closing() {
                return Ok(progress);
            }
            let index = (start + offset) % realm_count;
            let realm = &mut self.realms[index];
            progress |= service_driver(realm, cx, now)?;
            let classes = (self.tx_class..2).map_while(|i| {
                if self.shared.is_closing()
                    || polling_segment_stop(&self.polling, interval, &self.shutdown, deadline)
                        .is_some()
                {
                    self.round_cut_short = true;
                    return None;
                }
                self.tx_class = (i + 1) % 2;
                self.tx_realm = if self.tx_class == 0 {
                    (index + 1) % realm_count
                } else {
                    index
                };
                Some([TxClass::Control, TxClass::Bulk][i])
            });
            if realm.members.len() > 1 {
                for class in classes {
                    let (count, _) = service_member_output(
                        realm,
                        cx,
                        &self.endpoints,
                        class,
                        &mut self.edges.tx[usize::from(class == TxClass::Bulk)],
                        |realm, class, path, output, edges| {
                            if self.shared.is_closing() {
                                return Ok(Some(output));
                            }
                            let (port, ifindex) = output_port(&mut self.devices, path.device)?;
                            let pending =
                                submit_member_output(realm, port, ifindex, class, path, output)?;
                            if pending.is_some() {
                                edges.port_would_block = edges.port_would_block.saturating_add(1);
                            }
                            self.pressure.counters.note_tx_blocked(pending.is_some());
                            Ok(pending)
                        },
                    )?;
                    progress |= count != 0;
                }
            } else {
                let (port, ifindex) = output_port(&mut self.devices, realm.device)?;
                let (work, kick, _) =
                    port.transmit_after_rx(wake.output(), |port| -> anyhow::Result<bool> {
                        let mut sent = false;
                        for class in classes {
                            let (count, blocked) = service_class_output(
                                realm,
                                port,
                                cx,
                                now,
                                (
                                    class,
                                    &mut self.edges.tx[usize::from(class == TxClass::Bulk)],
                                ),
                                ifindex,
                                &self.endpoints,
                            )?;
                            self.pressure.counters.note_tx_blocked(blocked);
                            sent |= count != 0;
                        }
                        Ok(sent)
                    });
                progress |= finish_transmit(work, kick)?;
            }
            if self.round_cut_short {
                break;
            }
        }
        if self
            .pressure
            .sample(now, self.owner_id, || self.shared.peer_count())
        {
            self.polling.event_diagnostics();
            self.sample_queues();
        }
        Ok(progress)
    }

    fn sample_queues(&self) {
        if let Some(diag) = self.shared.diagnostics.get() {
            sample_queues(
                self.owner_id,
                self.devices.iter().map(|d| (&*d.info, d.queues.as_slice())),
                diag,
                self.edges,
                self.realms
                    .iter()
                    .filter_map(|r| r.driver.direct_udp_counters()),
            );
        }
    }
}

fn output_port(
    devices: &mut [WorkerDevice],
    index: usize,
) -> io::Result<(&mut Port<Retained>, u32)> {
    let device = devices
        .iter_mut()
        .find(|device| device.index == index)
        .ok_or_else(|| io::Error::other("retained worker output member missing"))?;
    let port = device
        .queues
        .first_mut()
        .filter(|q| q.io.config().tx_enabled())
        .ok_or_else(|| io::Error::other("retained worker output TX queue missing"))?;
    Ok((&mut port.io, device.info.ifindex))
}

fn service_driver(realm: &mut Realm, cx: &mut Context<'_>, now: Instant) -> io::Result<bool> {
    let mut progress = realm.driver.poll_local_io_sync(cx, now)?;
    if realm.generated.is_none() {
        progress |= realm.driver.service(cx, now);
    }
    Ok(progress)
}

impl PressureCounters {
    pub(in crate::xdp) fn note_tx_blocked(&mut self, blocked: bool) {
        if blocked {
            self.tx_credit = self.tx_credit.saturating_add(1);
            self.refused = true;
        }
    }
}

#[cfg(test)]
mod rx_tests {
    use super::*;

    fn decoded(len: usize) -> DecodedPacket {
        DecodedPacket {
            l3_offset: 0,
            l3_len: len,
            frame_len: len,
            source_mac: [2; 6],
            destination_mac: [4; 6],
            ether_type: 0x0800,
            vlan_tci: [0; 2],
            vlan_proto: [0; 2],
            vlan_count: 0,
            inline_vlan_count: 0,
        }
    }

    #[test]
    fn nonfatal_rx_refusals_do_not_mix_tcp_and_udp() {
        let mut rx = RxBatchResult::default();
        let mut edges = IngressEdges::default();
        let src = tests::source(41000, None);
        let mut udp = [0; 64];
        let n = wire::udp::emit_packet(&mut udp, src.src, src.dst, b"udp").unwrap();
        let tcp = tests::tcp_segment(src.src, src.dst, 1, 1, wire::tcp::ACK, &[]);
        for (packet, kind) in [
            (&udp[..n], io::ErrorKind::WouldBlock),
            (&tcp[..], io::ErrorKind::OutOfMemory),
        ] {
            rx.packet(
                &mut None,
                &[packet],
                &mut 0,
                &mut edges,
                || Some(decoded(packet.len())),
                |_, _, _, _| Err(kind.into()),
            );
        }
        assert_eq!(rx.finish(Ok(2), 1, "test", 1, 0).unwrap(), 2);
        assert_eq!(
            (edges.rx_would_block.udp, edges.rx_out_of_memory.tcp),
            (1, 1)
        );
        assert_eq!(edges.rx_would_block.tcp + edges.rx_out_of_memory.udp, 0);
    }

    #[test]
    fn delivery_error_survives_rx_completion() {
        let mut rx = RxBatchResult::default();
        let mut rejected = 0;
        let mut edges = IngressEdges::default();
        let segments: &[&[u8]] = &[&[0u8; 32]];
        let capture = GeneralCapture {
            authority: Default::default(),
            bypass_mark: 0,
            vlan_metadata: true,
        };
        rx.packet(
            &mut None,
            segments,
            &mut rejected,
            &mut edges,
            || capture.decode(segments, &[], 0).ok(),
            |_, _, _, _| panic!("decode rejection delivered"),
        );
        for length in [0, 33] {
            rx.packet(
                &mut None,
                segments,
                &mut rejected,
                &mut edges,
                || Some(decoded(length)),
                |_, _, _, _| panic!("invalid L3 view delivered"),
            );
        }
        assert_eq!(rejected, 1, "only decode rejection counts");
        assert_eq!((edges.decode_rejected, edges.invalid_l3), (1, 2));
        // Inject the errno at the delivery boundary, not in TCP admission or device decoding.
        rx.packet(
            &mut None,
            segments,
            &mut rejected,
            &mut edges,
            || Some(decoded(32)),
            |_, _, _, _| {
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "delivery boundary",
                ))
            },
        );
        let error = finish_transmit(
            rx.finish(Ok(1), 1, "test", 1, 0),
            Err(io::Error::from_raw_os_error(libc::EIO)),
        )
        .unwrap_err();
        assert_eq!(error.root_cause().to_string(), "delivery boundary");
    }

    async fn output_fixture() -> (PacketScope, Realm, PacketEndpoints, PacketEndpointOwner) {
        let mut cfg = honk_netstack::Config::new([37; 32]);
        cfg.mode = honk_netstack::Mode::Transparent {
            exclude: Default::default(),
        };
        cfg.memory_limit = 2 << 20;
        cfg.max_flows = 8;
        let (scope, owner) = PacketScope::physical_fixture(
            cfg,
            MemoryBudget::new(32 << 20),
            crate::control::netstack::RuntimeLimits {
                max_slots: 8,
                control_frames: 128,
                bulk_frames: 16,
                max_waiters: 8,
            },
            Instant::now(),
        )
        .unwrap();
        let plane = crate::control::tests::support::control_plane(Config::default());
        let (endpoints, mut owner, mut drivers) = PacketEndpoints::start_driven(
            plane,
            vec![(scope.clone(), owner)],
            4,
            None,
            ScopeId::HOST,
        )
        .await
        .unwrap();
        poll_fn(|cx| owner.poll_ready(cx)).await.unwrap();
        let path = tests::path();
        let realm = Realm {
            realm_id: path.realm,
            device: 0,
            members: vec![0, 1],
            driver: drivers.pop().unwrap(),
            generated: None,
            reply_header: None,
            pending: [None, None],
            link: LogicalLink {
                mtu: 1500,
                mac: [4; 6],
                path: LinkPath {
                    physical_ifindex: 1,
                    vlan_count: path.vlan_count,
                    vlan_tci: path.vlan_tci,
                    vlan_proto: path.vlan_proto,
                },
            },
        };
        (scope, realm, endpoints, owner)
    }

    async fn close_output(
        realm: &mut Realm,
        endpoints: PacketEndpoints,
        mut owner: PacketEndpointOwner,
    ) {
        endpoints.close();
        poll_fn(|cx| {
            realm.driver.service(cx, Instant::now());
            owner.poll_join_plane(cx)
        })
        .await
        .unwrap()
        .1
        .unwrap();
    }

    #[tokio::test]
    async fn nonlocal_progress_reschedules_without_io() {
        let (scope, mut realm, endpoints, owner) = output_fixture().await;
        let now = Instant::now();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(!realm.driver.is_local());
        assert!(!service_driver(&mut realm, &mut cx, now).unwrap());
        for port in 40000..40065 {
            let src = tests::source(port, None);
            scope.receive(
                &tests::tcp_segment(src.src, src.dst, 1, 1, wire::tcp::ACK, &[]),
                now,
            );
        }
        assert!(
            service_driver(&mut realm, &mut cx, now).unwrap(),
            "full nonlocal CPU service must reschedule without device I/O"
        );
        assert!(!service_driver(&mut realm, &mut cx, now).unwrap());
        close_output(&mut realm, endpoints, owner).await;
    }

    #[tokio::test]
    async fn cpu_missing_peer_is_disposed_before_member_submission() {
        let (scope, mut realm, endpoints, owner) = output_fixture().await;
        let mut cx = Context::from_waker(Waker::noop());
        let src = tests::source(41000, None);
        scope
            .datagram_sender(src.dst)
            .send_to(b"no peer", src.src)
            .await
            .unwrap();
        let mut edges = TxEdges::default();
        let result = service_member_output(
            &mut realm,
            &mut cx,
            &endpoints,
            TxClass::Bulk,
            &mut edges,
            |_, _, _, _, _| panic!("submitted without a peer"),
        )
        .unwrap();
        assert_eq!(result, (1, false));
        assert_eq!(
            (edges.emitted, edges.missing_peer_disposed, edges.published),
            (1, 1, 0)
        );
        close_output(&mut realm, endpoints, owner).await;
    }

    #[tokio::test]
    async fn pending_head_continues_same_class() {
        let (scope, mut realm, endpoints, owner) = output_fixture().await;
        let now = Instant::now();
        let src = tests::source(41000, None);
        let peers = PeerAuthority::isolated(Arc::new(true.into()));
        scope.receive_physical_fixture(
            &peers,
            &tests::tcp_segment(src.src, src.dst, 100, 0, wire::tcp::SYN, &[]),
            tests::path(),
            now,
        );
        let (_, flow) = scope.poll_accept().unwrap();
        let sender = scope.datagram_sender(src.dst);
        for body in *b"AB" {
            sender.send_to(&[body], src.src).await.unwrap();
        }
        let mut cx = Context::from_waker(Waker::noop());
        let class = TxClass::Bulk;
        let mut edges = TxEdges::default();
        assert_eq!(
            service_member_output(
                &mut realm,
                &mut cx,
                &endpoints,
                class,
                &mut edges,
                |_, _, _, out, _| Ok(Some(out))
            )
            .unwrap(),
            (0, true)
        );
        let (tx, rx) = std::os::unix::net::UnixDatagram::pair().unwrap();
        rx.set_nonblocking(true).unwrap();
        let result = service_member_output(
            &mut realm,
            &mut cx,
            &endpoints,
            class,
            &mut edges,
            |_, _, path, out, _| {
                assert_eq!(path, tests::path());
                tx.send(out.packet())?;
                Ok(None)
            },
        )
        .unwrap();
        assert_eq!(
            result,
            (2, false),
            "restored credit must submit both the head and its suffix this turn"
        );
        assert_eq!(
            edges.emitted, 2,
            "pending retries cannot count a second emission"
        );
        for value in *b"AB" {
            let mut packet = [0; 128];
            let n = rx.recv(&mut packet).unwrap();
            assert_eq!(packet[n - 1], value);
        }
        drop(flow);
        close_output(&mut realm, endpoints, owner).await;
    }

    #[test]
    fn oversize_rx_progress_drives_only_consumed_batches_and_preserves_debt() {
        let mut wake = TurnWake::default();
        let mut turns = TurnBudget::native();
        let mut drops = 0;
        for _ in 0..epoll::MAX_CONSECUTIVE_TURNS {
            assert!(!turns.poll_due(&[]));
            turns.charge();
            let after = drops + BATCH as u64;
            assert!(wake.finish_rx((Ok(0), Ok(()), true), drops, after).unwrap());
            drops = after;
        }
        assert!(turns.poll_due(&[]));
        // A partial or FILL-blocked chain leaves both observations unchanged.
        assert!(
            !wake
                .finish_rx((Ok(0), Ok(()), false), drops, drops)
                .unwrap()
        );
        assert!(matches!(wake.output(), TxBatchWake::Settle));
        assert!(matches!(wake.output(), TxBatchWake::Immediate));
        assert!(
            wake.finish_rx((Ok(1), Ok(()), false), drops, drops)
                .unwrap()
        );
        let kick = Err(io::Error::from_raw_os_error(libc::EIO));
        assert!(
            wake.finish_rx((Ok(0), kick, false), drops, drops + 1)
                .is_err()
        );
    }

    #[test]
    fn deferred_secondary_wake_is_settled_once_on_output_or_early_exit() {
        for output in [false, true] {
            let mut wake = TurnWake(true);
            let mut kicks = 0;
            if output && matches!(wake.output(), TxBatchWake::Settle) {
                kicks += 1;
            }
            let work = Err::<(), _>(anyhow::anyhow!("RX failed"));
            let error = wake
                .finish(work, || {
                    kicks += 1;
                    Err(io::Error::from_raw_os_error(libc::EIO))
                })
                .unwrap_err();
            assert_eq!(kicks, 1);
            assert_eq!(error.root_cause().to_string(), "RX failed");
            assert_eq!(
                error
                    .chain()
                    .any(|e| e.to_string() == "TX wakeup also failed"),
                !output
            );
        }
        assert!(matches!(
            TurnWake::default().output(),
            TxBatchWake::Immediate
        ));
    }

    #[test]
    fn secondary_rx_keeps_packet_and_batch_failures() {
        let segments: &[&[u8]] = &[&[0u8; 32]];
        let mut delivered = 0;
        let mut rx = RxBatchResult::default();
        for _ in 0..2 {
            rx.packet(
                &mut None,
                segments,
                &mut 0,
                &mut Default::default(),
                || Some(decoded(32)),
                |_, _, _, _| {
                    delivered += 1;
                    Err(io::Error::from_raw_os_error(libc::EPIPE))
                },
            );
        }
        let error = rx
            .finish(
                Err(io::Error::from_raw_os_error(libc::EIO)),
                1,
                "wan-b",
                23,
                7,
            )
            .unwrap_err();
        assert_eq!(
            error
                .root_cause()
                .downcast_ref::<io::Error>()
                .unwrap()
                .raw_os_error(),
            Some(libc::EPIPE)
        );
        assert!(
            error
                .chain()
                .any(|cause| cause.to_string()
                    == io::Error::from_raw_os_error(libc::EIO).to_string())
        );
        assert_eq!(delivered, 1, "secondary delivered past first fatal packet");
    }
}
