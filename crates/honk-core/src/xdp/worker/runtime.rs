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
    ) -> io::Result<(&'a PacketScope, Option<TcpClaim>)> {
        realm.dispatch_owner(local, view).inspect_err(|error| {
            if error.kind() == io::ErrorKind::OutOfMemory
                && let Some(diag) = self.diagnostics.get()
            {
                diag.record_dispatch_drop();
            }
        })
    }
}

#[derive(Default)]
struct SecondaryRx(Option<io::Error>);

impl SecondaryRx {
    fn packet<'a>(
        &mut self,
        batch: &mut Option<RealmRxBatch<'a>>,
        deliver: impl FnOnce(&mut Option<RealmRxBatch<'a>>) -> io::Result<()>,
    ) {
        if self.0.is_some() {
            return;
        }
        if let Err(error) = deliver(batch) {
            batch.take();
            if !matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory | io::ErrorKind::InvalidData
            ) {
                self.0 = Some(error);
            }
        }
    }

    fn receive(
        worker: usize,
        dev: &str,
        ifindex: u32,
        qid: u32,
        read: impl FnOnce(&mut Self) -> io::Result<usize>,
    ) -> anyhow::Result<usize> {
        let mut rx = Self::default();
        match read(&mut rx) {
            Ok(count) => rx.0.map_or(Ok(count), |e| Err(e.into())),
            Err(e) => Err(queue_error(
                "RX",
                worker,
                dev,
                ifindex,
                qid,
                e,
                rx.0.map(Into::into),
            )),
        }
    }
}

#[derive(Default)]
struct TurnWake(bool);

impl TurnWake {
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
        let watches = self.devices.iter().map(|device| device.queues.len()).sum();
        let epoll = WorkerEpoll::new(&self.polling_budget, watches)?;
        let wake = Waker::from(Arc::clone(&epoll.wake));
        let mut cx = Context::from_waker(&wake);
        for device in &mut self.devices {
            for queue in &mut device.queues {
                if self.shared.is_closing() {
                    break;
                }
                queue
                    .io
                    .watch_queue(&epoll, device.index, queue.id as usize)?;
                let port = queue.io.get_mut();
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
        if self.shared.lifecycle.lock().rollback {
            Ok(())
        } else {
            self.close_sockets()
        }
    }

    pub(super) fn drain_startup_mailbox(&mut self) {
        self.receiver.close();
        futures::executor::block_on(async { while self.receiver.recv().await.is_some() {} });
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
        self.shared.wake_worker(0);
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
                    self.shared.ready(self.owner_id);
                }
            }

            let closing = self.shared.is_closing();
            turns.charge();
            let (progress, outstanding, drain_until) = if closing {
                let (stop, drain_until, rollback) = {
                    let lifecycle = self.shared.lifecycle.lock();
                    let state = &lifecycle.owners[self.owner_id];
                    (state.stop, state.drain.deadline(), lifecycle.rollback)
                };
                if rollback {
                    // No admission was published. The coordinator takes the Ports back
                    // and drains their real completions under its common detach deadline.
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
            let deadline = self
                .next_deadline(now, retry)
                .into_iter()
                .chain(drain_until.filter(|&deadline| outstanding && now < deadline))
                .min();
            #[cfg(test)]
            {
                let control = self.shared.test_control(self.owner_id);
                let wait = polling::testing::PendingWait {
                    driver_deadline: self
                        .realms
                        .iter()
                        .filter_map(|realm| realm.driver.protocol_deadline())
                        .min(),
                    armed_deadline: deadline.map(tokio::time::Instant::from_std),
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
            let result = epoll.wait(deadline, now, &mut events);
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
                queue.io.get_mut().close();
            }
        }

        let mut progress = false;
        let mut outstanding = false;
        for device in &mut self.devices {
            for queue in &mut device.queues {
                let port = queue.io.get_mut();
                let completed = port.complete(|done| release_completed_on(&mut self.realms, done));
                let (made_progress, pending) = drain_queue_tx(
                    self.owner_id,
                    &device.info.name,
                    device.info.ifindex,
                    queue.id,
                    completed,
                    port.tx_descriptor_counts(),
                    || {
                        if draining && self.shared.can_kick_outstanding(self.owner_id) {
                            port.kick_outstanding_tx()?;
                        }
                        Ok(())
                    },
                )?;
                progress |= made_progress;
                outstanding |= pending;
            }
        }
        if draining && !outstanding {
            self.shared.acknowledge_quiescence(self.owner_id);
        }

        let mut mailbox_closed = false;
        for _ in 0..BATCH {
            match self.receiver.poll_recv(cx) {
                Poll::Ready(Some(_)) => progress = true,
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
                    queue
                        .io
                        .get_ref()
                        .drain_state()
                        .ready_for_backend_teardown(),
                    "XDP worker {} device {} queue {} ownership is not terminal",
                    self.owner_id,
                    device.info.name,
                    queue.id
                );
            }
        }
        for queue in self
            .devices
            .iter_mut()
            .flat_map(|device| device.queues.drain(..))
        {
            let mut port = queue.io.into_inner();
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
        }
        let mut wake = TurnWake::default();
        let work = self.poll_turn(cx, interval, now, &mut wake);
        let result = wake.finish(work, || {
            // Only the sole live Port can defer. Revocation wins even on an early error/close.
            let lifecycle = self.shared.lifecycle.lock();
            let state = &lifecycle.owners[self.owner_id];
            if state.failure.is_none()
                && (matches!(state.drain, Drain::Unarmed)
                    || state.drain.deadline().is_some_and(|at| Instant::now() < at))
            {
                self.devices[0].queues[0]
                    .io
                    .get_mut()
                    .settle_deferred_tx()?;
            }
            Ok(())
        });
        for realm in &mut self.realms {
            if realm.driver.local_turn_open() {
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
        let deadline = interval.and_then(|_| self.next_deadline(now, self.needs_service_retry()));
        for _ in 0..BATCH {
            if self.shared.is_closing() {
                return Ok(progress);
            }
            if polling_segment_stop(&self.polling, interval, &self.shutdown, deadline).is_some() {
                break;
            }
            let envelope = match self.receiver.poll_recv(cx) {
                Poll::Ready(Some(envelope)) => envelope,
                _ => break,
            };
            let local = self
                .realms
                .iter_mut()
                .find(|r| r.realm_id == envelope.path.realm && r.driver.is_local())
                .map(|r| &mut r.driver);
            match envelope.receive_endpoint(&self.shared, &self.endpoints, now, local) {
                Ok(report) if report.qualified_rx => {
                    qualify_packet(&mut self.qualified_rx, &mut self.qualification_unavailable);
                }
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory
                    ) => {}
                Err(error) => return Err(error.into()),
            }
            progress = true;
        }
        let coalesce = interval.is_none()
            && self.polling.config.mode == honk_config::datapath::PollMode::Event
            && matches!((&self.devices[..], &self.realms[..]), ([d],[r]) if d.queues.len()==1 && r.device==d.index && r.members.as_slice()==[d.index]);
        let start_device = self.rx_device;
        for offset in 0..self.devices.len() {
            let device_index = (start_device + offset) % self.devices.len();
            let device_count = self.devices.len();
            let device = &mut self.devices[device_index];
            let start_queue = if offset == 0 { self.rx_queue } else { 0 };
            for offset in 0..device.queues.len() {
                if self.shared.is_closing() {
                    return Ok(progress);
                }
                if polling_segment_stop(&self.polling, interval, &self.shutdown, deadline).is_some()
                {
                    break;
                }
                let queue_index = (start_queue + offset) % device.queues.len();
                self.rx_queue = (queue_index + 1) % device.queues.len();
                self.rx_device = if self.rx_queue == 0 {
                    (device_index + 1) % device_count
                } else {
                    device_index
                };
                let queue = &mut device.queues[queue_index];
                let port = queue.io.get_mut();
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
                    let shared = &self.shared;
                    let endpoints = &self.endpoints;
                    let placements = &self.placements.entries;
                    let realms = &mut self.realms;
                    let staging = &mut self.staging;
                    let qualified = &mut self.qualified_rx;
                    let unavailable = &mut self.qualification_unavailable;
                    let mut local_peer = None;
                    let boundary = if coalesce {
                        TxBatchWake::DeferUnchanged
                    } else {
                        TxBatchWake::Immediate
                    };
                    let (received, kick, deferred) = port.transmit_batch_with(boundary, |port| {
                        SecondaryRx::receive(
                            self.owner_id,
                            &device.info.name,
                            device.info.ifindex,
                            queue.id,
                            |rx| {
                                receive_batch(
                                    port,
                                    BATCH,
                                    if device.capture.vlan_metadata {
                                        METADATA_LEN
                                    } else {
                                        0
                                    },
                                    |batch, segments, metadata, _| {
                                        rx.packet(batch, |batch| {
                                            let decoded = device
                                                .capture
                                                .decode(segments, metadata, queue.id)
                                                .map_err(|_| {
                                                    io::Error::from(io::ErrorKind::InvalidData)
                                                })?;
                                            let placement = placements.iter().find(|placement| {
                                                placement.device == device.index
                                                    && placement.link.mac == decoded.destination_mac
                                                    && placement.link.path.vlan_count
                                                        == decoded.vlan_count
                                                    && placement.link.path.vlan_proto
                                                        == decoded.vlan_proto
                                                    && placement
                                                        .link
                                                        .path
                                                        .vlan_tci
                                                        .iter()
                                                        .zip(decoded.vlan_tci)
                                                        .all(|(configured, captured)| {
                                                            configured & 0x0fff == captured & 0x0fff
                                                        })
                                            });
                                            let Some(placement) = placement else {
                                                batch.take();
                                                return Ok(());
                                            };
                                            let path = ReturnPath {
                                                realm: placement.realm_id,
                                                device: device.index,
                                                mac: decoded.source_mac,
                                                vlan_tci: decoded.vlan_tci,
                                                vlan_proto: decoded.vlan_proto,
                                                vlan_count: decoded.vlan_count,
                                            };
                                            let mut l3 = [&[][..]; 18];
                                            let count = l3_segments(segments, decoded, &mut l3)
                                                .ok_or_else(|| {
                                                    io::Error::from(io::ErrorKind::InvalidData)
                                                })?;
                                            let view = PacketView::new(&l3[..count])
                                                .map_err(io::Error::other)?;
                                            let report = shared.physical_endpoint(
                                                batch,
                                                endpoints,
                                                &placement.realm,
                                                self.owner_id,
                                                &l3[..count],
                                                view,
                                                staging,
                                                (now, now),
                                                path,
                                                realms
                                                    .iter_mut()
                                                    .find(|r| {
                                                        r.realm_id == path.realm
                                                            && r.driver.is_local()
                                                    })
                                                    .map(|r| &mut r.driver),
                                                &mut local_peer,
                                            )?;
                                            if report.qualified_rx {
                                                qualify_packet(qualified, unavailable);
                                            }
                                            Ok(())
                                        });
                                    },
                                )
                            },
                        )
                    });
                    wake.0 |= deferred;
                    progress |= finish_transmit(received, kick)? != 0;
                }
            }
        }
        let start_realm = self.tx_realm;
        for offset in 0..self.realms.len() {
            if self.shared.is_closing() {
                return Ok(progress);
            }
            if polling_segment_stop(&self.polling, interval, &self.shutdown, deadline).is_some() {
                break;
            }
            let realm_index = (start_realm + offset) % self.realms.len();
            self.tx_realm = (realm_index + 1) % self.realms.len();
            let realm = &mut self.realms[realm_index];
            progress |= realm.driver.poll_local_io_sync(cx, now)?;
            if realm.members.len() > 1 {
                realm.driver.service(cx, now);
                if self.shared.is_closing() {
                    return Ok(progress);
                }
                let devices = &mut self.devices;
                progress |= service_member_output(
                    realm,
                    cx,
                    &self.endpoints,
                    |realm, class, path, output| {
                        if self.shared.is_closing() {
                            return Ok(Some(output));
                        }
                        let device = devices
                            .iter_mut()
                            .find(|device| device.index == path.device)
                            .ok_or_else(|| {
                                io::Error::other("retained worker output member missing")
                            })?;
                        let ifindex = device.info.ifindex;
                        let queue = device.queues.first_mut().ok_or_else(|| {
                            io::Error::other("retained worker output queue missing")
                        })?;
                        submit_member_output(
                            realm,
                            queue.io.get_mut(),
                            ifindex,
                            class,
                            path,
                            output,
                        )
                    },
                )? != 0;
                continue;
            }
            let device = self
                .devices
                .iter_mut()
                .find(|device| device.index == realm.device)
                .unwrap();
            let queue = device
                .queues
                .first_mut()
                .expect("realm has an owned output queue");
            progress |= service_output(
                realm,
                queue.io.get_mut(),
                cx,
                now,
                &self.endpoints,
                &self.shared,
                wake,
            )? != 0;
        }
        if now.saturating_duration_since(self.sampled) >= Duration::from_secs(1) {
            self.sampled = now;
            self.polling.event_diagnostics();
            if let Some(diagnostics) = self.shared.diagnostics.get() {
                let mut base = 0;
                for device in &self.devices {
                    for queue in &device.queues {
                        if self.shared.is_closing() {
                            return Ok(progress);
                        }
                        let index = device
                            .info
                            .queues
                            .iter()
                            .position(|id| *id == queue.id)
                            .expect("original queue identity");
                        let port = queue.io.get_ref();
                        diagnostics.sample(
                            base + index,
                            SystemTime::now(),
                            port.stats(),
                            port.rings(),
                        );
                    }
                    base += device.info.queues.len();
                }
            }
        }
        Ok(progress)
    }
}

fn service_output(
    realm: &mut Realm,
    port: &mut Port<Retained>,
    cx: &mut Context<'_>,
    now: Instant,
    endpoints: &PacketEndpoints,
    shared: &Shared,
    wake: &mut TurnWake,
) -> anyhow::Result<usize> {
    if realm.generated.is_some() {
        realm.driver.begin_turn(now);
    } else {
        realm.driver.service(cx, now);
    }
    if shared.is_closing() {
        if realm.generated.is_some() {
            realm.driver.finish_turn(cx, now);
        }
        return Ok(0);
    }
    let (work, kick, _) =
        port.transmit_batch_with(wake.output(), |port| -> anyhow::Result<usize> {
            let mut serviced = 0;
            for class in [TxClass::Control, TxClass::Bulk] {
                if shared.is_closing() {
                    break;
                }
                if realm.generated.is_some() {
                    let ifindex = realm.link.path.physical_ifindex;
                    let (count, _) =
                        service_generated_output(realm, port, cx, now, class, ifindex, endpoints)?;
                    serviced += count;
                    continue;
                }
                let mut outputs: [Option<OutputLease>; BATCH] = std::array::from_fn(|_| None);
                let capacity = port.tx_packet_capacity(class)?;
                let (selected, pending_path) =
                    realm.poll_outputs(cx, class, capacity, &mut outputs);
                let count = match selected {
                    Poll::Ready(Some(count)) => count,
                    Poll::Ready(None) if !endpoints.is_closing() => {
                        anyhow::bail!("worker Stack ended before common close")
                    }
                    _ => 0,
                };
                if realm.transmit_cpu_outputs(
                    port,
                    class,
                    realm.link.path.physical_ifindex,
                    pending_path,
                    &mut outputs[..count],
                )? {
                    serviced += count;
                }
            }
            Ok(serviced)
        });
    if realm.generated.is_some() {
        realm.driver.finish_turn(cx, now);
    }
    finish_transmit(work, kick)
}

#[cfg(test)]
mod rx_tests {
    use super::*;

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
        let mut delivered = 0;
        let error = SecondaryRx::receive(1, "wan-b", 23, 7, |rx| {
            for _ in 0..2 {
                rx.packet(&mut None, |_| {
                    delivered += 1;
                    Err(io::Error::from_raw_os_error(libc::EPIPE))
                });
            }
            Err(io::Error::from_raw_os_error(libc::EIO))
        })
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
