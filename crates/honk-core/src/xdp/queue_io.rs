use super::*;
use honk_xsk::TxBatchWake;

#[cold]
pub(super) fn queue_error(
    op: &str,
    worker: usize,
    dev: &str,
    ifindex: u32,
    qid: u32,
    error: io::Error,
    packet_failure: Option<anyhow::Error>,
) -> anyhow::Error {
    let error = match packet_failure {
        Some(packet) => packet.context(error).context("RX also failed"),
        None => anyhow::Error::new(error),
    };
    error.context(format!(
        "XDP {op} worker={worker} dev={dev} ifindex={ifindex} qid={qid}"
    ))
}

pub(super) fn drain_queue_tx(
    worker: usize,
    dev: &str,
    ifindex: u32,
    qid: u32,
    completed: io::Result<usize>,
    (submitted, returned): (u64, u64),
    kick: impl FnOnce() -> io::Result<()>,
) -> anyhow::Result<(bool, bool)> {
    let completed = completed.map_err(|e| queue_error("CQ", worker, dev, ifindex, qid, e, None))?;
    let outstanding = submitted != returned;
    if outstanding {
        kick().map_err(|e| queue_error("TX-kick", worker, dev, ifindex, qid, e, None))?;
    }
    Ok((completed != 0, outstanding))
}

#[derive(Clone, Copy)]
pub(super) enum CapturePoll {
    Epoll,
    #[cfg(test)]
    Driven,
}

pub(super) enum CaptureIo<T: AsRawFd> {
    Epoll(T),
    #[cfg(test)]
    Driven(AsyncFd<T>),
}

impl CapturePoll {
    pub(super) fn wrap<T: AsRawFd>(self, io: T) -> io::Result<CaptureIo<T>> {
        match self {
            Self::Epoll => Ok(CaptureIo::Epoll(io)),
            #[cfg(test)]
            Self::Driven => {
                // SAFETY: the owned capture descriptor is stable until this registration ends.
                unsafe { AsyncFd::register(io) }
                    .map(CaptureIo::Driven)
                    .map_err(io::Error::from)
            }
        }
    }
}

impl<T: AsRawFd> CaptureIo<T> {
    pub(super) fn get_ref(&self) -> &T {
        match self {
            Self::Epoll(io) => io,
            #[cfg(test)]
            Self::Driven(io) => io.get_ref(),
        }
    }

    pub(super) fn get_mut(&mut self) -> &mut T {
        match self {
            Self::Epoll(io) => io,
            #[cfg(test)]
            Self::Driven(io) => io.get_mut(),
        }
    }

    pub(super) fn into_inner(self) -> T {
        match self {
            Self::Epoll(io) => io,
            #[cfg(test)]
            Self::Driven(io) => io.into_inner(),
        }
    }

    #[cfg(test)]
    pub(super) fn arm_driven(&self, cx: &mut Context<'_>) -> io::Result<bool> {
        match self {
            Self::Driven(io) => arm_read(io, cx),
            Self::Epoll(_) => Ok(false),
        }
    }
}

pub(super) type QueueIo = CaptureIo<Port<Retained>>;

impl QueueIo {
    pub(super) fn watch_queue(
        &self,
        poll: &WorkerEpoll,
        device: usize,
        queue: usize,
    ) -> io::Result<()> {
        let token = epoll::TOKEN_XSK_BASE | ((device as u64) << 32) | queue as u64;
        poll.add_fd(self.get_ref().as_raw_fd(), READ_EDGE, token)
    }
}

pub(super) const READ_EDGE: u32 = (libc::EPOLLIN | libc::EPOLLET) as u32;

impl Device {
    pub(super) fn queue_configs(
        &self,
    ) -> impl Iterator<Item = (&CaptureAuthority, u32, bool, PortConfig)> {
        self.queues.iter().map(|queue| {
            let port = queue.io.get_ref();
            (
                &self.capture.authority,
                queue.id,
                port.zerocopy(),
                port.config(),
            )
        })
    }
}

pub(super) fn diagnostics<'a>(
    count: usize,
    workers: u8,
    budget: &Arc<MemoryBudget>,
    queues: impl Iterator<Item = (&'a CaptureAuthority, u32, bool, PortConfig)>,
) -> io::Result<Arc<Diagnostics>> {
    Diagnostics::new(
        budget,
        workers,
        count,
        queues.map(|(authority, queue, zero_copy, config)| QueueObservation {
            namespace: authority.namespace_cookie,
            attachment: authority.attachment_generation,
            ifindex: authority.ifindex,
            queue,
            zero_copy,
            ring_capacity: config.ring_size,
            rx_frames: config.rx_frames,
            control_frames: config.control_frames,
            bulk_frames: config.bulk_frames,
            sequence: 0,
            attempted_at: None,
            succeeded_at: None,
            socket: None,
            errno: None,
            read_errors: 0,
            rings: None,
        }),
    )
}

pub(super) fn sample_queues(devices: &[Device], diagnostics: &Diagnostics) {
    let at = SystemTime::now();
    let mut index = 0;
    for device in devices {
        for queue in &device.queues {
            let port = queue.io.get_ref();
            let socket = port.stats();
            let rings = port.rings();
            tracing::debug!(interface = %device.info.name, queue = queue.id,
                socket = ?socket, rings = ?rings, counters = ?port.counters(),
                "XDP queue pressure");
            let queue_index = device
                .info
                .queues
                .iter()
                .position(|id| *id == queue.id)
                .expect("original queue identity");
            diagnostics.sample(index + queue_index, at, socket, rings);
        }
        index += device.info.queues.len();
    }
}

pub(super) fn l3_segments<'a>(
    segments: &[&'a [u8]],
    packet: DecodedPacket,
    output: &mut [&'a [u8]; 18],
) -> Option<usize> {
    l3_segments_at(segments, packet.l3_offset, packet.l3_len, output)
}

fn l3_segments_at<'a>(
    segments: &[&'a [u8]],
    mut skip: usize,
    mut left: usize,
    output: &mut [&'a [u8]; 18],
) -> Option<usize> {
    let mut count = 0;
    for segment in segments {
        if skip >= segment.len() {
            skip -= segment.len();
            continue;
        }
        let bytes = &segment[skip..];
        skip = 0;
        let length = bytes.len().min(left);
        if length != 0 {
            *output.get_mut(count)? = &bytes[..length];
            count += 1;
            left -= length;
        }
        if left == 0 {
            return Some(count);
        }
    }
    None
}

#[cfg(test)]
/// Tokio takes the reader waker when it delivers readiness and a cached Ready installs none,
/// so a single clear can park an empty pass with nothing to wake it. Pending registers this
/// task (or schedules a coop-budget continuation) before the caller drains.
pub(super) fn arm_read<T: AsRawFd>(io: &AsyncFd<T>, cx: &mut Context<'_>) -> io::Result<bool> {
    let mut readable = false;
    while let Poll::Ready(ready) = io.poll_read_ready(cx) {
        ready?.clear_ready();
        readable = true;
    }
    Ok(readable)
}

pub(super) fn fill_output(
    output: &mut [&mut [u8]],
    header: &[u8],
    packet: &[u8],
) -> io::Result<()> {
    let parts = [header, packet];
    let view = PacketView::new(&parts).map_err(io::Error::other)?;
    let mut offset = 0;
    for segment in output {
        let end = offset + segment.len();
        view.copy_to(offset..end, segment)
            .ok_or_else(|| io::Error::other("invalid TX reservation"))?;
        offset = end;
    }
    if offset != view.len() {
        return Err(io::Error::other("short TX reservation"));
    }
    Ok(())
}

fn check_metadata(
    checked: &mut Instant,
    now: Instant,
    name: &str,
    read: impl FnOnce() -> io::Result<u64>,
) -> anyhow::Result<()> {
    if now.saturating_duration_since(*checked) < Duration::from_secs(1) {
        return Ok(());
    }
    *checked = now;
    let failures = read().with_context(|| format!("XDP device {name} capture metadata counter"))?;
    ensure!(
        failures == 0,
        "XDP device {name} cannot carry capture metadata (bpf_xdp_adjust_meta unsupported); capture failed closed"
    );
    Ok(())
}

impl Runtime {
    pub(super) fn poll_io(
        &mut self,
        cx: &mut Context<'_>,
        interval: Option<&BusyInterval>,
        shutdown: &crate::control::ShutdownIntent,
    ) -> Poll<anyhow::Result<()>> {
        let mut debt = None;
        let mut result = self.poll_io_turn(cx, interval, shutdown, &mut debt);
        if let Some((device, queue)) = debt
            && self.devices[device].active
        {
            let kick = self.devices[device].queues[queue]
                .io
                .get_mut()
                .settle_deferred_tx();
            if let Err(error) = kick {
                result = Poll::Ready(finish_transmit(
                    match result {
                        Poll::Ready(work) => work,
                        Poll::Pending => Ok(()),
                    },
                    Err(error),
                ));
            }
        }
        if matches!(result, Poll::Ready(Err(_))) {
            // All generated realms began before RX; an early device error can skip their TX pass.
            for realm in &mut self.realms {
                realm.driver.interrupt_turn(cx);
            }
        }
        result
    }

    fn poll_io_turn(
        &mut self,
        cx: &mut Context<'_>,
        interval: Option<&BusyInterval>,
        shutdown: &crate::control::ShutdownIntent,
        debt: &mut Option<(usize, usize)>,
    ) -> Poll<anyhow::Result<()>> {
        if polling_segment_stop(&self.polling, interval, shutdown, None).is_some() {
            self.round_cut_short = true;
            return Poll::Pending;
        }
        let mut now = Instant::now();
        if !self.closing {
            if !self.admission.load(Ordering::Acquire) {
                if let Some(error) = self.gateway.capture_error() {
                    return Poll::Ready(Err(error.into()));
                }
                return Poll::Ready(Err(anyhow::anyhow!("XDP publication admission closed")));
            }
            let readable = std::mem::take(&mut self.topology_readable);
            #[cfg(test)]
            let readable = self
                .topology
                .arm_driven(cx)
                .inspect_err(|_| self.topology_lost = true)?
                || readable;
            if readable || (!self.devices.is_empty() && now >= self.link_check_at) {
                let event = if readable {
                    current_topology(&mut self.topology, &self.gateway, &mut self.topology_lost)
                } else {
                    self.gateway
                        .verify_link_fds()
                        .map(|()| TopologyEvent::Quiet)
                };
                match event {
                    Ok(TopologyEvent::AddressDirty) => {
                        if let Err(error) = self.refresh_local_addresses() {
                            for device in &mut self.devices {
                                device.vlan_offload.abandon();
                            }
                            return Poll::Ready(Err(error));
                        }
                    }
                    Ok(TopologyEvent::Quiet) => {}
                    Err(error) => {
                        self.topology_lost = true;
                        for device in &mut self.devices {
                            device.vlan_offload.abandon();
                        }
                        return Poll::Ready(Err(if readable {
                            error.into()
                        } else {
                            anyhow::Error::new(error).context(STANDBY_LINK_CHECK)
                        }));
                    }
                }
                now = Instant::now();
                self.link_check_at = now + LINK_CHECK_INTERVAL;
            }
            self.maintain_gateway(now)?;
        }
        for realm in &mut self.realms {
            realm.driver.begin_local_turn(cx, now);
        }
        let mut progress = self.poll_handoffs(cx, now)?;
        self.round_cut_short = false;
        let deadline = interval.and_then(|_| self.next_deadline(now));
        for realm in &mut self.realms {
            if !self.closing && realm.generated.is_some() {
                realm.driver.begin_turn(now);
            }
        }
        let coalesce = !self.closing
            && interval.is_none()
            && self.polling.config.mode == honk_config::datapath::PollMode::Event
            && matches!(&self.devices[..], [device] if device.active && device.queues.len() == 1)
            && matches!(&self.realms[..], [realm] if realm.device == 0 && realm.members.as_slice() == [0]);
        let mut finalized = [false; 64];
        let num_devices = self.devices.len();
        let start_device = self.rx_device.min(self.devices.len().saturating_sub(1));
        'receive: for device_offset in 0..self.devices.len() {
            let device_index = (start_device + device_offset) % self.devices.len();
            let device = &mut self.devices[device_index];
            if !self.closing
                && device.capture.vlan_metadata
                && let Err(error) =
                    check_metadata(&mut device.metadata_checked, now, &device.info.name, || {
                        device.queue_maps.metadata_failures()
                    })
            {
                return Poll::Ready(Err(error));
            }
            let queue_count = device.queues.len();
            let start_queue = if device_index == start_device {
                self.rx_queue.min(queue_count.saturating_sub(1))
            } else {
                0
            };
            for queue_offset in 0..queue_count {
                if polling_segment_stop(&self.polling, interval, shutdown, deadline).is_some() {
                    self.round_cut_short = true;
                    break 'receive;
                }
                let queue_index = (start_queue + queue_offset) % queue_count;
                self.rx_queue = (queue_index + 1) % queue_count;
                self.rx_device = if self.rx_queue == 0 {
                    (device_index + 1) % num_devices
                } else {
                    device_index
                };
                let queue = &mut device.queues[queue_index];
                #[cfg(test)]
                if !self.closing
                    && let Err(error) = queue.io.arm_driven(cx)
                {
                    return Poll::Ready(Err(error.into()));
                }
                let port = queue.io.get_mut();
                progress += port
                    .complete(|done| release_completed_on(&mut self.realms, done))
                    .map_err(|e| {
                        queue_error(
                            "CQ",
                            0,
                            &device.info.name,
                            device.info.ifindex,
                            queue.id,
                            e,
                            None,
                        )
                    })?;
                if self.closing {
                    continue;
                }
                let wake = if coalesce {
                    TxBatchWake::DeferUnchanged
                } else {
                    TxBatchWake::Immediate
                };
                let (received, kick, deferred) = port.transmit_batch_with(wake, |port| {
                    let capture = &device.capture;
                    let workers = &self.workers;
                    let staging = &mut self.staging;
                    let endpoints = &self.endpoints;
                    let pressure = &mut self.pressure.counters;
                    let realms = &mut self.realms;
                    let qualified_rx = &mut self.qualified_rx;
                    let qualification_unavailable = &mut self.qualification_unavailable;
                    let mut failure: Option<anyhow::Error> = None;
                    let metadata_len = if capture.vlan_metadata {
                        METADATA_LEN
                    } else {
                        0
                    };
                    let mut local_peer = None;
                    let received = worker::receive_batch(
                        port,
                        BATCH,
                        metadata_len,
                        |batch, segments, metadata, _| {
                            if failure.is_some() {
                                return;
                            }
                            let capture_metadata = if capture.vlan_metadata {
                                &metadata[..METADATA_LEN.min(metadata.len())]
                            } else {
                                &[]
                            };
                            let Ok(decoded) = capture.decode(segments, capture_metadata, queue.id)
                            else {
                                pressure.capture_rejected =
                                    pressure.capture_rejected.saturating_add(1);
                                batch.take();
                                return;
                            };
                            if decoded.destination_mac[0] & 1 != 0 {
                                batch.take();
                                return;
                            }
                            let Some(realm_index) = realms.iter().position(|realm| {
                                realm.members.contains(&device_index)
                                    && realm.link.path.vlan_count == decoded.vlan_count
                                    && realm.link.path.vlan_proto == decoded.vlan_proto
                                    && realm.link.path.vlan_tci.iter().zip(decoded.vlan_tci).all(
                                        |(configured, captured)| {
                                            configured & 0x0fff == captured & 0x0fff
                                        },
                                    )
                            }) else {
                                batch.take();
                                return;
                            };
                            let realm = &realms[realm_index];
                            if decoded.destination_mac != realm.link.mac {
                                batch.take();
                                return;
                            }
                            let scope = realm.driver.scope();
                            let path = ReturnPath {
                                realm: realm.realm_id,
                                device: device_index,
                                mac: decoded.source_mac,
                                vlan_tci: decoded.vlan_tci,
                                vlan_proto: decoded.vlan_proto,
                                vlan_count: decoded.vlan_count,
                            };
                            let mut l3 = [&[][..]; 18];
                            let Some(count) = l3_segments(segments, decoded, &mut l3) else {
                                batch.take();
                                return;
                            };
                            let Ok(view) = PacketView::new(&l3[..count]) else {
                                batch.take();
                                return;
                            };
                            let result = (|| {
                                let physical = endpoints.realm(scope).ok_or_else(|| {
                                    io::Error::other("unregistered physical realm")
                                })?;
                                let driver = &mut realms[realm_index].driver;
                                if driver.is_local() || physical.owners().len() != 1 {
                                    let service_at = if driver.is_local() {
                                        now
                                    } else {
                                        Instant::now()
                                    };
                                    let local = driver.is_local().then_some(driver);
                                    return workers.physical_endpoint(
                                        batch,
                                        endpoints,
                                        physical,
                                        0,
                                        &l3[..count],
                                        view,
                                        staging,
                                        (now, service_at),
                                        path,
                                        local,
                                        &mut local_peer,
                                    );
                                }
                                let owner = &physical.owners()[0];
                                let bytes = if count == 1 {
                                    l3[0]
                                } else {
                                    batch.take();
                                    if decoded.l3_len > staging.len()
                                        || view
                                            .copy_to(
                                                0..decoded.l3_len,
                                                &mut staging[..decoded.l3_len],
                                            )
                                            .is_none()
                                    {
                                        return Ok(PacketReceive::default());
                                    }
                                    &staging[..decoded.l3_len]
                                };
                                if matches!(wire::parse_ip(bytes), Err(wire::ParseError::Fragment))
                                {
                                    batch.take();
                                    return workers.endpoint_fragment(
                                        endpoints, scope, bytes, now, path, None,
                                    );
                                }
                                // Keep the scalar pre-lock timestamp even when batch admission falls back.
                                let service_at = Instant::now();
                                if count == 1
                                    && let Some(report) = workers.established(
                                        batch,
                                        owner,
                                        bytes,
                                        (now, service_at),
                                        path,
                                        endpoints,
                                    )
                                {
                                    return Ok(report);
                                }
                                batch.take();
                                workers.receive(endpoints, owner, bytes, now, service_at, path)
                            })();
                            match result {
                                Ok(report) if report.qualified_rx => {
                                    qualify_packet(qualified_rx, qualification_unavailable)
                                }
                                Ok(_) => {}
                                Err(error)
                                    if matches!(
                                        error.kind(),
                                        io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory
                                    ) => {}
                                Err(error) => {
                                    batch.take();
                                    failure = Some(error.into());
                                }
                            }
                        },
                    );
                    match received {
                        Ok(n) => failure.map_or(Ok(n), Err),
                        Err(e) => Err(queue_error(
                            "RX",
                            0,
                            &device.info.name,
                            device.info.ifindex,
                            queue.id,
                            e,
                            failure,
                        )),
                    }
                });
                if deferred {
                    *debt = Some((device_index, queue_index));
                }
                progress += finish_transmit(received, kick)?;
            }
            self.rx_device = (device_index + 1) % num_devices;
            self.rx_queue = 0;
        }
        for realm in &mut self.realms {
            if !self.closing
                && !realm.driver.is_local()
                && realm.generated.is_none()
                && realm.driver.service(cx, now)
            {
                progress += 1;
            }
        }
        let mut outputs: [Option<OutputLease>; BATCH] = std::array::from_fn(|_| None);
        let start_realm = self.tx_realm.min(self.realms.len().saturating_sub(1));
        for realm_offset in 0..self.realms.len() {
            let realm_index = (start_realm + realm_offset) % self.realms.len();
            if polling_segment_stop(&self.polling, interval, shutdown, deadline).is_some() {
                self.round_cut_short = true;
                break;
            }
            let realm_count = self.realms.len();
            let realm = &mut self.realms[realm_index];
            progress += usize::from(match &self.topology {
                CaptureIo::Epoll(_) => realm.driver.poll_local_io_sync(cx, now)?,
                #[cfg(test)]
                CaptureIo::Driven(_) => realm.driver.poll_local_io(cx, now)?,
            });
            if self.closing {
                progress += usize::from(realm.driver.service_closing(cx, now));
                finalized[realm_index] = true;
                continue;
            }
            if realm.driver.is_local() && realm.generated.is_none() {
                progress += usize::from(realm.driver.service(cx, now));
                finalized[realm_index] = true;
            }
            if realm.members.len() > 1 {
                let devices = &mut self.devices;
                progress += service_member_output(
                    realm,
                    cx,
                    &self.endpoints,
                    |realm, class, path, output| {
                        let device = devices
                            .get_mut(path.device)
                            .ok_or_else(|| io::Error::other("retained output member missing"))?;
                        let queue = device
                            .queues
                            .first_mut()
                            .ok_or_else(|| io::Error::other("retained output queue missing"))?;
                        submit_member_output(
                            realm,
                            queue.io.get_mut(),
                            device.info.ifindex,
                            class,
                            path,
                            output,
                        )
                    },
                )?;
                self.tx_realm = (realm_index + 1) % realm_count;
                continue;
            }
            let device = &mut self.devices[realm.device];
            let ifindex = device.info.ifindex;
            let wake = if debt.take().is_some() {
                TxBatchWake::Settle
            } else {
                TxBatchWake::Immediate
            };
            let (work, kick, _) = device.queues[0]
                .io
                .get_mut()
                .transmit_batch_with(wake, |port| {
                    let mut serviced = 0;
                    let start_class = if realm_index == start_realm {
                        self.tx_class
                    } else {
                        0
                    };
                    let mut serviced_classes = 0;
                    for class_offset in 0..2 {
                        if polling_segment_stop(&self.polling, interval, shutdown, deadline)
                            .is_some()
                        {
                            self.round_cut_short = true;
                            break;
                        }
                        let class_index = (start_class + class_offset) % 2;
                        let class = [TxClass::Control, TxClass::Bulk][class_index];
                        self.tx_class = (class_index + 1) % 2;
                        self.tx_realm = if self.tx_class == 0 {
                            (realm_index + 1) % realm_count
                        } else {
                            realm_index
                        };
                        serviced_classes += 1;
                        if realm.generated.is_some() {
                            let (count, blocked) = service_generated_output(
                                realm,
                                port,
                                cx,
                                now,
                                class,
                                ifindex,
                                &self.endpoints,
                            )?;
                            serviced += count;
                            if blocked {
                                self.pressure.counters.tx_credit =
                                    self.pressure.counters.tx_credit.saturating_add(1);
                                self.pressure.counters.refused = true;
                            }
                            continue;
                        }
                        let mut considered = 0;
                        while considered < BATCH {
                            let capacity = port.tx_packet_capacity(class)?;
                            let (selected, pending_path) = realm.poll_outputs(
                                cx,
                                class,
                                capacity,
                                &mut outputs[..BATCH - considered],
                            );
                            let count = match selected {
                                Poll::Ready(Some(count)) => count,
                                Poll::Ready(None) if !self.endpoints.is_closing() => {
                                    anyhow::bail!("XDP packet scope ended before endpoint close");
                                }
                                _ => break,
                            };
                            considered += count;
                            if !realm.transmit_cpu_outputs(
                                port,
                                class,
                                ifindex,
                                pending_path,
                                &mut outputs[..count],
                            )? {
                                self.pressure.counters.tx_credit =
                                    self.pressure.counters.tx_credit.saturating_add(1);
                                self.pressure.counters.refused = true;
                                break;
                            }
                            serviced += count;
                        }
                    }
                    if serviced_classes == 2 {
                        self.tx_class = 0;
                        self.tx_realm = (realm_index + 1) % realm_count;
                    }
                    Ok(serviced)
                });
            if realm.generated.is_some() {
                realm.driver.finish_turn(cx, now);
            }
            finalized[realm_index] = true;
            progress += finish_transmit(work, kick)?;
        }
        for (index, realm) in self.realms.iter_mut().enumerate() {
            if finalized[index] {
                continue;
            }
            if self.closing {
                progress += usize::from(realm.driver.poll_local_io(cx, now)?);
                progress += usize::from(realm.driver.service_closing(cx, now));
            } else if realm.generated.is_some() || realm.driver.local_turn_open() {
                realm.driver.finish_turn(cx, now);
            }
        }
        if progress == 0 {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
}
