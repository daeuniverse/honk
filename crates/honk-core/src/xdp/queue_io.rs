use super::*;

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

pub(super) const READ_EDGE: u32 = (libc::EPOLLIN | libc::EPOLLET) as u32;

impl ControlDevice {
    pub(super) fn queue_configs(
        &self,
    ) -> impl Iterator<Item = (&CaptureAuthority, u32, bool, PortConfig)> {
        self.queues.iter().map(|queue| {
            let port = &queue.io;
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
            port: None,
        }),
    )
}

pub(super) fn sample_queues<'a>(
    worker: usize,
    devices: impl Iterator<Item = (&'a DeviceInfo, &'a [Queue])>,
    diagnostics: &Diagnostics,
    mut edges: WorkerEdges,
    direct: impl Iterator<Item = crate::control::udp_endpoint::direct::DirectUdpCounters>,
) {
    let at = SystemTime::now();
    let mut index = 0;
    for (info, queues) in devices {
        for queue in queues {
            let port = &queue.io;
            let socket = port.stats();
            let rings = port.rings();
            let counters = port.counters();
            for (tx, class) in edges.tx.iter_mut().zip([TxClass::Control, TxClass::Bulk]) {
                let c = port.tx_counters(class);
                tx.published = tx.published.saturating_add(c.published);
                tx.port_would_block = tx.port_would_block.saturating_add(c.port_would_block);
                tx.burst_empty_or_short_cancelled = tx
                    .burst_empty_or_short_cancelled
                    .saturating_add(c.burst_empty_or_short_cancelled);
            }
            tracing::debug!(worker, interface = %info.name, queue = queue.id,
                socket = ?socket, rings = ?rings, ?counters,
                "XDP queue pressure");
            let queue_index = info
                .queues
                .iter()
                .position(|id| *id == queue.id)
                .expect("original queue identity");
            diagnostics.sample(
                index + queue_index,
                at,
                socket,
                rings,
                PortSample {
                    counters,
                    wakeups: port.wakeups(),
                },
            );
        }
        index += info.queues.len();
    }
    // Sum lifetime totals into the copy for this sample, never into the live row.
    for counts in direct {
        edges.direct_udp.get_or_insert_default().merge(counts);
    }
    diagnostics.sample_worker(worker, edges);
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

impl ProtocolCounts {
    pub(super) fn record(&mut self, ip: &Result<wire::IpPacket, wire::ParseError>) {
        let count = match ip {
            Ok(ip) if ip.proto == wire::PROTO_UDP => &mut self.udp,
            Ok(ip) if ip.proto == wire::PROTO_TCP => &mut self.tcp,
            Err(wire::ParseError::Fragment) => &mut self.fragment,
            _ => &mut self.other,
        };
        *count = count.saturating_add(1);
    }
}

pub(super) struct IngressL3<'a> {
    pub(super) segments: &'a [&'a [u8]],
    pub(super) view: PacketView<'a>,
    pub(super) single: Option<PhysicalPacket<'a>>,
}

impl<'a> IngressL3<'a> {
    pub(super) fn new(segments: &'a [&'a [u8]]) -> Result<Self, wire::ParseError> {
        let view = PacketView::new(segments)?;
        let single = match segments {
            [packet] => Some(PhysicalPacket::parse(packet)),
            _ => None,
        };
        Ok(Self {
            segments,
            view,
            single,
        })
    }

    fn record(&self, counts: &mut ProtocolCounts) {
        match &self.single {
            Some(packet) => counts.record(packet.ip()),
            None => counts.record(&self.view.parse_ip()),
        }
    }
}

#[derive(Default)]
pub(super) struct RxBatchResult(Option<io::Error>);

impl RxBatchResult {
    pub(super) fn packet<'a>(
        &mut self,
        batch: &mut Option<crate::control::netstack::RealmRxBatch<'a>>,
        segments: &[&[u8]],
        rejected: &mut u64,
        edges: &mut IngressEdges,
        decode: impl FnOnce() -> Option<DecodedPacket>,
        deliver: impl FnOnce(
            &mut Option<crate::control::netstack::RealmRxBatch<'a>>,
            DecodedPacket,
            &IngressL3<'_>,
            &mut IngressEdges,
        ) -> io::Result<()>,
    ) {
        if self.0.is_some() {
            return;
        }
        let Some(decoded) = decode() else {
            *rejected = rejected.saturating_add(1);
            edges.decode_rejected = edges.decode_rejected.saturating_add(1);
            batch.take();
            return;
        };
        let mut l3 = [&[][..]; 18];
        let Some(count) = l3_segments(segments, decoded, &mut l3) else {
            edges.invalid_l3 = edges.invalid_l3.saturating_add(1);
            batch.take();
            return;
        };
        let Ok(l3) = IngressL3::new(&l3[..count]) else {
            edges.invalid_l3 = edges.invalid_l3.saturating_add(1);
            batch.take();
            return;
        };
        if let Err(error) = deliver(batch, decoded, &l3, edges) {
            batch.take();
            match error.kind() {
                io::ErrorKind::WouldBlock => l3.record(&mut edges.rx_would_block),
                io::ErrorKind::OutOfMemory => l3.record(&mut edges.rx_out_of_memory),
                _ => self.0 = Some(error),
            }
        }
    }

    pub(super) fn finish(
        self,
        read: io::Result<usize>,
        worker: usize,
        dev: &str,
        ifindex: u32,
        qid: u32,
    ) -> anyhow::Result<usize> {
        match read {
            Ok(n) => self.0.map_or(Ok(n), |e| Err(e.into())),
            Err(e) => Err(queue_error(
                "RX",
                worker,
                dev,
                ifindex,
                qid,
                e,
                self.0.map(Into::into),
            )),
        }
    }
}

pub(super) struct PhysicalRx<'a> {
    pub shared: &'a worker::Shared,
    pub endpoints: &'a PacketEndpoints,
    pub realms: &'a mut [Realm],
    pub staging: &'a mut [u8],
    pub pressure: &'a mut PressureCounters,
    pub edges: &'a mut IngressEdges,
    pub qualified: &'a mut u64,
    pub unavailable: &'a mut bool,
}

impl PhysicalRx<'_> {
    pub(super) fn receive(
        &mut self,
        port: &mut Port<Retained>,
        owner: (usize, usize),
        info: &DeviceInfo,
        capture: &GeneralCapture,
        qid: u32,
        now: Instant,
    ) -> anyhow::Result<usize> {
        let (worker, index) = owner;
        let mut result = RxBatchResult::default();
        let mut local_peer = None;
        let placements = self.shared.placements();
        let count = worker::receive_batch(
            port,
            BATCH,
            if capture.vlan_metadata {
                METADATA_LEN
            } else {
                0
            },
            |batch, segments, metadata, _| {
                result.packet(
                    batch,
                    segments,
                    &mut self.pressure.capture_rejected,
                    self.edges,
                    || capture.decode(segments, metadata, qid).ok(),
                    |batch, decoded, l3, edges| {
                        let Some(p) = placements.iter().find(|p| {
                            p.device == index
                                && p.link.mac == decoded.destination_mac
                                && p.link.path.vlan_count == decoded.vlan_count
                                && p.link.path.vlan_proto == decoded.vlan_proto
                                && p.link
                                    .path
                                    .vlan_tci
                                    .iter()
                                    .zip(decoded.vlan_tci)
                                    .all(|(a, b)| a & 0xfff == b & 0xfff)
                        }) else {
                            l3.record(&mut edges.placement_miss);
                            batch.take();
                            return Ok(());
                        };
                        let path = ReturnPath {
                            realm: p.realm_id,
                            device: index,
                            mac: decoded.source_mac,
                            vlan_tci: decoded.vlan_tci,
                            vlan_proto: decoded.vlan_proto,
                            vlan_count: decoded.vlan_count,
                        };
                        let local = self
                            .realms
                            .iter_mut()
                            .find(|r| r.realm_id == path.realm && r.driver.is_local())
                            .map(|r| &mut r.driver);
                        if self
                            .shared
                            .physical_endpoint(
                                batch,
                                self.endpoints,
                                &p.realm,
                                worker,
                                l3,
                                self.staging,
                                (now, now),
                                path,
                                local,
                                &mut local_peer,
                                edges,
                            )?
                            .qualified_rx
                        {
                            qualify_packet(self.qualified, self.unavailable);
                        }
                        Ok(())
                    },
                );
            },
        );
        result.finish(count, worker, &info.name, info.ifindex, qid)
    }
}
