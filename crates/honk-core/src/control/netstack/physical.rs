use super::realm_receive::AdmissionUnwind;
use super::*;
use crate::xdp::worker::{PeerAuthority, PeerHold, PeerObservation, PeerPathChanged};
use honk_netstack::wire;

/// Placement and source accounting for these exact bytes. Stack still verifies the packet.
pub(crate) struct PhysicalPacket<'a> {
    bytes: &'a [u8],
    ip: Result<wire::IpPacket, wire::ParseError>,
}

impl<'a> PhysicalPacket<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            ip: wire::parse_ip(bytes),
        }
    }

    pub(crate) fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    pub(crate) fn ip(&self) -> &Result<wire::IpPacket, wire::ParseError> {
        &self.ip
    }

    pub(crate) fn source(&self) -> Option<IpAddr> {
        match &self.ip {
            Ok(ip) => Some(ip.src),
            Err(wire::ParseError::Fragment) => packet_source(self.bytes),
            Err(_) => None,
        }
    }
}

pub(crate) struct RealmRxBatch<'a> {
    owner: &'a PacketScope,
    inner: Option<parking_lot::MutexGuard<'a, ScopeState>>,
    path: crate::xdp::ReturnPath,
    service_at: Instant,
    checked: Option<PeerObservation<'a>>,
    // Indices remain pinned by the scope guard; protocol generation still gets checked on every input.
    last: Option<(usize, usize)>,
}

impl<'a> RealmRxBatch<'a> {
    /// None leaves this packet untouched for ordinary dispatch. The caller flushes before fallback.
    pub(crate) fn receive(
        batch: &mut Option<Self>,
        owner: &'a PacketScope,
        packet: &PhysicalPacket<'_>,
        (ingress_at, service_at): (Instant, Instant),
        path: crate::xdp::ReturnPath,
        peers: &'a PeerAuthority,
        can_batch: impl FnOnce() -> bool,
    ) -> Option<super::super::packet_endpoint::PacketReceive> {
        Self::receive_with(
            batch,
            owner,
            packet,
            service_at,
            path,
            can_batch,
            |stack, peer, checked| {
                let (_, report) = stack.receive_reported(
                    packet.bytes,
                    ReceiveOptions::new(ingress_at, RxMeta::VERIFY)
                        .with_realm(service_at, &mut |_| false),
                    |source, _| {
                        peers
                            .confirm_tcp::<false>(
                                peer,
                                owner.scope(),
                                source,
                                path,
                                ingress_at,
                                checked,
                            )
                            .unwrap_or(false)
                    },
                );
                Ok::<_, std::convert::Infallible>(report)
            },
        )
        .transpose()
        .unwrap()
    }

    /// A moved path retries with the scalar pending-output check, after unlocking the batch.
    pub(crate) fn receive_sharded(
        batch: &mut Option<Self>,
        owner: &'a PacketScope,
        packet: &PhysicalPacket<'_>,
        (ingress_at, service_at): (Instant, Instant),
        path: crate::xdp::ReturnPath,
        peers: &'a PeerAuthority,
        can_batch: impl FnOnce() -> bool,
    ) -> Result<Option<super::super::packet_endpoint::PacketReceive>, PeerPathChanged> {
        Self::receive_with(
            batch,
            owner,
            packet,
            service_at,
            path,
            can_batch,
            |stack, peer, checked| {
                stack.try_receive_realm_tcp(ingress_at, service_at, packet.bytes, |source| {
                    peers.confirm_tcp::<true>(
                        peer,
                        owner.scope(),
                        source,
                        path,
                        ingress_at,
                        checked,
                    )
                })
            },
        )
        .transpose()
    }

    fn receive_with<E>(
        batch: &mut Option<Self>,
        owner: &'a PacketScope,
        packet: &PhysicalPacket<'_>,
        service_at: Instant,
        path: crate::xdp::ReturnPath,
        can_batch: impl FnOnce() -> bool,
        receive: impl FnOnce(
            &mut Stack,
            &PeerHold,
            &mut Option<PeerObservation<'a>>,
        ) -> Result<honk_netstack::ReceiveReport, E>,
    ) -> Option<Result<super::super::packet_endpoint::PacketReceive, E>> {
        use honk_netstack::wire::tcp;

        if batch
            .as_ref()
            .is_some_and(|run| !run.owner.same_owner(owner) || run.path != path)
        {
            return None;
        }
        let ip = packet.ip.as_ref().ok()?;
        if ip.proto != wire::PROTO_TCP {
            return None;
        }
        let (header, _) = tcp::parse(&packet.bytes[ip.payload.clone()]).ok()?;
        if header.flags & (tcp::SYN | tcp::FIN | tcp::RST | tcp::ACK) != tcp::ACK {
            return None;
        }
        let run = batch.get_or_insert_with(|| Self {
            owner,
            inner: Some(owner.0.inner.lock()),
            path,
            service_at,
            checked: None,
            last: None,
        });
        let inner = run
            .inner
            .as_mut()
            .expect("locked receive batch")
            .active_mut()?;
        // No other actor can publish a CPU frame or export a lease while this guard lives.
        // TCP schedules an output poll on every input, including pure ACKs with no wire reply.
        if run.last.is_none()
            && (inner.custody.closing
                || inner.custody.aborted
                || inner.custody.finished
                || inner.protocol.closed_apps != 0
                || inner.protocol.pending_closes != 0
                || inner.protocol.queued != 0
                || inner.custody.source_work.is_host()
                || inner.custody.resources.is_none()
                || inner.protocol.slots.iter().all(Option::is_some))
            || inner
                .custody
                .capture_admission
                .as_ref()
                .is_some_and(|gate| !gate.load(std::sync::atomic::Ordering::Acquire))
        {
            return None;
        }
        let stack = inner.protocol.stack.as_mut()?;
        if stack.has_pending_accept() || stack.poll_timeout().is_some_and(|at| at <= service_at) {
            return None;
        }
        let client = SocketAddr::new(ip.src, header.src_port);
        let destination = SocketAddr::new(ip.dst, header.dst_port);
        let admitted = |slot: &FlowSlot| {
            slot.client == client
                && slot.destination == destination
                && slot.app_open
                && slot.rx_admitted
                && !slot.retiring
                && stack.tcp_state(slot.id) == Some(honk_netstack::TcpState::Established)
        };
        let (flow_index, peer_index) = match run.last {
            Some((flow, peer)) if inner.protocol.slots[flow].as_ref().is_some_and(admitted) => {
                (flow, peer)
            }
            _ => {
                let flow = inner
                    .protocol
                    .slots
                    .iter()
                    .position(|slot| slot.as_ref().is_some_and(admitted))?;
                let peer = inner.protocol.physical.tables.sources
                    [..inner.protocol.physical.peer_end]
                    .iter()
                    .position(|entry| {
                        entry.as_ref().is_some_and(|peer| {
                            peer.address() == ip.src
                                && peer.learned()
                                && peer.original_path() == path
                        })
                    })?;
                (flow, peer)
            }
        };
        let slot = inner.protocol.slots[flow_index]
            .as_ref()
            .expect("pinned flow slot");
        let id = slot.id;
        let peer = inner.protocol.physical.tables.sources[peer_index]
            .as_ref()
            .expect("pinned physical peer");
        if !can_batch() {
            return None;
        }
        let _unwind = AdmissionUnwind(inner.custody.capture_admission.as_deref());
        let report = match receive(stack, peer, &mut run.checked) {
            Ok(report) => report,
            Err(reason) => return Some(Err(reason)),
        };
        run.service_at = service_at;
        run.last = Some((flow_index, peer_index));
        let original =
            (report.outcome == honk_netstack::ReceiveOutcome::TcpAccepted(id)).then_some(slot);
        Some(Ok(ProtocolCore::receive_from_slot(report, original)))
    }
}

impl Drop for RealmRxBatch<'_> {
    fn drop(&mut self) {
        let mut inner = self.inner.take().expect("locked receive batch");
        if std::thread::panicking() {
            if let Some(gate) = &inner.capture_admission {
                gate.store(false, std::sync::atomic::Ordering::SeqCst);
            }
        } else if self.last.is_some() {
            inner
                .active_mut()
                .expect("admitted RX batch")
                .advance(self.service_at);
            self.owner.0.finish_with(inner, None);
        }
    }
}

pub(super) struct PeerCapacity {
    pub(super) sources: usize,
    pub(super) outputs: usize,
}

impl PeerCapacity {
    pub(super) fn new(
        aliases: usize,
        frames: usize,
        worker: usize,
        workers: usize,
        capture: bool,
    ) -> io::Result<Self> {
        if !capture {
            return Ok(Self {
                sources: 0,
                outputs: 0,
            });
        }
        let sources = aliases
            .checked_mul(2)
            .and_then(|n| n.checked_add(frames))
            .and_then(|n| n.checked_add(128 / workers + usize::from(worker < 128 % workers)))
            .and_then(|n| n.checked_add(if worker == 0 { 64 } else { 0 }))
            .ok_or_else(|| invalid("peer retention capacity overflow"))?
            .min(4096);
        Ok(Self {
            sources,
            outputs: frames,
        })
    }

    pub(super) fn bytes(&self, frames: usize) -> Option<usize> {
        self.sources
            .checked_add(self.outputs)?
            .checked_mul(size_of::<Option<PeerHold>>())?
            .checked_add(frames.checked_mul(size_of::<Option<Quote>>())?)
    }
}

pub(super) struct PeerTables {
    pub(super) quotes: Box<[Option<Quote>]>,
    pub(super) holds: Box<[Option<PeerHold>]>,
    pub(super) sources: Box<[Option<PeerHold>]>,
}

impl PeerTables {
    pub(super) fn new(layout: &ScopeFrameLayout) -> Self {
        Self {
            quotes: vec![None; layout.config.tx_capacity].into_boxed_slice(),
            holds: (0..layout.peer_capacity.outputs).map(|_| None).collect(),
            sources: (0..layout.peer_capacity.sources).map(|_| None).collect(),
        }
    }
}

pub(super) struct PhysicalState {
    pub(super) tables: PeerTables,
    pub(super) local_pending: Vec<FlowId>,
    // Holes below this bound retain their indices.
    pub(super) peer_end: usize,
    pub(super) fragment_peers: Box<[Option<FragmentPeer>]>,
    pub(super) fragment_peer_count: usize,
}

impl PhysicalState {
    pub(super) fn new(tables: PeerTables, fragment_slots: usize) -> Self {
        Self {
            tables,
            local_pending: Vec::new(),
            peer_end: 0,
            fragment_peers: (0..fragment_slots).map(|_| None).collect(),
            fragment_peer_count: 0,
        }
    }
}

pub(super) type Reassembled = Option<(
    honk_netstack::OwnedPacket,
    Option<crate::xdp::worker::PeerHold>,
)>;

pub(super) fn output_obligation(
    packet: &[u8],
    fragment: Option<honk_netstack::FragmentInfo>,
) -> Option<Quote> {
    use honk_netstack::wire;
    if let Some(reply) = wire::icmp::parse_quoted(packet) {
        return Some(Quote {
            source: reply.dst,
            destination: reply.src,
            protocol: reply.proto,
            ports: Some((reply.dst_port, reply.src_port)),
        });
    }
    if let Ok(ip) = wire::parse_ip(packet) {
        if matches!(ip.proto, wire::PROTO_ICMP | wire::PROTO_ICMPV6)
            && let Some(quote) = packet[ip.payload]
                .get(8..)
                .and_then(wire::icmp::parse_quoted)
        {
            return Some(Quote {
                source: quote.src,
                destination: quote.dst,
                protocol: quote.proto,
                ports: Some((quote.src_port, quote.dst_port)),
            });
        }
        return fragment.map(|f| Quote {
            source: f.identity.src,
            destination: f.identity.dst,
            protocol: f.identity.proto,
            ports: None,
        });
    }
    // Only generated UDP replies fragment. Noninitial fragments have no ports.
    let (destination, source) = wire::packet_addresses(packet).ok()?;
    let ports = wire::icmp::quote_metadata(packet)
        .and_then(|q| q.ports)
        .map(|(s, d)| (d, s));
    Some(Quote {
        source,
        destination,
        protocol: wire::PROTO_UDP,
        ports,
    })
}

impl PacketScope {
    pub(crate) fn peer_hold(&self, address: IpAddr) -> Option<crate::xdp::worker::PeerHold> {
        self.0
            .protocol()?
            .physical
            .tables
            .sources
            .iter()
            .flatten()
            .find(|peer| peer.address() == address)
            .cloned()
    }

    pub(crate) fn reassemble_for_dispatch_with_peer(
        &self,
        packet: &[u8],
        ingress_at: Instant,
        service_at: Instant,
        peer: Option<crate::xdp::worker::PeerHold>,
    ) -> Result<Reassembled, DropReason> {
        self.0
            .with(|inner| {
                inner.reassemble_for_dispatch_with_peer(packet, ingress_at, service_at, peer)
            })
            .unwrap_or(Err(DropReason::Stale))
    }

    pub(in crate::control) fn receive_realm_timed(
        &self,
        packet: &PhysicalPacket<'_>,
        ingress_at: Instant,
        service_at: Instant,
        admission: &mut Option<super::super::packet_endpoint::EndpointAdmission>,
        check_output: bool,
        on_source: impl FnMut(
            honk_netstack::ValidatedSource,
            bool,
        ) -> Option<crate::xdp::worker::PeerHold>,
    ) -> io::Result<Received> {
        self.0
            .with_silent(|inner| {
                inner.receive_realm_timed(
                    self,
                    (packet.bytes, packet.source()),
                    ingress_at,
                    service_at,
                    admission,
                    check_output,
                    on_source,
                )
            })
            .unwrap_or_else(|| Err(closed()))
    }

    pub(crate) fn retains_gateway_work(
        &self,
        client: SocketAddr,
        destination: SocketAddr,
        protocol: u8,
    ) -> bool {
        use honk_netstack::wire::PROTO_TCP;
        let local_work = |local: &local::LocalShared| {
            (protocol == PROTO_TCP && self.retains_tcp(client, destination))
                || local.retains_gateway_work(client, destination, protocol)
        };
        if let Some(local) = self.0.local.get() {
            return local_work(local);
        }
        let state = self.0.inner.lock();
        let Some(inner) = state.active() else {
            drop(state);
            return local_work(self.0.local.get().expect("local protocol owner"));
        };
        #[cfg(feature = "packet-ebpf")]
        if protocol == honk_netstack::wire::PROTO_UDP
            && inner
                .host_process
                .as_ref()
                .is_some_and(|host| host.udp.find(client, destination).is_some())
        {
            return true;
        }
        (protocol == PROTO_TCP && state.retains_tcp(client, destination, None))
            || inner
                .stack
                .as_ref()
                .is_some_and(|s| s.retains_packet_obligation(client, destination, protocol))
            || inner
                .physical
                .tables
                .quotes
                .iter()
                .flatten()
                .any(|q| q.retains(client, destination, protocol))
    }
}

impl Inner {
    pub(super) fn reassemble_for_dispatch_with_peer(
        &mut self,
        packet: &[u8],
        ingress_at: Instant,
        service_at: Instant,
        peer: Option<crate::xdp::worker::PeerHold>,
    ) -> Result<Reassembled, DropReason> {
        if self.custody.worker != 0 {
            return Err(DropReason::NotForUs);
        }
        if self.custody.aborted
            || self
                .custody
                .capture_admission
                .as_ref()
                .is_some_and(|admission| !admission.load(std::sync::atomic::Ordering::Acquire))
        {
            return Err(DropReason::Stale);
        }
        self.advance(service_at);
        self.reap_peers();
        if let Some(peer) = peer.as_ref().filter(|peer| peer.learned()) {
            if honk_netstack::wire::packet_addresses(packet)
                .ok()
                .map(|(source, _)| source)
                != Some(peer.address())
            {
                return Err(DropReason::NotForUs);
            }
            self.remember_peer(peer);
        }
        let input = packet;
        let (packet, fragment, failure) = match self
            .stack
            .as_mut()
            .ok_or(DropReason::Stale)?
            .reassemble_for_dispatch(ingress_at, service_at, packet)
        {
            Ok(report) => (report.packet, report.fragment, None),
            Err(error) => match error.fragment {
                Some(fragment) => (None, fragment, Some(error.reason)),
                None => return Err(error.reason),
            },
        };
        if fragment.incarnation.is_none() {
            return match packet {
                Some(packet) => Ok(Some((packet, peer))),
                None => match failure {
                    Some(reason) => Err(reason),
                    None => Ok(None),
                },
            };
        }
        let previous = if self.physical.fragment_peer_count == 0 {
            None
        } else {
            self.physical.fragment_peers.iter().position(|entry| {
                entry
                    .as_ref()
                    .is_some_and(|entry| entry.info.incarnation == fragment.incarnation)
            })
        };
        if peer.is_none() && previous.is_none() {
            return match packet {
                Some(packet) => Ok(Some((packet, None))),
                None => match failure {
                    Some(reason) => Err(reason),
                    None => Ok(None),
                },
            };
        }
        let is_offset_zero =
            super::fragment_peer::fragment_offset_zero(&[input]).ok_or(DropReason::Malformed)?;
        let mut entry = match previous {
            Some(index) => {
                self.physical.fragment_peer_count -= 1;
                self.physical.fragment_peers[index]
                    .take()
                    .expect("exact fragment return snapshot")
            }
            None => FragmentPeer::new(fragment, None),
        };
        let poisoned = entry.observe(fragment, is_offset_zero, peer).is_err();
        self.reap_fragment_peers();
        if let Some(packet) = packet {
            if poisoned {
                return Err(DropReason::NotForUs);
            }
            return Ok(Some((packet, entry.peer)));
        }
        if self
            .stack
            .as_ref()
            .expect("live reassembler")
            .retains_fragment(fragment)
        {
            let cell = self
                .physical
                .fragment_peers
                .iter_mut()
                .find(|cell| cell.is_none())
                .ok_or(DropReason::Capacity)?;
            *cell = Some(entry);
            self.physical.fragment_peer_count += 1;
        }
        if poisoned {
            return Err(DropReason::NotForUs);
        }
        match failure {
            Some(reason) => Err(reason),
            None => Ok(None),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn receive_realm_timed(
        &mut self,
        scope: &PacketScope,
        (packet, source): (&[u8], Option<IpAddr>),
        ingress_at: Instant,
        service_at: Instant,
        admission: &mut Option<super::super::packet_endpoint::EndpointAdmission>,
        check_output: bool,
        mut on_source: impl FnMut(
            honk_netstack::ValidatedSource,
            bool,
        ) -> Option<crate::xdp::worker::PeerHold>,
    ) -> io::Result<Received> {
        self.advance(service_at);
        self.reap_peers();
        let pending = check_output && self.pending_source_output(source);
        let has_peer_slot = source.is_some_and(|address| self.peer_cell(address).is_some());
        let mut peer = None;
        let (rx, report) = self.receive_checked(
            packet,
            RxMeta::VERIFY,
            ingress_at,
            service_at,
            Some(admission),
            |source| {
                peer = on_source(source, pending);
                if peer.as_ref().is_some_and(|peer| peer.learned()) && !has_peer_slot {
                    peer.take();
                }
                peer.is_some()
            },
        );
        if let Some(hold) = peer.as_ref().filter(|peer| peer.learned()) {
            // SourceWork carries the datagram's own pin. The local table only needs
            // a copy for protocol or output work, including not-yet-published obligations.
            let packet_only = matches!(rx, Rx::Transparent { .. })
                && self
                    .local_peers
                    .as_ref()
                    .is_some_and(|local| !local.retains(hold.address()))
                && !self.stack.as_ref().is_some_and(Stack::has_pending_sources);
            if !packet_only {
                self.remember_peer(hold);
            }
            if let honk_netstack::ReceiveOutcome::TcpNew(id) = report.outcome
                && let Some(slot) = self.slot(id)
            {
                slot.source_mac = Some(hold.original_path().mac);
            }
        }
        self.advance(service_at);
        // Shutdown can abort the scope as soon as this receive releases its lock.
        let physical = match &rx {
            Rx::Transparent { src, .. }
            | Rx::TransparentOwned { src, .. }
            | Rx::TransparentSplit { src, .. } => {
                let work = if scope.is_local() {
                    let Some(work) = scope.local_source_work(*src)? else {
                        return Ok((
                            Rx::Dropped(DropReason::Stale),
                            self.receive_result(report),
                            None,
                        ));
                    };
                    work
                } else {
                    SourceWork::plain(scope, &mut self.custody, *src)?
                };
                Some(match peer.filter(|peer| peer.learned()) {
                    Some(peer) => work.with_peer(peer),
                    None => work,
                })
            }
            _ => None,
        };
        Ok((rx, self.receive_result(report), physical))
    }
}

impl Inner {
    pub(super) fn remember_peer(&mut self, hold: &crate::xdp::worker::PeerHold) {
        if !hold.learned() {
            return;
        }
        if let Some(index) = self.peer_cell(hold.address()) {
            if let Some(local) = &mut self.local_peers {
                local.install_peer(hold.address(), index);
            }
            self.physical.tables.sources[index] = Some(hold.clone());
            self.physical.peer_end = self.physical.peer_end.max(index + 1);
        }
    }

    pub(super) fn reap_peers(&mut self) {
        self.reap_fragment_peers();
        if self.local_peers.is_some() {
            return;
        }
        for i in 0..self.protocol.physical.peer_end {
            if let Some(held) = &self.protocol.physical.tables.sources[i]
                && !self.protocol.retains_source(held.address())
                && !self.custody.source_work.retains_address(held.address())
            {
                self.protocol.physical.tables.sources[i] = None;
            }
        }
        while self.protocol.physical.peer_end != 0
            && self.protocol.physical.tables.sources[self.protocol.physical.peer_end - 1].is_none()
        {
            self.protocol.physical.peer_end -= 1;
        }
    }

    pub(super) fn reap_fragment_peers(&mut self) {
        let core = &mut self.protocol;
        if core.physical.fragment_peer_count == 0 {
            return;
        }
        let stack = core.stack.as_ref();
        for entry in &mut core.physical.fragment_peers {
            if entry
                .as_ref()
                .is_some_and(|entry| !stack.is_some_and(|stack| stack.retains_fragment(entry.info)))
            {
                entry.take();
                core.physical.fragment_peer_count -= 1;
            }
        }
    }
}

impl Inner {
    pub(super) fn retain_output(
        &mut self,
        index: usize,
        target: OutputTarget,
        obligation: Option<Quote>,
        fragment: Option<honk_netstack::FragmentInfo>,
    ) {
        if target.slot.is_none() {
            self.pin_gateway_output(index, target.address, obligation);
        }
        let held = if fragment.is_none() && index < self.physical.tables.holds.len() {
            self.output_peer(target).cloned()
        } else {
            None
        };
        let state = &mut self.protocol.physical;
        if let Some(output) = state.tables.holds.get_mut(index) {
            *output = match fragment {
                Some(info) if state.fragment_peer_count != 0 => state
                    .fragment_peers
                    .iter()
                    .flatten()
                    .find(|peer| {
                        info.incarnation.is_some() && peer.info.incarnation == info.incarnation
                    })
                    .and_then(|peer| peer.peer.clone()),
                Some(_) => None,
                None => held,
            };
        }
    }
}

impl PacketDriver {
    /// A failed synchronous device round can enter asynchronous teardown before service resumes.
    pub(crate) fn interrupt_turn(&mut self, cx: &Context<'_>) {
        if let Some(owner) = &mut self.local {
            owner.turn = local::LocalTurn::Idle;
            owner.inner.turn_needs_scan = None;
            cx.waker().wake_by_ref();
            return;
        }
        let mut inner = self.scope.0.inner.lock();
        if let Some(active) = inner.active_mut()
            && active.turn_needs_scan.take().is_some()
        {
            register(&mut active.output_waker, cx.waker());
            drop(inner);
            // Even a clean output scan may have advanced a protocol deadline since the last arm.
            cx.waker().wake_by_ref();
        }
    }
}

pub(crate) const CAPTURE_WIDE_BULK_FRAMES: usize = 256;
pub(crate) const SCOPE_BULK_TIERS: [usize; 3] = [448, 384, CAPTURE_WIDE_BULK_FRAMES];

#[cfg(test)]
mod fragment_tests;
