use super::*;
#[cfg(target_os = "linux")]
use crate::control::netstack::direct_reply::ReplyDelivery;

#[cfg(target_os = "linux")]
mod direct;
#[cfg(target_os = "linux")]
pub(in crate::control::netstack) use direct::PhysicalReceipts;

pub(super) struct ReplyRoute {
    pub source: SocketAddr,
    pub client: SocketAddr,
    #[cfg(target_os = "linux")]
    pub peer: Option<PeerHold>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct ReplyId {
    index: u8,
    generation: u64,
}

#[derive(Default)]
enum Phase {
    #[default]
    Empty,
    Queued,
    Claimed,
    #[cfg(target_os = "linux")]
    Emitting,
    // The waiter left after claim. Only the owner can release this generation.
    Detached(#[cfg(target_os = "linux")] Option<Arc<dyn ReplyDelivery>>),
    Done(io::Result<usize>),
}

#[derive(Default)]
struct Slot {
    generation: u64,
    phase: Phase,
    route: Option<ReplyRoute>,
    payload: Vec<u8>,
    storage: Option<MemoryReservation>,
    waiter: Option<Waker>,
    // Enrolled alongside its predecessor by one batch waiter, under the FIFO lock.
    follows: bool,
}

impl Slot {
    fn discard_storage(&mut self) {
        self.payload = Vec::new();
        self.storage = None;
    }
}

pub(super) struct Replies {
    slots: Box<[Slot]>,
    free: Vec<u8>,
    fifo: VecDeque<u8>,
    pub(super) room: Vec<(usize, Waker)>,
    live_bytes: usize,
    cached_bytes: usize,
    cache_cap: usize,
    live_cap: usize,
    closed: bool,
    previous_failed: bool,
}

impl Replies {
    pub(super) fn metadata_bytes(slots: usize) -> Option<usize> {
        slots.checked_mul(size_of::<Slot>() + 2 * size_of::<u8>() + size_of::<(usize, Waker)>())
    }

    pub(super) fn new(slots: usize, live_cap: usize, cache_cap: usize) -> Self {
        const { assert!(UDP_FRAMES == u8::MAX as usize + 1) };
        Self {
            slots: (0..slots).map(|_| Slot::default()).collect(),
            free: (0..slots).rev().map(|i| i as u8).collect(),
            fifo: VecDeque::with_capacity(slots),
            room: Vec::with_capacity(slots),
            live_bytes: 0,
            cached_bytes: 0,
            cache_cap,
            live_cap,
            closed: false,
            previous_failed: false,
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn retains(&self, matches: impl Fn(&ReplyRoute) -> bool) -> bool {
        self.free.len() != self.slots.len()
            && self
                .slots
                .iter()
                .filter_map(|s| s.route.as_ref())
                .any(matches)
    }

    pub(super) fn claim_prefix(
        &mut self,
        shared: &LocalShared,
        inner: &Inner,
        ids: &mut [ReplyId; honk_netstack::MAX_USO_TX],
    ) -> usize {
        let (route, first) = self.packet(ids[0]);
        if !inner.cpu_tx_caps.uso(route.client.is_ipv6()) {
            return 1;
        }
        let mut payloads = [first; honk_netstack::MAX_USO_TX];
        let mut n = 1;
        for &index in self.fifo.iter().take(payloads.len() - 1) {
            let slot = &self.slots[usize::from(index)];
            let next = slot.route.as_ref().unwrap();
            if next.source != route.source || next.client != route.client {
                break;
            }
            payloads[n] = &slot.payload;
            n += 1;
        }
        let (count, _) = inner.udp_prefix(route.client, &payloads[..n], true);
        for id in &mut ids[1..count] {
            *id = self.claim(shared).expect("peeked reply");
        }
        count
    }

    #[cfg(target_os = "linux")]
    fn wait_for_room(&mut self, index: usize, waker: &Waker) {
        if let Some((_, old)) = self.room.iter_mut().find(|(i, _)| *i == index) {
            old.clone_from(waker);
        } else {
            debug_assert!(self.room.len() < UDP_FRAMES);
            self.room.push((index, waker.clone()));
        }
    }

    fn poll_ready(&mut self, id: ReplyId, cx: Option<&Context<'_>>) -> Poll<()> {
        let slot = &mut self.slots[usize::from(id.index)];
        let closed = self.closed;
        #[cfg(target_os = "linux")]
        let closed = closed && !matches!(slot.phase, Phase::Emitting);
        if closed || slot.generation != id.generation || matches!(slot.phase, Phase::Done(_)) {
            return Poll::Ready(());
        }
        if let Some(cx) = cx {
            register(&mut slot.waiter, cx.waker());
        } else {
            // Upstream can win a select after this task registered on the same generation.
            slot.waiter = None;
        }
        Poll::Pending
    }

    fn poll_receipt(
        &mut self,
        shared: &LocalShared,
        id: ReplyId,
        cx: Option<&Context<'_>>,
    ) -> Poll<io::Result<usize>> {
        std::task::ready!(self.poll_ready(id, cx));
        let slot = &mut self.slots[usize::from(id.index)];
        Poll::Ready(if slot.generation != id.generation {
            Err(shared.reply_closed())
        } else if matches!(slot.phase, Phase::Done(_)) {
            let Phase::Done(result) = std::mem::take(&mut slot.phase) else {
                unreachable!()
            };
            self.free.push(id.index);
            result
        } else {
            self.cancel(shared, id);
            Err(shared.reply_closed())
        })
    }

    fn enqueue(
        &mut self,
        shared: &LocalShared,
        sender: &DatagramSender,
        payload: &[u8],
        client: SocketAddr,
    ) -> io::Result<(ReplyId, bool)> {
        if self.closed {
            return Err(shared.reply_closed());
        }
        let Some(&index) = self
            .free
            .last()
            .filter(|_| payload.len() <= self.live_cap - self.live_bytes)
        else {
            shared.udp_queue_full.fetch_add(1, Ordering::Relaxed);
            return Err(capacity());
        };
        let slot = &mut self.slots[usize::from(index)];
        let generation = slot.generation.checked_add(1).ok_or_else(capacity)?;
        self.cached_bytes -= slot.payload.capacity();
        if slot.payload.capacity() < payload.len() {
            slot.discard_storage();
            let memory = shared
                .reserve(payload.len())
                .or_else(|| {
                    self.drain_cached();
                    shared.reserve(payload.len())
                })
                .ok_or_else(capacity)?;
            let slot = &mut self.slots[usize::from(index)];
            slot.payload = Vec::with_capacity(payload.len());
            slot.storage = Some(memory);
        }
        let slot = &mut self.slots[usize::from(index)];
        slot.payload.extend_from_slice(payload);
        slot.route = Some(ReplyRoute {
            source: sender.source,
            client,
            #[cfg(target_os = "linux")]
            peer: sender
                .packet_source
                .as_ref()
                .and_then(SourceWork::peer)
                .cloned(),
        });
        slot.generation = generation;
        slot.follows = false;
        slot.phase = Phase::Queued;
        self.free.pop();
        self.live_bytes += payload.len();
        let wake = self.fifo.is_empty();
        self.fifo.push_back(index);
        if wake {
            shared.has_replies.store(true, Ordering::Release);
        }
        Ok((ReplyId { index, generation }, wake))
    }

    pub(super) fn claim(&mut self, shared: &LocalShared) -> Option<ReplyId> {
        let index = self.fifo.pop_front()?;
        if self.fifo.is_empty() {
            shared.has_replies.store(false, Ordering::Release);
        }
        let slot = &mut self.slots[usize::from(index)];
        debug_assert!(matches!(slot.phase, Phase::Queued));
        slot.phase = Phase::Claimed;
        Some(ReplyId {
            index,
            generation: slot.generation,
        })
    }

    pub(super) fn packet(&self, id: ReplyId) -> (&ReplyRoute, &[u8]) {
        let slot = &self.slots[usize::from(id.index)];
        debug_assert_eq!(slot.generation, id.generation);
        (
            slot.route.as_ref().expect("live reply route"),
            &slot.payload,
        )
    }

    fn release_packet(&mut self, index: u8) {
        let slot = &mut self.slots[usize::from(index)];
        slot.route = None;
        self.live_bytes -= slot.payload.len();
        slot.payload.clear();
        if !self.closed
            && slot.payload.capacity() <= self.cache_cap.saturating_sub(self.cached_bytes)
        {
            self.cached_bytes += slot.payload.capacity();
        } else {
            slot.discard_storage();
        }
    }

    pub(super) fn drain_cached(&mut self) {
        for slot in &mut self.slots {
            if matches!(slot.phase, Phase::Empty | Phase::Done(_)) {
                slot.discard_storage();
            }
        }
        self.cached_bytes = 0;
    }

    pub(super) fn refused_follower(&self, id: ReplyId) -> bool {
        self.previous_failed && self.slots[usize::from(id.index)].follows
    }

    pub(super) fn finish(&mut self, id: ReplyId, result: io::Result<usize>) -> Option<Waker> {
        assert_eq!(self.slots[usize::from(id.index)].generation, id.generation);
        self.previous_failed = result.is_err();
        self.release_packet(id.index);
        let slot = &mut self.slots[usize::from(id.index)];
        match slot.phase {
            Phase::Claimed => slot.phase = Phase::Done(result),
            #[cfg(target_os = "linux")]
            Phase::Emitting => slot.phase = Phase::Done(result),
            #[cfg(target_os = "linux")]
            Phase::Detached(Some(_)) => unreachable!("delivery not collected"),
            Phase::Detached(..) => {
                slot.phase = Phase::Empty;
                self.free.push(id.index);
            }
            _ => unreachable!("owner must hold the original claim"),
        }
        slot.waiter.take()
    }

    fn cancel(&mut self, shared: &LocalShared, id: ReplyId) -> bool {
        let slot = &mut self.slots[usize::from(id.index)];
        if slot.generation != id.generation {
            return false;
        }
        slot.waiter = None;
        match slot.phase {
            Phase::Queued => {
                let pos = self
                    .fifo
                    .iter()
                    .position(|&i| i == id.index)
                    .expect("queued reply");
                self.fifo.remove(pos);
                shared
                    .has_replies
                    .store(!self.fifo.is_empty(), Ordering::Release);
                self.release_packet(id.index);
                self.slots[usize::from(id.index)].phase = Phase::Empty;
                self.free.push(id.index);
                pos == 0
            }
            Phase::Claimed => {
                slot.phase = Phase::Detached(
                    #[cfg(target_os = "linux")]
                    None,
                );
                false
            }
            #[cfg(target_os = "linux")]
            Phase::Emitting => {
                slot.phase = Phase::Detached(None);
                false
            }
            Phase::Done(_) => {
                slot.phase = Phase::Empty;
                self.free.push(id.index);
                false
            }
            Phase::Empty | Phase::Detached(..) => false,
        }
    }

    fn close(&mut self, shared: &LocalShared) -> [Option<Waker>; UDP_FRAMES] {
        self.closed = true;
        self.fifo.clear();
        shared.has_replies.store(false, Ordering::Release);
        self.cached_bytes = 0;
        std::array::from_fn(|i| {
            let slot = self.slots.get_mut(i)?;
            if matches!(slot.phase, Phase::Empty | Phase::Queued | Phase::Done(_)) {
                if matches!(slot.phase, Phase::Queued) {
                    self.live_bytes -= slot.payload.len();
                    slot.phase = Phase::Empty;
                    self.free.push(i as u8);
                }
                slot.discard_storage();
                slot.route = None;
            }
            slot.waiter.take()
        })
    }
}

#[cfg(target_os = "linux")]
struct ClaimedReply {
    id: ReplyId,
    route: ReplyRoute,
    payload: Vec<u8>,
    follows: bool,
    result: Option<io::Result<usize>>,
    output: Option<usize>,
}

#[cfg(target_os = "linux")]
pub(crate) struct ReplyBatch<'a> {
    scope: &'a PacketScope,
    shared: &'a LocalShared,
    claims: [Option<ClaimedReply>; honk_netstack::MAX_TX_BURST],
    len: usize,
    used: usize,
    previous_failed: bool,
    peer_cache: Option<crate::xdp::worker::CheckedReplyPath>,
    updating: Option<(IpAddr, SourceUpdate<'a>)>,
    first_output: usize,
}

#[cfg(target_os = "linux")]
impl PacketDriver {
    pub(crate) fn enable_generated_udp(&mut self) {
        self.local
            .as_mut()
            .expect("physical local driver")
            .generated_udp = true;
    }

    pub(crate) fn pending_udp_scope(&self) -> Option<PacketScope> {
        let owner = self.local.as_ref()?;
        if !owner.generated_udp
            || owner.inner.custody.closing
            || owner.inner.custody.finished
            || !self
                .scope
                .0
                .local
                .get()?
                .has_replies
                .load(Ordering::Acquire)
            || owner.inner.queue_offset(Some(TxClass::Bulk)).is_some()
            || owner.inner.stack.as_ref()?.has_udp_fragments()
        {
            return None;
        }
        Some(self.scope.clone())
    }
}

#[cfg(target_os = "linux")]
impl PacketScope {
    // The device owner services generated CQ and queued returns only after this batch.
    // Producers, cancellation and close may run during encoding.
    pub(crate) fn with_udp_replies<T>(
        &self,
        limit: usize,
        work: impl FnOnce(&mut ReplyBatch<'_>) -> T,
    ) -> T {
        let shared = self.0.local.get().expect("local output scope");
        let mut replies = shared.replies.lock();
        let len = replies
            .fifo
            .len()
            .min(limit)
            .min(honk_netstack::MAX_TX_BURST);
        let previous_failed = replies.previous_failed;
        let mut claims = [const { None }; honk_netstack::MAX_TX_BURST];
        for cell in &mut claims[..len] {
            let id = replies.claim(shared).expect("counted reply");
            let slot = &mut replies.slots[usize::from(id.index)];
            slot.phase = Phase::Emitting;
            let route = slot.route.as_mut().expect("queued route");
            *cell = Some(ClaimedReply {
                id,
                // The slot keeps the tuple visible until finish, including while detached.
                route: ReplyRoute {
                    source: route.source,
                    client: route.client,
                    peer: route.peer.take(),
                },
                payload: std::mem::take(&mut slot.payload),
                follows: slot.follows,
                result: None,
                output: None,
            });
        }
        drop(replies);
        let mut batch = ReplyBatch {
            scope: self,
            shared,
            claims,
            len,
            used: 0,
            previous_failed,
            peer_cache: None,
            updating: None,
            first_output: 0,
        };
        work(&mut batch)
    }
}

#[cfg(target_os = "linux")]
enum ReplyNotice {
    Wake(Waker),
    Detached(Arc<dyn ReplyDelivery>, Option<usize>),
}

#[cfg(target_os = "linux")]
impl Drop for ReplyBatch<'_> {
    fn drop(&mut self) {
        if self.len == 0 {
            return;
        }
        let shared = self.shared;
        self.flush_outputs();
        self.updating.take();
        let mut wakes = [const { None }; honk_netstack::MAX_TX_BURST];
        let mut replies = shared.replies.lock();
        let closed = replies.closed;
        let mut released = self.used != 0;
        for (i, cell) in self.claims[..self.len].iter_mut().enumerate().rev() {
            let claim = cell.as_mut().expect("original batch claim");
            let slot = &mut replies.slots[usize::from(claim.id.index)];
            slot.payload = std::mem::take(&mut claim.payload);
            if i >= self.used {
                let claim = cell.take().unwrap();
                match &mut slot.phase {
                    Phase::Emitting if !closed => {
                        slot.route = Some(claim.route);
                        slot.phase = Phase::Queued;
                        replies.fifo.push_front(claim.id.index);
                    }
                    Phase::Emitting => {
                        replies.release_packet(claim.id.index);
                        let slot = &mut replies.slots[usize::from(claim.id.index)];
                        slot.phase = Phase::Done(Err(shared.reply_closed()));
                        wakes[i] = slot.waiter.take().map(ReplyNotice::Wake);
                        released = true;
                    }
                    Phase::Detached(delivery) => {
                        wakes[i] = delivery
                            .take()
                            .map(|view| ReplyNotice::Detached(view, None));
                        replies.release_packet(claim.id.index);
                        replies.slots[usize::from(claim.id.index)].phase = Phase::Empty;
                        replies.free.push(claim.id.index);
                        released = true;
                    }
                    _ => unreachable!("unresolved claim still belongs to the worker"),
                }
            }
        }
        // GeneratedTx publishes its completed prefix before its caller unwinds into this guard.
        // An interrupted current claim is ambiguous: never replay it or report success.
        for (cell, wake) in self.claims[..self.used].iter_mut().zip(&mut wakes) {
            let claim = cell.take().unwrap();
            let slot = &mut replies.slots[usize::from(claim.id.index)];
            let delivery = if let Phase::Detached(view) = &mut slot.phase {
                view.take()
            } else {
                None
            };
            if delivery.is_some() {
                // The original source task left during publication. Consume its real Done receipt here.
                slot.phase = Phase::Emitting;
            }
            let waiter = replies.finish(
                claim.id,
                claim
                    .result
                    .unwrap_or_else(|| Err(io::Error::other("UDP reply publication interrupted"))),
            );
            *wake = if let Some(view) = delivery {
                let Poll::Ready(result) = replies.poll_receipt(shared, claim.id, None) else {
                    unreachable!("finished reply receipt")
                };
                Some(ReplyNotice::Detached(view, result.ok()))
            } else {
                waiter.map(ReplyNotice::Wake)
            };
        }
        let queued = !replies.fifo.is_empty();
        shared.has_replies.store(queued, Ordering::Release);
        let room = released && !replies.room.is_empty();
        drop(replies);
        let mut outcome = Ok(());
        if room {
            outcome = catch_unwind(AssertUnwindSafe(|| shared.wake_room()));
        }
        for notice in wakes.into_iter().flatten() {
            outcome = outcome.and(catch_unwind(AssertUnwindSafe(|| match notice {
                ReplyNotice::Wake(waker) => waker.wake(),
                ReplyNotice::Detached(view, Some(bytes)) => view.published(1, bytes),
                ReplyNotice::Detached(_, None) => (),
            })));
        }
        if self.used != 0 && queued {
            outcome = outcome.and(catch_unwind(AssertUnwindSafe(|| shared.wake.wake())));
        }
        if !std::thread::panicking() {
            resume_wake_panic(outcome);
        }
    }
}

#[cfg(target_os = "linux")]
impl ReplyBatch<'_> {
    // The FIFO still owns each exact tuple, and SourceUpdate covers this IP. Transfer
    // the run before either protection ends, including a publisher's interrupted head.
    fn flush_outputs(&mut self) {
        let start = std::mem::replace(&mut self.first_output, self.used);
        let mut view = None;
        for claim in self.claims[start..self.used].iter().flatten() {
            if let Some(index) = claim.output {
                let Some(retained) = &self.shared.retained else {
                    continue;
                };
                let route = &claim.route;
                view.get_or_insert_with(|| retained.lock()).pin_output(
                    index,
                    route.client.ip(),
                    Some(Quote {
                        source: route.client.ip(),
                        destination: route.source.ip(),
                        protocol: honk_netstack::wire::PROTO_UDP,
                        ports: Some((route.client.port(), route.source.port())),
                    }),
                );
            }
        }
    }

    pub(crate) fn queued(&self) -> usize {
        self.len - self.used
    }

    pub(crate) fn head(
        &mut self,
        driver: &PacketDriver,
    ) -> io::Result<(crate::xdp::ReturnPath, bool, usize)> {
        let claim = self.claims[self.used].as_ref().expect("queued reply");
        if self.shared.shutdown.load(Ordering::Acquire) != 0
            || (self.previous_failed && claim.follows)
        {
            return Err(closed());
        }
        let route = &claim.route;
        let addr = route.client.ip();
        let owner = driver.local.as_ref().expect("local UDP driver");
        let path = route
            .peer
            .as_ref()
            .or_else(|| owner.inner.peer_hold_at(addr))
            .and_then(|peer| peer.cached_reply_path(self.scope.scope(), addr, &mut self.peer_cache))
            .ok_or_else(|| invalid("UDP reply lost its admitted physical peer"))?;
        Ok((
            path,
            addr.is_ipv6(),
            honk_netstack::wire::ip_header_len(addr.is_ipv6()) + 8 + claim.payload.len(),
        ))
    }

    pub(crate) fn reject(&mut self, error: io::Error) {
        self.claims[self.used]
            .as_mut()
            .expect("rejected head")
            .result = Some(Err(error));
        self.used += 1;
        self.previous_failed = true;
    }

    pub(crate) fn emit(
        &mut self,
        driver: &mut PacketDriver,
        l3: Option<&mut [u8]>,
        publish: impl FnOnce(Transmit, OutputOwner) -> io::Result<()>,
    ) -> io::Result<bool> {
        if self.shared.shutdown.load(Ordering::Acquire) != 0
            || (self.previous_failed
                && self.claims[self.used].as_ref().expect("reply head").follows)
        {
            self.reject(closed());
            return Ok(false);
        }
        let owner = driver.local.as_mut().expect("local UDP driver");
        let lease = match owner.inner.ledger.reserve_tx(TxClass::Bulk) {
            Ok(lease) => lease,
            Err(
                honk_datapath::buffer::LedgerError::NoFrame
                | honk_datapath::buffer::LedgerError::NoDescriptor,
            ) => return Ok(false),
            Err(error) => return Err(io::Error::other(error)),
        };
        let ip = self.claims[self.used]
            .as_ref()
            .expect("funded reply head")
            .route
            .client
            .ip();
        if self.updating.as_ref().is_none_or(|(old, _)| *old != ip) {
            self.flush_outputs();
            self.updating.take();
            self.updating = Some((ip, self.shared.source_update(Some(ip))));
        } else if l3.is_none() {
            self.flush_outputs();
        }
        let claim = self.claims[self.used].as_mut().unwrap();
        self.used += 1;
        let route = &claim.route;
        let payload = &claim.payload;
        let result = if let Some(frame) = l3 {
            match owner.encode_udp_reply(self.scope, lease, route, payload, frame) {
                Ok((n, receipt)) => {
                    claim.output = Some(owner.inner.index(lease));
                    if let Err(error) = publish(n, receipt) {
                        self.previous_failed = true;
                        claim.result = Some(Err(io::Error::other(
                            "UDP descriptor could not be submitted",
                        )));
                        return Err(error);
                    }
                    Ok(payload.len())
                }
                Err(error) => Err(error),
            }
        } else {
            owner.send_cpu_reply(self.shared, lease, route, payload)
        };
        let accepted = result.is_ok();
        self.previous_failed = !accepted;
        claim.result = Some(result);
        if !accepted {
            self.flush_outputs();
            owner.inner.release_unused_local_peer(ip);
        }
        Ok(accepted)
    }
}

#[cfg(target_os = "linux")]
impl LocalOwner {
    fn encode_udp_reply(
        &mut self,
        scope: &PacketScope,
        lease: FrameLease,
        route: &ReplyRoute,
        payload: &[u8],
        frame: &mut [u8],
    ) -> io::Result<(Transmit, OutputOwner)> {
        let remembered = self.remember_reply_peer(route);
        let mut grant = OutputReservation {
            inner: &mut self.inner,
            lease: Some(lease),
        };
        remembered?;
        let state = &mut *grant.inner;
        let index = state.index(lease);
        let tx = state
            .protocol
            .stack
            .as_mut()
            .expect("live UDP stack")
            .udp_send_from_with(
                route.source,
                route.client,
                payload,
                state.protocol.cpu_tx_caps,
                frame,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let pin = state
            .peer_hold_at(route.client.ip())
            .expect("validated physical reply peer")
            .clone()
            .into_pin();
        let queued = state.submit_output(lease, tx, TxClass::Bulk, None)?;
        state.output_peers[index] = Some(route.client.ip());
        grant.lease = None;
        Ok((
            tx,
            OutputOwner {
                scope: scope.clone(),
                queued: Some(queued.into()),
                bytes: None,
                local_peer: Some(pin),
            },
        ))
    }
}

struct ReplyWait<'a> {
    shared: &'a LocalShared,
    id: Option<ReplyId>,
}

impl Future for ReplyWait<'_> {
    type Output = io::Result<usize>;

    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let shared = self.shared;
        let id = self.id.expect("live reply waiter");
        let mut replies = shared.replies.lock();
        let result = replies.poll_receipt(shared, id, Some(cx));
        if result.is_ready() {
            self.id = None;
            let room = !replies.room.is_empty();
            drop(replies);
            if room {
                shared.wake_room();
            }
        }
        result
    }
}

impl Drop for ReplyWait<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            let mut replies = self.shared.replies.lock();
            let wake = replies.cancel(self.shared, id);
            let room = !replies.room.is_empty();
            drop(replies);
            if room {
                self.shared.wake_room();
            }
            if wake {
                self.shared.wake.wake();
            }
        }
    }
}

struct ReplyBatchWait<'a> {
    shared: &'a LocalShared,
    sent: &'a Mutex<BatchSend>,
    ids: [Option<ReplyId>; honk_netstack::MAX_TX_BURST],
    next: usize,
    len: usize,
    failed: bool,
}

impl Future for ReplyBatchWait<'_> {
    type Output = io::Result<()>;

    fn poll(self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let shared = this.shared;
        let mut replies = shared.replies.lock();
        let mut sent = this.sent.lock();
        let start = this.next;
        let result = loop {
            if this.next == this.len {
                break Poll::Ready(Ok(()));
            }
            let id = this.ids[this.next].expect("enrolled reply");
            let Poll::Ready(result) = replies.poll_receipt(shared, id, Some(cx)) else {
                break Poll::Pending;
            };
            this.next += 1;
            match result {
                Ok(bytes) => {
                    sent.accepted += 1;
                    sent.bytes += bytes;
                }
                Err(error) => {
                    this.failed = true;
                    break Poll::Ready(Err(error));
                }
            }
        };
        drop(sent);
        let room = this.next != start && !replies.room.is_empty();
        drop(replies);
        if room {
            shared.wake_room();
        }
        result
    }
}

impl Drop for ReplyBatchWait<'_> {
    fn drop(&mut self) {
        if self.next == self.len {
            return;
        }
        let mut replies = self.shared.replies.lock();
        let mut wake = false;
        let mut sent = self.sent.lock();
        for &id in self.ids[self.next..self.len].iter().flatten() {
            // A timeout can beat the task wake for an already published prefix.
            let slot = &replies.slots[usize::from(id.index)];
            if !self.failed
                && slot.generation == id.generation
                && matches!(slot.phase, Phase::Done(Ok(_)))
            {
                if let Poll::Ready(Ok(bytes)) = replies.poll_receipt(self.shared, id, None) {
                    sent.accepted += 1;
                    sent.bytes += bytes;
                }
            } else {
                self.failed = true;
                wake |= replies.cancel(self.shared, id);
            }
        }
        drop(sent);
        let room = !replies.room.is_empty();
        drop(replies);
        if room {
            self.shared.wake_room();
        }
        if wake {
            self.shared.wake.wake();
        }
    }
}

impl LocalShared {
    pub(super) fn wake_room(&self) {
        loop {
            let next = self.replies.lock().room.pop();
            let Some((_, waker)) = next else { break };
            waker.wake();
        }
    }

    pub(crate) fn drain_reply_cache(&self) {
        self.replies.lock().drain_cached();
    }

    fn reply_closed(&self) -> io::Error {
        if self.failed() {
            worker_failed()
        } else {
            closed()
        }
    }

    pub(super) fn close_replies(&self) {
        let waiters = self.replies.lock().close(self);
        self.wake_room();
        let mut outcome = Ok(());
        for waker in waiters.into_iter().flatten() {
            outcome = outcome.and(catch_unwind(AssertUnwindSafe(|| waker.wake())));
        }
        outcome = outcome.and(catch_unwind(AssertUnwindSafe(|| self.wake.wake())));
        resume_wake_panic(outcome);
    }

    pub(in crate::control::netstack) async fn send_udp_batch(
        &self,
        sender: &DatagramSender,
        payloads: &[&[u8]],
        client: SocketAddr,
        sent: &Mutex<BatchSend>,
        suffix_current: &(dyn Fn() -> bool + Sync),
    ) -> io::Result<()> {
        loop {
            let start = sent.lock().accepted;
            if start == payloads.len() {
                break;
            }
            let end = if payloads.len() > 1 && !suffix_current() {
                1
            } else {
                payloads.len()
            };
            if start >= end {
                break;
            }
            let mut wait = ReplyBatchWait {
                shared: self,
                sent,
                ids: [None; honk_netstack::MAX_TX_BURST],
                next: 0,
                len: 0,
                failed: false,
            };
            let mut wake = false;
            let mut error = None;
            {
                let mut replies = self.replies.lock();
                for &data in payloads[start..end].iter().take(wait.ids.len()) {
                    if wait.len != 0
                        && (replies.free.is_empty()
                            || data.len() > replies.live_cap - replies.live_bytes)
                    {
                        break;
                    }
                    match replies.enqueue(self, sender, data, client) {
                        Ok((id, notify)) => {
                            replies.slots[usize::from(id.index)].follows = wait.len != 0;
                            wait.ids[wait.len] = Some(id);
                            wait.len += 1;
                            wake |= notify;
                        }
                        Err(e) => {
                            error = Some(e);
                            break;
                        }
                    }
                }
            }
            if wake {
                self.wake.wake();
            }
            wait.await?;
            if let Some(e) = error {
                return Err(e);
            }
        }
        Ok(())
    }

    pub(in crate::control::netstack) async fn send_udp(
        &self,
        sender: &DatagramSender,
        payload: &[u8],
        client: SocketAddr,
    ) -> io::Result<usize> {
        let (id, wake) = self.replies.lock().enqueue(self, sender, payload, client)?;
        let wait = ReplyWait {
            shared: self,
            id: Some(id),
        };
        if wake {
            self.wake.wake();
        }
        wait.await
    }
}

#[cfg(test)]
impl PacketScope {
    pub(in crate::control::netstack) fn reply_errors(&self) -> Vec<io::ErrorKind> {
        self.0
            .local
            .get()
            .unwrap()
            .replies
            .lock()
            .slots
            .iter()
            .filter_map(|s| match &s.phase {
                Phase::Done(Err(e)) => Some(e.kind()),
                _ => None,
            })
            .collect()
    }

    pub(in crate::control) fn reply_queue_usage(&self) -> (usize, usize, usize) {
        let q = self
            .0
            .local
            .get()
            .expect("physical output scope")
            .replies
            .lock();
        (q.fifo.len(), q.free.len(), q.live_bytes)
    }
}

#[cfg(test)]
impl PacketScope {
    pub(in crate::control::netstack) fn tun_reply_cache_cap(&self) -> usize {
        self.0.local.get().unwrap().replies.lock().cache_cap
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::netstack::local::tests::physical;

    fn sender(scope: &PacketScope) -> (DatagramSender, SocketAddr) {
        (
            scope.datagram_sender("203.0.113.9:53".parse().unwrap()),
            "192.0.2.1:41000".parse().unwrap(),
        )
    }

    #[tokio::test]
    async fn cancellation_refunds_behind_a_credit_blocked_head() {
        let (scope, owner, mut driver) = physical();
        let (sender, client) = sender(&scope);
        let shared = scope.0.local.get().unwrap();
        let mut first = std::pin::pin!(sender.send_to(b"held", client));
        assert!(futures::poll!(&mut first).is_pending());
        driver.local.as_mut().unwrap().reply_turn(shared);
        assert_eq!(first.await.unwrap(), 4);
        let data = [1; UDP_BYTES / UDP_FRAMES];
        let mut backlog = Vec::new();
        for _ in 0..UDP_FRAMES {
            let mut send = Box::pin(sender.send_to(&data, client));
            assert!(futures::poll!(&mut send).is_pending());
            backlog.push(send);
        }
        driver.local.as_mut().unwrap().reply_turn(shared);
        assert_eq!(
            sender.send_to(&[], client).await.unwrap_err().kind(),
            io::ErrorKind::OutOfMemory
        );
        drop(backlog.remove(1));
        let mut replacement = Box::pin(sender.send_to(&data, client));
        assert!(
            futures::poll!(&mut replacement).is_pending(),
            "cancelled tail must refund both quotas without CQ or owner service"
        );
        drop((backlog, replacement));
        scope.shutdown(true);
        drop(driver);
        owner.run().await;
    }

    #[tokio::test]
    async fn detached_claim_cannot_be_reused_until_owner_finishes() {
        let (scope, owner, driver) = physical();
        let budget = Arc::clone(&scope.0.budget);
        let (sender, client) = sender(&scope);
        let shared = scope.0.local.get().unwrap();
        let mut send = Box::pin(sender.send_to(b"first", client));
        assert!(futures::poll!(&mut send).is_pending());
        let first = shared.replies.lock().claim(shared).unwrap();
        drop(send);
        let mut others = Vec::new();
        for _ in 1..UDP_FRAMES {
            let mut send = Box::pin(sender.send_to(&[], client));
            assert!(futures::poll!(&mut send).is_pending());
            others.push(send);
        }
        assert_eq!(
            sender.send_to(&[], client).await.unwrap_err().kind(),
            io::ErrorKind::OutOfMemory
        );
        assert!(shared.replies.lock().finish(first, Ok(5)).is_none());
        let mut next = Box::pin(sender.send_to(b"different", client));
        assert!(futures::poll!(&mut next).is_pending());
        drop(others);
        let second = shared.replies.lock().claim(shared).unwrap();
        assert_eq!(first.index, second.index);
        assert_ne!(first.generation, second.generation);
        assert!(!shared.replies.lock().cancel(shared, first));
        let mut queued = Box::pin(sender.send_to(b"queued", client));
        assert!(futures::poll!(&mut queued).is_pending());
        scope.shutdown(true);
        for waiter in [next, queued] {
            assert_eq!(
                waiter.await.unwrap_err().kind(),
                io::ErrorKind::ConnectionAborted
            );
        }
        assert!(shared.replies.lock().finish(second, Ok(9)).is_none());
        drop(driver);
        owner.run().await;
        drop((sender, scope));
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn generated_replies_share_the_installed_peer_but_retire_distinct_quotes() {
        let client = "192.0.2.1:41000".parse().unwrap();
        let remote = "198.51.100.1:443".parse().unwrap();
        let path = crate::xdp::routing_input::test_peer(1, 0, [2; 6], 7).original_path();
        let (scope, owner, mut driver, first) =
            PacketScope::udp_reply_fixture(client, remote, path, TxCaps::NONE);
        let mut second = first.clone();
        second.source.set_port(444);
        let kept = |dst| scope.retains_gateway_work(client, dst, honk_netstack::wire::PROTO_UDP);
        let mut a = Box::pin(first.send_to(b"a", client));
        let mut b = Box::pin(second.send_to(b"bb", client));
        assert!(futures::poll!(&mut a).is_pending() && futures::poll!(&mut b).is_pending());
        let mut frames = Vec::new();
        scope.with_udp_replies(2, |batch| {
            for _ in 0..2 {
                assert!(
                    batch
                        .emit(&mut driver, Some(&mut [0; 1280]), |_, frame| {
                            assert!(kept(remote) && kept(second.source));
                            frames.push(frame);
                            Ok(())
                        })
                        .unwrap()
                );
            }
        });
        assert_eq!((a.await.unwrap(), b.await.unwrap()), (1, 2));
        let inner = &driver.local.as_ref().unwrap().inner;
        let steps = inner
            .local_peers
            .as_ref()
            .unwrap()
            .lookup_steps
            .load(Ordering::Relaxed);
        assert!(
            steps <= 5,
            "redundant reply peer installation: {steps} probes"
        );
        assert!(driver.complete_local(&mut frames[1]));
        assert!(kept(remote) && !kept(second.source));
        assert!(driver.complete_local(&mut frames[0]));
        assert!(!kept(remote) && driver.local_peer_hold(client.ip()).is_none());
        drop((first, second));
        scope.shutdown(true);
        drop(driver);
        owner.run().await;
    }

    #[tokio::test]
    async fn cancelling_an_unpublished_batch_refunds_claimed_slots() {
        let (scope, owner, driver) = physical();
        let (sender, client) = sender(&scope);
        let shared = scope.0.local.get().unwrap();
        let payloads = [&b"one"[..], b"", b"three"];
        let mut send = Box::pin(sender.send_batch(&payloads, client));
        assert!(futures::poll!(&mut send).is_pending());
        for limit in [0, 1] {
            scope.with_udp_replies(limit, |b| assert_eq!(b.queued(), limit));
        }
        scope.with_udp_replies(payloads.len(), |b| {
            assert_eq!(b.queued(), 3);
            drop(send);
        });
        {
            let q = shared.replies.lock();
            assert_eq!(
                (q.fifo.len(), q.free.len(), q.live_bytes),
                (0, UDP_FRAMES, 0)
            );
        }
        drop(sender);
        scope.shutdown(true);
        drop(driver);
        owner.run().await;
    }

    struct CheckUnlock(PacketScope, AtomicUsize);
    impl Wake for CheckUnlock {
        fn wake(self: Arc<Self>) {
            assert!(
                self.0.0.local.get().unwrap().replies.try_lock().is_some(),
                "external wake under reply lock"
            );
            self.1.fetch_add(1, Ordering::Relaxed);
        }
    }

    // stats_alloc counts the entire process. Even with --test-threads=1, libtest
    // allocates its result-channel waiter after spawning the test thread. Wait
    // for the child process's main thread to park before measuring either path.
    fn wait_for_libtest() {
        let futex = format!("{} ", libc::SYS_futex);
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        while !std::fs::read_to_string("/proc/self/syscall")
            .unwrap()
            .starts_with(&futex)
        {
            assert!(Instant::now() < deadline, "libtest did not park");
            std::thread::yield_now();
        }
    }

    #[tokio::test]
    async fn warmed_reply_slots_allocate_nothing_and_wake_unlocked() {
        let name = "control::netstack::local::replies::tests::warmed_reply_slots_allocate_nothing_and_wake_unlocked";
        if crate::test_support::run_exact_in_child("HONK_UDP_REPLY_ALLOC_CHILD", name) {
            return;
        }
        wait_for_libtest();
        let (scope, owner, mut driver) = physical();
        let (sender, client) = sender(&scope);
        let shared = scope.0.local.get().unwrap();
        let witness = Arc::new(CheckUnlock(scope.clone(), AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&witness));
        let mut cx = Context::from_waker(&waker);
        let mut exchange = |payload: &[u8]| {
            shared.wake.register(&waker);
            let mut send = std::pin::pin!(sender.send_to(payload, client));
            assert!(send.as_mut().poll(&mut cx).is_pending());
            driver.local.as_mut().unwrap().reply_turn(shared);
            assert!(
                matches!(send.as_mut().poll(&mut cx), Poll::Ready(Ok(n)) if n == payload.len())
            );
            let mut outputs = [None];
            assert_eq!(
                driver.poll_outputs_class(&mut cx, TxClass::Bulk, &mut outputs),
                Poll::Ready(Some(1))
            );
            let output = outputs[0].take().unwrap();
            assert!(output.packet().ends_with(payload));
            assert!(driver.complete_local(&mut output.into_owner()));
        };
        exchange(&[0; 1200]);
        let region = stats_alloc::Region::new(&stats_alloc::INSTRUMENTED_SYSTEM);
        for n in 0..1024 {
            exchange(if n % 2 == 0 { &[] } else { b"reused" });
        }
        let stats = region.change();
        assert_eq!((stats.allocations, stats.reallocations), (0, 0));
        assert!(witness.1.load(Ordering::Relaxed) >= 2050);
        let mut pair = || {
            let packets = [&b"first"[..], b"second"];
            shared.wake.register(&waker);
            let mut send = std::pin::pin!(sender.send_batch(&packets, client));
            assert!(send.as_mut().poll(&mut cx).is_pending());
            for packet in packets {
                driver.local.as_mut().unwrap().reply_turn(shared);
                let mut outputs = [None];
                assert_eq!(
                    driver.poll_outputs_class(&mut cx, TxClass::Bulk, &mut outputs),
                    Poll::Ready(Some(1))
                );
                let output = outputs[0].take().unwrap();
                assert!(output.packet().ends_with(packet));
                assert!(driver.complete_local(&mut output.into_owner()));
            }
            let Poll::Ready(sent) = send.as_mut().poll(&mut cx) else {
                panic!("missing batch receipts")
            };
            assert_eq!((sent.accepted, sent.bytes), (2, 11));
            assert!(sent.error.is_none());
        };
        pair();
        pair();
        let region = stats_alloc::Region::new(&stats_alloc::INSTRUMENTED_SYSTEM);
        for _ in 0..128 {
            pair();
        }
        let delta = region.change();
        assert_eq!((delta.allocations, delta.reallocations), (0, 0));
        scope.shutdown(true);
        drop(driver);
        owner.run().await;
    }

    #[tokio::test]
    async fn warmed_physical_pipeline_has_bounded_unindexed_receipts() {
        use crate::control::netstack::direct_reply::PhysicalReplyPipeline;
        let name = "control::netstack::local::replies::tests::warmed_physical_pipeline_has_bounded_unindexed_receipts";
        if crate::test_support::run_exact_in_child("HONK_PHYSICAL_PIPE_ALLOC_CHILD", name) {
            return;
        }
        wait_for_libtest();
        let (scope, owner, driver) = physical();
        let shared = scope.0.local.get().unwrap();
        let client = "192.0.2.1:1234".parse().unwrap();
        let sender = scope.datagram_sender("192.0.2.2:53".parse().unwrap());
        let mut pipe = PhysicalReplyPipeline::new(sender.physical_scope(client).unwrap().unwrap());
        let packets = [&b"reply"[..]; 16];
        let wake = Arc::new(CheckUnlock(scope.clone(), AtomicUsize::new(0)));
        let waker = Waker::from(wake.clone());
        let mut cx = Context::from_waker(&waker);
        shared.wake.register(&waker);
        for _ in 0..3 {
            assert_eq!(
                pipe.collect_and_submit(&sender, client, &packets)
                    .1
                    .consumed,
                16,
                "three full proxy batches must fit"
            );
        }
        assert_eq!(
            pipe.available(),
            0,
            "proxy receipt window must be exactly 48"
        );
        assert_eq!(
            pipe.collect_and_submit(&sender, client, &packets)
                .1
                .consumed,
            0
        );
        assert_eq!(wake.1.load(Ordering::Relaxed), 1);
        let complete = || {
            let mut q = shared.replies.lock();
            for _ in 0..16 {
                let id = q.claim(shared).unwrap();
                assert!(
                    q.finish(id, Ok(5)).is_none(),
                    "a hot source registered a receipt wake"
                );
            }
        };
        shared.wake.register(&waker);
        let region = stats_alloc::Region::new(&stats_alloc::INSTRUMENTED_SYSTEM);
        for _ in 0..128 {
            complete();
            let (done, next) = pipe.collect_and_submit(&sender, client, &packets);
            assert_eq!((done.accepted, done.bytes, next.consumed), (16, 80, 16));
        }
        let delta = region.change();
        assert_eq!(
            (delta.allocations, delta.reallocations),
            (0, 0),
            "warm combined receipt turn allocated"
        );
        assert_eq!(
            wake.1.load(Ordering::Relaxed),
            1,
            "a nonempty FIFO woke the device again"
        );
        assert!(pipe.poll_ready(&mut cx).is_pending());
        let waiter = {
            let mut q = shared.replies.lock();
            let id = q.claim(shared).unwrap();
            q.finish(id, Ok(5)).unwrap()
        };
        waiter.wake();
        assert!(pipe.poll_ready(&mut cx).is_ready());
        assert_eq!(pipe.try_collect().accepted, 1);
        let mut occupied = Vec::new();
        {
            let mut q = shared.replies.lock();
            while !q.free.is_empty() {
                occupied.push(q.enqueue(shared, &sender, b"other", client).unwrap().0);
            }
        }
        let (_, blocked) = pipe.collect_and_submit(&sender, client, &packets);
        assert_eq!(blocked.consumed, 0);
        assert!(blocked.error.is_none());
        let mut empty = PhysicalReplyPipeline::new(scope.clone());
        let (_, refused) = empty.collect_and_submit(&sender, client, &packets);
        assert_eq!(refused.error.unwrap().kind(), io::ErrorKind::OutOfMemory);
        {
            let mut q = shared.replies.lock();
            assert!(q.room.is_empty(), "proxy source took a Direct room slot");
            for id in occupied {
                q.cancel(shared, id);
            }
        }
        let cancelled = pipe.cancel_and_collect(None);
        assert_eq!(cancelled.accepted, 0);
        assert_eq!(scope.reply_queue_usage(), (0, UDP_FRAMES, 0));
        drop((empty, pipe, sender, waker, wake));
        scope.shutdown(true);
        drop(driver);
        owner.run().await;
    }
}
