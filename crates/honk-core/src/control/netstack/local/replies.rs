use super::*;

mod direct;
pub(in crate::control) use direct::DirectReplySink;

pub(super) struct ReplyRoute {
    pub source: SocketAddr,
    pub client: SocketAddr,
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
    // The waiter left after claim. Only the owner can release this generation.
    Detached,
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
    closed: bool,
}

impl Replies {
    pub(super) fn metadata_bytes() -> Option<usize> {
        UDP_FRAMES
            .checked_mul(size_of::<Slot>() + 2 * size_of::<u8>() + size_of::<(usize, Waker)>())
    }

    pub(super) fn new() -> Self {
        const { assert!(UDP_FRAMES == u8::MAX as usize + 1) };
        Self {
            slots: (0..UDP_FRAMES).map(|_| Slot::default()).collect(),
            free: (0..=u8::MAX).rev().collect(),
            fifo: VecDeque::with_capacity(UDP_FRAMES),
            room: Vec::with_capacity(UDP_FRAMES),
            live_bytes: 0,
            cached_bytes: 0,
            closed: false,
        }
    }

    fn wait_for_room(&mut self, index: usize, waker: &Waker) {
        if let Some((_, old)) = self.room.iter_mut().find(|(i, _)| *i == index) {
            old.clone_from(waker);
        } else {
            debug_assert!(self.room.len() < UDP_FRAMES);
            self.room.push((index, waker.clone()));
        }
    }

    fn poll_receipt(
        &mut self,
        shared: &LocalShared,
        id: ReplyId,
        cx: &Context<'_>,
    ) -> Poll<io::Result<usize>> {
        let slot = &mut self.slots[usize::from(id.index)];
        Poll::Ready(if slot.generation != id.generation {
            Err(shared.reply_closed())
        } else if matches!(slot.phase, Phase::Done(_)) {
            let Phase::Done(result) = std::mem::take(&mut slot.phase) else {
                unreachable!()
            };
            self.free.push(id.index);
            result
        } else if self.closed {
            self.cancel(shared, id);
            Err(shared.reply_closed())
        } else {
            register(&mut slot.waiter, cx.waker());
            return Poll::Pending;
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
            .filter(|_| payload.len() <= UDP_BYTES - self.live_bytes)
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
                    for slot in &mut self.slots {
                        if matches!(slot.phase, Phase::Empty | Phase::Done(_)) {
                            slot.discard_storage();
                        }
                    }
                    self.cached_bytes = 0;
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
            peer: sender
                .packet_source
                .as_ref()
                .and_then(SourceWork::peer)
                .cloned(),
        });
        slot.generation = generation;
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
        if slot.payload.capacity() <= UDP_BYTES - self.cached_bytes {
            self.cached_bytes += slot.payload.capacity();
        } else {
            slot.discard_storage();
        }
    }

    pub(super) fn finish(&mut self, id: ReplyId, result: io::Result<usize>) -> Option<Waker> {
        assert_eq!(self.slots[usize::from(id.index)].generation, id.generation);
        self.release_packet(id.index);
        let slot = &mut self.slots[usize::from(id.index)];
        match slot.phase {
            Phase::Claimed if !self.closed => slot.phase = Phase::Done(result),
            Phase::Claimed | Phase::Detached => {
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
                slot.phase = Phase::Detached;
                false
            }
            Phase::Done(_) => {
                slot.phase = Phase::Empty;
                self.free.push(id.index);
                false
            }
            Phase::Empty | Phase::Detached => false,
        }
    }

    fn close(&mut self, shared: &LocalShared) -> [Option<Waker>; UDP_FRAMES] {
        self.closed = true;
        self.fifo.clear();
        shared.has_replies.store(false, Ordering::Release);
        self.live_bytes = 0;
        self.cached_bytes = 0;
        std::array::from_fn(|i| {
            let slot = &mut self.slots[i];
            slot.discard_storage();
            slot.route = None;
            if matches!(slot.phase, Phase::Queued) {
                slot.phase = Phase::Empty;
            }
            slot.waiter.take()
        })
    }
}

pub(crate) struct ReplyBatch<'a> {
    scope: &'a PacketScope,
    shared: &'a LocalShared,
    replies: MutexGuard<'a, Replies>,
    receipts: [Option<(ReplyId, io::Result<usize>)>; honk_netstack::MAX_TX_BURST],
    count: usize,
}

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
            || owner.inner.closing
            || owner.inner.finished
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

impl PacketScope {
    // The producer frontier and its receipts share one transaction with cancellation and close.
    pub(crate) fn with_udp_replies<T>(&self, work: impl FnOnce(&mut ReplyBatch<'_>) -> T) -> T {
        let shared = self.0.local.get().expect("local output scope");
        let mut batch = ReplyBatch {
            scope: self,
            shared,
            replies: shared.replies.lock(),
            receipts: [const { None }; honk_netstack::MAX_TX_BURST],
            count: 0,
        };
        // GeneratedTx closes and publishes its completed prefix before unwinding here.
        let result = catch_unwind(AssertUnwindSafe(|| work(&mut batch)));
        let mut wakes = [const { None }; honk_netstack::MAX_TX_BURST];
        for (wake, receipt) in wakes.iter_mut().zip(&mut batch.receipts[..batch.count]) {
            let (id, result) = receipt.take().expect("resolved prefix");
            *wake = batch.replies.finish(id, result);
        }
        let more = batch.count != 0 && !batch.replies.fifo.is_empty();
        let count = batch.count;
        let room = count != 0 && !batch.replies.room.is_empty();
        drop(batch);
        if room {
            shared.wake_room();
        }
        let mut outcome = Ok(());
        for waker in wakes[..count].iter_mut().filter_map(Option::take) {
            outcome = outcome.and(catch_unwind(AssertUnwindSafe(|| waker.wake())));
        }
        if more {
            outcome = outcome.and(catch_unwind(AssertUnwindSafe(|| shared.wake.wake())));
        }
        let value = result.unwrap_or_else(|panic| resume_unwind(panic));
        resume_wake_panic(outcome);
        value
    }
}

impl ReplyBatch<'_> {
    pub(crate) fn queued(&self) -> usize {
        self.replies.fifo.len()
    }

    pub(crate) fn head(
        &self,
        driver: &PacketDriver,
    ) -> io::Result<(crate::xdp::ReturnPath, bool, usize)> {
        let index = *self.replies.fifo.front().expect("queued reply");
        let slot = &self.replies.slots[usize::from(index)];
        let route = slot.route.as_ref().expect("queued route");
        let addr = route.client.ip();
        let owner = driver.local.as_ref().expect("local UDP driver");
        let path = route
            .peer
            .as_ref()
            .or_else(|| owner.inner.peer_hold_at(addr))
            .and_then(|peer| peer.current_reply_path(self.scope.scope(), addr))
            .ok_or_else(|| invalid("UDP reply lost its admitted physical peer"))?;
        Ok((
            path,
            addr.is_ipv6(),
            honk_netstack::wire::ip_header_len(addr.is_ipv6()) + 8 + slot.payload.len(),
        ))
    }

    fn record(&mut self, id: ReplyId, result: io::Result<usize>) {
        self.receipts[self.count] = Some((id, result));
        self.count += 1;
    }

    pub(crate) fn reject(&mut self, error: io::Error) {
        let id = self.replies.claim(self.shared).expect("rejected head");
        self.record(id, Err(error));
    }

    pub(crate) fn emit(
        &mut self,
        driver: &mut PacketDriver,
        l3: Option<&mut [u8]>,
        publish: impl FnOnce(usize, OutputOwner) -> io::Result<()>,
    ) -> io::Result<bool> {
        let owner = driver.local.as_mut().expect("local UDP driver");
        let lease = match owner.inner.ledger.reserve_tx(TxClass::Bulk) {
            Ok(lease) => lease,
            Err(
                honk_datapath::buffer::LedgerError::NoFrame
                | honk_datapath::buffer::LedgerError::NoDescriptor,
            ) => return Ok(false),
            Err(error) => return Err(io::Error::other(error)),
        };
        let id = self.replies.claim(self.shared).expect("funded reply head");
        let (route, payload) = self.replies.packet(id);
        let _update = self.shared.source_update(Some(route.client.ip()));
        let result = if let Some(frame) = l3 {
            match owner.encode_udp_reply(self.scope, lease, route, payload, frame) {
                Ok((n, receipt)) => {
                    if let Err(error) = publish(n, receipt) {
                        self.record(
                            id,
                            Err(io::Error::other("UDP descriptor could not be submitted")),
                        );
                        return Err(error);
                    }
                    Ok(payload.len())
                }
                Err(error) => Err(error),
            }
        } else {
            owner.send_cpu_reply(self.shared, lease, route, payload)
        };
        if result.is_err() {
            owner.inner.release_unused_local_peer(route.client.ip());
        }
        let accepted = result.is_ok();
        self.record(id, result);
        Ok(accepted)
    }
}

impl LocalOwner {
    fn encode_udp_reply(
        &mut self,
        scope: &PacketScope,
        lease: FrameLease,
        route: &ReplyRoute,
        payload: &[u8],
        frame: &mut [u8],
    ) -> io::Result<(usize, OutputOwner)> {
        let remembered = self.remember_reply_peer(route);
        let mut grant = OutputReservation {
            inner: &mut self.inner,
            lease: Some(lease),
        };
        remembered?;
        let state = &mut *grant.inner;
        let index = state.index(lease);
        let n = state
            .stack
            .as_mut()
            .expect("live UDP stack")
            .udp_send_from(route.source, route.client, payload, frame)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let queued = state.install(
            lease,
            index,
            Transmit {
                len: n,
                flow: None,
                source: None,
                csum: honk_netstack::TxCsum::Full,
                gso: None,
            },
            TxClass::Bulk,
            OutputTarget {
                slot: None,
                address: route.client.ip(),
            },
            None,
        )?;
        grant.lease = None;
        let pin = grant.inner.output_peer_holds[index]
            .take()
            .expect("validated physical reply peer")
            .into_pin();
        Ok((
            n,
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
        let result = replies.poll_receipt(shared, id, cx);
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

impl LocalShared {
    pub(super) fn wake_room(&self) {
        loop {
            let next = self.replies.lock().room.pop();
            let Some((_, waker)) = next else { break };
            waker.wake();
        }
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

    #[tokio::test]
    async fn warmed_reply_slots_allocate_nothing_and_wake_unlocked() {
        const CHILD: &str = "HONK_UDP_REPLY_ALLOC_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let result = std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact", "control::netstack::local::replies::tests::warmed_reply_slots_allocate_nothing_and_wake_unlocked", "--nocapture"]).env(CHILD, "1").output().unwrap();
            assert!(
                result.status.success()
                    && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            return;
        }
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
        scope.shutdown(true);
        drop(driver);
        owner.run().await;
    }
}
