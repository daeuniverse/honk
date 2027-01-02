use super::*;
#[cfg(packet_datapath)]
use crate::control::netstack::TunReplyCtx;
#[cfg(target_os = "linux")]
use crate::control::netstack::direct_reply::{
    PROXY_REPLY_PIPELINE, PhysicalReplyPipeline, ReplyDelivery, ReplyProgress,
};
use std::task::Poll;
#[cfg(packet_datapath)]
use std::task::Waker;
use tokio::time::Instant as ReplyTime;

pub(in crate::control::udp_endpoint) enum SourceReplyTarget<T = Arc<UdpEndpoint>> {
    Flow(T),
    Foreign,
    Drop,
}

impl ReplyProjection {
    pub(super) fn source(self, peer: SocketAddr) -> SocketAddr {
        match self {
            Self::ActualPeer => peer,
            Self::RewriteTo(original) => original,
        }
    }
}

struct ForeignReplyGuard<'a>(&'a SourceOwner);

impl Drop for ForeignReplyGuard<'_> {
    fn drop(&mut self) {
        self.0.state.lock().active_foreign_reply = None;
    }
}

impl SourceScope {
    fn reply_key(&self, peer: SocketAddr) -> EndpointKey {
        let lineage = self.packet_source.map(|source| source.lineage);
        EndpointKey::new(self.domain, self.client, self.reply.source(peer), lineage)
    }
}

impl UdpEndpointPool {
    // A receiver may have prefetched while this tombstone (or another owner)
    // occupied the key. Invalidate before the shard admits foreign replies.
    #[cfg(packet_datapath)]
    pub(in crate::control::udp_endpoint) fn fence_replies(&self, key: EndpointKey) {
        let peer = SocketAddr::new(key.dst_ip(), key.dst_port);
        for owner in self.sources.iter() {
            if owner.native_peer() && owner.scope.reply_key(peer) == key {
                owner.advance();
            }
        }
    }

    fn foreign_socket(
        &self,
        owner: &SourceOwner,
        peer: SocketAddr,
    ) -> io::Result<Arc<ReplySocket>> {
        self.foreign_replies
            .get(owner.scope.domain, peer, owner.packet_source.as_ref())
    }

    /// One lookup admits a synchronous run to a live, attached view. After suspension,
    /// the remaining suffix must revalidate against that same endpoint.
    pub(in crate::control::udp_endpoint) fn classify_source_reply(
        &self,
        owner: &SourceOwner,
        peer: SocketAddr,
    ) -> SourceReplyTarget {
        use SourceReplyTarget::*;
        let Some(entry) = self.endpoints.get(&owner.scope.reply_key(peer)) else {
            let peer = normalize_socket_addr(peer);
            return if matches!(owner.scope.reply, ReplyProjection::ActualPeer)
                && !owner.state.lock().retired_reply_peers.contains(&peer)
            {
                Foreign
            } else {
                Drop
            };
        };
        match entry.value() {
            EndpointEntry::Ready(ready)
                if ready.alive.load(Ordering::Acquire)
                    && !ready.endpoint.dead.load(Ordering::Acquire)
                    && ready.endpoint.begin_source_reply(owner.id) =>
            {
                Flow(ready.endpoint.clone())
            }
            _ => Drop,
        }
    }

    pub(super) fn source_reply_current(
        &self,
        owner: &SourceOwner,
        peer: SocketAddr,
        endpoint: &Arc<UdpEndpoint>,
    ) -> bool {
        matches!(self.classify_source_reply(owner, peer),
            SourceReplyTarget::Flow(found) if Arc::ptr_eq(&found, endpoint))
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(in crate::control::udp_endpoint) fn assert_foreign_rejected(
        &self,
        owner: &SourceOwner,
        peer: SocketAddr,
    ) {
        assert!(
            self.admit_foreign_source_reply(owner, peer, u64::MAX)
                .is_none()
        );
        assert!(!owner.observed_reply());
    }

    fn admit_foreign_source_reply<'a>(
        &self,
        owner: &'a SourceOwner,
        peer: SocketAddr,
        seq: u64,
    ) -> Option<ForeignReplyGuard<'a>> {
        if self
            .sources
            .get(&owner.scope)
            .is_none_or(|entry| entry.id != owner.id)
        {
            return None;
        }
        let entry = self.endpoints.entry(owner.scope.reply_key(peer));
        if !matches!(entry, dashmap::mapref::entry::Entry::Vacant(_)) {
            return None;
        }
        let mut state = owner.state.lock();
        let peer = normalize_socket_addr(peer);
        if !matches!(owner.scope.reply, ReplyProjection::ActualPeer)
            || state.retirement.is_some()
            || state.retired_reply_peers.contains(&peer)
            || owner.binding_seq.load(Ordering::Acquire) > seq
            || state.active_foreign_reply.is_some()
        {
            return None;
        }
        state.active_foreign_reply = Some(peer);
        owner.valid_rx.store(true, Ordering::Release);
        Some(ForeignReplyGuard(owner))
    }
}

pub(super) enum SourceReplyDisposition {
    #[cfg(target_os = "linux")]
    InFlight,
    ForeignDelivered(i64),
    FlowDelivered,
    Observed,
    Drop,
}

async fn send_reply(
    socket: &ReplySocket,
    data: &[u8],
    client: SocketAddr,
) -> SourceReplyDisposition {
    let send = socket.send_to(data, client);
    tokio::pin!(send);
    let sent = match std::future::poll_fn(|cx| Poll::Ready(send.as_mut().poll(cx))).await {
        Poll::Ready(result) => result,
        Poll::Pending => match tokio::time::timeout(TRANSPORT_SEND_TIMEOUT, send).await {
            Ok(result) => result,
            Err(_) => return SourceReplyDisposition::Observed,
        },
    };
    match sent {
        Ok(_) => SourceReplyDisposition::ForeignDelivered(monotonic_nanos()),
        Err(error) if is_auxiliary_retirement(&error) => SourceReplyDisposition::Drop,
        Err(_) => SourceReplyDisposition::Observed,
    }
}

#[cfg(all(test, target_os = "linux"))]
#[tokio::test]
async fn source_reply_distinguishes_retired_binding_from_failed_delivery() {
    let root = honk_quota::MemoryBudget::new(4 << 20);
    let (scope, owner) = crate::control::netstack::auxiliary_scope(
        1500,
        honk_netstack::CongestionControl::Cubic,
        &root,
    )
    .unwrap();
    let mut driver = owner.hand_off();
    driver.resume_auxiliary(1500, || true).unwrap();
    let source = "198.51.100.1:4000".parse().unwrap();
    let client = "192.0.2.1:5000".parse().unwrap();
    let socket = ReplySocket {
        scope: scope.scope(),
        packet_source: None,
        socket: ReplySocketFd::Packet(scope.datagram_sender(source)),
        _permit: None,
    };
    assert!(matches!(
        send_reply(&socket, b"live", client).await,
        SourceReplyDisposition::ForeignDelivered(_)
    ));
    assert!(matches!(
        send_reply(
            &socket,
            b"wrong family",
            "[2001:db8::1]:5000".parse().unwrap()
        )
        .await,
        SourceReplyDisposition::Observed
    ));
    driver.begin_auxiliary_pause().unwrap();
    assert!(matches!(
        send_reply(&socket, b"old", client).await,
        SourceReplyDisposition::Drop
    ));
}

fn record_delivered(endpoint: &UdpEndpoint, accepted: usize, bytes: usize) {
    let EndpointTransport::Source(source) = &endpoint.transport else {
        unreachable!("shared source receipt")
    };
    let owner = &source.owner;
    let now = monotonic_nanos();
    // Keep the delivery deadline, but settle RX before any sender can expire on this stamp.
    let stamp = source.reply_stamp();
    // Done and detached receipts can race. Only the first sample needs the binding lock.
    let recorded = &endpoint.first_reply_recorded;
    if !recorded.load(Ordering::Acquire) {
        let elapsed = endpoint.created_at.elapsed();
        #[cfg(all(test, target_os = "linux"))]
        ReceiptStep::WaitLatency.hit();
        let _binding = source.binding.lock();
        if !recorded.load(Ordering::Relaxed) {
            #[cfg(all(test, target_os = "linux"))]
            ReceiptStep::Latency.hit();
            owner.stats.record_udp_first_reply_latency(elapsed);
            recorded.store(true, Ordering::Release);
        }
    }
    endpoint.record_source_reply(bytes as u64);
    // The first wake can retire the last binding before mark_reply_at returns.
    let notify = owner.settle_available(now);
    #[cfg(all(test, target_os = "linux"))]
    ReceiptStep::Publish.hit();
    endpoint.mark_reply_at(now, accepted, stamp);
    if let Some(notify) = notify {
        notify();
    }
}

fn delivery_failed(endpoint: &UdpEndpoint, error: &io::Error) -> bool {
    if is_auxiliary_retirement(error) {
        return false;
    }
    #[cfg(test)]
    RUN_EVENTS.with(|e| e[1].set(e[1].get() + 1));
    endpoint.drop_reply("client_delivery_failed", "client_send_failed");
    debug!(%error, "UDP source reply delivery failed");
    true
}

#[cfg(target_os = "linux")]
impl ReplyDelivery for UdpEndpoint {
    fn published(&self, count: usize, bytes: usize) {
        record_delivered(self, count, bytes);
    }
}

#[cfg(target_os = "linux")]
struct ActivePipeline {
    endpoint: Arc<UdpEndpoint>,
    pipeline: PhysicalReplyPipeline,
    oldest_submitted: ReplyTime,
}

pub(super) struct SourceReplyPipeline<'a> {
    pub(super) owner: &'a SourceOwner,
    pub(super) last_reply: ReplyTime,
    #[cfg(target_os = "linux")]
    active: Option<ActivePipeline>,
}

impl<'a> SourceReplyPipeline<'a> {
    pub(super) fn new(owner: &'a SourceOwner) -> Self {
        Self {
            owner,
            last_reply: ReplyTime::now(),
            #[cfg(target_os = "linux")]
            active: None,
        }
    }

    pub(super) fn pending_endpoint(&self) -> Option<&Arc<UdpEndpoint>> {
        #[cfg(target_os = "linux")]
        {
            self.active.as_ref().map(|a| &a.endpoint)
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    pub(super) fn can_receive(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.active.as_ref().is_none_or(|a| {
                a.pipeline.available() >= honk_outbound::proxy::MAX_NATIVE_DATAGRAMS
                    && ReplyTime::now() < a.oldest_submitted + TRANSPORT_SEND_TIMEOUT
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            true
        }
    }

    pub(super) async fn wait_ready(&self) -> bool {
        #[cfg(target_os = "linux")]
        if let Some(a) = &self.active {
            return tokio::select! {
                biased;
                () = std::future::poll_fn(|cx| a.pipeline.poll_ready(cx)) => true,
                () = tokio::time::sleep_until(a.oldest_submitted + TRANSPORT_SEND_TIMEOUT) => false,
            };
        }
        std::future::pending().await
    }

    #[cfg(target_os = "linux")]
    fn apply_receipts(&mut self, progress: ReplyProgress) -> bool {
        let a = self.active.as_mut().expect("physical receipt owner");
        if progress.accepted != 0 || progress.error.is_some() {
            a.oldest_submitted = ReplyTime::now();
        }
        let failed = progress
            .error
            .as_ref()
            .is_some_and(|e| delivery_failed(&a.endpoint, e));
        if progress.accepted != 0 {
            a.endpoint.published(progress.accepted, progress.bytes);
            self.last_reply = a.oldest_submitted;
        } else if failed {
            self.owner.note_reply();
            self.last_reply = a.oldest_submitted;
        }
        if !a.pipeline.pending() {
            self.active = None;
        }
        !progress.last_failed
    }

    #[cfg(target_os = "linux")]
    fn cancel_and_account(&mut self, timed_out: bool) -> bool {
        let Some(a) = &mut self.active else {
            return true;
        };
        let pending = PROXY_REPLY_PIPELINE - a.pipeline.available();
        let view: Arc<dyn ReplyDelivery> = a.endpoint.clone();
        #[cfg(test)]
        if timed_out {
            ReceiptStep::Cancel.hit();
        }
        let mut progress = a.pipeline.cancel_and_collect(Some(&view));
        #[cfg(test)]
        if timed_out {
            ReceiptStep::Collected([
                pending,
                progress.consumed,
                progress.accepted,
                progress.bytes,
            ])
            .hit();
        }
        if timed_out && progress.consumed < pending {
            progress.last_failed = true;
            progress
                .error
                .get_or_insert_with(|| io::ErrorKind::TimedOut.into());
        }
        self.apply_receipts(progress)
    }

    pub(super) fn settle(&mut self, _ready: bool) -> bool {
        #[cfg(target_os = "linux")]
        if let Some(a) = &mut self.active {
            if !_ready {
                return self.cancel_and_account(true);
            }
            let progress = a.pipeline.try_collect();
            return self.apply_receipts(progress);
        }
        true
    }

    pub(super) async fn wait_and_collect(&mut self) -> bool {
        let retired = self.owner.retire_notify.notified();
        tokio::pin!(retired);
        retired.as_mut().enable();
        if self.owner.is_ready() {
            tokio::select! {
                biased;
                _ = retired => (),
                ready = self.wait_ready() => return self.settle(ready),
            }
        }
        #[cfg(target_os = "linux")]
        self.cancel_and_account(false);
        false
    }

    pub(super) async fn flush_all(&mut self) -> bool {
        let mut ok = true;
        while self.pending_endpoint().is_some() {
            ok = self.wait_and_collect().await;
        }
        ok
    }

    #[cfg(target_os = "linux")]
    async fn physical(
        &mut self,
        endpoint: &Arc<UdpEndpoint>,
        sender: &crate::control::netstack::DatagramSender,
        scope: crate::control::netstack::PacketScope,
        payloads: &[&[u8]],
        suspended: &AtomicBool,
        current: impl Fn() -> bool,
    ) -> SourceReplyDisposition {
        let client = self.owner.scope.client;
        let mut offset = 0;
        loop {
            let end = if payloads.len() > 1 && !current() {
                1
            } else {
                payloads.len()
            };
            if offset >= end || !self.owner.is_ready() {
                break;
            }
            let a = self.active.get_or_insert_with(|| ActivePipeline {
                endpoint: endpoint.clone(),
                pipeline: PhysicalReplyPipeline::new(scope.clone()),
                oldest_submitted: ReplyTime::now(),
            });
            let (collected, submitted) =
                a.pipeline
                    .collect_and_submit(sender, client, &payloads[offset..end]);
            self.apply_receipts(collected);
            offset += submitted.consumed;
            if let Some(e) = submitted.error {
                return if delivery_failed(endpoint, &e) {
                    SourceReplyDisposition::Observed
                } else {
                    SourceReplyDisposition::Drop
                };
            }
            if offset == end {
                break;
            }
            // The worker may fail a follower. Resolve a split run's enrolled prefix before
            // starting a new FIFO run; never replay its failed or stale suffix.
            suspended.store(true, Ordering::Relaxed);
            if offset != 0 {
                if !self.flush_all().await {
                    break;
                }
            } else {
                self.wait_and_collect().await;
            }
        }
        SourceReplyDisposition::InFlight
    }
}

#[cfg(target_os = "linux")]
impl Drop for SourceReplyPipeline<'_> {
    fn drop(&mut self) {
        self.cancel_and_account(false);
    }
}

// Cancellation can follow a committed TUN/kernel prefix or already published XDP receipts.
struct DeliveredPrefix<'a> {
    endpoint: &'a UdpEndpoint,
    sent: &'a Mutex<crate::control::netstack::BatchSend>,
    accounted: usize,
    accounted_bytes: usize,
}

impl DeliveredPrefix<'_> {
    fn flush(&mut self) {
        let (accepted, bytes) = {
            let sent = self.sent.lock();
            (sent.accepted, sent.bytes)
        };
        if accepted != self.accounted {
            let count = accepted - self.accounted;
            let delivered = bytes - self.accounted_bytes;
            self.accounted = accepted;
            self.accounted_bytes = bytes;
            record_delivered(self.endpoint, count, delivered);
        }
    }

    async fn during<T>(&mut self, suspended: &AtomicBool, operation: impl Future<Output = T>) -> T {
        let mut op = std::pin::pin!(operation);
        std::future::poll_fn(|cx| {
            let result = op.as_mut().poll(cx);
            if result.is_pending() {
                suspended.store(true, Ordering::Relaxed);
                self.flush();
            }
            result
        })
        .await
    }
}

impl Drop for DeliveredPrefix<'_> {
    fn drop(&mut self) {
        self.flush();
    }
}

pub(super) async fn deliver_source_reply_batch(
    pool: &UdpEndpointPool,
    pipe: &mut SourceReplyPipeline<'_>,
    peer: SocketAddr,
    target: SourceReplyTarget,
    payloads: &[&[u8]],
) -> SourceReplyDisposition {
    let owner = pipe.owner;
    let suspended = AtomicBool::new(false);
    match target {
        SourceReplyTarget::Flow(endpoint) => {
            let source = owner.scope.reply.source(peer);
            let Ok(_delivery) = pool
                .bare_idle
                .map(|_| endpoint.begin_delivery())
                .transpose()
            else {
                return SourceReplyDisposition::Drop;
            };
            if source.is_ipv4() != owner.scope.client.is_ipv4() {
                endpoint.drop_reply("reply_family_mismatch", "reply_family_mismatch");
                return SourceReplyDisposition::Drop;
            }
            #[cfg(test)]
            {
                let hook = endpoint.source_reply_hook.lock().clone();
                if let Some(hook) = hook {
                    pipe.flush_all().await;
                    hook.entered.notify_one();
                    let retired = owner.retire_notify.notified();
                    if !owner.is_ready() {
                        return SourceReplyDisposition::Drop;
                    }
                    tokio::select! { biased; _ = retired => return SourceReplyDisposition::Drop, _ = hook.release.notified() => () }
                    suspended.store(true, Ordering::Relaxed);
                }
            }
            // The synchronous prefix shares admission. A suspended suffix must still belong
            // to the original live view, never its replacement at the same tuple.
            let current = || {
                if !suspended.load(Ordering::Relaxed) {
                    return true;
                }
                let live = pool.source_reply_current(owner, peer, &endpoint);
                if live {
                    suspended.store(false, Ordering::Relaxed);
                }
                live
            };
            if let ReplySocketFd::Packet(sender) = &endpoint.source_reply_socket().socket {
                match sender.physical_scope(owner.scope.client) {
                    #[cfg(target_os = "linux")]
                    Ok(Some(scope)) => {
                        return pipe
                            .physical(&endpoint, sender, scope, payloads, &suspended, current)
                            .await;
                    }
                    Err(error) => {
                        return if delivery_failed(&endpoint, &error) {
                            SourceReplyDisposition::Observed
                        } else {
                            SourceReplyDisposition::Drop
                        };
                    }
                    _ => (),
                }
            }
            let sent = Mutex::default();
            let mut prefix = DeliveredPrefix {
                endpoint: &endpoint,
                sent: &sent,
                accounted: 0,
                accounted_bytes: 0,
            };
            let result = prefix
                .during(&suspended, async {
                    let mut send = std::pin::pin!(endpoint.source_reply_socket().send_batch(
                        payloads,
                        owner.scope.client,
                        &sent,
                        &current
                    ));
                    match std::future::poll_fn(|cx| Poll::Ready(send.as_mut().poll(cx))).await {
                        Poll::Ready(result) => result,
                        Poll::Pending => {
                            suspended.store(true, Ordering::Relaxed);
                            tokio::time::timeout(TRANSPORT_SEND_TIMEOUT, send)
                                .await
                                .map_err(io::Error::from)?
                        }
                    }
                })
                .await;
            let failed = result
                .as_ref()
                .is_err_and(|e| delivery_failed(&endpoint, e));
            prefix.flush();
            if prefix.accounted != 0 {
                SourceReplyDisposition::FlowDelivered
            } else if failed {
                SourceReplyDisposition::Observed
            } else {
                SourceReplyDisposition::Drop
            }
        }
        SourceReplyTarget::Foreign => {
            let [data] = *payloads else {
                unreachable!("foreign replies are admitted individually")
            };
            if peer.is_ipv4() != owner.scope.client.is_ipv4() {
                return SourceReplyDisposition::Drop;
            }
            let socket = match pool.foreign_socket(owner, peer) {
                Ok(socket) => socket,
                Err(error) if is_auxiliary_retirement(&error) => {
                    return SourceReplyDisposition::Drop;
                }
                Err(error) => {
                    debug!("UDP foreign reply socket creation failed: {}", error);
                    return SourceReplyDisposition::Observed;
                }
            };
            let Some(_reply) = pool.admit_foreign_source_reply(owner, peer, u64::MAX) else {
                return SourceReplyDisposition::Drop;
            };
            #[cfg(test)]
            {
                let hook = owner.foreign_reply_hook.lock().clone();
                if let Some(hook) = hook {
                    hook.entered.notify_one();
                    hook.release.notified().await;
                }
            }
            let disposition = send_reply(&socket, data, owner.scope.client).await;
            match disposition {
                SourceReplyDisposition::ForeignDelivered(_) => {
                    if let Some(tracker) = owner.state.lock().foreign_tracker() {
                        tracker.add_bytes(0, data.len() as u64);
                    }
                }
                SourceReplyDisposition::Observed => debug!("UDP foreign reply delivery failed"),
                _ => {}
            }
            disposition
        }
        SourceReplyTarget::Drop => SourceReplyDisposition::Drop,
    }
}

#[cfg(packet_datapath)]
pub(in crate::control::udp_endpoint) type ReplyId = SourceReplyTarget<u64>;
impl UdpEndpointPool {
    pub(in crate::control::udp_endpoint) fn reply_id<T>(
        &self,
        owner: &SourceOwner,
        peer: SocketAddr,
        rx_seq: u64,
        identity: impl FnOnce(&Arc<UdpEndpoint>) -> T,
    ) -> SourceReplyTarget<T> {
        use SourceReplyTarget::*;
        match self.classify_source_reply(owner, peer) {
            Flow(ep) if ep.source_view().id() <= rx_seq => {
                owner.valid_rx.store(true, Ordering::Release);
                ep.reply_received();
                Flow(identity(&ep))
            }
            Foreign if owner.binding_seq.load(Ordering::Acquire) <= rx_seq => Foreign,
            _ => Drop,
        }
    }
}

#[cfg(packet_datapath)]
pub(in crate::control::udp_endpoint) struct DeliveryRun {
    pub deadline: Instant,
    pub remaining: usize,
    guard: Option<Delivery>,
}

#[cfg(packet_datapath)]
impl SourceReplyLease {
    pub(in crate::control::udp_endpoint) fn discard_run(
        &self,
        (peer, seq): (SocketAddr, u64),
        target: &ReplyId,
        timed_out: bool,
    ) -> bool {
        use SourceReplyTarget::*;
        let (pool, owner) = (&self.pool, &self.owner);
        match (target, pool.classify_source_reply(owner, peer)) {
            (Flow(id), Flow(ep)) if *id == ep.source_view().id() => {
                if !timed_out {
                    return false;
                }
                delivery_failed(&ep, &io::ErrorKind::TimedOut.into());
            }
            (Foreign, Foreign) if owner.binding_seq.load(Ordering::Acquire) > seq => return true,
            (Foreign, Foreign) if timed_out => (),
            (Foreign, Foreign) => return false,
            _ => return true,
        }
        owner.note_reply();
        true
    }
    pub(in crate::control::udp_endpoint) fn publish(
        &self,
        (peer, seq): (SocketAddr, u64),
        target: &ReplyId,
        parts: &[&[u8]],
        (tun, waker): (&mut TunReplyCtx<'_>, &Waker),
        pending: &mut Option<DeliveryRun>,
        now: Instant,
    ) -> (usize, bool) {
        use SourceReplyTarget::*;
        let (owner, pool) = (&self.owner, &self.pool);
        let client = owner.scope.client;
        // Only the head run can own a delivery. Never pin a different view behind it.
        let mut run = pending.take().unwrap_or(DeliveryRun {
            deadline: now + TRANSPORT_SEND_TIMEOUT,
            remaining: parts.len(),
            guard: None,
        });
        let skip = (parts.len(), false);
        let mismatch = owner.scope.reply.source(peer).is_ipv4() != client.is_ipv4();
        let (_foreign, socket);
        let current = pool.classify_source_reply(owner, peer);
        let (reply, endpoint) = match (target, &current) {
            (Flow(id), Flow(ep)) if *id == ep.source_view().id() => {
                if mismatch {
                    ep.drop_reply("reply_family_mismatch", "reply_family_mismatch");
                    return skip;
                }
                if pool.bare_idle.is_some() && run.guard.is_none() {
                    let Ok(d) = ep.begin_delivery() else {
                        return skip;
                    };
                    run.guard = Some(d);
                }
                (ep.source_reply_socket(), Some(ep))
            }
            (Foreign, Foreign) if !mismatch => {
                socket = match pool.foreign_socket(owner, peer) {
                    Ok(s) => s,
                    Err(e) if is_auxiliary_retirement(&e) => return skip,
                    Err(_) => {
                        owner.note_reply();
                        return (1, true);
                    }
                };
                let Some(g) = pool.admit_foreign_source_reply(owner, peer, seq) else {
                    return skip;
                };
                _foreign = g;
                (&socket, None)
            }
            _ => return skip,
        };
        let ReplySocketFd::Packet(sender) = &reply.socket else {
            return skip;
        };
        let batch = tun.send_cpu_batch(sender, client, parts, waker);
        let n = batch.accepted;
        if n != 0 {
            let bytes = parts[..n].iter().map(|p| p.len()).sum();
            if let Some(ep) = endpoint {
                record_delivered(ep, n, bytes);
            } else {
                if let Some(tracker) = owner.state.lock().foreign_tracker() {
                    tracker.add_bytes(0, bytes as u64);
                }
                owner.report_available(monotonic_nanos());
            }
        }
        if let Some(e) = &batch.error {
            if let Some(ep) = endpoint {
                delivery_failed(ep, e);
            }
            owner.note_reply();
            return (parts.len(), true);
        }
        run.remaining -= n;
        *pending = (run.remaining != 0).then_some(run);
        (n, n != 0)
    }
}
