use super::*;
#[cfg(target_os = "linux")]
use crate::control::netstack::direct_reply::{
    PROXY_REPLY_PIPELINE, PhysicalReplyPipeline, ReplyDelivery, ReplyProgress,
};
use std::task::Poll;
use tokio::time::Instant as ReplyTime;

pub(in crate::control::udp_endpoint) enum SourceReplyTarget {
    Flow {
        endpoint: Arc<UdpEndpoint>,
        source: SocketAddr,
    },
    Foreign(SocketAddr),
    Drop,
}

struct ForeignReplyGuard<'a>(&'a SourceOwner);

impl Drop for ForeignReplyGuard<'_> {
    fn drop(&mut self) {
        self.0.state.lock().active_foreign_reply = None;
    }
}

impl UdpEndpointPool {
    /// One lookup admits a synchronous run to a live, attached view. After suspension,
    /// the remaining suffix must revalidate against that same endpoint.
    pub(in crate::control::udp_endpoint) fn classify_source_reply(
        &self,
        owner: &SourceOwner,
        peer: SocketAddr,
    ) -> SourceReplyTarget {
        let key = match owner.scope.reply {
            ReplyProjection::ActualPeer => EndpointKey::new(
                owner.scope.domain,
                owner.scope.client,
                peer,
                owner.scope.packet_source.map(|source| source.lineage),
            ),
            ReplyProjection::RewriteTo(original) => EndpointKey::new(
                owner.scope.domain,
                owner.scope.client,
                original,
                owner.scope.packet_source.map(|source| source.lineage),
            ),
        };
        let Some(entry) = self.endpoints.get(&key) else {
            return match owner.scope.reply {
                ReplyProjection::ActualPeer => {
                    let state = owner.state.lock();
                    if state
                        .retired_reply_peers
                        .contains(&normalize_socket_addr(peer))
                    {
                        SourceReplyTarget::Drop
                    } else {
                        SourceReplyTarget::Foreign(peer)
                    }
                }
                ReplyProjection::RewriteTo(_) => SourceReplyTarget::Drop,
            };
        };
        match entry.value() {
            EndpointEntry::Ready(ready)
                if ready.alive.load(Ordering::Acquire)
                    && !ready.endpoint.dead.load(Ordering::Acquire)
                    && ready.endpoint.begin_source_reply(owner.id) =>
            {
                SourceReplyTarget::Flow {
                    endpoint: Arc::clone(&ready.endpoint),
                    source: match owner.scope.reply {
                        ReplyProjection::ActualPeer => peer,
                        ReplyProjection::RewriteTo(original) => original,
                    },
                }
            }
            EndpointEntry::Initializing(_)
            | EndpointEntry::Ready(_)
            | EndpointEntry::Retiring { .. } => SourceReplyTarget::Drop,
        }
    }

    pub(super) fn source_reply_current(
        &self,
        owner: &SourceOwner,
        peer: SocketAddr,
        endpoint: &Arc<UdpEndpoint>,
    ) -> bool {
        matches!(self.classify_source_reply(owner, peer),
            SourceReplyTarget::Flow { endpoint: found, .. } if Arc::ptr_eq(&found, endpoint))
    }

    fn admit_foreign_source_reply<'a>(
        &self,
        owner: &'a SourceOwner,
        peer: SocketAddr,
    ) -> Option<ForeignReplyGuard<'a>> {
        if self
            .sources
            .get(&owner.scope)
            .is_none_or(|entry| entry.id != owner.id)
        {
            return None;
        }
        let entry = self.endpoints.entry(EndpointKey::new(
            owner.scope.domain,
            owner.scope.client,
            peer,
            owner.scope.packet_source.map(|source| source.lineage),
        ));
        if !matches!(entry, dashmap::mapref::entry::Entry::Vacant(_)) {
            return None;
        }
        let mut state = owner.state.lock();
        let peer = normalize_socket_addr(peer);
        if !matches!(owner.scope.reply, ReplyProjection::ActualPeer)
            || state.retirement.is_some()
            || state.retired_reply_peers.contains(&peer)
            || state.active_foreign_reply.is_some()
        {
            return None;
        }
        state.active_foreign_reply = Some(peer);
        Some(ForeignReplyGuard(owner))
    }
}

pub(super) enum SourceReplyDisposition {
    #[cfg(target_os = "linux")]
    InFlight,
    Delivered(i64),
    Observed,
    Drop,
}
/// Retains a notification destination, never permission to deliver another packet.
#[derive(Default)]
pub(super) struct ReplyNotifications(Option<Arc<UdpEndpoint>>);
impl ReplyNotifications {
    pub(super) fn flush(&mut self) {
        if let Some(endpoint) = self.0.take() {
            endpoint.reply_notify.notify_waiters();
        }
    }
    fn enter(&mut self, endpoint: &Arc<UdpEndpoint>) {
        if self
            .0
            .as_ref()
            .is_some_and(|old| !Arc::ptr_eq(old, endpoint))
        {
            self.flush();
        }
    }
}
impl Drop for ReplyNotifications {
    fn drop(&mut self) {
        self.flush();
    }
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
        Ok(_) => SourceReplyDisposition::Delivered(monotonic_nanos()),
        Err(error) if is_auxiliary_retirement(&error) => SourceReplyDisposition::Drop,
        Err(_) => SourceReplyDisposition::Observed,
    }
}

#[cfg(all(test, target_os = "linux"))]
#[tokio::test]
async fn source_reply_distinguishes_retired_binding_from_failed_delivery() {
    let root = honk_netstack::MemoryBudget::new(4 << 20);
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
        SourceReplyDisposition::Delivered(_)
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

fn record_delivered(
    endpoint: &UdpEndpoint,
    stats: &StatsManager,
    accepted: usize,
    bytes: usize,
) -> i64 {
    let now = monotonic_nanos();
    endpoint.advance_reply_at(now, accepted);
    if let Some(elapsed) = endpoint.take_first_reply_metric() {
        stats.record_udp_first_reply_latency(elapsed);
    }
    endpoint.record_source_reply(bytes as u64);
    now
}

fn delivery_failed(endpoint: &UdpEndpoint, error: &io::Error) -> bool {
    if is_auxiliary_retirement(error) {
        return false;
    }
    endpoint
        .native
        .dropped("client_delivery_failed", Some("client_send_failed"));
    debug!(%error, "UDP source reply delivery failed");
    true
}

#[cfg(target_os = "linux")]
impl ReplyDelivery for UdpEndpoint {
    fn published(&self, count: usize, bytes: usize) {
        let EndpointTransport::Source(source) = &self.transport else {
            unreachable!("physical source receipt")
        };
        let now = record_delivered(self, &source.owner.stats, count, bytes);
        self.reply_notify.notify_waiters();
        source.owner.report_available(now);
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

    pub(super) fn has_pending(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.active.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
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
        let mut progress = a.pipeline.cancel_and_collect(Some(&view));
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
        while self.has_pending() {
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
    endpoint: &'a Arc<UdpEndpoint>,
    stats: &'a StatsManager,
    notices: &'a mut ReplyNotifications,
    sent: &'a Mutex<crate::control::netstack::BatchSend>,
    accounted: usize,
    accounted_bytes: usize,
    last_delivery: Option<i64>,
}

impl DeliveredPrefix<'_> {
    fn flush(&mut self) {
        let (accepted, bytes) = {
            let sent = self.sent.lock();
            (sent.accepted, sent.bytes)
        };
        if accepted != self.accounted {
            self.last_delivery = Some(record_delivered(
                self.endpoint,
                self.stats,
                accepted - self.accounted,
                bytes - self.accounted_bytes,
            ));
            self.accounted = accepted;
            self.accounted_bytes = bytes;
            self.notices.0 = Some(Arc::clone(self.endpoint));
        }
    }

    async fn during<T>(&mut self, suspended: &AtomicBool, operation: impl Future<Output = T>) -> T {
        let mut op = std::pin::pin!(operation);
        std::future::poll_fn(|cx| {
            let result = op.as_mut().poll(cx);
            if result.is_pending() {
                suspended.store(true, Ordering::Relaxed);
                self.flush();
                self.notices.flush();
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
    notices: &mut ReplyNotifications,
) -> SourceReplyDisposition {
    let owner = pipe.owner;
    let suspended = AtomicBool::new(false);
    #[cfg(target_os = "linux")]
    if pipe.active.as_ref().is_some_and(|a| !matches!(&target, SourceReplyTarget::Flow {endpoint, ..} if Arc::ptr_eq(endpoint, &a.endpoint))) {
        pipe.flush_all().await;
        suspended.store(true, Ordering::Relaxed);
        if !owner.is_ready() { return SourceReplyDisposition::Drop; }
    }
    match target {
        SourceReplyTarget::Flow { endpoint, source } => {
            let Ok(_delivery) = pool
                .bare_idle
                .map(|_| endpoint.begin_delivery())
                .transpose()
            else {
                return SourceReplyDisposition::Drop;
            };
            notices.enter(&endpoint);
            endpoint.native.reply_received();
            if source.is_ipv4() != owner.scope.client.is_ipv4() {
                endpoint
                    .native
                    .dropped("reply_family_mismatch", Some("reply_family_mismatch"));
                return SourceReplyDisposition::Drop;
            }
            #[cfg(test)]
            {
                let hook = endpoint.source_reply_hook.lock().clone();
                if let Some(hook) = hook {
                    pipe.flush_all().await;
                    notices.flush();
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
                stats: &owner.stats,
                notices,
                sent: &sent,
                accounted: 0,
                accounted_bytes: 0,
                last_delivery: None,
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
            if let Some(now) = prefix.last_delivery {
                SourceReplyDisposition::Delivered(now)
            } else if failed {
                SourceReplyDisposition::Observed
            } else {
                SourceReplyDisposition::Drop
            }
        }
        SourceReplyTarget::Foreign(source) => {
            let [data] = *payloads else {
                unreachable!("foreign replies are admitted individually")
            };
            notices.flush();
            if source.is_ipv4() != owner.scope.client.is_ipv4() {
                return SourceReplyDisposition::Drop;
            }
            let socket = match pool.foreign_replies.get(
                owner.scope.domain,
                source,
                owner.packet_source.as_ref(),
            ) {
                Ok(socket) => socket,
                Err(error) if is_auxiliary_retirement(&error) => {
                    return SourceReplyDisposition::Drop;
                }
                Err(error) => {
                    debug!("UDP foreign reply socket creation failed: {}", error);
                    return SourceReplyDisposition::Observed;
                }
            };
            let Some(_reply) = pool.admit_foreign_source_reply(owner, source) else {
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
                SourceReplyDisposition::Delivered(_) => {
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
