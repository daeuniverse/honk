use super::*;
use honk_netstack::MAX_TX_BURST as BATCH;

/// A Direct flow owns the original sender and any uncollected physical publication receipts.
/// TUN accepts at funded Stack publication, not at the subsequent device write.
pub(in crate::control) struct DirectReplySink {
    sender: DatagramSender,
    scope: PacketScope,
    client: SocketAddr,
    credit: Option<usize>,
    #[cfg(target_os = "linux")]
    physical: local::PhysicalReceipts,
}
#[derive(Default)]
pub(in crate::control) struct ReplyProgress {
    pub consumed: usize,
    pub accepted: usize,
    #[cfg(target_os = "linux")]
    pub bytes: usize,
    // A split proxy run follows its own last receipt, not an older run's error.
    #[cfg(target_os = "linux")]
    pub last_failed: bool,
    pub error: Option<io::Error>,
}

impl ReplyProgress {
    fn published(sent: BatchSend, error: Option<io::Error>) -> Self {
        Self {
            consumed: sent.accepted,
            accepted: sent.accepted,
            #[cfg(target_os = "linux")]
            bytes: sent.bytes,
            #[cfg(target_os = "linux")]
            last_failed: false,
            error,
        }
    }
}

impl TunReplyCtx<'_> {
    pub(in crate::control) fn send_cpu_batch(
        &mut self,
        sender: &DatagramSender,
        client: SocketAddr,
        packets: &[&[u8]],
        waker: &Waker,
    ) -> ReplyProgress {
        let mut sent = BatchSend::default();
        let result = sender.send_cpu_batch(self.scope, self.inner, packets, client, &mut sent);
        if matches!(result, Ok(false)) && !self.waiters.iter().any(|w| w.will_wake(waker)) {
            // At most one live signal per UDP slot. Recycle stale waiters on a full turnover.
            if self.waiters.len() == self.waiters.capacity() {
                self.waiters.remove(0).wake();
            }
            self.waiters.push(waker.clone());
        }
        ReplyProgress::published(sent, result.err())
    }
}

impl DirectReplySink {
    pub(in crate::control) fn new(
        sender: &DatagramSender,
        client: SocketAddr,
        _index: usize,
    ) -> io::Result<Self> {
        let scope = sender.output_scope(client)?.clone();
        Ok(Self {
            sender: sender.clone(),
            scope,
            client,
            credit: None,
            #[cfg(target_os = "linux")]
            physical: local::PhysicalReceipts::new(_index),
        })
    }

    pub(in crate::control) fn pending(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.physical.pending()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
    pub(in crate::control) fn submit(
        &mut self,
        packets: &[&[u8]],
        cx: &mut Context<'_>,
        tun_reply: Option<&mut crate::control::netstack::TunReplyCtx<'_>>,
    ) -> ReplyProgress {
        if let Some(shared) = self.scope.0.local.get() {
            debug_assert!(self.credit.is_none());
            if !shared.physical
                && let Some(tun) = tun_reply.filter(|t| self.scope.same_owner(t.scope))
            {
                return tun.send_cpu_batch(&self.sender, self.client, packets, cx.waker());
            }
            #[cfg(target_os = "linux")]
            return self
                .physical
                .submit(shared, &self.sender, self.client, packets, cx);
        }
        let mut sent = BatchSend::default();
        let mut waiter = Waiter {
            scope: &self.scope,
            index: self.credit.take(),
        };
        let error =
            match self
                .sender
                .poll_cpu_batch(packets, self.client, &mut waiter, cx, &mut sent)
            {
                Poll::Ready(result) => result.err(),
                Poll::Pending => {
                    self.credit = waiter.index.take();
                    None
                }
            };
        ReplyProgress::published(sent, error)
    }
    pub(in crate::control) fn collect(
        &mut self,
        _cx: &mut Context<'_>,
        _lengths: &mut [usize; BATCH],
    ) -> ReplyProgress {
        #[cfg(target_os = "linux")]
        if self.physical.pending() {
            let mut sizes = _lengths.iter_mut();
            return self.physical.collect_with(
                self.scope.0.local.get().expect("physical reply receipts"),
                Some(_cx),
                |n| *sizes.next().expect("one length per receipt") = n,
            );
        }
        ReplyProgress::default()
    }
}
impl Drop for DirectReplySink {
    fn drop(&mut self) {
        if let Some(index) = self.credit.take() {
            drop(Waiter {
                scope: &self.scope,
                index: Some(index),
            })
        }
        #[cfg(target_os = "linux")]
        if let Some(shared) = self.scope.0.local.get() {
            self.physical.cancel_and_collect(shared, |_| {}, None);
        }
    }
}

#[cfg(target_os = "linux")]
pub(in crate::control) const PROXY_REPLY_PIPELINE: usize =
    3 * honk_outbound::proxy::MAX_NATIVE_DATAGRAMS;

#[cfg(target_os = "linux")]
pub(in crate::control) trait ReplyDelivery: Send + Sync {
    fn published(&self, count: usize, bytes: usize);
}

#[cfg(target_os = "linux")]
pub(in crate::control) struct PhysicalReplyPipeline {
    receipts: local::PhysicalReceipts<PROXY_REPLY_PIPELINE>,
    scope: PacketScope,
}

#[cfg(target_os = "linux")]
impl PhysicalReplyPipeline {
    pub(in crate::control) fn new(scope: PacketScope) -> Self {
        Self {
            receipts: local::PhysicalReceipts::new_unindexed(),
            scope,
        }
    }
    pub(in crate::control) fn pending(&self) -> bool {
        self.receipts.pending()
    }
    pub(in crate::control) fn available(&self) -> usize {
        self.receipts.available()
    }
    pub(in crate::control) fn collect_and_submit(
        &mut self,
        sender: &DatagramSender,
        client: SocketAddr,
        packets: &[&[u8]],
    ) -> (ReplyProgress, ReplyProgress) {
        self.receipts.collect_and_submit(
            self.scope.0.local.get().expect("physical output scope"),
            sender,
            client,
            packets,
        )
    }
    pub(in crate::control) fn try_collect(&mut self) -> ReplyProgress {
        self.receipts.collect_with(
            self.scope.0.local.get().expect("physical output scope"),
            None,
            |_| {},
        )
    }
    pub(in crate::control) fn poll_ready(&self, cx: &mut Context<'_>) -> Poll<()> {
        self.receipts
            .poll_ready(self.scope.0.local.get().expect("physical output scope"), cx)
    }
    pub(in crate::control) fn cancel_and_collect(
        &mut self,
        delivery: Option<&Arc<dyn ReplyDelivery>>,
    ) -> ReplyProgress {
        self.receipts.cancel_and_collect(
            self.scope.0.local.get().expect("physical output scope"),
            |_| {},
            delivery,
        )
    }
}

#[cfg(target_os = "linux")]
impl Drop for PhysicalReplyPipeline {
    fn drop(&mut self) {
        if self.pending() {
            self.cancel_and_collect(None);
        }
    }
}
