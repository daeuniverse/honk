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
    pub error: Option<io::Error>,
}

impl DirectReplySink {
    pub(in crate::control) fn new(
        sender: &DatagramSender,
        client: SocketAddr,
        _index: usize,
    ) -> io::Result<Self> {
        if sender
            .packet_source
            .as_ref()
            .and_then(SourceWork::plain_client)
            .is_some_and(|addr| {
                addr.port() != client.port()
                    || addr.ip().to_canonical() != client.ip().to_canonical()
            })
        {
            return Err(invalid("exact UDP source belongs to another client"));
        }
        let scope = sender.realm.as_ref().map_or(&sender.scope, |realm| {
            &realm.owners()[realm.worker_for_udp(client)]
        });
        Ok(Self {
            sender: sender.clone(),
            scope: scope.clone(),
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
    ) -> ReplyProgress {
        #[cfg(target_os = "linux")]
        if let Some(shared) = self.scope.0.local.get() {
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
        ReplyProgress {
            consumed: sent.accepted,
            accepted: sent.accepted,
            error,
        }
    }
    pub(in crate::control) fn collect(
        &mut self,
        _cx: &mut Context<'_>,
        _lengths: &mut [usize; BATCH],
    ) -> ReplyProgress {
        #[cfg(target_os = "linux")]
        if self.physical.pending() {
            return self.physical.collect(
                self.scope.0.local.get().expect("physical reply receipts"),
                _cx,
                _lengths,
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
            self.physical.cancel(shared)
        }
    }
}
