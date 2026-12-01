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
        mut packets: &[&[u8]],
        cx: &mut Context<'_>,
    ) -> ReplyProgress {
        #[cfg(target_os = "linux")]
        if let Some(shared) = self.scope.0.local.get() {
            return self
                .physical
                .submit(shared, &self.sender, self.client, packets, cx);
        }
        let mut progress = ReplyProgress::default();
        let mut waiter = Waiter {
            scope: &self.scope,
            index: self.credit.take(),
        };
        self.scope.0.with(|inner| {
            let binding = self.scope.binding();
            if self.sender.binding != binding || binding & 1 != 0 || inner.closing || inner.aborted
            {
                progress.error = Some(closed());
                return;
            }
            let context = self.sender.source_context();
            let v6 = self.client.is_ipv6();
            let segment_cap = if context.is_none() && inner.cpu_tx_caps.uso(v6) {
                inner
                    .stack
                    .as_ref()
                    .expect("open scope stack")
                    .udp_segment_capacity(v6)
            } else {
                0
            };
            let payload_cap = inner
                .frame_size
                .min(usize::from(u16::MAX))
                .saturating_sub(honk_netstack::wire::ip_header_len(v6) + 8);
            while let Some(&first) = packets.first() {
                let lease = match inner.ledger.reserve_tx(TxClass::Bulk) {
                    Ok(lease) => lease,
                    Err(
                        honk_datapath::buffer::LedgerError::NoFrame
                        | honk_datapath::buffer::LedgerError::NoDescriptor,
                    ) => {
                        match waiter.pending::<()>(inner, cx, WaitFor::Credit) {
                            Poll::Pending => self.credit = waiter.index.take(),
                            Poll::Ready(Err(e)) => progress.error = Some(e),
                            Poll::Ready(Ok(())) => unreachable!(),
                        }
                        break;
                    }
                    Err(e) => {
                        progress.error = Some(io::Error::other(e));
                        break;
                    }
                };
                let n = if packets.len() > 1 && !first.is_empty() && first.len() <= segment_cap {
                    honk_netstack::udp_gso_prefix(packets, payload_cap).0
                } else {
                    1
                };
                let result = if n > 1 {
                    inner.send_reserved_udp_gso(
                        lease,
                        self.sender.source,
                        self.client,
                        &packets[..n],
                    )
                } else {
                    inner
                        .send_reserved_udp(lease, self.sender.source, self.client, first, context)
                        .map(|_| ())
                };
                match result {
                    Ok(()) => {
                        packets = &packets[n..];
                        progress.consumed += n;
                        progress.accepted += n;
                    }
                    Err(e) => {
                        progress.error = Some(e);
                        break;
                    }
                }
            }
        });
        progress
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
