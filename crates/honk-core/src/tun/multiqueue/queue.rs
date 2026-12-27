use super::*;
use crate::tun::pump::{ReceiveBuffer, read_packet};
use std::os::fd::RawFd;

struct ReceiveTurn<'a> {
    index: usize,
    handoffs: &'a Handoffs,
    realm: &'a PacketRealm,
    endpoints: &'a PacketEndpoints,
    admission: &'a AtomicBool,
    driver: &'a mut PacketDriver,
}

impl Handoffs {
    pub(in crate::tun) fn receive(
        &self,
        fd: RawFd,
        rx: &mut ReceiveBuffer,
        driver: &mut PacketDriver,
        endpoints: &PacketEndpoints,
        admission: &AtomicBool,
        now: Instant,
    ) -> anyhow::Result<bool> {
        let open = || admission.load(Ordering::Acquire) && !endpoints.is_closing();
        let mut turn = ReceiveTurn {
            index: driver.worker(),
            handoffs: self,
            endpoints,
            admission,
            realm: endpoints.realm(driver.scope()).expect("TUN realm"),
            driver,
        };
        // Independently bound both sources so neither can starve the other or TX.
        let inbox_more = turn.drain()?;
        let (read_more, _) = rx.receive::<true, _>(
            now,
            open,
            |buf| read_packet(fd, buf).map(|n| Some((n, ()))),
            || Ok(false),
            |(), packet, meta| turn.raw(packet, meta, now),
        )?;
        endpoints.accept_local_ready(driver)?;
        Ok(inbox_more || read_more)
    }
}

impl ReceiveTurn<'_> {
    fn raw(&mut self, packet: &[u8], meta: RxMeta, ingress_at: Instant) -> anyhow::Result<()> {
        if self.handoffs.inboxes.len() == 1 {
            return self.admit(packet, meta, ingress_at);
        }
        let view = wire::PacketView::from_slice(packet);
        let (target, kind) = match view.parse_ip() {
            Ok(ip) => {
                let (owner, _) = self.realm.dispatch_parsed_owner(self.index, view, &ip)?;
                let kind = match ip.proto {
                    wire::PROTO_TCP => Dispatch::Tcp,
                    wire::PROTO_UDP => Dispatch::Udp,
                    _ => Dispatch::Other,
                };
                (owner.worker(), kind)
            }
            Err(wire::ParseError::Fragment) => (0, Dispatch::FragmentToOwner0),
            Err(_) => (0, Dispatch::Other),
        };
        if target != self.index {
            self.handoffs
                .send(target, kind, packet, None, meta, ingress_at);
            return Ok(());
        }
        self.handoffs.inboxes[target].local[kind as usize].fetch_add(1, Ordering::Relaxed);
        if let Some(complete) = self.local(
            packet,
            meta,
            ingress_at,
            matches!(kind, Dispatch::FragmentToOwner0),
        )? {
            self.completed(complete)?;
        }
        Ok(())
    }

    fn local(
        &mut self,
        packet: &[u8],
        meta: RxMeta,
        ingress_at: Instant,
        is_fragment: bool,
    ) -> anyhow::Result<Option<OwnedPacket>> {
        if is_fragment {
            return Ok(self.driver.reassemble_tun_local(packet, ingress_at));
        }
        self.admit(packet, meta, ingress_at)?;
        Ok(None)
    }

    fn completed(&mut self, packet: OwnedPacket) -> anyhow::Result<()> {
        let ingress_at = packet.completion_ingress();
        let (owner, _) = self
            .realm
            .dispatch_owner(0, wire::PacketView::from_slice(&packet))?;
        if owner.worker() == 0 {
            self.handoffs.inboxes[0].local[Dispatch::ReassembledToOwner as usize]
                .fetch_add(1, Ordering::Relaxed);
            self.admit(&packet, RxMeta::VERIFY, ingress_at)
        } else {
            self.handoffs.send(
                owner.worker(),
                Dispatch::ReassembledToOwner,
                &[],
                Some(packet),
                RxMeta::VERIFY,
                ingress_at,
            );
            Ok(())
        }
    }

    fn admit(&mut self, packet: &[u8], meta: RxMeta, ingress_at: Instant) -> anyhow::Result<()> {
        admit_result(
            self.endpoints
                .receive_local_tun_on(self.driver, packet, meta, ingress_at),
            self.endpoints,
        )
    }

    fn drain(&mut self) -> anyhow::Result<bool> {
        let inbox = &self.handoffs.inboxes[self.index];
        if !inbox.pending.load(Ordering::Acquire) {
            return Ok(false);
        }
        let started = Instant::now();
        let mut bytes = 0;
        for attempt in 0..BATCH {
            if !self.admission.load(Ordering::Acquire) || self.endpoints.is_closing() {
                return Ok(false);
            }
            if turn_limit(attempt, bytes, started, BATCH) {
                return Ok(true);
            }
            let record = {
                let mut records = inbox.records.lock();
                let Some(record) = records.pop_front() else {
                    inbox.pending.store(false, Ordering::Release);
                    return Ok(false);
                };
                record
            };
            let packet = record.complete.as_deref().unwrap_or(&record.cell);
            bytes += packet.len();
            let result = self.local(packet, record.meta, record.ingress_at, record.is_fragment);
            // The final fragment's credit is available for the second handoff even when
            // this drain started with all 64 cells occupied.
            self.handoffs.free.lock().push(record.cell);
            if let Some(complete) = result? {
                self.completed(complete)?;
            }
        }
        Ok(true)
    }
}
