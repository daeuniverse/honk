use super::*;
use crate::control::netstack::{PacketOwner, PacketScope, capture_scope_with_output};
use honk_netstack::TxCaps;
use honk_outbound::proxy::{
    MultiTargetTransport, PacketSend, PacketSlots, PacketTransport, RecvUdpFuture, SendUdpFuture,
};
use honk_quota::MemoryBudget;
use std::collections::VecDeque;

pub fn scope(mtu: u32, bulk: usize, uso: bool) -> (PacketScope, PacketOwner, Arc<MemoryBudget>) {
    let root = MemoryBudget::new(32 << 20);
    let caps = TxCaps {
        uso4: uso,
        udp_csum4: true,
        ..TxCaps::NONE
    };
    let (scope, owner) = capture_scope_with_output(
        mtu,
        1,
        bulk,
        65535,
        caps,
        honk_netstack::CongestionControl::Cubic,
        &root,
    )
    .unwrap();
    (scope, owner, root)
}

pub const fn local(port: u16) -> SocketAddr {
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port)
}
pub const DST: SocketAddr = local(53);
pub type Batch = (bool, Vec<SocketAddr>);

#[derive(Debug, Default)]
pub struct Reads {
    numbered: Option<(SocketAddr, usize)>,
    sent: AtomicUsize,
    batches: Mutex<VecDeque<Batch>>,
    backlog: AtomicBool,
    pub optimistic: AtomicBool,
    probes: AtomicUsize,
    hints: AtomicUsize,
    pub widths: Mutex<Vec<usize>>,
    pub partial: AtomicBool,
    pub resume: Notify,
    pub sizes: Mutex<VecDeque<usize>>,
}

impl Reads {
    pub fn numbered(peer: SocketAddr, count: usize, optimistic: bool) -> Arc<Self> {
        Arc::new(Self {
            numbered: Some((peer, count)),
            optimistic: optimistic.into(),
            ..Default::default()
        })
    }

    pub fn scripted(batches: impl IntoIterator<Item = Batch>) -> Arc<Self> {
        Arc::new(Self {
            batches: Mutex::new(batches.into_iter().collect()),
            ..Default::default()
        })
    }

    fn available(&self) -> bool {
        match self.numbered {
            Some((_, end)) => self.sent.load(Ordering::Relaxed) < end,
            None => self.backlog.load(Ordering::Relaxed),
        }
    }

    pub fn assert_optimistic_probes(&self) {
        assert!(!self.available());
        assert_eq!(self.hints.load(Ordering::Relaxed), 2);
        assert_eq!(self.probes.load(Ordering::Relaxed), 2, "growth only");
    }
}

impl MultiTargetTransport for Reads {
    fn enable_dialed_domain_reply_ports(&self) {}
}

impl PacketTransport for Reads {
    fn relay_addr(&self) -> SocketAddr {
        self.numbered.map_or(DST, |(peer, _)| peer)
    }
    fn start_send<'a>(&'a self, _: PacketSend<'a>) -> SendUdpFuture<'a> {
        unreachable!()
    }
    fn continue_receive_burst(&self) -> bool {
        self.hints.fetch_add(1, Ordering::Relaxed);
        self.optimistic.load(Ordering::Relaxed) || self.receive_backlog()
    }
    fn receive_backlog(&self) -> bool {
        self.probes.fetch_add(1, Ordering::Relaxed);
        self.available()
    }
    fn receive<'a>(&'a self, slots: PacketSlots<'a>) -> RecvUdpFuture<'a> {
        RecvUdpFuture::new(async move {
            let PacketSlots::Batch(slots) = slots else {
                panic!("expected batch")
            };
            self.widths.lock().push(slots.len());
            if let Some((peer, _)) = self.numbered {
                if !self.available() {
                    return std::future::pending().await;
                }
                let first = self.sent.fetch_add(slots.len(), Ordering::Relaxed);
                for (i, slot) in slots.iter_mut().enumerate() {
                    slot.wire[0] = (first + i) as u8;
                    slot.packet = Ok(Some((0..1, peer)));
                }
                return Ok((slots.len(), None));
            }
            if self.partial.load(Ordering::Relaxed) && self.batches.lock().is_empty() {
                // A second receive cannot reconstruct this already consumed header.
                self.resume.notified().await;
                self.partial.store(false, Ordering::Relaxed);
                slots[0].wire[0] = 99;
                slots[0].packet = Ok(Some((0..1, DST)));
                return Ok((1, None));
            }
            let batch = self.batches.lock().pop_front();
            let Some((more, peers)) = batch else {
                return std::future::pending().await;
            };
            self.backlog.store(more, Ordering::Relaxed);
            for (i, peer) in peers.iter().enumerate() {
                let size = self.sizes.lock().pop_front().unwrap_or(1);
                if size == 0 {
                    slots[i].packet = Err(io::ErrorKind::BrokenPipe.into());
                    continue;
                }
                slots[i].wire[..size].fill(i as u8);
                slots[i].packet = Ok(Some((0..size, *peer)));
            }
            Ok((peers.len(), None))
        })
    }
}
