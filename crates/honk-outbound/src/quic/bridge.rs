//! A session has one producer identity even when DATAGRAM and uni readers race.
use super::{defrag::*, *};
use crate::proxy::{
    BatchSendError, MultiTargetTransport, PacketRejection,
    addr::{ReplyPorts, SocksAddr},
};
use bytes::Bytes;
use honk_quota::{MemoryBudget, MemoryCharge, reserve_with_cap};
use std::{
    cell::RefCell,
    collections::LinkedList,
    sync::atomic::Ordering,
    task::{Poll, Waker},
};

thread_local! {static BELLS:RefCell<Option<Vec<Waker>>>=const{RefCell::new(None)};}
pub(super) struct WakeTurn(Option<Vec<Waker>>);
impl WakeTurn {
    pub fn start() -> Self {
        Self(BELLS.replace(Some(Vec::new())))
    }
}
impl Drop for WakeTurn {
    fn drop(&mut self) {
        let mut panic = None;
        for w in BELLS.replace(self.0.take()).unwrap() {
            if let Err(e) = std::panic::catch_unwind(|| w.wake()) {
                panic.get_or_insert(e);
            }
        }
        if !std::thread::panicking()
            && let Some(e) = panic
        {
            std::panic::resume_unwind(e)
        }
    }
}
pub fn notify_local(w: Waker) {
    if BELLS.with_borrow_mut(|v| {
        let Some(v) = v else { return true };
        if !v.iter().any(|old| old.will_wake(&w)) {
            v.push(w.clone())
        }
        false
    }) {
        w.wake()
    }
}

pub struct BindingClock {
    pub(super) seq: AtomicU64,
    pub(super) _credit: MemoryCharge,
}
impl BindingClock {
    pub fn advance(&self) -> u64 {
        self.seq
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_add(1))
            .expect("binding clock exhausted")
            + 1
    }
    pub(super) fn snapshot(&self) -> u64 {
        self.seq.load(Ordering::Acquire)
    }
}
pub type LocalBudget = (Arc<MemoryBudget>, Option<Arc<MemoryBudget>>);
struct Charged {
    data: Bytes,
    _credit: Arc<MemoryCharge>,
    _live: Option<Arc<()>>,
}
impl AsRef<[u8]> for Charged {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}
fn charged(data: Bytes, _credit: Arc<MemoryCharge>, _live: Option<Arc<()>>) -> Bytes {
    Bytes::from_owner(Charged {
        data,
        _credit,
        _live,
    })
}
type Packet = (Bytes, SocketAddr, u64);
pub(crate) struct Rx {
    state: SyncMutex<(Defragmenter, LinkedList<Packet>, bool)>,
    live: Arc<()>,
    waker: Waker,
    budget: LocalBudget,
    target: SocketAddr,
    domain: Option<Box<str>>,
    ports: Arc<ReplyPorts>,
    _memory: MemoryCharge,
}
pub(crate) fn project(
    addr: impl Into<Option<SocksAddr>>,
    frag: u8,
    name: Option<&str>,
    target: SocketAddr,
    ports: &ReplyPorts,
) -> Option<Option<SocketAddr>> {
    match addr.into() {
        Some(a) => a.reply_peer(name, target, ports).map(Some),
        None => (frag != 0).then_some(None),
    }
}
impl Rx {
    fn reserve(&self, n: usize) -> Option<MemoryCharge> {
        reserve_with_cap(&self.budget.0, self.budget.1.as_ref(), n)
    }
    pub(super) fn close(&self) {
        self.state.lock().2 = true;
        self.waker.wake_by_ref()
    }
    fn feed<K, A: Into<Option<SocksAddr>>>(&self, msg: Inbound<K, A>, seq: u64) -> bool {
        let Some(peer) = project(
            msg.addr,
            msg.frag_id,
            self.domain.as_deref(),
            self.target,
            &self.ports,
        ) else {
            return true;
        };
        let mut state = self.state.lock();
        if state.2 || Arc::strong_count(&self.live) > UDP_SESSION_QUEUE_CAP {
            return false;
        }
        let charge = |n| {
            self.reserve(n + size_of::<Charged>() + size_of::<Packet>() + 128)
                .map(Arc::new)
        };
        let Some(credit) = charge(msg.data.len()) else {
            return false;
        };
        let single = msg.frag_total == 1;
        let data = charged(
            Bytes::copy_from_slice(&msg.data),
            credit,
            single.then(|| self.live.clone()),
        );
        let Some((len, peer, seq, mut parts)) =
            state
                .0
                .assemble(msg.packet_id, msg.frag_id, msg.frag_total, peer, data, seq)
        else {
            return true;
        };
        let data = if single {
            parts.next().unwrap()
        } else {
            let Some(credit) = charge(len) else {
                return false;
            };
            let mut buf = vec![0; len];
            deliver(&mut buf, len, peer, parts).unwrap();
            charged(buf.into(), credit, Some(self.live.clone()))
        };
        let wake = state.1.is_empty();
        state.1.push_back((data, peer, seq));
        drop(state);
        if wake {
            self.waker.wake_by_ref()
        }
        true
    }
}
pub(crate) trait Codec: MultiTargetTransport {
    fn submit(
        &self,
        writer: Writer<'_>,
        target: SocketAddr,
        domain: Option<&str>,
        payloads: &[&[u8]],
    ) -> Poll<Result<usize, BatchSendError>>;
}
pub(crate) type Check<'a> = &'a dyn Fn() -> bool;
pub(crate) type Writer<'a> = (
    &'a Waker,
    Option<(&'a Rx, &'a mut LocalTx, Check<'a>, Option<Check<'a>>)>,
);
#[derive(Default)]
pub(crate) struct LocalTx {
    pub(super) frames: Option<DatagramFrames>,
    pub(super) cursor: usize,
    pub(super) dirty: bool,
    pub(super) closed: bool,
    pub(super) limit: (usize, usize),
    pub(super) work: (usize, usize),
}
impl Rx {
    pub(super) fn encode(
        &self,
        len: usize,
        header: usize,
        max: usize,
        encode: impl FnOnce() -> io::Result<DatagramFrames>,
    ) -> io::Result<DatagramFrames> {
        // TUIC continuations are shorter; Hy2 repeats the full address.
        let n = len
            .div_ceil(max.saturating_sub(header).max(1))
            .clamp(1, 255);
        let credit = Arc::new(
            self.reserve(len + n * (header + size_of::<Charged>() + 96))
                .ok_or(PacketRejection::Capacity)?,
        );
        let mut frames = encode()?;
        for f in frames.as_mut_slice() {
            *f = charged(std::mem::take(f), credit.clone(), None);
        }
        Ok(frames)
    }
}
pub struct LocalDatagramPort {
    codec: Arc<dyn Codec>,
    rx: Arc<Rx>,
    tx: LocalTx,
    pub clock: Arc<BindingClock>,
    session: u32,
}
impl LocalDatagramPort {
    pub(crate) fn claim<K: Copy + Into<u32>, A: Into<Option<SocksAddr>>>(
        codec: Arc<dyn Codec>,
        id: K,
        slot: &SessionSlot<Inbound<K, A>>,
        (domain, ports, limit): (Option<&str>, &Arc<ReplyPorts>, usize),
        waker: Waker,
        budget: LocalBudget,
    ) -> Option<Box<Self>> {
        let conn = codec.quic_path()?.1;
        let bytes = metadata()
            + size_of::<Self>()
            + size_of::<Rx>()
            + domain.map_or(0, str::len)
            + size_of::<Sink<Inbound<K, A>>>()
            + 512;
        let memory = reserve_with_cap(&budget.0, budget.1.as_ref(), bytes)?;
        let defrag = Defragmenter::new(limit);
        let rx = Arc::new(Rx {
            state: SyncMutex::new((defrag, LinkedList::new(), false)),
            live: Arc::new(()),
            waker,
            budget,
            target: codec.relay_addr(),
            domain: domain.map(Into::into),
            ports: ports.clone(),
            _memory: memory,
        });
        let mut sink = slot.lock();
        if !matches!(*sink, Sink::Unclaimed(_)) {
            return None;
        }
        let clock = conn.binding_clock(&rx.budget)?;
        let old = std::mem::replace(&mut *sink, Sink::Bridge(Arc::downgrade(&rx), Rx::feed));
        drop(sink);
        drop(old);
        Some(Box::new(Self {
            codec,
            rx,
            tx: Default::default(),
            clock,
            session: id.into(),
        }))
    }
    pub fn abandon(self) {
        self.codec.quic_path().unwrap().1.abandon_clock(self.clock);
    }
    pub fn closed(&self) -> bool {
        self.tx.closed || self.rx.state.lock().2
    }
    fn path(&self) -> QuicPathRef<'_> {
        self.codec.quic_path().unwrap()
    }
    pub fn pop(&self) -> io::Result<Option<Packet>> {
        let mut state = self.rx.state.lock();
        if state.1.is_empty() && state.2 {
            drop(state);
            return Err(self.path().demux_closed("QUIC session closed"));
        }
        Ok(state.1.pop_front())
    }
    pub fn backlog(&self) -> bool {
        let s = self.rx.state.lock();
        s.2 || !s.1.is_empty()
    }
    pub fn send(
        &mut self,
        target: SocketAddr,
        domain: Option<&str>,
        parts: &[&[u8]],
        live: Check<'_>,
        epoch: Option<Check<'_>>,
        limit: (usize, usize),
    ) -> Poll<io::Result<usize>> {
        self.tx.limit = limit;
        self.tx.work = (0, 0);
        let writer: Writer<'_> = (&self.rx.waker, Some((&self.rx, &mut self.tx, live, epoch)));
        self.codec
            .submit(writer, target, domain, parts)
            .map_err(|e| match e {
                BatchSendError::Io(e) => e,
                _ => unreachable!(),
            })
    }
    pub fn transport(&self) -> &dyn MultiTargetTransport {
        self.codec.as_ref()
    }
    pub fn attempt(&self) -> crate::proxy::QuicSendAttempt<'static> {
        crate::proxy::QuicSendAttempt::owned(self.codec.clone())
    }
    pub fn take_work(&mut self) -> (usize, usize) {
        std::mem::take(&mut self.tx.work)
    }
    pub fn admitted(&self) -> bool {
        self.tx.cursor > 0
    }
    pub fn cancel(&mut self) {
        self.path().1.forget_datagram_writer(self.session);
        self.tx.frames = None;
        self.tx.cursor = 0;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn dirty(&mut self) -> Option<Arc<honk_io::reactor::ReactorWake>> {
        std::mem::take(&mut self.tx.dirty).then(|| self.path().1.reactor_wake().unwrap())
    }
}
