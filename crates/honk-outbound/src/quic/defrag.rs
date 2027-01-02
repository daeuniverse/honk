use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[cfg(test)]
use crate::proxy::DatagramSlot;
use crate::proxy::{PacketSlots, RecvUdpFuture};
use bytes::{Buf, Bytes};
use parking_lot::Mutex;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

#[cfg(test)]
pub(crate) use super::testutil::ReceiveMutex;
#[cfg(not(test))]
pub(crate) use tokio::sync::Mutex as ReceiveMutex;

pub(crate) const UDP_SESSION_QUEUE_CAP: usize = 1024;
pub(crate) const DATAGRAM_BATCH_SIZE: usize = 64;

/// Production receives own one frame. Detach shared views before a session or fragment keeps them.
pub(crate) fn compact_payload(mut frame: Bytes, offset: usize) -> Bytes {
    if offset >= frame.len() {
        return Bytes::new();
    }
    if frame.is_unique() {
        frame.advance(offset);
        frame
    } else {
        Bytes::copy_from_slice(&frame[offset..])
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DispatchOutcome {
    Delivered,
    DroppedFull,
    UnknownSession,
}

use super::bridge::Rx;
#[derive(Debug)]
pub(crate) enum Sink<M> {
    Unclaimed(mpsc::Sender<M>),
    Tokio(mpsc::Sender<M>),
    Bridge(std::sync::Weak<Rx>, fn(&Rx, M, u64) -> bool),
    Closed,
}
pub(crate) type SessionSlot<M> = Arc<Mutex<Sink<M>>>;
pub(crate) type Session<M> = (SessionSlot<M>, mpsc::Receiver<M>);
type Table<K, M> = Mutex<HashMap<K, SessionSlot<M>>>;
type SessionMap<K, A> = Arc<Table<K, Inbound<K, A>>>;
pub(crate) fn slot<M>(tx: mpsc::Sender<M>) -> SessionSlot<M> {
    Arc::new(Mutex::new(Sink::Unclaimed(tx)))
}
fn close<M>(slot: &SessionSlot<M>) {
    let old = std::mem::replace(&mut *slot.lock(), Sink::Closed);
    if let Sink::Bridge(rx, _) = old
        && let Some(rx) = rx.upgrade()
    {
        rx.close()
    }
}
pub(crate) fn remove<K: Eq + std::hash::Hash, M>(
    map: &Table<K, M>,
    id: K,
    slot: &SessionSlot<M>,
) -> bool {
    close(slot);
    let mut table = map.lock();
    let same = table.get(&id).is_some_and(|s| Arc::ptr_eq(slot, s));
    if same {
        table.remove(&id);
    }
    same
}
pub(crate) struct SessionDispatch<K, M> {
    cached: Option<(K, SessionSlot<M>)>,
}
impl<K, M> Default for SessionDispatch<K, M> {
    fn default() -> Self {
        Self { cached: None }
    }
}
impl<K: Copy + Eq + std::hash::Hash, M> SessionDispatch<K, M> {
    pub(crate) fn dispatch(
        &mut self,
        sessions: &Table<K, M>,
        id: K,
        msg: M,
        seq: u64,
    ) -> DispatchOutcome {
        use DispatchOutcome::*;
        if self.cached.as_ref().is_none_or(|(k, _)| *k != id) {
            self.cached = sessions.lock().get(&id).map(|s| (id, s.clone()));
        }
        let Some((_, slot)) = &self.cached else {
            return UnknownSession;
        };
        let mut sink = slot.lock();
        if let Sink::Unclaimed(tx) = &*sink {
            *sink = Sink::Tokio(tx.clone())
        }
        let full = match &*sink {
            Sink::Bridge(rx, feed) => {
                let (rx, feed) = (rx.upgrade(), *feed);
                drop(sink);
                rx.map(|rx| !feed(&rx, msg, seq))
            }
            Sink::Tokio(tx) => {
                let tx = tx.clone();
                drop(sink);
                match tx.try_send(msg) {
                    Ok(()) => Some(false),
                    Err(TrySendError::Full(_)) => Some(true),
                    _ => None,
                }
            }
            _ => {
                drop(sink);
                None
            }
        };
        if let Some(full) = full {
            return if full { DroppedFull } else { Delivered };
        }
        self.cached = None;
        UnknownSession
    }
}
pub(crate) fn open_session<K: Copy + Eq + std::hash::Hash, A>(
    conn: &super::QuicConnection,
    sessions: &SessionMap<K, A>,
    id: K,
) -> Result<Session<Inbound<K, A>>, super::ConnectionError> {
    let (tx, rx) = mpsc::channel(UDP_SESSION_QUEUE_CAP);
    let slot = slot(tx);
    let mut table = sessions.lock();
    if let Some(error) = conn.close_reason() {
        return Err(error);
    }
    table.entry(id).or_insert_with(|| slot.clone());
    if !Arc::ptr_eq(&slot, &table[&id]) {
        return Err(quiche::Error::InvalidState.into());
    }
    Ok((slot, rx))
}

pub(super) trait DatagramPump: Send {
    fn batch(&mut self) -> &mut Vec<Bytes>;
    fn dispatch_batch(&mut self, seq: u64);
    fn disarm(&mut self);
}

struct Demux<K, A, D, U> {
    sessions: SessionMap<K, A>,
    disconnect_on_drop: bool,
    dispatch: SessionDispatch<K, Inbound<K, A>>,
    path_health: Arc<super::QuicPathHealth>,
    decode: D,
    unknown: U,
    batch: Vec<Bytes>,
}

pub(crate) fn install_or_spawn<
    K: Copy + Eq + std::hash::Hash + Send + 'static,
    A: Send + 'static,
>(
    conn: &super::QuicConnection,
    sessions: SessionMap<K, A>,
    path_health: Arc<super::QuicPathHealth>,
    decode: impl FnMut(Bytes) -> Option<Inbound<K, A>> + Send + 'static,
    unknown: impl Fn(K) + Send + 'static,
) {
    conn.install_datagram_pump(Box::new(Demux {
        sessions,
        disconnect_on_drop: true,
        dispatch: SessionDispatch::default(),
        path_health,
        decode,
        unknown,
        batch: Vec::with_capacity(DATAGRAM_BATCH_SIZE),
    }));
}

impl<K, A, D, U> DatagramPump for Demux<K, A, D, U>
where
    K: Copy + Eq + std::hash::Hash + Send,
    A: Send,
    D: FnMut(Bytes) -> Option<Inbound<K, A>> + Send,
    U: Fn(K) + Send,
{
    fn batch(&mut self) -> &mut Vec<Bytes> {
        &mut self.batch
    }

    fn disarm(&mut self) {
        self.disconnect_on_drop = false;
    }

    fn dispatch_batch(&mut self, seq: u64) {
        for msg in self.batch.drain(..).filter_map(&mut self.decode) {
            let id = msg.session_id;
            match self.dispatch.dispatch(&self.sessions, id, msg, seq) {
                DispatchOutcome::Delivered => (),
                DispatchOutcome::DroppedFull => self.path_health.record_session_rx_drop(),
                DispatchOutcome::UnknownSession => (self.unknown)(id),
            }
        }
    }
}

impl<K, A, D, U> Drop for Demux<K, A, D, U> {
    fn drop(&mut self) {
        if !self.disconnect_on_drop {
            return;
        }
        // Disconnect even on cancellation. Drop senders (and wake receivers) outside the map lock.
        self.dispatch.cached = None;
        let senders = std::mem::take(&mut *self.sessions.lock());
        for slot in senders.values() {
            close(slot)
        }
    }
}

const DEFRAG_MAX_PENDING: usize = 64;
const DEFRAG_MAX_FRAGMENTS: usize = 64;
const DEFRAG_MAX_AGE: Duration = Duration::from_secs(10);

struct DefragBuffer {
    frags: Vec<Option<Bytes>>,
    peer: Option<SocketAddr>,
    count: usize,
    bytes: usize,
    updated: Instant,
    seq: u64,
}

pub(crate) struct Defragmenter {
    map: HashMap<u64, DefragBuffer>,
    latest_packet: Option<u64>,
    max_payload: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ShortBuffer;

#[derive(Debug)]
pub(crate) struct Inbound<K, A> {
    pub session_id: K,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_total: u8,
    pub addr: A,
    pub data: Bytes,
}

type FragmentQueue<K, A> = ReceiveMutex<(mpsc::Receiver<Inbound<K, A>>, Defragmenter)>;

/// Wait for the first complete datagram, then consume only fragments already queued.
pub(crate) fn receive<'a, K: Send + 'a, A: Send + 'a>(
    rx: &'a FragmentQueue<K, A>,
    backlog: &'a AtomicBool,
    mut slots: PacketSlots<'a>,
    project: impl Fn(A, u8) -> Option<Option<SocketAddr>> + Send + 'a,
    short: &'static str,
    closed: impl FnOnce() -> io::Error + Send + 'a,
) -> RecvUdpFuture<'a> {
    RecvUdpFuture::new(async move {
        let mut rx = rx.lock().await;
        let (queue, defrag) = &mut *rx;
        let mut decode = move |msg: Inbound<K, A>, buf: &mut [u8]| {
            let peer = project(msg.addr, msg.frag_id)?;
            defrag
                .feed(
                    msg.packet_id,
                    msg.frag_id,
                    msg.frag_total,
                    peer,
                    msg.data,
                    buf,
                )
                .map(|r| r.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, short)))
        };
        let (first, rest) = slots.split()?;
        let packet = loop {
            let Some(msg) = std::future::poll_fn(|cx| queue.poll_recv(cx)).await else {
                break Err(closed());
            };
            if let Some(packet) = decode(msg, first) {
                break packet;
            }
        };
        let mut count = 1;
        if packet.is_ok() {
            'batch: for slot in rest {
                loop {
                    let Ok(msg) = queue.try_recv() else {
                        break 'batch;
                    };
                    if let Some(packet) = decode(msg, &mut slot.wire) {
                        slot.packet = packet.map(|(len, peer)| Some((0..len, peer)));
                        count += 1;
                        if slot.packet.is_err() {
                            break 'batch;
                        }
                        break;
                    }
                }
            }
        }
        backlog.store(!queue.is_empty(), Ordering::Release);
        let packet = packet?;
        slots.filled(packet);
        Ok((count, Some(packet)))
    })
}

pub(super) fn deliver(
    out: &mut [u8],
    len: usize,
    peer: SocketAddr,
    fragments: impl IntoIterator<Item = Bytes>,
) -> Result<(usize, SocketAddr), ShortBuffer> {
    let mut dst = out.get_mut(..len).ok_or(ShortBuffer)?;
    for fragment in fragments {
        let (piece, rest) = dst.split_at_mut(fragment.len());
        piece.copy_from_slice(&fragment);
        #[cfg(test)]
        tests::COPIED.set(tests::COPIED.get() + piece.len());
        dst = rest;
    }
    Ok((len, peer))
}

pub(super) fn metadata() -> usize {
    honk_quota::sizing::churn_table_peak::<(u64, DefragBuffer)>(DEFRAG_MAX_PENDING).unwrap()
        + DEFRAG_MAX_PENDING * DEFRAG_MAX_FRAGMENTS * size_of::<Option<Bytes>>()
}
impl Defragmenter {
    pub(crate) fn new(max_payload: usize) -> Self {
        Self {
            map: HashMap::new(),
            latest_packet: None,
            max_payload,
        }
    }

    fn packet_key(&mut self, packet_id: u16) -> u64 {
        let packet_id = u64::from(packet_id);
        let Some(latest) = self.latest_packet else {
            // Leave one complete cycle below the initial key for delayed fragments.
            let key = (1 << 16) | packet_id;
            self.latest_packet = Some(key);
            return key;
        };
        let base = latest & !u64::from(u16::MAX);
        let candidate = base | packet_id;
        let delta = candidate as i128 - latest as i128;
        let key = if delta > i128::from(1u64 << 15) {
            candidate.saturating_sub(1 << 16)
        } else if delta < -i128::from(1u64 << 15) {
            candidate.saturating_add(1 << 16)
        } else {
            candidate
        };
        if key > latest {
            self.latest_packet = Some(key);
        }
        key
    }

    pub(crate) fn feed(
        &mut self,
        packet_id: u16,
        frag_id: u8,
        frag_total: u8,
        peer: Option<SocketAddr>,
        data: Bytes,
        out: &mut [u8],
    ) -> Option<Result<(usize, SocketAddr), ShortBuffer>> {
        let (len, peer, _, parts) = self.assemble(packet_id, frag_id, frag_total, peer, data, 0)?;
        Some(deliver(out, len, peer, parts))
    }
    pub(super) fn assemble(
        &mut self,
        packet_id: u16,
        frag_id: u8,
        frag_total: u8,
        peer: Option<SocketAddr>,
        data: Bytes,
        seq: u64,
    ) -> Option<(usize, SocketAddr, u64, impl Iterator<Item = Bytes> + use<>)> {
        if frag_total == 0
            || usize::from(frag_id) >= usize::from(frag_total)
            || usize::from(frag_total) > DEFRAG_MAX_FRAGMENTS
            || data.len() > self.max_payload
        {
            return None;
        }
        let peer = peer.map(super::canonical_direct_peer);
        let packet_key = self.packet_key(packet_id);
        let parts = |one: Option<Bytes>, many: Vec<Option<Bytes>>| {
            one.into_iter().chain(many.into_iter().flatten())
        };
        if frag_total == 1 {
            return Some((data.len(), peer?, seq, parts(Some(data), vec![])));
        }
        let frag_total = usize::from(frag_total);
        if self.map.len() >= DEFRAG_MAX_PENDING && !self.map.contains_key(&packet_key) {
            let now = Instant::now();
            self.map
                .retain(|_, buffer| now.duration_since(buffer.updated) < DEFRAG_MAX_AGE);
            // One table serves every destination of a source, so groups whose
            // fragments were lost must not pin it for the full age and starve
            // the other destinations' multi-fragment replies.
            if self.map.len() >= DEFRAG_MAX_PENDING
                && let Some(oldest) = self
                    .map
                    .iter()
                    .min_by_key(|(_, buffer)| buffer.updated)
                    .map(|(key, _)| *key)
            {
                self.map.remove(&oldest);
            }
        }
        let fresh = || DefragBuffer {
            frags: (0..frag_total).map(|_| None).collect(),
            peer: None,
            count: 0,
            bytes: 0,
            updated: Instant::now(),
            seq,
        };
        let entry = self.map.entry(packet_key).or_insert_with(fresh);
        if entry.updated.elapsed() >= DEFRAG_MAX_AGE || entry.frags.len() != frag_total {
            *entry = fresh()
        }
        let frag_id = usize::from(frag_id);
        if entry.frags[frag_id].is_some() || entry.peer.zip(peer).is_some_and(|(a, b)| a != b) {
            return None;
        }
        let bytes = entry.bytes.saturating_add(data.len());
        if bytes > self.max_payload {
            self.map.remove(&packet_key);
            return None;
        }
        entry.peer = entry.peer.or(peer);
        entry.frags[frag_id] = Some(data);
        entry.seq = entry.seq.min(seq);
        entry.count += 1;
        entry.bytes = bytes;
        entry.updated = Instant::now();
        if entry.count != entry.frags.len() {
            return None;
        }
        let entry = self.map.remove(&packet_key).expect("entry just inserted");
        Some((
            entry.bytes,
            entry.peer?,
            entry.seq,
            parts(None, entry.frags),
        ))
    }
}

#[cfg(test)]
pub(in crate::quic) mod tests {
    use super::*;

    use crate::quic::{QuicConnection, QuicPathHealth, testutil};

    async fn wire_pair(
        scope: crate::runtime::TaskScope,
    ) -> (testutil::ServerEndpoint, QuicConnection, QuicConnection) {
        let config = testutil::server_config(&[b"h3"], true).unwrap();
        let client = config.trusted_client("localhost", 0).unwrap();
        let endpoint =
            testutil::ServerEndpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let remote = endpoint.local_addr().unwrap();
        let (conn, peer) = tokio::join!(
            QuicConnection::connect_marked(remote, client, None, None),
            scope.scope(async { endpoint.accept().await.unwrap().await.unwrap() })
        );
        (endpoint, conn.unwrap(), peer)
    }

    pub(in crate::quic) fn frame(bytes: Bytes) -> Option<Inbound<u8, ()>> {
        Some(Inbound {
            session_id: bytes[0],
            packet_id: bytes[1].into(),
            frag_id: 0,
            frag_total: 1,
            addr: (),
            data: bytes,
        })
    }

    #[test]
    fn qb2_turn_wake() {
        use crate::quic::bridge::{WakeTurn, notify_local};
        use std::task::{Wake, Waker};
        struct Owner(std::sync::atomic::AtomicUsize);
        impl Wake for Owner {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let owners = [(); 4].map(|_| Arc::new(Owner(Default::default())));
        let turn = WakeTurn::start();
        for _ in 0..16 {
            drop(WakeTurn::start());
            for owner in &owners {
                notify_local(Waker::from(owner.clone()));
            }
        }
        assert!(owners.iter().all(|o| o.0.load(Ordering::Relaxed) == 0));
        drop(turn);
        assert!(owners.iter().all(|o| o.0.load(Ordering::Relaxed) == 1));
    }

    #[tokio::test]
    async fn qb1_terminal_drain() {
        for close_first in [true, false] {
            check_backlog(close_first).await;
        }
    }

    async fn check_backlog(close_first: bool) {
        use mpsc::error::TryRecvError::Disconnected;
        tokio::time::timeout(Duration::from_secs(5), async {
            let (_server, mut peer, mut conn) = wire_pair(Default::default()).await;
            if close_first {
                std::mem::swap(&mut conn, &mut peer);
            }
            let count = DATAGRAM_BATCH_SIZE + 1;
            let (a, mut hot) = mpsc::channel(count);
            let (b, mut cold) = mpsc::channel(1);
            let sessions = Arc::new(Mutex::new(HashMap::from([(1, slot(a)), (2, slot(b))])));
            let health = QuicPathHealth::new(&conn);
            for i in 0..count {
                peer.send_datagram(vec![1, i as u8].into()).await.unwrap();
            }
            while conn.stats().dgram_recv < count as u64 {
                tokio::task::yield_now().await;
            }
            if close_first {
                conn.close(0, b"terminal before install");
            }
            let unknown = |_| panic!("unexpected session");
            install_or_spawn(&conn, sessions.clone(), health, frame, unknown);
            assert_eq!(hot.len(), if close_first { count } else { 0 });
            if !close_first {
                conn.assert_datagram_reader(false);
                // The packet reader cannot run before close on this current-thread runtime.
                conn.close(0, b"terminal with backlog");
            }
            assert!(conn.close_reason().is_some());
            for i in 0..count {
                assert_eq!(hot.recv().await.unwrap().packet_id, i as u16);
            }
            assert!(sessions.lock().is_empty());
            assert!(matches!(hot.try_recv(), Err(Disconnected)));
            assert!(matches!(cold.try_recv(), Err(Disconnected)));
        })
        .await
        .expect("queued datagrams not drained");
    }

    const PEER: SocketAddr =
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 53);

    thread_local! { pub(super) static COPIED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

    #[tokio::test]
    async fn queued_fragments_preserve_short_slot_and_disconnected_prefix() {
        let (tx, rx) = mpsc::channel(8);
        for (id, frag, total, data) in [
            (0, 0, 1, b"a".as_slice()),
            (1, 1, 2, b"c"),
            (1, 0, 2, b"b"),
            (2, 0, 1, b"d"),
            (3, 0, 1, b""),
        ] {
            tx.try_send(Inbound {
                session_id: (),
                packet_id: id,
                frag_id: frag,
                frag_total: total,
                addr: PEER,
                data: Bytes::from_static(data),
            })
            .unwrap();
        }
        drop(tx);
        let rx = ReceiveMutex::new((rx, Defragmenter::new(8)));
        let project = |peer: SocketAddr, _| Some(Some(peer));
        let closed = || io::ErrorKind::ConnectionAborted.into();
        let backlog = AtomicBool::new(false);
        let mut slots = [
            DatagramSlot::new(1),
            DatagramSlot::new(1),
            DatagramSlot::new(1),
        ];
        assert_eq!(
            receive(
                &rx,
                &backlog,
                PacketSlots::Batch(&mut slots),
                project,
                "short packet",
                closed
            )
            .await
            .unwrap(),
            (2, Some((1, PEER)))
        );
        let observed = slots[0].take_packet().unwrap();
        assert_eq!(observed, Some((b"a".as_slice(), PEER)));
        let observed = slots[1].take_packet().unwrap_err().kind();
        assert_eq!(observed, io::ErrorKind::InvalidData);
        assert!(backlog.load(Ordering::Acquire));
        assert_eq!(
            receive(
                &rx,
                &backlog,
                PacketSlots::Batch(&mut slots),
                project,
                "short packet",
                closed
            )
            .await
            .unwrap(),
            (2, Some((1, PEER)))
        );
        let observed = slots[0].take_packet().unwrap();
        assert_eq!(observed, Some((b"d".as_slice(), PEER)));
        assert_eq!(slots[1].take_packet().unwrap(), Some((&[][..], PEER)));
        assert!(!backlog.load(Ordering::Acquire));
        assert_eq!(
            receive(
                &rx,
                &backlog,
                PacketSlots::Batch(&mut slots),
                project,
                "short packet",
                closed
            )
            .await
            .unwrap_err()
            .kind(),
            io::ErrorKind::ConnectionAborted
        );
    }

    impl Defragmenter {
        #[track_caller]
        fn pending_fragment(
            &mut self,
            id: u16,
            frag: u8,
            total: u8,
            peer: Option<SocketAddr>,
            data: Vec<u8>,
        ) {
            assert_eq!(self.assembled(id, frag, total, peer, data), None);
        }
        fn assembled(
            &mut self,
            id: u16,
            frag: u8,
            total: u8,
            peer: Option<SocketAddr>,
            data: Vec<u8>,
        ) -> Option<(Vec<u8>, SocketAddr)> {
            let mut out = [0; 8];
            let (n, peer) = self
                .feed(id, frag, total, peer, data.into(), &mut out)?
                .unwrap();
            Some((out[..n].to_vec(), peer))
        }
    }

    #[test]
    fn completion_copies_once_without_allocating() {
        if crate::bootstrap::run_global_test_in_child(
            "quic::defrag::tests::completion_copies_once_without_allocating",
        ) {
            return;
        }
        let mut defrag = Defragmenter::new(8);
        let mut out = [0; 8];
        for total in [1, 2] {
            let tail = Bytes::copy_from_slice(if total == 1 { b"abcd" } else { b"cd" });
            if total == 2 {
                assert!(
                    defrag
                        .feed(1, 0, 2, Some(PEER), Bytes::from_static(b"ab"), &mut out)
                        .is_none()
                );
            }
            COPIED.set(0);
            let region = stats_alloc::Region::new(crate::test_support::ALLOCATOR);
            let result = defrag.feed(1, total - 1, total, Some(PEER), tail, &mut out);
            let delta = region.change();
            assert_eq!(result, Some(Ok((4, PEER))));
            assert_eq!(&out[..4], b"abcd");
            assert_eq!(
                (delta.allocations, delta.reallocations, COPIED.get()),
                (0, 0, 4),
                "completion allocations and payload bytes copied (fragments={total})"
            );
        }
    }

    #[test]
    fn short_output_consumes_the_completed_group_without_partial_bytes() {
        let mut defrag = Defragmenter::new(8);
        let mut out = [0xa5; 3];
        assert!(
            defrag
                .feed(1, 0, 2, Some(PEER), Bytes::from_static(b"ab"), &mut out)
                .is_none()
        );
        let observed = defrag.feed(1, 1, 2, None, Bytes::from_static(b"cd"), &mut out);
        assert_eq!(observed, Some(Err(ShortBuffer)));
        assert_eq!(out, [0xa5; 3]);
        assert!(
            defrag
                .feed(1, 1, 2, None, Bytes::from_static(b"z"), &mut out)
                .is_none()
        );
        let observed = defrag.feed(1, 0, 2, Some(PEER), Bytes::from_static(b"x"), &mut out);
        assert_eq!(observed, Some(Ok((2, PEER))));
        assert_eq!(&out, b"xz\xa5");
    }

    #[test]
    fn mapped_peers_match_ipv4_without_changing_native_ipv6() {
        let mapped = "[::ffff:127.0.0.1]:53".parse().unwrap();
        let mut defrag = Defragmenter::new(4);
        for (first, last) in [(PEER, mapped), (mapped, PEER)] {
            defrag.pending_fragment(7, 0, 2, Some(first), vec![1]);
            let observed = defrag.assembled(7, 0, 1, Some(mapped), vec![3]);
            assert_eq!(observed, Some((vec![3], PEER)));
            let observed = defrag.assembled(7, 1, 2, Some(last), vec![2]);
            assert_eq!(observed, Some((vec![1, 2], PEER)));
        }
        let native = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            5353,
            17,
            23,
        ));
        let observed = defrag.assembled(8, 0, 1, Some(native), vec![1]);
        assert_eq!(observed, Some((vec![1], native)));
        defrag.pending_fragment(8, 1, 2, Some(native), vec![2]);
        let observed = defrag.assembled(8, 0, 2, Some(native), vec![1]);
        assert_eq!(observed, Some((vec![1, 2], native)));
    }

    #[test]
    fn reassembly_is_bounded_and_packet_id_wrap_is_distinct() {
        let mut defrag = Defragmenter::new(4);
        defrag.pending_fragment(7, 0, 65, Some(PEER), vec![]);
        defrag.pending_fragment(8, 0, 2, Some(PEER), vec![1, 2, 3]);
        defrag.pending_fragment(8, 1, 2, Some(PEER), vec![4, 5]);

        defrag.pending_fragment(0, 0, 2, Some(PEER), vec![0]);
        for id in [32_767, 65_534, 1] {
            let observed = defrag.assembled(id, 0, 1, Some(PEER), vec![0]);
            assert_eq!(observed, Some((vec![0], PEER)));
        }
        defrag.pending_fragment(0, 0, 2, Some(PEER), vec![2]);
        let observed = defrag.assembled(0, 1, 2, Some(PEER), vec![3]);
        assert_eq!(observed, Some((vec![2, 3], PEER)));
    }

    #[test]
    fn inferred_previous_cycle_ids_never_alias() {
        let mut defrag = Defragmenter::new(8);
        defrag.pending_fragment(1, 0, 2, Some(PEER), vec![1]);
        defrag.pending_fragment(40_001, 0, 2, Some(PEER), vec![2]);
        defrag.pending_fragment(50_001, 1, 2, Some(PEER), vec![3]);
        let observed = defrag.assembled(40_001, 1, 2, Some(PEER), vec![4]);
        assert_eq!(observed, Some((vec![2, 4], PEER)));
        let observed = defrag.assembled(50_001, 0, 2, Some(PEER), vec![5]);
        assert_eq!(observed, Some((vec![5, 3], PEER)));
    }

    #[test]
    fn delayed_previous_cycle_fragments_do_not_collide() {
        let mut defrag = Defragmenter::new(8);
        defrag.pending_fragment(65_530, 0, 2, Some(PEER), vec![1]);
        defrag.pending_fragment(100, 0, 2, Some(PEER), vec![2]);
        defrag.pending_fragment(0, 0, 2, Some(PEER), vec![3]);
        defrag.pending_fragment(65_500, 0, 2, Some(PEER), vec![4]);
        let observed = defrag.assembled(0, 1, 2, Some(PEER), vec![5]);
        assert_eq!(observed, Some((vec![3, 5], PEER)));
        let observed = defrag.assembled(65_500, 1, 2, Some(PEER), vec![6]);
        assert_eq!(observed, Some((vec![4, 6], PEER)));
    }

    #[test]
    fn an_expired_buffer_does_not_absorb_a_new_packet() {
        let mut defrag = Defragmenter::new(8);
        defrag.pending_fragment(7, 0, 2, Some(PEER), vec![1]);
        let key = defrag.packet_key(7);
        defrag.map.get_mut(&key).expect("buffer pending").updated =
            Instant::now() - DEFRAG_MAX_AGE - Duration::from_secs(1);
        defrag.pending_fragment(7, 1, 2, Some(PEER), vec![3]);
        let observed = defrag.assembled(7, 0, 2, Some(PEER), vec![2]);
        assert_eq!(observed, Some((vec![2, 3], PEER)));
    }

    #[test]
    fn malformed_fragments_do_not_advance_packet_epoch() {
        let mut defrag = Defragmenter::new(8);
        assert_eq!(defrag.packet_key(10), (1 << 16) | 10);
        defrag.pending_fragment(65_000, 0, 65, Some(PEER), vec![1]);
        assert_eq!(defrag.latest_packet, Some((1 << 16) | 10));
        defrag.pending_fragment(11, 0, 2, Some(PEER), vec![2]);
        let observed = defrag.assembled(11, 1, 2, Some(PEER), vec![3]);
        assert_eq!(observed, Some((vec![2, 3], PEER)));
    }

    #[test]
    fn peer_metadata_obeys_duplicate_conflict_and_entry_lifetime() {
        let other: SocketAddr = "192.0.2.99:99".parse().unwrap();
        let mut defrag = Defragmenter::new(4);
        defrag.pending_fragment(7, 1, 3, None, vec![2]);
        defrag.pending_fragment(7, 1, 3, Some(other), vec![9, 9, 9]);
        defrag.pending_fragment(7, 0, 3, Some(PEER), vec![1]);
        let key = defrag.packet_key(7);
        let before = &defrag.map[&key];
        assert_eq!(
            (before.count, before.bytes, before.peer),
            (2, 2, Some(PEER))
        );
        defrag.pending_fragment(7, 2, 3, Some(other), vec![9]);
        let after = &defrag.map[&key];
        assert_eq!((after.count, after.bytes, after.peer), (2, 2, Some(PEER)));
        let observed = defrag.assembled(7, 2, 3, None, vec![3]);
        assert_eq!(observed, Some((vec![1, 2, 3], PEER)));
        assert!(!defrag.map.contains_key(&key));

        defrag.pending_fragment(7, 0, 2, Some(PEER), vec![1]);
        defrag.map.get_mut(&key).unwrap().updated = Instant::now() - DEFRAG_MAX_AGE;
        defrag.pending_fragment(7, 1, 2, None, vec![4]);
        assert_eq!(defrag.map[&key].peer, None);
        let observed = defrag.assembled(7, 0, 2, Some(other), vec![3]);
        assert_eq!(observed, Some((vec![3, 4], other)));

        defrag.pending_fragment(7, 0, 3, Some(PEER), vec![1]);
        defrag.pending_fragment(7, 1, 2, None, vec![4]);
        assert_eq!(defrag.map[&key].peer, None);
        let observed = defrag.assembled(7, 0, 2, Some(other), vec![3]);
        assert_eq!(observed, Some((vec![3, 4], other)));
        defrag.pending_fragment(7, 0, 2, Some(PEER), vec![1]);
        let observed = defrag.assembled(7, 0, 1, Some(other), vec![]);
        assert_eq!(observed, Some((vec![], other)));
        let observed = defrag.assembled(7, 1, 2, None, vec![2]);
        assert_eq!(observed, Some((vec![1, 2], PEER)));
    }

    #[test]
    fn pending_peer_entries_remain_bounded_and_expire_together() {
        let mut defrag = Defragmenter::new(4);
        for packet in 0..DEFRAG_MAX_PENDING as u16 {
            defrag.pending_fragment(packet, 0, 2, Some(PEER), vec![1]);
        }
        assert_eq!(defrag.map.len(), DEFRAG_MAX_PENDING);
        for entry in defrag.map.values_mut() {
            entry.updated = Instant::now() - DEFRAG_MAX_AGE;
        }
        defrag.pending_fragment(100, 1, 2, None, vec![2]);
        assert_eq!(defrag.map.len(), 1);
        let observed = defrag.assembled(100, 0, 2, Some(PEER), vec![1]);
        assert_eq!(observed, Some((vec![1, 2], PEER)));
    }

    #[test]
    fn full_table_evicts_the_oldest_pending_group_for_a_new_datagram() {
        let mut defrag = Defragmenter::new(4);
        for packet in 0..DEFRAG_MAX_PENDING as u16 {
            defrag.pending_fragment(packet, 0, 2, Some(PEER), vec![1]);
        }
        let stale = (1 << 16) | 17;
        defrag.map.get_mut(&stale).unwrap().updated = Instant::now() - Duration::from_secs(5);

        defrag.pending_fragment(100, 0, 2, Some(PEER), vec![1]);
        assert_eq!(defrag.map.len(), DEFRAG_MAX_PENDING);
        assert!(!defrag.map.contains_key(&stale));
        assert!(defrag.map.contains_key(&(1 << 16)));
        let observed = defrag.assembled(100, 1, 2, None, vec![2]);
        assert_eq!(observed, Some((vec![1, 2], PEER)));
    }

    #[test]
    fn full_table_spares_live_groups_when_a_group_continues_or_a_slot_frees() {
        let fill = || {
            let mut defrag = Defragmenter::new(4);
            for packet in 0..DEFRAG_MAX_PENDING as u16 {
                defrag.pending_fragment(packet, 0, 2, Some(PEER), vec![1]);
            }
            defrag
        };

        // The oldest group's own continuation completes it rather than evicting it.
        let mut defrag = fill();
        let oldest = (1 << 16) | 5;
        defrag.map.get_mut(&oldest).unwrap().updated = Instant::now() - Duration::from_secs(5);
        let observed = defrag.assembled(5, 1, 2, None, vec![2]);
        assert_eq!(observed, Some((vec![1, 2], PEER)));
        assert_eq!(defrag.map.len(), DEFRAG_MAX_PENDING - 1);

        // An expired group frees the slot, so no live group is evicted.
        let mut defrag = fill();
        let expired = (1 << 16) | 9;
        defrag.map.get_mut(&expired).unwrap().updated = Instant::now() - DEFRAG_MAX_AGE;
        defrag.pending_fragment(100, 0, 2, Some(PEER), vec![1]);
        assert_eq!(defrag.map.len(), DEFRAG_MAX_PENDING);
        assert!(!defrag.map.contains_key(&expired));
    }

    #[test]
    fn wrapped_packet_ids_do_not_reuse_old_peer_metadata() {
        let mut defrag = Defragmenter::new(4);
        let other = "192.0.2.99:99".parse().unwrap();
        defrag.pending_fragment(0, 0, 2, Some(PEER), vec![1]);
        for packet in [32_767, 65_534, 1] {
            let observed = defrag.assembled(packet, 0, 1, Some(other), vec![]);
            assert_eq!(observed, Some((vec![], other)));
        }
        defrag.pending_fragment(0, 1, 2, None, vec![3]);
        let observed = defrag.assembled(0, 0, 2, Some(other), vec![2]);
        assert_eq!(observed, Some((vec![2, 3], other)));
    }

    #[test]
    fn dispatch_reuses_live_sender_and_recovers_closed_session_id() {
        use DispatchOutcome::*;
        use std::hash::Hash;

        #[derive(Copy, Clone, Eq, PartialEq)]
        struct Id(u16);
        thread_local! { static HASHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
        impl Hash for Id {
            fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
                HASHES.set(HASHES.get() + 1);
                self.0.hash(state);
            }
        }
        let (tx, mut old) = mpsc::channel(1);
        tx.try_send(0).unwrap();
        let sessions = Mutex::new(HashMap::from([(Id(7), slot(tx))]));
        let mut dispatch = SessionDispatch::default();
        assert_eq!(dispatch.dispatch(&sessions, Id(7), 1, 0), DroppedFull);
        let lookups = HASHES.get();
        assert_eq!(old.try_recv(), Ok(0));
        assert_eq!(dispatch.dispatch(&sessions, Id(7), 2, 0), Delivered);
        assert_eq!(dispatch.dispatch(&sessions, Id(7), 3, 0), DroppedFull);
        assert_eq!(old.try_recv(), Ok(2));
        assert_eq!(dispatch.dispatch(&sessions, Id(7), 4, 0), Delivered);
        let observed = HASHES.get();
        assert_eq!(
            observed, lookups,
            "cache hits must not look up the session map"
        );
        drop(old);
        let (tx, mut replacement) = mpsc::channel(1);
        sessions.lock().insert(Id(7), slot(tx));
        assert_eq!(dispatch.dispatch(&sessions, Id(7), 0, 0), UnknownSession);
        assert_eq!(dispatch.dispatch(&sessions, Id(7), 5, 0), Delivered);
        assert_eq!(replacement.try_recv(), Ok(5));
        assert_eq!(dispatch.dispatch(&sessions, Id(8), 6, 0), UnknownSession);
        sessions.lock().clear();
        drop(dispatch);
        let observed = replacement.try_recv();
        assert_eq!(observed, Err(mpsc::error::TryRecvError::Disconnected));
    }

    #[test]
    fn empty_payload_releases_its_owner() {
        for offset in [2, 3] {
            let owner: std::sync::Arc<[u8]> = std::sync::Arc::from(*b"xx");
            let witness = std::sync::Arc::downgrade(&owner);
            let payload = compact_payload(Bytes::from_owner(owner), offset);
            assert!(payload.is_empty());
            assert!(witness.upgrade().is_none());
        }
    }
}
