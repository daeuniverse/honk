use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::proxy::DatagramSlot;
use tokio::sync::mpsc;

#[cfg(test)]
pub(crate) use super::testutil::ReceiveMutex;
#[cfg(not(test))]
pub(crate) use tokio::sync::Mutex as ReceiveMutex;

const DEFRAG_MAX_PENDING: usize = 64;
const DEFRAG_MAX_FRAGMENTS: usize = 64;
const DEFRAG_MAX_AGE: Duration = Duration::from_secs(10);

struct DefragBuffer {
    frags: Vec<Option<Vec<u8>>>,
    peer: Option<SocketAddr>,
    count: usize,
    bytes: usize,
    updated: Instant,
}

pub(crate) struct Defragmenter {
    map: HashMap<u64, DefragBuffer>,
    latest_packet: Option<u64>,
    max_payload: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ShortBuffer;

/// Wait for the first complete datagram, then consume only fragments already queued.
pub(crate) async fn receive<M>(
    rx: &ReceiveMutex<(mpsc::Receiver<M>, Defragmenter)>,
    backlog: &AtomicBool,
    first: &mut [u8],
    rest: &mut [DatagramSlot],
    mut decode: impl FnMut(M, &mut Defragmenter, &mut [u8]) -> Option<io::Result<(usize, SocketAddr)>>,
    closed: impl FnOnce() -> io::Error,
) -> io::Result<((usize, SocketAddr), usize)> {
    let mut rx = rx.lock().await;
    let (queue, defrag) = &mut *rx;
    let packet = loop {
        let Some(msg) = queue.recv().await else {
            break Err(closed());
        };
        if let Some(packet) = decode(msg, defrag, first) {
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
                if let Some(packet) = decode(msg, defrag, &mut slot.wire) {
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
    packet.map(|packet| (packet, count))
}

fn deliver(
    out: &mut [u8],
    len: usize,
    peer: SocketAddr,
    fragments: impl IntoIterator<Item = Vec<u8>>,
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
        data: Vec<u8>,
        out: &mut [u8],
    ) -> Option<Result<(usize, SocketAddr), ShortBuffer>> {
        if frag_total == 0
            || usize::from(frag_id) >= usize::from(frag_total)
            || usize::from(frag_total) > DEFRAG_MAX_FRAGMENTS
            || data.len() > self.max_payload
        {
            return None;
        }
        let peer = peer.map(|peer| match peer {
            SocketAddr::V6(v6) => v6
                .ip()
                .to_ipv4_mapped()
                .map(|ip| SocketAddr::new(ip.into(), v6.port()))
                .unwrap_or(peer),
            SocketAddr::V4(_) => peer,
        });
        let packet_key = self.packet_key(packet_id);
        if frag_total == 1 {
            return Some(deliver(out, data.len(), peer?, [data]));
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
        let entry = self.map.entry(packet_key).or_insert_with(|| DefragBuffer {
            frags: (0..frag_total).map(|_| None).collect(),
            peer: None,
            count: 0,
            bytes: 0,
            updated: Instant::now(),
        });
        if entry.updated.elapsed() >= DEFRAG_MAX_AGE || entry.frags.len() != frag_total {
            entry.frags = (0..frag_total).map(|_| None).collect();
            entry.peer = None;
            entry.count = 0;
            entry.bytes = 0;
        }
        let frag_id = usize::from(frag_id);
        if entry.frags[frag_id].is_some() {
            return None;
        }
        if let (Some(chosen), Some(peer)) = (entry.peer, peer)
            && chosen != peer
        {
            return None;
        }
        let Some(bytes) = entry.bytes.checked_add(data.len()) else {
            self.map.remove(&packet_key);
            return None;
        };
        if bytes > self.max_payload {
            self.map.remove(&packet_key);
            return None;
        }
        entry.peer = entry.peer.or(peer);
        entry.frags[frag_id] = Some(data);
        entry.count += 1;
        entry.bytes = bytes;
        entry.updated = Instant::now();
        if entry.count != entry.frags.len() {
            return None;
        }
        let entry = self.map.remove(&packet_key).expect("entry just inserted");
        Some(deliver(
            out,
            entry.bytes,
            entry.peer?,
            entry.frags.into_iter().flatten(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            tx.try_send((id, frag, total, data.to_vec())).unwrap();
        }
        drop(tx);
        let rx = ReceiveMutex::new((rx, Defragmenter::new(8)));
        let decode = |(id, frag, total, data), defrag: &mut Defragmenter, buf: &mut [u8]| {
            defrag
                .feed(id, frag, total, Some(PEER), data, buf)
                .map(|result| result.map_err(|_| io::Error::from(io::ErrorKind::InvalidData)))
        };
        let closed = || io::ErrorKind::ConnectionAborted.into();
        let backlog = AtomicBool::new(false);
        let mut first = [0];
        let mut tail = [DatagramSlot::new(1), DatagramSlot::new(1)];
        assert_eq!(
            receive(&rx, &backlog, &mut first, &mut tail, decode, closed)
                .await
                .unwrap(),
            ((1, PEER), 2)
        );
        assert_eq!(first, *b"a");
        assert_eq!(
            tail[0].take_packet().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(backlog.load(Ordering::Acquire));
        assert_eq!(
            receive(&rx, &backlog, &mut first, &mut tail, decode, closed)
                .await
                .unwrap(),
            ((1, PEER), 2)
        );
        assert_eq!(first, *b"d");
        assert_eq!(tail[0].take_packet().unwrap(), Some((&[][..], PEER)));
        assert!(!backlog.load(Ordering::Acquire));
        assert_eq!(
            receive(&rx, &backlog, &mut first, &mut tail, decode, closed)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::ConnectionAborted
        );
    }

    impl Defragmenter {
        fn assembled(
            &mut self,
            id: u16,
            frag: u8,
            total: u8,
            peer: Option<SocketAddr>,
            data: Vec<u8>,
        ) -> Option<(Vec<u8>, SocketAddr)> {
            let mut out = [0; 8];
            let (n, peer) = self.feed(id, frag, total, peer, data, &mut out)?.unwrap();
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
            let tail = if total == 1 {
                b"abcd".as_slice()
            } else {
                b"cd".as_slice()
            }
            .to_vec();
            if total == 2 {
                assert!(
                    defrag
                        .feed(1, 0, 2, Some(PEER), b"ab".to_vec(), &mut out)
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
                .feed(1, 0, 2, Some(PEER), b"ab".to_vec(), &mut out)
                .is_none()
        );
        assert_eq!(
            defrag.feed(1, 1, 2, None, b"cd".to_vec(), &mut out),
            Some(Err(ShortBuffer))
        );
        assert_eq!(out, [0xa5; 3]);
        assert!(
            defrag
                .feed(1, 1, 2, None, b"z".to_vec(), &mut out)
                .is_none()
        );
        assert_eq!(
            defrag.feed(1, 0, 2, Some(PEER), b"x".to_vec(), &mut out),
            Some(Ok((2, PEER)))
        );
        assert_eq!(&out, b"xz\xa5");
    }

    #[test]
    fn mapped_peers_match_ipv4_without_changing_native_ipv6() {
        let mapped = "[::ffff:127.0.0.1]:53".parse().unwrap();
        let mut defrag = Defragmenter::new(4);
        for (first, last) in [(PEER, mapped), (mapped, PEER)] {
            assert!(defrag.assembled(7, 0, 2, Some(first), vec![1]).is_none());
            assert_eq!(
                defrag.assembled(7, 0, 1, Some(mapped), vec![3]),
                Some((vec![3], PEER))
            );
            assert_eq!(
                defrag.assembled(7, 1, 2, Some(last), vec![2]),
                Some((vec![1, 2], PEER))
            );
        }
        let native = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            5353,
            17,
            23,
        ));
        assert_eq!(
            defrag.assembled(8, 0, 1, Some(native), vec![1]),
            Some((vec![1], native))
        );
        assert!(defrag.assembled(8, 1, 2, Some(native), vec![2]).is_none());
        assert_eq!(
            defrag.assembled(8, 0, 2, Some(native), vec![1]),
            Some((vec![1, 2], native))
        );
    }

    #[test]
    fn reassembly_is_bounded_and_packet_id_wrap_is_distinct() {
        let mut defrag = Defragmenter::new(4);
        assert!(defrag.assembled(7, 0, 65, Some(PEER), vec![]).is_none());
        assert!(
            defrag
                .assembled(8, 0, 2, Some(PEER), vec![1, 2, 3])
                .is_none()
        );
        assert!(defrag.assembled(8, 1, 2, Some(PEER), vec![4, 5]).is_none());

        assert!(defrag.assembled(0, 0, 2, Some(PEER), vec![0]).is_none());
        assert_eq!(
            defrag.assembled(32_767, 0, 1, Some(PEER), vec![0]),
            Some((vec![0], PEER))
        );
        assert_eq!(
            defrag.assembled(65_534, 0, 1, Some(PEER), vec![0]),
            Some((vec![0], PEER))
        );
        assert_eq!(
            defrag.assembled(1, 0, 1, Some(PEER), vec![0]),
            Some((vec![0], PEER))
        );
        assert!(defrag.assembled(0, 0, 2, Some(PEER), vec![2]).is_none());
        assert_eq!(
            defrag.assembled(0, 1, 2, Some(PEER), vec![3]),
            Some((vec![2, 3], PEER))
        );
    }

    #[test]
    fn inferred_previous_cycle_ids_never_alias() {
        let mut defrag = Defragmenter::new(8);
        assert!(defrag.assembled(1, 0, 2, Some(PEER), vec![1]).is_none());
        assert!(
            defrag
                .assembled(40_001, 0, 2, Some(PEER), vec![2])
                .is_none()
        );
        assert!(
            defrag
                .assembled(50_001, 1, 2, Some(PEER), vec![3])
                .is_none()
        );
        assert_eq!(
            defrag.assembled(40_001, 1, 2, Some(PEER), vec![4]),
            Some((vec![2, 4], PEER))
        );
        assert_eq!(
            defrag.assembled(50_001, 0, 2, Some(PEER), vec![5]),
            Some((vec![5, 3], PEER))
        );
    }

    #[test]
    fn delayed_previous_cycle_fragments_do_not_collide() {
        let mut defrag = Defragmenter::new(8);
        assert!(
            defrag
                .assembled(65_530, 0, 2, Some(PEER), vec![1])
                .is_none()
        );
        assert!(defrag.assembled(100, 0, 2, Some(PEER), vec![2]).is_none());
        assert!(defrag.assembled(0, 0, 2, Some(PEER), vec![3]).is_none());
        assert!(
            defrag
                .assembled(65_500, 0, 2, Some(PEER), vec![4])
                .is_none()
        );
        assert_eq!(
            defrag.assembled(0, 1, 2, Some(PEER), vec![5]),
            Some((vec![3, 5], PEER))
        );
        assert_eq!(
            defrag.assembled(65_500, 1, 2, Some(PEER), vec![6]),
            Some((vec![4, 6], PEER))
        );
    }

    #[test]
    fn an_expired_buffer_does_not_absorb_a_new_packet() {
        let mut defrag = Defragmenter::new(8);
        assert!(defrag.assembled(7, 0, 2, Some(PEER), vec![1]).is_none());
        let key = defrag.packet_key(7);
        defrag.map.get_mut(&key).expect("buffer pending").updated =
            Instant::now() - DEFRAG_MAX_AGE - Duration::from_secs(1);
        assert!(defrag.assembled(7, 1, 2, Some(PEER), vec![3]).is_none());
        assert_eq!(
            defrag.assembled(7, 0, 2, Some(PEER), vec![2]),
            Some((vec![2, 3], PEER))
        );
    }

    #[test]
    fn malformed_fragments_do_not_advance_packet_epoch() {
        let mut defrag = Defragmenter::new(8);
        assert_eq!(defrag.packet_key(10), (1 << 16) | 10);
        assert!(
            defrag
                .assembled(65_000, 0, 65, Some(PEER), vec![1])
                .is_none()
        );
        assert_eq!(defrag.latest_packet, Some((1 << 16) | 10));
        assert!(defrag.assembled(11, 0, 2, Some(PEER), vec![2]).is_none());
        assert_eq!(
            defrag.assembled(11, 1, 2, Some(PEER), vec![3]),
            Some((vec![2, 3], PEER))
        );
    }

    #[test]
    fn peer_metadata_obeys_duplicate_conflict_and_entry_lifetime() {
        let other: SocketAddr = "192.0.2.99:99".parse().unwrap();
        let mut defrag = Defragmenter::new(4);
        assert!(defrag.assembled(7, 1, 3, None, vec![2]).is_none());
        assert!(
            defrag
                .assembled(7, 1, 3, Some(other), vec![9, 9, 9])
                .is_none()
        );
        assert!(defrag.assembled(7, 0, 3, Some(PEER), vec![1]).is_none());
        let key = defrag.packet_key(7);
        let before = &defrag.map[&key];
        assert_eq!(
            (before.count, before.bytes, before.peer),
            (2, 2, Some(PEER))
        );
        assert!(defrag.assembled(7, 2, 3, Some(other), vec![9]).is_none());
        let after = &defrag.map[&key];
        assert_eq!((after.count, after.bytes, after.peer), (2, 2, Some(PEER)));
        assert_eq!(
            defrag.assembled(7, 2, 3, None, vec![3]),
            Some((vec![1, 2, 3], PEER))
        );
        assert!(!defrag.map.contains_key(&key));

        assert!(defrag.assembled(7, 0, 2, Some(PEER), vec![1]).is_none());
        defrag.map.get_mut(&key).unwrap().updated = Instant::now() - DEFRAG_MAX_AGE;
        assert!(defrag.assembled(7, 1, 2, None, vec![4]).is_none());
        assert_eq!(defrag.map[&key].peer, None);
        assert_eq!(
            defrag.assembled(7, 0, 2, Some(other), vec![3]),
            Some((vec![3, 4], other))
        );

        assert!(defrag.assembled(7, 0, 3, Some(PEER), vec![1]).is_none());
        assert!(defrag.assembled(7, 1, 2, None, vec![4]).is_none());
        assert_eq!(defrag.map[&key].peer, None);
        assert_eq!(
            defrag.assembled(7, 0, 2, Some(other), vec![3]),
            Some((vec![3, 4], other))
        );
        assert!(defrag.assembled(7, 0, 2, Some(PEER), vec![1]).is_none());
        assert_eq!(
            defrag.assembled(7, 0, 1, Some(other), vec![]),
            Some((vec![], other))
        );
        assert_eq!(
            defrag.assembled(7, 1, 2, None, vec![2]),
            Some((vec![1, 2], PEER))
        );
    }

    #[test]
    fn pending_peer_entries_remain_bounded_and_expire_together() {
        let mut defrag = Defragmenter::new(4);
        for packet in 0..DEFRAG_MAX_PENDING as u16 {
            assert!(
                defrag
                    .assembled(packet, 0, 2, Some(PEER), vec![1])
                    .is_none()
            );
        }
        assert_eq!(defrag.map.len(), DEFRAG_MAX_PENDING);
        for entry in defrag.map.values_mut() {
            entry.updated = Instant::now() - DEFRAG_MAX_AGE;
        }
        assert!(defrag.assembled(100, 1, 2, None, vec![2]).is_none());
        assert_eq!(defrag.map.len(), 1);
        assert_eq!(
            defrag.assembled(100, 0, 2, Some(PEER), vec![1]),
            Some((vec![1, 2], PEER))
        );
    }

    #[test]
    fn full_table_evicts_the_oldest_pending_group_for_a_new_datagram() {
        let mut defrag = Defragmenter::new(4);
        for packet in 0..DEFRAG_MAX_PENDING as u16 {
            assert!(
                defrag
                    .assembled(packet, 0, 2, Some(PEER), vec![1])
                    .is_none()
            );
        }
        let stale = (1 << 16) | 17;
        defrag.map.get_mut(&stale).unwrap().updated = Instant::now() - Duration::from_secs(5);

        assert!(defrag.assembled(100, 0, 2, Some(PEER), vec![1]).is_none());
        assert_eq!(defrag.map.len(), DEFRAG_MAX_PENDING);
        assert!(!defrag.map.contains_key(&stale));
        assert!(defrag.map.contains_key(&(1 << 16)));
        assert_eq!(
            defrag.assembled(100, 1, 2, None, vec![2]),
            Some((vec![1, 2], PEER))
        );
    }

    #[test]
    fn full_table_spares_live_groups_when_a_group_continues_or_a_slot_frees() {
        let fill = || {
            let mut defrag = Defragmenter::new(4);
            for packet in 0..DEFRAG_MAX_PENDING as u16 {
                assert!(
                    defrag
                        .assembled(packet, 0, 2, Some(PEER), vec![1])
                        .is_none()
                );
            }
            defrag
        };

        // The oldest group's own continuation completes it rather than evicting it.
        let mut defrag = fill();
        let oldest = (1 << 16) | 5;
        defrag.map.get_mut(&oldest).unwrap().updated = Instant::now() - Duration::from_secs(5);
        assert_eq!(
            defrag.assembled(5, 1, 2, None, vec![2]),
            Some((vec![1, 2], PEER))
        );
        assert_eq!(defrag.map.len(), DEFRAG_MAX_PENDING - 1);

        // An expired group frees the slot, so no live group is evicted.
        let mut defrag = fill();
        let expired = (1 << 16) | 9;
        defrag.map.get_mut(&expired).unwrap().updated = Instant::now() - DEFRAG_MAX_AGE;
        assert!(defrag.assembled(100, 0, 2, Some(PEER), vec![1]).is_none());
        assert_eq!(defrag.map.len(), DEFRAG_MAX_PENDING);
        assert!(!defrag.map.contains_key(&expired));
    }

    #[test]
    fn wrapped_packet_ids_do_not_reuse_old_peer_metadata() {
        let mut defrag = Defragmenter::new(4);
        let other = "192.0.2.99:99".parse().unwrap();
        assert!(defrag.assembled(0, 0, 2, Some(PEER), vec![1]).is_none());
        for packet in [32_767, 65_534, 1] {
            assert_eq!(
                defrag.assembled(packet, 0, 1, Some(other), vec![]),
                Some((vec![], other))
            );
        }
        assert!(defrag.assembled(0, 1, 2, None, vec![3]).is_none());
        assert_eq!(
            defrag.assembled(0, 0, 2, Some(other), vec![2]),
            Some((vec![2, 3], other))
        );
    }
}
