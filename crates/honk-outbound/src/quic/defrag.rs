use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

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

/// Single-fragment payloads stay zero-copy in [`PacketPayload`]; multi-fragment
/// payloads detach into compact owned buffers before queuing so shared receive
/// slabs cannot bypass the per-session memory cap.
pub(crate) trait DefragFragment: AsRef<[u8]> {
    fn into_owned_fragment(self) -> Vec<u8>;
}

impl DefragFragment for Vec<u8> {
    fn into_owned_fragment(self) -> Vec<u8> {
        self
    }
}

impl DefragFragment for bytes::Bytes {
    fn into_owned_fragment(self) -> Vec<u8> {
        // Copy only the payload slice instead of calling `Vec::from(self)`,
        // which could inherit the full capacity of an oversized receive slab.
        self.as_ref().to_vec()
    }
}

enum PacketPayloadInner<T> {
    Single(T),
    Fragmented {
        parts: Vec<Option<Vec<u8>>>,
        len: usize,
    },
}

pub(crate) struct PacketPayload<T>(PacketPayloadInner<T>);

impl<T: AsRef<[u8]>> PacketPayload<T> {
    #[inline]
    pub(crate) fn copy_to(self, buf: &mut [u8]) -> Option<usize> {
        match self.0 {
            PacketPayloadInner::Single(data) => {
                let data = data.as_ref();
                buf.get_mut(..data.len())?.copy_from_slice(data);
                Some(data.len())
            }
            PacketPayloadInner::Fragmented { parts, len } => copy_fragmented(parts, len, buf),
        }
    }
}

#[cold]
fn copy_fragmented(parts: Vec<Option<Vec<u8>>>, len: usize, buf: &mut [u8]) -> Option<usize> {
    let mut remaining = buf.get_mut(..len)?;
    for part in parts.iter().flatten() {
        let (out, rest) = remaining.split_at_mut(part.len());
        out.copy_from_slice(part);
        remaining = rest;
    }
    debug_assert!(remaining.is_empty());
    Some(len)
}

#[inline]
fn normalize_peer(peer: SocketAddr) -> SocketAddr {
    match peer {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map(|ip| SocketAddr::new(ip.into(), v6.port()))
            .unwrap_or(peer),
        SocketAddr::V4(_) => peer,
    }
}

pub(crate) struct Defragmenter {
    map: HashMap<u64, DefragBuffer>,
    latest_packet: Option<u64>,
    max_payload: usize,
}

impl Defragmenter {
    pub(crate) fn new(max_payload: usize) -> Self {
        Self {
            map: HashMap::new(),
            latest_packet: None,
            max_payload,
        }
    }

    #[inline]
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

    #[inline]
    pub(crate) fn feed<T: DefragFragment>(
        &mut self,
        packet_id: u16,
        frag_id: u8,
        frag_total: u8,
        peer: Option<SocketAddr>,
        data: T,
    ) -> Option<(PacketPayload<T>, SocketAddr)> {
        let len = data.as_ref().len();
        if frag_total == 0
            || frag_id >= frag_total
            || usize::from(frag_total) > DEFRAG_MAX_FRAGMENTS
            || len > self.max_payload
        {
            return None;
        }
        let peer = peer.map(normalize_peer);
        let packet_key = self.packet_key(packet_id);
        if frag_total == 1 {
            return peer.map(|peer| (PacketPayload(PacketPayloadInner::Single(data)), peer));
        }
        self.feed_fragmented(
            packet_key,
            usize::from(frag_id),
            usize::from(frag_total),
            peer,
            data,
        )
    }

    #[cold]
    fn feed_fragmented<T: DefragFragment>(
        &mut self,
        packet_key: u64,
        frag_id: usize,
        frag_total: usize,
        peer: Option<SocketAddr>,
        data: T,
    ) -> Option<(PacketPayload<T>, SocketAddr)> {
        let len = data.as_ref().len();
        let now = Instant::now();
        if self.map.len() >= DEFRAG_MAX_PENDING && !self.map.contains_key(&packet_key) {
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
            updated: now,
        });
        if now.duration_since(entry.updated) >= DEFRAG_MAX_AGE || entry.frags.len() != frag_total {
            entry.frags = (0..frag_total).map(|_| None).collect();
            entry.peer = None;
            entry.count = 0;
            entry.bytes = 0;
        }
        if entry.frags[frag_id].is_some() {
            return None;
        }
        if let (Some(chosen), Some(peer)) = (entry.peer, peer)
            && chosen != peer
        {
            return None;
        }
        let Some(bytes) = entry
            .bytes
            .checked_add(len)
            .filter(|&len| len <= self.max_payload)
        else {
            self.map.remove(&packet_key);
            return None;
        };
        entry.peer = entry.peer.or(peer);
        entry.frags[frag_id] = Some(data.into_owned_fragment());
        entry.count += 1;
        entry.bytes = bytes;
        if entry.count == entry.frags.len() {
            let entry = self.map.remove(&packet_key).expect("entry just inserted");
            return entry.peer.map(|peer| {
                (
                    PacketPayload(PacketPayloadInner::Fragmented {
                        parts: entry.frags,
                        len: bytes,
                    }),
                    peer,
                )
            });
        }
        entry.updated = now;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: SocketAddr =
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 53);

    fn assembled(
        packet: Option<(PacketPayload<Vec<u8>>, SocketAddr)>,
    ) -> Option<(Vec<u8>, SocketAddr)> {
        let (payload, peer) = packet?;
        let mut buf = [0; 8];
        let len = payload.copy_to(&mut buf).expect("complete packet fits");
        Some((buf[..len].to_vec(), peer))
    }

    #[test]
    fn mapped_peers_match_ipv4_without_changing_native_ipv6() {
        let mapped = "[::ffff:127.0.0.1]:53".parse().unwrap();
        let mut defrag = Defragmenter::new(4);
        for (first, last) in [(PEER, mapped), (mapped, PEER)] {
            assert!(defrag.feed(7, 0, 2, Some(first), vec![1]).is_none());
            assert_eq!(
                assembled(defrag.feed(7, 0, 1, Some(mapped), vec![3])),
                Some((vec![3], PEER))
            );
            assert_eq!(
                assembled(defrag.feed(7, 1, 2, Some(last), vec![2])),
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
            assembled(defrag.feed(8, 0, 1, Some(native), vec![1])),
            Some((vec![1], native))
        );
        assert!(defrag.feed(8, 1, 2, Some(native), vec![2]).is_none());
        assert_eq!(
            assembled(defrag.feed(8, 0, 2, Some(native), vec![1])),
            Some((vec![1, 2], native))
        );
    }

    #[test]
    fn reassembly_is_bounded_and_packet_id_wrap_is_distinct() {
        let mut defrag = Defragmenter::new(4);
        assert!(defrag.feed(7, 0, 65, Some(PEER), vec![]).is_none());
        assert!(defrag.feed(8, 0, 2, Some(PEER), vec![1, 2, 3]).is_none());
        assert!(defrag.feed(8, 1, 2, Some(PEER), vec![4, 5]).is_none());

        assert!(defrag.feed(0, 0, 2, Some(PEER), vec![0]).is_none());
        assert_eq!(
            assembled(defrag.feed(32_767, 0, 1, Some(PEER), vec![0])),
            Some((vec![0], PEER))
        );
        assert_eq!(
            assembled(defrag.feed(65_534, 0, 1, Some(PEER), vec![0])),
            Some((vec![0], PEER))
        );
        assert_eq!(
            assembled(defrag.feed(1, 0, 1, Some(PEER), vec![0])),
            Some((vec![0], PEER))
        );
        assert!(defrag.feed(0, 0, 2, Some(PEER), vec![2]).is_none());
        assert_eq!(
            assembled(defrag.feed(0, 1, 2, Some(PEER), vec![3])),
            Some((vec![2, 3], PEER))
        );
    }

    #[test]
    fn inferred_previous_cycle_ids_never_alias() {
        let mut defrag = Defragmenter::new(8);
        assert!(defrag.feed(1, 0, 2, Some(PEER), vec![1]).is_none());
        assert!(defrag.feed(40_001, 0, 2, Some(PEER), vec![2]).is_none());
        assert!(defrag.feed(50_001, 1, 2, Some(PEER), vec![3]).is_none());
        assert_eq!(
            assembled(defrag.feed(40_001, 1, 2, Some(PEER), vec![4])),
            Some((vec![2, 4], PEER))
        );
        assert_eq!(
            assembled(defrag.feed(50_001, 0, 2, Some(PEER), vec![5])),
            Some((vec![5, 3], PEER))
        );
    }

    #[test]
    fn delayed_previous_cycle_fragments_do_not_collide() {
        let mut defrag = Defragmenter::new(8);
        assert!(defrag.feed(65_530, 0, 2, Some(PEER), vec![1]).is_none());
        assert!(defrag.feed(100, 0, 2, Some(PEER), vec![2]).is_none());
        assert!(defrag.feed(0, 0, 2, Some(PEER), vec![3]).is_none());
        assert!(defrag.feed(65_500, 0, 2, Some(PEER), vec![4]).is_none());
        assert_eq!(
            assembled(defrag.feed(0, 1, 2, Some(PEER), vec![5])),
            Some((vec![3, 5], PEER))
        );
        assert_eq!(
            assembled(defrag.feed(65_500, 1, 2, Some(PEER), vec![6])),
            Some((vec![4, 6], PEER))
        );
    }

    #[test]
    fn an_expired_buffer_does_not_absorb_a_new_packet() {
        let mut defrag = Defragmenter::new(8);
        assert!(defrag.feed(7, 0, 2, Some(PEER), vec![1]).is_none());
        let key = defrag.packet_key(7);
        defrag.map.get_mut(&key).expect("buffer pending").updated =
            Instant::now() - DEFRAG_MAX_AGE - Duration::from_secs(1);
        assert!(defrag.feed(7, 1, 2, Some(PEER), vec![3]).is_none());
        assert_eq!(
            assembled(defrag.feed(7, 0, 2, Some(PEER), vec![2])),
            Some((vec![2, 3], PEER))
        );
    }

    #[test]
    fn malformed_fragments_do_not_advance_packet_epoch() {
        let mut defrag = Defragmenter::new(8);
        assert_eq!(defrag.packet_key(10), (1 << 16) | 10);
        assert!(defrag.feed(65_000, 0, 65, Some(PEER), vec![1]).is_none());
        assert_eq!(defrag.latest_packet, Some((1 << 16) | 10));
        assert!(defrag.feed(11, 0, 2, Some(PEER), vec![2]).is_none());
        assert_eq!(
            assembled(defrag.feed(11, 1, 2, Some(PEER), vec![3])),
            Some((vec![2, 3], PEER))
        );
    }

    #[test]
    fn peer_metadata_obeys_duplicate_conflict_and_entry_lifetime() {
        let other: SocketAddr = "192.0.2.99:99".parse().unwrap();
        let mut defrag = Defragmenter::new(4);
        assert!(defrag.feed(7, 1, 3, None, vec![2]).is_none());
        assert!(defrag.feed(7, 1, 3, Some(other), vec![9, 9, 9]).is_none());
        assert!(defrag.feed(7, 0, 3, Some(PEER), vec![1]).is_none());
        let key = defrag.packet_key(7);
        let before = &defrag.map[&key];
        assert_eq!(
            (before.count, before.bytes, before.peer),
            (2, 2, Some(PEER))
        );
        assert!(defrag.feed(7, 2, 3, Some(other), vec![9]).is_none());
        let after = &defrag.map[&key];
        assert_eq!((after.count, after.bytes, after.peer), (2, 2, Some(PEER)));
        assert_eq!(
            assembled(defrag.feed(7, 2, 3, None, vec![3])),
            Some((vec![1, 2, 3], PEER))
        );
        assert!(!defrag.map.contains_key(&key));

        assert!(defrag.feed(7, 0, 2, Some(PEER), vec![1]).is_none());
        defrag.map.get_mut(&key).unwrap().updated = Instant::now() - DEFRAG_MAX_AGE;
        assert!(defrag.feed(7, 1, 2, None, vec![4]).is_none());
        assert_eq!(defrag.map[&key].peer, None);
        assert_eq!(
            assembled(defrag.feed(7, 0, 2, Some(other), vec![3])),
            Some((vec![3, 4], other))
        );

        assert!(defrag.feed(7, 0, 3, Some(PEER), vec![1]).is_none());
        assert!(defrag.feed(7, 1, 2, None, vec![4]).is_none());
        assert_eq!(defrag.map[&key].peer, None);
        assert_eq!(
            assembled(defrag.feed(7, 0, 2, Some(other), vec![3])),
            Some((vec![3, 4], other))
        );
        assert!(defrag.feed(7, 0, 2, Some(PEER), vec![1]).is_none());
        assert_eq!(
            assembled(defrag.feed(7, 0, 1, Some(other), vec![])),
            Some((vec![], other))
        );
        assert_eq!(
            assembled(defrag.feed(7, 1, 2, None, vec![2])),
            Some((vec![1, 2], PEER))
        );
    }

    #[test]
    fn pending_peer_entries_remain_bounded_and_expire_together() {
        let mut defrag = Defragmenter::new(4);
        for packet in 0..DEFRAG_MAX_PENDING as u16 {
            assert!(defrag.feed(packet, 0, 2, Some(PEER), vec![1]).is_none());
        }
        assert_eq!(defrag.map.len(), DEFRAG_MAX_PENDING);
        for entry in defrag.map.values_mut() {
            entry.updated = Instant::now() - DEFRAG_MAX_AGE;
        }
        assert!(defrag.feed(100, 1, 2, None, vec![2]).is_none());
        assert_eq!(defrag.map.len(), 1);
        assert_eq!(
            assembled(defrag.feed(100, 0, 2, Some(PEER), vec![1])),
            Some((vec![1, 2], PEER))
        );
    }

    #[test]
    fn full_table_evicts_the_oldest_pending_group_for_a_new_datagram() {
        let mut defrag = Defragmenter::new(4);
        for packet in 0..DEFRAG_MAX_PENDING as u16 {
            assert!(defrag.feed(packet, 0, 2, Some(PEER), vec![1]).is_none());
        }
        let stale = (1 << 16) | 17;
        defrag.map.get_mut(&stale).unwrap().updated = Instant::now() - Duration::from_secs(5);

        assert!(defrag.feed(100, 0, 2, Some(PEER), vec![1]).is_none());
        assert_eq!(defrag.map.len(), DEFRAG_MAX_PENDING);
        assert!(!defrag.map.contains_key(&stale));
        assert!(defrag.map.contains_key(&(1 << 16)));
        assert_eq!(
            assembled(defrag.feed(100, 1, 2, None, vec![2])),
            Some((vec![1, 2], PEER))
        );
    }

    #[test]
    fn full_table_spares_live_groups_when_a_group_continues_or_a_slot_frees() {
        let fill = || {
            let mut defrag = Defragmenter::new(4);
            for packet in 0..DEFRAG_MAX_PENDING as u16 {
                assert!(defrag.feed(packet, 0, 2, Some(PEER), vec![1]).is_none());
            }
            defrag
        };

        // The oldest group's own continuation completes it rather than evicting it.
        let mut defrag = fill();
        let oldest = (1 << 16) | 5;
        defrag.map.get_mut(&oldest).unwrap().updated = Instant::now() - Duration::from_secs(5);
        assert_eq!(
            assembled(defrag.feed(5, 1, 2, None, vec![2])),
            Some((vec![1, 2], PEER))
        );
        assert_eq!(defrag.map.len(), DEFRAG_MAX_PENDING - 1);

        // An expired group frees the slot, so no live group is evicted.
        let mut defrag = fill();
        let expired = (1 << 16) | 9;
        defrag.map.get_mut(&expired).unwrap().updated = Instant::now() - DEFRAG_MAX_AGE;
        assert!(defrag.feed(100, 0, 2, Some(PEER), vec![1]).is_none());
        assert_eq!(defrag.map.len(), DEFRAG_MAX_PENDING);
        assert!(!defrag.map.contains_key(&expired));
    }

    #[test]
    fn wrapped_packet_ids_do_not_reuse_old_peer_metadata() {
        let mut defrag = Defragmenter::new(4);
        let other = "192.0.2.99:99".parse().unwrap();
        assert!(defrag.feed(0, 0, 2, Some(PEER), vec![1]).is_none());
        for packet in [32_767, 65_534, 1] {
            assert_eq!(
                assembled(defrag.feed(packet, 0, 1, Some(other), vec![])),
                Some((vec![], other))
            );
        }
        assert!(defrag.feed(0, 1, 2, None, vec![3]).is_none());
        assert_eq!(
            assembled(defrag.feed(0, 0, 2, Some(other), vec![2])),
            Some((vec![2, 3], other))
        );
    }

    #[test]
    fn copy_to_returns_none_when_buffer_is_too_short() {
        let mut defrag = Defragmenter::new(8);

        let (single, peer) = defrag
            .feed(1, 0, 1, Some(PEER), vec![1, 2, 3])
            .expect("single packet");
        assert_eq!(peer, PEER);
        let mut short = [0u8; 2];
        assert_eq!(single.copy_to(&mut short), None);

        let (single, _) = defrag
            .feed(2, 0, 1, Some(PEER), vec![1, 2, 3])
            .expect("single packet");
        let mut exact = [0u8; 3];
        assert_eq!(single.copy_to(&mut exact), Some(3));
        assert_eq!(exact, [1, 2, 3]);

        assert!(defrag.feed(3, 0, 2, Some(PEER), vec![1, 2]).is_none());
        let (frag, peer) = defrag
            .feed(3, 1, 2, Some(PEER), vec![3, 4])
            .expect("fragmented packet");
        assert_eq!(peer, PEER);
        let mut short = [0u8; 3];
        assert_eq!(frag.copy_to(&mut short), None);

        assert!(defrag.feed(4, 0, 2, Some(PEER), vec![1, 2]).is_none());
        let (frag, _) = defrag
            .feed(4, 1, 2, Some(PEER), vec![3, 4])
            .expect("fragmented packet");
        let mut exact = [0u8; 4];
        assert_eq!(frag.copy_to(&mut exact), Some(4));
        assert_eq!(exact, [1, 2, 3, 4]);
    }

    #[test]
    fn multi_fragment_bytes_detaches_shared_slab_while_single_stays_zero_copy() {
        let mut defrag = Defragmenter::new(4096);

        let mut slab_single = bytes::BytesMut::zeroed(64 * 1024);
        slab_single[2048..2052].copy_from_slice(b"solo");
        let shared = slab_single.freeze();
        let mut single_bytes = shared.slice(0..2052);
        bytes::Buf::advance(&mut single_bytes, 2048);
        let sibling_single = shared.slice(2052..2056);
        drop(shared);
        assert!(!sibling_single.is_unique());

        let (payload, peer) = defrag
            .feed(1, 0, 1, Some(PEER), single_bytes)
            .expect("single packet");
        assert_eq!(peer, PEER);
        assert!(
            !sibling_single.is_unique(),
            "single-fragment fast path must stay zero-copy"
        );
        let mut out = [0u8; 4];
        assert_eq!(payload.copy_to(&mut out), Some(4));
        assert_eq!(&out, b"solo");
        assert!(sibling_single.is_unique());

        let mut slab_frag = bytes::BytesMut::zeroed(64 * 1024);
        slab_frag[2048..2052].copy_from_slice(b"head");
        let shared = slab_frag.freeze();
        let mut frag0 = shared.slice(0..2052);
        bytes::Buf::advance(&mut frag0, 2048);
        let sibling_frag = shared.slice(2052..2056);
        drop(shared);
        assert!(!sibling_frag.is_unique());

        assert!(defrag.feed(2, 0, 2, Some(PEER), frag0).is_none());
        assert!(
            sibling_frag.is_unique(),
            "pending multi-fragment must detach from shared receive slab"
        );
        let key = defrag.packet_key(2);
        let stored = defrag.map[&key].frags[0].as_ref().expect("stored frag 0");
        assert_eq!(stored.len(), 4);
        assert_eq!(
            stored.capacity(),
            4,
            "stored fragment must not retain header or oversized slab capacity"
        );

        let (payload, peer) = defrag
            .feed(2, 1, 2, Some(PEER), bytes::Bytes::from_static(b"tail"))
            .expect("completed fragmented packet");
        assert_eq!(peer, PEER);
        let mut out = [0u8; 8];
        assert_eq!(payload.copy_to(&mut out), Some(8));
        assert_eq!(&out, b"headtail");
    }
}
