//! Generation-checked flow slab, RFC 6056 ports and RFC 6528 keyed identifiers.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use crate::tcp::{TIME_WAIT, Tcb};
use crate::{ConstructionError, FlowId, Ready, SourceContext};
use honk_quota::{MemoryBudget, MemoryReservation};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FourTuple {
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

pub enum Flow {
    Tcp(Box<Tcb>),
    Udp { port: u16 },
    TimeWait(TimeWait),
}

pub struct Slot {
    pub generation: u32,
    pub flow: Option<Flow>,
    pub ready: Ready,
    pub on_event: bool,
    pub on_tx: bool,
    pub on_control: bool,
    /// Refilled only below the u16 MTU, so credit stays below twice that MTU.
    pub deficit: u32,
    pub scheduled: Option<Instant>,
    /// Listed in `Timers`' batch of flows to refresh; only `Timers` changes it.
    pub dirty: bool,
}

struct SourceSlots {
    cells: Box<[Option<SourceContext>]>,
    _memory: MemoryReservation,
}

pub(crate) const NO_SLOT: u32 = u32::MAX;

pub struct Table {
    pub slots: Vec<Slot>,
    pub tcp: HashMap<FourTuple, u32>,
    pub udp: HashMap<u16, u32>,
    pub timewait: HashMap<FourTuple, u32>,
    tw_head: u32,
    tw_tail: u32,
    free: Vec<u32>,
    pub active: u32,
    pub tcp_active: u32,
    pub(crate) tcp_retention_changed: bool,
    max_slots: Option<usize>,
    sources: Option<SourceSlots>,
}

impl Table {
    pub fn new() -> Table {
        Table {
            slots: Vec::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            timewait: HashMap::new(),
            tw_head: NO_SLOT,
            tw_tail: NO_SLOT,
            free: Vec::new(),
            active: 0,
            tcp_active: 0,
            tcp_retention_changed: false,
            max_slots: None,
            sources: None,
        }
    }

    pub fn bounded(max_slots: usize) -> Self {
        Self {
            max_slots: Some(max_slots),
            ..Self::new()
        }
    }

    pub(crate) fn prepare_sources(
        &mut self,
        fallback_limit: usize,
        budget: &std::sync::Arc<MemoryBudget>,
    ) -> Result<(), ConstructionError> {
        if self.sources.is_some() {
            return Ok(());
        }
        if !self.slots.is_empty() {
            return Err(ConstructionError::InUse);
        }
        let limit = self.max_slots.unwrap_or(fallback_limit);
        u32::try_from(limit).map_err(|_| ConstructionError::Overflow)?;
        let bytes = limit
            .checked_mul(std::mem::size_of::<Option<SourceContext>>())
            .and_then(|bytes| bytes.checked_mul(2))
            .filter(|bytes| *bytes <= isize::MAX as usize)
            .ok_or(ConstructionError::Overflow)?;
        let memory = budget.reserve(bytes).ok_or(ConstructionError::Capacity)?;
        let mut cells = Vec::new();
        cells
            .try_reserve_exact(limit)
            .map_err(|_| ConstructionError::Capacity)?;
        cells.resize(limit, None);
        self.sources = Some(SourceSlots {
            cells: cells.into_boxed_slice(),
            _memory: memory,
        });
        self.max_slots = Some(limit);
        Ok(())
    }

    pub(crate) fn has_sources(&self) -> bool {
        self.sources.is_some()
    }

    pub(crate) fn source_reserved(&self) -> usize {
        self.sources
            .as_ref()
            .map_or(0, |sources| sources._memory.bytes())
    }

    pub(crate) fn source(&self, index: u32) -> Option<SourceContext> {
        self.sources
            .as_ref()?
            .cells
            .get(index as usize)
            .copied()
            .flatten()
    }

    pub(crate) fn set_source(&mut self, index: u32, source: Option<SourceContext>) {
        if let Some(sources) = &mut self.sources {
            sources.cells[index as usize] = source;
        } else {
            assert!(source.is_none(), "contextual flow storage must be prepared");
        }
    }

    pub fn can_insert(&self, replacing: Option<u32>) -> bool {
        !self.free.is_empty()
            || replacing.is_some_and(|index| {
                let generation = self.slots[index as usize].generation;
                generation != 0 && generation != u32::MAX
            })
            || self.max_slots.is_none_or(|max| self.slots.len() < max)
    }

    pub fn overhead_bound(slots: usize) -> Option<usize> {
        use honk_quota::sizing::{collection_peak, map_peak};
        collection_peak::<Slot>(slots)?
            .checked_add(collection_peak::<u32>(slots)?)?
            .checked_add(map_peak::<FourTuple, u32>(slots)?.checked_mul(2)?)?
            .checked_add(map_peak::<u16, u32>(slots)?)?
            .checked_add(map_peak::<IpAddr, u32>(slots)?)
    }

    pub fn insert(&mut self, flow: Flow) -> FlowId {
        assert!(
            self.can_insert(None),
            "flow slab capacity must be checked before admission"
        );
        let idx = self.free.pop().unwrap_or_else(|| {
            let idx = self.slots.len() as u32;
            self.slots.push(Slot {
                generation: 1,
                flow: None,
                ready: Ready::default(),
                on_event: false,
                on_tx: false,
                on_control: false,
                deficit: 0,
                scheduled: None,
                dirty: false,
            });
            idx
        });
        let is_timewait = matches!(&flow, Flow::TimeWait(_));
        match &flow {
            Flow::Tcp(t) => {
                self.tcp.insert(t.tuple, idx);
                self.active += 1;
                self.tcp_active += 1;
            }
            Flow::Udp { port } => {
                self.udp.insert(*port, idx);
                self.active += 1;
            }
            Flow::TimeWait(t) => {
                self.timewait.insert(t.tuple, idx);
            }
        }
        let slot = &mut self.slots[idx as usize];
        debug_assert_ne!(slot.generation, 0);
        slot.flow = Some(flow);
        let id = FlowId {
            idx,
            generation: slot.generation,
        };
        if is_timewait {
            self.tw_push_back(idx);
        }
        id
    }

    pub fn get(&self, id: FlowId) -> Option<&Flow> {
        let slot = self.slots.get(id.idx as usize)?;
        if slot.generation != id.generation {
            return None;
        }
        let flow = slot.flow.as_ref()?;
        if matches!(flow, Flow::Tcp(t) if !t.app_open) || matches!(flow, Flow::TimeWait(_)) {
            return None;
        }
        Some(flow)
    }

    // The protocol retains ownership after closing the application handle.
    pub fn transmitter(&mut self, id: FlowId) -> Option<&mut Flow> {
        let slot = self.slots.get_mut(id.idx as usize)?;
        if slot.generation != id.generation {
            return None;
        }
        slot.flow.as_mut()
    }

    pub fn get_mut(&mut self, id: FlowId) -> Option<&mut Flow> {
        let flow = self.transmitter(id)?;
        if matches!(flow, Flow::Tcp(t) if !t.app_open) || matches!(flow, Flow::TimeWait(_)) {
            return None;
        }
        Some(flow)
    }

    pub fn remove(&mut self, idx: u32) -> Option<Flow> {
        if matches!(self.slots[idx as usize].flow, Some(Flow::TimeWait(_))) {
            self.tw_unlink(idx);
        }
        let slot = &mut self.slots[idx as usize];
        let flow = slot.flow.take()?;
        if let Some(sources) = &mut self.sources {
            sources.cells[idx as usize] = None;
        }
        match &flow {
            Flow::Tcp(t) => {
                self.tcp.remove(&t.tuple);
                self.active -= 1;
                self.tcp_active -= 1;
                self.tcp_retention_changed = true;
            }
            Flow::Udp { port } => {
                self.udp.remove(port);
                self.active -= 1;
            }
            Flow::TimeWait(t) => {
                self.timewait.remove(&t.tuple);
                self.tcp_retention_changed = true;
            }
        }
        if slot.generation != 0 {
            slot.generation = slot.generation.checked_add(1).unwrap_or(0);
        }
        slot.on_event = false;
        slot.on_tx = false;
        slot.on_control = false;
        slot.ready = Ready::default();
        slot.deficit = 0;
        slot.scheduled = None;
        if slot.generation != 0 {
            self.free.push(idx);
        }
        Some(flow)
    }

    pub fn compact(&mut self, idx: u32, tw: TimeWait) {
        let slot = &mut self.slots[idx as usize];
        self.tcp.remove(&tw.tuple);
        self.timewait.insert(tw.tuple, idx);
        self.active -= 1;
        self.tcp_active -= 1;
        slot.flow = Some(Flow::TimeWait(tw));
        if slot.generation != 0 {
            slot.generation = slot.generation.checked_add(1).unwrap_or(0);
        }
        slot.ready = Ready::default();
        slot.on_event = false;
        slot.on_tx = false;
        slot.on_control = false;
        slot.scheduled = None;
        self.tw_push_back(idx);
    }

    fn tw_push_back(&mut self, idx: u32) {
        let tail = self.tw_tail;
        let floor = if tail != NO_SLOT
            && let Some(Flow::TimeWait(prev)) = self.slots[tail as usize].flow.as_ref()
        {
            Some(prev.expiry)
        } else {
            None
        };
        if let Some(Flow::TimeWait(tw)) = self.slots[idx as usize].flow.as_mut() {
            if let Some(floor) = floor {
                tw.expiry = tw.expiry.max(floor);
            }
            tw.prev = tail;
            tw.next = NO_SLOT;
        }
        if tail != NO_SLOT {
            if let Some(Flow::TimeWait(prev)) = self.slots[tail as usize].flow.as_mut() {
                prev.next = idx;
            }
        } else {
            self.tw_head = idx;
        }
        self.tw_tail = idx;
    }

    fn tw_unlink(&mut self, idx: u32) {
        let Some(Flow::TimeWait(tw)) = self.slots[idx as usize].flow.as_mut() else {
            return;
        };
        let prev = tw.prev;
        let next = tw.next;
        tw.prev = NO_SLOT;
        tw.next = NO_SLOT;
        if prev != NO_SLOT {
            if let Some(Flow::TimeWait(p)) = self.slots[prev as usize].flow.as_mut() {
                p.next = next;
            }
        } else {
            self.tw_head = next;
        }
        if next != NO_SLOT {
            if let Some(Flow::TimeWait(n)) = self.slots[next as usize].flow.as_mut() {
                n.prev = prev;
            }
        } else {
            self.tw_tail = prev;
        }
    }

    pub(crate) fn touch_timewait(&mut self, idx: u32) {
        if self.tw_tail != idx {
            self.tw_unlink(idx);
            self.tw_push_back(idx);
        }
    }

    pub(crate) fn oldest_evictable_timewait(&self) -> Option<u32> {
        let mut cur = self.tw_head;
        while cur != NO_SLOT {
            let slot = &self.slots[cur as usize];
            if slot.generation != 0 && slot.generation != u32::MAX {
                return Some(cur);
            }
            cur = match &slot.flow {
                Some(Flow::TimeWait(tw)) => tw.next,
                _ => NO_SLOT,
            };
        }
        None
    }
}
#[cfg(feature = "fuzz-checks")]
impl Table {
    /// Recounts what `active`, `tcp_active`, the lookup maps and the free list claim.
    pub fn check(&self) {
        assert!(self.max_slots.is_none_or(|max| self.slots.len() <= max));
        let (mut tcp, mut udp, mut timewait, mut exhausted) = (0, 0, 0, 0);
        for (i, slot) in self.slots.iter().enumerate() {
            assert!(slot.flow.is_some() || self.source(i as u32).is_none());
            let i = i as u32;
            match &slot.flow {
                Some(Flow::Tcp(t)) => {
                    assert_ne!(slot.generation, 0);
                    tcp += 1;
                    assert_eq!(self.tcp.get(&t.tuple), Some(&i));
                }
                Some(Flow::Udp { port }) => {
                    assert_ne!(slot.generation, 0);
                    udp += 1;
                    assert_eq!(self.udp.get(port), Some(&i));
                }
                Some(Flow::TimeWait(t)) => {
                    assert_ne!(t.handle_generation, 0);
                    timewait += 1;
                    assert_eq!(self.timewait.get(&t.tuple), Some(&i));
                }
                None if slot.generation == 0 => {
                    assert!(!self.free.contains(&i));
                    exhausted += 1;
                }
                None => assert!(
                    self.free.contains(&i),
                    "empty slot {i} is not on the free list"
                ),
            }
        }
        assert_eq!((self.tcp_active, self.active), (tcp, tcp + udp));
        assert_eq!(
            (self.tcp.len(), self.udp.len(), self.timewait.len()),
            (tcp as usize, udp as usize, timewait)
        );
        assert_eq!(
            self.free.len() + tcp as usize + udp as usize + timewait + exhausted,
            self.slots.len()
        );
        let mut tw_walk = 0usize;
        let mut prev = NO_SLOT;
        let mut prev_expiry: Option<Instant> = None;
        let mut cur = self.tw_head;
        while cur != NO_SLOT {
            assert!(tw_walk < self.slots.len(), "TIME_WAIT list cycle");
            let Some(Flow::TimeWait(tw)) = &self.slots[cur as usize].flow else {
                panic!("TIME_WAIT list points to non-TIME_WAIT slot {cur}");
            };
            assert_eq!(tw.prev, prev, "TIME_WAIT prev mismatch at slot {cur}");
            if let Some(pe) = prev_expiry {
                assert!(
                    tw.expiry >= pe,
                    "TIME_WAIT list expiry not monotonic at slot {cur}"
                );
            }
            prev_expiry = Some(tw.expiry);
            prev = cur;
            cur = tw.next;
            tw_walk += 1;
        }
        assert_eq!(prev, self.tw_tail, "TIME_WAIT tail mismatch");
        assert_eq!(tw_walk, timewait, "TIME_WAIT list count mismatch");
    }
}

pub struct TimeWait {
    pub tuple: FourTuple,
    pub handle_generation: u32,
    pub snd_nxt: u32,
    pub rcv_nxt: u32,
    pub max_snd_wnd: u32,
    pub ts_recent_val: u32,
    pub ts_offset: u32,
    pub ts_last: u32,
    pub window: u16,
    pub has_ts_recent: bool,
    pub ack_due: bool,
    pub expiry: Instant,
    pub(crate) prev: u32,
    pub(crate) next: u32,
}

impl TimeWait {
    pub fn ts_recent(&self) -> Option<u32> {
        self.has_ts_recent.then_some(self.ts_recent_val)
    }

    pub fn set_ts_recent(&mut self, value: Option<u32>) {
        self.has_ts_recent = value.is_some();
        self.ts_recent_val = value.unwrap_or(0);
    }

    pub fn from_tcb(t: &Tcb, now: Instant, handle_generation: u32) -> TimeWait {
        let ts_recent = t.ts_recent.map(|v| v.0);
        TimeWait {
            tuple: t.tuple,
            handle_generation,
            snd_nxt: t.snd_nxt,
            rcv_nxt: t.rcv_nxt,
            max_snd_wnd: t.snd_wnd_max,
            ts_recent_val: ts_recent.unwrap_or(0),
            ts_offset: t.ts_offset,
            ts_last: t.timestamp(now),
            window: 0,
            has_ts_recent: ts_recent.is_some(),
            ack_due: false,
            expiry: now + TIME_WAIT,
            prev: NO_SLOT,
            next: NO_SLOT,
        }
    }

    /// RFC 6191: reuse is safe only when the peer can distinguish the new incarnation.
    pub fn reusable(&self, new_isn: u32, new_ts: u32) -> bool {
        self.has_ts_recent
            && crate::tcp::seq::gt(new_ts, self.ts_last)
            && crate::tcp::seq::gt(new_isn, self.snd_nxt)
    }

    /// Whether a SYN may replace this TIME_WAIT entry (RFC 9293 §3.6.1, RFC 6191, as Linux does):
    /// its sequence number is beyond everything the old incarnation received, or its timestamp is
    /// newer; a timestamp older than the last one seen is a stray old duplicate either way.
    pub fn syn_reopens(&self, syn_seq: u32, ts: Option<u32>) -> bool {
        use crate::tcp::seq;
        match (self.ts_recent(), ts) {
            (Some(recent), Some(ts)) if seq::lt(ts, recent) => false,
            (Some(recent), Some(ts)) if seq::gt(ts, recent) => true,
            _ => seq::gt(syn_seq, self.rcv_nxt),
        }
    }
}

pub struct Ports {
    counters: [u32; 256],
}

impl Ports {
    pub fn new(secret: &[u8; 32]) -> Ports {
        let hash = blake3::keyed_hash(secret, b"honk-netstack RFC6056 counters");
        let seed = u32::from_be_bytes(hash.as_bytes()[..4].try_into().unwrap_or([0; 4]));
        Ports {
            counters: std::array::from_fn(|i| seed.wrapping_add(i as u32 * 7919)),
        }
    }

    pub fn start(&mut self, secret: &[u8; 32], local: IpAddr, remote: SocketAddr) -> u16 {
        let mut hash = blake3::Hasher::new_keyed(secret);
        hash.update(b"port");
        add_ip(&mut hash, local);
        add_ip(&mut hash, remote.ip());
        hash.update(&remote.port().to_be_bytes());
        let digest = hash.finalize();
        let offset = u32::from_be_bytes(digest.as_bytes()[..4].try_into().unwrap_or([0; 4]));
        let bucket = digest.as_bytes()[4] as usize;
        let port = 32768 + offset.wrapping_add(self.counters[bucket]) % 32768;
        self.counters[bucket] = self.counters[bucket].wrapping_add(1);
        port as u16
    }
}

pub fn next_port(port: u16) -> u16 {
    if port == u16::MAX { 32768 } else { port + 1 }
}

pub fn isn(secret: &[u8; 32], tuple: FourTuple, elapsed: Duration) -> u32 {
    let mut hash = blake3::Hasher::new_keyed(secret);
    hash.update(b"isn");
    add_ip(&mut hash, tuple.local.ip());
    hash.update(&tuple.local.port().to_be_bytes());
    add_ip(&mut hash, tuple.remote.ip());
    hash.update(&tuple.remote.port().to_be_bytes());
    u32::from_be_bytes(hash.finalize().as_bytes()[..4].try_into().unwrap_or([0; 4]))
        .wrapping_add((elapsed.as_micros() / 4) as u32)
}

pub fn ts_offset(secret: &[u8; 32], local: IpAddr, remote: IpAddr) -> u32 {
    let mut hash = blake3::Hasher::new_keyed(secret);
    hash.update(b"timestamp");
    add_ip(&mut hash, local);
    add_ip(&mut hash, remote);
    u32::from_be_bytes(hash.finalize().as_bytes()[..4].try_into().unwrap_or([0; 4]))
}

fn add_ip(hash: &mut blake3::Hasher, ip: IpAddr) {
    match ip {
        IpAddr::V4(a) => {
            hash.update(&a.octets());
        }
        IpAddr::V6(a) => {
            hash.update(&a.octets());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_are_keyed_and_clocked() {
        let tuple = FourTuple {
            local: "192.0.2.1:32768".parse().unwrap(),
            remote: "198.51.100.2:443".parse().unwrap(),
        };
        let i = isn(&[1; 32], tuple, Duration::ZERO);
        assert_eq!(
            isn(&[1; 32], tuple, Duration::from_micros(400)),
            i.wrapping_add(100)
        );
        assert_ne!(isn(&[2; 32], tuple, Duration::ZERO), i);
        assert_ne!(
            ts_offset(&[1; 32], tuple.local.ip(), tuple.remote.ip()),
            ts_offset(&[2; 32], tuple.local.ip(), tuple.remote.ip())
        );
        let mut ports = Ports::new(&[1; 32]);
        let first = ports.start(&[1; 32], tuple.local.ip(), tuple.remote);
        assert!((32768..=65535).contains(&first));
        assert_eq!(
            ports.start(&[1; 32], tuple.local.ip(), tuple.remote),
            next_port(first)
        );
    }
}
