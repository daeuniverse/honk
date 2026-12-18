use honk_netstack::FlowId;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

type FlowIdMap<V> = HashMap<FlowId, V, BuildHasherDefault<FlowIdHasher>>;

// Stack-issued FlowIds hash their slot index and generation as two u32s.
#[derive(Default)]
struct FlowIdHasher(u64);

impl Hasher for FlowIdHasher {
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = (self.0 << 8) | u64::from(byte);
        }
    }

    fn write_u32(&mut self, word: u32) {
        self.0 = (self.0 << 32) | u64::from(word);
    }

    fn finish(&self) -> u64 {
        let mixed = self.0.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        mixed ^ (mixed >> 32)
    }
}

// A Stack index names only the current generation. Exported outputs and unlocked
// retirement callbacks can keep older FlowIds addressable in the same scope.
pub(super) struct SlotIndex {
    active: Box<[Option<(FlowId, usize)>]>,
    retiring_aliases: FlowIdMap<usize>,
    len: usize,
    limit: usize,
}

impl SlotIndex {
    pub(super) fn bytes(max_slots: usize, aliases: usize) -> Option<usize> {
        // Four buckets per requested alias include the hash table control bytes and slack.
        max_slots
            .checked_mul(size_of::<Option<(FlowId, usize)>>())?
            .checked_add(aliases.checked_mul(4 * (size_of::<(FlowId, usize)>() + 1))?)
    }

    pub(super) fn new(max_slots: usize, limit: usize) -> Self {
        Self {
            active: vec![None; max_slots].into_boxed_slice(),
            retiring_aliases: FlowIdMap::with_capacity_and_hasher(limit, Default::default()),
            len: 0,
            limit,
        }
    }

    pub(super) fn max_slots(&self) -> usize {
        self.active.len()
    }

    pub(super) fn active(&self, id: &FlowId) -> Option<&usize> {
        let (current, index) = self.active.get(id.index())?.as_ref()?;
        (current == id).then_some(index)
    }

    pub(super) fn get(&self, id: &FlowId) -> Option<&usize> {
        self.active(id).or_else(|| self.retiring_aliases.get(id))
    }

    pub(super) fn insert(&mut self, id: FlowId, index: usize) {
        assert!(self.len < self.limit, "funded flow metadata full");
        debug_assert!(id.index() < self.max_slots());
        if let Some((old, _)) = self.active[id.index()] {
            assert_ne!(old, id);
            self.move_to_alias(old);
        }
        self.active[id.index()] = Some((id, index));
        self.len += 1;
    }

    pub(super) fn move_to_alias(&mut self, id: FlowId) {
        if let Some(index) = self.active(&id).copied() {
            self.active[id.index()] = None;
            assert!(self.retiring_aliases.insert(id, index).is_none());
        }
    }

    pub(super) fn remove(&mut self, id: &FlowId) {
        if self.active(id).is_some() {
            self.active[id.index()] = None;
        } else {
            assert!(self.retiring_aliases.remove(id).is_some());
        }
        self.len -= 1;
    }

    pub(super) fn is_empty(&self) -> bool {
        self.len == 0
    }
}

#[cfg(test)]
impl SlotIndex {
    pub(super) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn is_alias(&self, id: &FlowId) -> bool {
        self.retiring_aliases.contains_key(id)
    }
}

#[cfg(test)]
impl super::ProtocolCore {
    pub(super) fn assert_slot_index(&self) {
        let map = &self.slot_index;
        let occupied = self.slots.iter().flatten().count();
        assert_eq!(map.len(), occupied);
        assert_eq!(map.is_empty(), occupied == 0);
        assert_eq!(map.limit, self.slots.len());
        assert_eq!(map.max_slots() + self.frames.len(), self.slots.len());
        assert!(map.retiring_aliases.capacity() >= map.limit);
        assert_eq!(
            map.active.iter().flatten().count() + map.retiring_aliases.len(),
            occupied
        );
        for (i, slot) in self.slots.iter().enumerate() {
            if let Some(slot) = slot {
                assert_eq!(map.get(&slot.id), Some(&i));
                assert_eq!(self.slot_index(slot.id), Some(i));
                assert_ne!(map.active(&slot.id).is_some(), map.is_alias(&slot.id));
            }
        }
        for (id, &i) in &map.retiring_aliases {
            assert_eq!(map.active(id), None);
            assert_eq!(self.slots[i].as_ref().unwrap().id, *id);
        }
    }
}
