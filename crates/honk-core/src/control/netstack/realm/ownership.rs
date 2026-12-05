use super::*;
use parking_lot::RwLock;

const END: usize = usize::MAX;
type Tuple = (SocketAddr, SocketAddr);

pub(super) fn canonical(source: SocketAddr, destination: SocketAddr) -> Tuple {
    (
        SocketAddr::new(source.ip().to_canonical(), source.port()),
        SocketAddr::new(destination.ip().to_canonical(), destination.port()),
    )
}

struct Entry {
    tuple: Tuple,
    worker: usize,
    flow: Option<FlowId>,
    claims: usize,
}

struct Cell {
    next: usize,
    entry: Option<Entry>,
}

// One bucket head per entry. One vector header per stripe leaves room
// for the growth receipt without raising the original narrow admission charge.
struct Bucket {
    head: usize,
    cell: Cell,
}

struct Shard {
    buckets: Vec<Bucket>,
    free: usize,
}

impl Shard {
    fn new(count: usize) -> Self {
        let buckets = (0..count)
            .map(|index| Bucket {
                head: END,
                cell: Cell {
                    next: if index + 1 == count { END } else { index + 1 },
                    entry: None,
                },
            })
            .collect();
        Self { buckets, free: 0 }
    }

    fn find(&self, bucket: usize, tuple: Tuple, matches: impl Fn(&Entry) -> bool) -> Option<usize> {
        let mut index = self.buckets[bucket].head;
        while index != END {
            let cell = &self.buckets[index].cell;
            let entry = cell.entry.as_ref().expect("occupied ownership bucket");
            if entry.tuple == tuple && matches(entry) {
                return Some(index);
            }
            index = cell.next;
        }
        None
    }

    fn insert(&mut self, bucket: usize, tuple: Tuple, worker: usize) -> usize {
        let index = self.free;
        let head = self.buckets[bucket].head;
        self.buckets[bucket].head = index;
        let cell = &mut self.buckets[index].cell;
        self.free = cell.next;
        cell.next = head;
        cell.entry = Some(Entry {
            tuple,
            worker,
            flow: None,
            claims: 0,
        });
        index
    }

    fn remove_if_unused(&mut self, bucket: usize, index: usize) {
        if self.buckets[index]
            .cell
            .entry
            .as_ref()
            .is_some_and(|entry| entry.claims != 0 || entry.flow.is_some())
        {
            return;
        }
        let next = self.buckets[index].cell.next;
        let mut previous = self.buckets[bucket].head;
        if previous == index {
            self.buckets[bucket].head = next;
        } else {
            while self.buckets[previous].cell.next != index {
                previous = self.buckets[previous].cell.next;
            }
            self.buckets[previous].cell.next = next;
        }
        self.buckets[index].cell = Cell {
            next: self.free,
            entry: None,
        };
        self.free = index;
    }
}

pub(super) struct OwnershipDir {
    placement: RandomState,
    shards: [RwLock<Shard>; 2],
    growth: std::sync::OnceLock<MemoryReservation>,
    stripes: usize,
    full: std::sync::atomic::AtomicU64,
}

const _: () = {
    type NarrowShard = RwLock<(Box<[usize]>, Box<[Cell]>, usize)>;
    type NarrowDirectory = (
        RandomState,
        [NarrowShard; 2],
        usize,
        usize,
        std::sync::atomic::AtomicU64,
    );
    assert!(size_of::<Bucket>() == size_of::<Cell>() + size_of::<usize>());
    assert!(size_of::<Option<OwnershipDir>>() <= size_of::<Option<NarrowDirectory>>());
};

impl OwnershipDir {
    pub(super) fn bytes(count: usize) -> Option<usize> {
        count.checked_mul(size_of::<Bucket>())
    }

    pub(super) fn new(count: usize, stripes: usize) -> Self {
        assert!((1..=2).contains(&stripes) && count.is_multiple_of(stripes));
        let per_shard = count / stripes;
        Self {
            placement: RandomState::new(),
            shards: std::array::from_fn(|stripe| {
                RwLock::new(Shard::new(if stripe < stripes { per_shard } else { 0 }))
            }),
            growth: Default::default(),
            stripes,
            full: 0.into(),
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn prepare_wide(
        &self,
        budget: &Arc<MemoryBudget>,
        count: usize,
        install_windows: impl FnOnce(),
    ) -> bool {
        if self.stripes != 2 || !count.is_multiple_of(self.stripes) {
            return false;
        }
        let mut shards = [self.shards[0].write(), self.shards[1].write()];
        let old = shards[0].buckets.len() * self.stripes;
        if self.growth.get().is_some()
            || count <= old
            || shards
                .iter()
                .any(|s| s.buckets.iter().any(|b| b.cell.entry.is_some()))
        {
            return false;
        }
        let Some(growth) = Self::bytes(count - old).and_then(|n| budget.reserve(n)) else {
            return false;
        };
        let Some(overlap) = Self::bytes(old).and_then(|n| budget.reserve(n)) else {
            return false;
        };
        let replacements = [(); 2].map(|_| Shard::new(count / self.stripes));
        for (shard, new) in shards.iter_mut().zip(replacements) {
            **shard = new;
        }
        assert!(self.growth.set(growth).is_ok());
        drop(overlap);
        install_windows();
        true
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn capacity(&self) -> usize {
        self.shards[0].read().buckets.len() * self.stripes
    }

    fn location(&self, tuple: Tuple) -> (usize, usize) {
        let hash = self.placement.hash_one(tuple) as usize;
        (hash % self.stripes, hash / self.stripes)
    }

    fn owner(&self, tuple: Tuple, published: bool) -> Option<usize> {
        let (home, hash) = self.location(tuple);
        let lookup = |shard: &Shard| {
            let bucket = hash % shard.buckets.len();
            let index = shard.find(bucket, tuple, |entry| !published || entry.flow.is_some())?;
            Some(shard.buckets[index].cell.entry.as_ref().unwrap().worker)
        };
        let local = lookup(&self.shards[home].read());
        if local.is_some() || self.stripes == 1 {
            return local;
        }
        // During TIME_WAIT reuse the replacement can enter the home shard before an
        // overflow incarnation retires. Take a coherent snapshot on the spill path.
        let shards = [self.shards[0].read(), self.shards[1].read()];
        lookup(&shards[home]).or_else(|| lookup(&shards[1 - home]))
    }

    fn retains_source(&self, worker: Option<usize>, address: IpAddr) -> bool {
        let address = address.to_canonical();
        let retains = |shard: &Shard| {
            shard.buckets.iter().any(|b| {
                b.cell.entry.as_ref().is_some_and(|entry| {
                    entry.flow.is_some()
                        && entry.tuple.0.ip() == address
                        && worker.is_none_or(|worker| entry.worker == worker)
                })
            })
        };
        if self.stripes == 1 {
            return retains(&self.shards[0].read());
        }
        let shards = [self.shards[0].read(), self.shards[1].read()];
        shards.iter().any(|shard| retains(shard))
    }

    fn claim(
        &self,
        resources: &Arc<RealmResources>,
        local: usize,
        tuple: Tuple,
        admission: bool,
    ) -> io::Result<(usize, TcpClaim)> {
        let (home, hash) = self.location(tuple);
        if self.stripes == 1 {
            let mut shard = self.shards[0].write();
            if shard.free == END {
                return Err(self.refuse());
            }
            let bucket = hash % shard.buckets.len();
            let index = shard.insert(bucket, tuple, 0);
            shard.buckets[index].cell.entry.as_mut().unwrap().claims = 1;
            return Ok((
                0,
                TcpClaim {
                    resources: Arc::clone(resources),
                    location: ClaimLocation::Directory { which: 0, bucket },
                    index,
                },
            ));
        }
        // A home bucket can overflow into the other shard. Serialize first reservation
        // and replacement in the same lock order, without reading a worker's Stack.
        let mut shards = [self.shards[0].write(), self.shards[1].write()];
        let bucket = hash % shards[home].buckets.len();
        let mut target = None;
        let mut owner = local;
        for which in [home, 1 - home] {
            let shard = &shards[which];
            if let Some(index) = shard.find(bucket, tuple, |_| true) {
                owner = shard.buckets[index].cell.entry.as_ref().unwrap().worker;
                if admission && owner != local {
                    return Err(invalid("TCP admission on foreign worker"));
                }
                if !admission {
                    target = Some((which, index));
                    break;
                }
                if let Some(pending) = shard.find(bucket, tuple, |entry| entry.flow.is_none()) {
                    target = Some((which, pending));
                    break;
                }
            }
        }
        let (which, index) = match target {
            Some(target) => target,
            None => {
                let which = [home, 1 - home]
                    .into_iter()
                    .find(|&which| shards[which].free != END)
                    .ok_or_else(|| self.refuse())?;
                (which, shards[which].insert(bucket, tuple, owner))
            }
        };
        shards[which].buckets[index]
            .cell
            .entry
            .as_mut()
            .unwrap()
            .claims += 1;
        Ok((
            owner,
            TcpClaim {
                resources: Arc::clone(resources),
                location: ClaimLocation::Directory { which, bucket },
                index,
            },
        ))
    }

    fn refuse(&self) -> io::Error {
        self.full.fetch_add(1, Ordering::Relaxed);
        capacity()
    }

    fn retire(&self, worker: usize, tuple: Tuple, id: FlowId) {
        let (home, hash) = self.location(tuple);
        for which in [home, 1 - home].into_iter().take(self.stripes) {
            let mut shard = self.shards[which].write();
            let bucket = hash % shard.buckets.len();
            if let Some(index) = shard.find(bucket, tuple, |entry| {
                entry.worker == worker && entry.flow == Some(id)
            }) {
                shard.buckets[index].cell.entry.as_mut().unwrap().flow = None;
                shard.remove_if_unused(bucket, index);
                return;
            }
        }
    }
}

enum ClaimLocation {
    Directory { which: usize, bucket: usize },
    Shared,
}

pub(crate) struct TcpClaim {
    resources: Arc<RealmResources>,
    location: ClaimLocation,
    index: usize,
}

impl TcpClaim {
    pub(in crate::control::netstack) fn publish(self, id: FlowId) {
        let ClaimLocation::Directory { which, .. } = self.location else {
            unreachable!("only local admissions publish")
        };
        let dir = self.resources.directory.as_ref().unwrap();
        let mut shard = dir.shards[which].write();
        let entry = shard.buckets[self.index]
            .cell
            .entry
            .as_mut()
            .expect("live TCP reservation");
        assert!(entry.flow.replace(id).is_none());
    }
}

impl Drop for TcpClaim {
    fn drop(&mut self) {
        let ClaimLocation::Directory { which, bucket } = self.location else {
            let mut state = self.resources.half_open.lock();
            let cell = &mut state.claims[self.index];
            let claim = cell.as_mut().expect("live shared dispatch claim");
            claim.users -= 1;
            if claim.users == 0 {
                *cell = None;
            }
            return;
        };
        let dir = self.resources.directory.as_ref().unwrap();
        let mut shard = dir.shards[which].write();
        let entry = shard.buckets[self.index]
            .cell
            .entry
            .as_mut()
            .expect("live TCP reservation");
        entry.claims -= 1;
        shard.remove_if_unused(bucket, self.index);
    }
}

impl RealmResources {
    pub(in crate::control::netstack) fn tracks_tcp(&self) -> bool {
        self.directory.is_some()
    }

    pub(in crate::control::netstack) fn retains_tcp_source_on(
        &self,
        worker: usize,
        address: IpAddr,
    ) -> bool {
        self.directory
            .as_ref()
            .is_some_and(|dir| dir.retains_source(Some(worker), address))
    }

    pub(in crate::control::netstack) fn retains_tcp_on(
        &self,
        worker: usize,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Option<bool> {
        Some(
            self.directory
                .as_ref()?
                .owner(canonical(source, destination), true)
                == Some(worker),
        )
    }
    pub(in crate::control::netstack) fn reserve_tcp(
        self: &Arc<Self>,
        worker: usize,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> io::Result<Option<TcpClaim>> {
        self.directory
            .as_ref()
            .map(|dir| {
                dir.claim(self, worker, canonical(source, destination), true)
                    .map(|(_, claim)| claim)
            })
            .transpose()
    }

    pub(in crate::control::netstack) fn retire_tcp(
        &self,
        worker: usize,
        id: FlowId,
        source: SocketAddr,
        destination: SocketAddr,
    ) {
        if let Some(dir) = &self.directory {
            dir.retire(worker, canonical(source, destination), id);
        }
    }
}

impl PacketRealm {
    pub(crate) fn tracks_tcp(&self) -> bool {
        self.0.affinity.as_ref().is_some_and(|r| r.tracks_tcp())
    }

    pub(crate) fn retained_affine_worker(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> Option<usize> {
        if self.tracks_tcp() {
            self.tcp_directory_owner(source, destination, true)
        } else {
            self.owners()
                .iter()
                .position(|owner| owner.retains_tcp(source, destination))
        }
    }

    fn shared_dispatch(
        &self,
        resources: &Arc<RealmResources>,
        local: usize,
        tuple: Tuple,
    ) -> io::Result<(usize, Option<TcpClaim>)> {
        let mut state = resources.half_open.lock();
        let index = state
            .claims
            .iter()
            .position(|cell| cell.as_ref().is_some_and(|entry| entry.tuple == tuple))
            .or_else(|| state.claims.iter().position(Option::is_none))
            .ok_or_else(capacity)?;
        let entry = state.claims[index].get_or_insert(SharedClaim {
            tuple,
            preferred: local,
            worker: None,
            users: 0,
        });
        entry.users += 1;
        let claim = TcpClaim {
            resources: Arc::clone(resources),
            location: ClaimLocation::Shared,
            index,
        };
        if let Some(worker) = entry.worker {
            return Ok((worker, Some(claim)));
        }
        let preferred = entry.preferred;
        drop(state);
        // Shared embeddings receive under the scope mutex and then take half_open.
        // This temporary dispatch pin keeps the cell stable across the reverse lookup.
        let (before, from_preferred) = self.owners().split_at(preferred);
        let worker = from_preferred
            .iter()
            .chain(before)
            .find(|owner| owner.retains_tcp(tuple.0, tuple.1))
            .map_or(preferred, PacketScope::worker);
        let mut state = resources.half_open.lock();
        let entry = state.claims[index]
            .as_mut()
            .expect("live shared dispatch claim");
        Ok((*entry.worker.get_or_insert(worker), Some(claim)))
    }
    pub(crate) fn tcp_directory_owner(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        published: bool,
    ) -> Option<usize> {
        self.0
            .affinity
            .as_ref()?
            .directory
            .as_ref()?
            .owner(canonical(source, destination), published)
    }

    #[cfg(test)]
    pub(crate) fn tcp_directory_retains_source(&self, address: IpAddr) -> bool {
        self.0
            .affinity
            .as_ref()
            .and_then(|r| r.directory.as_ref())
            .is_some_and(|dir| dir.retains_source(None, address))
    }

    pub(crate) fn ownership_dir_full(&self) -> u64 {
        self.0
            .affinity
            .as_ref()
            .and_then(|r| r.directory.as_ref())
            .map_or(0, |dir| dir.full.load(Ordering::Relaxed))
    }

    pub(crate) fn tcp_dispatch(
        &self,
        local: usize,
        source: SocketAddr,
        destination: SocketAddr,
        syn: bool,
    ) -> io::Result<(usize, Option<TcpClaim>)> {
        if self.owners().len() == 1 {
            return Ok((0, None));
        }
        let Some(resources) = &self.0.affinity else {
            return Ok((self.worker_for_tcp(source, destination), None));
        };
        let tuple = canonical(source, destination);
        let Some(dir) = &resources.directory else {
            return self.shared_dispatch(resources, local, tuple);
        };
        if syn {
            dir.claim(resources, local, tuple, false)
                .map(|(worker, claim)| (worker, Some(claim)))
        } else {
            Ok((dir.owner(tuple, false).unwrap_or(local), None))
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn wide_directory_refuses_an_inactive_or_uneven_stripe() {
    let budget = MemoryBudget::new(4096);
    for (stripes, target) in [(1, 4), (2, 5)] {
        let dir = OwnershipDir::new(2, stripes);
        assert!(!dir.prepare_wide(&budget, target, || panic!("installed invalid directory")));
        assert_eq!(dir.capacity(), 2);
        assert_eq!(budget.used(), 0);
    }
}
