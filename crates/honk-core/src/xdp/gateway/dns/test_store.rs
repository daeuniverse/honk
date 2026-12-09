use super::*;
use std::collections::BTreeMap;
use std::ops::Bound::{Included, Unbounded};

type Key = ([u8; 16], u64);

pub(super) enum BankMaps {
    Kernel(GatewayDnsMaps),
    Memory(Box<Memory>),
}

#[derive(Default)]
struct Rows {
    facts: BTreeMap<Key, GatewayDnsValue>,
    next: Option<Key>,
    errno: Option<i32>,
    pause: Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>,
}

pub(super) struct Memory {
    start: Instant,
    elapsed: AtomicU64,
    epochs: [AtomicU64; SHARDS],
    rows: Mutex<Rows>,
}

impl Memory {
    fn pause(&self) {
        let pause = self.rows.lock().pause.take();
        if let Some((entered, resume)) = pause {
            entered.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(5)).unwrap();
        }
    }

    pub(super) fn now(&self) -> Instant {
        self.start + Duration::from_nanos(self.elapsed.load(Ordering::Relaxed))
    }

    pub(super) fn times(&self, expires: Instant) -> Option<(u64, u64)> {
        let now = self.elapsed.load(Ordering::Relaxed);
        let deadline = expires
            .checked_duration_since(self.start)?
            .as_nanos()
            .try_into()
            .ok()?;
        (now < deadline).then_some((deadline, now))
    }
}

impl GatewayDnsBank {
    pub(crate) fn in_memory(fingerprint: [u8; 32], structure: Arc<AtomicU64>) -> Arc<Self> {
        let maps = BankMaps::Memory(Box::new(Memory {
            start: Instant::now(),
            elapsed: AtomicU64::new(0),
            epochs: [const { AtomicU64::new(0) }; SHARDS],
            rows: Mutex::new(Rows::default()),
        }));
        Self::allocate(&MemoryBudget::new(8 << 20), fingerprint, structure, maps, 0).unwrap()
    }

    fn memory(&self) -> &Memory {
        let BankMaps::Memory(memory) = &self.maps else {
            panic!("not an in-memory bank")
        };
        memory
    }

    pub(crate) fn pause_next_map_operation(
        &self,
    ) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (entered, receive) = std::sync::mpsc::channel();
        let (resume, ready) = std::sync::mpsc::channel();
        self.memory().rows.lock().pause = Some((entered, ready));
        (receive, resume)
    }

    pub(crate) fn fail_next_update(&self, errno: i32) {
        self.memory().rows.lock().errno = Some(errno);
    }

    pub(crate) fn live_fact(&self, ip: IpAddr) -> Option<GatewayDnsValue> {
        let dst = LocalAddressKey::from(ip).address;
        let m = self.memory();
        let epoch = m.epochs[gateway_dns_epoch_shard(&dst) as usize].load(Ordering::Acquire);
        let fact = self
            .maps
            .lookup(&GatewayDnsKey {
                canonical_dst: dst,
                export_epoch: epoch,
            })
            .unwrap()?;
        (epoch != 0 && m.elapsed.load(Ordering::Relaxed) < fact.valid_before_mono_ns)
            .then_some(fact)
    }

    pub(crate) fn advance_clock(&self, duration: Duration) {
        let m = self.memory();
        m.elapsed
            .fetch_add(duration.as_nanos().try_into().unwrap(), Ordering::Relaxed);
    }
}

impl BankMaps {
    pub(super) fn kernel(&self) -> &GatewayDnsMaps {
        match self {
            Self::Kernel(k) => k,
            Self::Memory(_) => panic!("memory maps have no FDs"),
        }
    }
    pub(super) fn set_epoch(&self, shard: u32, epoch: u64) {
        match self {
            Self::Kernel(k) => k.set_epoch(shard, epoch),
            Self::Memory(m) => m.epochs[shard as usize].store(epoch, Ordering::SeqCst),
        }
    }
    pub(super) fn insert(&self, key: &GatewayDnsKey, value: &GatewayDnsValue) -> io::Result<()> {
        match self {
            Self::Kernel(k) => k.insert(key, value),
            Self::Memory(m) => {
                let mut rows = m.rows.lock();
                let key = (key.canonical_dst, key.export_epoch);
                let error = rows.errno.take().or_else(|| {
                    if rows.facts.contains_key(&key) {
                        Some(libc::EEXIST)
                    } else if rows.facts.len() == 4096 {
                        Some(libc::E2BIG)
                    } else {
                        None
                    }
                });
                if error.is_none() {
                    rows.facts.insert(key, *value);
                }
                drop(rows);
                m.pause();
                error.map_or(Ok(()), |e| Err(io::Error::from_raw_os_error(e)))
            }
        }
    }
    pub(super) fn lookup(&self, key: &GatewayDnsKey) -> io::Result<Option<GatewayDnsValue>> {
        match self {
            Self::Kernel(k) => k.lookup(key),
            Self::Memory(m) => Ok(m
                .rows
                .lock()
                .facts
                .get(&(key.canonical_dst, key.export_epoch))
                .copied()),
        }
    }
    pub(super) fn reclaim(
        &self,
        remove: impl Fn(&GatewayDnsKey) -> bool,
    ) -> io::Result<(usize, usize, bool)> {
        match self {
            Self::Kernel(k) => k.reclaim(remove),
            Self::Memory(m) => {
                m.pause();
                let mut rows = m.rows.lock();
                let mut keys = rows
                    .facts
                    .range((rows.next.map_or(Unbounded, Included), Unbounded))
                    .map(|(k, _)| *k);
                let batch: Vec<_> = keys.by_ref().take(256).collect();
                rows.next = keys.next();
                let mut deleted = 0;
                for &(canonical_dst, export_epoch) in &batch {
                    if remove(&GatewayDnsKey {
                        canonical_dst,
                        export_epoch,
                    }) {
                        rows.facts.remove(&(canonical_dst, export_epoch));
                        deleted += 1;
                    }
                }
                Ok((batch.len(), deleted, rows.next.is_none()))
            }
        }
    }
}
