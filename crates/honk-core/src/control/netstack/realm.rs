use super::*;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash, Hasher};

mod ownership;
use ownership::OwnershipDir;
pub(crate) use ownership::TcpClaim;

#[derive(Clone)]
pub(crate) struct PacketRealm(Arc<RealmOwners>);

impl fmt::Debug for PacketRealm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PacketRealm").field(&self.0.owners).finish()
    }
}

struct RealmOwners {
    owners: Box<[PacketScope]>,
    placement: RandomState,
    affinity: Option<Arc<RealmResources>>,
    _memory: MemoryReservation,
}

pub(crate) struct PacketRealmPlan {
    pub(crate) realm: io::Result<PacketRealm>,
    pub(crate) owners: Vec<PacketOwner>,
}

impl From<(PacketRealm, Vec<PacketOwner>)> for PacketRealmPlan {
    fn from((realm, owners): (PacketRealm, Vec<PacketOwner>)) -> Self {
        Self {
            realm: Ok(realm),
            owners,
        }
    }
}

impl From<(PacketScope, PacketOwner)> for PacketRealmPlan {
    fn from((scope, owner): (PacketScope, PacketOwner)) -> Self {
        Self {
            realm: PacketRealm::singleton(scope),
            owners: vec![owner],
        }
    }
}

impl PacketRealm {
    pub(crate) fn install_admission_fence(
        &self,
        admission: Arc<std::sync::atomic::AtomicBool>,
    ) -> io::Result<()> {
        for scope in self.owners() {
            let mut inner = scope.0.protocol().expect("startup protocol");
            if inner.custody.capture_admission.is_some()
                || !inner.stack.as_ref().is_some_and(Stack::is_quiescent)
            {
                return Err(invalid(
                    "capture admission fence requires an unstarted realm",
                ));
            }
            inner.custody.capture_admission = Some(Arc::clone(&admission));
        }
        Ok(())
    }

    pub(crate) fn singleton(scope: PacketScope) -> io::Result<Self> {
        if scope.worker() != 0 || scope.0.workers != 1 {
            return Err(invalid(
                "a sharded scope requires its complete original realm",
            ));
        }
        Self::from_owners(vec![scope], false)
    }

    fn from_owners(owners: Vec<PacketScope>, queue_affine: bool) -> io::Result<Self> {
        let bytes = size_of::<RealmOwners>()
            + 2 * size_of::<usize>()
            + owners.len() * size_of::<PacketScope>();
        let memory = owners[0].0.budget.reserve(bytes).ok_or_else(capacity)?;
        Ok(Self(Arc::new(RealmOwners {
            affinity: if queue_affine || owners.len() == 1 {
                owners[0]
                    .0
                    .inner
                    .lock()
                    .resources
                    .clone()
                    .filter(|r| queue_affine || r.tracks_tcp())
            } else {
                None
            },
            owners: owners.into_boxed_slice(),
            placement: RandomState::new(),
            _memory: memory,
        })))
    }

    pub(crate) fn scope(&self) -> ScopeId {
        self.0.owners[0].scope()
    }
    /// All shards are funded before TUN setup; no owner has started when the device negotiates USO.
    #[cfg(target_os = "linux")]
    pub(crate) fn enable_tun_uso_before_start(&mut self) {
        for scope in self.owners() {
            let mut inner = scope.0.protocol().expect("startup protocol");
            debug_assert!(inner.custody.rights == Rights::Task);
            inner.cpu_tx_caps.uso4 = true;
            inner.cpu_tx_caps.uso6 = true;
        }
    }

    pub(crate) fn owners(&self) -> &[PacketScope] {
        &self.0.owners
    }
    pub(crate) fn owner(&self, worker: usize) -> Option<&PacketScope> {
        self.0.owners.get(worker)
    }

    fn worker(&self, key: impl Hash) -> usize {
        let mut hash = self.0.placement.build_hasher();
        self.scope().hash(&mut hash);
        key.hash(&mut hash);
        hash.finish() as usize % self.0.owners.len()
    }

    pub(crate) fn worker_for_tcp(&self, client: SocketAddr, destination: SocketAddr) -> usize {
        self.worker(ownership::canonical(client, destination))
    }

    pub(crate) fn worker_for_udp(&self, client: SocketAddr) -> usize {
        self.worker((client.ip().to_canonical(), client.port()))
    }

    pub(crate) fn queue_affine(&self) -> bool {
        self.0.owners.len() > 1 && self.0.affinity.is_some()
    }

    pub(crate) fn datagram_sender(&self, source: SocketAddr) -> DatagramSender {
        DatagramSender {
            scope: self.0.owners[0].clone(),
            binding: self.0.owners[0].binding(),
            source,
            packet_source: None,
            realm: Some(self.clone()),
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
impl PacketScope {
    pub(crate) fn udp_reply_fixture(
        client: SocketAddr,
        remote: SocketAddr,
        path: crate::xdp::ReturnPath,
        caps: TxCaps,
    ) -> (PacketScope, PacketOwner, PacketDriver, DatagramSender) {
        let now = Instant::now();
        let budget = MemoryBudget::new(32 << 20);
        let resources = RealmResources::new(&budget, now, 128, 1, 0).unwrap();
        let mut cfg = Config::new([37; 32]);
        cfg.mode = Mode::Transparent {
            exclude: Default::default(),
        };
        cfg.mtu = 1280;
        cfg.max_flows = 8;
        cfg.memory_limit = 2 << 20;
        let (scope, owner) = PacketScope::new_partition(
            cfg,
            Arc::clone(&budget),
            RuntimeLimits {
                max_slots: 8,
                max_waiters: 8,
                control_frames: 2,
                bulk_frames: 2,
            },
            now,
            caps,
            1280,
            ScopeId::allocate().unwrap(),
            0,
            1,
            Some(resources),
            true,
            None,
        )
        .unwrap();
        let mut driver = owner.hand_off();
        driver.make_local(1).unwrap();
        let peer = crate::xdp::worker::PeerAuthority::new(Arc::new(true.into()), &budget)
            .unwrap()
            .retain(
                scope.scope(),
                honk_netstack::ValidatedSource {
                    src: client,
                    dst: remote,
                    protocol: 17,
                    tcp_flags: None,
                },
                path,
                now,
                false,
            )
            .unwrap();
        let source = scope
            .local_source_work(client)
            .unwrap()
            .unwrap()
            .with_peer(peer);
        let sender = scope.datagram_sender_for(remote, source).unwrap();
        (scope, owner, driver, sender)
    }
}

pub(super) struct RealmResources {
    half_open: Mutex<HalfOpen>,
    directory: Option<OwnershipDir>,
    pub(super) icmp: Mutex<(honk_netstack::IcmpState, Instant)>,
    pub(super) udp_pending: Arc<MemoryBudget>,
    _memory: MemoryReservation,
}

struct HalfOpen {
    total: usize,
    sources: Box<[Option<(IpAddr, usize)>]>,
    claims: Box<[Option<SharedClaim>]>,
}

struct SharedClaim {
    tuple: (SocketAddr, SocketAddr),
    preferred: usize,
    worker: Option<usize>,
    users: usize,
}

pub(super) struct HalfOpenHold {
    resources: Arc<RealmResources>,
    source: IpAddr,
}

impl RealmResources {
    fn new(
        budget: &Arc<MemoryBudget>,
        now: Instant,
        directory_slots: usize,
        stripes: usize,
        shared_claims: usize,
    ) -> io::Result<Arc<Self>> {
        let limits = honk_netstack::IcmpLimits::default();
        let bytes = honk_netstack::IcmpState::overhead_bound(limits)
            .and_then(|n| {
                n.checked_add(
                    size_of::<Self>() + size_of::<MemoryBudget>() + 4 * size_of::<usize>(),
                )
            })
            .and_then(|n| n.checked_add(1024 * size_of::<Option<(IpAddr, usize)>>()))
            .and_then(|n| n.checked_add(OwnershipDir::bytes(directory_slots)?))
            .and_then(|n| {
                n.checked_add(shared_claims.checked_mul(size_of::<Option<SharedClaim>>())?)
            })
            .ok_or_else(capacity)?;
        let memory = budget.reserve(bytes).ok_or_else(capacity)?;
        Ok(Arc::new(Self {
            half_open: Mutex::new(HalfOpen {
                total: 0,
                sources: (0..1024).map(|_| None).collect(),
                claims: (0..shared_claims).map(|_| None).collect(),
            }),
            directory: (directory_slots != 0).then(|| OwnershipDir::new(directory_slots, stripes)),
            icmp: Mutex::new((honk_netstack::IcmpState::new(limits), now)),
            udp_pending: MemoryBudget::new(512 * 1024),
            _memory: memory,
        }))
    }

    pub(super) fn reserve(self: &Arc<Self>, source: IpAddr) -> Option<HalfOpenHold> {
        let source = source.to_canonical();
        let mut state = self.half_open.lock();
        if state.total == 1024 {
            return None;
        }
        let index = state
            .sources
            .iter()
            .position(|entry| entry.is_some_and(|(ip, _)| ip == source))
            .or_else(|| state.sources.iter().position(Option::is_none))?;
        let entry = state.sources[index].get_or_insert((source, 0));
        if entry.1 == 128 {
            return None;
        }
        entry.1 += 1;
        state.total += 1;
        Some(HalfOpenHold {
            resources: Arc::clone(self),
            source,
        })
    }
}

impl Drop for HalfOpenHold {
    fn drop(&mut self) {
        let mut state = self.resources.half_open.lock();
        let entry = state
            .sources
            .iter_mut()
            .find(|entry| entry.is_some_and(|(ip, _)| ip == self.source))
            .expect("original half-open grant");
        let (_, count) = entry.as_mut().expect("retained half-open source");
        *count -= 1;
        if *count == 0 {
            *entry = None;
        }
        state.total -= 1;
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn capture_realm(
    mtu: u32,
    realms: usize,
    bulk_frames: usize,
    workers: usize,
    members: usize,
    budget: &Arc<MemoryBudget>,
) -> anyhow::Result<(PacketRealm, Vec<PacketOwner>)> {
    capture_realm_for_workers(
        mtu,
        realms,
        bulk_frames,
        workers,
        members,
        members == 1,
        TxCaps::NONE,
        budget,
    )
}

#[cfg(target_os = "linux")]
#[allow(
    clippy::too_many_arguments,
    reason = "fixed startup layout and actual egress capabilities"
)]
pub(crate) fn capture_realm_for_workers(
    mtu: u32,
    realms: usize,
    bulk_frames: usize,
    workers: usize,
    members: usize,
    local: bool,
    caps: TxCaps,
    budget: &Arc<MemoryBudget>,
) -> anyhow::Result<(PacketRealm, Vec<PacketOwner>)> {
    let (scopes, owners) = capture_partition(
        mtu,
        realms,
        bulk_frames,
        workers,
        usize::try_from(mtu.max(1280))?,
        caps,
        budget,
        members,
        local,
    )?;
    Ok((
        PacketRealm::from_owners(scopes, workers > 1 && members == 1)?,
        owners,
    ))
}

#[cfg(target_os = "linux")]
pub(crate) fn capture_tun_realm(
    mtu: u32,
    queues: usize,
    caps: TxCaps,
    budget: &Arc<MemoryBudget>,
) -> anyhow::Result<(PacketRealm, Vec<PacketOwner>)> {
    let (scopes, owners) = capture_partition(
        mtu,
        1,
        128.max(queues.saturating_mul(64)),
        queues,
        u16::MAX as usize,
        caps,
        budget,
        0,
        false,
    )?;
    Ok((PacketRealm::from_owners(scopes, false)?, owners))
}

#[cfg(packet_datapath)]
pub(super) fn flow_limits(bytes: usize, realms: usize) -> (usize, usize) {
    let bytes_per_slot = CAPTURE_MEMORY / 2 / 4096;
    let slots = (bytes / 2 / realms / bytes_per_slot).min((4096 / realms).min(1024));
    let waiters = (bytes.min(CAPTURE_MEMORY) / (CAPTURE_MEMORY / 256))
        .max(slots / 4)
        .min(256);
    (slots, waiters)
}

#[cfg(packet_datapath)]
#[allow(clippy::too_many_arguments)]
pub(super) fn capture_partition(
    mtu: u32,
    realms: usize,
    bulk_frames: usize,
    workers: usize,
    output_capacity: usize,
    caps: TxCaps,
    budget: &Arc<MemoryBudget>,
    members: usize,
    local: bool,
) -> anyhow::Result<(Vec<PacketScope>, Vec<PacketOwner>)> {
    #[cfg(not(target_os = "linux"))]
    anyhow::ensure!(members == 0 && !local, "physical capture requires Linux");
    let physical = members != 0;
    let max_workers = if physical {
        usize::from(honk_config::datapath::MAX_XDP_WORKERS)
    } else {
        honk_netstack::MAX_ACCOUNTED_SHARDS
    };
    anyhow::ensure!(
        !local || members == 1,
        "local packet owners require one physical member"
    );
    anyhow::ensure!(
        bulk_frames >= workers,
        "each capture owner requires bulk progress credit"
    );
    anyhow::ensure!(
        (1..=64).contains(&realms) && (1..=max_workers).contains(&workers),
        "invalid capture realm partition"
    );
    let scope = ScopeId::allocate().ok_or_else(|| invalid("scope identities exhausted"))?;
    let now = Instant::now();
    let (slots, waiters) = flow_limits(budget.limit(), realms);
    if slots < workers || waiters < workers {
        return Err(capacity().into());
    }
    let (control_frames, bulk_frames) = if physical && workers > 2 {
        (8 * workers, bulk_frames.min(64 * workers))
    } else {
        (CAPTURE_CONTROL_FRAMES, bulk_frames)
    };
    let shared_realm = workers > 1 || physical;
    let resources = if shared_realm {
        let stripes = workers.min(2);
        #[cfg(target_os = "linux")]
        let directory_slots = if local {
            // Only the pair prepays its wide directory; larger local groups grow it
            // with their windows. Dispatch claims need separate slots in either case.
            let windows = if workers == 2 { 2 } else { 1 };
            let claims = if workers > 1 {
                crate::xdp::worker::CELLS + workers
            } else {
                0
            };
            bulk_frames
                .checked_add(control_frames)
                .and_then(|n| n.checked_mul(windows))
                .and_then(|n| n.checked_add(slots))
                .and_then(|n| n.checked_add(claims))
                .and_then(|n| n.checked_next_multiple_of(stripes))
                .ok_or_else(capacity)?
        } else {
            0
        };
        #[cfg(target_os = "linux")]
        let shared_claims = if !local && members == 1 && workers > 1 {
            crate::xdp::worker::CELLS + workers
        } else {
            0
        };
        #[cfg(not(target_os = "linux"))]
        let (directory_slots, shared_claims) = (0, 0);
        Some(RealmResources::new(
            budget,
            now,
            directory_slots,
            stripes,
            shared_claims,
        )?)
    } else {
        None
    };
    let partition =
        |total: usize, worker: usize| total / workers + usize::from(worker < total % workers);
    let mut scopes = Vec::with_capacity(workers);
    let mut owners = Vec::with_capacity(workers);
    for worker in 0..workers {
        let mut cfg = Config::new(rand::random());
        cfg.mode = Mode::Transparent {
            exclude: Default::default(),
        };
        cfg.mtu = u16::try_from(mtu)?;
        cfg.max_flows = partition(slots, worker) as u32;
        cfg.memory_limit = partition(budget.limit() / 2 / realms, worker);
        let (owner_scope, owner) = PacketScope::new_partition(
            cfg,
            Arc::clone(budget),
            RuntimeLimits {
                max_slots: partition(slots, worker),
                control_frames: partition(control_frames, worker),
                bulk_frames: partition(bulk_frames, worker),
                max_waiters: partition(waiters, worker),
            },
            now,
            caps,
            output_capacity,
            scope,
            worker,
            workers,
            resources.clone(),
            physical,
            None,
        )?;
        scopes.push(owner_scope);
        owners.push(owner);
    }
    Ok((scopes, owners))
}

#[cfg(target_os = "linux")]
impl PacketRealm {
    /// Try the wider window while the physical capture fence is still closed.
    pub(crate) fn widen_startup_output(&self, base_bulk_frames: usize) -> bool {
        if !self.queue_affine() || base_bulk_frames != CAPTURE_WIDE_BULK_FRAMES {
            return false;
        }
        let [first, second] = self.owners() else {
            return false;
        };
        let reserve =
            |scope: &PacketScope| OutputWindowGrowth::reserve(scope, &*scope.0.protocol()?);
        let Some((a, b)) = reserve(first).and_then(|a| Some((a, reserve(second)?))) else {
            return false;
        };
        for (scope, window) in [(first, a), (second, b)] {
            let frames = window.layout.allocate(window.retained_frames);
            let mut inner = scope.0.protocol().expect("startup protocol");
            window.install(&mut inner, frames);
        }
        true
    }
}

#[cfg(target_os = "linux")]
impl PacketDriver {
    #[cfg(test)]
    pub(crate) fn local_output_window(&self) -> (usize, usize) {
        let credits = self.local.as_ref().unwrap().inner.ledger.drain_state();
        (credits.control_free, credits.bulk_free)
    }

    pub(crate) fn widen_local_group(drivers: &mut [&mut Self], base_bulk_frames: usize) -> bool {
        const MAX: usize = honk_config::datapath::MAX_XDP_WORKERS as usize;
        let workers = drivers.len();
        if base_bulk_frames != CAPTURE_WIDE_BULK_FRAMES || !(2..=MAX).contains(&workers) {
            return false;
        }
        let first = &drivers[0];
        let Some(resources) = first
            .local
            .as_ref()
            .and_then(|o| o.inner.custody.resources.clone())
        else {
            return false;
        };
        let Some(dir) = &resources.directory else {
            return false;
        };
        if !drivers.iter().enumerate().all(|(i, d)| {
            d.scope.scope() == first.scope.scope()
                && d.scope.0.workers == workers
                && d.scope.worker() == i
                && d.local
                    .as_ref()
                    .filter(|o| o.udp_ready_for_growth())
                    .and_then(|o| o.inner.custody.resources.as_ref())
                    .is_some_and(|r| Arc::ptr_eq(r, &resources))
        }) {
            return false;
        }
        let budget = Arc::clone(&first.scope.0.budget);
        // Keep every parked SourceWork table and shutdown fenced through group commit.
        let mut members = drivers.iter_mut().map(|d| {
            let scope = &d.scope;
            (scope, d.local.as_deref_mut().unwrap(), scope.0.inner.lock())
        });
        let mut locked: [_; MAX] = std::array::from_fn(|_| members.next());
        let mut growth = [const { None }; MAX];
        let mut slots = 0;
        for ((scope, owner, parked), entry) in locked.iter().flatten().zip(&mut growth) {
            if parked.closing || !parked.source_work.is_empty() {
                return false;
            }
            let Some(window) = OutputWindowGrowth::reserve(scope, &owner.inner) else {
                return false;
            };
            let layout = &window.layout;
            let Some(metadata) = owner.prepare_wide(
                scope,
                layout.aliases,
                layout.config.tx_capacity,
                layout.peer_capacity,
            ) else {
                return false;
            };
            slots += layout.aliases;
            *entry = Some((window, metadata));
        }
        let install = || {
            for ((scope, owner, parked), (window, metadata)) in locked
                .iter_mut()
                .flatten()
                .zip(growth.into_iter().flatten())
            {
                let frames = window.layout.allocate(window.retained_frames);
                std::mem::swap(
                    &mut owner.inner.custody.source_work,
                    &mut parked.source_work,
                );
                window.install(&mut owner.inner, frames);
                std::mem::swap(
                    &mut owner.inner.custody.source_work,
                    &mut parked.source_work,
                );
                metadata.install(owner, scope);
            }
        };
        if workers > 2 {
            let wide_slots = (slots + crate::xdp::worker::CELLS + workers).next_multiple_of(2);
            dir.prepare_wide(&budget, wide_slots, install)
        } else {
            install();
            true
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
impl PacketRealm {
    pub(super) fn local_directory_cost(&self) -> (usize, usize) {
        let dir = self
            .0
            .affinity
            .as_ref()
            .unwrap()
            .directory
            .as_ref()
            .unwrap();
        (dir.capacity(), OwnershipDir::bytes(1).unwrap())
    }
}

#[cfg(target_os = "linux")]
struct OutputWindowGrowth {
    layout: ScopeFrameLayout,
    retained_frames: usize,
    ledger: FrameLedger<Option<FlowId>>,
    growth: MemoryReservation,
    overlap: MemoryReservation,
}

#[cfg(target_os = "linux")]
impl OutputWindowGrowth {
    fn reserve(scope: &PacketScope, inner: &Inner) -> Option<Self> {
        let ledger = inner.ledger.drain_state();
        let workers = scope.0.workers;
        let (control, bulk) = if workers > 2 {
            (8, 64)
        } else {
            (CAPTURE_CONTROL_FRAMES / 2, CAPTURE_WIDE_BULK_FRAMES / 2)
        };
        if inner
            .custody
            .capture_admission
            .as_ref()
            .is_none_or(|gate| gate.load(Ordering::Acquire))
            || inner.custody.closing
            || !inner.stack.as_ref().is_some_and(Stack::is_quiescent)
            || inner.queued != 0
            || inner.slots.iter().any(Option::is_some)
            || inner.peer_end != 0
            || !inner.custody.source_work.is_empty()
            || ledger.control_free != control
            || ledger.bulk_free != bulk
            || !ledger.is_drained()
        {
            return None;
        }
        let limits = RuntimeLimits {
            max_slots: inner.half_open.len(),
            control_frames: CAPTURE_CONTROL_FRAMES,
            bulk_frames: CAPTURE_WIDE_BULK_FRAMES,
            max_waiters: inner.waiters.len(),
        };
        let frame_size = inner.frame_size;
        let retained_frames = inner.frames.len();
        let original_bytes = inner._storage.bytes();
        let layout =
            ScopeFrameLayout::new(limits, frame_size, scope.worker(), workers, true).ok()?;
        let old_frame_bytes = retained_frames * frame_size;
        let old_metadata_bytes = original_bytes - old_frame_bytes;
        let growth_bytes = layout.storage_bytes + layout.metadata_bytes - original_bytes;
        let budget = &scope.0.budget;
        // The original CPU byte boxes move to the replacement. At the allocation peak
        // both ledgers and the old and new arrays coexist.
        let growth = scope.reserve_memory(growth_bytes)?;
        let overlap = scope.reserve_memory(old_metadata_bytes)?;
        let ledger = FrameLedger::new(layout.config, budget)
            .or_else(|error| {
                if error == honk_datapath::buffer::LedgerError::BudgetExhausted
                    && let Some(local) = scope.0.local.get()
                {
                    local.pool.drain();
                    return FrameLedger::new(layout.config, budget);
                }
                Err(error)
            })
            .ok()?;
        Some(Self {
            layout,
            retained_frames,
            ledger,
            growth,
            overlap,
        })
    }

    fn install(self, inner: &mut Inner, frames: ScopeFrames) {
        let mut ledger = self.ledger;
        // Shutdown may finish the shared scope before the coordinator opens capture.
        if inner.custody.finished {
            ledger.close();
        }
        let old_frames = frames.exchange(inner);
        let old_ledger = std::mem::replace(&mut inner.ledger, ledger);
        inner._storage.absorb(self.growth);
        drop((old_frames, old_ledger, self.overlap));
    }
}
