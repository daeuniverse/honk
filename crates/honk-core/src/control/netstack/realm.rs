use super::*;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash, Hasher};

mod ownership;
#[cfg(target_os = "linux")]
mod window;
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

    /// Use only before any shard starts, after its output devices finish negotiation.
    #[cfg(target_os = "linux")]
    pub(crate) fn set_tx_caps_before_start(&mut self, caps: TxCaps) {
        for scope in self.owners() {
            let mut inner = scope.0.protocol().expect("startup protocol");
            debug_assert!(inner.custody.rights == Rights::Task);
            inner.cpu_tx_caps = caps;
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

    #[cfg(target_os = "linux")]
    pub(crate) fn local_eligible(&self) -> bool {
        self.0.affinity.as_ref().is_some_and(|r| r.local_eligible)
    }

    #[cfg(target_os = "linux")]
    fn single_member(&self) -> bool {
        self.0.affinity.as_ref().is_some_and(|r| r.single_member)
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
        let resources = RealmResources::new(&budget, now, 128, 1, true, true).unwrap();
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
            true,
            None,
        )
        .unwrap();
        let mut driver = owner.hand_off();
        driver.make_local(1).unwrap();
        let peer = crate::xdp::worker::PeerAuthority::test_open(&budget)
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
    pub(super) local_eligible: bool,
    single_member: bool,
    _memory: MemoryReservation,
}

struct HalfOpen {
    total: usize,
    sources: Box<[Option<(IpAddr, usize)>]>,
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
        local_eligible: bool,
        single_member: bool,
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
            .ok_or_else(capacity)?;
        let memory = budget.reserve(bytes).ok_or_else(capacity)?;
        Ok(Arc::new(Self {
            half_open: Mutex::new(HalfOpen {
                total: 0,
                sources: (0..1024).map(|_| None).collect(),
            }),
            directory: (directory_slots != 0).then(|| OwnershipDir::new(directory_slots, stripes)),
            icmp: Mutex::new((honk_netstack::IcmpState::new(limits), now)),
            udp_pending: MemoryBudget::new(512 * 1024),
            local_eligible,
            single_member,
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
        crate::xdp::InterfaceRole::Lan,
        TxCaps::NONE,
        CongestionControl::Cubic,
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
    role: crate::xdp::InterfaceRole,
    caps: TxCaps,
    cc: CongestionControl,
    budget: &Arc<MemoryBudget>,
) -> anyhow::Result<(PacketRealm, Vec<PacketOwner>)> {
    let (scopes, owners) = capture_partition(
        mtu,
        realms,
        bulk_frames,
        workers,
        usize::try_from(mtu.max(1280))?,
        caps,
        cc,
        budget,
        members,
        local,
        role.project_dns(),
    )?;
    Ok((
        PacketRealm::from_owners(scopes, workers > 1 && members != 0)?,
        owners,
    ))
}

#[cfg(target_os = "linux")]
pub(crate) fn capture_tun_realm(
    mtu: u32,
    queues: usize,
    caps: TxCaps,
    cc: CongestionControl,
    budget: &Arc<MemoryBudget>,
) -> anyhow::Result<(PacketRealm, Vec<PacketOwner>)> {
    let (scopes, owners) = capture_partition(
        mtu,
        1,
        128.max(queues.saturating_mul(64)),
        queues,
        u16::MAX as usize,
        caps,
        cc,
        budget,
        0,
        false,
        true,
    )?;
    Ok((PacketRealm::from_owners(scopes, false)?, owners))
}

#[cfg(packet_datapath)]
pub(super) fn flow_limits(bytes: usize, realms: usize) -> (usize, usize) {
    // Preserve the original small-device density. Beyond it, grow the prepaid
    // tables more slowly, up to 4096 slots per realm and 16384 across realms.
    let base = bytes.min(CAPTURE_MEMORY) / (CAPTURE_MEMORY / 4096);
    let extra = bytes.saturating_sub(CAPTURE_MEMORY) / (256 << 10);
    let total = (base + extra).min(16_384);
    let slots = (total / realms).min((total / 4).max(1024));
    let waiters = (total / 16).max(slots / 4);
    (slots, waiters)
}

// Linux /dev/net/tun has a 500-slot FIFO (TUN_READQ_SIZE) per queue. At 16 KiB
// per aggregate, 6 MiB leaves 116 slots for tails and small packets. Each queue
// has its own Stack, including single-queue HostFacts and multi-queue TUN.
#[cfg(packet_datapath)]
pub(super) const TUN_GRO_FLIGHT_CAP: usize = 384 * (16 << 10);

// Bound a single TUN flow by both the shared capture allowance and its
// worker partition. Keep four full duplex flows below half a worker even
// when all four hash to the same queue. These are ceilings, not grants.
#[cfg(packet_datapath)]
fn size_tun_tcp(cfg: &mut Config, capture: usize) {
    cfg.tcp_gro_flight_cap = Some(TUN_GRO_FLIGHT_CAP);
    // Allow the two-chunk floor, descriptor slots and an initial 64 KiB
    // receive window per slot, with some shared room left over.
    if capture >= CAPTURE_MEMORY && cfg.max_flows as usize <= cfg.memory_limit / (96 << 10) {
        cfg.tcp_chunk = Some(16 << 10);
    }
    let chunk = cfg.chunk();
    let receive = (capture / 128).min(cfg.memory_limit / 16);
    let aligned = |bytes: usize| (bytes / chunk).max(1) * chunk;
    cfg.tcp_rcv_buf_max = cfg.tcp_rcv_buf_max.min(aligned(receive));
    cfg.tcp_snd_buf_max = cfg.tcp_snd_buf_max.min(aligned(receive * 3 / 4));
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
    cc: CongestionControl,
    budget: &Arc<MemoryBudget>,
    members: usize,
    local: bool,
    project_dns: bool,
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
        let directory_slots = if local || (physical && workers > 1) {
            let windows = if workers == 2 && (local || members == 1) {
                2
            } else {
                1
            };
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
        #[cfg(not(target_os = "linux"))]
        let directory_slots = 0;
        Some(RealmResources::new(
            budget,
            now,
            directory_slots,
            stripes,
            local && members == 1,
            members == 1,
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
        cfg.congestion_control = cc;
        cfg.mode = Mode::Transparent {
            exclude: Default::default(),
        };
        cfg.mtu = u16::try_from(mtu)?;
        cfg.max_flows = partition(slots, worker) as u32;
        cfg.memory_limit = partition(budget.limit() / 2 / realms, worker);
        if !physical && caps.tso4 && caps.tso6 {
            size_tun_tcp(&mut cfg, budget.limit());
        }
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
            project_dns,
            None,
        )?;
        scopes.push(owner_scope);
        owners.push(owner);
    }
    Ok((scopes, owners))
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn tun_tcp_ceilings_follow_capture_and_worker_budget() {
    for queues in [1, 4] {
        for (mib, rcv_kib) in [
            (64u64, 512),
            (128, 1024),
            (256, 2048),
            (512, 4096),
            (2048, 8192),
            (4096, 8192),
        ] {
            let capture = mib * (1u64 << 20);
            let Ok(capture) = usize::try_from(capture) else {
                continue;
            };
            let mut cfg = Config::new(rand::random());
            cfg.mode = Mode::Transparent {
                exclude: Default::default(),
            };
            cfg.memory_limit = capture / 2 / queues;
            size_tun_tcp(&mut cfg, capture);
            assert_eq!(cfg.tcp_gro_flight_cap, Some(6 << 20));
            let (rx, tx) = (cfg.tcp_rcv_buf_max, cfg.tcp_snd_buf_max);
            assert_eq!(
                (rx, tx),
                (rcv_kib << 10, rcv_kib * 768),
                "per-flow TUN ceilings for {mib} MiB and {queues} queues"
            );
            assert!(
                rx >= cfg.chunk() && tx >= cfg.chunk() && 4 * (rx + tx) <= cfg.memory_limit / 2
            );
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn tun_chunk_promotion_preserves_shard_admission() {
    for mib in [64, 128, 256, 384, 1024] {
        for queues in 1..=8 {
            let bytes = mib << 20;
            let budget = MemoryBudget::new(bytes);
            let (realm, owners) =
                capture_tun_realm(1500, queues, TxCaps::ALL, CongestionControl::Cubic, &budget)
                    .unwrap();
            let (slots, _) = flow_limits(bytes, 1);
            let mut floors = 0;
            for (i, scope) in realm.owners().iter().enumerate() {
                let inner = scope.0.protocol().unwrap();
                let stack = inner.stack.as_ref().unwrap();
                let floor = stack.passive_floor_bytes();
                let promoted = bytes >= CAPTURE_MEMORY;
                assert_eq!(floor >= 32 << 10, promoted, "{mib} MiB, {queues} queues");
                let n = slots / queues + usize::from(i < slots % queues);
                assert!(n * floor <= bytes / 2 / queues);
                assert!(stack.overhead_reserved() >= 1 << 20);
                floors += n * floor;
            }
            assert!(
                budget.reserve(floors).is_some(),
                "{mib} MiB, {queues} queues"
            );
            drop((realm, owners));
            assert_eq!(budget.used(), 0);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
fn gro_window(scope: &PacketScope, readers: u16) -> u32 {
    use super::tests::segment_with_options;
    use honk_netstack::wire::{self, tcp};
    use honk_netstack::{Csum, GsoKind, GsoRx};
    use std::time::Duration;

    let mut inner = scope.0.protocol().unwrap();
    let stack = inner.stack.as_mut().unwrap();
    stack.set_accepting(true);
    let mut now = Instant::now();
    let meta = RxMeta {
        csum: Csum::Valid,
        gso: Some(GsoRx {
            kind: GsoKind::Tcp,
            size: 1460,
        }),
    };
    let pull = |stack: &mut Stack, at| {
        let mut buf = [0; 1500];
        let n = stack.poll_transmit(at, &mut buf).unwrap();
        let ip = wire::parse_ip(&buf[..n]).unwrap();
        tcp::parse(&buf[ip.payload]).unwrap().0
    };
    let data = vec![0; 60 << 10];
    let mut window = 0;
    for i in 0..readers {
        let client = SocketAddr::from(([192, 0, 2, 1], 40000 + i));
        let opts = tcp::Options {
            wscale: Some(7),
            ..Default::default()
        };
        let syn = segment_with_options(client, 0, 0, tcp::SYN, &[], opts);
        let (rx, _) = stack.receive_reported(
            &syn,
            ReceiveOptions::new(now, RxMeta::VERIFY).with_realm(now, &mut |_| true),
            |_, _| true,
        );
        assert_eq!(rx, Rx::Consumed);
        let id = stack.poll_accept().unwrap().id;
        stack.tcp_accept(id, AcceptOpts::default()).unwrap();
        let synack = pull(stack, now);
        let ack = synack.seq.wrapping_add(1);
        let mut seq = 1;
        // Keep earlier readers active, then read over 4 MiB on the last one
        // before advancing past the initial receive RTT to trigger autotuning.
        let last_turn = if i + 1 == readers { 72 } else { 0 };
        for turn in 0..=last_turn {
            if turn == 72 {
                now += Duration::from_millis(110);
            }
            let packet =
                segment_with_options(client, seq, ack, tcp::ACK, &data, Default::default());
            stack.receive_reported(&packet, ReceiveOptions::new(now, meta), |_, _| true);
            stack.tcp_consume_rx(id, data.len()).unwrap();
            seq += data.len() as u32;
            let reply = pull(stack, now);
            assert_eq!(reply.ack, seq);
            window = u32::from(reply.window) << synack.options.wscale.unwrap();
        }
    }
    window
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn tun_queues_limit_gro_window_growth() {
    let budget = MemoryBudget::new(1 << 30);
    for queues in [1, 2] {
        let (realm, _owners) =
            capture_tun_realm(1500, queues, TxCaps::ALL, CongestionControl::Cubic, &budget)
                .unwrap();
        for scope in realm.owners() {
            assert_eq!(gro_window(scope, 1), 6 << 20, "{queues} TUN queues");
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn only_private_tun_shares_gro_credit_on_xdp() {
    let budget = MemoryBudget::new(3 << 30);
    let cfg = auxiliary::config(1500, CongestionControl::Cubic, &budget).unwrap();
    assert_eq!(cfg.tcp_gro_flight_cap, Some(6 << 20));
    // The private pool cannot fund a full 6 MiB after floors. Two active
    // readers make the 3 MiB fair share observable below the memory limit.
    let (scope, _owner) = auxiliary_scope(1500, CongestionControl::Cubic, &budget).unwrap();
    assert_eq!(gro_window(&scope, 2), 3 << 20, "private TUN share");
    let (realm, _owners) = capture_realm(1500, 1, 16, 1, 1, &budget).unwrap();
    assert_eq!(gro_window(&realm.owners()[0], 1), 8 << 20, "physical XDP");
}
