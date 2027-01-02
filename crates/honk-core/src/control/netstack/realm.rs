use super::*;
use honk_netstack::{DEFAULT_HALF_OPEN_MAX, DEFAULT_HALF_OPEN_PER_SOURCE, MAX_UDP_PENDING_BYTES};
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
    #[cfg(any(target_os = "linux", test))]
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
    #[cfg(any(target_os = "linux", test))]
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
    #[cfg(target_os = "linux")]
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
        _single_member: bool,
    ) -> io::Result<Arc<Self>> {
        let limits = honk_netstack::IcmpLimits::default();
        let bytes = honk_netstack::IcmpState::overhead_bound(limits)
            .and_then(|n| {
                n.checked_add(
                    size_of::<Self>() + size_of::<MemoryBudget>() + 4 * size_of::<usize>(),
                )
            })
            .and_then(|n| {
                n.checked_add(DEFAULT_HALF_OPEN_MAX * size_of::<Option<(IpAddr, usize)>>())
            })
            .and_then(|n| n.checked_add(OwnershipDir::bytes(directory_slots)?))
            .ok_or_else(capacity)?;
        let memory = budget.reserve(bytes).ok_or_else(capacity)?;
        Ok(Arc::new(Self {
            half_open: Mutex::new(HalfOpen {
                total: 0,
                sources: vec![None; DEFAULT_HALF_OPEN_MAX].into_boxed_slice(),
            }),
            directory: (directory_slots != 0).then(|| OwnershipDir::new(directory_slots, stripes)),
            icmp: Mutex::new((honk_netstack::IcmpState::new(limits), now)),
            udp_pending: MemoryBudget::new(MAX_UDP_PENDING_BYTES),
            local_eligible,
            #[cfg(target_os = "linux")]
            single_member: _single_member,
            _memory: memory,
        }))
    }

    pub(super) fn reserve(self: &Arc<Self>, source: IpAddr) -> Option<HalfOpenHold> {
        let source = source.to_canonical();
        let mut state = self.half_open.lock();
        if state.total == DEFAULT_HALF_OPEN_MAX {
            return None;
        }
        let index = state
            .sources
            .iter()
            .position(|entry| entry.is_some_and(|(ip, _)| ip == source))
            .or_else(|| state.sources.iter().position(Option::is_none))?;
        let entry = state.sources[index].get_or_insert((source, 0));
        if entry.1 == DEFAULT_HALF_OPEN_PER_SOURCE {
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
    // Keep the stack half available. At 64 MiB × 8 queues the native thread
    // stacks displace eight jumbo TX buffers per queue, not any TCP slots.
    let stacks = queues.saturating_mul(crate::tun::worker::TUN_WORKER_STACK);
    let bulk = (budget.limit() / 2).saturating_sub(stacks) / usize::from(u16::MAX);
    let (scopes, owners) = capture_partition(
        mtu,
        1,
        128.max(queues.saturating_mul(64).min(bulk)),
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
#[test]
fn tun_and_xdp_gro_window_caps() {
    use super::tests::{decode_packet, segment_with_options as seg};
    use honk_netstack::{Csum, GsoKind, GsoRx, wire::tcp};
    const GSO: RxMeta = RxMeta {
        csum: Csum::Valid,
        gso: Some(GsoRx {
            kind: GsoKind::Tcp,
            size: 1460,
        }),
    };
    let gro_win = |scope: &PacketScope, readers: u16| {
        let mut inner = scope.0.protocol().unwrap();
        let st = inner.stack.as_mut().unwrap();
        st.set_accepting(true);
        let (mut now, data, mut win, mut buf) = (Instant::now(), vec![0; 60 << 10], 0, [0; 1500]);
        for i in 0..readers {
            let c = SocketAddr::from(([192, 0, 2, 1], 40000 + i));
            let opt = tcp::Options {
                wscale: Some(7),
                ..Default::default()
            };
            let mut ok = |_| true;
            let ro = ReceiveOptions::new(now, RxMeta::VERIFY).with_realm(now, &mut ok);
            let syn = seg(c, 0, 0, tcp::SYN, &[], opt);
            assert_eq!(st.receive_reported(&syn, ro, |_, _| true).0, Rx::Consumed);
            let id = st.poll_accept().unwrap().id;
            st.tcp_accept(id, AcceptOpts::default()).unwrap();
            let n = st.poll_transmit(now, &mut buf).unwrap();
            let sa = decode_packet(&buf[..n]).0;
            let (ack, mut seq) = (sa.seq.wrapping_add(1), 1);
            for turn in 0..=if i + 1 == readers { 72 } else { 0 } {
                if turn == 72 {
                    now += std::time::Duration::from_millis(110);
                }
                let p = seg(c, seq, ack, tcp::ACK, &data, Default::default());
                st.receive_reported(&p, ReceiveOptions::new(now, GSO), |_, _| true);
                st.tcp_consume_rx(id, data.len()).unwrap();
                seq += data.len() as u32;
                let n = st.poll_transmit(now, &mut buf).unwrap();
                let r = decode_packet(&buf[..n]).0;
                assert_eq!(r.ack, seq);
                win = u32::from(r.window) << sa.options.wscale.unwrap();
            }
        }
        win
    };
    let (b, cc) = (MemoryBudget::new(3 << 30), CongestionControl::Cubic);
    for q in [1, 2] {
        let (r, _o) = capture_tun_realm(1500, q, TxCaps::ALL, cc, &b).unwrap();
        assert!(r.owners().iter().all(|s| gro_win(s, 1) == 6 << 20));
    }
    assert_eq!(
        auxiliary::config(1500, cc, &b).unwrap().tcp_gro_flight_cap,
        Some(6 << 20)
    );
    let (aux, _ao) = auxiliary_scope(1500, cc, &b).unwrap();
    let (xdp, _xo) = capture_realm(1500, 1, 16, 1, 1, &b).unwrap();
    assert_eq!(
        (gro_win(&aux, 2), gro_win(&xdp.owners()[0], 1)),
        (3 << 20, 8 << 20)
    );
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::control::packet_endpoint::PacketEndpoints;
    use crate::control::tests::support::{
        UdpDecisionLog,
        tun::{nonblocking_pair, run_backend_child, test_tun_config},
    };
    use crate::tun::worker::{TUN_WORKER_STACK, TunWorkers};
    use std::time::Duration;

    #[tokio::test]
    async fn tun_mq_eight_queues_admits_on_64mib_capture_budget() {
        const TEST: &str =
            "control::netstack::realm::tests::tun_mq_eight_queues_admits_on_64mib_capture_budget";
        const CHILD: &str = "HONK_TEST_TUN_QUEUE_BUDGET";
        const BACKEND: &str = "HONK_UDP_IO_BACKEND";
        if std::env::var_os(CHILD).is_none() {
            for backend in [None, Some("auto"), Some("epoll"), Some("io_uring")] {
                let output = run_backend_child(TEST, CHILD, "1", backend.map(AsRef::as_ref));
                assert!(
                    output.contains("8 queues refunded"),
                    "{backend:?}: {output}"
                );
            }
            return;
        }
        assert_eq!(TUN_WORKER_STACK, 512 << 10);
        let backend = std::env::var(BACKEND).ok();
        let warnings = UdpDecisionLog::default();
        tracing::subscriber::set_global_default(warnings.warnings()).unwrap();
        let explicit = backend.as_deref() == Some("io_uring");
        for mib in [48, 63, 64, 128] {
            let queues = match (mib, explicit) {
                (48, true) => 2..=4,
                (_, true) => 2..=8,
                (64, false) if backend.is_none() => 1..=8,
                (64 | 128, false) => 8..=8,
                _ => continue,
            };
            for q in queues {
                let expected = match (explicit, mib, q) {
                    (false, _, _) | (true, 63 | 64, 7 | 8) => None,
                    (true, 48, _) => Some(8),
                    (true, _, 2) => Some(32),
                    (true, _, 3 | 4) => Some(16),
                    _ => Some(8),
                };
                let start = warnings.text().len();
                tokio::time::timeout(
                    Duration::from_secs(10),
                    check(mib, q, backend.as_deref(), expected),
                )
                .await
                .expect("queue startup/teardown stalled");
                let text = warnings.text();
                let log = &text[start..];
                let denied = explicit && expected.is_none();
                assert_eq!(
                    log.matches("exceeds capture memory budget").count(),
                    usize::from(denied),
                    "{log}"
                );
                assert!(
                    !log.contains("unsupported")
                        && !log.contains("UDP I/O backend request unavailable"),
                    "{log}"
                );
                if denied {
                    println!("{log}");
                }
            }
        }
        println!("8 queues refunded");
    }

    async fn check(mib: usize, queues: usize, backend: Option<&str>, buffers: Option<usize>) {
        let limit = mib << 20;
        let budget = MemoryBudget::new(limit);
        let plane = crate::control::tests::support::control_plane(test_tun_config());
        let capacity = plane.packet_udp_capacity(limit, limit);
        let admission = Arc::new(AtomicBool::new(false));
        let (devices, peers): (Vec<_>, Vec<_>) = (0..queues).map(|_| nonblocking_pair()).unzip();
        let mut workers = TunWorkers::new(devices, admission.clone(), &budget).unwrap();
        let (realm, owners) =
            capture_tun_realm(1500, queues, TxCaps::ALL, CongestionControl::Cubic, &budget)
                .unwrap();
        realm.install_admission_fence(admission.clone()).unwrap();
        let mut slots = 0;
        let mut floors = 0;
        for scope in realm.owners() {
            let n = scope.0.device.configured_slots;
            slots += n;
            let mut inner = scope.0.protocol().unwrap();
            floors += n * inner.stack.as_ref().unwrap().passive_floor_bytes();
            if mib == 64 && queues == 8 {
                let mut grants = Vec::new();
                while let Ok(lease) = inner.ledger.reserve_tx(TxClass::Bulk) {
                    grants.push(lease);
                }
                assert_eq!(grants.len(), 56);
                for lease in grants {
                    inner.ledger.cancel_tx(lease).unwrap();
                }
            }
        }
        assert_eq!(
            slots,
            match mib {
                48 => 512,
                63 => 672,
                64 => 682,
                _ => 1024,
            }
        );
        let (ep, mut owner, drivers) = PacketEndpoints::start_driven(
            plane,
            vec![(realm.clone(), owners)],
            capacity,
            None,
            realm.scope(),
        )
        .await
        .unwrap();
        // Leave enough shared UDP credit for eight slabs per queue, but not sixteen.
        let _held = (mib == 48).then(|| {
            let cap = drivers[0].udp_live_cap.as_ref().unwrap();
            let kib = match queues {
                2 => 1792,
                3 => 1408,
                4 => 1280,
                _ => unreachable!(),
            };
            cap.reserve(cap.limit() - cap.used() - queues * (kib << 10))
                .unwrap()
        });
        workers.start(drivers, &ep, true).await.unwrap();
        poll_fn(|cx| owner.poll_ready(cx)).await.unwrap();
        let uring = buffers.is_some();
        for scope in realm.owners() {
            assert_eq!(
                scope.tun_reply_cache_cap(),
                (limit / 32 / queues).min(2 << 20)
            );
            assert_eq!(
                scope.bound_native_udp_buffers(),
                Some(buffers.ok_or(None)),
                "{mib} MiB queue {}",
                scope.worker()
            );
        }
        let reserve = budget
            .reserve(floors)
            .expect("all TCP floors still available after setup");
        println!(
            "backend={backend:?} {mib} MiB capacity={capacity} slots={slots} floor={floors} remaining={} {queues}/{queues} {}",
            limit - budget.used(),
            buffers.map_or_else(|| "epoll".into(), |b| format!("io_uring B={b}"))
        );
        drop(reserve);
        admission.store(true, Ordering::Release);
        ep.capture_ready().unwrap();
        let stats = crate::stats::StatsManager::new();
        workers.activate(&stats).unwrap();
        let sample = serde_json::json!(stats.tun_json());
        let rows = sample["queues"].as_array().unwrap();
        assert_eq!(rows.len(), queues);
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(row["queue_id"], i);
            assert_eq!(
                row["udp_io_backend"],
                if uring { "io_uring" } else { "epoll" }
            );
            assert!(row["direct_udp"].is_object() && row["epoll"].is_object());
        }
        workers.drain();
        ep.close();
        owner.run().await.unwrap();
        workers.join().await.unwrap();
        assert!(stats.tun_json().is_none());
        drop((ep, realm, peers));
        assert_eq!(budget.used(), 0);
    }
}
