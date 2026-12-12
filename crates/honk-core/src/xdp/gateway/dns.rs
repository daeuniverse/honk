use crate::control::netstack::AuxiliaryWork;
use crate::dns::projection::GatewayDnsFill;
use honk_ebpf_common::DomainRouting;
use honk_ebpf_common::xdp_gateway::{
    GATEWAY_DNS_EPOCH_SHARDS, GatewayDnsKey, GatewayDnsValue, LocalAddressKey,
    gateway_dns_epoch_shard,
};
use honk_netstack::{MemoryBudget, MemoryReservation};
use honk_xsk::GatewayDnsMaps;
use parking_lot::Mutex;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant as StdInstant};
use tokio::time::Instant;

const RENEW_COOLDOWN: Duration = Duration::from_millis(500);
const SATURATION_COOLDOWN: Duration = Duration::from_secs(1);
const RECLAIM_INTERVAL: Duration = Duration::from_millis(250);
const SATURATION_ROTATION_COOLDOWN: Duration = Duration::from_secs(5);
const SHARDS: usize = GATEWAY_DNS_EPOCH_SHARDS as usize;
#[cfg(not(test))]
type BankMaps = GatewayDnsMaps;
#[cfg(test)]
mod test_store;
#[cfg(test)]
use test_store::BankMaps;
static LAST_BANK_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub(crate) struct GatewayDnsCounters {
    pub(crate) bank_id: u64,
    pub(crate) inserted: u64,
    pub(crate) memory_bytes: usize,
    pub(crate) reclaim_errors: u64,
    pub(crate) reclaimed: u64,
    pub(crate) renewals: u64,
    pub(crate) revocations: u64,
    pub(crate) saturated: u64,
    pub(crate) saturation_rotations: u64,
    pub(crate) scanned: u64,
    pub(crate) skipped: u64,
}

#[derive(Default)]
struct Epoch {
    current: u64,
    last_renewed: Option<Instant>,
    structure: Arc<AtomicU64>,
}

impl Epoch {
    fn accepts(&self, epoch: u64) -> bool {
        epoch != 0 && self.current == epoch
    }

    fn can_renew(&self, epoch: u64, now: Instant) -> bool {
        self.accepts(epoch)
            && self
                .last_renewed
                .is_none_or(|last| now.saturating_duration_since(last) >= RENEW_COOLDOWN)
    }

    fn publish(&mut self, next: u64, watermark: &AtomicU64, set_epoch: impl FnOnce(u64)) {
        // Withdraw kernel authority before any collector can recycle the old hash element.
        set_epoch(next);
        if next != 0 {
            watermark.store(next, Ordering::Release);
        }
        self.structure.fetch_add(1, Ordering::Release);
        self.current = next;
    }

    fn rotate(&mut self, watermark: &AtomicU64, set_epoch: impl FnOnce(u64)) -> Option<u64> {
        let next = watermark.load(Ordering::Relaxed).checked_add(1);
        self.publish(next.unwrap_or(0), watermark, set_epoch);
        next
    }
}

#[derive(Default)]
struct Sweep {
    requested: bool,
    continuing: bool,
    in_flight: bool,
    last: Option<Instant>,
}

impl Sweep {
    fn due(&self, now: Instant) -> bool {
        (self.requested || self.continuing)
            && !self.in_flight
            && self
                .last
                .is_none_or(|last| now.saturating_duration_since(last) >= RECLAIM_INTERVAL)
    }

    fn begin(&mut self, now: Instant) -> bool {
        if !self.due(now) {
            return false;
        }
        // A withdrawal behind the cursor needs a whole subsequent pass, even if this
        // batch reaches the end. Consume that request only when starting from the head.
        if !self.continuing {
            self.requested = false;
        }
        self.last = Some(now);
        self.in_flight = true;
        true
    }
}

type PendingFill = (GatewayDnsFill, Option<AuxiliaryWork>);

struct PendingFillRing<const N: usize> {
    rows: [Option<PendingFill>; N],
    head: usize,
    len: usize,
}

impl<const N: usize> Default for PendingFillRing<N> {
    fn default() -> Self {
        Self {
            rows: [const { None }; N],
            head: 0,
            len: 0,
        }
    }
}

impl<const N: usize> PendingFillRing<N> {
    fn push(&mut self, row: PendingFill) -> bool {
        if self.len == N {
            return false;
        }
        self.rows[(self.head + self.len) % N] = Some(row);
        self.len += 1;
        true
    }

    fn take(&mut self) -> Option<PendingFill> {
        if self.len == 0 {
            return None;
        }
        let row = self.rows[self.head].take();
        self.head = (self.head + 1) % N;
        self.len -= 1;
        row
    }

    fn discard_shard(&mut self, shard: u32) {
        for _ in 0..self.len {
            let row = self.take().unwrap();
            if row.0.shard != shard {
                self.push(row);
            }
        }
    }
}

struct BankState {
    epochs: [Epoch; SHARDS],
    pending: PendingFillRing<32>,
    last_saturation_rotation: Option<Instant>,
    sweep: Sweep,
    saturated_until: Option<Instant>,
    counters: GatewayDnsCounters,
}

impl BankState {
    fn saturated(&mut self, now: Instant) -> bool {
        if self.saturated_until.is_some_and(|until| until <= now) {
            self.saturated_until = None;
        }
        self.saturated_until.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InsertOutcome {
    Inserted,
    Present,
    NeedsRenew,
    SkippedOrSaturated,
}

pub(crate) struct GatewayDnsBank {
    maps: BankMaps,
    fingerprint: [u8; 32],
    watermarks: [AtomicU64; SHARDS],
    state: Mutex<BankState>,
    _memory: MemoryReservation,
}

impl GatewayDnsBank {
    pub(crate) fn new(
        budget: &Arc<MemoryBudget>,
        fingerprint: [u8; 32],
        structure: Arc<AtomicU64>,
    ) -> io::Result<Arc<Self>> {
        let maps = GatewayDnsMaps::new()?;
        let kernel_bytes = maps
            .object_fds()
            .into_iter()
            .try_fold(0usize, |total, fd| {
                total
                    .checked_add(honk_xsk::kernel_memory_bytes(fd)?)
                    .ok_or_else(|| io::Error::other("gateway DNS memory size overflow"))
            })?;
        #[cfg(test)]
        let maps = BankMaps::Kernel(maps);
        Self::allocate(budget, fingerprint, structure, maps, kernel_bytes)
    }

    fn allocate(
        budget: &Arc<MemoryBudget>,
        fingerprint: [u8; 32],
        structure: Arc<AtomicU64>,
        maps: BankMaps,
        kernel_bytes: usize,
    ) -> io::Result<Arc<Self>> {
        let user_bytes = size_of::<Self>() + 2 * size_of::<usize>();
        let memory_bytes = user_bytes
            .checked_add(kernel_bytes)
            .ok_or_else(|| io::Error::other("gateway DNS memory size overflow"))?;
        let memory = budget.reserve(memory_bytes).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::OutOfMemory,
                "gateway DNS memory budget exhausted",
            )
        })?;
        let bank_id = LAST_BANK_ID
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |last| {
                last.checked_add(1)
            })
            .map_err(|_| io::Error::other("gateway DNS bank identity exhausted"))?
            + 1;
        Ok(Arc::new(Self {
            maps,
            fingerprint,
            watermarks: [const { AtomicU64::new(0) }; SHARDS],
            state: Mutex::new(BankState {
                epochs: std::array::from_fn(|_| Epoch {
                    structure: Arc::clone(&structure),
                    current: 0,
                    last_renewed: None,
                }),
                pending: PendingFillRing::default(),
                last_saturation_rotation: None,
                sweep: Sweep::default(),
                saturated_until: None,
                counters: GatewayDnsCounters {
                    bank_id,
                    memory_bytes,
                    ..Default::default()
                },
            }),
            _memory: memory,
        }))
    }

    pub(crate) fn maps(&self) -> &GatewayDnsMaps {
        #[cfg(test)]
        {
            self.maps.kernel()
        }
        #[cfg(not(test))]
        {
            &self.maps
        }
    }

    fn now(&self) -> Instant {
        #[cfg(test)]
        if let BankMaps::Memory(memory) = &self.maps {
            return memory.now();
        }
        Instant::now()
    }

    fn deadline(&self, expiry: Instant) -> Option<u64> {
        #[cfg(test)]
        if let BankMaps::Memory(m) = &self.maps {
            return m.times(expiry).map(|(deadline, _)| deadline);
        }
        kernel_deadline(expiry)
    }
    fn monotonic(&self) -> Option<u64> {
        #[cfg(test)]
        if let BankMaps::Memory(m) = &self.maps {
            return m
                .times(self.now() + Duration::from_secs(1))
                .map(|(_, now)| now);
        }
        monotonic_ns()
    }

    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    fn rotate(&self, state: &mut BankState, shard: u32) -> Option<u64> {
        let watermark = &self.watermarks[shard as usize];
        state.sweep.requested |= watermark.load(Ordering::Relaxed) != 0;
        state.epochs[shard as usize].rotate(watermark, |next| self.maps.set_epoch(shard, next))
    }

    pub(crate) fn activate(&self) -> bool {
        let mut state = self.state.lock();
        let mut opened = false;
        for shard in 0..GATEWAY_DNS_EPOCH_SHARDS {
            opened |= self.rotate(&mut state, shard).is_some();
        }
        opened
    }

    pub(crate) fn queue_fill(&self, row: GatewayDnsFill, work: Option<AuxiliaryWork>) -> bool {
        self.state.try_lock().is_some_and(|mut s| {
            s.epochs[row.shard as usize].accepts(row.epoch) && s.pending.push((row, work))
        })
    }

    pub(crate) fn take_fill(&self) -> Option<PendingFill> {
        self.state.lock().pending.take()
    }
    pub(crate) fn has_fills(&self) -> bool {
        self.state.lock().pending.len != 0
    }

    pub(crate) fn close(&self) {
        let mut state = self.state.lock();
        state.pending = PendingFillRing::default();
        for shard in 0..GATEWAY_DNS_EPOCH_SHARDS {
            let epoch = &mut state.epochs[shard as usize];
            if epoch.current != 0 {
                epoch.publish(0, &self.watermarks[shard as usize], |next| {
                    self.maps.set_epoch(shard, next)
                });
                state.sweep.requested = true;
            }
        }
    }

    pub(crate) fn revoke_ip(&self, ip: IpAddr) {
        let shard = gateway_dns_epoch_shard(&LocalAddressKey::from(ip).address);
        let mut state = self.state.lock();
        if state.epochs[shard as usize].current != 0 {
            self.rotate(&mut state, shard);
            state.pending.discard_shard(shard);
            state.counters.revocations += 1;
        }
    }

    pub(crate) fn ticket_for_shard(&self, shard: u32) -> Option<u64> {
        let mut state = self.state.lock();
        let epoch = state.epochs[shard as usize].current;
        (epoch != 0 && !state.saturated(self.now())).then_some(epoch)
    }

    pub(crate) fn is_open_and_available(&self) -> bool {
        let mut state = self.state.lock();
        !state.saturated(self.now()) && state.epochs.iter().any(|e| e.current != 0)
    }

    pub(crate) fn insert(
        &self,
        shard: u32,
        epoch: u64,
        ip: IpAddr,
        bitmap: DomainRouting,
        expires_at: Instant,
    ) -> InsertOutcome {
        use InsertOutcome::*;
        {
            let mut state = self.state.lock();
            if !state.epochs[shard as usize].accepts(epoch) || state.saturated(self.now()) {
                state.counters.skipped += 1;
                return SkippedOrSaturated;
            }
        }
        let Some(deadline) = self.deadline(expires_at) else {
            self.skip(1);
            return SkippedOrSaturated;
        };
        let key = GatewayDnsKey {
            export_epoch: epoch,
            canonical_dst: LocalAddressKey::from(ip).address,
        };
        let value = GatewayDnsValue {
            valid_before_mono_ns: deadline,
            bitmap,
        };
        match self.maps.insert(&key, &value) {
            Ok(()) => {
                let mut state = self.state.lock();
                if !state.epochs[shard as usize].accepts(epoch) {
                    state.sweep.requested = true;
                    state.counters.skipped += 1;
                    return SkippedOrSaturated;
                }
                state.counters.inserted += 1;
                return Inserted;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                if let Ok(Some(old)) = self.maps.lookup(&key)
                    && let Some(mono) = self.monotonic()
                    && self.state.lock().epochs[shard as usize].accepts(epoch)
                {
                    if eligible_extension(old.valid_before_mono_ns, deadline, mono) {
                        return NeedsRenew;
                    }
                    if old.valid_before_mono_ns > mono && old.bitmap == bitmap {
                        return Present;
                    }
                }
            }
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::E2BIG | libc::ENOSPC | libc::ENOMEM)
                ) =>
            {
                let mut state = self.state.lock();
                let now = self.now();
                if state.epochs[shard as usize].accepts(epoch)
                    && !state.sweep.in_flight
                    && state.last_saturation_rotation.is_none_or(|last| {
                        now.saturating_duration_since(last) >= SATURATION_ROTATION_COOLDOWN
                    })
                {
                    for shard in 0..GATEWAY_DNS_EPOCH_SHARDS {
                        if state.epochs[shard as usize].current != 0 {
                            self.rotate(&mut state, shard);
                        }
                    }
                    state.pending = PendingFillRing::default();
                    state.last_saturation_rotation = Some(now);
                    state.counters.saturation_rotations += 1;
                    tracing::warn!(
                        bank = state.counters.bank_id,
                        "gateway DNS fact map full; rotating active shards for reclamation"
                    );
                }
                state.counters.saturated += 1;
                state.sweep.requested = true;
                state.saturated_until = Some(now + SATURATION_COOLDOWN);
            }
            Err(_) => {}
        }
        self.skip(1);
        SkippedOrSaturated
    }

    pub(crate) fn renew(&self, shard: u32, epoch: u64) -> Option<u64> {
        let mut state = self.state.lock();
        let now = self.now();
        if !state.epochs.get(shard as usize)?.can_renew(epoch, now) {
            state.counters.skipped += 1;
            return None;
        }
        let next = self.rotate(&mut state, shard)?;
        state.pending.discard_shard(shard);
        state.epochs[shard as usize].last_renewed = Some(now);
        state.counters.renewals += 1;
        Some(next)
    }

    pub(crate) fn needs_reclaim(&self) -> bool {
        let state = self.state.lock();
        state.sweep.requested || state.sweep.continuing || state.sweep.in_flight
    }

    pub(crate) fn next_reclaim_at(&self, now: Instant) -> Option<Instant> {
        let state = self.state.lock();
        (state.sweep.requested || state.sweep.continuing || state.sweep.in_flight).then(|| {
            state
                .sweep
                .last
                .map_or(now, |last| (last + RECLAIM_INTERVAL).max(now))
        })
    }

    pub(crate) fn reclaim(&self) {
        if !self.state.lock().sweep.begin(self.now()) {
            return;
        }
        let result = self.maps.reclaim(|key| {
            let shard = gateway_dns_epoch_shard(&key.canonical_dst) as usize;
            let latest = self.watermarks[shard].load(Ordering::Acquire);
            key.export_epoch < latest
                || (key.export_epoch == latest && self.state.lock().epochs[shard].current == 0)
        });
        let mut state = self.state.lock();
        state.sweep.in_flight = false;
        match result {
            Ok((scanned, deleted, end)) => {
                state.sweep.continuing = !end;
                state.counters.scanned += scanned as u64;
                state.counters.reclaimed += deleted as u64;
                if deleted != 0 {
                    state.saturated_until = None;
                }
            }
            Err(_) => {
                state.sweep.continuing = true;
                state.sweep.requested = true;
                state.counters.reclaim_errors += 1;
            }
        }
    }

    pub(crate) fn skip(&self, count: usize) {
        self.state.lock().counters.skipped += count as u64;
    }

    pub(crate) fn stats(&self) -> GatewayDnsCounters {
        self.state.lock().counters
    }
}

fn monotonic_ns() -> Option<u64> {
    let time = nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC).ok()?;
    u64::try_from(time.tv_sec())
        .ok()?
        .checked_mul(1_000_000_000)?
        .checked_add(u64::try_from(time.tv_nsec()).ok()?)
}

fn sample_within_bracket(before: StdInstant, real: StdInstant, now: StdInstant) -> bool {
    before <= real && real <= now && before < now
}

fn kernel_deadline(expires_at: Instant) -> Option<u64> {
    let mono = monotonic_ns()?;
    // A coarse clock may put all three samples in one tick. Require Tokio to advance too.
    let before = Instant::now().into_std();
    let real = StdInstant::now();
    let mut now = Instant::now();
    if before == real && now.into_std() == real {
        for _ in 0..4096 {
            if StdInstant::now() > real {
                now = Instant::now();
                break;
            }
            std::hint::spin_loop();
        }
    }
    if !sample_within_bracket(before, real, now.into_std()) {
        return None;
    }
    let remaining = expires_at.checked_duration_since(now)?;
    if remaining.is_zero() {
        return None;
    }
    mono.checked_add(u64::try_from(remaining.as_nanos()).ok()?)
}

fn eligible_extension(old: u64, new: u64, now: u64) -> bool {
    old <= now && now < new && new.saturating_sub(old) > 1_000_000_000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renew_keeps_the_other_ip_shard_live() {
        let bank = GatewayDnsBank::in_memory([0; 32], Arc::default());
        assert!(bank.activate());
        let a = "100::".parse().unwrap();
        let b = "200::".parse().unwrap();
        let shard = |ip| gateway_dns_epoch_shard(&LocalAddressKey::from(ip).address);
        for ip in [a, b] {
            assert_eq!(
                bank.insert(
                    shard(ip),
                    1,
                    ip,
                    Default::default(),
                    bank.now() + Duration::from_secs(20)
                ),
                InsertOutcome::Inserted
            );
            assert!(bank.live_fact(ip).is_some());
        }
        assert_eq!(bank.renew(shard(a), 1), Some(2));
        assert!(bank.live_fact(a).is_none());
        assert!(
            bank.live_fact(b).is_some(),
            "renewal invalidated the other IP shard"
        );
        assert_eq!(bank.stats().revocations, 0);
    }

    #[test]
    fn saturation_recovers_while_shard_sweep_continues() {
        let bank = GatewayDnsBank::in_memory([0; 32], Arc::default());
        assert!(bank.activate());
        let ttl = bank.now() + Duration::from_secs(120);
        let ip = |i| IpAddr::V4(std::net::Ipv4Addr::from(i));
        let shard = |ip| gateway_dns_epoch_shard(&LocalAddressKey::from(ip).address);
        let insert = |ip| {
            bank.insert(
                shard(ip),
                bank.ticket_for_shard(shard(ip)).unwrap(),
                ip,
                Default::default(),
                ttl,
            )
        };
        let unused = ip(0x10000000u32);
        let mut addresses = (0u32..).map(ip).filter(|&i| shard(i) != shard(unused));
        for address in addresses.by_ref().take(4096) {
            assert_eq!(insert(address), InsertOutcome::Inserted);
        }
        for _ in 0..5 {
            bank.revoke_ip(unused);
            assert_eq!(bank.next_reclaim_at(bank.now()), Some(bank.now()));
            bank.reclaim();
            assert!(bank.state.lock().sweep.continuing);
            bank.advance_clock(Duration::from_secs(1));
        }
        let next = addresses.next().unwrap();
        assert_eq!(insert(next), InsertOutcome::SkippedOrSaturated);
        assert_eq!(
            bank.stats().saturation_rotations,
            1,
            "continuing sweep starved the full-bank rotation"
        );
        assert_eq!(bank.stats().revocations, 5);
        assert!(!bank.is_open_and_available());
        bank.reclaim();
        assert!(bank.stats().reclaimed > 0);
        assert_eq!(insert(next), InsertOutcome::Inserted);
        bank.close();
        assert_eq!(
            bank.insert(shard(next), 1, next, Default::default(), ttl),
            InsertOutcome::SkippedOrSaturated
        );
        assert!(!bank.is_open_and_available());
    }

    #[test]
    fn closing_during_capacity_failure_never_reopens_an_epoch() {
        let bank = GatewayDnsBank::in_memory([0; 32], Arc::default());
        assert!(bank.activate());
        bank.fail_next_update(libc::ENOSPC);
        let (entered, resume) = bank.pause_next_map_operation();
        let ip = "100::".parse().unwrap();
        std::thread::scope(|s| {
            let insert = s.spawn(|| {
                bank.insert(
                    1,
                    1,
                    ip,
                    Default::default(),
                    bank.now() + Duration::from_secs(60),
                )
            });
            entered.recv_timeout(Duration::from_secs(2)).unwrap();
            bank.close();
            resume.send(()).unwrap();
            assert_eq!(insert.join().unwrap(), InsertOutcome::SkippedOrSaturated);
        });
        bank.advance_clock(Duration::from_secs(6));
        assert_eq!(bank.stats().saturation_rotations, 0);
        assert!(bank.ticket_for_shard(1).is_none() && !bank.is_open_and_available());
    }

    #[test]
    fn full_bank_rotations_wait_for_active_scan_and_five_second_interval() {
        let bank = GatewayDnsBank::in_memory([0; 32], Arc::default());
        assert!(bank.activate());
        let ip = "100::".parse().unwrap();
        let until = bank.now() + Duration::from_secs(60);
        let pressure = |errno| {
            bank.fail_next_update(errno);
            let ticket = bank.ticket_for_shard(1).unwrap();
            assert_eq!(
                bank.insert(1, ticket, ip, Default::default(), until),
                InsertOutcome::SkippedOrSaturated
            );
        };
        bank.revoke_ip("200::".parse().unwrap());
        let (entered, resume) = bank.pause_next_map_operation();
        std::thread::scope(|threads| {
            let collector = threads.spawn(|| bank.reclaim());
            entered.recv_timeout(Duration::from_secs(2)).unwrap();
            pressure(libc::ENOMEM);
            assert_eq!(bank.stats().saturation_rotations, 0);
            resume.send(()).unwrap();
            collector.join().unwrap();
        });
        bank.advance_clock(SATURATION_COOLDOWN);
        pressure(libc::ENOSPC);
        assert_eq!(bank.stats().saturation_rotations, 1);
        bank.advance_clock(SATURATION_COOLDOWN);
        pressure(libc::E2BIG);
        assert_eq!(bank.stats().saturation_rotations, 1);
        bank.advance_clock(SATURATION_ROTATION_COOLDOWN - SATURATION_COOLDOWN);
        pressure(libc::ENOMEM);
        assert_eq!(bank.stats().saturation_rotations, 2);
        assert_eq!(bank.stats().revocations, 1);
    }

    #[test]
    fn close_retains_high_water_and_exhaustion_never_reissues_an_epoch() {
        let mut slot = Epoch::default();
        let watermark = AtomicU64::new(u64::MAX - 2);
        assert_eq!(
            slot.rotate(&watermark, |next| assert_eq!(next, u64::MAX - 1)),
            Some(u64::MAX - 1)
        );
        slot.publish(0, &watermark, |next| assert_eq!(next, 0));
        assert!(!slot.accepts(u64::MAX - 1));
        assert_eq!(
            slot.rotate(&watermark, |next| assert_eq!(next, u64::MAX)),
            Some(u64::MAX)
        );
        for _ in 0..2 {
            assert_eq!(slot.rotate(&watermark, |next| assert_eq!(next, 0)), None);
            assert_eq!(watermark.load(Ordering::Acquire), u64::MAX);
            assert!(!slot.accepts(0));
        }
    }

    #[test]
    fn renewal_requires_expiry_extension_and_current_epoch_outside_cooldown() {
        let now = Instant::now();
        let slot = Epoch {
            current: 2,
            last_renewed: Some(now),
            ..Default::default()
        };
        assert!(!eligible_extension(100, 1_000_000_101, 99));
        assert!(!eligible_extension(100, 1_000_000_100, 100));
        assert!(eligible_extension(100, 1_000_000_101, 100));
        assert!(!eligible_extension(100, 1_000_000_101, 1_000_000_101));
        assert!(!slot.can_renew(2, now + Duration::from_millis(499)));
        assert!(!slot.can_renew(1, now + RENEW_COOLDOWN));
        assert!(slot.can_renew(2, now + RENEW_COOLDOWN));
    }

    #[test]
    fn expired_dns_fact_with_different_bitmap_renews() {
        use InsertOutcome::*;
        let bank = GatewayDnsBank::in_memory([0; 32], Arc::default());
        assert!(bank.activate());
        let ip = "192.0.2.28".parse().unwrap();
        let shard = gateway_dns_epoch_shard(&LocalAddressKey::from(ip).address);
        let old = DomainRouting::default();
        let mut next = old;
        next.bitmap[0] = 8;
        let expiry = bank.now() + Duration::from_secs(2);
        let later = expiry + Duration::from_secs(3);
        assert_eq!(bank.insert(shard, 1, ip, old, expiry), Inserted);
        assert_eq!(bank.insert(shard, 1, ip, old, later), Present);
        assert_eq!(bank.insert(shard, 1, ip, next, later), SkippedOrSaturated);
        assert_eq!(bank.live_fact(ip).unwrap().bitmap, old);
        bank.advance_clock(Duration::from_secs(2));
        assert_eq!(
            bank.insert(shard, 1, ip, next, expiry + Duration::from_secs(1)),
            SkippedOrSaturated
        );
        assert_eq!(bank.insert(shard, 1, ip, next, later), NeedsRenew);
        let epoch = bank.renew(shard, 1).unwrap();
        assert_eq!(bank.insert(shard, epoch, ip, next, later), Inserted);
        assert_eq!(bank.insert(shard, 1, ip, old, later), SkippedOrSaturated);
        assert_eq!(bank.live_fact(ip).unwrap().bitmap, next);
    }

    #[test]
    fn kernel_deadline_accepts_equal_edges_but_not_a_frozen_clock() {
        let t = StdInstant::now();
        let u = t + Duration::from_nanos(1);
        assert!(sample_within_bracket(t, t, u));
        assert!(sample_within_bracket(t, u, u));
        assert!(!sample_within_bracket(t, t, t));
        assert!(!sample_within_bracket(u, t, u));
        assert!(!sample_within_bracket(t, u, t));
        assert!(kernel_deadline(Instant::now() + Duration::from_secs(30)).is_some());
        assert!(kernel_deadline(Instant::now()).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn paused_clock_cannot_authorize_a_kernel_deadline() {
        assert!(kernel_deadline(Instant::now() + Duration::from_secs(30)).is_none());
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(kernel_deadline(Instant::now() + Duration::from_secs(30)).is_none());
    }

    #[test]
    fn new_withdrawal_behind_cursor_survives_the_last_batch() {
        let mut sweep = Sweep {
            requested: true,
            ..Default::default()
        };
        let now = Instant::now();
        assert!(sweep.begin(now));
        assert!(!sweep.requested);
        sweep.requested = true;
        sweep.in_flight = false;
        sweep.continuing = true;
        assert!(!sweep.begin(now));
        assert!(sweep.begin(now + RECLAIM_INTERVAL));
        sweep.in_flight = false;
        sweep.continuing = false;
        assert!(sweep.begin(now + RECLAIM_INTERVAL * 2));
        assert!(!sweep.requested);
        sweep.in_flight = false;
        assert!(!sweep.due(now + RECLAIM_INTERVAL * 3));
    }
}
