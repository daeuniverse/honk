use honk_ebpf_common::DomainRouting;
use honk_outbound::alive::IpVersion;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::time::Instant;

use super::{ProjectionObservation, ProjectionSource, RoutingProjectionSnapshot, or_bitmap};
type OwnerKey = Arc<str>;

/// A name's owner within one address-family slot. A mapped-IPv6 AAAA answer
/// shares its IPv4 key, so one IP may belong to both families of a name.
type FamilyOwner = (OwnerKey, usize);

#[cfg(any(test, feature = "dns-bench"))]
pub(super) fn family_of(ip: IpAddr) -> IpVersion {
    if ip.is_ipv4() {
        IpVersion::V4
    } else {
        IpVersion::V6
    }
}

// Leave a quarter of the map for sniff writes and another quarter unavailable
// to present-zero facts, so DNS misses cannot crowd out later matching facts.
pub(super) const IP_CAPACITY: usize = crate::ebpf::maps::DOMAIN_MAP_CAPACITY as usize * 3 / 4;
pub(super) const ZERO_IP_CAPACITY: usize = crate::ebpf::maps::DOMAIN_MAP_CAPACITY as usize / 2;

/// The owners of one IP and the bitmaps they contribute under the current
/// snapshot. Contributions are counted per member, so changing one owner of a
/// shared IP never re-evaluates the domain matcher for its siblings.
#[derive(Debug, Default)]
pub(super) struct IpOwners {
    pub(super) members: HashSet<FamilyOwner>,
    contributions: Vec<(DomainRouting, u32)>,
}

impl IpOwners {
    fn insert(&mut self, member: FamilyOwner, bitmap: Option<DomainRouting>) {
        if self.members.insert(member)
            && let Some(bitmap) = bitmap
        {
            Self::add_bitmap(&mut self.contributions, bitmap);
        }
    }

    fn add_bitmap(contributions: &mut Vec<(DomainRouting, u32)>, bitmap: DomainRouting) {
        match contributions.iter_mut().find(|(known, _)| *known == bitmap) {
            Some((_, count)) => *count += 1,
            None => contributions.push((bitmap, 1)),
        }
    }

    fn remove(&mut self, member: &FamilyOwner, bitmap: Option<DomainRouting>) {
        if self.members.remove(member)
            && let Some(bitmap) = bitmap
        {
            let index = self
                .contributions
                .iter()
                .position(|(known, _)| *known == bitmap)
                .expect("projection member lost its bitmap contribution");
            self.contributions[index].1 -= 1;
            if self.contributions[index].1 == 0 {
                self.contributions.swap_remove(index);
            }
        }
    }

    fn aggregate(&self) -> Option<DomainRouting> {
        let mut contributions = self.contributions.iter().map(|(bitmap, _)| bitmap);
        let mut aggregate = *contributions.next()?;
        for bitmap in contributions {
            or_bitmap(&mut aggregate, bitmap);
        }
        Some(aggregate)
    }
}

fn insert_bounded(
    entries: &mut BTreeMap<IpAddr, DomainRouting>,
    zero_ips: &mut BTreeSet<IpAddr>,
    ip: IpAddr,
    bitmap: DomainRouting,
) -> Option<(IpAddr, DomainRouting)> {
    entries.insert(ip, bitmap);
    if bitmap.bitmap == [0; 8] {
        zero_ips.insert(ip);
    } else {
        zero_ips.remove(&ip);
    }
    let evicted = if zero_ips.len() > ZERO_IP_CAPACITY || entries.len() > IP_CAPACITY {
        // Within one priority, lower addresses win independently of arrival order.
        zero_ips
            .last()
            .copied()
            .or_else(|| entries.last_key_value().map(|(ip, _)| *ip))
    } else {
        None
    };
    evicted.map(|victim| {
        zero_ips.remove(&victim);
        (victim, entries.remove(&victim).unwrap())
    })
}

#[derive(Debug)]
pub(super) struct DomainOwner {
    pub(super) ips: BTreeSet<IpAddr>,
    /// The name's bitmap under `DesiredState::snapshot`; `None` means no
    /// domain predicate exists, unlike a present-zero bitmap.
    pub(super) bitmap: Option<DomainRouting>,
    pub(super) expires_at: Instant,
    pub(super) cache_revision: Option<u64>,
    pub(super) sequence: u64,
    // Queued entries survive refreshes; these fence removed/re-added owners.
    expiry_sequence: u64,
    eviction_sequence: u64,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct RetryMetadata {
    pub(super) attempts: u8,
    pub(super) next_at: Instant,
}

#[derive(Debug)]
pub(super) struct Batch {
    pub(super) generation: u64,
    pub(super) sets: Vec<PendingSet>,
    pub(super) removes: Vec<IpAddr>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct PendingSet {
    pub(super) ip: IpAddr,
    pub(super) bitmap: DomainRouting,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct DeadlineEntry {
    pub(super) at: Instant,
    pub(super) family: usize,
    pub(super) domain: OwnerKey,
    pub(super) sequence: u64,
}

pub(super) struct DesiredState {
    pub(super) capacity: usize,
    pub(super) sequence: u64,
    pub(super) snapshot: Arc<RoutingProjectionSnapshot>,
    pub(super) owners: [HashMap<OwnerKey, DomainOwner>; 2],
    pub(super) reverse: BTreeMap<IpAddr, IpOwners>,
    pub(super) desired: BTreeMap<IpAddr, DomainRouting>,
    zero_ips: BTreeSet<IpAddr>,
    capacity_warning_emitted: bool,
    pub(super) applied: BTreeMap<IpAddr, DomainRouting>,
    pub(super) dirty_ips: BTreeSet<IpAddr>,
    pub(super) retries: BTreeMap<IpAddr, RetryMetadata>,
    pub(super) expiry_deadlines: BinaryHeap<Reverse<DeadlineEntry>>,
    pub(super) eviction_order: BinaryHeap<Reverse<(u64, usize, OwnerKey)>>,
    /// Advances whenever an owner is added, removed, re-keyed or rebuilt, so
    /// cache-hit hints can detect owner changes without taking the state lock.
    pub(super) structure: Arc<AtomicU64>,
    pub(super) projects_tc_domain_map: bool,
    #[cfg(target_os = "linux")]
    pub(super) gateway_bank: Option<Arc<super::GatewayDnsBank>>,
}

impl DesiredState {
    pub(super) fn new(
        snapshot: Arc<RoutingProjectionSnapshot>,
        capacity: usize,
        projects_tc_domain_map: bool,
    ) -> Self {
        Self {
            capacity,
            sequence: 0,
            snapshot,
            owners: [HashMap::new(), HashMap::new()],
            reverse: BTreeMap::new(),
            desired: BTreeMap::new(),
            zero_ips: BTreeSet::new(),
            capacity_warning_emitted: false,
            applied: BTreeMap::new(),
            dirty_ips: BTreeSet::new(),
            retries: BTreeMap::new(),
            expiry_deadlines: BinaryHeap::new(),
            eviction_order: BinaryHeap::new(),
            structure: Arc::new(AtomicU64::new(0)),
            projects_tc_domain_map,
            #[cfg(target_os = "linux")]
            gateway_bank: None,
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn close_gateway_dns(&mut self) -> Option<Arc<super::GatewayDnsBank>> {
        let bank = self.gateway_bank.take()?;
        bank.close();
        Some(bank)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn gateway_fact(
        &self,
        ip: IpAddr,
        now: Instant,
    ) -> Option<(DomainRouting, Instant)> {
        let key = ip.to_canonical();
        let bitmap = *self.desired.get(&key)?;
        self.gateway_expiry(key, bitmap, now)
            .map(|until| (bitmap, until))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn gateway_expiry(
        &self,
        key: IpAddr,
        bitmap: DomainRouting,
        now: Instant,
    ) -> Option<Instant> {
        let owners = self.reverse.get(&key)?;
        let [(shared, count)] = owners.contributions.as_slice() else {
            return None;
        };
        if !(1..=32).contains(&owners.members.len())
            || *count as usize != owners.members.len()
            || *shared != bitmap
        {
            return None;
        }
        let until = self.fact_expiry(owners)?;
        (now < until).then_some(until)
    }

    #[cfg(target_os = "linux")]
    fn fact_expiry(&self, owners: &IpOwners) -> Option<Instant> {
        owners
            .members
            .iter()
            .map(|(domain, family)| {
                self.owners[*family]
                    .get(domain)
                    .map(|owner| owner.expires_at)
            })
            .min()
            .flatten()
    }

    pub(super) fn update_snapshot(&mut self, snapshot: &Arc<RoutingProjectionSnapshot>) -> bool {
        if snapshot.generation() <= self.snapshot.generation() {
            return snapshot.generation() == self.snapshot.generation();
        }
        #[cfg(target_os = "linux")]
        debug_assert!(
            self.gateway_bank.is_none(),
            "gateway authority must be withdrawn before rebuilding"
        );
        self.snapshot = Arc::clone(snapshot);
        self.rebuild_all();
        true
    }

    pub(super) fn observe_cache_hit(
        &mut self,
        mut observation: ProjectionObservation<'_>,
        now: Instant,
    ) -> u64 {
        if let ProjectionObservation::Positive {
            domain,
            family,
            ips,
            ref mut expires_at,
            source: ProjectionSource::CacheEntry(revision),
        } = observation
            && *expires_at > now
            && let Some(owner) = self.owners[family as usize].get(domain)
            && owner.cache_revision == Some(revision)
            && owner.expires_at != *expires_at
            && same_address_set(owner.ips.iter(), ips)
        {
            // An exact fresh hit can refresh recency, but it cannot move the entry's original deadline.
            *expires_at = owner.expires_at;
        }
        self.observe(observation, now)
    }

    pub(super) fn observe(&mut self, observation: ProjectionObservation<'_>, now: Instant) -> u64 {
        self.expire(now);
        match observation {
            ProjectionObservation::Positive {
                domain,
                family,
                ips,
                expires_at,
                source,
            } => {
                if expires_at > now {
                    self.replace(
                        family as usize,
                        domain,
                        ips,
                        expires_at,
                        source.cache_revision(),
                        now,
                    )
                } else {
                    // Reload prefill can run before the expiry worker does.
                    self.remove_owner(family as usize, domain, now, true);
                    0
                }
            }
            ProjectionObservation::Clear { domain, family } => {
                self.remove_owner(family as usize, domain, now, true);
                0
            }
            ProjectionObservation::ClearName { domain } => {
                self.remove_owner(IpVersion::V4 as usize, domain, now, true);
                self.remove_owner(IpVersion::V6 as usize, domain, now, true);
                0
            }
            ProjectionObservation::Retain => 0,
        }
    }

    fn owner_count(&self) -> usize {
        self.owners.iter().map(HashMap::len).sum()
    }

    fn unchanged_owner(&self, family: usize, domain: &str, ips: &[IpAddr]) -> Option<&DomainOwner> {
        self.owners[family].get(domain).filter(|owner| {
            same_address_set(owner.ips.iter(), ips)
                && owner.ips.iter().all(|ip| self.fully_admitted(ip))
        })
    }

    fn replace(
        &mut self,
        family: usize,
        domain: &str,
        ips: &[IpAddr],
        expires_at: Instant,
        cache_revision: Option<u64>,
        now: Instant,
    ) -> u64 {
        self.sequence = self.sequence.wrapping_add(1);
        let sequence = self.sequence;
        // Cache hits re-submit an unchanged set; avoid rebuilding it. With the
        // same members, recompute changes nothing unless an address was left
        // out of `desired` by capacity, which the general path re-admits.
        let unchanged = self.unchanged_owner(family, domain, ips).is_some();
        if unchanged {
            let (key, owner) = self.owners[family]
                .get_key_value(domain)
                .expect("refreshed projection owner disappeared");
            let key = Arc::clone(key);
            let shortened = expires_at < owner.expires_at;
            #[cfg(target_os = "linux")]
            let before = shortened.then(|| self.gateway_before(owner.ips.iter().copied(), now));
            let owner = self.owners[family]
                .get_mut(domain)
                .expect("refreshed projection owner disappeared");
            if shortened {
                owner.expiry_sequence = sequence;
            }
            owner.expires_at = expires_at;
            owner.cache_revision = cache_revision;
            owner.sequence = sequence;
            if shortened {
                self.expiry_deadlines.push(Reverse(DeadlineEntry {
                    at: expires_at,
                    family,
                    domain: key,
                    sequence,
                }));
            }
            #[cfg(target_os = "linux")]
            if let Some(before) = before {
                self.revoke_weakened(before, now);
            }
            self.compact_owner_heaps_if_needed();
            return 0;
        }
        let ips = ips
            .iter()
            .map(|ip| ip.to_canonical())
            .collect::<BTreeSet<_>>();
        self.structure.fetch_add(1, Ordering::Release);
        let existing = self.owners[family]
            .get_key_value(domain)
            .map(|(key, owner)| {
                let removed = owner.ips.difference(&ips).copied().collect::<Vec<_>>();
                let added = ips
                    .iter()
                    .filter(|ip| !owner.ips.contains(ip) || !self.desired.contains_key(*ip))
                    .copied()
                    .collect::<Vec<_>>();
                (Arc::clone(key), owner.bitmap, removed, added)
            });

        let (owner_key, bitmap) = match &existing {
            Some((key, bitmap, _, _)) => (Arc::clone(key), *bitmap),
            None => match self.owners[1 - family].get_key_value(domain) {
                Some((key, sibling)) => (Arc::clone(key), sibling.bitmap),
                None => (Arc::<str>::from(domain), self.snapshot.bitmap_for(domain)),
            },
        };
        #[cfg(target_os = "linux")]
        let before = match &existing {
            Some((_, _, removed, added)) => {
                let owner = &self.owners[family][domain];
                self.gateway_before(
                    removed
                        .iter()
                        .chain(added)
                        .chain(
                            owner
                                .ips
                                .intersection(&ips)
                                .filter(|_| expires_at < owner.expires_at),
                        )
                        .copied(),
                    now,
                )
            }
            None => self.gateway_before(ips.iter().copied(), now),
        };
        let member: FamilyOwner = (Arc::clone(&owner_key), family);
        let mut affected = Vec::new();
        let mut schedule_expiry = true;
        if let Some((_, _, removed, added)) = &existing {
            affected.reserve(removed.len() + added.len());
            for ip in removed {
                let key = *ip;
                if let Some(owners) = self.reverse.get_mut(&key) {
                    owners.remove(&member, bitmap);
                    if owners.members.is_empty() {
                        self.reverse.remove(&key);
                    }
                }
                affected.push(*ip);
            }
            for ip in added {
                self.reverse
                    .entry(*ip)
                    .or_default()
                    .insert(member.clone(), bitmap);
                affected.push(*ip);
            }
            let owner = self.owners[family]
                .get_mut(&owner_key)
                .expect("existing projection owner disappeared");
            owner.ips = ips;
            // Extensions reuse the earlier queued wake; shortening cannot.
            schedule_expiry = expires_at < owner.expires_at;
            if schedule_expiry {
                owner.expiry_sequence = sequence;
            }
            owner.expires_at = expires_at;
            owner.cache_revision = cache_revision;
            owner.sequence = sequence;
        } else {
            affected.reserve(ips.len());
            for ip in &ips {
                self.reverse
                    .entry(*ip)
                    .or_default()
                    .insert(member.clone(), bitmap);
                affected.push(*ip);
            }
            self.owners[family].insert(
                Arc::clone(&owner_key),
                DomainOwner {
                    ips,
                    bitmap,
                    expires_at,
                    cache_revision,
                    sequence,
                    expiry_sequence: sequence,
                    eviction_sequence: sequence,
                },
            );
        }

        if schedule_expiry {
            self.expiry_deadlines.push(Reverse(DeadlineEntry {
                at: expires_at,
                family,
                domain: Arc::clone(&owner_key),
                sequence,
            }));
        }
        if existing.is_none() {
            self.eviction_order
                .push(Reverse((sequence, family, Arc::clone(&owner_key))));
        }
        self.recompute_ips(affected, now);
        #[cfg(target_os = "linux")]
        self.revoke_weakened(before, now);
        self.compact_owner_heaps_if_needed();
        if self.owner_count() <= self.capacity {
            return 0;
        }

        let evicted = loop {
            let Some(Reverse((candidate_sequence, candidate_family, candidate))) =
                self.eviction_order.pop()
            else {
                break None;
            };
            let Some(owner) = self.owners[candidate_family].get_mut(&candidate) else {
                continue;
            };
            if owner.eviction_sequence != candidate_sequence {
                continue;
            }
            if owner.sequence == candidate_sequence {
                break Some((candidate_family, candidate));
            }
            // A refreshed head is a lower bound, not an eviction candidate.
            let current_sequence = owner.sequence;
            owner.eviction_sequence = current_sequence;
            self.eviction_order
                .push(Reverse((current_sequence, candidate_family, candidate)));
        };
        if let Some((evicted_family, evicted)) = evicted {
            self.remove_owner(evicted_family, &evicted, now, true);
            1
        } else {
            0
        }
    }

    #[cfg(target_os = "linux")]
    fn gateway_before(
        &self,
        ips: impl Iterator<Item = IpAddr>,
        now: Instant,
    ) -> Vec<(IpAddr, Option<(DomainRouting, Instant)>)> {
        if self.gateway_bank.is_none() {
            return Vec::new();
        }
        ips.map(|ip| (ip, self.gateway_fact(ip, now))).collect()
    }

    #[cfg(target_os = "linux")]
    fn revoke_weakened(
        &self,
        before: Vec<(IpAddr, Option<(DomainRouting, Instant)>)>,
        now: Instant,
    ) {
        if let Some(bank) = &self.gateway_bank {
            for (ip, before) in before {
                let after = self.gateway_fact(ip, now);
                if gateway_fact_weakened(before, after) {
                    bank.revoke_ip(ip);
                }
            }
        }
    }

    fn remove_owner(&mut self, family: usize, domain: &str, now: Instant, _revoke: bool) {
        #[cfg(target_os = "linux")]
        let before = _revoke.then(|| {
            self.gateway_before(
                self.owners[family]
                    .get(domain)
                    .into_iter()
                    .flat_map(|o| o.ips.iter().copied()),
                now,
            )
        });
        let Some((owner_key, owner)) = self.owners[family].remove_entry(domain) else {
            return;
        };
        self.structure.fetch_add(1, Ordering::Release);
        let member: FamilyOwner = (owner_key, family);
        for ip in &owner.ips {
            let key = *ip;
            if let Some(owners) = self.reverse.get_mut(&key) {
                owners.remove(&member, owner.bitmap);
                if owners.members.is_empty() {
                    self.reverse.remove(&key);
                }
            }
        }
        self.recompute_ips(owner.ips, now);
        #[cfg(target_os = "linux")]
        if let Some(before) = before {
            self.revoke_weakened(before, now);
        }
        self.compact_owner_heaps_if_needed();
    }

    fn recompute_ips(&mut self, ips: impl IntoIterator<Item = IpAddr>, _now: Instant) {
        for ip in ips {
            let next = self.reverse.get(&ip).and_then(IpOwners::aggregate);
            let unchanged = match (self.desired.get(&ip), next.as_ref()) {
                (Some(current), Some(next)) => current.bitmap == next.bitmap,
                (None, None) => true,
                (Some(_), None) | (None, Some(_)) => false,
            };
            if unchanged {
                continue;
            }
            let evicted = if let Some(next) = next {
                insert_bounded(&mut self.desired, &mut self.zero_ips, ip, next).map(
                    |(victim, _bitmap)| {
                        #[cfg(target_os = "linux")]
                        if victim != ip
                            && let Some(bank) = &self.gateway_bank
                            && self.gateway_expiry(victim, _bitmap, _now).is_some()
                        {
                            bank.revoke_ip(victim);
                        }
                        victim
                    },
                )
            } else {
                self.desired.remove(&ip);
                self.zero_ips.remove(&ip);
                None
            };
            if evicted.is_some() && !self.capacity_warning_emitted {
                tracing::warn!(
                    ip_capacity = IP_CAPACITY,
                    zero_ip_capacity = ZERO_IP_CAPACITY,
                    "DNS routing projection capacity reached; omitted IPs use cache-miss routing"
                );
                self.capacity_warning_emitted = true;
            }
            if self.projects_tc_domain_map
                && (evicted != Some(ip) || self.applied.contains_key(&ip))
            {
                self.dirty_ips.insert(ip);
            }
            if let Some(evicted) =
                evicted.filter(|evicted| *evicted != ip && self.projects_tc_domain_map)
            {
                self.dirty_ips.insert(evicted);
            }
        }
    }

    fn rebuild_all(&mut self) {
        self.structure.fetch_add(1, Ordering::Release);
        self.refresh_owner_bitmaps();
        let desired = self.project_by(IpOwners::aggregate);
        if self.projects_tc_domain_map {
            for ip in self
                .desired
                .keys()
                .chain(desired.keys())
                .chain(self.applied.keys())
            {
                let next = desired.get(ip);
                if self.desired.get(ip) != next || self.applied.get(ip) != next {
                    self.dirty_ips.insert(*ip);
                }
            }
        }
        self.zero_ips = desired
            .iter()
            .filter_map(|(ip, bitmap)| (bitmap.bitmap == [0; 8]).then_some(*ip))
            .collect();
        self.desired = desired;
    }

    fn prune_stale_expiry_heads(&mut self) {
        while self.expiry_deadlines.peek().is_some_and(|entry| {
            let deadline = &entry.0;
            !self.owners[deadline.family]
                .get(&deadline.domain)
                .is_some_and(|owner| owner.expiry_sequence == deadline.sequence)
        }) {
            self.expiry_deadlines.pop();
        }
    }

    pub(super) fn compact_owner_heaps_if_needed(&mut self) {
        self.prune_stale_expiry_heads();
        let live = self.owner_count();
        let stale_limit = live.max(64);
        let expiry_stale = self.expiry_deadlines.len().saturating_sub(live);
        let eviction_stale = self.eviction_order.len().saturating_sub(live);
        if expiry_stale <= stale_limit && eviction_stale <= stale_limit {
            return;
        }
        let mut expiry_deadlines = BinaryHeap::with_capacity(live);
        let mut eviction_order = BinaryHeap::with_capacity(live);
        for (family, owners) in self.owners.iter_mut().enumerate() {
            for (domain, owner) in owners {
                owner.expiry_sequence = owner.sequence;
                owner.eviction_sequence = owner.sequence;
                expiry_deadlines.push(Reverse(DeadlineEntry {
                    at: owner.expires_at,
                    family,
                    domain: Arc::clone(domain),
                    sequence: owner.sequence,
                }));
                eviction_order.push(Reverse((owner.sequence, family, Arc::clone(domain))));
            }
        }
        self.expiry_deadlines = expiry_deadlines;
        self.eviction_order = eviction_order;
    }

    /// Re-evaluate each name once under the current snapshot and rebuild every
    /// IP's counted contributions from its unchanged members.
    fn refresh_owner_bitmaps(&mut self) {
        let [v4, v6] = &mut self.owners;
        for (domain, owner) in v4.iter_mut() {
            owner.cache_revision = None;
            owner.bitmap = self.snapshot.bitmap_for(domain);
        }
        for (domain, owner) in v6.iter_mut() {
            owner.cache_revision = None;
            owner.bitmap = v4.get(domain).map_or_else(
                || self.snapshot.bitmap_for(domain),
                |sibling| sibling.bitmap,
            );
        }
        for owners in self.reverse.values_mut() {
            owners.contributions.clear();
            for (domain, family) in &owners.members {
                if let Some(bitmap) = self.owners[*family]
                    .get(domain)
                    .expect("projection IP lost its domain owner")
                    .bitmap
                {
                    IpOwners::add_bitmap(&mut owners.contributions, bitmap);
                }
            }
        }
    }

    /// Pure projection under any snapshot, evaluating each name at most once;
    /// reload uses it before the replacement snapshot is committed.
    pub(super) fn project(
        &self,
        snapshot: &RoutingProjectionSnapshot,
    ) -> BTreeMap<IpAddr, DomainRouting> {
        let mut bitmaps = HashMap::<&str, Option<DomainRouting>>::new();
        self.project_by(|owners| {
            owners
                .members
                .iter()
                .fold(None, |mut aggregate, (domain, _)| {
                    if let Some(bitmap) = *bitmaps
                        .entry(domain)
                        .or_insert_with(|| snapshot.bitmap_for(domain))
                    {
                        or_bitmap(aggregate.get_or_insert_default(), &bitmap);
                    }
                    aggregate
                })
        })
    }

    fn project_by<'a>(
        &'a self,
        mut aggregate: impl FnMut(&'a IpOwners) -> Option<DomainRouting>,
    ) -> BTreeMap<IpAddr, DomainRouting> {
        let mut entries = BTreeMap::new();
        let mut zero_ips = BTreeSet::new();
        for (ip, owners) in &self.reverse {
            if let Some(bitmap) = aggregate(owners) {
                insert_bounded(&mut entries, &mut zero_ips, *ip, bitmap);
            }
        }
        entries
    }

    pub(super) fn expire(&mut self, now: Instant) {
        self.prune_stale_expiry_heads();
        while let Some(Reverse(deadline)) = self.expiry_deadlines.peek() {
            if deadline.at > now {
                break;
            }
            let deadline = self
                .expiry_deadlines
                .pop()
                .expect("expiry heap entry disappeared")
                .0;
            if let Some(owner) = self.owners[deadline.family].get(&deadline.domain)
                && owner.expiry_sequence == deadline.sequence
            {
                if owner.expires_at <= now {
                    self.remove_owner(deadline.family, &deadline.domain, now, false);
                } else {
                    self.expiry_deadlines.push(Reverse(DeadlineEntry {
                        at: owner.expires_at,
                        ..deadline
                    }));
                }
            }
            self.prune_stale_expiry_heads();
        }
        self.compact_owner_heaps_if_needed();
    }

    pub(super) fn cache_hit_owner(
        &self,
        family: usize,
        domain: &str,
    ) -> Option<(&OwnerKey, &DomainOwner)> {
        self.owners[family]
            .get_key_value(domain)
            .filter(|(_, o)| o.ips.iter().all(|ip| self.fully_admitted(ip)))
    }

    /// True unless capacity left this address out of `desired` although its
    /// owners contribute a bitmap; such addresses must retry admission.
    fn fully_admitted(&self, ip: &IpAddr) -> bool {
        self.desired.contains_key(ip)
            || self.reverse.get(ip).and_then(IpOwners::aggregate).is_none()
    }

    pub(super) fn bitmap(&mut self, ip: IpAddr) -> Option<DomainRouting> {
        self.expire(Instant::now());
        self.desired.get(&ip.to_canonical()).copied()
    }

    #[cfg(test)]
    pub(super) fn owner_domains(&self) -> Vec<String> {
        let mut domains = Vec::new();
        for owners in &self.owners {
            let start = domains.len();
            domains.extend(owners.keys().map(ToString::to_string));
            domains[start..].sort_unstable();
        }
        domains
    }
}

#[cfg(target_os = "linux")]
fn gateway_fact_weakened(
    before: Option<(DomainRouting, Instant)>,
    after: Option<(DomainRouting, Instant)>,
) -> bool {
    before.is_some_and(|(old, until)| after.is_none_or(|(new, next)| new != old || next < until))
}

/// Whether `ips` canonicalizes to exactly the ascending set `known`.
pub(super) fn same_address_set<'a>(
    known: impl ExactSizeIterator<Item = &'a IpAddr> + Clone,
    ips: &[IpAddr],
) -> bool {
    // Answers are usually tiny; a large one sorts once instead of comparing quadratically.
    const SMALL_SET: usize = 16;
    if known.len() > ips.len() {
        return false;
    }
    if ips.len() <= SMALL_SET {
        return ips
            .iter()
            .all(|ip| known.clone().any(|known| *known == ip.to_canonical()))
            && known
                .clone()
                .all(|known| ips.iter().any(|ip| ip.to_canonical() == *known));
    }
    let mut sorted = ips.iter().map(IpAddr::to_canonical).collect::<Vec<_>>();
    sorted.sort_unstable();
    sorted.dedup();
    sorted.iter().eq(known)
}
