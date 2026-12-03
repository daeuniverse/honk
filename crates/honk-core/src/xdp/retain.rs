use super::*;

pub(super) type Retained = OutputOwner;

const _: () = assert!(size_of::<Retained>() <= 128);

pub(super) fn fail_local_applications(realms: &mut [Realm], isolate: bool) {
    for realm in realms {
        failure_step(isolate, "fail local applications", || {
            realm.driver.fail_local_applications()
        });
    }
}

pub(super) fn retain_on_failure<T>(owner: T, report: impl FnOnce(), notify: impl FnOnce(&mut T)) {
    let mut owner = std::mem::ManuallyDrop::new(owner);
    failure_step(true, "report worker failure", report);
    failure_step(true, "notify retained applications", || notify(&mut owner));
}

pub(super) fn failure_step(isolate: bool, step: &'static str, notify: impl FnOnce()) {
    if !isolate {
        return notify();
    }
    if let Err(payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(notify)) {
        // Even the destructor of an application-supplied panic payload can unwind.
        std::mem::forget(payload);
        tracing::error!(
            step,
            "XDP failure notification panicked; retaining original owners"
        );
    }
}

pub(super) fn release_completed_on(realms: &mut [Realm], completed: &mut [Option<&mut Retained>]) {
    let mut outputs: [Option<&mut OutputOwner>; 64] = std::array::from_fn(|_| None);
    let mut count = 0;
    let mut last = None;
    let mut pins = worker::BatchUnpin::default();
    for owner in completed.iter_mut().filter_map(Option::take) {
        let output = owner;
        pins.push(output.local_peer.take());
        let scope = output.scope();
        let index = match last {
            Some((key, index)) if key == scope => index,
            _ => {
                let index = realms
                    .iter()
                    .position(|r| r.driver.is_local() && r.driver.scope() == scope);
                last = Some((scope, index));
                index
            }
        };
        if index.is_some_and(|i| realms[i].driver.complete_local(output)) {
            continue;
        }
        outputs[count] = Some(output);
        count += 1;
    }
    if count != 0 {
        OutputOwner::release_batch(&mut outputs[..count]);
    }
}

#[cfg(test)]
pub(super) fn release_completed(completed: &mut [Option<&mut Retained>]) {
    release_completed_on(&mut [], completed);
}

impl ReturnPath {
    pub(crate) fn same_identity(self, other: Self) -> bool {
        self.realm == other.realm
            && self.mac == other.mac
            && self.vlan_proto == other.vlan_proto
            && self.vlan_count == other.vlan_count
            && self
                .vlan_tci
                .iter()
                .zip(other.vlan_tci)
                .all(|(old, new)| old & 0x0fff == new & 0x0fff)
    }
}

#[cfg(test)]
fn peer_policy(
    peers: &[Peer],
    endpoints: &PacketEndpoints,
    scope: ScopeId,
    address: IpAddr,
    path: ReturnPath,
    now: Instant,
) -> PeerPolicy {
    if let Some(peer) = peers
        .iter()
        .find(|peer| peer.scope == scope && peer.address == address)
    {
        if peer.path == path && peer.conflict.is_none() {
            return PeerPolicy::default();
        }
        return PeerPolicy {
            retained: endpoints.retains_source(scope, address),
            output: peer.path != path,
            evict: None,
        };
    }
    PeerPolicy {
        // ponytail: reclamation scans only at the fixed 4096-peer ceiling; index if measured.
        evict: (peers.len() == PEERS)
            .then(|| {
                peers
                    .iter()
                    .enumerate()
                    .filter(|(_, peer)| {
                        peer.conflict.is_none_or(|last| {
                            now.saturating_duration_since(last) >= PEER_CONFLICT_HOLD
                        }) && !endpoints.retains_source(peer.scope, peer.address)
                    })
                    .min_by_key(|(_, peer)| peer.last_seen)
                    .map(|(index, _)| index)
            })
            .flatten(),
        ..Default::default()
    }
}

#[cfg(test)]
fn remember_peer(
    peers: &mut Vec<Peer>,
    scope: ScopeId,
    source: honk_netstack::ValidatedSource,
    path: ReturnPath,
    now: Instant,
    policy: PeerPolicy,
    pressure: &mut PressureCounters,
) -> bool {
    let address = source.src.ip();
    if address.is_unspecified() || address.is_multicast() || path.mac[0] & 1 != 0 {
        return false;
    }
    if source
        .tcp_flags
        .is_some_and(|flags| flags & wire::tcp::RST != 0)
    {
        return peers
            .iter()
            .find(|peer| peer.scope == scope && peer.address == address)
            .is_none_or(|peer| peer.path.same_identity(path) && peer.conflict.is_none());
    }
    let opens = source.protocol == wire::PROTO_UDP
        || source.tcp_flags.is_some_and(|flags| {
            flags & (wire::tcp::SYN | wire::tcp::ACK | wire::tcp::RST | wire::tcp::FIN)
                == wire::tcp::SYN
        });
    if let Some(peer) = peers
        .iter_mut()
        .find(|peer| peer.scope == scope && peer.address == address)
    {
        if !peer.path.same_identity(path) || peer.conflict.is_some() {
            if !opens || policy.retained {
                pressure.peer_conflict = pressure.peer_conflict.saturating_add(1);
                pressure.refused = true;
                return false;
            }
            if !peer
                .conflict
                .is_some_and(|last| now.saturating_duration_since(last) >= PEER_CONFLICT_HOLD)
            {
                peer.conflict = Some(now);
                pressure.peer_conflict = pressure.peer_conflict.saturating_add(1);
                pressure.refused = true;
                return false;
            }
            peer.conflict = None;
        }
        if !policy.output {
            peer.path = path;
        }
        if source
            .tcp_flags
            .is_none_or(|flags| flags & wire::tcp::RST == 0)
        {
            peer.last_seen = now;
        }
        return true;
    }
    if !opens {
        return true;
    }
    let peer = Peer {
        scope,
        address,
        path,
        last_seen: now,
        conflict: None,
    };
    if peers.len() == PEERS {
        let Some(index) = policy.evict else {
            pressure.peer_full = pressure.peer_full.saturating_add(1);
            pressure.refused = true;
            return false;
        };
        peers[index] = peer;
        pressure.peer_reclaimed = pressure.peer_reclaimed.saturating_add(1);
    } else {
        peers.push(peer);
    }
    true
}

#[cfg(test)]
pub(super) fn receive_endpoint(
    endpoints: &PacketEndpoints,
    peers: &mut Vec<Peer>,
    pressure: &mut PressureCounters,
    scope: ScopeId,
    packet: &[u8],
    now: Instant,
    path: ReturnPath,
) -> io::Result<PacketReceive> {
    let policy = match wire::parse_ip(packet) {
        Ok(ip)
            if ip.proto == wire::PROTO_TCP
                && packet[ip.payload.clone()]
                    .get(13)
                    .is_some_and(|flags| flags & wire::tcp::RST != 0) =>
        {
            PeerPolicy::default()
        }
        Ok(ip) if matches!(ip.proto, wire::PROTO_TCP | wire::PROTO_UDP) => {
            peer_policy(peers, endpoints, scope, ip.src, path, now)
        }
        Err(wire::ParseError::Fragment) => wire::packet_addresses(packet)
            .map(|(source, _)| peer_policy(peers, endpoints, scope, source, path, now))
            .unwrap_or_default(),
        _ => PeerPolicy::default(),
    };
    let check_output = policy.output;
    let mut policy = Some(policy);
    let on_source = |source, pending| {
        let mut policy = policy.take().expect("one completed source");
        policy.output = pending;
        remember_peer(peers, scope, source, path, now, policy, pressure)
    };
    let result = endpoints.receive_with_source(scope, packet, now, check_output, on_source);
    if result.as_ref().is_err_and(|error| {
        matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory
        )
    }) {
        pressure.endpoint_capacity = pressure.endpoint_capacity.saturating_add(1);
        pressure.refused = true;
    }
    result
}

#[cfg(test)]
pub(super) fn endpoint_return_path(peers: &[Peer], output: &OutputLease) -> Option<ReturnPath> {
    let (_, destination) = wire::packet_addresses(output.packet()).ok()?;
    peer_return_path(peers, output.scope(), destination)
}

#[cfg(test)]
pub(super) fn peer_return_path(
    peers: &[Peer],
    scope: ScopeId,
    destination: IpAddr,
) -> Option<ReturnPath> {
    peers
        .iter()
        .find(|peer| peer.scope == scope && peer.address == destination && peer.conflict.is_none())
        .map(|peer| peer.path)
}

pub(super) fn return_header(
    path: ReturnPath,
    source: [u8; 6],
    physical_ifindex: u32,
    ipv6: bool,
) -> io::Result<honk_datapath::l2::EthernetHeader> {
    LinkPath {
        physical_ifindex,
        vlan_tci: path.vlan_tci,
        vlan_proto: path.vlan_proto,
        vlan_count: path.vlan_count,
    }
    .header(source, path.mac, ipv6)
    .ok_or_else(|| io::Error::other("invalid Ethernet return path"))
}
