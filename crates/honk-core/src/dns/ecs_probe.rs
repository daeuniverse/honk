use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::time::Duration;

use futures::{StreamExt, stream};
use honk_config::dns::{DnsClientSubnet, DnsConfig};
use ipnet::Ipv4Net;
use nix::sys::socket::{
    ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, setsockopt, sockopt,
};
use tokio::io::Interest;
use tracing::{debug, info, warn};

const PROBE_PORT: u16 = 33434;
const PROBES_PER_TTL: u16 = 3;
const ICMP_TIME_EXCEEDED: u8 = 11;
const ICMP_TTL_EXCEEDED: u8 = 0;
const MAX_PROBE_TTL: u32 = 12;
const HOP_TIMEOUT: Duration = Duration::from_millis(150);
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) async fn discover(
    targets: impl IntoIterator<Item = Ipv4Addr>,
) -> BTreeMap<Ipv4Addr, Ipv4Net> {
    probe_targets(targets, first_public_hop).await
}

async fn probe_targets<F, Fut>(
    targets: impl IntoIterator<Item = Ipv4Addr>,
    probe: F,
) -> BTreeMap<Ipv4Addr, Ipv4Net>
where
    F: Fn(Ipv4Addr) -> Fut,
    Fut: Future<Output = io::Result<Option<Ipv4Addr>>>,
{
    let deadline = tokio::time::sleep(PROBE_TIMEOUT);
    tokio::pin!(deadline);
    let targets: BTreeSet<_> = targets.into_iter().collect();
    let mut pending = stream::iter(targets)
        .map(|target| {
            let result = probe(target);
            async move { (target, result.await) }
        })
        .buffer_unordered(2);
    let mut prefixes = BTreeMap::new();
    loop {
        let next = tokio::select! {
            biased;
            () = &mut deadline => { warn!("DNS client subnet inference timed out; unfinished targets disabled"); break; }
            next = pending.next() => next,
        };
        match next {
            Some((target, Ok(Some(hop)))) => {
                prefixes.insert(
                    target,
                    Ipv4Net::new(hop, 24).expect("valid IPv4 prefix").trunc(),
                );
            }
            Some((target, Ok(None))) => {
                warn!(%target, "DNS client subnet inference found no public hop; ECS disabled")
            }
            Some((target, Err(error))) => {
                warn!(%target, %error, "DNS client subnet inference failed; ECS disabled")
            }
            None => break,
        }
    }
    prefixes
}

pub(crate) fn targets(dns: &DnsConfig) -> BTreeSet<Ipv4Addr> {
    use honk_config::dns::pipeline::{Ecs, RuleTable, StageExpr};
    fn table(t: &RuleTable, out: &mut BTreeSet<Ipv4Addr>) {
        for chain in t.rules.iter().map(|r| &r.target).chain(t.fallback.iter()) {
            stages(chain, out);
        }
    }
    fn stages(chain: &[StageExpr], out: &mut BTreeSet<Ipv4Addr>) {
        for stage in chain {
            match stage {
                StageExpr::Ecs(Ecs::Auto(ip)) => {
                    out.insert(*ip);
                }
                StageExpr::Fallback(b) | StageExpr::Parallel(b) => {
                    for branch in &b.branches {
                        stages(branch, out);
                    }
                }
                StageExpr::Response(t) => table(t, out),
                _ => {}
            }
        }
    }
    let mut out = BTreeSet::new();
    if let Ok(Some(DnsClientSubnet::Auto { target })) = dns.client_subnet_mode() {
        out.insert(target);
    }
    for t in dns.routing.flat.iter().chain(dns.node_host.iter()) {
        table(t, &mut out);
    }
    if let Some(r) = &dns.resolver {
        for (_, chain) in &r.0 {
            stages(chain, &mut out);
        }
    }
    out
}

pub(crate) fn known_prefixes(dns: &DnsConfig) -> std::sync::Arc<super::runtime::Prefixes> {
    let mut map = BTreeMap::new();
    if let Ok(Some(DnsClientSubnet::Auto { target })) = dns.client_subnet_mode()
        && let Some(net) = dns.resolved_client_subnet
    {
        map.insert(target, net);
    }
    std::sync::Arc::new(map)
}

pub(crate) async fn resolve_client_subnet(
    dns: &mut DnsConfig,
) -> std::sync::Arc<super::runtime::Prefixes> {
    let targets = targets(dns);
    let prefixes = if targets.is_empty() {
        BTreeMap::new()
    } else {
        discover(targets).await
    };
    let previous = dns.resolved_client_subnet;
    dns.resolved_client_subnet = match dns.client_subnet_mode() {
        Ok(Some(DnsClientSubnet::Preset(n))) => Some(n),
        Ok(Some(DnsClientSubnet::Auto { target })) => prefixes.get(&target).copied(),
        _ => None,
    };
    if let Some(n) = dns.resolved_client_subnet {
        if previous == Some(n) {
            debug!(client_subnet=%n,"DNS client subnet enabled");
        } else {
            info!(client_subnet=%n,"DNS client subnet enabled");
        }
    }
    std::sync::Arc::new(prefixes)
}

async fn first_public_hop(target: Ipv4Addr) -> io::Result<Option<Ipv4Addr>> {
    let route_socket = probe_socket(target, PROBE_PORT).await?;
    if let SocketAddr::V4(local) = route_socket.local_addr()?
        && is_public_ipv4(*local.ip())
    {
        return Ok(Some(*local.ip()));
    }

    for ttl in 1..=MAX_PROBE_TTL {
        // Vary the UDP flow so one ICMP-silent ECMP path cannot promote a later backbone hop.
        let port = PROBE_PORT + (ttl as u16 - 1) * PROBES_PER_TTL;
        let replies = tokio::join!(
            probe_hop(target, port, ttl),
            probe_hop(target, port + 1, ttl),
            probe_hop(target, port + 2, ttl),
        );
        if let Some(address) = select_hop_reply([replies.0, replies.1, replies.2])? {
            return Ok(Some(address));
        }
    }
    Ok(None)
}
fn select_hop_reply(replies: [io::Result<Option<HopReply>>; 3]) -> io::Result<Option<Ipv4Addr>> {
    let mut first = None;
    let mut ok = false;
    for reply in replies {
        match reply {
            Ok(Some(HopReply::Public(address))) => return Ok(Some(address)),
            Ok(_) => ok = true,
            Err(error) => {
                first.get_or_insert(error);
            }
        }
    }
    if ok {
        Ok(None)
    } else {
        Err(first.expect("three failed probes"))
    }
}

async fn probe_socket(target: Ipv4Addr, port: u16) -> io::Result<std::net::UdpSocket> {
    let socket = honk_outbound::util::udp_bind_for_peer(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddrV4::new(target, port).into(),
    )
    .await?;
    setsockopt(&socket, sockopt::Ipv4RecvErr, &true).map_err(io::Error::from)?;
    socket.connect(SocketAddrV4::new(target, port))?;
    Ok(socket)
}

async fn probe_hop(target: Ipv4Addr, port: u16, ttl: u32) -> io::Result<Option<HopReply>> {
    let socket = probe_socket(target, port).await?;
    socket.set_ttl(ttl)?;
    let socket = tokio::net::UdpSocket::from_std(socket)?;
    socket.send(&[0]).await?;
    match tokio::time::timeout(
        HOP_TIMEOUT,
        socket.async_io(Interest::ERROR, || recv_hop(socket.as_raw_fd())),
    )
    .await
    {
        Ok(Ok(reply)) => Ok(Some(reply)),
        Ok(Err(error)) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Ok(Err(error)) => Err(error),
        Err(_) => Ok(None),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HopReply {
    Public(Ipv4Addr),
    Other,
}

fn recv_hop(fd: std::os::fd::RawFd) -> io::Result<HopReply> {
    let mut payload = [0_u8; 1];
    let mut iov = [IoSliceMut::new(&mut payload)];
    let mut cmsg = nix::cmsg_space!(libc::sock_extended_err, libc::sockaddr_in);
    let message = recvmsg::<SockaddrStorage>(
        fd,
        &mut iov,
        Some(&mut cmsg),
        MsgFlags::MSG_ERRQUEUE | MsgFlags::MSG_DONTWAIT,
    )
    .map_err(io::Error::from)?;

    for control in message.cmsgs().map_err(io::Error::from)? {
        if let ControlMessageOwned::Ipv4RecvErr(error, Some(offender)) = control
            && error.ee_origin == libc::SO_EE_ORIGIN_ICMP
            && error.ee_type == ICMP_TIME_EXCEEDED
            && error.ee_code == ICMP_TTL_EXCEEDED
        {
            let address = Ipv4Addr::from(offender.sin_addr.s_addr.to_ne_bytes());
            return Ok(if is_public_ipv4(address) {
                HopReply::Public(address)
            } else {
                HopReply::Other
            });
        }
    }
    Ok(HopReply::Other)
}

fn is_public_ipv4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !(a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224)
}
#[test]
fn hop_replies_choose_public_or_the_first_precise_error() {
    let ip = Ipv4Addr::new(1, 2, 3, 4);
    let err = || io::Error::from(io::ErrorKind::PermissionDenied);
    assert_eq!(
        select_hop_reply([Err(err()), Ok(Some(HopReply::Public(ip))), Ok(None)]).unwrap(),
        Some(ip)
    );
    assert_eq!(
        select_hop_reply([Err(err()), Ok(Some(HopReply::Other)), Ok(None)]).unwrap(),
        None
    );
    assert_eq!(
        select_hop_reply([
            Err(err()),
            Err(io::Error::other("second")),
            Err(io::Error::other("third"))
        ])
        .unwrap_err()
        .kind(),
        io::ErrorKind::PermissionDenied
    );
}
#[test]
fn public_hop_filter_is_conservative() {
    for private in [
        "10.0.0.1",
        "100.64.0.1",
        "172.16.0.1",
        "192.168.0.1",
        "198.18.0.1",
        "203.0.113.1",
        "224.0.0.1",
    ] {
        assert!(!is_public_ipv4(private.parse().unwrap()), "{private}");
    }
    assert!(is_public_ipv4("1.1.1.1".parse().unwrap()));
}

#[cfg(all(test, feature = "socket-protect"))]
#[tokio::test]
async fn network_policy_refuses_ecs_probe() {
    if crate::test_support::run_exact_in_child(
        "HONK_SOCKET_PROTECT_TEST_CHILD",
        "dns::ecs_probe::network_policy_refuses_ecs_probe",
    ) {
        return;
    }
    let calls = crate::test_support::socket_protect::recorder(true);
    let e = first_public_hop(Ipv4Addr::new(192, 0, 2, 1))
        .await
        .unwrap_err();
    assert!(honk_outbound::util::socket_protection_refused(&e));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn batch_deduplicates_and_shares_deadline_across_two_active_targets() {
    use std::cell::Cell;
    let a = Ipv4Addr::new(192, 0, 2, 1);
    let b = Ipv4Addr::new(192, 0, 2, 2);
    let c = Ipv4Addr::new(192, 0, 2, 3);
    let active = Cell::new(0);
    let calls = Cell::new(0);
    let start = tokio::time::Instant::now();
    let result = probe_targets([c, b, a, b], |ip| {
        let (active, calls) = (&active, &calls);
        async move {
            calls.set(calls.get() + 1);
            active.set(active.get() + 1);
            assert!(active.get() <= 2);
            tokio::time::sleep(Duration::from_millis(if ip == a { 1500 } else { 3000 })).await;
            active.set(active.get() - 1);
            Ok(Some(ip))
        }
    })
    .await;
    assert_eq!(calls.get(), 3);
    assert_eq!(result.keys().copied().collect::<Vec<_>>(), [a]);
    assert_eq!(start.elapsed(), PROBE_TIMEOUT);
}
