//! Bootstrap DNS resolution for proxy-server hostnames.
//!
//! Node dials must not depend on the regular DNS path: the system resolver
//! may itself be routed through honk (interception + DNS routing), so right
//! after a restart — before any node is reachable — resolving a proxy
//! server's domain can deadlock against the very nodes it is needed to
//! reach. dae solves this with `bootstrap_resolver`: a plain, direct DNS
//! server that honk queries itself on a bypass-marked socket.
//!
//! An embedded network resolver owns all nonliteral physical lookups when installed.
//! Otherwise [`resolve`] first offers the host to the installed [`NodeHostResolver`],
//! which claims hosts aliases and node hosts explicitly routed by `subtag()`
//! to a direct upstream. Unclaimed hosts use the configured bootstrap resolver,
//! then `/etc/hosts` and the first numeric `/etc/resolv.conf` nameserver.
//! Every DNS socket is bypass-marked; libc NSS/search-suffix resolution is
//! deliberately not used.

mod wire;
use honk_config::dns::DnsStrategy;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::time::{Instant, timeout_at};
pub(crate) use wire::parse_https_rr_ech;
use wire::*;

/// A direct DNS server used to resolve proxy-server hostnames.
#[derive(Debug, Clone, Copy)]
pub struct BootstrapResolver {
    server: SocketAddr,
    use_tcp: bool,
}

impl BootstrapResolver {
    /// Parse `8.8.8.8:53`, `udp://8.8.8.8:53` or `tcp://8.8.8.8:53`.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.is_empty() {
            return None;
        }
        let (use_tcp, rest) = match s.split_once("://") {
            Some((scheme, rest)) => (scheme.eq_ignore_ascii_case("tcp"), rest),
            None => (false, s),
        };
        let server: SocketAddr = rest.parse().ok()?;
        Some(Self { server, use_tcp })
    }
}

#[cfg(feature = "socket-protect")]
static FALLBACK: parking_lot::RwLock<Option<Arc<[SocketAddr]>>> = parking_lot::RwLock::new(None);

#[cfg(feature = "socket-protect")]
pub fn set_fallback_resolvers(resolvers: Vec<SocketAddr>) {
    let mut fallback = FALLBACK.write();
    *fallback = (!resolvers.is_empty()).then(|| resolvers.into());
    crate::tls::invalidate_ech_cache();
}

/// Active physical fallback DNS servers, IPv4-filtered when `disable_ipv6` is set.
#[cfg(feature = "socket-protect")]
pub fn fallback_resolvers() -> Vec<SocketAddr> {
    let ipv4_only = crate::util::ProtectPolicy::ipv4_only();
    FALLBACK
        .read()
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .copied()
        .filter(|addr| !ipv4_only || addr.is_ipv4())
        .collect()
}

static GLOBAL: RwLock<Option<BootstrapResolver>> = RwLock::new(None);

/// Install (or clear) the process-wide bootstrap resolver. Called by
/// honk-core at startup and on config reload.
pub fn set_global(resolver: Option<BootstrapResolver>) {
    let mut current = GLOBAL.write().unwrap();
    *current = resolver;
    crate::tls::invalidate_ech_cache();
}

/// Snapshot the process-wide resolver for compatibility callers that do not
/// already own a configuration generation.
pub fn global() -> Option<BootstrapResolver> {
    match GLOBAL.read() {
        Ok(resolver) => *resolver,
        Err(poisoned) => *poisoned.into_inner(),
    }
}

/// The configured bootstrap resolver's server address, if any. Also used
/// as the `direct` node's probe/urltest target: a plain directly-reachable
/// DNS server is exactly what direct-egress latency should be measured
/// against.
pub fn global_server() -> Option<SocketAddr> {
    GLOBAL.read().unwrap().map(|r| r.server)
}

/// An authoritative node server host lookup.
pub type NodeHostLookup = futures_util::future::BoxFuture<'static, io::Result<Vec<IpAddr>>>;

/// Blocking address lookup on the host's underlying network (e.g. Network.getAllByName).
/// The host must bound its own blocking call: expiration discards, but cannot interrupt, it.
#[cfg(feature = "socket-protect")]
pub type NetworkResolver = Arc<dyn Fn(&str) -> io::Result<Vec<IpAddr>> + Send + Sync>;

/// The active tunnel's physical family policy does not change client DNS records.
#[inline]
pub fn outbound_strategy(configured: DnsStrategy) -> DnsStrategy {
    #[cfg(feature = "socket-protect")]
    if crate::util::ProtectPolicy::ipv4_only() {
        return DnsStrategy::Ipv4Only;
    }
    configured
}

/// An installed host authority makes a failed network answer terminal.
#[inline]
pub fn has_network_resolver() -> bool {
    #[cfg(feature = "socket-protect")]
    return crate::util::ProtectPolicy::resolver().is_some();
    #[cfg(not(feature = "socket-protect"))]
    false
}

/// `None` means no host authority. Once selected, even an empty or failed
/// network answer is final; it must never resume the local DNS chain.
#[cfg(feature = "socket-protect")]
pub fn network_lookup(
    host: &str,
    strategy: DnsStrategy,
    deadline: Option<Instant>,
) -> Option<NodeHostLookup> {
    let (resolve, epoch) = crate::util::ProtectPolicy::resolver()?;
    if let Some(ip) = local_ip(host, strategy) {
        return Some(Box::pin(std::future::ready(ip.map(|ip| vec![ip]))));
    }
    let strategy = outbound_strategy(strategy);
    let host = host.to_owned();
    Some(Box::pin(async move {
        let deadline = deadline.unwrap_or_else(|| Instant::now() + QUERY_TIMEOUT);
        remaining(Some(deadline))?;
        // Keep capacity with the blocking operation, even if its waiter goes away.
        static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
        let result = timeout_at(deadline, async {
            let permit = SLOTS
                .acquire()
                .await
                .expect("network resolver semaphore stays open");
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                epoch.check()?;
                remaining(Some(deadline))?;
                resolve(&host)
            })
            .await
            .map_err(io::Error::other)?
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?;
        epoch.check()?;
        remaining(Some(deadline))?;
        let mut ips = result?;
        ips.retain(|&ip| {
            allowed(strategy, ip)
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && ip != std::net::Ipv4Addr::BROADCAST
        });
        if ips.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("underlying network returned no usable addresses for {strategy:?}"),
            ));
        }
        Ok(ips)
    }))
}

/// Resolves node server hosts that configured DNS rules claim.
pub trait NodeHostResolver: Send + Sync {
    /// `None` leaves `host` to the bootstrap resolver. A returned lookup is
    /// authoritative: its failure is the dial's failure.
    fn lookup(&self, host: &str) -> Option<NodeHostLookup>;
}

/// A matched HTTPS response from the configured encrypted DNS leaf.
pub type EchLookup = futures_util::future::BoxFuture<'static, io::Result<Vec<u8>>>;

/// Only an unconfigured generation may decline. Admission failures are terminal.
pub trait EchResolver: Send + Sync {
    /// Check policy without allocating a lookup or querying a later hop's name.
    fn required(&self) -> io::Result<bool> {
        Ok(true)
    }

    fn lookup(&self, host: &str) -> io::Result<Option<EchLookup>>;
}

static ECH_RESOLVER: parking_lot::RwLock<Option<Arc<dyn EchResolver>>> =
    parking_lot::RwLock::new(None);

pub fn set_ech_resolver(resolver: Option<Arc<dyn EchResolver>>) {
    let mut current = ECH_RESOLVER.write();
    let old = std::mem::replace(&mut *current, resolver);
    crate::tls::invalidate_ech_cache();
    drop(current);
    drop(old);
}

pub(crate) fn ech_required() -> io::Result<bool> {
    let resolver = ECH_RESOLVER.read().clone();
    resolver.map_or(Ok(false), |resolver| resolver.required())
}

pub(crate) fn ech_lookup(host: &str) -> io::Result<Option<EchLookup>> {
    let resolver = ECH_RESOLVER.read().clone();
    resolver.map_or(Ok(None), |resolver| resolver.lookup(host))
}

static NODE_HOSTS: RwLock<Option<Arc<dyn NodeHostResolver>>> = RwLock::new(None);

/// Install (or clear) the process-wide node host resolver alongside
/// [`set_global`].
pub fn set_node_host_resolver(resolver: Option<Arc<dyn NodeHostResolver>>) {
    *NODE_HOSTS
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = resolver;
}

/// Resolve `host` through the host network, else a claiming [`NodeHostResolver`], then the
/// configured bootstrap resolver, then `/etc/hosts` and bypass-marked queries
/// to the system nameserver.
pub async fn resolve(host: &str) -> io::Result<Vec<IpAddr>> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if local_ip(bare, DnsStrategy::Both).is_none() {
        #[cfg(feature = "socket-protect")]
        if let Some(lookup) = network_lookup(bare, DnsStrategy::Both, None) {
            return lookup.await;
        }
        let resolver = NODE_HOSTS
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(lookup) = resolver.and_then(|resolver| resolver.lookup(bare)) {
            let ips = lookup.await?;
            #[cfg(feature = "socket-protect")]
            if crate::util::ProtectPolicy::ipv4_only() {
                let mut ips = ips;
                ips.retain(IpAddr::is_ipv4);
                if ips.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "node host returned no IPv4 addresses",
                    ));
                }
                return Ok(ips);
            }
            return Ok(ips);
        }
    }
    resolve_with(global(), host).await
}

/// Resolve with an explicit resolver snapshot.
///
/// Generation-owned callers use this path so a later [`set_global`] cannot
/// change the resolver selected by an in-flight or lazily initialized dial.
pub async fn resolve_with(
    resolver: Option<BootstrapResolver>,
    host: &str,
) -> io::Result<Vec<IpAddr>> {
    Ok(resolve_records(
        resolver,
        host,
        DnsStrategy::Both,
        None,
        || std::future::ready(Ok(())),
        &|| Ok(()),
    )
    .await?
    .ips)
}

/// Resolve a probe target via an optional hook, falling back to bootstrap DNS
/// unless a host authority or local refusal terminated the lookup.
pub async fn resolve_probe_target(
    host: &str,
    port: u16,
    hook: Option<crate::alive::ResolveHook>,
) -> anyhow::Result<Vec<SocketAddr>> {
    let (epoch, authoritative) = (crate::util::current_network_epoch(), has_network_resolver());
    if let Some(hook) = hook {
        let answer = hook(host.to_owned(), port).await;
        epoch.check()?;
        match answer {
            Ok(addrs) if !addrs.is_empty() => return Ok(addrs),
            Ok(_) if authoritative => return Err(io::Error::from(io::ErrorKind::NotFound).into()),
            Err(err) if crate::fault::is_local_refusal(err.as_ref()) || authoritative => {
                return Err(err);
            }
            _ => tracing::debug!(host, "probe resolver gave no answer; bootstrap fallback"),
        }
    }
    let result = resolve(host).await;
    epoch.check()?;
    match result {
        Ok(ips) => Ok(ips.into_iter().map(|ip| (ip, port).into()).collect()),
        Err(err) if crate::fault::is_local_refusal(&err) || authoritative => Err(err.into()),
        Err(_) => Ok(Vec::new()),
    }
}

#[cfg(feature = "socket-protect")]
const NETWORK_RESOLVER_TTL_SECS: u32 = 30;

#[derive(Debug, Default)]
pub struct Records {
    pub ips: Vec<IpAddr>,
    pub min_ttl: Option<u32>,
    pub sort_by_strategy: bool,
}

fn allowed(strategy: DnsStrategy, ip: IpAddr) -> bool {
    match strategy {
        DnsStrategy::Ipv4Only => ip.is_ipv4(),
        DnsStrategy::Ipv6Only => ip.is_ipv6(),
        _ => true,
    }
}

/// A caller pin is private to this dial, never a shared DNS answer.
pub fn local_ip(host: &str, strategy: DnsStrategy) -> Option<io::Result<IpAddr>> {
    let configured = strategy;
    let strategy = outbound_strategy(configured);
    let host = host.trim_matches(['[', ']']);
    let ip = crate::runtime::pinned_server_address(host).or_else(|| host.parse().ok())?;
    Some(allowed(strategy, ip).then_some(ip).ok_or_else(|| {
        let error = io::Error::new(
            io::ErrorKind::NotFound,
            format!("bootstrap resolve '{host}' returned no addresses allowed by {strategy:?}"),
        );
        if allowed(configured, ip) {
            crate::util::ipv6_disabled_error(error)
        } else {
            error
        }
    }))
}

type Charge<'a> = &'a (dyn Fn() -> io::Result<()> + Sync);

fn terminal(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::QuotaExceeded || crate::util::socket_protection_terminal(error)
}

fn remaining(deadline: Option<Instant>) -> io::Result<()> {
    if deadline.is_some_and(|d| d <= Instant::now()) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

/// Admit one resolver round at a time. Charge each send (QuotaExceeded stops all fallback).
pub async fn resolve_records<F, G>(
    resolver: Option<BootstrapResolver>,
    host: &str,
    strategy: DnsStrategy,
    deadline: Option<Instant>,
    mut admit: impl FnMut() -> F,
    charge: Charge<'_>,
) -> io::Result<Records>
where
    F: Future<Output = io::Result<G>>,
{
    let host = host.trim_matches(['[', ']']);
    if let Some(ip) = local_ip(host, strategy) {
        return Ok(Records {
            ips: vec![ip?],
            ..Default::default()
        });
    }
    let epoch = crate::util::current_network_epoch();
    let strategy = outbound_strategy(strategy);
    #[cfg(feature = "socket-protect")]
    if let Some(lookup) = network_lookup(host, strategy, deadline) {
        return Ok(Records {
            ips: lookup.await?,
            min_ttl: Some(NETWORK_RESOLVER_TTL_SECS),
            sort_by_strategy: true,
        });
    }
    let servers = resolver.into_iter();
    #[cfg(feature = "socket-protect")]
    let fallback = FALLBACK.read().clone();
    #[cfg(feature = "socket-protect")]
    let servers = servers
        .chain(
            fallback
                .iter()
                .flat_map(|list| list.iter().copied().map(udp)),
        )
        .filter(|s| !crate::util::ProtectPolicy::ipv4_only() || s.server.is_ipv4());
    let mut last_error = None;
    for server in servers {
        remaining(deadline)?;
        let _guard = admit().await?;
        epoch.check()?;
        let error = match server.round(deadline, charge).query(host, strategy).await {
            Ok(records) if !records.ips.is_empty() => return Ok(records),
            Ok(_) => io::Error::new(
                io::ErrorKind::NotFound,
                "bootstrap resolver returned no usable addresses",
            ),
            Err(e) if terminal(&e) || e.kind() == io::ErrorKind::InvalidInput => return Err(e),
            Err(e) => e,
        };
        tracing::debug!(?error, host, "bootstrap resolver gave no usable answer");
        last_error = Some(error);
    }
    epoch.check()?;
    if let Ok(contents) = tokio::fs::read_to_string("/etc/hosts").await {
        epoch.check()?;
        let mut ips = hosts_addresses(&contents, host);
        ips.retain(|ip| allowed(strategy, *ip));
        if !ips.is_empty() {
            if let Some(mut observation) =
                LookupObservation::start(host, "UNKNOWN", LookupOrigin::Hosts)
            {
                observation.finish(Ok::<_, &io::Error>(ips.iter().copied()));
            }
            return Ok(Records {
                ips,
                sort_by_strategy: true,
                ..Default::default()
            });
        }
    }
    remaining(deadline)?;
    epoch.check()?;
    let system = system_nameserver().await;
    remaining(deadline)?;
    // A missing resolv.conf is not a new lookup failure (notably on Android).
    let Some(server) = system else {
        return Err(last_error.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "no DNS resolver available")
        }));
    };
    let _guard = admit().await?;
    epoch.check()?;
    let records = server.round(deadline, charge).query(host, strategy).await?;
    if records.ips.is_empty() {
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok(records)
}

fn hosts_addresses(contents: &str, host: &str) -> Vec<IpAddr> {
    let mut addrs = Vec::new();
    let host = host.trim_end_matches('.');
    for line in contents.lines() {
        let mut fields = line
            .split('#')
            .next()
            .unwrap_or("")
            .split_ascii_whitespace();
        let Some(ip) = fields.next().and_then(|ip| ip.parse::<IpAddr>().ok()) else {
            continue;
        };
        if fields.any(|name| name.trim_end_matches('.').eq_ignore_ascii_case(host))
            && !addrs.contains(&ip)
        {
            addrs.push(ip);
        }
    }
    addrs
}

const QUERY_TIMEOUT: Duration = Duration::from_secs(3);

struct Round<'a> {
    resolver: BootstrapResolver,
    deadline: Instant,
    charge: Charge<'a>,
}

impl BootstrapResolver {
    fn round(self, deadline: Option<Instant>, charge: Charge<'_>) -> Round<'_> {
        let cap = Instant::now() + QUERY_TIMEOUT;
        Round {
            resolver: self,
            deadline: deadline.map_or(cap, |d| d.min(cap)),
            charge,
        }
    }

    /// Direct A and AAAA queries without resolver fallback.
    pub async fn query(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        let strategy = outbound_strategy(DnsStrategy::Both);
        #[cfg(feature = "socket-protect")]
        if let Some(lookup) = network_lookup(host, strategy, None) {
            return lookup.await;
        }
        Ok(self
            .round(None, &|| Ok(()))
            .query(host, strategy)
            .await?
            .ips)
    }
}

impl Round<'_> {
    async fn query(&self, host: &str, strategy: DnsStrategy) -> io::Result<Records> {
        let (preferred, alternate) = match strategy {
            DnsStrategy::Ipv4Only => return self.query_family(host, 1).await,
            DnsStrategy::Ipv6Only => return self.query_family(host, 28).await,
            DnsStrategy::PreferIpv6 => (28, 1),
            _ => (1, 28),
        };
        let mut primary = std::pin::pin!(self.query_family(host, preferred));
        let mut secondary = std::pin::pin!(self.query_family(host, alternate));
        let (first, other, primary_first) = tokio::select! {
            biased;
            result = &mut primary => (result, secondary, true),
            result = &mut secondary => (result, primary, false),
        };
        if first.as_ref().is_err_and(terminal) {
            return first;
        }
        let second = if first.as_ref().is_ok_and(|r| !r.ips.is_empty()) {
            let grace = Duration::from_millis(if primary_first { 500 } else { 1000 });
            tokio::select! {
                biased;
                _ = tokio::time::sleep(grace) => Ok(Records::default()),
                result = other => result,
            }
        } else {
            other.await
        };
        if second.as_ref().is_err_and(terminal) {
            return second;
        }
        match if primary_first {
            (first, second)
        } else {
            (second, first)
        } {
            (Ok(mut a), Ok(b)) => {
                a.ips.extend(b.ips);
                a.min_ttl = a.min_ttl.into_iter().chain(b.min_ttl).min();
                Ok(a)
            }
            (Ok(a), _) | (_, Ok(a)) => Ok(a),
            (Err(e), _) => Err(e),
        }
    }

    async fn query_family(&self, host: &str, qtype: u16) -> io::Result<Records> {
        let mut observation = self.observe(host, qtype);
        let child = observation.as_ref().map(LookupObservation::child);
        let result = async {
            let msg = self.query_raw(host, qtype, observation.as_mut()).await?;
            parse_answers(&msg, qtype)
        };
        let result = match child {
            Some(child) => child.scope(result).await,
            None => result.await,
        };
        if let Some(observation) = &mut observation {
            observation.finish(result.as_ref().map(|r| r.ips.iter().copied()));
        }
        result
    }

    fn observe(&self, host: &str, qtype: u16) -> Option<LookupObservation> {
        let transport = if self.resolver.use_tcp { "tcp" } else { "udp" };
        LookupObservation::start(
            host,
            qtype_name(qtype),
            LookupOrigin::Upstream(self.resolver.server, transport),
        )
    }

    fn charge(&self) -> io::Result<()> {
        remaining(Some(self.deadline))?;
        (self.charge)()
    }

    async fn query_raw(
        &self,
        host: &str,
        qtype: u16,
        observation: Option<&mut LookupObservation>,
    ) -> io::Result<Vec<u8>> {
        let query = build_query(host, qtype)?;
        timeout_at(self.deadline, async {
            remaining(Some(self.deadline))?;
            if !self.resolver.use_tcp {
                let response = self.exchange_udp(&query).await?;
                if response[2] & 2 == 0 {
                    return Ok(response);
                }
                if let Some(observation) = observation {
                    observation.data.upstream_transport = Some("tcp");
                    observation.data.carrier_transport = Some("tcp");
                }
            }
            self.exchange_tcp(&query).await
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)?
    }

    async fn exchange_tcp(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        self.charge()?;
        let mut stream = crate::util::connect_marked_addr_observed(
            self.resolver.server,
            Some(crate::util::bypass_mark()),
            self.deadline.saturating_duration_since(Instant::now()),
            crate::util::TcpPeer::Resolver,
        )
        .await?;
        stream
            .write_u16(u16::try_from(query.len()).map_err(|_| bad())?)
            .await?;
        stream.write_all(query).await?;
        let frame = async {
            let mut buf = vec![0; usize::from(stream.read_u16().await?)];
            stream.read_exact(&mut buf).await?;
            if !answers_query(query, &buf) || buf[2] & 2 != 0 {
                return Err(bad());
            }
            Ok(buf)
        };
        frame.await.map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                bad()
            } else {
                e
            }
        })
    }

    async fn exchange_udp(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        let server = self.resolver.server;
        let socket =
            crate::util::udp_bind_tokio_for_peer(server, crate::util::current_network_epoch())
                .await?;
        socket.connect(server).await?;
        let start = Instant::now();
        let mut buf = [0; 1501];
        for ms in [400, 1200, 3000] {
            self.charge()?;
            socket.send(query).await?;
            let until = self.deadline.min(start + Duration::from_millis(ms));
            let mut timer = std::pin::pin!(tokio::time::sleep_until(until));
            loop {
                tokio::select! {
                    biased;
                    _ = &mut timer => break,
                    n = socket.recv(&mut buf) => {
                        let n = n?;
                        if n < buf.len() && answers_query(query, &buf[..n]) {
                            return Ok(buf[..n].to_vec());
                        }
                    }
                }
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }
}

fn udp(server: SocketAddr) -> BootstrapResolver {
    BootstrapResolver {
        server,
        use_tcp: false,
    }
}

async fn system_nameserver() -> Option<BootstrapResolver> {
    #[cfg(test)]
    if let Ok(server) = tests::SYSTEM_NAMESERVER.try_with(|server| *server) {
        return server;
    }
    tokio::fs::read_to_string("/etc/resolv.conf")
        .await
        .ok()?
        .lines()
        .find_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            if fields.next()? != "nameserver" {
                return None;
            }
            let ip: IpAddr = fields.next()?.parse().ok()?;
            #[cfg(feature = "socket-protect")]
            if crate::util::ProtectPolicy::ipv4_only() && !ip.is_ipv4() {
                return None;
            }
            Some(udp(SocketAddr::new(ip, 53)))
        })
}

/// Look up ECHConfigList via HTTPS records without invoking node-host rules.
pub async fn query_ech_config(host: &str) -> io::Result<Option<(Vec<u8>, u32)>> {
    // An address-only host API cannot query HTTPS records. Do not discover
    // optional ECH via an unapproved DNS socket on another network.
    #[cfg(feature = "socket-protect")]
    if crate::util::ProtectPolicy::resolver().is_some() {
        return Ok(None);
    }
    let host = host.trim_matches(['[', ']']);
    if host.parse::<IpAddr>().is_ok() {
        return Ok(None);
    }
    let configured = global();
    #[cfg(feature = "socket-protect")]
    let fallback = FALLBACK.read().clone();
    #[cfg(not(feature = "socket-protect"))]
    let fallback: Option<Arc<[SocketAddr]>> = None;
    #[cfg(feature = "socket-protect")]
    let ipv4_only = crate::util::ProtectPolicy::ipv4_only();
    #[cfg(not(feature = "socket-protect"))]
    let ipv4_only = false;
    let mut last_error = None;
    if let Some(servers) = fallback {
        for resolver in configured
            .into_iter()
            .chain(servers.iter().copied().map(udp))
            .filter(|s| !ipv4_only || s.server.is_ipv4())
        {
            match query_ech_with(resolver, host).await {
                Ok(answer) => return Ok(answer),
                Err(e) if terminal(&e) => return Err(e),
                Err(e) => last_error = Some(e),
            }
        }
    } else if let Some(resolver) = configured.filter(|s| !ipv4_only || s.server.is_ipv4()) {
        return query_ech_with(resolver, host).await;
    }
    match system_nameserver().await {
        Some(server) => query_ech_with(server, host).await,
        None => Err(last_error.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "no ECH bootstrap resolver")
        })),
    }
}

async fn query_ech_with(
    resolver: BootstrapResolver,
    host: &str,
) -> io::Result<Option<(Vec<u8>, u32)>> {
    let round = resolver.round(None, &|| Ok(()));
    let mut observation = round.observe(host, QTYPE_HTTPS);
    let child = observation.as_ref().map(LookupObservation::child);
    let operation = round.query_raw(host, QTYPE_HTTPS, observation.as_mut());
    let result = match child {
        Some(child) => child.scope(operation).await,
        None => operation.await,
    };
    if let Some(observation) = &mut observation {
        observation.finish(result.as_ref().map(|_| std::iter::empty()));
    }
    parse_https_rr_ech(&result?)
}

/// Human-readable qtype name for logs and flow observations.
pub fn qtype_name(qtype: u16) -> &'static str {
    match qtype {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        65 => "HTTPS",
        _ => "UNKNOWN",
    }
}

/// Where an observed lookup's answer comes from.
enum LookupOrigin {
    /// `/etc/hosts`, without a DNS exchange.
    Hosts,
    /// A bypass-marked exchange with this nameserver over this transport.
    Upstream(SocketAddr, &'static str),
}

struct LookupObservation {
    observer: crate::runtime::flow_observation::FlowObserver,
    data: crate::runtime::flow_observation::DnsLookup,
    finished: bool,
}

impl LookupObservation {
    fn start(host: &str, qtype: &str, origin: LookupOrigin) -> Option<Self> {
        use crate::runtime::flow_observation::{DnsLookup, FlowEvent, current};
        let observer = current()?;
        if host.is_empty() || host.len() > 253 {
            observer.publish(FlowEvent::Gap(
                crate::runtime::flow_observation::GapReason::Redacted,
            ));
            return None;
        }
        let context = observer.context();
        let (source, upstream) = match origin {
            LookupOrigin::Hosts => ("hosts", None),
            LookupOrigin::Upstream(address, transport) => ("upstream", Some((address, transport))),
        };
        let data = DnsLookup {
            lookup_id: uuid::Uuid::new_v4(),
            parent_lookup_id: context.lookup_id,
            attempt_id: context.attempt_id,
            purpose: context.dns_purpose,
            name: host.to_owned(),
            qtype: qtype.to_owned(),
            source,
            upstream_transport: upstream.map(|(_, transport)| transport),
            carrier_transport: upstream.map(|(_, transport)| transport),
            cache: "bypass",
            cache_entry_id: None,
            upstream: upstream.map(|(address, _)| address.to_string()),
            route_evaluation_ids: Vec::new(),
            status: "started",
            addresses: Vec::new(),
            selected_ip: None,
            error: None,
        };
        observer.publish(FlowEvent::Dns(data.clone()));
        Some(Self {
            observer,
            data,
            finished: false,
        })
    }

    fn child(&self) -> crate::runtime::flow_observation::FlowObserver {
        let mut context = self.observer.context();
        context.lookup_id = Some(self.data.lookup_id);
        self.observer.with_context(context)
    }

    fn finish<I: Iterator<Item = IpAddr>>(&mut self, result: Result<I, &io::Error>) {
        use crate::runtime::flow_observation::FlowEvent;
        self.finished = true;
        match result {
            Ok(addresses) => {
                self.data.status = "succeeded";
                for address in addresses {
                    if self.data.addresses.contains(&address) {
                        continue;
                    }
                    if self.data.addresses.len() == 32 {
                        self.observer.publish(FlowEvent::Gap(
                            crate::runtime::flow_observation::GapReason::BufferOverflow,
                        ));
                        break;
                    }
                    self.data.addresses.push(address);
                }
            }
            Err(error) => {
                self.data.status = "failed";
                self.data.error = Some(if error.kind() == io::ErrorKind::TimedOut {
                    "timeout"
                } else {
                    "resolution_failed"
                });
            }
        }
        self.observer.publish(FlowEvent::Dns(self.data.clone()));
    }
}

impl Drop for LookupObservation {
    fn drop(&mut self) {
        if !self.finished {
            self.data.status = "cancelled";
            self.data.error = Some("cancelled");
            self.observer
                .publish(crate::runtime::flow_observation::FlowEvent::Dns(
                    self.data.clone(),
                ));
        }
    }
}

#[cfg(test)]
pub(crate) fn run_global_test_in_child(name: &str) -> bool {
    const CHILD: &str = "HONK_GLOBAL_BOOTSTRAP_TEST_CHILD";
    if std::env::var(CHILD).as_deref() == Ok(name) {
        return false;
    }
    // Ordinary resolver consumers do not take a test mutex around the global.
    let executable = std::env::current_exe().unwrap();
    let listed = std::process::Command::new(&executable)
        .args(["--exact", name, "--list", "--format", "terse"])
        .output()
        .unwrap();
    assert!(listed.status.success());
    assert_eq!(
        String::from_utf8(listed.stdout).unwrap().trim(),
        format!("{name}: test")
    );
    let status = std::process::Command::new(executable)
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(CHILD, name)
        .status()
        .unwrap();
    assert!(status.success());
    true
}

#[cfg(test)]
mod tests;
