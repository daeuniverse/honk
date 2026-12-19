use super::*;
use honk_outbound::alive::{
    HealthMeasurement, HealthObservation, ProbeMeasurement, UdpProbeDomains,
};
use honk_outbound::fault::{LocalRefusal, is_local_refusal, local_refusal};
use honk_outbound::group::ScoreTarget;
use honk_outbound::proxy::PacketOutbound as _;
use honk_outbound::util::{NetworkEpoch, current_network_epoch};

pub(super) mod http;

fn target_family(addr: SocketAddr) -> IpVersion {
    if addr.is_ipv6() {
        IpVersion::V6
    } else {
        IpVersion::V4
    }
}

async fn close_ephemeral(
    guard: Option<honk_outbound::runtime::EphemeralRuntimeGuard>,
    cancel: &honk_outbound::alive::ProbeCancellation,
) {
    if let Some(mut guard) = guard
        && guard.close().await.is_err()
    {
        cancel.report_cleanup_failure();
    }
}

/// Default DNS target for UDP health checks when `udp_check_dns` is unset
/// or unresolvable without host authority (dae semantics: plain `8.8.8.8:53`).
pub(super) const DEFAULT_UDP_CHECK_DNS: SocketAddr = SocketAddr::V4(std::net::SocketAddrV4::new(
    std::net::Ipv4Addr::new(8, 8, 8, 8),
    53,
));

#[derive(Clone)]
pub(super) struct QuicScoreTarget {
    pub(in crate::control) addr: SocketAddr,
    host: String,
    pub(in crate::control) identity: ScoreTarget,
    config: Arc<honk_outbound::quic::QuicClientConfig>,
}

/// Single-flight within a network. Swapping the cell lets a new network
/// proceed without waiting for an old host lookup, even if it is blocked.
struct ProbeTargetCache<T> {
    cell: parking_lot::Mutex<(Option<NetworkEpoch>, Arc<tokio::sync::OnceCell<T>>)>,
}

impl<T: Clone> ProbeTargetCache<T> {
    fn new(domain: bool, value: Option<T>) -> Self {
        Self {
            cell: parking_lot::Mutex::new((
                domain.then(current_network_epoch),
                Arc::new(tokio::sync::OnceCell::new_with(value)),
            )),
        }
    }

    fn cached(&self) -> Option<T> {
        let (epoch, cell) = &*self.cell.lock();
        if epoch.is_some_and(|e| !e.is_current()) {
            return None;
        }
        cell.get().cloned()
    }

    async fn resolve<F: Future<Output = anyhow::Result<T>>>(
        &self,
        init: impl FnOnce() -> F,
    ) -> anyhow::Result<T> {
        let (epoch, cell) = {
            let mut slot = self.cell.lock();
            if slot.0.is_some_and(|e| !e.is_current()) {
                *slot = (Some(current_network_epoch()), Arc::default());
            }
            slot.clone()
        };
        let result = cell
            .get_or_try_init(|| async {
                let value = init().await?;
                if let Some(epoch) = epoch {
                    epoch.check()?;
                }
                Ok::<_, anyhow::Error>(value)
            })
            .await?;
        if let Some(epoch) = epoch {
            epoch.check()?;
        }
        Ok(result.clone())
    }
}

pub(super) struct QuicScoreProbeTarget {
    url: String,
    port: Option<u16>,
    resolver: Option<crate::outbound::ResolveHook>,
    /// `Err` holds the reason QUIC probes are disabled.
    resolved: ProbeTargetCache<Result<Arc<QuicScoreTarget>, &'static str>>,
    /// Whether the applied configuration has a Score group; the target is
    /// built at startup, so a reload only changes this. Held while
    /// publishing, so a probe cannot republish what a reload just cleared.
    needed: parking_lot::Mutex<bool>,
    degradations: Arc<crate::degradations::Degradations>,
}

impl QuicScoreProbeTarget {
    pub(super) fn new(
        url: String,
        resolver: Option<crate::outbound::ResolveHook>,
        degradations: Arc<crate::degradations::Degradations>,
        needed: bool,
    ) -> Self {
        let parsed = honk_config::check::decode_health_http_target(&url)
            .ok()
            .filter(|_| url.trim().starts_with("https://"));
        let port = parsed.as_ref().map(|target| target.port());
        let domain =
            parsed.is_some_and(|target| target.host().parse::<std::net::IpAddr>().is_err());
        let target = Self {
            url,
            port,
            resolver,
            resolved: ProbeTargetCache::new(domain, None),
            needed: parking_lot::Mutex::new(needed),
            degradations,
        };
        target.report();
        target
    }

    pub(super) fn is_needed(&self) -> bool {
        *self.needed.lock()
    }

    pub(super) async fn resolve(&self) -> anyhow::Result<Option<Arc<QuicScoreTarget>>> {
        let target = self
            .resolved
            .resolve(|| async {
                resolve_quic_score_target(&self.url, self.resolver.clone())
                    .await
                    .map(|result| result.map(Arc::new))
            })
            .await?;
        // Recovery on a new network must clear the preceding degradation.
        self.report();
        Ok(target.ok())
    }

    pub(super) fn set_needed(&self, needed: bool) {
        let mut current = self.needed.lock();
        *current = needed;
        self.publish(needed);
    }

    fn report(&self) {
        let needed = self.needed.lock();
        self.publish(*needed);
    }

    /// A URL that cannot carry a QUIC probe is never resolved, so it is known
    /// from the start; any other reason once resolution settles.
    fn publish(&self, needed: bool) {
        let component = crate::degradations::Component::QuicProbe;
        let disabled = if self.port.is_none() {
            Some("unsupported_url")
        } else {
            self.resolved.cached().and_then(Result::err)
        };
        match disabled.filter(|_| needed) {
            Some(reason) => self
                .degradations
                .set(component, quic_probe_disabled(reason)),
            None => self.degradations.clear(component),
        }
    }
}

/// Whether the applied configuration contains at least one Score group.
pub(super) fn needs_quic_probe(config: &Config) -> bool {
    config
        .groups
        .iter()
        .any(|group| group.policy == honk_config::node::GroupPolicy::Score)
}

/// First configured `tcp_check_url`, bound at startup even when dormant so a
/// reload introducing the first Score group activates QUIC probes immediately.
pub(super) fn quic_probe_url(config: &Config) -> Option<String> {
    config
        .global
        .tcp_check_url
        .first()
        .filter(|url| !url.is_empty())
        .cloned()
}

fn quic_probe_disabled(reason: &'static str) -> crate::degradations::Issue {
    crate::degradations::Issue {
        code: "quic_probe_disabled",
        message: "Score QUIC probes are disabled; node scores use other probes only.",
        reason,
    }
}

pub(super) struct UdpDnsProbeTarget {
    raws: Vec<String>,
    resolver: Option<crate::outbound::ResolveHook>,
    resolved: ProbeTargetCache<(SocketAddr, ScoreTarget)>,
}

impl UdpDnsProbeTarget {
    pub(super) fn new(raws: Vec<String>, resolver: Option<crate::outbound::ResolveHook>) -> Self {
        let resolved = match honk_config::check::select_dns_check_target(&raws) {
            Ok(Some(honk_config::check::DnsCheckTarget::Literal(target))) => {
                Some((target, target.into()))
            }
            Ok(Some(honk_config::check::DnsCheckTarget::Domain { .. })) => None,
            Ok(None) | Err(_) => Some((DEFAULT_UDP_CHECK_DNS, DEFAULT_UDP_CHECK_DNS.into())),
        };
        Self {
            raws,
            resolver,
            resolved: ProbeTargetCache::new(resolved.is_none(), resolved),
        }
    }

    fn port(&self) -> u16 {
        if let Some((target, _)) = self.resolved.cached() {
            return target.port();
        }
        match honk_config::check::select_dns_check_target(&self.raws) {
            Ok(Some(honk_config::check::DnsCheckTarget::Domain { port, .. })) => port,
            _ => DEFAULT_UDP_CHECK_DNS.port(),
        }
    }

    pub(super) async fn resolve(&self) -> anyhow::Result<(SocketAddr, ScoreTarget)> {
        // Only successful initialization is pinned; refusal or cancellation permits
        // a later health cycle to retry the same configured target.
        self.resolved
            .resolve(|| async {
                let target = resolve_udp_check_target(&self.raws, self.resolver.clone()).await?;
                Ok((target, udp_probe_identity(&self.raws, target)))
            })
            .await
    }
}

/// Runs only the requested, protocol-eligible UDP measurements.
pub(super) struct ProxyUdpProber {
    published: WeakPublishedGeneration,
    proxy_registry: Arc<ProxyRegistry>,
    stats: Arc<StatsManager>,
    dns_probe: Arc<UdpDnsProbeTarget>,
    quic_score_target: Option<Arc<QuicScoreProbeTarget>>,
}

impl ProxyUdpProber {
    pub(super) fn new(
        published: WeakPublishedGeneration,
        proxy_registry: Arc<ProxyRegistry>,
        stats: Arc<StatsManager>,
        dns_probe: UdpDnsProbeTarget,
        quic_score_target: Option<Arc<QuicScoreProbeTarget>>,
    ) -> Self {
        Self {
            published,
            proxy_registry,
            stats,
            dns_probe: Arc::new(dns_probe),
            quic_score_target,
        }
    }
}

impl honk_outbound::alive::UdpProber for ProxyUdpProber {
    fn probe_udp(
        &self,
        node_id: uuid::Uuid,
        domains: UdpProbeDomains,
        timeout: Duration,
        cancel: honk_outbound::alive::ProbeCancellation,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = honk_outbound::alive::UdpProbeOutcome>
                + Send
                + 'static,
        >,
    > {
        let binding = self.published.upgrade();
        let registry = self.proxy_registry.clone();
        let stats = self.stats.clone();
        let dns_probe = self.dns_probe.clone();
        let quic_score_target = self.quic_score_target.clone();

        Box::pin(async move {
            let skipped = || honk_outbound::alive::UdpProbeOutcome {
                dns: None,
                data_path: None,
                observations: [None, None],
            };
            if cancel.is_cancelled() || (!domains.dns && !domains.data) {
                return skipped();
            }
            let Some(binding) = binding else {
                return skipped();
            };
            let (config, manager, generation) = (
                &binding.config,
                &binding.group_manager,
                &binding.runtime_registry,
            );
            let Some(node) = config.nodes.iter().find(|node| node.id == node_id) else {
                return skipped();
            };
            let Ok((packet, terminal)) = registry.udp_probe_target(generation, node) else {
                return skipped();
            };
            let allows_port = |port| honk_outbound::descriptor::udp_target_allowed(terminal, port);
            let dns_allowed = domains.dns && allows_port(dns_probe.port());
            let data_allowed = domains.data
                && quic_score_target.as_ref().is_some_and(|target| {
                    target.port.is_some_and(allows_port)
                        && (!domains.dns
                            || (target.is_needed()
                                && config.groups.iter().any(|g| {
                                    g.policy == GroupPolicy::Score
                                        && manager.group_reaches_node(&g.name, node.id)
                                })))
                });
            if !dns_allowed && !data_allowed {
                return skipped();
            }
            let connect_timeout = Duration::from_millis(config.global.connect_timeout_ms);
            let (runtime, ephemeral) = match honk_outbound::urltest::try_probe_runtime(
                generation,
                node,
                honk_outbound::proxy::WarmRequirement::Udp,
            ) {
                Ok(runtime) => runtime,
                Err(_) => return skipped(),
            };
            let deadline = tokio::time::Instant::now() + timeout;
            let mut dns_observation = None;
            let dns = async {
                if !dns_allowed {
                    return None;
                }
                let (dns_target, dns_identity) = &cancel
                    .run(tokio::time::timeout_at(
                        deadline,
                        cancel.scope_resolution(dns_probe.resolve()),
                    ))
                    .await?
                    .ok()?
                    .ok()?;
                if !allows_port(dns_target.port()) {
                    return None;
                }
                let io = cancel.acquire_io(deadline).await.ok()?;
                if generation.is_shutdown() {
                    return None;
                }
                let start = std::time::Instant::now();
                let attempt = async {
                    let transport = runtime
                        .scope_tasks(generation.scope_dials(packet.dial_udp_transport_runtime(
                            runtime.clone(),
                            *dns_target,
                            None,
                            connect_timeout,
                        )))
                        .await?;
                    crate::dns::probe::udp_dns_probe(&*transport).await
                };
                let result = cancel
                    .run(tokio::time::timeout_at(deadline, attempt))
                    .await?;
                drop(io);
                let elapsed = start.elapsed();
                if !matches!(&result, Ok(Err(e)) if is_local_refusal(e.as_ref())) {
                    let sample = result.as_ref().ok().and_then(|r| r.as_ref().ok());
                    let latency = sample.map(|s| s.latency);
                    dns_observation = Some(HealthObservation::probe(
                        ProbeDomain::DnsUdp,
                        HealthMeasurement::DnsRoundTrip,
                        target_family(*dns_target),
                        latency,
                        sample.map_or_else(std::time::SystemTime::now, |s| s.observed_at),
                    ));
                    let host = match dns_identity {
                        ScoreTarget::Domain { host, .. } => host.as_ref(),
                        ScoreTarget::Socket(_) => "",
                    };
                    cancel.measured(
                        manager,
                        node.id,
                        (ProbeDomain::DnsUdp, *dns_target, host, "DNS"),
                        start,
                        latency,
                    );
                }
                Some(match result {
                    Ok(r) => r
                        .map(|_| elapsed)
                        .map_err(|e| e.context("UDP probe failed")),
                    Err(_) => Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "UDP probe timeout",
                    )
                    .into()),
                })
            };
            let mut data_observation = None;
            let data = async {
                let target = quic_score_target.as_ref().filter(|_| data_allowed)?;
                let target = match cancel
                    .run(tokio::time::timeout_at(
                        deadline,
                        cancel.scope_resolution(target.resolve()),
                    ))
                    .await
                {
                    Some(Ok(Ok(Some(target)))) if allows_port(target.addr.port()) => target,
                    // An epoch change during resolution cancels the measurement;
                    // it is not a failed QUIC handshake. Keep packet refusals typed.
                    Some(Ok(Err(error)))
                        if local_refusal(error.as_ref())
                            != Some(LocalRefusal::SocketProtection) =>
                    {
                        return Some(Err(error));
                    }
                    _ => return None,
                };
                let result = quic_data_probe(
                    packet,
                    generation,
                    runtime.clone(),
                    &target,
                    connect_timeout,
                    deadline.saturating_duration_since(tokio::time::Instant::now()),
                    &mut data_observation,
                    &cancel,
                )
                .await?;
                if let Some((o, at)) = data_observation {
                    cancel.measured(
                        manager,
                        node.id,
                        (ProbeDomain::DataUdp, target.addr, &target.host, "QUIC"),
                        at,
                        o.latency,
                    );
                }
                Some(result)
            };
            let (dns, data_path) = tokio::join!(dns, data);
            if ephemeral.is_none() && (dns_observation.is_some() || data_observation.is_some()) {
                stats.mark_warm(node.id, crate::stats::WarmReason::Health);
            }
            close_ephemeral(ephemeral, &cancel).await;
            honk_outbound::alive::UdpProbeOutcome {
                dns,
                data_path,
                observations: [dns_observation, data_observation.map(|(o, _)| o)],
            }
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn quic_data_probe(
    packet: &(impl honk_outbound::proxy::PacketOutbound + ?Sized),
    generation: &Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
    runtime: Arc<honk_outbound::runtime::NodeRuntime>,
    target: &QuicScoreTarget,
    connect_timeout: Duration,
    timeout: Duration,
    observation: &mut Option<(HealthObservation, std::time::Instant)>,
    cancel: &honk_outbound::alive::ProbeCancellation,
) -> Option<anyhow::Result<Duration>> {
    let target_domain = match &target.identity {
        ScoreTarget::Domain { .. } => Some(target.host.as_str()),
        ScoreTarget::Socket(_) => None,
    };
    let family = target_family(target.addr);
    let deadline = tokio::time::Instant::now() + timeout;
    let io = cancel.acquire_io(deadline).await.ok()?;
    if generation.is_shutdown() {
        return None;
    }
    let start = std::time::Instant::now();
    let attempt = async {
        let Some(transport) = cancel
            .run(tokio::time::timeout_at(
                deadline,
                runtime.scope_tasks(generation.scope_dials(packet.dial_udp_transport_runtime(
                    Arc::clone(&runtime),
                    target.addr,
                    target_domain,
                    connect_timeout,
                ))),
            ))
            .await
        else {
            return Ok(None);
        };
        let transport = transport.map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "QUIC probe dial timed out")
        })??;
        let dial_elapsed = start.elapsed();
        honk_outbound::quic::quic_handshake_probe(
            transport,
            target.addr,
            target.config.clone(),
            deadline.saturating_duration_since(tokio::time::Instant::now()),
            cancel.clone(),
        )
        .await
        .map(|sample| Some((sample, dial_elapsed)))
    };
    let result = match attempt.await {
        Ok(Some(measured)) => Ok(measured),
        Ok(None) => return None,
        Err(error)
            if error
                .downcast_ref::<honk_outbound::alive::HealthCheckError>()
                .is_some() =>
        {
            return None;
        }
        Err(error) => Err(error),
    };
    drop(io);
    if !matches!(&result, Err(error) if is_local_refusal(error.as_ref())) {
        let sample = result.as_ref().ok().map(|(sample, _)| sample);
        *observation = Some((
            HealthObservation::probe(
                ProbeDomain::DataUdp,
                HealthMeasurement::QuicHandshake,
                family,
                sample.map(|sample| sample.latency),
                sample.map_or_else(std::time::SystemTime::now, |sample| sample.observed_at),
            ),
            start,
        ));
    }
    Some(result.map(|(sample, dial_elapsed)| dial_elapsed + sample.latency))
}

/// Resolve the UDP health check target from `global.udp_check_dns`
/// (dae semantics: `host[:port]` list, default port 53).
///
/// IP literals in the list are preferred over domain entries: the system
/// resolver can return DNS-poisoned answers for popular check domains
/// (e.g. dns.google), which would send every probe to a black hole.
/// Falls back to [`DEFAULT_UDP_CHECK_DNS`] when the list is empty, no entry
/// resolves, or ordinary resolution fails. Typed local refusals and host
/// network failures are final; neither authorizes a substitute target.
pub(super) async fn resolve_udp_check_target(
    raws: &[String],
    resolver: Option<crate::outbound::ResolveHook>,
) -> anyhow::Result<SocketAddr> {
    if let Ok(Some(target)) = honk_config::check::select_dns_check_target(raws) {
        let (host, port) = match target {
            honk_config::check::DnsCheckTarget::Literal(address) => return Ok(address),
            honk_config::check::DnsCheckTarget::Domain { host, port } => (host, port),
        };
        if let Some(&addr) = honk_outbound::bootstrap::resolve_probe_target(host, port, resolver)
            .await?
            .first()
        {
            return Ok(addr);
        }
        warn!("Failed to resolve UDP DNS check target; using the default");
    }
    Ok(DEFAULT_UDP_CHECK_DNS)
}

pub(super) fn udp_probe_identity(raws: &[String], resolved: SocketAddr) -> ScoreTarget {
    match honk_config::check::select_dns_check_target(raws) {
        Ok(Some(honk_config::check::DnsCheckTarget::Literal(address))) => address.into(),
        Ok(Some(honk_config::check::DnsCheckTarget::Domain { host, port })) => {
            ScoreTarget::domain(host, port)
        }
        Ok(None) | Err(_) => resolved.into(),
    }
}

/// `Ok(Err(reason))` disables QUIC probes; an error is a packet refusal the
/// next probe retries.
async fn resolve_quic_score_target(
    url: &str,
    resolver: Option<crate::outbound::ResolveHook>,
) -> anyhow::Result<Result<QuicScoreTarget, &'static str>> {
    let target = match honk_config::check::decode_health_http_target(url) {
        Ok(target) if url.trim().starts_with("https://") => target,
        _ => {
            warn!("Score QUIC probe disabled: tcp_check_url is not a valid HTTPS URL");
            return Ok(Err("unsupported_url"));
        }
    };
    let host = target.host().to_owned();
    let port = target.port();
    let (addr, identity) = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        (addr, addr.into())
    } else {
        let resolved =
            match honk_outbound::bootstrap::resolve_probe_target(&host, port, resolver).await {
                Ok(addrs) => addrs.into_iter().next(),
                Err(error) if is_local_refusal(error.as_ref()) => return Err(error),
                Err(_) => None,
            };
        let Some(addr) = resolved else {
            warn!("Score QUIC probe disabled: tcp_check_url host did not resolve");
            return Ok(Err("resolution_failed"));
        };
        (addr, ScoreTarget::domain(&host, port))
    };
    let tls_node = Node {
        host: host.clone(),
        port,
        outbound: honk_config::node::OutboundConfig::Hysteria2(
            honk_config::node::Hysteria2Config {
                quic: honk_config::node::QuicOptions {
                    tls: honk_config::node::TlsOptions {
                        sni: Some(host.clone()),
                        skip_cert_verify: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
        ),
        ..Node::default()
    };
    let config = match honk_outbound::quic::client_config(
        &tls_node,
        &[b"h3"],
        honk_outbound::quic::QuicClientOptions::default(),
    )
    .await
    {
        Ok(config) => config,
        Err(error) => {
            warn!("Score QUIC probe disabled: failed to build QUIC client: {error:#}");
            return Ok(Err("client_unavailable"));
        }
    };
    debug!(host, %addr, "Score QUIC probe enabled");
    Ok(Ok(QuicScoreTarget {
        addr,
        host,
        identity,
        config,
    }))
}

/// Returns true if `ip` belongs to honk's own dae0 link subnets.
///
/// The subnet constants (`honk_ebpf_common::DAE0_IPV6_PREFIX_HI`,
/// `DAE0_IPV4_NET`) are shared with the kernel datapath and sit next to the
/// address helper there; the `DAENS_*` strings in the crate root configure the
/// interfaces, so this check and the netns setup cannot drift apart.
pub(super) fn is_honk_internal_addr(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V6(v6) => {
            let octets = v6.octets();
            let hi = u64::from_be_bytes(octets[..8].try_into().unwrap());
            hi == honk_ebpf_common::DAE0_IPV6_PREFIX_HI // fd00:686f:6e6b::/64
        }
        std::net::IpAddr::V4(v4) => {
            let addr: u32 = u32::from(*v4);
            (addr & 0xFFFF0000) == honk_ebpf_common::DAE0_IPV4_NET // 169.254.0.0/16
        }
    }
}

/// Returns true for broadcast/multicast addresses that should not be
/// proxied (mDNS, SSDP, LLMNR local discovery traffic).
pub(super) fn is_broadcast_or_multicast(ip: &std::net::IpAddr) -> bool {
    if ip.is_multicast() {
        return true;
    }
    match ip {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets == [255, 255, 255, 255] || octets[3] == 255
        }
        std::net::IpAddr::V6(_) => false,
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(test, feature = "socket-protect"))]
mod network_tests {
    use super::*;
    use honk_outbound::util::ProtectPolicy;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn host_udp_failure_is_not_default_dns_evidence() {
        use crate::control::tests::support::{
            UdpTestHandler, UdpTestMode, control_plane, udp_test_node,
        };
        if crate::test_support::run_exact_in_child(
            "HONK_SOCKET_PROTECT_TEST_CHILD",
            "control::probers::network_tests::host_udp_failure_is_not_default_dns_evidence",
        ) {
            return;
        }
        let node = udp_test_node();
        let mut config = Config::default();
        config.global.nfqueue_enable = false;
        config.nodes.push(node.clone());
        let cp = control_plane(config);
        let raw = vec!["dns.example:5301".into()];
        let empty: crate::outbound::ResolveHook =
            Arc::new(|_, _| Box::pin(async { Ok(Vec::new()) }));
        assert_eq!(
            resolve_udp_check_target(&raw, Some(empty.clone()))
                .await
                .unwrap(),
            DEFAULT_UDP_CHECK_DNS
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        ProtectPolicy::set_engine_resolver(Some(Arc::new(move |_| {
            match count.fetch_add(1, Ordering::SeqCst) {
                0 => Err(std::io::ErrorKind::PermissionDenied.into()),
                1 => Ok(Vec::new()),
                _ => Ok(vec![[127, 0, 0, 7].into()]),
            }
        })));
        assert!(resolve_udp_check_target(&raw, Some(empty)).await.is_err());
        let resolver = {
            let dns = cp.dns_service();
            let hook: crate::outbound::ResolveHook = Arc::new(move |host, port| {
                let dns = dns.clone();
                Box::pin(async move {
                    let ips = dns.resolve_name(&host).await?;
                    Ok(ips
                        .ipv4
                        .into_iter()
                        .chain(ips.ipv6)
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect())
                })
            });
            hook
        };
        let dialed = Arc::new(parking_lot::Mutex::new(None));
        let handler = Arc::new(UdpTestHandler {
            mode: UdpTestMode::DnsResponseCaptureTarget(dialed.clone()),
        });
        let mut registry = ProxyRegistry::new();
        registry.register(
            honk_outbound::proxy::ProtocolEntry::new(node.protocol(), handler.clone())
                .with_packet(handler),
        );
        let prober = Arc::new(ProxyUdpProber::new(
            cp.published().downgrade(),
            Arc::new(registry),
            cp.stats_handle(),
            UdpDnsProbeTarget::new(raw, Some(resolver)),
            None,
        ));
        let alive = cp.alive_set();
        alive.enable_health_history();
        alive.register_node(node.id, node.name.clone(), Some("127.0.0.1:9".into()));
        alive.set_udp_probe(prober.clone());
        for _ in 0..2 {
            assert!(!alive.probe_node_udp(node.id, Duration::from_secs(1)).await);
            assert!(dialed.lock().is_none());
            assert!(prober.dns_probe.resolved.cached().is_none());
            assert!(!alive.store().has_udp_state(node.id));
            assert!(alive.health_observations(node.id).is_empty());
        }
        for _ in 0..2 {
            assert!(alive.probe_node_udp(node.id, Duration::from_secs(1)).await);
            assert_eq!(*dialed.lock(), Some("127.0.0.7:5301".parse().unwrap()));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[cfg(feature = "embedded")]
    #[tokio::test]
    async fn automatic_targets_follow_network_changed_including_quic_recovery() {
        use crate::degradations::{Component, Degradations};
        use crate::embed::{EmbedOptions, EmbeddedEngine, TunnelConfig};
        use nix::sys::socket::{AddressFamily, SockFlag, SockType, socketpair};
        struct Protect;
        impl honk_outbound::util::SocketProtector for Protect {
            fn protect(&self, _: std::os::fd::RawFd) -> std::io::Result<()> {
                Ok(())
            }
        }
        if crate::test_support::run_exact_in_child(
            "HONK_SOCKET_PROTECT_TEST_CHILD",
            "control::probers::network_tests::automatic_targets_follow_network_changed_including_quic_recovery",
        ) {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("main.dae");
        std::fs::write(&path, format!("global {{\n nfqueue_enable: false\n data_dir: '{}'\n}}\nexperimental {{ native_api {{ enabled: true }} }}\nrouting {{ fallback: direct }}\n",dir.path().display())).unwrap();
        let mut options = EmbedOptions::new(dir.path(), path);
        options.max_udp_endpoints = 1;
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        options.network_resolver = Some(Arc::new(move |host| {
            if host != "probe.example" {
                return Ok(Vec::new());
            }
            match count.fetch_add(1, Ordering::SeqCst) {
                0 | 1 => Ok(Vec::new()),
                _ => Ok(vec![[127, 0, 0, 4].into()]),
            }
        }));
        let engine = EmbeddedEngine::open(options).await.unwrap();
        let issues = Arc::new(Degradations::default());
        let quic =
            QuicScoreProbeTarget::new("https://probe.example/".into(), None, issues.clone(), true);
        let dns = UdpDnsProbeTarget::new(vec!["probe.example:5301".into()], None);
        let literal =
            QuicScoreProbeTarget::new("https://127.0.0.1/".into(), None, Arc::default(), true);
        let fixed = literal.resolve().await.unwrap().unwrap();
        assert!(dns.resolve().await.is_err());
        for _ in 0..2 {
            assert!(quic.resolve().await.unwrap().is_none());
        }
        assert_eq!(
            issues.get(Component::QuicProbe).unwrap().reason,
            "resolution_failed"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let check = async |last| {
            let before = calls.load(Ordering::SeqCst);
            for _ in 0..2 {
                assert_eq!(
                    dns.resolve().await.unwrap().0,
                    SocketAddr::from(([127, 0, 0, last], 5301))
                );
                assert_eq!(
                    quic.resolve().await.unwrap().unwrap().addr,
                    SocketAddr::from(([127, 0, 0, last], 443))
                );
                assert!(Arc::ptr_eq(
                    &fixed,
                    &literal.resolve().await.unwrap().unwrap()
                ));
            }
            assert_eq!(calls.load(Ordering::SeqCst), before + 2);
            assert!(issues.get(Component::QuicProbe).is_none());
        };
        engine.network_changed(Vec::new()).await.unwrap();
        check(4).await;
        for last in [5, 6] {
            let (tun_fd, _peer) = socketpair(
                AddressFamily::Unix,
                SockType::SeqPacket,
                None,
                SockFlag::SOCK_CLOEXEC,
            )
            .unwrap();
            let count = calls.clone();
            engine
                .start_tunnel(TunnelConfig {
                    tun_fd,
                    mtu: 1500,
                    protector: Arc::new(Protect),
                    fallback_dns: vec![],
                    disable_ipv6: last == 6,
                    virtual_dns_ips: Vec::new(),
                    network_resolver: Some(Arc::new(move |host| {
                        // Do not count the engine's own background target lookups.
                        if host != "probe.example" {
                            return Ok(Vec::new());
                        }
                        count.fetch_add(1, Ordering::SeqCst);
                        Ok(vec![[127, 0, 0, last].into()])
                    })),
                })
                .await
                .unwrap();
            check(last).await;
            engine.stop_tunnel().await.unwrap();
        }
        check(4).await;
        assert_eq!(calls.load(Ordering::SeqCst), 10);
        engine.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn old_lookup_cannot_block_or_refill_a_new_target() {
        if crate::test_support::run_exact_in_child(
            "HONK_SOCKET_PROTECT_TEST_CHILD",
            "control::probers::network_tests::old_lookup_cannot_block_or_refill_a_new_target",
        ) {
            return;
        }
        let gate = Arc::new(tokio::sync::Notify::new());
        let before = current_network_epoch();
        let wait = gate.clone();
        let hook: crate::outbound::ResolveHook = Arc::new(move |_, port| {
            let wait = wait.clone();
            Box::pin(async move {
                let last = if before.is_current() {
                    wait.notified().await;
                    1
                } else {
                    2
                };
                Ok(vec![SocketAddr::from(([127, 0, 0, last], port))])
            })
        });
        let target = UdpDnsProbeTarget::new(vec!["probe.example".into()], Some(hook));
        let mut old = std::pin::pin!(target.resolve());
        assert!(futures::poll!(&mut old).is_pending());
        honk_outbound::util::advance_network_epoch();
        let fresh = tokio::time::timeout(Duration::from_secs(1), target.resolve())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fresh.0, "127.0.0.2:53".parse().unwrap());
        gate.notify_one();
        assert!(old.await.is_err());
        assert_eq!(target.resolve().await.unwrap(), fresh);
    }

    #[tokio::test]
    async fn wrapped_protection_error_never_marks_nodes_dead_or_poisons_probe_cache() {
        use crate::control::tests::support::udp_test_node;
        use crate::degradations::{Component, Degradations};
        use honk_outbound::{
            alive::{
                AliveDialerSet, HttpProbeResult, HttpProber, RawProbeGuard, RawProbeOutcome,
                UdpProbeDomains, UdpProber,
            },
            fault::LocalRefusal,
            proxy::{PacketOutbound, PacketTransport, ProtocolEntry, ProxyStream, TcpOutbound},
            util::{SocketProtector, advance_network_epoch},
        };
        if crate::test_support::run_exact_in_child(
            "HONK_SOCKET_PROTECT_TEST_CHILD",
            "control::probers::network_tests::wrapped_protection_error_never_marks_nodes_dead_or_poisons_probe_cache",
        ) {
            return;
        }

        fn wrapped_protection_io() -> std::io::Error {
            let stale = current_network_epoch();
            advance_network_epoch();
            let inner = stale.check().unwrap_err();
            std::io::Error::other(inner)
        }

        struct WrappedProtectionOutbound;
        #[async_trait::async_trait]
        impl TcpOutbound for WrappedProtectionOutbound {
            async fn dial(
                &self,
                _: &Node,
                _: SocketAddr,
                _: Option<&str>,
                _: Duration,
            ) -> anyhow::Result<ProxyStream> {
                Err(anyhow::Error::new(wrapped_protection_io()).context("http dial"))
            }
        }
        #[async_trait::async_trait]
        impl PacketOutbound for WrappedProtectionOutbound {
            async fn dial_udp_transport(
                &self,
                _: &Node,
                _: SocketAddr,
                _: Option<&str>,
                _: Duration,
            ) -> anyhow::Result<Arc<dyn PacketTransport>> {
                Err(anyhow::Error::new(wrapped_protection_io()).context("udp dial"))
            }
        }

        let node = udp_test_node();
        let group = Group {
            name: "score".into(),
            policy: GroupPolicy::Score,
            nodes: vec![node.id],
            ..Default::default()
        };
        let config = Arc::new(Config {
            nodes: vec![node.clone()],
            groups: vec![group],
            ..Default::default()
        });
        let manager = Arc::new(GroupManager::new(&config.groups, &config.nodes));
        let generation = Arc::new(
            honk_outbound::runtime::OutboundRuntimeRegistry::build(&config.nodes).unwrap(),
        );
        let published = PublishedGenerationHandle::fixture(
            config,
            Arc::new(Router::new(&[], "direct").unwrap()),
            manager,
            generation,
        );
        let handler = Arc::new(WrappedProtectionOutbound);
        let mut registry = ProxyRegistry::new();
        registry
            .register(ProtocolEntry::new(node.protocol(), handler.clone()).with_packet(handler));
        let registry = Arc::new(registry);

        // 1. HTTP probe: wrapped ProtectionError -> LocalRefusal::SocketProtection, no observation.
        let http = super::http::ProxyHttpProber::new(
            published.downgrade(),
            registry.clone(),
            "HEAD".into(),
        );
        let http_outcome = http
            .probe_http(
                node.id,
                "127.0.0.1:80".parse().unwrap(),
                "http://127.0.0.1/",
                Duration::from_secs(1),
                Default::default(),
            )
            .await;
        assert_eq!(
            http_outcome.result,
            HttpProbeResult::LocalRefusal(LocalRefusal::SocketProtection)
        );
        assert!(http_outcome.observation.is_none());

        // 2 & 3. UDP DNS + QUIC probes (hook & resolver==None) with wrapped ProtectionError:
        // zero dead marks, zero observations, zero ProbeTargetCache "resolution_failed" lock.
        let refused_hook: crate::outbound::ResolveHook =
            Arc::new(|_, _| Box::pin(async { Err(anyhow::Error::new(wrapped_protection_io())) }));
        let issues = Arc::new(Degradations::default());
        let quic_hook = Arc::new(QuicScoreProbeTarget::new(
            "https://quic-hook.example/".into(),
            Some(refused_hook.clone()),
            issues.clone(),
            true,
        ));
        let dns_hook =
            UdpDnsProbeTarget::new(vec!["dns-hook.example:53".into()], Some(refused_hook));
        assert!(dns_hook.resolve().await.is_err());
        assert!(dns_hook.resolved.cached().is_none());
        assert!(quic_hook.resolve().await.is_err());
        assert!(quic_hook.resolved.cached().is_none());
        assert!(issues.get(Component::QuicProbe).is_none());

        // resolver == None path: NetworkResolver returning wrapped ProtectionError must NOT
        // poison QuicScoreProbeTarget's ProbeTargetCache with "resolution_failed".
        ProtectPolicy::set_engine_resolver(Some(Arc::new(|_| Err(wrapped_protection_io()))));
        let quic_none = Arc::new(QuicScoreProbeTarget::new(
            "https://quic-none.example/".into(),
            None,
            issues.clone(),
            true,
        ));
        assert!(quic_none.resolve().await.is_err());
        assert!(quic_none.resolved.cached().is_none());
        assert!(issues.get(Component::QuicProbe).is_none());
        let udp_none = ProxyUdpProber::new(
            published.downgrade(),
            registry.clone(),
            Arc::new(StatsManager::new()),
            UdpDnsProbeTarget::new(vec!["dns-none.example:53".into()], None),
            Some(quic_none.clone()),
        );
        let none_outcome = udp_none
            .probe_udp(
                node.id,
                UdpProbeDomains::BOTH,
                Duration::from_secs(1),
                Default::default(),
            )
            .await;
        assert!(none_outcome.dns.is_none());
        assert!(none_outcome.data_path.is_none());
        assert!(none_outcome.observations.iter().all(Option::is_none));
        assert!(quic_none.resolved.cached().is_none());
        assert!(issues.get(Component::QuicProbe).is_none());
        ProtectPolicy::set_engine_resolver(None);

        let udp = Arc::new(ProxyUdpProber::new(
            published.downgrade(),
            registry,
            Arc::new(StatsManager::new()),
            UdpDnsProbeTarget::new(vec!["127.0.0.1:53".into()], None),
            Some(Arc::new(QuicScoreProbeTarget::new(
                "https://127.0.0.1:443/".into(),
                None,
                issues.clone(),
                true,
            ))),
        ));
        let alive = AliveDialerSet::new();
        alive.enable_health_history();
        alive.register_node(node.id, node.name.clone(), Some("192.0.2.1:443".into()));
        alive.set_udp_probe(udp);
        for _ in 0..3 {
            assert!(!alive.probe_node_udp(node.id, Duration::from_secs(1)).await);
        }
        assert!(
            alive
                .store()
                .is_alive_for(node.id, ProbeDomain::DnsUdp, IpVersion::V4)
        );
        assert!(
            alive
                .store()
                .is_alive_for(node.id, ProbeDomain::DataUdp, IpVersion::V4)
        );
        assert_eq!(
            alive
                .store()
                .failure_counts(node.id, ProbeDomain::DnsUdp, IpVersion::V4),
            (0, 0)
        );
        assert_eq!(
            alive
                .store()
                .failure_counts(node.id, ProbeDomain::DataUdp, IpVersion::V4),
            (0, 0)
        );
        assert!(alive.health_observations(node.id).is_empty());

        // 4. Raw TCP probe: ProtectionError drops observer cleanly without finish() or dead mark.
        let finishes = Arc::new(AtomicUsize::new(0));
        struct CountGuard(Arc<AtomicUsize>);
        impl RawProbeGuard for CountGuard {
            fn finish(self: Box<Self>, _: RawProbeOutcome) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let finish_counter = Arc::clone(&finishes);
        alive.set_raw_probe_observer(move |_, _| {
            Some(Box::new(CountGuard(Arc::clone(&finish_counter))))
        });
        struct RefuseAll;
        impl SocketProtector for RefuseAll {
            fn protect(&self, _: std::os::fd::RawFd) -> std::io::Result<()> {
                Err(std::io::Error::from_raw_os_error(libc::EPERM))
            }
        }
        ProtectPolicy::Active(Arc::new(RefuseAll)).install(None, false);
        for _ in 0..3 {
            assert!(!alive.probe_node(node.id, Duration::from_secs(1)).await);
        }
        ProtectPolicy::Inactive.install(None, false);
        assert_eq!(finishes.load(Ordering::SeqCst), 0);
        assert!(
            alive
                .store()
                .is_alive_for(node.id, ProbeDomain::Tcp, IpVersion::V4)
        );
        assert_eq!(
            alive
                .store()
                .failure_counts(node.id, ProbeDomain::Tcp, IpVersion::V4),
            (0, 0)
        );
        assert!(alive.health_observations(node.id).is_empty());
    }
}
