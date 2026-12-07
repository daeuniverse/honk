use super::*;
use honk_outbound::alive::{
    HealthMeasurement, HealthObservation, ProbeMeasurement, UdpProbeDomains,
};
use honk_outbound::group::{
    ScoreOutcome, ScoreSelectionContext, ScoreSource, ScoreTarget, SelectionNetwork,
};

pub(super) mod http;

struct ProbeBinding {
    config: Arc<Config>,
    manager: Arc<GroupManager>,
    generation: Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
}

impl ProbeBinding {
    fn capture(
        config: &RwLock<Arc<Config>>,
        manager: &SharedGroupManager,
        registry: &honk_outbound::runtime::SharedRuntimeRegistry,
    ) -> Option<Self> {
        let config = config.try_read().ok()?;
        let manager = manager.read();
        Some(Self {
            config: Arc::clone(&config),
            manager: Arc::clone(&manager),
            generation: Arc::clone(&registry.read()),
        })
    }
}

/// Bind the measurement to the manager that admitted it, never the one current at completion.
struct ProbeObserver(Option<honk_outbound::group::ScoreReporter>);

enum ProbeTarget<'a> {
    Warmup,
    Http {
        request: &'a ::http::Request<()>,
        url: &'a str,
        default: &'a str,
    },
    Dns(&'a ScoreTarget),
    Quic(&'a QuicScoreTarget),
}

fn probe_context(
    domain: ProbeDomain,
    addr: SocketAddr,
    target: ScoreTarget,
) -> ScoreSelectionContext {
    let family = target_family(addr);
    ScoreSelectionContext {
        network: if domain == ProbeDomain::Tcp {
            SelectionNetwork::Tcp
        } else {
            SelectionNetwork::Udp
        },
        probe_domain: domain,
        target_family: Some(family),
        health_family: family,
        target: Some(target),
    }
}

impl ProbeObserver {
    fn capture(
        manager: &GroupManager,
        node: uuid::Uuid,
        addr: SocketAddr,
        target: ProbeTarget<'_>,
        interval: Duration,
    ) -> Self {
        let feedback = match target {
            ProbeTarget::Warmup => manager
                .feedback_for_node(
                    node,
                    ScoreSelectionContext::aggregate(
                        SelectionNetwork::Tcp,
                        ProbeDomain::Tcp,
                        target_family(addr),
                    ),
                )
                .map(|f| f.with_source(ScoreSource::Warmup)),
            ProbeTarget::Http {
                request,
                url,
                default,
            } => {
                let uri = request.uri();
                let host = uri.host().unwrap_or_default().trim_matches(['[', ']']);
                // Comparison follows the requested authority, not a pinned dial endpoint.
                let port = uri
                    .port_u16()
                    .unwrap_or(if uri.scheme_str() == Some("https") {
                        443
                    } else {
                        80
                    });
                let target = host.parse::<std::net::IpAddr>().map_or_else(
                    |_| ScoreTarget::domain(host, port),
                    |ip| SocketAddr::new(ip, port).into(),
                );
                manager
                    .feedback_for_http_probe(
                        node,
                        probe_context(ProbeDomain::Tcp, addr, target),
                        url,
                        default,
                    )
                    .map(|f| f.with_probe_identity(&uri.to_string(), request.method().as_str()))
            }
            ProbeTarget::Dns(target) => manager
                .feedback_for_node(
                    node,
                    probe_context(ProbeDomain::DnsUdp, addr, target.clone()),
                )
                .map(|f| f.with_source(ScoreSource::HealthProbe)),
            ProbeTarget::Quic(target) => manager
                .feedback_for_node(node, target.context())
                .map(|f| f.with_source(ScoreSource::HealthProbe)),
        };
        Self(feedback.map(|f| f.with_probe_interval(interval).start()))
    }

    fn record(self, result: Result<Option<Duration>, &anyhow::Error>) {
        if let Some(reporter) = self.0 {
            if let Ok(Some(latency)) = result {
                reporter.probe_latency(latency);
            }
            reporter
                .finish(result.map_or_else(ScoreOutcome::from_error, |_| ScoreOutcome::Success));
        }
    }

    fn udp_result(self, result: anyhow::Result<Duration>) -> Option<anyhow::Result<Duration>> {
        self.record(result.as_ref().map(|elapsed| Some(*elapsed)));
        (!result.as_ref().is_err_and(|e| {
            udp_probe_local_refusal(e) && !honk_outbound::proxy::is_packet_rejection(e)
        }))
        .then_some(result)
    }
}

fn udp_probe_local_refusal(error: &anyhow::Error) -> bool {
    use honk_outbound::proxy::{DialFailureScope, dial_failure_scope};

    dial_failure_scope(error.as_ref()) == DialFailureScope::LocalRejection
}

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
/// or unresolvable (dae semantics: plain `8.8.8.8:53`).
pub(super) const DEFAULT_UDP_CHECK_DNS: SocketAddr = SocketAddr::V4(std::net::SocketAddrV4::new(
    std::net::Ipv4Addr::new(8, 8, 8, 8),
    53,
));

#[derive(Clone)]
pub(super) struct QuicScoreTarget {
    addr: SocketAddr,
    host: String,
    identity: ScoreTarget,
    config: Arc<honk_outbound::quic::QuicClientConfig>,
}

pub(super) struct QuicScoreProbeTarget {
    url: String,
    port: Option<u16>,
    resolver: Option<crate::outbound::ResolveHook>,
    /// `Err` holds the reason QUIC probes are disabled.
    resolved: tokio::sync::OnceCell<Result<QuicScoreTarget, &'static str>>,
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
        let port = honk_config::check::decode_health_http_target(&url)
            .ok()
            .filter(|_| url.trim().starts_with("https://"))
            .map(|target| target.port());
        let target = Self {
            url,
            port,
            resolver,
            resolved: tokio::sync::OnceCell::new(),
            needed: parking_lot::Mutex::new(needed),
            degradations,
        };
        target.report();
        target
    }

    pub(super) fn is_needed(&self) -> bool {
        *self.needed.lock()
    }

    pub(super) async fn resolve(&self) -> anyhow::Result<Option<&QuicScoreTarget>> {
        let target = self
            .resolved
            .get_or_try_init(|| resolve_quic_score_target(&self.url, self.resolver.clone()))
            .await?;
        if target.is_err() {
            self.report();
        }
        Ok(target.as_ref().ok())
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
            self.resolved
                .get()
                .and_then(|target| target.as_ref().err().copied())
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
    resolved: tokio::sync::OnceCell<(SocketAddr, ScoreTarget)>,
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
            resolved: tokio::sync::OnceCell::new_with(resolved),
        }
    }

    fn port(&self) -> u16 {
        if let Some((target, _)) = self.resolved.get() {
            return target.port();
        }
        match honk_config::check::select_dns_check_target(&self.raws) {
            Ok(Some(honk_config::check::DnsCheckTarget::Domain { port, .. })) => port,
            _ => DEFAULT_UDP_CHECK_DNS.port(),
        }
    }

    pub(super) async fn resolve(&self) -> anyhow::Result<&(SocketAddr, ScoreTarget)> {
        // Only successful initialization is pinned; refusal or cancellation permits
        // a later health cycle to retry the same configured target.
        self.resolved
            .get_or_try_init(|| async {
                let target = resolve_udp_check_target(&self.raws, self.resolver.clone()).await?;
                Ok((target, udp_probe_identity(&self.raws, target)))
            })
            .await
    }
}

/// Runs only the requested, protocol-eligible UDP measurements.
pub(super) struct ProxyUdpProber {
    config: Arc<RwLock<Arc<Config>>>,
    proxy_registry: Arc<ProxyRegistry>,
    runtime_registry: honk_outbound::runtime::SharedRuntimeRegistry,
    stats: Arc<StatsManager>,
    dns_probe: Arc<UdpDnsProbeTarget>,
    group_manager: SharedGroupManager,
    quic_score_target: Option<Arc<QuicScoreProbeTarget>>,
}

impl ProxyUdpProber {
    pub(super) fn new(
        config: Arc<RwLock<Arc<Config>>>,
        proxy_registry: Arc<ProxyRegistry>,
        runtime_registry: honk_outbound::runtime::SharedRuntimeRegistry,
        stats: Arc<StatsManager>,
        dns_probe: UdpDnsProbeTarget,
        quic_score_target: Option<Arc<QuicScoreProbeTarget>>,
        group_manager: SharedGroupManager,
    ) -> Self {
        Self {
            config,
            proxy_registry,
            runtime_registry,
            stats,
            dns_probe: Arc::new(dns_probe),
            group_manager,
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
        let binding =
            ProbeBinding::capture(&self.config, &self.group_manager, &self.runtime_registry);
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
            let Some(ProbeBinding {
                config,
                manager,
                generation,
            }) = binding
            else {
                return skipped();
            };
            let Some(node) = config.nodes.iter().find(|node| node.id == node_id) else {
                return skipped();
            };
            let Ok((packet, terminal)) = registry.udp_probe_target(&generation, node) else {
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
            let probe_interval = Duration::from_secs(config.global.check_interval_secs);
            let (runtime, ephemeral) = match honk_outbound::urltest::try_probe_runtime(
                &generation,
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
                let (dns_target, dns_identity) = cancel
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
                let observer = ProbeObserver::capture(
                    &manager,
                    node.id,
                    *dns_target,
                    ProbeTarget::Dns(dns_identity),
                    probe_interval,
                );
                let family = target_family(*dns_target);
                let start = std::time::Instant::now();
                let mut measurement = HealthMeasurement::Mixed;
                let attempt = async {
                    let transport = runtime
                        .scope_tasks(generation.scope_dials(packet.dial_udp_transport_runtime(
                            Arc::clone(&runtime),
                            *dns_target,
                            None,
                            connect_timeout,
                        )))
                        .await?;
                    measurement = HealthMeasurement::DnsRoundTrip;
                    let elapsed = crate::dns::forwarder::udp_dns_probe(&*transport).await?;
                    drop(transport);
                    Ok::<ProbeMeasurement, anyhow::Error>(elapsed)
                };
                let result = cancel
                    .run(tokio::time::timeout_at(deadline, attempt))
                    .await?;
                drop(io);
                if !matches!(&result, Ok(Err(error)) if udp_probe_local_refusal(error)) {
                    let sample = result.as_ref().ok().and_then(|result| result.as_ref().ok());
                    dns_observation = Some(HealthObservation::probe(
                        ProbeDomain::DnsUdp,
                        measurement,
                        family,
                        sample.map(|sample| sample.latency),
                        sample.map_or_else(std::time::SystemTime::now, |sample| sample.observed_at),
                    ));
                }
                let result = result
                    .map_err(|_| {
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "UDP probe timeout")
                            .into()
                    })
                    .and_then(|result| {
                        result
                            .map(|_| start.elapsed())
                            .map_err(|e| e.context("UDP probe failed"))
                    });
                observer.udp_result(result)
            };
            let mut data_observation = None;
            let data = async {
                let target = quic_score_target.as_ref().filter(|_| data_allowed)?;
                match cancel
                    .run(tokio::time::timeout_at(
                        deadline,
                        cancel.scope_resolution(target.resolve()),
                    ))
                    .await
                {
                    Some(Ok(Ok(Some(target)))) if allows_port(target.addr.port()) => {
                        let observer = ProbeObserver::capture(
                            &manager,
                            node.id,
                            target.addr,
                            ProbeTarget::Quic(target),
                            probe_interval,
                        );
                        quic_data_probe(
                            packet,
                            &generation,
                            Arc::clone(&runtime),
                            target,
                            observer,
                            connect_timeout,
                            deadline.saturating_duration_since(tokio::time::Instant::now()),
                            &mut data_observation,
                            &cancel,
                        )
                        .await
                    }
                    Some(Ok(Err(error))) => Some(Err(error)),
                    _ => None,
                }
            };
            let (dns, data_path) = tokio::join!(dns, data);
            if ephemeral.is_none() && (dns_observation.is_some() || data_observation.is_some()) {
                stats.mark_warm(node.id, crate::stats::WarmReason::Health);
            }
            close_ephemeral(ephemeral, &cancel).await;
            honk_outbound::alive::UdpProbeOutcome {
                dns,
                data_path,
                observations: [dns_observation, data_observation],
            }
        })
    }
}

impl QuicScoreTarget {
    pub(super) fn context(&self) -> ScoreSelectionContext {
        probe_context(ProbeDomain::DataUdp, self.addr, self.identity.clone())
    }
}

#[allow(clippy::too_many_arguments)]
async fn quic_data_probe(
    packet: &dyn honk_outbound::proxy::PacketOutbound,
    generation: &Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
    runtime: Arc<honk_outbound::runtime::NodeRuntime>,
    target: &QuicScoreTarget,
    observer: ProbeObserver,
    connect_timeout: Duration,
    timeout: Duration,
    observation: &mut Option<HealthObservation>,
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
    let mut measurement = HealthMeasurement::Mixed;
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
        measurement = HealthMeasurement::QuicHandshake;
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
    if !matches!(&result, Err(error) if udp_probe_local_refusal(error)) {
        let sample = result.as_ref().ok().map(|(sample, _)| sample);
        *observation = Some(HealthObservation::probe(
            ProbeDomain::DataUdp,
            measurement,
            family,
            sample.map(|sample| sample.latency),
            sample.map_or_else(std::time::SystemTime::now, |sample| sample.observed_at),
        ));
    }
    observer.udp_result(result.map(|(sample, dial_elapsed)| dial_elapsed + sample.latency))
}

/// Resolve the UDP health check target from `global.udp_check_dns`
/// (dae semantics: `host[:port]` list, default port 53).
///
/// IP literals in the list are preferred over domain entries: the system
/// resolver can return DNS-poisoned answers for popular check domains
/// (e.g. dns.google), which would send every probe to a black hole.
/// Falls back to [`DEFAULT_UDP_CHECK_DNS`] when the list is empty, no entry
/// resolves, or ordinary resolution fails. Typed local refusal is returned.
pub(super) async fn resolve_udp_check_target(
    raws: &[String],
    resolver: Option<crate::outbound::ResolveHook>,
) -> anyhow::Result<SocketAddr> {
    if let Ok(Some(target)) = honk_config::check::select_dns_check_target(raws) {
        let (host, port) = match target {
            honk_config::check::DnsCheckTarget::Literal(address) => return Ok(address),
            honk_config::check::DnsCheckTarget::Domain { host, port } => (host, port),
        };
        let addrs = match resolver {
            Some(resolve) => match resolve(host.to_string(), port).await {
                Ok(addrs) => addrs,
                Err(error) if honk_outbound::proxy::is_packet_rejection(&error) => {
                    return Err(error);
                }
                Err(_) => Vec::new(),
            },
            None => honk_outbound::bootstrap::resolve(host)
                .await
                .map(|ips| {
                    ips.into_iter()
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect()
                })
                .unwrap_or_default(),
        };
        if let Some(addr) = addrs.into_iter().next() {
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
    if !url.trim().starts_with("https://") {
        warn!("Score QUIC probe disabled: tcp_check_url is not HTTPS");
        return Ok(Err("unsupported_url"));
    }
    let target = match honk_config::check::decode_health_http_target(url) {
        Ok(target) => target,
        Err(_) => {
            warn!("Score QUIC probe disabled: invalid tcp_check_url");
            return Ok(Err("unsupported_url"));
        }
    };
    let host = target.host().to_owned();
    let port = target.port();
    let addrs = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        match resolver {
            Some(resolve) => match resolve(host.clone(), port).await {
                Ok(addrs) => addrs,
                Err(error) if honk_outbound::proxy::is_packet_rejection(&error) => {
                    return Err(error);
                }
                Err(_) => {
                    warn!("Score QUIC probe disabled: tcp_check_url host resolution failed");
                    return Ok(Err("resolution_failed"));
                }
            },
            None => honk_outbound::bootstrap::resolve(&host)
                .await
                .map(|ips| {
                    ips.into_iter()
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect()
                })
                .unwrap_or_default(),
        }
    };
    let addr = match addrs.into_iter().next() {
        Some(addr) => addr,
        None => {
            warn!("Score QUIC probe disabled: tcp_check_url host did not resolve");
            return Ok(Err("resolution_failed"));
        }
    };
    let identity = host
        .parse::<std::net::IpAddr>()
        .map_or_else(|_| ScoreTarget::domain(&host, port), |_| addr.into());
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
