use super::*;
use tokio::time::Instant as Deadline;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawProbeOutcome {
    Connected(Duration),
    Io(std::io::ErrorKind),
    Timeout,
}

pub trait RawProbeGuard: Send {
    fn finish(self: Box<Self>, outcome: RawProbeOutcome);
}

pub type RawProbeFactory =
    Arc<dyn Fn(Uuid, IpVersion) -> Option<Box<dyn RawProbeGuard>> + Send + Sync>;

/// Verifies a configured HTTP request over the ticket's published route.
/// `None` is neutral. A sample requires a validated response on the routed
/// stream. The health worker owns the absolute deadline and cancellation.
#[async_trait::async_trait]
pub trait RouteHttpProber: Send + Sync {
    async fn probe_route_http(
        &self,
        alive: &AliveDialerSet,
        ticket: &RouteProbeTicket,
        deadline: Deadline,
        cancel: &ProbeCancellation,
    ) -> anyhow::Result<Option<ProbeMeasurement>>;

    /// The core publisher commits the result under its active manager and runtime guards.
    async fn probe_route_udp(
        &self,
        alive: &AliveDialerSet,
        ticket: &RouteProbeTicket,
        deadline: Deadline,
        cancel: ProbeCancellation,
    ) -> anyhow::Result<()>;
}

impl AliveDialerSet {
    pub fn set_route_http_probe(&self, prober: Arc<dyn RouteHttpProber>) {
        *self.route_http_prober.write() = Some(prober);
    }

    /// Pin the ticket's configured target to addresses in its failed family.
    pub async fn route_probe_addrs(
        &self,
        ticket: &RouteProbeTicket,
    ) -> anyhow::Result<Vec<SocketAddr>> {
        let target = honk_config::check::decode_health_http_target(ticket.url())?;
        let port = target.port();
        let v4 = ticket.family() == IpVersion::V4;
        let mut addrs = Vec::new();
        let mut push = |ip: std::net::IpAddr| {
            let addr = SocketAddr::new(ip.to_canonical(), port);
            if addrs.len() < 3 && addr.is_ipv4() == v4 && !addrs.contains(&addr) {
                addrs.push(addr);
            }
            addrs.len() == 3
        };
        for addr in Self::parse_check_literals(ticket.url(), port) {
            if push(addr.ip()) {
                break;
            }
        }
        if let Ok(ip) = target.host().parse::<std::net::IpAddr>() {
            push(ip);
            return Ok(addrs);
        }

        // Unlike legacy probes, recovery does not bootstrap around an empty
        // or refused lookup and never bypasses a local policy refusal.
        let resolver = self.resolver.read().clone();
        if let Some(resolve) = resolver {
            let resolved = resolve(target.host().to_owned(), port).await;
            match resolved {
                Ok(resolved) => {
                    for addr in resolved {
                        if push(addr.ip()) {
                            break;
                        }
                    }
                }
                Err(error)
                    if crate::fault::is_local_refusal(error.as_ref()) || addrs.is_empty() =>
                {
                    return Err(error);
                }
                Err(_) => {}
            }
        }
        Ok(addrs)
    }

    /// Prefer configured literals in the claimed family. An accepted resolver is the
    /// only authority for a configured hostname; it cannot redirect the check's port.
    pub async fn route_udp_probe_addr(
        &self,
        ticket: &RouteProbeTicket,
        allowed_port: impl Fn(u16) -> bool,
        resolve: Option<&ResolveHook>,
    ) -> anyhow::Result<Option<SocketAddr>> {
        use honk_config::check::{DnsCheckTarget, decode_dns_check_target};
        let Some(values) = ticket.udp_check_dns() else {
            return Ok(None);
        };
        if !ticket.is_current() {
            return Ok(None);
        }
        let entries = || values.iter().filter(|raw| !raw.trim().is_empty());
        let same_family = |addr: SocketAddr| {
            let addr = SocketAddr::new(addr.ip().to_canonical(), addr.port());
            (addr.is_ipv4() == (ticket.family() == IpVersion::V4)).then_some(addr)
        };
        for raw in entries() {
            if let DnsCheckTarget::Literal(addr) = decode_dns_check_target(raw)?
                && let Some(addr) = same_family(addr)
            {
                if !allowed_port(addr.port()) {
                    return Err(crate::proxy::PacketRejection::Policy.into());
                }
                return Ok(ticket.is_current().then_some(addr));
            }
        }
        for raw in entries() {
            let DnsCheckTarget::Domain { host, port } = decode_dns_check_target(raw)? else {
                continue;
            };
            if !ticket.is_current() {
                return Ok(None);
            }
            if !allowed_port(port) {
                return Err(crate::proxy::PacketRejection::Policy.into());
            }
            let Some(resolve) = resolve else {
                return Ok(None);
            };
            let result = resolve(host.to_owned(), port).await;
            if !ticket.is_current() {
                return Ok(None);
            }
            match result {
                Ok(addrs) => {
                    if let Some(addr) = addrs
                        .into_iter()
                        .find_map(|addr| same_family(SocketAddr::new(addr.ip(), port)))
                    {
                        return Ok(Some(addr));
                    }
                }
                Err(error) if crate::fault::is_local_refusal(error.as_ref()) => return Err(error),
                Err(_) => (),
            }
        }
        Ok(None)
    }

    pub(super) async fn probe_failed_route(
        &self,
        prober: &dyn RouteHttpProber,
        ticket: RouteProbeTicket,
        deadline: Deadline,
        cancel: ProbeCancellation,
    ) {
        if Deadline::now() >= deadline || !ticket.is_current() {
            return;
        }
        if ticket.domain() != ProbeDomain::Tcp {
            let operation = prober.probe_route_udp(self, &ticket, deadline, cancel.clone());
            // Core owns the absolute I/O timeout as well as the registry it captured.
            // Let it commit that timeout under its current manager/runtime guards.
            let result = cancel.run(operation).await;
            if let Some(Err(error)) = result {
                tracing::debug!(%error, family = ?ticket.family(), "Routed UDP recovery probe failed");
            }
            return;
        }
        let result = cancel
            .run(tokio::time::timeout_at(
                deadline,
                prober.probe_route_http(self, &ticket, deadline, &cancel),
            ))
            .await;
        if cancel.is_cancelled() {
            return;
        }
        let success = match result {
            Some(Ok(Ok(Some(_)))) => Deadline::now() < deadline,
            Some(Ok(Err(error))) if !crate::fault::is_local_refusal(error.as_ref()) => {
                tracing::debug!(%error, domain = ?ticket.domain(), family = ?ticket.family(), "Routed recovery probe failed");
                false
            }
            Some(Err(_)) => false,
            _ => return,
        };
        ticket.finish(success);
    }
}

impl AliveDialerSet {
    pub(super) fn same_registration(
        current: Option<&Arc<RegisteredNode>>,
        captured: Option<&Arc<RegisteredNode>>,
    ) -> bool {
        match (current, captured) {
            (Some(current), Some(captured)) => Arc::ptr_eq(current, captured),
            (None, None) => true,
            _ => false,
        }
    }

    fn apply_probe_result(
        &self,
        node_id: Uuid,
        registration: Option<&Arc<RegisteredNode>>,
        domain: ProbeDomain,
        ipver: IpVersion,
        latency: Option<Duration>,
    ) {
        let registered = self.registered.read();
        if !Self::same_registration(registered.nodes.get(&node_id), registration) {
            return;
        }
        let changed = match latency {
            Some(elapsed) => self.apply_probe_success(node_id, domain, ipver, elapsed),
            None => self
                .apply_failure(node_id, domain, ipver, false, false, None, None)
                .unwrap_or(super::health::ProbeChange::None),
        };
        // Removal and result mutation have one order. Notifications run unlocked;
        // a reentrant resolver/callback must not authorize another old update.
        drop(registered);
        self.notify_probe_change(changed, node_id, domain, ipver, latency.is_some(), || {
            Self::same_registration(self.registered.read().nodes.get(&node_id), registration)
        });
    }

    pub async fn probe_node(&self, node_id: Uuid, timeout: Duration) -> bool {
        let Ok(permit) = self.acquire_health_probe() else {
            return false;
        };
        let cancel = permit.cancellation();
        self.probe_node_in(node_id, timeout, &cancel).await
    }
    pub(super) async fn probe_node_in(
        &self,
        node_id: Uuid,
        timeout: Duration,
        cancel: &ProbeCancellation,
    ) -> bool {
        // block has no liveness to measure.
        if node_id == honk_config::config::BLOCK_NODE_ID {
            return true;
        }
        // direct is measured against the bootstrap resolver (default
        // 223.5.5.5:53) with a raw connect: the proxy check URL is chosen
        // for proxied egress and is commonly unreachable over a direct
        // connection (e.g. google-analytics from CN). The result feeds
        // latency ranking but never the liveness verdict (see
        // mark_unavailable_internal).
        if node_id == honk_config::config::DIRECT_NODE_ID {
            let registration = self.registered.read().nodes.get(&node_id).cloned();
            let target = self.direct_check_addr.read().clone();
            return self
                .probe_node_tcp(
                    node_id,
                    "direct",
                    Some(&target),
                    timeout,
                    registration.as_ref(),
                    cancel,
                )
                .await;
        }
        let registered = self.registered.read().nodes.get(&node_id).cloned();
        let Some(registered) = registered else {
            return false;
        };

        // Clone the Arc out of the lock before awaiting (parking_lot guard is !Send).
        let prober = self.http_prober.read().clone();
        if let Some(prober) = &prober {
            self.probe_node_http(node_id, &registered, timeout, prober, cancel)
                .await
        } else {
            self.probe_node_tcp(
                node_id,
                &registered.name,
                registered.raw_probe_address.as_deref(),
                timeout,
                Some(&registered),
                cancel,
            )
            .await
        }
    }

    async fn probe_node_http(
        &self,
        node_id: Uuid,
        registered: &Arc<RegisteredNode>,
        timeout: Duration,
        prober: &HttpProberRef,
        cancel: &ProbeCancellation,
    ) -> bool {
        let node_name = registered.name.as_str();
        let check_url = self.check_url.read().clone();
        let Ok(target) = honk_config::check::decode_health_http_target(&check_url) else {
            return self
                .probe_node_tcp(
                    node_id,
                    node_name,
                    registered.raw_probe_address.as_deref(),
                    timeout,
                    Some(registered),
                    cancel,
                )
                .await;
        };
        let hostname = target.host();

        // Use cached IPs from startup (Go: TcpCheckOption.Ip46).
        // Avoids repeated DNS resolution which can fail transiently and
        // cascade into all nodes being marked dead simultaneously.
        // Configured dae-format literal fallbacks remain usable when DNS
        // resolution fails or is locally refused.
        let port = target.port();
        let cached = self.check_url_ips.read().clone();
        let addrs: Vec<SocketAddr> = if cached.is_empty() {
            // Cache miss — one-time resolution via the installed resolver.
            let resolved = self
                .resolve_host_in(hostname, port, cancel)
                .await
                .unwrap_or_default();
            let ips = Self::merge_check_addrs(resolved, &check_url, port);
            *self.check_url_ips.write() = ips.clone();
            ips
        } else {
            cached
        };

        if addrs.is_empty() {
            tracing::debug!(
                "Health check found no addresses for '{}' (node '{}')",
                hostname,
                node_name
            );
            return false;
        }

        // Try up to 3 addresses per family, stopping at the first success.
        // This prevents one stale cached address from consuming a failure on
        // every probe cycle when another address in the family still works.
        let mut by_family: [Vec<SocketAddr>; 2] = [Vec::new(), Vec::new()];
        for a in &addrs {
            let idx = if a.is_ipv4() { 0 } else { 1 };
            if by_family[idx].len() < 3 {
                by_family[idx].push(*a);
            }
        }

        let mut any_ok = false;
        for (idx, family_addrs) in by_family.iter().enumerate() {
            let ipver = if idx == 0 {
                IpVersion::V4
            } else {
                IpVersion::V6
            };
            if family_addrs.is_empty() {
                // A check URL with no address in this family yields no
                // evidence either way. Marking the family dead here killed
                // (Tcp, V6) on every cycle for v4-only check URLs, wedging
                // the group's v6 connectivity slot shut (#46).
                continue;
            }

            let attempt = probe_http_addrs(
                HttpProbeRequest {
                    alive: self,
                    registration: Some(registered),
                    prober: prober.as_ref(),
                    node_id,
                    addrs: family_addrs,
                    url: &check_url,
                    timeout,
                    cancel,
                    name: node_name,
                },
                |observation| {
                    self.record_health_observation(node_id, Some(registered), observation)
                },
            )
            .await;
            match attempt {
                HttpProbeAttempt::Success(elapsed) => {
                    self.apply_probe_result(
                        node_id,
                        Some(registered),
                        ProbeDomain::Tcp,
                        ipver,
                        Some(elapsed),
                    );
                    any_ok = true;
                }
                HttpProbeAttempt::LocalRefusal => return any_ok,
                HttpProbeAttempt::Cancelled { saw_failure } => {
                    if saw_failure {
                        self.apply_probe_result(
                            node_id,
                            Some(registered),
                            ProbeDomain::Tcp,
                            ipver,
                            None,
                        );
                    }
                    return any_ok;
                }
                HttpProbeAttempt::Failed => {
                    self.apply_probe_result(
                        node_id,
                        Some(registered),
                        ProbeDomain::Tcp,
                        ipver,
                        None,
                    );
                }
            }
        }

        if any_ok {
            tracing::debug!("Node '{}' is alive after HTTP health check", node_name);
        } else {
            tracing::debug!(
                "Node '{}' failed HTTP health check for '{}' through proxy endpoint {}",
                node_name,
                check_url,
                registered.raw_probe_address.as_deref().unwrap_or_default()
            );
        }

        any_ok
    }

    /// Probe a group member against a custom per-group check URL
    /// (sing-box urltest `url` option). `tag` is the member identity the
    /// result is recorded under (a direct member's node name, or a
    /// sub-group's tag); `leaf` is the concrete node actually dialed (for
    /// sub-group member, its current pick). TCP-only HTTP like the global
    /// path: try up to 3 resolved addresses (any family),
    /// first success wins. State is tracked per (tag, url) and never
    /// touches the global six domains.
    #[cfg(test)]
    pub(super) async fn probe_node_with_url(
        &self,
        tag: &str,
        leaf: Uuid,
        url: &str,
        timeout: Duration,
        native: Option<(GroupProbeContext, Uuid)>,
    ) -> bool {
        let Ok(permit) = self.acquire_health_probe() else {
            return false;
        };
        let cancel = permit.cancellation();
        self.probe_url_in(tag, leaf, url, timeout, native, &cancel)
            .await
    }
    pub(super) async fn probe_url_in(
        &self,
        tag: &str,
        leaf: Uuid,
        url: &str,
        timeout: Duration,
        native: Option<(GroupProbeContext, Uuid)>,
        cancel: &ProbeCancellation,
    ) -> bool {
        // direct/block exemption, same rationale as probe_node. The
        // vacuous success still advances the (tag, url) liveness machine:
        // the tag may carry failures earned by a previous non-builtin leaf,
        // and leaving them would filter this member forever.
        if matches!(
            leaf,
            honk_config::config::DIRECT_NODE_ID | honk_config::config::BLOCK_NODE_ID
        ) {
            self.mark_url_probe_succeeded(tag, url);
            return true;
        }
        let registration = self.registered.read().nodes.get(&leaf).cloned();
        let prober_opt = self.http_prober.read().clone();
        let Some(ref prober) = prober_opt else {
            return false;
        };
        let addrs = match self.check_ips_for_url(url, cancel).await {
            Ok(addrs) => addrs,
            Err(_) => {
                tracing::debug!("Health check target resolution was locally refused for '{url}'");
                return false;
            }
        };
        if cancel.is_cancelled() {
            return false;
        }
        if addrs.is_empty() {
            tracing::debug!(
                "Health check found no addresses for '{}' (member '{}')",
                url,
                tag
            );
            self.record_url_probe_failure(tag, url);
            return false;
        }

        let selected = &addrs[..addrs.len().min(3)];
        let attempt = probe_http_addrs(
            HttpProbeRequest {
                alive: self,
                registration: registration.as_ref(),
                prober: prober.as_ref(),
                node_id: leaf,
                addrs: selected,
                url,
                timeout,
                cancel,
                name: tag,
            },
            |observation| {
                if let Some((context, epoch)) = native {
                    self.record_group_health_observation(
                        leaf,
                        registration.as_ref(),
                        context,
                        epoch,
                        observation,
                    );
                }
            },
        )
        .await;
        match attempt {
            HttpProbeAttempt::Success(elapsed) => {
                self.record_url_probe_success(tag, url, elapsed);
                true
            }
            HttpProbeAttempt::LocalRefusal => false,
            HttpProbeAttempt::Cancelled { saw_failure } => {
                if saw_failure {
                    self.record_url_probe_failure(tag, url);
                }
                false
            }
            HttpProbeAttempt::Failed => {
                tracing::debug!(
                    "Member '{}' (leaf '{}') failed HTTP health check against custom URL '{}'",
                    tag,
                    leaf,
                    url
                );
                self.record_url_probe_failure(tag, url);
                false
            }
        }
    }

    /// Raw TCP connect health check when no HTTP prober or check URL is configured.
    async fn probe_node_tcp(
        &self,
        node_id: Uuid,
        node_name: &str,
        node_addr: Option<&str>,
        timeout: Duration,
        registration: Option<&Arc<RegisteredNode>>,
        cancel: &ProbeCancellation,
    ) -> bool {
        // A virtual chain has no endpoint of its own. With no raw target,
        // leave both families' health state alone.
        let Some(addr) = node_addr else {
            return [IpVersion::V4, IpVersion::V6]
                .into_iter()
                .any(|ipver| self.store.is_alive_for(node_id, ProbeDomain::Tcp, ipver));
        };
        let (host, port) = match addr.rsplit_once(':') {
            Some((host, port)) => port.parse::<u16>().map_or((addr, 80), |port| (host, port)),
            None => (addr, 80),
        };
        let registry = self.runtime_registry.get();
        let generation = match registry {
            Some(load) => match load() {
                Some(current) => Some(current),
                None => return false,
            },
            None => None,
        };
        let current = || {
            !cancel.is_cancelled()
                && Self::same_registration(self.registered.read().nodes.get(&node_id), registration)
                && generation.as_ref().is_none_or(|g| {
                    !g.is_shutdown()
                        && registry
                            .and_then(|load| load())
                            .is_some_and(|r| Arc::ptr_eq(&r, g))
                })
        };
        if !current() {
            return false;
        }
        let addrs = match self.resolve_host_in(host, port, cancel).await {
            Ok(addrs) if !addrs.is_empty() => addrs,
            Ok(_) if !current() => return false,
            Ok(_) => {
                tracing::debug!(
                    "Health check DNS resolution failed for node '{}' ({}): system lookup failed",
                    node_name,
                    addr
                );
                self.apply_probe_result(
                    node_id,
                    registration,
                    ProbeDomain::Tcp,
                    IpVersion::V4,
                    None,
                );
                self.apply_probe_result(
                    node_id,
                    registration,
                    ProbeDomain::Tcp,
                    IpVersion::V6,
                    None,
                );
                return false;
            }
            Err(_) => {
                tracing::debug!(
                    "Health check target resolution was locally refused for node '{}' ({})",
                    node_name,
                    addr
                );
                return false;
            }
        };

        let mut by_family: [Vec<SocketAddr>; 2] = [Vec::new(), Vec::new()];
        for &a in &addrs {
            by_family[usize::from(a.is_ipv6())].push(a);
        }

        let mut any_ok = false;
        for (idx, family_addrs) in by_family.iter().enumerate() {
            if family_addrs.is_empty() {
                continue;
            }
            let ipver = if idx == 0 {
                IpVersion::V4
            } else {
                IpVersion::V6
            };

            let deadline = Deadline::now() + timeout;
            let Ok(io_permit) = cancel.acquire_io(deadline).await else {
                return any_ok;
            };
            if !current() {
                return any_ok;
            }
            let factory = self.raw_probe_observer.read().clone();
            let observer = factory.and_then(|open| open(node_id, ipver));

            let mark = Some(self.so_mark.unwrap_or_else(crate::util::bypass_mark));
            let started = std::sync::atomic::AtomicBool::new(false);
            let remaining = deadline.saturating_duration_since(Deadline::now());
            let attempt_timeout = raw_tcp_attempt_timeout(remaining, family_addrs.len());
            let race = crate::address_race::race_resolved_addrs_for(
                crate::address_race::AddressKind::Tcp,
                family_addrs,
                |error| !current() || crate::fault::is_local_refusal(error),
                |target_addr| {
                    let started = &started;
                    let current = &current;
                    async move {
                        if !current() {
                            return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
                        }
                        started.store(true, std::sync::atomic::Ordering::Release);
                        let at = Instant::now();
                        crate::util::connect_marked_addr(target_addr, mark, attempt_timeout)
                            .await
                            .map(|_| (target_addr, at.elapsed()))
                    }
                },
            );
            let operation = async {
                match &generation {
                    Some(g) => g.scope_dials(race).await,
                    None => race.await,
                }
            };
            let result = cancel
                .run(tokio::time::timeout_at(deadline, operation))
                .await;
            drop(io_permit);
            if !started.load(std::sync::atomic::Ordering::Acquire) || !current() {
                return any_ok;
            }
            let (probed_addr, outcome) = match result {
                Some(Ok(Some(Ok((target_addr, elapsed))))) => {
                    (target_addr, RawProbeOutcome::Connected(elapsed))
                }
                Some(Ok(Some(Err(error)))) if crate::fault::is_local_refusal(&error) => {
                    drop(observer);
                    continue;
                }
                Some(Ok(Some(Err(error)))) => (
                    *family_addrs.last().unwrap(),
                    RawProbeOutcome::Io(error.kind()),
                ),
                Some(Ok(None)) => continue,
                Some(Err(_)) => (family_addrs[0], RawProbeOutcome::Timeout),
                None => return any_ok,
            };
            let latency = match outcome {
                RawProbeOutcome::Connected(elapsed) => Some(elapsed),
                _ => None,
            };
            self.record_health_observation(
                node_id,
                registration,
                HealthObservation::probe(
                    ProbeDomain::Tcp,
                    HealthMeasurement::TcpConnect,
                    ipver,
                    latency,
                    std::time::SystemTime::now(),
                ),
            );

            if let Some(guard) = observer {
                guard.finish(outcome);
            }
            tracing::debug!(node = node_name, addr = %probed_addr, ?outcome, "Raw TCP health probe");
            self.apply_probe_result(node_id, registration, ProbeDomain::Tcp, ipver, latency);
            any_ok |= latency.is_some();
        }

        // A node address that resolves to a single address family says
        // nothing about the other family's reachability through the tunnel —
        // leave it untouched rather than dead-marking it without evidence.
        if any_ok {
            tracing::debug!("Node '{}' is alive after TCP health check", node_name);
        } else {
            tracing::debug!(
                "Node '{}' failed TCP health check against all addresses ({})",
                node_name,
                addr
            );
        }

        any_ok
    }

    /// A successful exchange need not revive a dead slot: each UDP domain
    /// normally needs two consecutive successes. DNS proves both domains;
    /// a QUIC handshake alone proves only `DataUdp`.
    pub async fn probe_node_udp(&self, node_id: Uuid, timeout: Duration) -> bool {
        self.probe_node_udp_domains(node_id, UdpProbeDomains::BOTH, timeout)
            .await
    }

    /// Probe only the explicitly requested UDP domain(s) (`DnsUdp` and/or `DataUdp`).
    pub async fn probe_node_udp_domains(
        &self,
        node_id: Uuid,
        domains: super::UdpProbeDomains,
        timeout: Duration,
    ) -> bool {
        let registration = self.registered.read().nodes.get(&node_id).cloned();
        self.probe_node_udp_registered(node_id, domains, timeout, registration)
            .await
    }

    pub(super) async fn probe_node_udp_registered(
        &self,
        node_id: Uuid,
        domains: super::UdpProbeDomains,
        timeout: Duration,
        registration: Option<Arc<RegisteredNode>>,
    ) -> bool {
        let Ok(permit) = self.acquire_health_probe() else {
            return false;
        };
        self.probe_udp_in(
            node_id,
            domains,
            timeout,
            registration,
            permit.cancellation(),
        )
        .await
    }
    pub(super) async fn probe_udp_in(
        &self,
        node_id: Uuid,
        domains: UdpProbeDomains,
        timeout: Duration,
        registration: Option<Arc<RegisteredNode>>,
        cancel: ProbeCancellation,
    ) -> bool {
        if !Self::same_registration(
            self.registered.read().nodes.get(&node_id),
            registration.as_ref(),
        ) {
            return false;
        }
        // direct/block UDP liveness carries no verdict: the builtins are
        // never marked dead, and the UDP check target (e.g. 8.8.8.8) is not
        // a reliable direct-egress signal either.
        if matches!(
            node_id,
            honk_config::config::DIRECT_NODE_ID | honk_config::config::BLOCK_NODE_ID
        ) {
            return true;
        }
        // Clone the Arc out of the lock before awaiting (parking_lot guard
        // is !Send).
        let prober = self.udp_prober.read().clone();
        let Some(prober) = &prober else {
            return false;
        };

        const IPVERS: [IpVersion; 2] = [IpVersion::V4, IpVersion::V6];
        let outcome = prober.probe_udp(node_id, domains, timeout, cancel).await;
        for observation in outcome.observations.into_iter().flatten() {
            self.record_health_observation(node_id, registration.as_ref(), observation);
        }
        let measured = |result: Option<anyhow::Result<Duration>>| {
            result.filter(|result| {
                !result
                    .as_ref()
                    .is_err_and(|e| crate::fault::is_local_refusal(e.as_ref()))
            })
        };
        let (dns, data) = (measured(outcome.dns), measured(outcome.data_path));
        tracing::debug!(node = %node_id, ?dns, ?data, "UDP health probe");
        let apply = |domain, family, latency| {
            self.apply_probe_result(node_id, registration.as_ref(), domain, family, latency);
        };
        let both = |domain, latency| IPVERS.into_iter().for_each(|v| apply(domain, v, latency));
        if let (Some(Err(_)), Some(Ok(elapsed))) = (&dns, &data) {
            // A DNS down edge can retire endpoints. Publish it before the sibling's
            // recovery, with a fresh registration check for each individual callback.
            for family in IPVERS {
                apply(ProbeDomain::DnsUdp, family, None);
                apply(ProbeDomain::DataUdp, family, Some(*elapsed));
            }
            return true;
        }
        if let Some(result) = dns {
            let elapsed = result.ok();
            // A single HTTPS target without H3 must not close the generic UDP slot.
            both(ProbeDomain::DataUdp, data.and_then(Result::ok).or(elapsed));
            both(ProbeDomain::DnsUdp, elapsed);
            elapsed.is_some()
        } else if let Some(result) = data {
            let elapsed = result.ok();
            both(ProbeDomain::DataUdp, elapsed);
            elapsed.is_some()
        } else {
            false
        }
    }
}

struct HttpProbeRequest<'a> {
    alive: &'a AliveDialerSet,
    registration: Option<&'a Arc<RegisteredNode>>,
    prober: &'a dyn HttpProber,
    node_id: Uuid,
    addrs: &'a [SocketAddr],
    url: &'a str,
    timeout: Duration,
    cancel: &'a ProbeCancellation,
    name: &'a str,
}

enum HttpProbeAttempt {
    Success(Duration),
    Failed,
    LocalRefusal,
    Cancelled { saw_failure: bool },
}

async fn probe_http_addrs(
    request: HttpProbeRequest<'_>,
    mut on_observation: impl FnMut(HealthObservation),
) -> HttpProbeAttempt {
    use HttpProbeResult::*;
    let HttpProbeRequest {
        alive,
        registration,
        prober,
        node_id,
        addrs,
        url,
        timeout,
        cancel,
        name,
    } = request;
    let mut saw_failure = false;
    let mut last_failure = None;
    for &addr in addrs {
        let deadline = Deadline::now() + timeout;
        let run = async {
            let _io = cancel.acquire_io(deadline).await.map_err(|e| {
                (e == crate::proxy::PacketRejection::Capacity)
                    .then(|| crate::fault::LocalRefusal::from(e))
            })?;
            if !AliveDialerSet::same_registration(
                alive.registered.read().nodes.get(&node_id),
                registration,
            ) {
                return Err(None);
            }
            let outcome = prober
                .probe_http(node_id, addr, url, timeout, cancel.clone())
                .await;
            match outcome.result {
                Cancelled => Err(None),
                LocalRefusal(r) => Err(Some(r)),
                _ => Ok(outcome),
            }
        };
        let result = if let Some(wave) = &cancel.score_wave {
            let key = crate::group::score::wave::HttpKey {
                node: node_id,
                addr,
                url: url.to_owned(),
                timeout,
                method: alive.check_method.read().clone(),
                registration: registration.map_or(0, |r| Arc::as_ptr(r) as usize),
            };
            wave.http_probe(key, run).await
        } else {
            run.await
        };
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(Some(r)) => LocalRefusal(r).into(),
            Err(None) => return HttpProbeAttempt::Cancelled { saw_failure },
        };
        tracing::debug!(node = %node_id, name, %addr, result = ?outcome.result, "HTTP health probe");
        match outcome.result {
            WarmSuccess(elapsed) => {
                if let Some(observation) = outcome.observation {
                    on_observation(observation);
                }
                return HttpProbeAttempt::Success(elapsed);
            }
            LocalRefusal(_) => return HttpProbeAttempt::LocalRefusal,
            SetupFailure(_) | ExchangeFailure(_) => {
                saw_failure = true;
                last_failure = outcome.observation.or(last_failure);
            }
            Cancelled => unreachable!(),
        }
    }
    if let Some(observation) = last_failure.filter(|_| !cancel.is_cancelled()) {
        on_observation(observation);
    }
    HttpProbeAttempt::Failed
}

/// Bound each raw-TCP probe attempt inside the remaining family deadline when
/// racing multiple addresses so stalled endpoints time out and demote before
/// outer cancellation, and multi-wave lists leave time for the next wave.
pub(super) fn raw_tcp_attempt_timeout(remaining: Duration, addr_count: usize) -> Duration {
    if addr_count > crate::address_race::MAX_IN_FLIGHT {
        (remaining / 2)
            .max(Duration::from_millis(250))
            .min(remaining)
    } else if addr_count > 1 {
        let margin = (remaining / 10).min(Duration::from_millis(100));
        remaining
            .saturating_sub(margin)
            .max(Duration::from_millis(1))
            .min(remaining)
    } else {
        remaining
    }
}
