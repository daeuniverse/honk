use super::*;
use honk_outbound::alive::{RouteHttpProber, RouteProbeTicket};
use honk_outbound::group::DialKey;
use honk_outbound::proxy::DialRef;
use honk_outbound::runtime::OutboundRuntimeRegistry;
use tokio::time::Instant as Deadline;

/// Adapts health configuration, generation ownership, and Score feedback
/// to the shared outbound HTTP measurement.
pub(in crate::control) struct ProxyHttpProber {
    pub(super) published: WeakPublishedGeneration,
    pub(super) proxy_registry: Arc<ProxyRegistry>,
    check_method: String,
    udp_recovery_resolver: Option<crate::outbound::ResolveHook>,
}

impl ProxyHttpProber {
    pub(in crate::control) fn new(
        published: WeakPublishedGeneration,
        proxy_registry: Arc<ProxyRegistry>,
        check_method: String,
    ) -> Self {
        Self {
            published,
            proxy_registry,
            check_method,
            udp_recovery_resolver: None,
        }
    }

    pub(in crate::control) fn with_udp_recovery_resolver(
        mut self,
        resolver: crate::outbound::ResolveHook,
    ) -> Self {
        self.udp_recovery_resolver = Some(resolver);
        self
    }
}

impl honk_outbound::alive::HttpProber for ProxyHttpProber {
    fn probe_http(
        &self,
        node_id: uuid::Uuid,
        addr: SocketAddr,
        url: &str,
        timeout: Duration,
        cancel: honk_outbound::alive::ProbeCancellation,
    ) -> std::pin::Pin<
        Box<dyn Future<Output = honk_outbound::alive::HttpProbeOutcome> + Send + 'static>,
    > {
        let binding = self.published.upgrade();
        let registry = self.proxy_registry.clone();
        let check_url = url.to_string();
        let check_method = self.check_method.clone();

        Box::pin(async move {
            if cancel.is_cancelled() {
                return honk_outbound::alive::HttpProbeResult::Cancelled.into();
            }
            let Some(binding) = binding else {
                return honk_outbound::alive::HttpProbeResult::Cancelled.into();
            };
            let (config, manager, generation) = (
                &binding.config,
                &binding.group_manager,
                &binding.runtime_registry,
            );
            if generation.is_shutdown() {
                return honk_outbound::alive::HttpProbeResult::Cancelled.into();
            }
            let Some(node) = config.nodes.iter().find(|node| node.id == node_id) else {
                return honk_outbound::alive::HttpProbeResult::SetupFailure(
                    "node not found".into(),
                )
                .into();
            };
            let protocol = node.protocol();
            let Some(entry) = registry.find(protocol) else {
                return honk_outbound::alive::HttpProbeResult::SetupFailure(format!(
                    "no handler for protocol {:?}",
                    protocol
                ))
                .into();
            };
            let connect_timeout = Duration::from_millis(config.global.connect_timeout_ms);
            let request = match honk_outbound::urltest::health_http_probe_request(
                &check_url,
                &check_method,
            ) {
                Ok(request) => request,
                Err(error) => {
                    return honk_outbound::alive::HttpProbeResult::SetupFailure(format!(
                        "invalid HTTP probe request: {error:#}"
                    ))
                    .into();
                }
            };
            let host = request
                .uri()
                .host()
                .unwrap_or_default()
                .trim_matches(['[', ']']);
            let target_domain =
                if protocol == NodeProtocol::Direct || host.parse::<std::net::IpAddr>().is_ok() {
                    None
                } else {
                    Some(host.to_string())
                };
            let (runtime, ephemeral) = match honk_outbound::urltest::try_probe_runtime(
                generation,
                node,
                honk_outbound::proxy::WarmRequirement::Session,
            ) {
                Ok(runtime) => runtime,
                Err(_) => {
                    return honk_outbound::alive::HttpProbeResult::SetupFailure(
                        "invalid node for health probe".into(),
                    )
                    .into();
                }
            };
            let family = target_family(addr);
            let warm = cancel
                .run(runtime.scope_tasks(generation.scope_dials(
                    honk_outbound::urltest::warm_http_probe(
                        &runtime,
                        entry.has_warmable().then_some(entry),
                        connect_timeout,
                        timeout,
                    ),
                )))
                .await;
            let Some(warm) = warm else {
                close_ephemeral(ephemeral, &cancel).await;
                return honk_outbound::alive::HttpProbeResult::Cancelled.into();
            };
            if let Err(error) = warm {
                close_ephemeral(ephemeral, &cancel).await;
                if let Some(rejection) = honk_outbound::fault::local_refusal(error.as_ref()) {
                    return honk_outbound::alive::HttpProbeResult::LocalRefusal(rejection).into();
                }
                let observation = entry.has_warmable().then(|| HealthObservation {
                    error: Some("warm_failed"),
                    ..HealthObservation::probe(
                        ProbeDomain::Tcp,
                        HealthMeasurement::HttpHeaders,
                        family,
                        None,
                        std::time::SystemTime::now(),
                    )
                });
                return honk_outbound::alive::HttpProbeOutcome {
                    result: honk_outbound::alive::HttpProbeResult::SetupFailure(format!(
                        "warm failed: {error:#}"
                    )),
                    observation,
                };
            }

            let mut qualified = None;
            let opened = std::time::Instant::now();
            let result = cancel
                .run(runtime.scope_tasks(generation.scope_dials(
                    honk_outbound::urltest::measure_http_probe(
                        &runtime,
                        entry,
                        &request,
                        addr,
                        target_domain.as_deref(),
                        connect_timeout,
                        timeout,
                        Some(&mut qualified),
                    ),
                )))
                .await;
            let Some(result) = result else {
                close_ephemeral(ephemeral, &cancel).await;
                return honk_outbound::alive::HttpProbeResult::Cancelled.into();
            };
            if let Some(rtt) = qualified {
                cancel.measured(
                    manager,
                    node.id,
                    (
                        ProbeDomain::Tcp,
                        addr,
                        &check_url,
                        request.method().as_str(),
                    ),
                    opened,
                    Some(rtt),
                );
            }
            let observation = if result.as_ref().is_err_and(|e| is_local_refusal(e.as_ref())) {
                None
            } else {
                Some(honk_outbound::alive::HealthObservation::probe(
                    ProbeDomain::Tcp,
                    honk_outbound::alive::HealthMeasurement::HttpHeaders,
                    family,
                    result.as_ref().ok().map(|sample| sample.latency),
                    result.as_ref().map_or_else(
                        |_| std::time::SystemTime::now(),
                        |sample| sample.observed_at,
                    ),
                ))
            };
            close_ephemeral(ephemeral, &cancel).await;
            let result = match result {
                Ok(sample) => honk_outbound::alive::HttpProbeResult::WarmSuccess(sample.latency),
                Err(error) => {
                    if let Some(rejection) = honk_outbound::fault::local_refusal(error.as_ref()) {
                        return honk_outbound::alive::HttpProbeResult::LocalRefusal(rejection)
                            .into();
                    }
                    honk_outbound::alive::HttpProbeResult::ExchangeFailure(format!("{error:#}"))
                }
            };
            honk_outbound::alive::HttpProbeOutcome {
                result,
                observation,
            }
        })
    }
}

impl ProxyHttpProber {
    fn route_probe_is_current(
        &self,
        ticket: &RouteProbeTicket,
        generation: &Arc<OutboundRuntimeRegistry>,
    ) -> bool {
        self.published.upgrade().is_some_and(|active| {
            Arc::ptr_eq(&active.runtime_registry, generation)
                && !generation.is_shutdown()
                && ticket.is_current_for(&active.group_manager)
        })
    }
}

#[async_trait::async_trait]
impl RouteHttpProber for ProxyHttpProber {
    async fn probe_route_http(
        &self,
        alive: &AliveDialerSet,
        ticket: &RouteProbeTicket,
        deadline: Deadline,
        cancel: &honk_outbound::alive::ProbeCancellation,
    ) -> anyhow::Result<Option<ProbeMeasurement>> {
        let Some(current) = self.published.upgrade() else {
            return Ok(None);
        };
        let (generation, config) = (Arc::clone(&current.runtime_registry), &current.config);
        if !ticket.is_current_for(&current.group_manager) || generation.is_shutdown() {
            return Ok(None);
        }
        let Ok(request) = honk_outbound::urltest::health_http_probe_request(
            ticket.url(),
            &config.global.tcp_check_http_method,
        ) else {
            return Ok(None);
        };
        let connect_timeout = Duration::from_millis(config.global.connect_timeout_ms);
        if Deadline::now() >= deadline || !self.route_probe_is_current(ticket, &generation) {
            return Ok(None);
        }
        let addrs = alive.route_probe_addrs(ticket).await?;
        let target = ticket.target();
        let dial = match &target {
            DialKey::Node(id) => DialRef::Node(*id),
            DialKey::Route(route) => DialRef::Route(route),
        };
        let mut last_error = None;
        for addr in addrs {
            let Ok(_io) = cancel.acquire_io(deadline).await else {
                return Ok(None);
            };
            let remaining = deadline.saturating_duration_since(Deadline::now());
            if remaining.is_zero() || !self.route_probe_is_current(ticket, &generation) {
                return Ok(None);
            }
            // The pinned IP determines the destination family; the request
            // still supplies the configured HTTP Host and verified TLS name.
            let stream = match self
                .proxy_registry
                .dial_ref(
                    Arc::clone(&generation),
                    dial,
                    addr,
                    None,
                    connect_timeout.min(remaining),
                )
                .await
            {
                Ok(stream) => stream,
                Err(error) if is_local_refusal(error.as_ref()) => return Err(error),
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            let remaining = deadline.saturating_duration_since(Deadline::now());
            if remaining.is_zero() || !self.route_probe_is_current(ticket, &generation) {
                return Ok(None);
            }
            // Once the HTTP exchange starts, never replay the configured method.
            let sample =
                honk_outbound::urltest::validate_routed_http_probe(stream, &request, remaining)
                    .await?;
            return Ok(self
                .route_probe_is_current(ticket, &generation)
                .then_some(sample));
        }
        match last_error {
            Some(error) => Err(error),
            None => Ok(None),
        }
    }

    async fn probe_route_udp(
        &self,
        alive: &AliveDialerSet,
        ticket: &RouteProbeTicket,
        deadline: Deadline,
        cancel: honk_outbound::alive::ProbeCancellation,
    ) -> anyhow::Result<()> {
        let Some(current) = self.published.upgrade() else {
            return Ok(());
        };
        let generation = Arc::clone(&current.runtime_registry);
        if !ticket.is_current_for(&current.group_manager) || generation.is_shutdown() {
            return Ok(());
        }
        let connect_timeout = Duration::from_millis(current.config.global.connect_timeout_ms);
        let current = || {
            !cancel.is_cancelled()
                && Deadline::now() < deadline
                && self.route_probe_is_current(ticket, &generation)
        };
        let exchange = async {
            let key = ticket.target();
            let dial = match &key {
                DialKey::Node(id) => DialRef::Node(*id),
                DialKey::Route(route) => DialRef::Route(route),
            };
            let terminal = self.proxy_registry.udp_framing_node(&generation, dial)?;
            let address = cancel
                .scope_resolution(alive.route_udp_probe_addr(
                    ticket,
                    |port| honk_outbound::descriptor::udp_target_allowed(terminal, port),
                    self.udp_recovery_resolver.as_ref(),
                ))
                .await?;
            let Some(address) = address else {
                return Ok(None);
            };
            let Ok(_io) = cancel.acquire_io(deadline).await else {
                return Ok(None);
            };
            if !current() {
                return Ok(None);
            }
            let budget = connect_timeout.min(deadline.saturating_duration_since(Deadline::now()));
            let transport = match dial {
                DialRef::Node(id) => {
                    self.proxy_registry
                        .dial_udp_transport_runtime(
                            Arc::clone(&generation),
                            id,
                            address,
                            None,
                            budget,
                        )
                        .await?
                }
                DialRef::Route(route) => {
                    self.proxy_registry
                        .dial_udp_route(Arc::clone(&generation), route, address, None, budget)
                        .await?
                }
            };
            if !current() {
                return Ok(None);
            }
            use crate::dns::probe::UdpProbeSend;
            use crate::dns::probe::udp_dns_probe_exchange;
            let send = UdpProbeSend::recovery(dial, terminal.id, &current);
            udp_dns_probe_exchange(transport.as_ref(), send).await?;
            Ok::<_, anyhow::Error>(Some(()))
        };
        let result = tokio::time::timeout_at(deadline, exchange)
            .await
            .unwrap_or_else(|error| Err(error.into()));
        let success = match &result {
            Ok(Some(())) => true,
            Ok(None) => return Ok(()),
            Err(error) if is_local_refusal(error.as_ref()) => return Ok(()),
            Err(_) => false,
        };
        let notifications = {
            if !self.route_probe_is_current(ticket, &generation) {
                return Ok(());
            }
            ticket.settle_udp(success, deadline, &cancel)
        };
        notifications.notify();
        result.map(|_| ())
    }
}
