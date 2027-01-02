use std::net::SocketAddr;
use std::sync::{Arc, Weak};

use honk_config::types::DnsProtocol;
use honk_outbound::alive::RouteHealthStamp;
use honk_outbound::group::{ScoreOutcome, ScoreRoute};
use tokio::time::{Instant, timeout_at};

use super::UpstreamPool;
use super::admission::{AdmissionGate, AdmissionPermit};
use super::entries::{UdpFamily, UpstreamEntry};
use super::routing::DnsDialRoute;
use crate::dns::transport::{
    AttemptFeedback, IdlePressureRelease, ProtocolRetry, RouteExchange, RouteFailures,
    SpeculativeSettlement, TransportPass, UdpPool, UdpPoolCapacity, score_failure,
};
use honk_dns::ecs::EcsQuery;
use honk_dns::executor::{
    ExchangeBudget, ExchangeError, ExchangeReply, ExchangeRequest, ExchangeTarget, UpstreamExchange,
};
use honk_dns::ir::EcsPolicy;
use honk_dns::query::IngressProfile;

struct UdpRetirementDrain<'a>(&'a UpstreamPool);

impl Drop for UdpRetirementDrain<'_> {
    fn drop(&mut self) {
        self.0.drain_retired_transports(false);
        self.0.socket_budget.reclaim_idle_if_waiting();
    }
}

fn udp_attempt_addresses(
    addresses: &[SocketAddr],
    current: Option<SocketAddr>,
) -> Option<[SocketAddr; 2]> {
    let first = current
        .filter(|address| addresses.contains(address))
        .or_else(|| addresses.first().copied())?;
    let retry = addresses
        .iter()
        .copied()
        .find(|address| address.is_ipv4() != first.is_ipv4())
        .or_else(|| addresses.iter().copied().find(|address| *address != first))
        .unwrap_or(first);
    Some([first, retry])
}

pub(super) fn failure(error: anyhow::Error) -> ExchangeError {
    if error.is::<honk_outbound::group::SpeculativeIneligible>() {
        return ExchangeError::SpeculativeIneligible;
    }
    let terminal = honk_outbound::proxy::is_packet_rejection(&error)
        || honk_outbound::util::socket_protection_terminal(error.as_ref());
    ExchangeError::upstream(error, terminal)
}

pub(super) fn network_changed() -> anyhow::Error {
    anyhow::Error::new(honk_outbound::proxy::PacketRejection::Cancelled)
        .context("DNS attempt aborted by network change")
}
#[derive(Default)]
pub struct PoolAttempt {
    route: Option<DnsDialRoute>,
    retry_route: Option<DnsDialRoute>,
    attempt_deadline: Option<Instant>,
    original: Option<ScoreRoute>,
    first_failure: Option<(SocketAddr, anyhow::Error)>,
    feedback: Option<AttemptFeedback>,
    receipt: Option<SpeculativeSettlement>,
    failures: RouteFailures,
    epoch: Option<u64>,
    answer: Option<Arc<super::addr_cache::Answer>>,
    addresses: Option<Vec<SocketAddr>>,
    tcp: bool,
    truncated: bool,
    outbound: Option<Box<crate::observe::flows::dns::OutboundGuard>>,
}

impl PoolAttempt {
    fn admit(&mut self, route: &DnsDialRoute, speculative: bool) -> anyhow::Result<()> {
        self.receipt = None;
        self.feedback = if speculative && (route.feedback.is_some() || route.has_route_health()) {
            let (receipt, feedback) = SpeculativeSettlement::new(route.feedback.as_ref())?;
            self.receipt = Some(receipt);
            Some(feedback)
        } else if let Some(score) = &route.feedback {
            let business = crate::observe::meter::CoreFlowMeter::admit(score)?;
            self.original.get_or_insert_with(|| business.origin());
            Some(AttemptFeedback::Admitted(business))
        } else {
            None
        };
        Ok(())
    }
}

impl UpstreamPool {
    pub(super) async fn select_udp_pool(
        &self,
        entry: &UpstreamEntry,
        address: SocketAddr,
        attempted: &[Option<Weak<UdpPool>>],
        expand: bool,
    ) -> anyhow::Result<Arc<UdpPool>> {
        let family = usize::from(address.is_ipv6());
        let choose = |keep_fallback: bool| {
            let state = entry.udp.lock();
            let Some(pools) = state.pools[family]
                .as_ref()
                .filter(|pools| pools.address == address)
            else {
                return Err((None, 0));
            };
            // Two snapshots could select a shard as both fallback and victim,
            // pinning the very credit its replacement needs.
            let mut best = None;
            let mut vacant = None;
            for (index, shard) in pools.shards.iter().enumerate() {
                let Some((pool, pending)) = shard
                    .as_ref()
                    .and_then(|pool| pool.reusable_pending().map(|pending| (pool, pending)))
                else {
                    vacant.get_or_insert(index);
                    continue;
                };
                if best.is_none_or(|(_, count)| pending < count)
                    && !attempted
                        .iter()
                        .flatten()
                        .any(|previous| previous.as_ptr() == Arc::as_ptr(pool))
                {
                    best = Some((pool, pending));
                }
            }
            let primary_missing = vacant == Some(0);
            let grow = primary_missing
                || expand
                || best
                    .as_ref()
                    .is_none_or(|(_, pending)| *pending > super::UDP_SHARD_EXPANSION_PENDING);
            let cached = best.map(|(pool, _)| pool);
            if let Some(slot) = vacant.filter(|_| grow) {
                // A strong fallback can pin the credit needed by this creator or
                // the one ahead of us. Only the post-admission snapshot matters.
                let fallback = cached.filter(|_| keep_fallback).map(Arc::downgrade);
                Err((fallback, slot))
            } else {
                Ok(cached.cloned())
            }
        };
        let reuse = |cached: Option<Arc<UdpPool>>| {
            cached
                .map(|pool| (pool, true))
                .ok_or_else(|| anyhow::Error::new(UdpPoolCapacity::SHARDS))
        };
        let (pool, reused) = async {
            if let Ok(cached) = choose(false) {
                return reuse(cached);
            }
            let reset = self.admission.subscribe_reset();
            let deadline = tokio::time::Instant::now() + self.dns_dial_timeout;
            let _creation = tokio::time::timeout_at(deadline, entry.udp_creation[family].acquire())
                .await
                .map_err(|_| {
                    anyhow::Error::new(honk_outbound::proxy::PacketRejection::Capacity)
                        .context("UDP DNS shard creation timed out")
                })??;
            let (fallback, slot) = match choose(true) {
                Ok(cached) => return reuse(cached),
                Err(create) => create,
            };
            let reuse_fallback = || {
                let candidate = fallback.as_ref()?;
                // Serialize the borrow with idle eviction: a detached shard may
                // still be serving its last exchange.
                let state = entry.udp.lock();
                let pools = state.pools[family]
                    .as_ref()
                    .filter(|p| p.address == address)?;
                pools
                    .shards
                    .iter()
                    .flatten()
                    .find(|pool| {
                        Arc::as_ptr(pool) == candidate.as_ptr() && pool.reusable_pending().is_some()
                    })
                    .cloned()
            };
            let (retired_family, retired_shard) = {
                let mut state = entry.udp.lock();
                let retired_family = if state.pools[family]
                    .as_ref()
                    .is_some_and(|pools| pools.address != address)
                {
                    state.current = state
                        .current
                        .filter(|current| current.is_ipv6() != address.is_ipv6());
                    state.pools[family].take()
                } else {
                    None
                };
                let pools = state.pools[family].get_or_insert_with(|| UdpFamily {
                    address,
                    shards: std::array::from_fn(|_| None),
                });
                (retired_family, pools.shards[slot].take())
            };
            let mut replaced = retired_family
                .into_iter()
                .flat_map(|family| family.shards.into_iter().flatten())
                .collect::<Vec<_>>();
            replaced.extend(retired_shard);
            self.retire_udp_pools(replaced);
            let extra = if slot == 0 {
                None
            } else {
                let Some(extra) = self.socket_budget.try_extra_udp() else {
                    return reuse(reuse_fallback());
                };
                Some(extra)
            };
            let permit = if slot == 0 {
                match self.socket_budget.acquire_until(deadline).await {
                    Ok(permit) => permit,
                    Err(error) => return reuse_fallback().map(|pool| (pool, true)).ok_or(error),
                }
            } else {
                let Some(permit) = self.socket_budget.try_acquire() else {
                    return reuse(reuse_fallback());
                };
                permit
            };
            if reset.has_changed().unwrap_or(true) {
                return Err(network_changed());
            }
            let candidate = UdpPool::new_budgeted(
                address,
                self.dns_query_timeout,
                deadline.saturating_duration_since(tokio::time::Instant::now()),
                permit,
                extra,
                &self.socket_budget,
                Arc::clone(&self.active_transport_tasks),
            )
            .await;
            let candidate = match candidate {
                Ok(candidate) => candidate,
                Err(error) if honk_outbound::util::socket_protection_terminal(error.as_ref()) => {
                    return Err(error);
                }
                Err(error) => return reuse_fallback().map(|pool| (pool, true)).ok_or(error),
            };
            if let Some(family) = entry.udp.lock().pools[family].as_mut()
                && !reset.has_changed().unwrap_or(true)
            {
                family.shards[slot] = Some(Arc::clone(&candidate));
                return Ok((candidate, false));
            }
            candidate.close().await;
            Err(network_changed())
        }
        .await?;
        if reused && let Some(observer) = honk_outbound::runtime::flow_observation::current() {
            observer.publish(
                honk_outbound::runtime::flow_observation::FlowEvent::TransportAttached {
                    server_addr: Some(address),
                    resolution_location:
                        honk_outbound::runtime::flow_observation::ResolutionLocation::Local,
                },
            );
        }
        Ok(pool)
    }

    async fn exchange_udp_shards(
        &self,
        entry: &UpstreamEntry,
        address: SocketAddr,
        query: crate::dns::transport::WireQuery<'_>,
    ) -> anyhow::Result<Vec<u8>> {
        // Only the active exchange may pin a retired socket while another shard needs its credit.
        let _retirement = UdpRetirementDrain(self);
        let mut attempted: [Option<Weak<UdpPool>>; super::MAX_UDP_SHARDS] =
            std::array::from_fn(|_| None);
        let mut last_capacity = None;
        for attempt in 0..super::MAX_UDP_SHARDS {
            let selected = self
                .select_udp_pool(entry, address, &attempted[..attempt], attempt != 0)
                .await;
            let pool = match selected {
                Ok(pool) => pool,
                Err(error) if error.is::<UdpPoolCapacity>() => {
                    return Err(last_capacity.unwrap_or(error));
                }
                Err(error) => return Err(error),
            };
            match pool.exchange_reported(query, None).await {
                Ok(response) => return Ok(response),
                Err(error) if error.is::<UdpPoolCapacity>() => {
                    attempted[attempt] = Some(Arc::downgrade(&pool));
                    last_capacity = Some(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(last_capacity.expect("every UDP shard rejected registration"))
    }

    async fn admit_query(&self) -> anyhow::Result<AdmissionPermit<&AdmissionGate>> {
        let admission = self.admission.admit().ok_or_else(|| {
            anyhow::Error::new(honk_outbound::proxy::PacketRejection::Cancelled)
                .context("DNS upstream pool is closed")
        })?;
        #[cfg(test)]
        self.pause_after_admission_for_test().await;
        Ok(admission)
    }

    async fn resolve_target(
        &self,
        entry: &UpstreamEntry,
        state: &mut PoolAttempt,
        epoch: u64,
        budget: &ExchangeBudget,
        address: u8,
    ) -> Result<SocketAddr, ExchangeError> {
        entry.check_explicit_block().map_err(failure)?;
        if let Some(local) = entry.endpoint.local_addr().map_err(failure)? {
            return Ok(local);
        }
        let udp = entry.protocol == DnsProtocol::Udp;
        if state.addresses.is_some() {
            return select_address(state, udp, address);
        }
        // Numeric targets never need to reserve resolver state in their futures.
        let deadline = tokio::time::Instant::now() + self.dns_dial_timeout;
        let (answer, witness) = Box::pin(self.resolve_host(entry, epoch, budget, deadline)).await?;
        let addresses = entry.endpoint.addresses(&answer.ips);
        let mut selected = addresses[0];
        if udp {
            let shards = entry.udp.lock();
            if let Some(current) = shards.current_address()
                && shards.version.ptr_eq(&Arc::downgrade(&answer))
                && addresses.contains(&current)
                && self.addr_cache.live(epoch, &entry.host_key, &answer)
            {
                selected = current;
            }
        }
        if let Some(witness) = witness {
            witness.selected_ip(selected.ip());
        }
        state.answer = Some(answer);
        state.addresses = Some(addresses);
        Ok(selected)
    }

    #[cfg(test)]
    pub(super) async fn resolve_upstream_addr(
        &self,
        entry: &UpstreamEntry,
    ) -> anyhow::Result<SocketAddr> {
        self.resolve_target(
            entry,
            &mut PoolAttempt::default(),
            self.addr_cache.epoch(),
            &ExchangeBudget::default(),
            0,
        )
        .await
        .map_err(Into::into)
    }

    /// Boxed so a direct UDP query, which takes this path only for a TC
    /// fallback, does not reserve transport dial state in its future.
    async fn exchange_routed(
        &self,
        entry: &UpstreamEntry,
        route: &DnsDialRoute,
        raw_query: crate::dns::transport::WireQuery<'_>,
        business: Option<AttemptFeedback>,
        route_failures: &mut RouteFailures,
        pass: TransportPass,
    ) -> (anyhow::Result<Vec<u8>>, Option<RouteHealthStamp>) {
        Box::pin(async move {
            let _release = IdlePressureRelease(&self.socket_budget);
            let exchange = route.route_exchange(entry.protocol, route_failures);
            let stamp = match &exchange {
                Some(RouteExchange::Tcp(tcp)) => Some(tcp.revision.admit()),
                _ => None,
            };
            let result = match self
                .get_transport(entry, route.node.as_deref(), route.target)
                .await
            {
                Ok(transport) => {
                    transport
                        .exchange(raw_query, business, exchange, pass)
                        .await
                }
                Err(error) => {
                    if let Some(business) = business {
                        let (target, tcp) = match &exchange {
                            Some(RouteExchange::Tcp(tcp)) => (Some(tcp.target), true),
                            Some(RouteExchange::Packet(target)) => (Some(*target), false),
                            None => (None, false),
                        };
                        if business.finish(score_failure(target, tcp, &error))
                            && let (Some(RouteExchange::Tcp(mut route)), Some(stamp)) =
                                (exchange, stamp)
                        {
                            route.report_failure(&error, stamp);
                        }
                    }
                    Err(error)
                }
            };
            (result, stamp)
        })
        .await
    }

    async fn exchange_named(
        &self,
        name: &str,
        req: &mut ExchangeRequest<'_, PoolAttempt>,
    ) -> Result<Vec<u8>, ExchangeError> {
        let (raw, ecs, speculative, address, retry) =
            (req.wire, req.ecs, req.speculative, req.address, req.retry);
        let state = &mut *req.state;
        let entry = self.entries.get(name).ok_or(ExchangeError::UnknownTarget)?;
        let udp = entry.protocol == DnsProtocol::Udp;
        let epoch = *state.epoch.get_or_insert_with(|| self.addr_cache.epoch());
        self.addr_cache.check(epoch)?;
        let chosen = if !retry {
            let target = self
                .resolve_target(entry, state, epoch, req.budget, address)
                .await?;
            Some(
                self.resolve_dial_route_for_address(
                    entry,
                    target,
                    state.original.as_ref(),
                    speculative,
                )
                .await
                .map_err(failure)?,
            )
        } else {
            None
        };
        let _admission = self.admit_query().await.map_err(failure)?;
        self.addr_cache.check(epoch)?;
        let pass = if let Some(route) = chosen {
            state.retry_route = None;
            state.attempt_deadline = route
                .score_retry
                .is_some()
                .then(|| Instant::now() + self.dns_dial_timeout);
            state.admit(&route, speculative).map_err(failure)?;
            state.tcp = !udp || route.node.is_some();
            state.route = Some(route);
            TransportPass::First
        } else if let Some(next) = state.retry_route.take() {
            // The executor charged this retry and the pool admitted it before we claim a lease.
            state.admit(&next, false).map_err(failure)?;
            state.route = Some(next);
            TransportPass::ScoreReplacement
        } else {
            if let Some(feedback) = &state.feedback {
                feedback
                    .restart()
                    .map_err(|_| ExchangeError::SpeculativeIneligible)?;
            }
            TransportPass::Retry
        };
        let route = state
            .route
            .as_ref()
            .expect("executor starts a leaf at address zero");
        let subnet = match ecs {
            EcsPolicy::Set(n) if route.node.is_none() => Some(n),
            EcsPolicy::Inherit if route.node.is_none() => self.client_subnet,
            _ => None,
        };
        let injected = subnet.and_then(|n| EcsQuery::prepare(raw, n).ok().flatten());
        let mut stamp = None;
        let outcome = {
            let wire = injected.as_ref().map_or(raw, EcsQuery::wire);
            let exchange = async {
                if std::mem::take(&mut state.truncated) {
                    crate::observe::flows::dns::tcp_fallback();
                }
                if state.tcp {
                    let routed = self.exchange_routed(
                        entry,
                        route,
                        (wire, req.submitted),
                        state.feedback.clone(),
                        &mut state.failures,
                        pass,
                    );
                    let (result, admitted) = if pass == TransportPass::ScoreReplacement {
                        let deadline = state.attempt_deadline.expect("Score retry has a deadline");
                        if Instant::now() < deadline
                            && let Ok(result) = timeout_at(deadline, routed).await
                        {
                            result
                        } else {
                            // Exhausting the first leaf's budget is not evidence against its replacement.
                            if let Some(fb) = state.feedback.take() {
                                fb.finish(ScoreOutcome::Shutdown);
                            }
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "DNS Score retry exceeded the dial deadline",
                            )
                            .into());
                        }
                    } else {
                        routed.await
                    };
                    stamp = admitted;
                    result
                } else {
                    crate::observe::flows::dns::transport("udp", "udp");
                    let query = std::pin::pin!(self.exchange_udp_shards(
                        entry,
                        route.target,
                        (wire, req.submitted)
                    ));
                    crate::observe::flows::dns::transport_exchange_scope(wire, query).await
                }
            };
            let exchange = std::pin::pin!(exchange);
            crate::observe::flows::dns::outbound_scope(
                &mut state.outbound,
                route.observation.as_ref(),
                exchange,
            )
            .await
        };
        // Graceful close lets an admitted exchange finish, but not renew preference.
        if self.addr_cache.epoch() != epoch && self.admission.is_open() {
            return Err(failure(network_changed()));
        }
        let outcome = match outcome {
            Err(e) if !retry && e.is::<ProtocolRetry>() => {
                if route.score_retry.is_none()
                    || e.downcast_ref::<ProtocolRetry>()
                        .is_some_and(ProtocolRetry::reused_stream)
                {
                    return Err(ExchangeError::Retry);
                }
                let deadline = state
                    .attempt_deadline
                    .expect("Score attempt has a deadline");
                let next = if Instant::now() < deadline {
                    // Address retries share the business start, not the current leaf's eligibility.
                    let original = route.feedback.as_ref().expect("Score route has feedback");
                    match self.resolve_score_retry_route(entry, route, original) {
                        Ok(None) => return Err(ExchangeError::Retry),
                        replacement => replacement,
                    }
                } else {
                    Ok(None)
                };
                let ProtocolRetry(inner) = e.downcast::<ProtocolRetry>().unwrap();
                let cause = next.as_ref().err().unwrap_or(&inner);
                if let Some(feedback) = state.feedback.take() {
                    feedback.finish(score_failure(route.node.as_deref(), true, cause));
                }
                route.report_failure(cause, stamp, &mut state.failures);
                if let Some(mut outbound) = state.outbound.take() {
                    outbound.finish_failed(cause);
                }
                if let Some(next) = next.map_err(failure)? {
                    state.retry_route = Some(next);
                    return Err(ExchangeError::Retry);
                }
                Err(inner)
            }
            other => other,
        };
        match outcome {
            Ok(response) if !state.tcp && !retry && honk_dns::response::is_truncated(&response) => {
                state.truncated = true;
                state.tcp = true;
                Err(ExchangeError::Retry)
            }
            Ok(response) => {
                if udp && route.node.is_none() {
                    let mut shards = entry.udp.lock();
                    if self.addr_cache.epoch() == epoch
                        && state.answer.as_ref().map_or_else(
                            || entry.endpoint.host.parse::<std::net::IpAddr>().is_ok(),
                            |a| {
                                a.ips.contains(&route.target.ip())
                                    && self.addr_cache.live(epoch, &entry.host_key, a)
                            },
                        )
                    {
                        shards.mark_current(route.target, state.answer.as_ref());
                    }
                }
                match injected {
                    Some(ecs) => ecs
                        .restore_response(response)
                        .map_err(|_| ExchangeError::InvalidResponse),
                    None => Ok(response),
                }
            }
            Err(e)
                if address == 0
                    && (udp
                        || state
                            .addresses
                            .as_ref()
                            .is_some_and(|v| v.iter().any(|a| *a != route.target)))
                    && !honk_outbound::proxy::is_packet_rejection(&e)
                    && !honk_outbound::util::socket_protection_terminal(e.as_ref())
                    && !e.is::<honk_outbound::group::SpeculativeIneligible>() =>
            {
                state.first_failure = Some((route.target, e));
                Err(ExchangeError::NextAddress)
            }
            Err(e) => Err(failure(
                if let Some((first, cause)) = state.first_failure.take() {
                    e.context(format!(
                        "DNS upstream '{name}' failed via {} (first {first}: {cause:#})",
                        route.target
                    ))
                } else {
                    e
                },
            )),
        }
    }
}

fn select_address(state: &PoolAttempt, udp: bool, index: u8) -> Result<SocketAddr, ExchangeError> {
    let addresses = state.addresses.as_deref().unwrap_or_default();
    if index == 0 {
        return addresses.first().copied().ok_or(ExchangeError::NextAddress);
    }
    let old = state.route.as_ref().map(|r| r.target);
    if udp {
        let [first, second] =
            udp_attempt_addresses(addresses, old).ok_or(ExchangeError::NextAddress)?;
        Ok(if Some(first) == old { second } else { first })
    } else {
        addresses
            .iter()
            .copied()
            .find(|v| Some(*v) != old)
            .ok_or(ExchangeError::NextAddress)
    }
}

impl UpstreamExchange<PoolAttempt> for UpstreamPool {
    type Promotion = SpeculativeSettlement;
    async fn scope_leaf<F>(
        &self,
        target: ExchangeTarget<'_>,
        wire: &[u8],
        speculative: bool,
        attempts: F,
    ) -> Result<ExchangeReply<Self::Promotion>, ExchangeError>
    where
        F: std::future::Future<Output = Result<ExchangeReply<Self::Promotion>, ExchangeError>>
            + Send,
    {
        let mut reset = self.admission.subscribe_reset();
        let _asis = if matches!(target, ExchangeTarget::AsIs(_)) {
            Some(
                self.admission
                    .admit()
                    .ok_or_else(|| failure(network_changed()))?,
            )
        } else {
            None
        };
        let observed = async {
            if speculative {
                return honk_outbound::runtime::flow_observation::without(attempts).await;
            }
            match target {
                ExchangeTarget::Named(name) => {
                    crate::observe::flows::dns::exchange_scope(wire, name, attempts).await
                }
                ExchangeTarget::AsIs(_) => attempts.await,
            }
        };
        tokio::select! {
            biased;
            _ = reset.changed() => Err(failure(network_changed())),
            response = observed => response,
        }
    }

    async fn exchange(
        &self,
        mut request: ExchangeRequest<'_, PoolAttempt>,
    ) -> Result<ExchangeReply<Self::Promotion>, ExchangeError> {
        let operation: futures::future::BoxFuture<
            '_,
            Result<ExchangeReply<Self::Promotion>, ExchangeError>,
        > = Box::pin(async move {
            let (target, wire, ingress, address, retry) = (
                request.target,
                request.wire,
                request.ingress,
                request.address,
                request.retry,
            );
            #[cfg(test)]
            if let (ExchangeTarget::Named(name), Some(fixture)) = (target, &self.fixture) {
                request.submitted.record();
                let wire = fixture.answer(name, wire).await.map_err(failure)?.into();
                return Ok(ExchangeReply {
                    wire,
                    promotion: None,
                });
            }
            let result = match target {
                ExchangeTarget::Named(name) => self.exchange_named(name, &mut request).await,
                ExchangeTarget::AsIs(dst) => {
                    if address != 0 {
                        return Err(ExchangeError::NextAddress);
                    }
                    let op = async {
                        if !retry && matches!(ingress, IngressProfile::Udp { .. }) {
                            self.query_asis_udp((wire, request.submitted), dst).await
                        } else {
                            self.query_asis_tcp((wire, request.submitted), dst).await
                        }
                    };
                    let op = std::pin::pin!(op);
                    let reply = crate::observe::flows::dns::transport_exchange_scope(wire, op)
                        .await
                        .map_err(failure)?;
                    if !retry
                        && matches!(ingress, IngressProfile::Udp { .. })
                        && honk_dns::response::is_truncated(&reply)
                    {
                        crate::observe::flows::dns::tcp_fallback();
                        return Err(ExchangeError::Retry);
                    }
                    Ok(reply)
                }
            }?;
            Ok(ExchangeReply {
                wire: result.into(),
                promotion: request.state.receipt.take(),
            })
        });
        operation.await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_retry_uses_other_family_before_same_family() {
        let ipv6_first = [
            "[2001:db8::1]:53".parse().unwrap(),
            "[2001:db8::2]:53".parse().unwrap(),
            "192.0.2.1:53".parse().unwrap(),
        ];

        assert_eq!(
            udp_attempt_addresses(&ipv6_first, None).unwrap(),
            [ipv6_first[0], ipv6_first[2]]
        );
        assert_eq!(
            udp_attempt_addresses(&ipv6_first, Some(ipv6_first[2])).unwrap(),
            [ipv6_first[2], ipv6_first[0]]
        );
    }
}
