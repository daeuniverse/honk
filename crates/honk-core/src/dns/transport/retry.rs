use std::future::Future;

use honk_outbound::alive::{IpVersion, RouteHealthRevision};
use honk_outbound::group::{DialKey, ExitCollapse, GroupManager, OwnedTarget, ScoreOutcome};
use honk_outbound::proxy::{DialFailureScope, dial_failure_scope};

/// A DNS query can redial the same path in both its transport and address retry.
#[derive(Default)]
pub(crate) struct RouteFailures(Vec<(DialKey, IpVersion)>);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransportPass {
    First,
    Retry,
    ScoreReplacement,
}

#[derive(Debug, thiserror::Error)]
#[error("DNS transport requests its single protocol retry")]
pub(crate) struct ProtocolRetry(#[source] pub(crate) anyhow::Error);

impl ProtocolRetry {
    pub(crate) fn reused_stream(&self) -> bool {
        self.0.is::<super::idle_pool::ReusedStreamFailure>()
    }
}

pub(crate) enum RouteExchange<'a> {
    Tcp(TcpRouteExchange<'a>),
    Packet(&'a OwnedTarget),
}

pub(crate) struct TcpRouteExchange<'a> {
    pub(crate) manager: &'a std::sync::Arc<GroupManager>,
    pub(crate) group: &'a str,
    pub(crate) family: IpVersion,
    pub(crate) revision: RouteHealthRevision,
    pub(crate) target: &'a OwnedTarget,
    pub(crate) reported_failures: &'a mut RouteFailures,
}

impl TcpRouteExchange<'_> {
    pub(crate) fn report_failure(
        &mut self,
        error: &anyhow::Error,
        stamp: honk_outbound::alive::RouteHealthStamp,
    ) {
        let key = (self.target.key(), self.family);
        if self.has_failure_cause(error)
            && !self.reported_failures.0.contains(&key)
            && self.manager.report_route_failure(
                self.group,
                self.target,
                self.family,
                stamp,
                error.as_ref(),
            )
        {
            self.reported_failures.0.push(key);
        }
    }

    fn has_failure_cause(&self, error: &anyhow::Error) -> bool {
        match dial_failure_scope(error.as_ref()) {
            DialFailureScope::Hop(_) | DialFailureScope::Prefix(_) => true,
            DialFailureScope::Unattributed if self.target.collapse != ExitCollapse::None => {
                honk_outbound::proxy::node_failure(error)
            }
            _ => false,
        }
    }
}

fn packet_score_failure(
    target: &OwnedTarget,
    outcome: ScoreOutcome,
    error: &anyhow::Error,
) -> ScoreOutcome {
    // A configured chain is the selected leaf. The hop locator still needs
    // to identify a hop within the bound path before Score can debit it.
    if let Some(hops) = target.node.resolved_chain_hops()
        && !matches!(
            outcome,
            ScoreOutcome::Cancelled | ScoreOutcome::Shutdown | ScoreOutcome::Rejected
        )
        && match dial_failure_scope(error.as_ref()) {
            DialFailureScope::Hop(index) => index >= hops.len(),
            DialFailureScope::Prefix(index) => index == 0 || index >= hops.len(),
            DialFailureScope::Unattributed => true,
            DialFailureScope::LocalRejection | DialFailureScope::Target => false,
        }
    {
        return ScoreOutcome::RouteFailure;
    }
    target.score_failure(outcome, error.as_ref())
}

pub(crate) fn score_failure(
    target: Option<&OwnedTarget>,
    tcp_route: bool,
    error: &anyhow::Error,
) -> ScoreOutcome {
    let outcome = ScoreOutcome::from_error(error);
    match target {
        Some(target) if tcp_route => target.score_failure(outcome, error.as_ref()),
        Some(target) => packet_score_failure(target, outcome, error),
        None => outcome,
    }
}

pub(super) fn should_retry(error: &anyhow::Error) -> bool {
    !honk_outbound::fault::is_local_refusal(error.as_ref())
        && !error.chain().any(|cause| {
            cause.is::<super::doh_message::DeterministicResponse>()
                || cause.is::<super::body::DnsMessageTooLarge>()
        })
}

#[cfg(test)]
pub(super) async fn exchange_with_retry<Once, Fut, Reset, ResetFut>(
    label: &'static str,
    raw_query: &[u8],
    once: Once,
    reset: Reset,
    feedback: Option<crate::observe::meter::CoreFlowMeter>,
) -> anyhow::Result<Vec<u8>>
where
    Once: Fn(Option<super::AttemptFeedback>) -> Fut,
    Fut: Future<Output = anyhow::Result<Vec<u8>>>,
    Reset: FnOnce(&anyhow::Error) -> ResetFut,
    ResetFut: Future<Output = ()>,
{
    exchange_with_route_retry(
        label,
        raw_query,
        once,
        reset,
        feedback.map(super::AttemptFeedback::Admitted),
        None,
        None,
    )
    .await
}

pub(super) async fn exchange_with_route_retry<Once, Fut, Reset, ResetFut>(
    label: &'static str,
    raw_query: &[u8],
    once: Once,
    reset: Reset,
    feedback: Option<super::AttemptFeedback>,
    route: Option<RouteExchange<'_>>,
    external_retry: Option<bool>,
) -> anyhow::Result<Vec<u8>>
where
    Once: Fn(Option<super::AttemptFeedback>) -> Fut,
    Fut: Future<Output = anyhow::Result<Vec<u8>>>,
    Reset: FnOnce(&anyhow::Error) -> ResetFut,
    ResetFut: Future<Output = ()>,
{
    let (score_target, route) = match route {
        Some(RouteExchange::Tcp(route)) => (Some(route.target), Some(route)),
        Some(RouteExchange::Packet(target)) => (Some(target), None),
        None => (None, None),
    };
    let first_stamp = route.as_ref().map(|route| route.revision.admit());
    let reporter = feedback;
    let first_result = {
        let exchange = once(reporter.clone());
        let exchange = std::pin::pin!(exchange);
        let exchange = crate::observe::flows::dns::transport_exchange_scope(raw_query, exchange);
        exchange.await
    };
    let (result, stamp, previous_error) = match first_result {
        Ok(response) => (Ok(response), first_stamp, None),
        Err(first) if external_retry == Some(true) || !should_retry(&first) => {
            (Err(first), first_stamp, None)
        }
        Err(first) => {
            record_reset(label);
            reset(&first).await;
            if external_retry.is_some() {
                return Err(anyhow::Error::new(ProtocolRetry(first)));
            }
            if let Some(reporter) = &reporter {
                reporter.restart()?;
            }
            let retry_stamp = route.as_ref().map(|route| route.revision.admit());
            let exchange = once(reporter.clone());
            let exchange = std::pin::pin!(exchange);
            let exchange =
                crate::observe::flows::dns::transport_exchange_scope(raw_query, exchange);
            let result = exchange.await.map_err(|error| {
                let detail = error.to_string();
                error.context(format!(
                    "{label} failed after retry: {detail} (first: {first})"
                ))
            });
            (result, retry_stamp, first_stamp.map(|stamp| (first, stamp)))
        }
    };
    let valid = (reporter.is_some() || route.is_some())
        && result
            .as_ref()
            .is_ok_and(|response| super::is_valid_response(raw_query, response));
    if let Some(reporter) = &reporter {
        let outcome = match &result {
            Ok(_) if valid => ScoreOutcome::Success,
            Ok(_) if score_target.is_some() => ScoreOutcome::RouteFailure,
            Ok(_) => ScoreOutcome::Other,
            Err(error) => score_failure(score_target, route.is_some(), error),
        };
        if !reporter.finish(outcome) {
            return result;
        }
    }
    if let (Some(mut route), Some(stamp)) = (route, stamp) {
        if valid {
            if reporter
                .as_ref()
                .is_some_and(|r| r.defer_response(&route, stamp))
            {
                return result;
            }
            route.manager.report_route_response(
                route.group,
                route.target.key(),
                route.family,
                stamp,
                None,
            );
        } else {
            let failure = match &result {
                Err(error)
                    if dial_failure_scope(error.as_ref()) == DialFailureScope::LocalRejection =>
                {
                    None
                }
                Err(error) if route.has_failure_cause(error) => Some((error, stamp)),
                _ => previous_error
                    .as_ref()
                    .filter(|(error, _)| route.has_failure_cause(error))
                    .map(|(error, stamp)| (error, *stamp)),
            };
            if let Some((error, stamp)) = failure {
                route.report_failure(error, stamp);
            }
        }
    }
    result
}

fn record_reset(label: &'static str) {
    crate::stats::record_dns_event(crate::stats::DnsStatEvent::TransportReset);
    tracing::debug!(
        transport = label,
        error_kind = "exchange_failed",
        "DNS transport reset before retry"
    );
}

#[cfg(test)]
mod tests {
    use honk_config::group::GroupPolicy;
    use honk_config::node::{Group, Node};
    use honk_outbound::alive::{IpVersion, ProbeDomain};
    use honk_outbound::group::{
        GroupManager, ScoreOutcome, ScoreSelectionContext, ScoreTarget, SelectionNetwork,
    };
    use std::cell::Cell;
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    #[tokio::test]
    async fn deferred_retry_attributes_the_first_failure_after_a_malformed_reply() {
        use honk_outbound::{
            alive::AliveDialerSet,
            group::{SelectorNetworks, Target},
            proxy::{ChainHopFailure, NodeFailure},
        };
        let nodes = [
            Node::from_share_link("socks5://127.0.0.1:1080#front").unwrap(),
            Node::from_share_link("socks5://127.0.0.1:1081#exit").unwrap(),
        ];
        let group = Group {
            name: "path".into(),
            policy: GroupPolicy::Selector,
            nodes: nodes.iter().map(|n| n.id).collect(),
            exit: Some("exit".into()),
            ..Default::default()
        };
        let manager = Arc::new(GroupManager::with_alive_set(
            &[group],
            &nodes,
            Some(Arc::new(AliveDialerSet::new())),
        ));
        manager.publish_route_health();
        manager
            .set_selector_choice("path", "front", SelectorNetworks::Tcp)
            .unwrap();
        let context = ScoreSelectionContext::aggregate(
            SelectionNetwork::Tcp,
            ProbeDomain::Tcp,
            IpVersion::V4,
        );
        let (plan, revision) = manager.dial_plan_for_target("path", &context, None);
        let entry = plan.entries.into_iter().next().unwrap();
        let target = manager.own_target(Target {
            node: entry.node,
            route: entry.route,
        });
        let mut failures = super::RouteFailures::default();
        let route = super::TcpRouteExchange {
            manager: &manager,
            group: "path",
            family: IpVersion::V4,
            revision,
            target: &target,
            reported_failures: &mut failures,
        };
        let (_receipt, feedback) = super::super::SpeculativeSettlement::new(None).unwrap();
        let calls = Cell::new(0);
        let reply = super::exchange_with_route_retry(
            "test",
            &honk_dns::wire::build_dns_query("example.com", 1),
            |_| async {
                if calls.replace(calls.get() + 1) == 0 {
                    return Err(ChainHopFailure {
                        hop: 0,
                        node: nodes[0].id,
                        error: NodeFailure(io::Error::from(io::ErrorKind::ConnectionReset).into())
                            .into(),
                    }
                    .into());
                }
                Ok(vec![0])
            },
            |_| async {},
            Some(feedback),
            Some(super::RouteExchange::Tcp(route)),
            None,
        )
        .await
        .unwrap();
        assert_eq!(reply, [0]);
        assert_eq!(calls.get(), 2);
        assert_eq!(
            failures.0,
            [(target.key(), IpVersion::V4)],
            "missing deferred first-hop route failure"
        );
    }
    #[test]
    fn packet_score_projection_requires_an_attributable_bound_hop() {
        use honk_outbound::group::OwnedTarget;
        use honk_outbound::proxy::{ChainHopFailure, NodeFailure, PacketRejection, TargetFailure};

        let front = Node::from_share_link("socks5://127.0.0.1:1080#front").unwrap();
        let exit = Node::from_share_link("trojan://secret@127.0.0.1:443#land").unwrap();
        let chain = OwnedTarget::node(Node::chain_from_nodes("via", &[&front, &exit]).unwrap());
        let misplaced = ChainHopFailure {
            hop: 2,
            node: exit.id,
            error: NodeFailure(anyhow::anyhow!("missing admitted hop")).into(),
        };
        for (error, expected) in [
            (anyhow::Error::new(misplaced), ScoreOutcome::RouteFailure),
            (
                TargetFailure(anyhow::anyhow!("requested target refused")).into(),
                ScoreOutcome::TargetFailure,
            ),
            (PacketRejection::Capacity.into(), ScoreOutcome::Rejected),
            (PacketRejection::Cancelled.into(), ScoreOutcome::Cancelled),
        ] {
            let outcome = ScoreOutcome::from_error(&error);
            assert_eq!(
                super::packet_score_failure(&chain, outcome, &error),
                expected
            );
        }
    }

    #[derive(Clone)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("capture").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    // tracing caches each callsite's interest process-wide; a callsite another
    // test thread registers while this subscriber is being installed can stay
    // disabled for it. Only this test runs in the child.
    #[tokio::test]
    async fn failed_exchange_records_reset_before_successful_retry() {
        const NAME: &str =
            "dns::transport::retry::tests::failed_exchange_records_reset_before_successful_retry";
        if crate::test_support::run_exact_in_child("HONK_DNS_RETRY_LOG_CHILD", NAME) {
            return;
        }
        let before = crate::stats::dns_snapshot();
        let calls = AtomicUsize::new(0);
        let resets = AtomicUsize::new(0);
        let captured = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer({
                let captured = Arc::clone(&captured);
                move || Capture(Arc::clone(&captured))
            })
            .finish();
        let _subscriber = tracing::subscriber::set_default(subscriber);

        let response = super::exchange_with_retry(
            "test",
            &[0; 12],
            |_| async {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    anyhow::bail!("secret endpoint value")
                }
                Ok(vec![1, 2, 3])
            },
            |_| async {
                resets.fetch_add(1, Ordering::SeqCst);
            },
            None,
        )
        .await
        .expect("retry succeeds");

        assert_eq!(response, vec![1, 2, 3]);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(resets.load(Ordering::SeqCst), 1);
        let log = String::from_utf8(captured.lock().expect("capture").clone()).expect("UTF-8 log");
        assert!(log.contains("error_kind=\"exchange_failed\""));
        assert!(log.contains("transport=\"test\""));
        assert!(!log.contains("secret endpoint value"));
        assert!(crate::stats::dns_snapshot().delta(before).transport_reset >= 1);
    }

    #[tokio::test]
    async fn dns_retry_settles_score_trial_once() {
        let query = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01,
        ];
        let mut response = query.clone();
        response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());

        for exhausted in [false, true] {
            let nodes = [
                Node::from_share_link("socks5://127.0.0.1:1080#seed").unwrap(),
                Node::from_share_link("socks5://127.0.0.1:1081#challenger").unwrap(),
            ];
            let group = Group {
                name: "score".into(),
                policy: GroupPolicy::Score,
                nodes: nodes.iter().map(|node| node.id).collect(),
                ..Default::default()
            };
            let manager = GroupManager::new(&[group], &nodes);
            let context = ScoreSelectionContext {
                network: SelectionNetwork::Tcp,
                probe_domain: ProbeDomain::Tcp,
                target_family: Some(IpVersion::V4),
                health_family: IpVersion::V4,
                target: Some(ScoreTarget::from(
                    "192.0.2.53:443".parse::<std::net::SocketAddr>().unwrap(),
                )),
            };

            let plan = manager.selection_plan_for_target("score", &context);
            let guard = crate::observe::meter::CoreFlowMeter::admit(
                plan.entries[0].feedback.as_ref().unwrap(),
            )
            .unwrap();
            let starts = || manager.score_state().root_business_starts();
            let calls = Cell::new(0);
            let result = super::exchange_with_retry(
                "test",
                &query,
                |reporter| async {
                    let reporter = reporter.expect("Score reporter");
                    reporter.setup_succeeded();
                    let first_attempt = calls.replace(calls.get() + 1) == 0;
                    if first_attempt || exhausted {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "stale session",
                        )
                        .into());
                    }
                    reporter.tx(query.len() as u64);
                    reporter.rx(response.len() as u64);
                    Ok(response.clone())
                },
                |_| async {
                    assert_eq!(
                        starts(),
                        1,
                        "an address retry cannot start a second business"
                    );
                },
                Some(guard),
            )
            .await;

            assert_eq!(calls.get(), 2);
            if exhausted {
                let error = result.expect_err("retry also resets");
                assert_eq!(
                    error.downcast_ref::<io::Error>().expect("I/O error").kind(),
                    io::ErrorKind::ConnectionReset,
                );
            } else {
                assert_eq!(result.expect("retry succeeds"), response);
            }
            assert_eq!(starts(), 1);
            let (_, snapshot) = manager
                .score_verification_for_network("score", context.network)
                .unwrap();
            assert_eq!(
                snapshot.state == honk_outbound::group::ScoreVerificationState::ObservedUsable,
                !exhausted
            );
        }
    }

    #[tokio::test]
    async fn deterministic_answer_does_not_reset_or_retry() {
        let calls = Arc::new(AtomicUsize::new(0));
        let resets = Arc::new(AtomicUsize::new(0));
        let call_count = Arc::clone(&calls);
        let reset_count = Arc::clone(&resets);

        let error = super::exchange_with_retry(
            "test",
            &[0; 12],
            move |_| {
                call_count.fetch_add(1, Ordering::SeqCst);
                async {
                    Err::<Vec<u8>, _>(
                        crate::dns::transport::doh_message::DeterministicResponse {
                            transport: "DoH",
                            reason: "HTTP status 400".into(),
                        }
                        .into(),
                    )
                }
            },
            move |_| {
                reset_count.fetch_add(1, Ordering::SeqCst);
                async {}
            },
            None,
        )
        .await
        .unwrap_err();

        assert!(
            error
                .chain()
                .any(|cause| cause.is::<super::super::doh_message::DeterministicResponse>())
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(resets.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn local_refusal_does_not_reset_or_retry() {
        use honk_outbound::fault::{LocalRefusal, local_refusal};
        for refusal in [
            honk_outbound::proxy::PacketRejection::Policy.into(),
            LocalRefusal::Capability,
        ] {
            let calls = Arc::new(AtomicUsize::new(0));
            let resets = Arc::new(AtomicUsize::new(0));
            let call_count = Arc::clone(&calls);
            let reset_count = Arc::clone(&resets);

            let error = super::exchange_with_retry(
                "test",
                &[0; 12],
                move |_| {
                    call_count.fetch_add(1, Ordering::SeqCst);
                    async move { Err::<Vec<u8>, _>(refusal.into()) }
                },
                move |_| {
                    reset_count.fetch_add(1, Ordering::SeqCst);
                    async {}
                },
                None,
            )
            .await
            .unwrap_err();

            assert_eq!(local_refusal(error.as_ref()), Some(refusal));
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(resets.load(Ordering::SeqCst), 0);
        }
    }
}
