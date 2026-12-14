//! DNS over QUIC (RFC 9250).
//!
//! One long-lived QUIC connection (ALPN `doq`); each query opens a
//! bidirectional stream, writes a length-prefixed message with ID=0,
//! finishes the send side, and reads the length-prefixed response.

use std::sync::Arc;
use std::time::Duration;

use honk_outbound::quic::{QuicClientConfig, QuicConnection};

use super::framing::{
    force_dns_id_zero, read_length_prefixed, restore_dns_id, write_length_prefixed,
};
use super::lifecycle::{LifecycleSlot, SessionFailure, SessionObservation};
use super::quic::with_packet_cause;
use super::{DialContext, RouteExchange, dns_drivers, quic_connect_endpoint};

/// One physical DoQ connection and its socket/driver owner.
struct DoqConnection {
    connection: QuicConnection,
    _metrics: honk_outbound::quic::QuicConnectionMonitor,
}

impl DoqConnection {
    async fn close(self: Arc<Self>, timeout: Duration) {
        self.connection.shutdown(timeout).await;
    }
}

/// DoQ client for one upstream.
pub struct DoqClient {
    dial: DialContext,
    quic_config: Arc<QuicClientConfig>,
    quic_ep: Arc<honk_outbound::runtime::TaskOwner>,
    connection: LifecycleSlot<DoqConnection>,
}

impl DoqClient {
    pub async fn new(dial: DialContext) -> anyhow::Result<Arc<Self>> {
        Self::in_pool(
            dial,
            Arc::new(crate::dns::upstream_pool::admission::AdmissionGate::new()),
        )
    }

    pub(in crate::dns) fn in_pool(
        dial: DialContext,
        admission: Arc<crate::dns::upstream_pool::admission::AdmissionGate>,
    ) -> anyhow::Result<Arc<Self>> {
        let quic_config = QuicClientConfig::for_dns(
            &dial.endpoint.host,
            dial.endpoint.port,
            &dial.endpoint.sni,
            false,
        )?;
        Ok(Self::configured(
            dial,
            quic_config,
            LifecycleSlot::with_admission(admission),
        ))
    }

    #[cfg(test)]
    pub(super) fn with_quic_config(
        dial: DialContext,
        quic_config: Arc<QuicClientConfig>,
    ) -> Arc<Self> {
        Self::configured(dial, quic_config, LifecycleSlot::new())
    }

    fn configured(
        dial: DialContext,
        quic_config: Arc<QuicClientConfig>,
        connection: LifecycleSlot<DoqConnection>,
    ) -> Arc<Self> {
        Arc::new(Self {
            dial,
            quic_config,
            quic_ep: dns_drivers(),
            connection,
        })
    }

    pub async fn exchange(
        self: &Arc<Self>,
        raw_query: &[u8],
        feedback: Option<crate::observe::meter::CoreFlowMeter>,
    ) -> anyhow::Result<Vec<u8>> {
        self.exchange_routed(
            (raw_query, Default::default()),
            feedback.map(super::AttemptFeedback::Admitted),
            None,
            None,
        )
        .await
    }

    pub(crate) async fn exchange_routed(
        self: &Arc<Self>,
        query: super::WireQuery<'_>,
        feedback: Option<super::AttemptFeedback>,
        route: Option<RouteExchange<'_>>,
        retry: Option<bool>,
    ) -> anyhow::Result<Vec<u8>> {
        super::retry::exchange_with_route_retry(
            "DoQ",
            query.0,
            |reporter| async move { self.exchange_once(query, reporter.as_ref()).await },
            |error| {
                let connection = SessionFailure::<DoqConnection>::session(error);
                async move {
                    if let Some(connection) = connection {
                        self.retire_connection(&connection).await;
                    }
                }
            },
            feedback,
            route,
            retry,
        )
        .await
    }

    async fn exchange_once(
        &self,
        (raw_query, submitted): super::WireQuery<'_>,
        reporter: Option<&super::AttemptFeedback>,
    ) -> anyhow::Result<Vec<u8>> {
        let conn = self.get_conn().await?;
        if let Some(reporter) = reporter {
            reporter.setup_succeeded();
        }
        let io_error = with_packet_cause;
        tokio::time::timeout(self.dial.query_timeout, async {
            let (mut send, mut recv) = conn
                .connection
                .open_bi()
                .await
                .map_err(|error| with_packet_cause(error.into()).context("DoQ open_bi"))?;

            let mut wire = raw_query.to_vec();
            let orig_id = force_dns_id_zero(&mut wire);
            write_length_prefixed(&mut send, &wire)
                .await
                .map_err(io_error)?;
            send.finish()
                .map_err(|error| with_packet_cause(error.into()).context("DoQ finish send"))?;
            submitted.record();
            if let Some(reporter) = reporter {
                reporter.tx(raw_query.len() as u64);
            }

            let mut resp = read_length_prefixed(&mut recv, self.dial.query_timeout)
                .await
                .map_err(io_error)?;
            let expected_id = resp.get(..2) == Some(&[0, 0]);
            restore_dns_id(&mut resp, orig_id);
            if let Some(reporter) = reporter
                && expected_id
                && super::is_valid_response(raw_query, &resp)
            {
                reporter.rx(resp.len() as u64);
            }
            Ok::<_, anyhow::Error>(resp)
        })
        .await
        .unwrap_or_else(|_| {
            Err(anyhow::anyhow!(
                "DoQ exchange timed out after {:?}",
                self.dial.query_timeout
            ))
        })
        .map_err(|error| SessionFailure::new(conn, error).into())
    }

    async fn get_conn(&self) -> anyhow::Result<Arc<DoqConnection>> {
        let observation = SessionObservation::start();
        let result = async {
            let (connection, reused) = self.connection.acquire(|| self.dial()).await?;
            if connection.connection.close_reason().is_some() {
                observation.record(
                    honk_outbound::runtime::flow_observation::SessionEvent::DnsSessionReadyFailed,
                );
                observation.record(
                    honk_outbound::runtime::flow_observation::SessionEvent::DnsSessionRetryStarted,
                );
                self.retire_connection(&connection).await;
                drop(connection);
                let (connection, reused) = self.connection.acquire(|| self.dial()).await?;
                if reused {
                    super::lifecycle::attached();
                }
                return Ok(connection);
            }
            if reused {
                super::lifecycle::attached();
            }
            Ok(connection)
        }
        .await;
        observation.finish(
            result,
            honk_outbound::runtime::flow_observation::SessionEvent::DnsSessionAcquired,
        )
    }

    fn dial(&self) -> impl Future<Output = anyhow::Result<DoqConnection>> + Send + use<> {
        let (dial, owner, config) = (
            self.dial.clone(),
            self.quic_ep.clone(),
            self.quic_config.clone(),
        );
        async move {
            let connection = quic_connect_endpoint(
                &dial,
                &owner,
                &config,
                &dial.endpoint,
                tokio::time::Instant::now() + dial.dial_timeout,
                "DoQ",
            )
            .await?;
            let metrics = honk_outbound::quic::monitor_quic_connection(&connection);
            Ok(DoqConnection {
                connection,
                _metrics: metrics,
            })
        }
    }

    async fn retire_connection(&self, connection: &Arc<DoqConnection>) {
        let timeout = self.dial.query_timeout;
        self.connection
            .retire(connection, move |connection| connection.close(timeout))
            .await;
    }

    pub(crate) fn stop_builder(&self, idle: bool, grace: Duration) -> Option<super::Teardown> {
        let timeout = grace.min(self.dial.query_timeout);
        self.connection
            .stop_build(idle, move |connection| connection.close(timeout))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.connection
            .is_inactive(|connection| connection.connection.close_reason().is_some())
    }

    pub(crate) fn tasks_failed(&self) -> bool {
        self.quic_ep.has_failed()
    }

    pub(crate) async fn close(&self, grace: Duration) {
        let timeout = grace.min(self.dial.query_timeout);
        self.connection
            .close(move |connection| connection.close(timeout))
            .await;
        self.quic_ep.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use honk_config::types::DnsProtocol;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use crate::dns::transport::tests_proto::{
        ProxiedQuicFixture, insecure_quic_config, proxied_quic_fixture, quic_server_endpoint,
        spawn_doq_server,
    };
    use honk_dns::wire::build_dns_query;

    #[tokio::test]
    async fn direct_doq_redials_peer_closed_connection_with_one_socket_credit() {
        direct_doq_redial_with_one_socket_credit(true).await;
    }

    #[tokio::test]
    async fn direct_doq_retries_failed_stream_with_one_socket_credit() {
        direct_doq_redial_with_one_socket_credit(false).await;
    }

    async fn direct_doq_redial_with_one_socket_credit(peer_close: bool) {
        tokio::time::timeout(Duration::from_secs(6), async {
            let (endpoint, address) = quic_server_endpoint(b"doq");
            let (consumed, mut response_read) = tokio::sync::oneshot::channel();
            let server = tokio::spawn(async move {
                for attempt in 0..2 {
                    let connection = endpoint.accept().await.unwrap().await.unwrap();
                    let (mut send, mut recv) = connection.accept_bi().await.unwrap();
                    let mut response = read_length_prefixed(&mut recv, Duration::from_secs(2))
                        .await
                        .unwrap();
                    if attempt == 0 && !peer_close {
                        send.reset(7).unwrap();
                        connection.closed().await;
                        continue;
                    }
                    response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
                    write_length_prefixed(&mut send, &response).await.unwrap();
                    send.finish().unwrap();
                    if attempt == 0 {
                        (&mut response_read).await.unwrap();
                        connection.close(7, b"peer rotation");
                    } else {
                        connection.closed().await;
                    }
                }
            });
            let budget = super::super::DnsSocketBudget::new(1);
            let client = Arc::new(DoqClient {
                dial: DialContext {
                    endpoint: crate::dns::endpoint::DnsEndpoint::parse(
                        &address.to_string(),
                        DnsProtocol::Quic,
                        Some("localhost"),
                    )
                    .unwrap(),
                    query_timeout: Duration::from_secs(1),
                    dial_timeout: Duration::from_secs(2),
                    socket_budget: budget.clone(),
                    proxy: None,
                },
                quic_config: insecure_quic_config(b"doq").await,
                quic_ep: dns_drivers(),
                connection: LifecycleSlot::new(),
            });
            let query = build_dns_query("redial.example", 1);
            if peer_close {
                let response = client.exchange(&query, None).await.unwrap();
                assert!(super::super::is_valid_response(&query, &response));
                consumed.send(()).unwrap();
                assert_eq!(budget.available_sockets(), 0);
                let (observed, _) = client.connection.acquire(|| client.dial()).await.unwrap();
                observed.connection.closed().await;
                drop(observed);
            }

            let response = client.exchange(&query, None).await.unwrap();
            assert!(super::super::is_valid_response(&query, &response));
            assert_eq!(client.connection.init_count(), 2);
            assert_eq!(budget.available_sockets(), 0);
            client.close(Duration::MAX).await;
            server.await.unwrap();
            drop(
                budget
                    .acquire_until(tokio::time::Instant::now() + Duration::from_secs(1))
                    .await
                    .unwrap(),
            );
        })
        .await
        .expect("one-credit DoQ redial must release the retired socket before admission");
    }

    #[tokio::test]
    async fn proxied_doq_reuses_and_closes_packet_endpoint() {
        let (address, server) = spawn_doq_server();
        let endpoint = crate::dns::endpoint::DnsEndpoint::parse(
            &format!("127.0.0.1:{}", address.port()),
            DnsProtocol::Quic,
            Some("localhost"),
        )
        .unwrap();
        let ProxiedQuicFixture {
            dial,
            active,
            runtime_dials,
        } = proxied_quic_fixture(endpoint);
        let client = Arc::new(DoqClient {
            dial,
            quic_config: insecure_quic_config(b"doq").await,
            quic_ep: dns_drivers(),
            connection: LifecycleSlot::new(),
        });
        let store = {
            use crate::observe::flows::FlowStore;
            use crate::observe::test_support::EventCounts;
            let instance = uuid::Uuid::new_v4().to_string();
            Arc::new(FlowStore::new(
                instance.clone(),
                Arc::new(EventCounts::default()),
            ))
        };
        for (index, name) in ["cold.example", "warm.example"].into_iter().enumerate() {
            let query = build_dns_query(name, 1);
            let flow = Arc::new(
                store
                    .begin(
                        crate::observe::vocab::Network::Udp,
                        "127.0.0.1:31000".parse().unwrap(),
                        address,
                    )
                    .unwrap(),
            );
            let observer = flow.observer(13, None, "intercepted_query").unwrap();
            let exchange = client.exchange(&query, None);
            let exchange = observer.scope(exchange);
            let response = exchange.await.unwrap();
            assert!(super::super::is_valid_response(&query, &response));
            assert_eq!(&response[..2], &query[..2]);
            {
                let view = store.test_detail(flow.id());
                assert_eq!(view["trace"]["status"], "complete", "{view:#}");
                let steps = view["trace"]["steps"].as_array().unwrap();
                let lookup = steps
                    .iter()
                    .find(|step| step["stage"] == "dns" && step["data"]["status"] == "succeeded")
                    .unwrap();
                let physical: Vec<_> = steps
                    .iter()
                    .filter(|step| {
                        step["stage"] == "outbound" && step["data"]["kind"] == "transport"
                    })
                    .collect();
                assert_eq!(physical.len(), if index == 0 { 2 } else { 0 }, "{view:#}");
                let attached: Vec<_> = steps
                    .iter()
                    .filter(|step| step["data"]["reason"] == "dns_transport_attached")
                    .collect();
                assert_eq!(attached.len(), index, "{view:#}");
                if index == 1 {
                    assert_eq!(
                        attached[0]["data"]["lookup_id"],
                        lookup["data"]["lookup_id"]
                    );
                    assert_eq!(
                        attached[0]["data"]["attempt_id"],
                        lookup["data"]["attempt_id"]
                    );
                    assert_eq!(attached[0]["generation_id"], lookup["generation_id"]);
                }
                assert!(
                    !steps
                        .iter()
                        .any(|step| step["data"]["reason"] == "target_confirmed"
                            || step["data"]["reason"] == "dns_session_retry_started"
                            || step["data"]["milestone"] == "first_reply")
                );
            }
        }
        assert_eq!(runtime_dials.load(Ordering::SeqCst), 1);
        assert_eq!(active.load(Ordering::SeqCst), 1);

        client.close(Duration::MAX).await;
        assert_eq!(active.load(Ordering::SeqCst), 0);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }
}
