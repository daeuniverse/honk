//! DNS over HTTP/3 (DoH3).
//!
//! One long-lived QUIC connection with ALPN `h3`, carrying POST requests of
//! `application/dns-message` to the configured path (default `/dns-query`).

use super::framing::force_dns_id_zero;
use super::lifecycle::{LifecycleSlot, SessionFailure, SessionObservation};
use super::quic::with_packet_cause;
use super::{
    DialContext, RouteExchange, build_doh_request, check_doh_status, dns_drivers,
    finish_doh_response, quic_connect_endpoint,
};
use bytes::Bytes;
use honk_outbound::quic::{H3Client, H3Error, H3Header, QuicClientConfig, QuicConnection};
use std::sync::Arc;
use std::time::Duration;

struct H3Session {
    sender: H3Client,
    connection: QuicConnection,
    _metrics: honk_outbound::quic::QuicConnectionMonitor,
}
impl H3Session {
    async fn close(self: Arc<Self>, timeout: Duration) {
        self.connection.shutdown(timeout).await;
    }
}

/// DoH3 client for one upstream.
pub struct Doh3Client {
    dial: DialContext,
    quic_config: Arc<QuicClientConfig>,
    quic_ep: Arc<honk_outbound::runtime::TaskOwner>,
    session: LifecycleSlot<H3Session>,
}

impl Doh3Client {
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
        let config = QuicClientConfig::for_dns(
            &dial.endpoint.host,
            dial.endpoint.port,
            &dial.endpoint.sni,
            true,
        )?;
        Ok(Self::configured(
            dial,
            config,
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
        session: LifecycleSlot<H3Session>,
    ) -> Arc<Self> {
        Arc::new(Self {
            dial,
            quic_config,
            quic_ep: dns_drivers(),
            session,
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
            "DoH3",
            query.0,
            |reporter| async move { self.exchange_once(query, reporter.as_ref()).await },
            |error| {
                let session = SessionFailure::<H3Session>::session(error);
                async move {
                    if let Some(session) = session {
                        self.retire_session(&session).await;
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
        let session = self.get_sender().await?;
        if let Some(reporter) = reporter {
            reporter.setup_succeeded();
        }

        tokio::time::timeout(self.dial.query_timeout, async {
            let mut wire = raw_query.to_vec();
            let orig_id = force_dns_id_zero(&mut wire);

            let request = build_doh_request(&self.dial.endpoint, None, "DoH3")?;
            let uri = request.uri();
            let headers = [
                H3Header::new(b":method", b"POST"),
                H3Header::new(b":scheme", b"https"),
                H3Header::new(b":authority", uri.authority().unwrap().as_str().as_bytes()),
                H3Header::new(b":path", uri.path_and_query().unwrap().as_str().as_bytes()),
                H3Header::new(b"content-type", b"application/dns-message"),
                H3Header::new(b"accept", b"application/dns-message"),
            ];
            let result = session
                .sender
                .send_request_observed(
                    &headers,
                    Bytes::from(wire),
                    super::body::MAX_DNS_MESSAGE_SIZE,
                    || {
                        submitted.record();
                        if let Some(r) = reporter {
                            r.tx(raw_query.len() as u64);
                        }
                    },
                )
                .await
                .map_err(|e| match e {
                    H3Error::BodyLimit(size) => super::body::DnsMessageTooLarge::doh3(size).into(),
                    other => with_packet_cause(other.into()),
                })?;
            check_doh_status("DoH3", http::StatusCode::from_u16(result.status)?)?;
            let response = finish_doh_response("DoH3", result.body, orig_id)?;
            if let Some(reporter) = reporter
                && super::is_valid_response(raw_query, &response)
            {
                reporter.rx(response.len() as u64);
            }
            Ok::<_, anyhow::Error>(response)
        })
        .await
        .unwrap_or_else(|_| {
            Err(anyhow::anyhow!(
                "DoH3 exchange timed out after {:?}",
                self.dial.query_timeout
            ))
        })
        .map_err(|error| SessionFailure::new(session, error).into())
    }

    /// A sender on a live QUIC connection; one that closed between queries
    /// is rebuilt before the query goes out rather than failing it.
    async fn get_sender(&self) -> anyhow::Result<Arc<H3Session>> {
        let observation = SessionObservation::start();
        let result = async {
            for attempt in 0..2 {
                let (session, reused) = self.session.acquire(|| self.handshake()).await?;
                if let Some(reason) = session
                    .connection
                    .close_reason()
                    .map(H3Error::Connection)
                    .or_else(|| session.sender.is_draining().then_some(H3Error::GoAway))
                {
                    if attempt == 1 {
                        return Err(
                            SessionFailure::new(session, with_packet_cause(reason.into())).into(),
                        );
                    }
                    use honk_outbound::runtime::flow_observation::SessionEvent;
                    observation.record(SessionEvent::DnsSessionReadyFailed);
                    observation.record(SessionEvent::DnsSessionRetryStarted);
                    self.retire_session(&session).await;
                } else {
                    if reused {
                        super::lifecycle::attached();
                    }
                    return Ok(session);
                }
            }
            unreachable!()
        }
        .await;
        observation.finish(
            result,
            honk_outbound::runtime::flow_observation::SessionEvent::DnsSessionReadySucceeded,
        )
    }

    fn handshake(&self) -> impl Future<Output = anyhow::Result<H3Session>> + Send + use<> {
        let (dial, owner, config) = (
            self.dial.clone(),
            self.quic_ep.clone(),
            self.quic_config.clone(),
        );
        async move {
            let conn = quic_connect_endpoint(
                &dial,
                &owner,
                &config,
                &dial.endpoint,
                tokio::time::Instant::now() + dial.dial_timeout,
                "DoH3 QUIC",
            )
            .await?;
            let sender = match H3Client::new(conn.clone()) {
                Ok(s) => s,
                Err(e) => {
                    conn.shutdown(Duration::ZERO).await;
                    return Err(with_packet_cause(e.into()));
                }
            };
            Ok(H3Session {
                sender,
                _metrics: honk_outbound::quic::monitor_quic_connection(&conn),
                connection: conn,
            })
        }
    }

    async fn retire_session(&self, session: &Arc<H3Session>) {
        let timeout = self.dial.query_timeout;
        self.session
            .retire(session, move |session| session.close(timeout))
            .await;
    }

    pub(crate) fn stop_builder(&self, idle: bool, grace: Duration) -> Option<super::Teardown> {
        let timeout = grace.min(self.dial.query_timeout);
        self.session
            .stop_build(idle, move |session| session.close(timeout))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.session.is_inactive(|session| {
            session.connection.close_reason().is_some() || session.sender.is_draining()
        })
    }

    pub(crate) fn tasks_failed(&self) -> bool {
        self.quic_ep.has_failed()
    }

    pub(crate) async fn close(&self, grace: Duration) {
        let timeout = grace.min(self.dial.query_timeout);
        self.session
            .close(move |session| session.close(timeout))
            .await;
        self.quic_ep.close().await;
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::doh_message::DeterministicResponse;
    use super::super::{DnsMessageTooLarge, MAX_DNS_MESSAGE_SIZE, is_valid_response};
    use super::{Doh3Client, H3Error};
    use honk_config::types::DnsProtocol;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use crate::dns::transport::tests_proto::{
        ProxiedQuicFixture, insecure_quic_config, proxied_quic_fixture, quic_server_endpoint,
    };
    use honk_dns::wire::build_dns_query;

    #[tokio::test]
    async fn direct_doh3_retries_failed_session_with_one_socket_credit() {
        tokio::time::timeout(Duration::from_secs(6), async {
            let (endpoint, address) = quic_server_endpoint(b"h3");
            let query = build_dns_query("redial.example", 1);
            let mut answer = query.clone();
            answer[..2].fill(0);
            answer[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
            let server = tokio::spawn(async move {
                let mut queries = Vec::new();
                for (status, body) in [(503, Vec::new()), (200, answer)] {
                    let connection = endpoint.accept().await.unwrap().await.unwrap();
                    let mut h3 =
                        honk_outbound::quic::testutil::H3Server::new(connection.clone()).unwrap();
                    queries.push(respond_h3(&mut h3, status, body).await);
                    connection.closed().await;
                }
                queries
            });
            let budget = super::super::DnsSocketBudget::new(1);
            let client = Doh3Client::with_quic_config(
                super::DialContext {
                    endpoint: crate::dns::endpoint::DnsEndpoint::parse(
                        &format!("{address}/dns-query"),
                        DnsProtocol::H3,
                        Some("localhost"),
                    )
                    .unwrap(),
                    query_timeout: Duration::from_secs(1),
                    dial_timeout: Duration::from_secs(2),
                    socket_budget: budget.clone(),
                    proxy: None,
                },
                insecure_quic_config(b"h3").await,
            );

            let response = client.exchange(&query, None).await.unwrap();
            assert!(is_valid_response(&query, &response));
            assert_eq!(&response[..2], &query[..2]);
            assert_eq!(client.session.init_count(), 2);
            assert_eq!(budget.available_sockets(), 0);
            client.close(Duration::MAX).await;
            let queries = server.await.unwrap();
            let mut wire_query = query;
            wire_query[..2].fill(0);
            assert_eq!(queries, [wire_query.clone(), wire_query]);
            drop(
                budget
                    .acquire_until(tokio::time::Instant::now() + Duration::from_secs(1))
                    .await
                    .unwrap(),
            );
        })
        .await
        .expect("one-credit DoH3 retry must release the retired socket before admission");
    }

    #[tokio::test]
    async fn proxied_doh3_reuses_and_closes_packet_endpoint() {
        let (endpoint, address) = quic_server_endpoint(b"h3");
        let mut answer = build_dns_query("example.com", 1);
        answer[..2].fill(0);
        answer[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        let server = tokio::spawn(async move {
            let connection = endpoint.accept().await.unwrap().await.unwrap();
            let mut h3 = honk_outbound::quic::testutil::H3Server::new(connection.clone()).unwrap();
            let oversized = vec![b'x'; MAX_DNS_MESSAGE_SIZE + 1];
            for (status, body) in [
                (400, oversized.as_slice()),
                (200, &[0; 3]),
                (200, oversized.as_slice()),
                (200, answer.as_slice()),
            ] {
                let (id, _) = h3.request().await.unwrap();
                h3.respond_streamed(id, status, body).await.unwrap();
            }
            connection.closed().await;
        });
        let endpoint = crate::dns::endpoint::DnsEndpoint::parse(
            &format!("127.0.0.1:{}/dns-query", address.port()),
            DnsProtocol::H3,
            Some("localhost"),
        )
        .unwrap();
        let ProxiedQuicFixture {
            dial,
            active,
            runtime_dials,
        } = proxied_quic_fixture(endpoint);
        let client = Doh3Client::with_quic_config(dial, insecure_quic_config(b"h3").await);
        let query = build_dns_query("example.com", 1);

        let error = client.exchange(&query, None).await.unwrap_err();
        let status = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<DeterministicResponse>())
            .expect("400 must remain a typed HTTP status despite its large body");
        assert_eq!(
            status.reason,
            format!("HTTP status {}", http::StatusCode::BAD_REQUEST)
        );

        let error = client.exchange(&query, None).await.unwrap_err();
        assert!(
            error
                .chain()
                .any(|cause| cause.is::<DeterministicResponse>())
        );

        let error = client.exchange(&query, None).await.unwrap_err();
        assert!(error.chain().any(|cause| cause.is::<DnsMessageTooLarge>()));
        let response = client.exchange(&query, None).await.unwrap();
        assert!(is_valid_response(&query, &response));
        assert_eq!(&response[..2], &query[..2]);
        assert_eq!(runtime_dials.load(Ordering::SeqCst), 1);
        assert_eq!(active.load(Ordering::SeqCst), 1);

        client.close(Duration::MAX).await;
        assert_eq!(active.load(Ordering::SeqCst), 0);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }

    pub(in crate::dns::transport) async fn respond_h3(
        h3: &mut honk_outbound::quic::testutil::H3Server,
        status: u16,
        body: Vec<u8>,
    ) -> Vec<u8> {
        let (id, query) = h3.request().await.unwrap();
        h3.respond(id, status, &body).unwrap();
        query
    }

    #[tokio::test]
    async fn final_attempt_goaway_does_not_block_later_query() {
        let (endpoint, address) = quic_server_endpoint(b"h3");
        let mut answer = build_dns_query("example.com", 1);
        answer[..2].fill(0);
        answer[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        let server = tokio::spawn(async move {
            let first_query = {
                let first = endpoint.accept().await.unwrap().await.unwrap();
                let mut h3 = honk_outbound::quic::testutil::H3Server::new(first.clone()).unwrap();
                let (id, query) = h3.request().await.unwrap();
                let body = vec![b'x'; MAX_DNS_MESSAGE_SIZE + 1];
                h3.respond_streamed(id, 503, &body).await.unwrap();
                first.closed().await;
                query
            };

            let draining = endpoint.accept().await.unwrap().await.unwrap();
            let mut h3 = honk_outbound::quic::testutil::H3Server::new(draining.clone()).unwrap();
            assert_eq!(h3.request_stream().await.unwrap(), 0);
            h3.goaway(0).unwrap();

            let recovered = endpoint.accept().await.unwrap().await.unwrap();
            let mut recovered_h3 =
                honk_outbound::quic::testutil::H3Server::new(recovered.clone()).unwrap();
            let recovered_query = respond_h3(&mut recovered_h3, 200, answer).await;
            recovered.closed().await;
            draining.closed().await;
            (first_query, recovered_query)
        });

        let endpoint = crate::dns::endpoint::DnsEndpoint::parse(
            &format!("127.0.0.1:{}/dns-query", address.port()),
            DnsProtocol::H3,
            Some("localhost"),
        )
        .unwrap();
        let ProxiedQuicFixture {
            dial,
            active,
            runtime_dials,
        } = proxied_quic_fixture(endpoint);
        let client = Doh3Client::with_quic_config(dial, insecure_quic_config(b"h3").await);
        let query = build_dns_query("example.com", 1);
        let error = tokio::time::timeout(Duration::from_secs(5), client.exchange(&query, None))
            .await
            .expect("the query's two attempts must finish")
            .unwrap_err();
        assert!(
            error
                .chain()
                .any(|cause| matches!(cause.downcast_ref::<H3Error>(), Some(H3Error::GoAway))),
            "{error:#}"
        );
        assert!(
            error.to_string().contains("(first: DoH3 HTTP status 503"),
            "{error:#}"
        );
        assert_eq!(runtime_dials.load(Ordering::SeqCst), 2);
        assert!(client.is_empty());
        let response = tokio::time::timeout(Duration::from_secs(2), client.exchange(&query, None))
            .await
            .expect("a later query must not wait on an abandoned close")
            .expect("a later query rebuilds the draining session");
        assert!(is_valid_response(&query, &response));
        assert_eq!(&response[..2], &query[..2]);
        assert_eq!(runtime_dials.load(Ordering::SeqCst), 3);

        client.close(Duration::MAX).await;
        assert_eq!(active.load(Ordering::SeqCst), 0);
        let (first_query, recovered_query) = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
        let mut wire_query = query;
        wire_query[..2].fill(0);
        assert_eq!(first_query, wire_query);
        assert_eq!(recovered_query, wire_query);
    }
}

#[cfg(test)]
mod cancel_tests {
    use super::*;
    use crate::dns::endpoint::DnsEndpoint;
    use crate::dns::transport::tests_proto::insecure_quic_config;
    use crate::dns::transport::tests_proto::quic_server_endpoint;
    use honk_dns::wire::build_dns_query;
    #[tokio::test]
    async fn dns_timeout_stops_only_the_request_with_h3_request_cancelled() {
        tokio::time::timeout(Duration::from_secs(4), async {
            let (ep, address) = quic_server_endpoint(b"h3");
            let (seen, received) = tokio::sync::oneshot::channel();
            let peer = tokio::spawn(async move {
                let c = ep.accept().await.unwrap().await.unwrap();
                assert!(c.max_datagram_size().is_none());
                let mut h = honk_outbound::quic::testutil::H3Server::new(c.clone()).unwrap();
                let id = h.request_stream().await.unwrap();
                seen.send(()).unwrap();
                let code = h.stopped(id).await.unwrap();
                assert!(c.close_reason().is_none());
                code
            });
            let client = Doh3Client::with_quic_config(
                DialContext {
                    endpoint: DnsEndpoint::parse(
                        &address.to_string(),
                        honk_config::types::DnsProtocol::H3,
                        Some("localhost"),
                    )
                    .unwrap(),
                    query_timeout: Duration::from_millis(100),
                    dial_timeout: Duration::from_secs(2),
                    socket_budget: Default::default(),
                    proxy: None,
                },
                insecure_quic_config(b"h3").await,
            );
            let query = build_dns_query("timeout.example", 1);
            let ((), result) = tokio::join!(
                async { received.await.unwrap() },
                client.exchange_once((&query, Default::default()), None)
            );
            assert!(result.unwrap_err().to_string().contains("timed out"));
            assert_eq!(peer.await.unwrap(), 0x10c);
            client.close(Duration::MAX).await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn received_goaway_replaces_the_cached_sender_before_next_query() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (ep, address) = quic_server_endpoint(b"h3");
            let (go, signal) = tokio::sync::oneshot::channel();
            let peer = tokio::spawn(async move {
                let first = ep.accept().await.unwrap().await.unwrap();
                let mut h = honk_outbound::quic::testutil::H3Server::new(first.clone()).unwrap();
                h.goaway(0).unwrap();
                go.send(()).unwrap();
                let next = ep.accept().await.unwrap().await.unwrap();
                let mut h = honk_outbound::quic::testutil::H3Server::new(next.clone()).unwrap();
                let (id, mut wire) = h.request().await.unwrap();
                assert_eq!(&wire[..2], &[0, 0]);
                wire[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
                h.respond(id, 200, &wire).unwrap();
                next.closed().await;
            });
            let client = Doh3Client::with_quic_config(
                DialContext {
                    endpoint: DnsEndpoint::parse(
                        &address.to_string(),
                        honk_config::types::DnsProtocol::H3,
                        Some("localhost"),
                    )
                    .unwrap(),
                    query_timeout: Duration::from_secs(1),
                    dial_timeout: Duration::from_secs(2),
                    socket_budget: super::super::DnsSocketBudget::new(1),
                    proxy: None,
                },
                insecure_quic_config(b"h3").await,
            );
            let (first, _) = client.session.acquire(|| client.handshake()).await.unwrap();
            signal.await.unwrap();
            while !first.sender.is_draining() {
                tokio::task::yield_now().await;
            }
            assert!(first.connection.close_reason().is_none());
            let query = build_dns_query("goaway.example", 1);
            let answer = client
                .exchange_once((&query, Default::default()), None)
                .await
                .unwrap();
            assert!(super::super::is_valid_response(&query, &answer));
            assert_eq!(client.session.init_count(), 2);
            client.close(Duration::MAX).await;
            peer.await.unwrap();
        })
        .await
        .unwrap();
    }
}
