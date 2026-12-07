use std::any::Any;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::{RttEstimator, SpaceId};

use crate::quic::Brutal;

pub(super) struct NegotiatedFactory {
    adaptive: Arc<dyn ControllerFactory + Send + Sync>,
}

impl NegotiatedFactory {
    pub(super) fn new(adaptive: Arc<dyn ControllerFactory + Send + Sync>) -> Self {
        Self { adaptive }
    }
}

impl ControllerFactory for NegotiatedFactory {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        let rate = Arc::new(OnceLock::new());
        Box::new(Negotiated {
            adaptive: Arc::clone(&self.adaptive).build(now, mtu),
            brutal: Brutal::negotiated(now, mtu, Arc::clone(&rate)),
            rate,
        })
    }
}

struct Negotiated {
    adaptive: Box<dyn Controller>,
    brutal: Brutal,
    rate: Arc<OnceLock<u64>>,
}

pub(super) fn apply_server_rx(
    conn: &quinn::Connection,
    local_rate: u64,
    server_rx: Option<&str>,
) -> anyhow::Result<()> {
    if local_rate == 0 || server_rx == Some("auto") {
        return Ok(());
    }
    let server_rate = server_rx
        .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse::<u64>().ok());
    let rate = match server_rate {
        Some(limit) if limit != 0 => local_rate.min(limit),
        _ => local_rate,
    };
    let congestion = conn
        .congestion_state()
        .into_any()
        .downcast::<Negotiated>()
        .map_err(|_| anyhow::anyhow!("Hysteria2: missing upload congestion controller"))?;
    congestion
        .rate
        .set(rate)
        .map_err(|_| anyhow::anyhow!("Hysteria2: upload bandwidth already negotiated"))
}

impl Negotiated {
    fn active(&self) -> &dyn Controller {
        if self.rate.get().is_some() {
            &self.brutal
        } else {
            self.adaptive.as_ref()
        }
    }

    fn active_mut(&mut self) -> &mut dyn Controller {
        if self.rate.get().is_some() {
            &mut self.brutal
        } else {
            self.adaptive.as_mut()
        }
    }
}

impl Controller for Negotiated {
    fn on_sent(&mut self, now: Instant, bytes: u64, pn: u64) {
        self.active_mut().on_sent(now, bytes, pn);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.brutal.set_rtt(rtt);
        if self.rate.get().is_none() {
            self.adaptive.on_ack(now, sent, bytes, app_limited, rtt);
        }
    }

    fn on_end_acks(&mut self, now: Instant, in_flight: u64, app_limited: bool, pn: Option<u64>) {
        self.active_mut()
            .on_end_acks(now, in_flight, app_limited, pn);
    }

    fn on_packet_sent(&mut self, now: Instant, bytes: u16, pn: u64, space: SpaceId) {
        self.active_mut().on_packet_sent(now, bytes, pn, space);
    }

    fn on_packet_acked(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u16,
        pn: u64,
        space: SpaceId,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.active_mut()
            .on_packet_acked(now, sent, bytes, pn, space, app_limited, rtt);
    }

    fn on_packet_lost(&mut self, now: Instant, bytes: u16, pn: u64, space: SpaceId) {
        self.active_mut().on_packet_lost(now, bytes, pn, space);
    }

    fn on_ecn_congestion(&mut self, now: Instant, sent: Instant, pn: u64, space: SpaceId) {
        self.active_mut().on_ecn_congestion(now, sent, pn, space);
    }

    fn on_cwnd_limited(&mut self) {
        self.active_mut().on_cwnd_limited();
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        persistent: bool,
        lost_bytes: u64,
    ) {
        self.active_mut()
            .on_congestion_event(now, sent, persistent, lost_bytes);
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        self.brutal.on_mtu_update(mtu);
        if self.rate.get().is_none() {
            self.adaptive.on_mtu_update(mtu);
        }
    }

    fn window(&self) -> u64 {
        self.active().window()
    }

    fn metrics(&self) -> ControllerMetrics {
        self.active().metrics()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            adaptive: self.adaptive.clone_box(),
            brutal: self.brutal.clone(),
            rate: Arc::clone(&self.rate),
        })
    }

    fn initial_window(&self) -> u64 {
        self.active().initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use super::*;
    use crate::proxy::hysteria2::Hysteria2Handler;
    use crate::proxy::hysteria2::h3::H3_FRAME_HEADERS;
    use crate::proxy::hysteria2::tests::{handle_auth_request, test_node};
    use crate::proxy::hysteria2::wire::read_varint_stream;
    use crate::quic::testutil;

    #[tokio::test]
    async fn upload_congestion_is_negotiated_before_connection_use_and_reset_on_redial() {
        const PASSWORD: &str = "test-password";
        const TIMEOUT: Duration = Duration::from_secs(5);
        let (endpoint, addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
        let cases = [
            (Some("2500000"), Some(2_500_000)),
            (Some("auto"), None),
            (Some("0"), Some(12_500_000)),
            (Some("25000000"), Some(12_500_000)),
            (None, Some(12_500_000)),
            (Some("invalid"), Some(12_500_000)),
        ];
        let _server = tokio::spawn(async move {
            for response in cases
                .map(|(response, _)| response)
                .into_iter()
                .chain([Some("2500000")])
            {
                let conn = endpoint.accept().await.unwrap().await.unwrap();
                tokio::spawn(async move {
                    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                    assert_eq!(
                        read_varint_stream(&mut recv).await.unwrap(),
                        H3_FRAME_HEADERS
                    );
                    handle_auth_request(
                        &mut send,
                        &mut recv,
                        Arc::new(AtomicBool::new(false)),
                        PASSWORD,
                        true,
                        response,
                    )
                    .await;
                    conn.closed().await;
                });
            }
            endpoint.wait_idle().await;
        });

        let mut node = test_node(addr.port(), PASSWORD);
        node.hysteria2_mut().unwrap().up_mbps = Some(100);
        let handler = Hysteria2Handler::new();
        let client = handler.build_client(&node, None).await.unwrap();
        let mut retained = Vec::new();
        for (response, expected) in cases {
            let (conn, state) = client.connection(TIMEOUT).await.unwrap();
            assert_ne!(
                retained
                    .last()
                    .map(|(prev, _): &(quinn::Connection, _)| prev.stable_id()),
                Some(conn.stable_id())
            );
            let controller = conn
                .congestion_state()
                .into_any()
                .downcast::<Negotiated>()
                .unwrap();
            assert_eq!(
                controller.active().clone_box().into_any().is::<Brutal>(),
                expected.is_some(),
                "{response:?}"
            );
            if let Some(rate) = expected {
                assert_eq!(controller.metrics().pacer_rate, Some(rate), "{response:?}");
            }
            retained.push((conn, state));
            client.quic.release_cached().await;
        }
        assert_eq!(
            retained[0].0.congestion_state().metrics().pacer_rate,
            Some(2_500_000)
        );

        node.hysteria2_mut().unwrap().up_mbps = None;
        let client = handler.build_client(&node, None).await.unwrap();
        let (conn, _state) = client.connection(TIMEOUT).await.unwrap();
        assert!(!conn.congestion_state().into_any().is::<Negotiated>());
    }
}
