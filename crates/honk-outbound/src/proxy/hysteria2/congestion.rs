use crate::quic::QuicConnection;

pub(super) fn negotiate_rate(local_rate: u64, server_rx: Option<&str>) -> Option<u64> {
    if local_rate == 0 || server_rx == Some("auto") {
        return None;
    }
    let server_rate = server_rx
        .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse::<u64>().ok());
    let rate = match server_rate {
        Some(limit) if limit != 0 => local_rate.min(limit),
        _ => local_rate,
    };
    Some(rate)
}

pub(super) fn apply_server_rx(
    conn: &QuicConnection,
    local_rate: u64,
    server_rx: Option<&str>,
) -> anyhow::Result<()> {
    let Some(rate) = negotiate_rate(local_rate, server_rx) else {
        return Ok(());
    };
    conn.enable_brutal(rate)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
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
            std::future::pending::<()>().await;
            drop(endpoint);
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
                    .map(|(prev, _): &(QuicConnection, _)| prev.stable_id()),
                Some(conn.stable_id())
            );
            assert_eq!(conn.brutal_rate_bytes_per_sec(), expected, "{response:?}");
            retained.push((conn, state));
            client.quic.release_cached().await;
        }
        assert_eq!(retained[0].0.brutal_rate_bytes_per_sec(), Some(2_500_000));

        node.hysteria2_mut().unwrap().up_mbps = None;
        let client = handler.build_client(&node, None).await.unwrap();
        let (conn, _state) = client.connection(TIMEOUT).await.unwrap();
        assert_eq!(conn.brutal_rate_bytes_per_sec(), None);
    }

    #[test]
    fn negotiate_rate_handles_zero_overflow_and_malformed_values() {
        assert_eq!(negotiate_rate(0, Some("2500000")), None);
        assert_eq!(negotiate_rate(12_500_000, Some("auto")), None);
        assert_eq!(negotiate_rate(12_500_000, Some("0")), Some(12_500_000));
        assert_eq!(
            negotiate_rate(12_500_000, Some("99999999999999999999999999")),
            Some(12_500_000)
        );
        assert_eq!(negotiate_rate(12_500_000, Some("-100")), Some(12_500_000));
        assert_eq!(negotiate_rate(12_500_000, Some("123abc")), Some(12_500_000));
        assert_eq!(negotiate_rate(12_500_000, Some("")), Some(12_500_000));
        assert_eq!(negotiate_rate(12_500_000, Some("2500000")), Some(2_500_000));
        assert_eq!(
            negotiate_rate(12_500_000, Some("25000000")),
            Some(12_500_000)
        );
    }
}
