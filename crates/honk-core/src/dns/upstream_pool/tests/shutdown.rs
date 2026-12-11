use std::sync::Arc;

use tokio::net::TcpListener;

use super::*;
use crate::dns::fixtures::TestExchange;

#[tokio::test]
async fn network_reset_aborts_submitted_queries_and_releases_their_sockets() {
    use crate::dns::transport::{
        DnsSocketBudget, read_length_prefixed_into, write_length_prefixed,
    };
    use honk_outbound::proxy::{PacketRejection, packet_rejection};
    use std::time::Duration;
    use tokio::net::UdpSocket;
    for protocol in [
        DnsProtocol::Udp,
        DnsProtocol::Tcp,
        DnsProtocol::Quic,
        DnsProtocol::H3,
    ] {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let is_tcp = protocol == DnsProtocol::Tcp;
        let quic = matches!(protocol, DnsProtocol::Quic | DnsProtocol::H3);
        let addr = if is_tcp {
            tcp.local_addr()
        } else {
            udp.local_addr()
        }
        .unwrap();
        let budget = DnsSocketBudget::new(4);
        let pool = Arc::new(
            UpstreamPool::new(&[make_upstream("dns", &addr.to_string(), protocol)])
                .unwrap()
                .with_socket_budget(budget.clone()),
        );
        let start = |id| {
            let pool = pool.clone();
            tokio::spawn(async move { pool.query("dns", &mock_dns_query(id)).await })
        };
        let next = async || {
            let mut data = Vec::new();
            if is_tcp {
                let mut s = tcp.accept().await.unwrap().0;
                read_length_prefixed_into(&mut s, &mut data, None)
                    .await
                    .unwrap();
                (Some(s), None, data)
            } else {
                data.resize(2048, 0);
                let (n, peer) = udp.recv_from(&mut data).await.unwrap();
                data.truncate(n);
                (None, Some(peer), data)
            }
        };
        let request = start(1);
        let held = tokio::time::timeout(Duration::from_secs(3), next())
            .await
            .expect("upstream did not receive the request");
        let limit = if quic {
            Duration::from_secs(3)
        } else {
            Duration::from_millis(200)
        };
        tokio::time::timeout(limit, async {
            pool.invalidate_for_network_change().await.unwrap();
            let err = request.await.unwrap().unwrap_err();
            assert_eq!(
                packet_rejection(&err),
                Some(PacketRejection::Cancelled),
                "{err:#}"
            );
        })
        .await
        .expect("network reset did not terminate the submitted query");
        drop(held);
        assert_eq!(pool.lifecycle_stats().tasks, 0);
        assert_eq!(budget.available_sockets(), 4);
        assert!(!pool.tasks_failed());
        if !quic {
            assert!(
                futures::poll!(std::pin::pin!(next())).is_pending(),
                "old query redialed"
            );
            let second = start(2);
            let (stream, peer, data) = tokio::time::timeout(Duration::from_secs(1), next())
                .await
                .unwrap();
            let response = mock_dns_response(u16::from_be_bytes([data[0], data[1]]));
            if let Some(mut s) = stream {
                write_length_prefixed(&mut s, &response).await.unwrap();
            } else {
                udp.send_to(&response, peer.unwrap()).await.unwrap();
            }
            assert_eq!(second.await.unwrap().unwrap(), mock_dns_response(2));
        }
        pool.close().await;
    }
}
#[tokio::test]
async fn close_fences_builder_registration_for_previously_admitted_query() {
    // Given
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = listener.local_addr().expect("listener address");
    let pool = Arc::new(
        UpstreamPool::new(&[make_upstream(
            "default",
            &address.to_string(),
            DnsProtocol::Tcp,
        )])
        .expect("pool"),
    );
    let pause = pool.arm_admission_pause_for_test();
    let query_pool = Arc::clone(&pool);
    let query =
        tokio::spawn(async move { query_pool.query("default", &mock_dns_query(0x1234)).await });
    pause.entered.notified().await;
    let close = pool.close();
    tokio::pin!(close);

    // When
    assert!(
        matches!(futures::poll!(close.as_mut()), std::task::Poll::Pending),
        "close returned while an admitted query could still publish a transport"
    );
    pause.release.notify_one();
    let error = query
        .await
        .expect("query task")
        .expect_err("cannot register a builder after close");
    assert!(honk_outbound::proxy::is_packet_rejection(&error));
    close.await;
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(10), listener.accept())
            .await
            .is_err()
    );

    // Then
    let slot_count = pool
        .entries
        .values()
        .map(|entry| entry.transports.lock().slots.len())
        .sum::<usize>();
    assert_eq!(slot_count, 0);
    assert_eq!(pool.lifecycle_stats(), TransportLifecycleStats::default());
}

#[tokio::test]
async fn cold_session_drains_before_idle_even_without_waiters() {
    use std::time::Duration;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut upstream = make_upstream(
        "default",
        &format!("{}/dns-query", listener.local_addr().unwrap()),
        DnsProtocol::Https,
    );
    upstream.tls_server_name = Some("localhost".into());
    let budget = crate::dns::transport::DnsSocketBudget::new(1);
    let pool = Arc::new(
        UpstreamPool::new(&[upstream])
            .unwrap()
            .with_socket_budget(budget.clone())
            .with_timeouts(Duration::from_secs(30), Duration::from_secs(30)),
    );
    let first = pool.clone();
    let caller = tokio::spawn(async move { first.query("default", &mock_dns_query(1)).await });
    let (_stalled_peer, _) = listener.accept().await.unwrap();
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    assert_eq!(budget.available_sockets(), 0);
    tokio::time::timeout(Duration::from_secs(1), pool.close())
        .await
        .expect("drain waited for its own building session");
    assert_eq!(budget.available_sockets(), 1);
    assert!(!pool.tasks_failed());
}

#[tokio::test]
async fn cancelled_admission_releases_concurrent_close_waiters() {
    // Given
    let pool = Arc::new(
        UpstreamPool::new(&[make_upstream("default", "127.0.0.1:9", DnsProtocol::Udp)])
            .expect("pool"),
    );
    let pause = pool.arm_admission_pause_for_test();
    let query_pool = Arc::clone(&pool);
    let query =
        tokio::spawn(async move { query_pool.query("default", &mock_dns_query(0x1234)).await });
    pause.entered.notified().await;
    let mut first_close = Box::pin(pool.close());
    let mut second_close = Box::pin(pool.close());
    assert!(matches!(
        futures::poll!(first_close.as_mut()),
        std::task::Poll::Pending
    ));
    assert!(matches!(
        futures::poll!(second_close.as_mut()),
        std::task::Poll::Pending
    ));

    // When
    drop(first_close);
    assert!(matches!(
        futures::poll!(second_close.as_mut()),
        std::task::Poll::Pending
    ));
    query.abort();
    let cancelled = query.await.expect_err("query cancellation");

    // Then
    assert!(cancelled.is_cancelled());
    assert!(matches!(
        futures::poll!(second_close.as_mut()),
        std::task::Poll::Ready(())
    ));
    let mut idempotent_close = Box::pin(pool.close());
    assert!(matches!(
        futures::poll!(idempotent_close.as_mut()),
        std::task::Poll::Ready(())
    ));
    let error = pool
        .query("default", &mock_dns_query(0x4321))
        .await
        .expect_err("closed pool rejects new admission");
    assert!(error.to_string().contains("closed"));
    assert_eq!(pool.lifecycle_stats(), TransportLifecycleStats::default());
}

#[tokio::test]
async fn close_joins_udp_receive_task_and_removes_query_path() {
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("UDP server");
    let address = server.local_addr().expect("UDP server address");
    let responder = tokio::spawn(async move {
        let mut buffer = [0_u8; 512];
        let (length, peer) = server.recv_from(&mut buffer).await.expect("UDP query");
        let mut response = mock_dns_response(0);
        response[..2].copy_from_slice(&buffer[..2]);
        assert!(length >= response.len() - 16);
        server.send_to(&response, peer).await.expect("UDP response");
    });
    let pool = UpstreamPool::new(&[make_upstream(
        "default",
        &address.to_string(),
        DnsProtocol::Udp,
    )])
    .expect("pool");
    pool.query("default", &mock_dns_query(0x1234))
        .await
        .expect("UDP response");
    responder.await.expect("UDP responder");
    assert_eq!(pool.lifecycle_stats().tasks, 1);
    assert!(
        pool.entries["default"]
            .udp
            .lock()
            .pools
            .iter()
            .any(Option::is_some)
    );

    pool.close().await;
    pool.close().await;

    assert_eq!(pool.lifecycle_stats().tasks, 0);
    assert!(
        pool.entries["default"]
            .udp
            .lock()
            .pools
            .iter()
            .all(Option::is_none)
    );
    assert!(
        pool.query("default", &mock_dns_query(0x5678))
            .await
            .expect_err("closed UDP path rejects queries")
            .to_string()
            .contains("closed")
    );
}
