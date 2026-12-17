use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use super::*;
use crate::dns::fixtures::TestExchange;
use crate::dns::transport::{DnsSocketBudget, UdpPool};
use crate::test_support::run_exact_in_child;

const CHILD: &str = "HONK_DNS_EXTRA_SHARD_CHILD";

fn pool(address: SocketAddr, budget: &DnsSocketBudget) -> Arc<UpstreamPool> {
    Arc::new(
        UpstreamPool::new(&[make_upstream(
            "shards",
            &address.to_string(),
            DnsProtocol::Udp,
        )])
        .unwrap()
        .with_socket_budget(budget.clone())
        .with_timeouts(Duration::from_secs(60), Duration::from_secs(2)),
    )
}

async fn echo() -> (
    SocketAddr,
    mpsc::UnboundedReceiver<SocketAddr>,
    tokio::task::JoinHandle<()>,
) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let (seen, peers) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        let mut wire = [0; 512];
        loop {
            let (_, peer) = socket.recv_from(&mut wire).await.unwrap();
            let response = mock_dns_response(u16::from_be_bytes([wire[0], wire[1]]));
            socket.send_to(&response, peer).await.unwrap();
            if seen.send(peer).is_err() {
                break;
            }
        }
    });
    (address, peers, task)
}

async fn peer_for(pool: &UdpPool, peers: &mut mpsc::UnboundedReceiver<SocketAddr>) -> SocketAddr {
    assert_eq!(
        pool.exchange(&mock_dns_query(0x1234), None).await.unwrap(),
        mock_dns_response(0x1234)
    );
    peers.recv().await.unwrap()
}

#[tokio::test]
async fn pending_pressure_expands_before_saturation_without_replaying_packets() {
    if run_exact_in_child(
        CHILD,
        "dns::upstream_pool::tests::udp_shards::pending_pressure_expands_before_saturation_without_replaying_packets",
    ) {
        return;
    }
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let budget = DnsSocketBudget::new(4);
    let pool = pool(address, &budget);
    let mut queries = tokio::task::JoinSet::new();
    let mut packets = Vec::new();
    for id in 0..770_u16 {
        let pool = Arc::clone(&pool);
        queries.spawn(async move {
            let response = pool.query("shards", &mock_dns_query(id)).await.unwrap();
            assert_eq!(response, mock_dns_response(id));
        });
        let mut wire = [0; 512];
        let (length, peer) = server.recv_from(&mut wire).await.unwrap();
        packets.push((wire[..length].to_vec(), peer));
    }
    let primary = packets[0].1;
    assert!(packets[..769].iter().all(|(_, peer)| *peer == primary));
    assert_ne!(packets[769].1, primary);
    assert_eq!(
        packets
            .iter()
            .map(|(_, peer)| *peer)
            .collect::<HashSet<_>>()
            .len(),
        2
    );
    assert_eq!(budget.available_sockets(), 2);
    assert_eq!(
        pool.reap_udp_shards(std::time::Instant::now() + Duration::from_secs(61)),
        0
    );
    for (wire, peer) in packets {
        let response = mock_dns_response(u16::from_be_bytes([wire[0], wire[1]]));
        server.send_to(&response, peer).await.unwrap();
        queries.join_next().await.unwrap().unwrap();
    }
    let mut wire = [0; 512];
    assert_eq!(
        server.try_recv_from(&mut wire).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(
        pool.reap_udp_shards(std::time::Instant::now() + Duration::from_secs(61)),
        1
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        while budget.available_sockets() != 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    pool.close().await;
    assert_eq!(pool.lifecycle_stats().tasks, 0);
    assert_eq!(budget.available_sockets(), 4);
}

#[tokio::test]
async fn reset_between_protocol_attempts_never_enters_the_reopened_pool() {
    use honk_dns::executor::{ExchangeError, ExchangeRequest, ExchangeTarget, UpstreamExchange};
    use honk_dns::{ir::EcsPolicy, query::IngressProfile};
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let pool = Arc::new(
        UpstreamPool::new(&[make_upstream(
            "dns",
            &peer.local_addr().unwrap().to_string(),
            DnsProtocol::Udp,
        )])
        .unwrap(),
    );
    let (sent, pause) = tokio::sync::oneshot::channel();
    let (resume, next) = tokio::sync::oneshot::channel();
    let requester = pool.clone();
    let leaf = tokio::spawn(async move {
        let wire = mock_dns_query(42);
        let target = ExchangeTarget::Named("dns");
        requester
            .scope_leaf(target, &wire, false, async {
                let mut state = Default::default();
                let result = requester
                    .exchange(ExchangeRequest {
                        state: &mut state,
                        target,
                        wire: &wire,
                        ingress: IngressProfile::Internal,
                        speculative: false,
                        ecs: EcsPolicy::Inherit,
                        address: 0,
                        retry: false,
                        budget: &Default::default(),
                        submitted: Default::default(),
                    })
                    .await;
                assert!(matches!(result, Err(ExchangeError::Retry)));
                sent.send(()).unwrap();
                let _ = next.await;
                panic!("old leaf entered its retry after reset");
            })
            .await
    });
    let mut raw = [0; 512];
    let (_, from) = peer.recv_from(&mut raw).await.unwrap();
    let mut answer = mock_dns_response(u16::from_be_bytes([raw[0], raw[1]]));
    answer[2] |= 2;
    peer.send_to(&answer, from).await.unwrap();
    pause.await.unwrap();
    pool.invalidate_for_network_change().await.unwrap();
    let _ = resume.send(());
    let Err(ExchangeError::Upstream { terminal: true, .. }) = leaf.await.unwrap() else {
        panic!("old leaf was not terminal")
    };
    pool.close().await;
}
#[tokio::test]
async fn admitted_udp_budget_wait_survives_close_but_not_network_reset() {
    for reset in [false, true] {
        let (address, mut seen, echo) = echo().await;
        let budget = DnsSocketBudget::new(1);
        let held = budget.try_acquire().unwrap();
        let pool = pool(address, &budget);
        let wire = mock_dns_query(23);
        let mut query = Box::pin(pool.query("shards", &wire));
        assert!(futures::poll!(&mut query).is_pending());
        assert!(
            pool.entries["shards"].udp.lock().pools[0].is_some(),
            "query did not reach the budget wait"
        );
        if reset {
            let (result, outcome) = tokio::time::timeout(Duration::from_millis(200), async {
                tokio::join!(pool.invalidate_for_network_change(), query)
            })
            .await
            .expect("budget wait outlived network reset");
            result.unwrap();
            assert_eq!(
                honk_outbound::proxy::packet_rejection(&outcome.unwrap_err()),
                Some(honk_outbound::proxy::PacketRejection::Cancelled)
            );
            assert!(seen.try_recv().is_err());
            drop(held);
        } else {
            let mut close = Box::pin(pool.close());
            assert!(futures::poll!(&mut close).is_pending());
            drop(held);
            let (outcome, ()) = tokio::join!(query, close);
            assert_eq!(outcome.unwrap(), mock_dns_response(23));
            assert!(seen.try_recv().is_ok());
        }
        assert_eq!(budget.available_sockets(), 1);
        echo.abort();
        let _ = echo.await;
    }
}
#[tokio::test]
async fn cancelling_a_blocked_creator_does_not_spend_or_publish_extra_sockets() {
    let (address, mut peers, echo) = echo().await;
    let budget = DnsSocketBudget::new(1);
    let held = budget.try_acquire().unwrap();
    let pool = pool(address, &budget);
    let mut cancelled =
        Box::pin(pool.select_udp_pool(&pool.entries["shards"], address, &[], false));
    assert!(futures::poll!(cancelled.as_mut()).is_pending());
    drop(cancelled);
    let mut queries = tokio::task::JoinSet::new();
    for id in 0..16_u16 {
        let pool = Arc::clone(&pool);
        queries.spawn(async move {
            assert_eq!(
                pool.query("shards", &mock_dns_query(id)).await.unwrap(),
                mock_dns_response(id)
            );
        });
    }
    drop(held);
    while let Some(result) = queries.join_next().await {
        result.unwrap();
    }
    let mut sources = HashSet::new();
    for _ in 0..16 {
        sources.insert(peers.recv().await.unwrap());
    }
    assert_eq!(sources.len(), 1);
    assert_eq!(budget.available_sockets(), 0);
    let selected = pool
        .select_udp_pool(&pool.entries["shards"], address, &[], true)
        .await
        .unwrap();
    assert!(sources.contains(&peer_for(&selected, &mut peers).await));
    drop(selected);
    pool.close().await;
    assert_eq!(budget.available_sockets(), 1);
    echo.abort();
    let _ = echo.await;
}

#[tokio::test]
async fn a_failed_shard_is_replaced_without_replacing_healthy_siblings() {
    if run_exact_in_child(
        CHILD,
        "dns::upstream_pool::tests::udp_shards::a_failed_shard_is_replaced_without_replacing_healthy_siblings",
    ) {
        return;
    }
    let (address, mut peers, echo) = echo().await;
    let budget = DnsSocketBudget::new(4);
    let pool = pool(address, &budget);
    let entry = &pool.entries["shards"];
    let mut shards = Vec::new();
    let mut sources = Vec::new();
    for _ in 0..4 {
        let shard = pool
            .select_udp_pool(entry, address, &[], true)
            .await
            .unwrap();
        sources.push(peer_for(&shard, &mut peers).await);
        shards.push(shard);
    }
    assert_eq!(sources.iter().copied().collect::<HashSet<_>>().len(), 4);
    let selected = pool
        .select_udp_pool(entry, address, &[], true)
        .await
        .unwrap();
    assert!(sources.contains(&peer_for(&selected, &mut peers).await));
    drop(selected);
    let failed = shards.remove(1);
    sources.remove(1);
    failed.close().await;
    drop(failed);
    assert_eq!(pool.reap_udp_shards(std::time::Instant::now()), 1);
    pool.join_retired_transports().await;
    let replacement = pool
        .select_udp_pool(entry, address, &[], true)
        .await
        .unwrap();
    let replacement_source = peer_for(&replacement, &mut peers).await;
    assert!(!sources.contains(&replacement_source));
    shards.push(replacement);
    sources.push(replacement_source);
    for (index, source) in sources.iter().enumerate() {
        let excluded: Vec<_> = shards
            .iter()
            .enumerate()
            .filter(|(other, _)| *other != index)
            .map(|(_, shard)| Some(Arc::downgrade(shard)))
            .collect();
        let selected = pool
            .select_udp_pool(entry, address, &excluded, false)
            .await
            .unwrap();
        assert_eq!(peer_for(&selected, &mut peers).await, *source);
    }
    assert_eq!(budget.available_sockets(), 0);
    let extra = &shards[1];
    extra.fail_next_send(std::io::Error::from_raw_os_error(libc::ENODEV));
    extra.exchange(&mock_dns_query(1), None).await.unwrap_err();
    assert_eq!(pool.reap_udp_shards(std::time::Instant::now()), 1);
    assert_eq!(pool.retiring_transports.lock().udp_pools.len(), 1);
    let primary = pool
        .select_udp_pool(entry, address, &[], false)
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&primary, &shards[0]));
    drop(primary);
    drop(shards);
    pool.close().await;
    assert_eq!(budget.available_sockets(), 4);
    echo.abort();
    let _ = echo.await;
}

#[tokio::test]
async fn replaced_active_pool_stays_owned_until_exchange_ends_and_close_joins_it() {
    let (old_address, mut old_peers, old_echo) = echo().await;
    let (new_address, mut new_peers, new_echo) = echo().await;
    let budget = DnsSocketBudget::new(2);
    let pool = pool(old_address, &budget);
    let entry = &pool.entries["shards"];
    let old = pool
        .select_udp_pool(entry, old_address, &[], false)
        .await
        .unwrap();
    peer_for(&old, &mut old_peers).await;
    let in_flight = Arc::clone(&old);
    let replacement = pool
        .select_udp_pool(entry, new_address, &[], false)
        .await
        .unwrap();
    peer_for(&replacement, &mut new_peers).await;
    assert_eq!(pool.retiring_transports.lock().udp_pools.len(), 1);
    assert_eq!(budget.available_sockets(), 0);
    drop(old);
    pool.drain_retired_transports(false);
    assert_eq!(pool.retiring_transports.lock().udp_pools.len(), 1);
    drop(in_flight);
    drop(replacement);
    pool.close().await;
    assert!(pool.retiring_transports.lock().udp_pools.is_empty());
    assert_eq!(pool.lifecycle_stats().tasks, 0);
    assert_eq!(budget.available_sockets(), 2);
    old_echo.abort();
    new_echo.abort();
}

#[tokio::test]
async fn reaped_shards_and_cancelled_close_resume_until_tasks_and_credits_return() {
    if run_exact_in_child(
        CHILD,
        "dns::upstream_pool::tests::udp_shards::reaped_shards_and_cancelled_close_resume_until_tasks_and_credits_return",
    ) {
        return;
    }
    let (address, mut peers, echo) = echo().await;
    let budget = DnsSocketBudget::new(3);
    let pool = pool(address, &budget);
    let entry = &pool.entries["shards"];
    for _ in 0..3 {
        let shard = pool
            .select_udp_pool(entry, address, &[], true)
            .await
            .unwrap();
        peer_for(&shard, &mut peers).await;
    }
    assert_eq!(budget.available_sockets(), 0);
    assert_eq!(
        pool.reap_udp_shards(std::time::Instant::now() + Duration::from_secs(61)),
        2
    );
    let mut cancelled = Box::pin(pool.close());
    assert!(futures::poll!(cancelled.as_mut()).is_pending());
    drop(cancelled);
    pool.close().await;
    assert!(pool.retiring_transports.lock().udp_pools.is_empty());
    assert_eq!(pool.lifecycle_stats().tasks, 0);
    assert_eq!(budget.available_sockets(), 3);
    assert_eq!(
        pool.reap_udp_shards(std::time::Instant::now() + Duration::from_secs(61)),
        0
    );
    echo.abort();
}

#[tokio::test]
async fn retiring_last_exchange_wakes_replacement_without_a_maintenance_tick() {
    for cancel in [false, true] {
        let old_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let old_address = old_server.local_addr().unwrap();
        let new_server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let new_address = new_server.local_addr().unwrap();
        let budget = DnsSocketBudget::new(1);
        let pool = pool(old_address, &budget);
        let query_pool = Arc::clone(&pool);
        let old_query =
            tokio::spawn(async move { query_pool.query("shards", &mock_dns_query(0x4321)).await });
        let mut old_wire = [0; 512];
        let (_, old_peer) = old_server.recv_from(&mut old_wire).await.unwrap();
        let mut creator =
            Box::pin(pool.select_udp_pool(&pool.entries["shards"], new_address, &[], false));
        assert!(futures::poll!(creator.as_mut()).is_pending());
        assert_eq!(budget.available_sockets(), 0);

        if cancel {
            old_query.abort();
            assert!(old_query.await.unwrap_err().is_cancelled());
        } else {
            let response = mock_dns_response(u16::from_be_bytes([old_wire[0], old_wire[1]]));
            old_server.send_to(&response, old_peer).await.unwrap();
            assert_eq!(old_query.await.unwrap().unwrap(), mock_dns_response(0x4321));
        }

        let replacement = tokio::time::timeout(Duration::from_secs(1), creator)
            .await
            .expect("last old exchange must wake the blocked creator without maintenance")
            .unwrap();
        let mut wire = [0; 512];
        assert_eq!(
            new_server.try_recv_from(&mut wire).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let query = mock_dns_query(0x5678);
        let respond = async {
            let (_, peer) = new_server.recv_from(&mut wire).await.unwrap();
            let response = mock_dns_response(u16::from_be_bytes([wire[0], wire[1]]));
            new_server.send_to(&response, peer).await.unwrap();
        };
        let (response, ()) = tokio::join!(replacement.exchange(&query, None), respond);
        assert_eq!(response.unwrap(), mock_dns_response(0x5678));
        drop(replacement);
        pool.close().await;
        assert_eq!(pool.lifecycle_stats().tasks, 0);
        assert_eq!(budget.available_sockets(), 1);
    }
}

#[tokio::test]
async fn process_extra_shards_stay_bounded_across_generations() {
    if run_exact_in_child(
        CHILD,
        "dns::upstream_pool::tests::udp_shards::process_extra_shards_stay_bounded_across_generations",
    ) {
        return;
    }
    let (address, mut peers, echo) = echo().await;
    let budget = DnsSocketBudget::new(64);
    let mut generations = Vec::new();
    let mut retained = None;
    let mut sources = HashSet::new();
    let mut last_primary = None;
    for generation in 0..17 {
        let pool = pool(address, &budget);
        let primary = pool
            .select_udp_pool(&pool.entries["shards"], address, &[], false)
            .await
            .unwrap();
        let primary_source = peer_for(&primary, &mut peers).await;
        sources.insert(primary_source);
        let extra = pool
            .select_udp_pool(&pool.entries["shards"], address, &[], true)
            .await
            .unwrap();
        let extra_source = peer_for(&extra, &mut peers).await;
        if generation < 16 {
            assert_ne!(primary_source, extra_source);
        } else {
            assert_eq!(primary_source, extra_source);
            last_primary = Some(primary_source);
        }
        sources.insert(extra_source);
        if generation == 0 {
            retained = Some(extra);
        }
        generations.push(pool);
    }
    assert_eq!(
        sources.len(),
        17 + crate::dns::transport::MAX_EXTRA_UDP_SOCKETS
    );
    assert_eq!(budget.available_sockets(), 64 - sources.len());
    generations[0].close().await;
    let latest = generations.last().unwrap();
    let no_credit = latest
        .select_udp_pool(&latest.entries["shards"], address, &[], true)
        .await
        .unwrap();
    assert_eq!(Some(peer_for(&no_credit, &mut peers).await), last_primary);
    drop(no_credit);
    drop(retained);
    let expanded = latest
        .select_udp_pool(&latest.entries["shards"], address, &[], true)
        .await
        .unwrap();
    assert_ne!(Some(peer_for(&expanded, &mut peers).await), last_primary);
    drop(expanded);
    for generation in generations {
        generation.close().await;
    }
    assert_eq!(budget.available_sockets(), 64);
    echo.abort();
    let _ = echo.await;
}

#[tokio::test]
async fn numeric_route_failure_recovers_on_the_same_query_and_reuses_replacement() {
    use honk_dns::{
        executor::{ExchangeTarget, exchange_attempts},
        ir::EcsPolicy,
        outcome::{BranchTrace, StepTrace},
        query::IngressProfile,
    };
    let (address, mut peers, echo) = echo().await;
    let budget = DnsSocketBudget::new(1);
    let pool = pool(address, &budget);
    let entry = &pool.entries["shards"];
    let old = pool
        .select_udp_pool(entry, address, &[], false)
        .await
        .unwrap();
    peer_for(&old, &mut peers).await;
    old.fail_next_send(std::io::Error::from_raw_os_error(libc::ENETUNREACH));
    let previous = Arc::downgrade(&old);
    drop(old);
    let mut trace = BranchTrace::new(true);
    let reply = exchange_attempts(
        &*pool,
        &Default::default(),
        ExchangeTarget::Named("shards"),
        &mock_dns_query(5),
        IngressProfile::Internal,
        0,
        EcsPolicy::Inherit,
        false,
        &mut trace,
    )
    .await
    .unwrap();
    assert_eq!(reply.wire, mock_dns_response(5));
    assert!(matches!(
        trace.steps.unwrap().as_slice(),
        [StepTrace::Exchange { address: 1, .. }]
    ));
    assert!(
        previous.upgrade().is_none(),
        "the address retry reused the stale socket"
    );
    let peer = peers.recv().await.unwrap();
    let replacement = pool
        .select_udp_pool(entry, address, &[], false)
        .await
        .unwrap();
    let current = Arc::downgrade(&replacement);
    drop(replacement);
    assert_eq!(
        pool.query("shards", &mock_dns_query(6)).await.unwrap(),
        mock_dns_response(6)
    );
    assert_eq!(peers.recv().await.unwrap(), peer);
    assert!(peers.try_recv().is_err());
    assert!(current.upgrade().is_some());
    pool.close().await;
    assert_eq!(budget.available_sockets(), 1);
    echo.abort();
}

#[tokio::test]
async fn route_failure_preserves_pending_reply_and_wakes_one_credit_retry_on_drop() {
    for (limit, cancel) in [(2, false), (1, false), (1, true)] {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let budget = DnsSocketBudget::new(limit);
        let pool = pool(address, &budget);
        let entry = &pool.entries["shards"];
        let first = mock_dns_query(1);
        let mut pending = Box::pin(pool.query("shards", &first));
        let mut packet = [0; 512];
        let (_, peer) = tokio::select! {
            result = &mut pending => panic!("first query ended prematurely: {result:?}"),
            packet = server.recv_from(&mut packet) => packet.unwrap(),
        };
        let old = pool
            .select_udp_pool(entry, address, &[], false)
            .await
            .unwrap();
        old.fail_next_send(std::io::Error::from_raw_os_error(libc::EADDRNOTAVAIL));
        drop(old);
        let second = mock_dns_query(2);
        let mut retry = Box::pin(pool.query("shards", &second));
        assert!(futures::poll!(retry.as_mut()).is_pending());
        assert_eq!(pool.retiring_transports.lock().udp_pools.len(), 1);
        assert!(futures::poll!(pending.as_mut()).is_pending());
        let answer_retry = async || {
            let mut buf = [0; 512];
            let (_, new_peer) = server.recv_from(&mut buf).await.unwrap();
            if limit == 2 {
                assert_ne!(new_peer, peer);
            }
            let reply = mock_dns_response(u16::from_be_bytes([buf[0], buf[1]]));
            server.send_to(&reply, new_peer).await.unwrap();
        };
        let mut replacement = Box::pin(async {
            let (reply, ()) = tokio::join!(retry, answer_retry());
            assert_eq!(reply.unwrap(), mock_dns_response(2));
        });
        if limit == 2 {
            tokio::time::timeout(Duration::from_secs(2), &mut replacement)
                .await
                .unwrap();
            let third = mock_dns_query(3);
            let (reply, ()) = tokio::join!(pool.query("shards", &third), answer_retry());
            assert_eq!(reply.unwrap(), mock_dns_response(3));
        } else {
            assert_eq!(budget.available_sockets(), 0);
            assert!(server.try_recv_from(&mut [0; 512]).is_err());
        }
        if cancel {
            drop(pending);
        } else {
            let reply = mock_dns_response(u16::from_be_bytes([packet[0], packet[1]]));
            server.send_to(&reply, peer).await.unwrap();
            assert_eq!(pending.await.unwrap(), mock_dns_response(1));
        }
        if limit == 1 {
            tokio::time::timeout(Duration::from_secs(2), replacement)
                .await
                .unwrap();
        }
        assert!(server.try_recv_from(&mut packet).is_err());
        pool.close().await;
        assert_eq!(pool.lifecycle_stats().tasks, 0);
        assert_eq!(budget.available_sockets(), limit);
    }
}

#[tokio::test]
async fn capacity_attempt_does_not_pin_the_credit_while_waiting_for_creation() {
    if run_exact_in_child(
        CHILD,
        "dns::upstream_pool::tests::udp_shards::capacity_attempt_does_not_pin_the_credit_while_waiting_for_creation",
    ) {
        return;
    }
    let (address, mut peers, echo) = echo().await;
    let budget = DnsSocketBudget::new(1);
    let pool = pool(address, &budget);
    let entry = &pool.entries["shards"];
    let primary = pool
        .select_udp_pool(entry, address, &[], false)
        .await
        .unwrap();
    primary.exhaust_ids();
    let gate = entry.udp_creation[0].acquire().await.unwrap();
    let wire = mock_dns_query(7);
    let mut query = Box::pin(pool.query("shards", &wire));
    assert!(futures::poll!(query.as_mut()).is_pending());
    assert_eq!(
        Arc::strong_count(&primary),
        2,
        "capacity retry retained the failed shard"
    );
    primary.close().await;
    drop(primary);
    drop(gate);
    assert_eq!(query.await.unwrap(), mock_dns_response(7));
    assert!(peers.try_recv().is_ok());
    assert!(peers.try_recv().is_err());
    pool.close().await;
    assert_eq!(budget.available_sockets(), 1);
    echo.abort();
}

#[tokio::test]
async fn maintenance_detaches_borrowed_retiring_primary_but_keeps_idle_healthy_primary() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let budget = DnsSocketBudget::new(1);
    let pool = pool(address, &budget);
    let entry = &pool.entries["shards"];
    let wire = mock_dns_query(1);
    let mut packet = [0; 512];
    let respond = async {
        let (_, from) = server.recv_from(&mut packet).await.unwrap();
        let reply = mock_dns_response(u16::from_be_bytes([packet[0], packet[1]]));
        server.send_to(&reply, from).await.unwrap();
    };
    let (reply, ()) = tokio::join!(pool.query("shards", &wire), respond);
    assert!(reply.is_ok());
    assert_eq!(
        pool.reap_udp_shards(std::time::Instant::now() + Duration::from_secs(61)),
        0
    );
    assert_eq!(entry.udp.lock().current, Some(address));
    let mut pending = Box::pin(pool.query("shards", &wire));
    let (_, from) = tokio::select! {
        result = &mut pending => panic!("early reply: {result:?}"),
        packet = server.recv_from(&mut packet) => packet.unwrap(),
    };
    let primary = pool
        .select_udp_pool(entry, address, &[], false)
        .await
        .unwrap();
    primary.fail_next_send(std::io::Error::from_raw_os_error(libc::ENETDOWN));
    primary.exchange(&wire, None).await.unwrap_err();
    drop(primary);
    assert_eq!(pool.reap_udp_shards(std::time::Instant::now()), 1);
    assert_eq!(entry.udp.lock().current, None);
    assert_eq!(budget.available_sockets(), 0);
    assert!(futures::poll!(pending.as_mut()).is_pending());
    let reply = mock_dns_response(u16::from_be_bytes([packet[0], packet[1]]));
    server.send_to(&reply, from).await.unwrap();
    assert_eq!(pending.await.unwrap(), mock_dns_response(1));
    pool.join_retired_transports().await;
    assert_eq!(budget.available_sockets(), 1);
    assert_eq!(pool.lifecycle_stats().tasks, 0);
    pool.close().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn repeated_route_failures_release_fds_and_tasks() {
    if run_exact_in_child(
        CHILD,
        "dns::upstream_pool::tests::udp_shards::repeated_route_failures_release_fds_and_tasks",
    ) {
        return;
    }
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let budget = DnsSocketBudget::new(1);
    let pool = pool(address, &budget);
    let entry = &pool.entries["shards"];
    let wire = mock_dns_query(1);
    let fds = || std::fs::read_dir("/proc/self/fd").unwrap().count();
    let baseline = fds();
    let end = std::time::Instant::now() + Duration::from_secs(3);
    let mut attempts = 0;
    while std::time::Instant::now() < end {
        let shard = pool
            .select_udp_pool(entry, address, &[], false)
            .await
            .unwrap();
        shard.fail_next_send(std::io::Error::from_raw_os_error(libc::ENETUNREACH));
        shard.exchange(&wire, None).await.unwrap_err();
        assert_eq!(shard.reusable_pending(), None);
        assert_eq!(pool.lifecycle_stats().tasks, 1);
        attempts += 1;
    }
    assert!(attempts > 1);
    pool.close().await;
    assert_eq!(budget.available_sockets(), 1);
    assert_eq!(pool.lifecycle_stats().tasks, 0);
    assert_eq!(fds(), baseline);
}

async fn retire_route(shard: &UdpPool) {
    shard.fail_next_send(std::io::Error::from_raw_os_error(libc::ENETUNREACH));
    let error = shard.exchange(&mock_dns_query(9), None).await.unwrap_err();
    assert_eq!(
        error
            .downcast_ref::<std::io::Error>()
            .unwrap()
            .raw_os_error(),
        Some(libc::ENETUNREACH)
    );
    assert!(!shard.is_stopped());
}

#[tokio::test]
async fn expansion_waiter_never_pins_a_retiring_primary() {
    if run_exact_in_child(
        CHILD,
        "dns::upstream_pool::tests::udp_shards::expansion_waiter_never_pins_a_retiring_primary",
    ) {
        return;
    }
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    for competing in [false, true] {
        let budget = DnsSocketBudget::new(1);
        let pool = pool(address, &budget);
        let entry = &pool.entries["shards"];
        let primary = pool
            .select_udp_pool(entry, address, &[], false)
            .await
            .unwrap();
        let gate = entry.udp_creation[0].acquire().await.unwrap();
        // A capacity retry ahead in the FIFO already excludes the primary. A later
        // expansion waiter must not hold the credit the first creator will need.
        let attempted = [Some(Arc::downgrade(&primary))];
        let mut first = std::pin::pin!(pool.select_udp_pool(entry, address, &attempted, true));
        if competing {
            assert!(futures::poll!(first.as_mut()).is_pending());
        }
        let mut waiter = std::pin::pin!(pool.select_udp_pool(entry, address, &[], true));
        assert!(futures::poll!(waiter.as_mut()).is_pending());
        assert_eq!(
            Arc::strong_count(&primary),
            2,
            "queued expansion borrowed the primary"
        );
        retire_route(&primary).await;
        drop(primary);
        drop(gate);
        tokio::time::timeout(Duration::from_millis(500), async {
            let leader = if competing {
                Some(first.await.unwrap())
            } else {
                None
            };
            let selected = waiter.await.unwrap();
            assert_ne!(
                Arc::as_ptr(&selected),
                attempted[0].as_ref().unwrap().as_ptr()
            );
            assert_eq!(selected.reusable_pending(), Some(0));
            if let Some(leader) = leader {
                assert!(Arc::ptr_eq(&leader, &selected));
            }
        })
        .await
        .expect("replacement blocked on the retiring primary's credit");
        pool.close().await;
        assert_eq!(budget.available_sockets(), 1);
    }
}

#[tokio::test]
async fn primary_replacement_reclaims_idle_and_finishing_siblings() {
    if run_exact_in_child(
        CHILD,
        "dns::upstream_pool::tests::udp_shards::primary_replacement_reclaims_idle_and_finishing_siblings",
    ) {
        return;
    }
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    for busy in [false, true] {
        let budget = DnsSocketBudget::new(2);
        let pool = pool(address, &budget);
        let entry = &pool.entries["shards"];
        let primary = pool
            .select_udp_pool(entry, address, &[], false)
            .await
            .unwrap();
        let wire = mock_dns_query(1);
        let mut pending = Box::pin(pool.query("shards", &wire));
        let mut packet = [0; 512];
        let (_, peer) = tokio::select! {
            result = &mut pending => panic!("early primary reply: {result:?}"),
            received = server.recv_from(&mut packet) => received.unwrap(),
        };
        let extra = pool
            .select_udp_pool(entry, address, &[], true)
            .await
            .unwrap();
        let sibling = Arc::downgrade(&extra);
        drop(extra);
        let mut request = Box::pin(pool.query("shards", &wire));
        let from = if busy {
            let (_, from) = tokio::select! {
                result = &mut request => panic!("early sibling reply: {result:?}"),
                received = server.recv_from(&mut packet) => received.unwrap(),
            };
            assert_ne!(peer, from);
            Some(from)
        } else {
            None
        };
        retire_route(&primary).await;
        drop(primary);
        let mut replacement = std::pin::pin!(pool.select_udp_pool(entry, address, &[], false));
        assert!(futures::poll!(replacement.as_mut()).is_pending());
        assert_eq!(
            sibling.strong_count(),
            if busy { 2 } else { 1 },
            "creator pinned the sibling"
        );
        if let Some(from) = from {
            let reply = mock_dns_response(u16::from_be_bytes([packet[0], packet[1]]));
            server.send_to(&reply, from).await.unwrap();
            assert_eq!(request.await.unwrap(), mock_dns_response(1));
        }
        let selected = tokio::time::timeout(Duration::from_millis(500), replacement)
            .await
            .expect("idle sibling credit was not released")
            .unwrap();
        assert!(sibling.upgrade().is_none());
        assert_eq!(selected.reusable_pending(), Some(0));
        assert!(futures::poll!(pending.as_mut()).is_pending());
        drop(selected);
        drop(pending);
        pool.close().await;
        assert_eq!(budget.available_sockets(), 2);
    }
}

#[tokio::test(start_paused = true)]
async fn primary_replacement_revalidates_fallback_after_admission_timeout() {
    if run_exact_in_child(
        CHILD,
        "dns::upstream_pool::tests::udp_shards::primary_replacement_revalidates_fallback_after_admission_timeout",
    ) {
        return;
    }
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    for retire in [false, true] {
        let budget = DnsSocketBudget::new(2);
        let pool = pool(address, &budget);
        let entry = &pool.entries["shards"];
        let primary = pool
            .select_udp_pool(entry, address, &[], false)
            .await
            .unwrap();
        let extra = pool
            .select_udp_pool(entry, address, &[], true)
            .await
            .unwrap();
        retire_route(&primary).await;
        let mut replacement = std::pin::pin!(pool.select_udp_pool(entry, address, &[], false));
        assert!(futures::poll!(replacement.as_mut()).is_pending());
        if retire {
            retire_route(&extra).await;
        }
        tokio::time::advance(pool.dns_dial_timeout).await;
        let result = replacement.await;
        if retire {
            let Err(error) = result else {
                panic!("returned a retired sibling on timeout")
            };
            assert_eq!(error.to_string(), "DNS socket admission timed out");
            assert_eq!(
                honk_outbound::proxy::packet_rejection(&error),
                Some(honk_outbound::proxy::PacketRejection::Capacity)
            );
        } else {
            assert!(Arc::ptr_eq(&result.unwrap(), &extra));
        }
        drop((primary, extra));
        pool.close().await;
        assert_eq!(budget.available_sockets(), 2);
    }
}

#[tokio::test(start_paused = true)]
async fn expired_creation_cannot_reuse_a_shard_queued_for_cleanup() {
    if run_exact_in_child(
        CHILD,
        "dns::upstream_pool::tests::udp_shards::expired_creation_cannot_reuse_a_shard_queued_for_cleanup",
    ) {
        return;
    }
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let budget = DnsSocketBudget::new(2);
    let pool = pool(address, &budget);
    let entry = &pool.entries["shards"];
    let wire = mock_dns_query(1);
    let mut pending = Box::pin(pool.query("shards", &wire));
    let mut packet = [0; 512];
    tokio::select! {
        result = &mut pending => panic!("early primary reply: {result:?}"),
        received = server.recv_from(&mut packet) => received.unwrap(),
    };
    let primary = pool
        .select_udp_pool(entry, address, &[], false)
        .await
        .unwrap();
    let extra = pool
        .select_udp_pool(entry, address, &[], true)
        .await
        .unwrap();
    let sibling = Arc::downgrade(&extra);
    drop(extra);
    retire_route(&primary).await;
    drop(primary);

    // Make creation admission and the socket deadline ready in the same poll,
    // before the pressure-reclaimed sibling's cleanup task can run.
    let gate = entry.udp_creation[0].acquire().await.unwrap();
    let mut replacement = std::pin::pin!(pool.select_udp_pool(entry, address, &[], false));
    assert!(futures::poll!(replacement.as_mut()).is_pending());
    tokio::time::advance(pool.dns_dial_timeout).await;
    drop(gate);
    let std::task::Poll::Ready(result) = futures::poll!(replacement.as_mut()) else {
        panic!("socket deadline did not expire in the admission poll");
    };
    let Err(error) = result else {
        panic!("returned a pressure-reclaimed sibling")
    };
    assert_eq!(error.to_string(), "DNS socket admission timed out");
    assert_eq!(
        honk_outbound::proxy::packet_rejection(&error),
        Some(honk_outbound::proxy::PacketRejection::Capacity)
    );
    let retired = sibling
        .upgrade()
        .expect("unpolled cleanup still owns the shard");
    assert!(
        retired.is_stopped(),
        "admission remained open until cleanup ran"
    );
    assert_eq!(retired.reusable_pending(), None);
    drop(retired);
    drop(pending);
    pool.close().await;
    assert_eq!(budget.available_sockets(), 2);
}

#[tokio::test(start_paused = true)]
async fn detached_borrowed_sibling_is_not_a_fallback() {
    if run_exact_in_child(
        CHILD,
        "dns::upstream_pool::tests::udp_shards::detached_borrowed_sibling_is_not_a_fallback",
    ) {
        return;
    }
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = server.local_addr().unwrap();
    let budget = DnsSocketBudget::new(2);
    let pool = pool(address, &budget);
    let entry = &pool.entries["shards"];
    let primary = pool
        .select_udp_pool(entry, address, &[], false)
        .await
        .unwrap();
    let extra = pool
        .select_udp_pool(entry, address, &[], true)
        .await
        .unwrap();
    retire_route(&primary).await;
    let mut replacement = std::pin::pin!(pool.select_udp_pool(entry, address, &[], false));
    assert!(futures::poll!(replacement.as_mut()).is_pending());
    let detached = entry.udp.lock().pools[0].as_mut().unwrap().shards[1]
        .take()
        .unwrap();
    assert!(Arc::ptr_eq(&extra, &detached));
    pool.retire_udp_pools(vec![detached]);
    tokio::time::advance(pool.dns_dial_timeout).await;
    let result = replacement.await;
    assert_eq!(
        extra.reusable_pending(),
        Some(0),
        "existing borrower must retain an open socket"
    );
    let Err(error) = result else {
        panic!("returned a detached borrowed sibling")
    };
    assert_eq!(error.to_string(), "DNS socket admission timed out");
    assert_eq!(
        honk_outbound::proxy::packet_rejection(&error),
        Some(honk_outbound::proxy::PacketRejection::Capacity)
    );
    drop((extra, primary));
    pool.close().await;
    assert_eq!(budget.available_sockets(), 2);
}
