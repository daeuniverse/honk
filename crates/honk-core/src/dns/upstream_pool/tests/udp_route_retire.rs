use super::*;
use crate::dns::fixtures::{TestExchange, before_resolution};
use crate::dns::transport::{DnsSocketBudget, UdpPool};
use futures::{future::OptionFuture, poll};
use honk_dns::executor::{ExchangeTarget::Named, exchange_attempts};
use honk_dns::outcome::{BranchTrace, StepTrace::Exchange};
use honk_outbound::proxy::{PacketRejection, packet_rejection};
use std::{io, net::SocketAddr, pin::pin, task::Poll, time::Instant};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio::{net::UdpSocket, task::JoinHandle, time};

const CHILD: &str = "HONK_DNS_ROUTE_RETIRE_CHILD";
const DIAL: Duration = Duration::from_secs(2);
const REPLACE: Duration = Duration::from_millis(500);

fn in_child(name: &str) -> bool {
    let test = format!("dns::upstream_pool::tests::udp_route_retire::{name}");
    crate::test_support::run_exact_in_child(CHILD, &test)
}
fn udp_pool(address: SocketAddr, budget: &DnsSocketBudget) -> Arc<UpstreamPool> {
    let upstream = make_upstream("shards", &address.to_string(), DnsProtocol::Udp);
    let pool = UpstreamPool::new(&[upstream]).unwrap();
    let timed = pool.with_timeouts(Duration::from_secs(60), DIAL);
    Arc::new(timed.with_socket_budget(budget.clone()))
}
async fn setup(limit: usize) -> (UdpSocket, SocketAddr, Arc<UpstreamPool>) {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    (server, addr, udp_pool(addr, &DnsSocketBudget::new(limit)))
}
async fn close(pool: &UpstreamPool, limit: usize) {
    pool.close().await;
    assert_eq!(pool.lifecycle_stats().tasks, 0);
    assert_eq!(pool.socket_budget.available_sockets(), limit);
}
async fn shard(pool: &UpstreamPool, addr: SocketAddr, expand: bool) -> Arc<UdpPool> {
    let entry = &pool.entries["shards"];
    let result = pool.select_udp_pool(entry, addr, &[], expand).await;
    result.unwrap()
}
async fn receive(server: &UdpSocket) -> (SocketAddr, u16) {
    let mut buf = [0; 512];
    let (_, peer) = server.recv_from(&mut buf).await.unwrap();
    (peer, u16::from_be_bytes([buf[0], buf[1]]))
}
async fn answer(server: &UdpSocket, (peer, id): (SocketAddr, u16)) {
    server.send_to(&mock_dns_response(id), peer).await.unwrap();
}
async fn echo_server() -> (SocketAddr, UnboundedReceiver<SocketAddr>, JoinHandle<()>) {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let (tx, peers) = unbounded_channel();
    let task = tokio::spawn(async move {
        while !tx.is_closed() {
            let packet = receive(&server).await;
            answer(&server, packet).await;
            tx.send(packet.0).unwrap();
        }
    });
    (addr, peers, task)
}
async fn query(pool: &UpstreamPool, id: u16) {
    let reply = pool.query("shards", &mock_dns_query(id)).await.unwrap();
    assert_eq!(reply, mock_dns_response(id));
}
async fn retire_route(shard: &UdpPool) {
    shard.fail_next_send(io::Error::from_raw_os_error(libc::ENETUNREACH));
    let error = shard.exchange(&mock_dns_query(9), None).await.unwrap_err();
    let cause = error.downcast_ref::<io::Error>().unwrap();
    assert_eq!(cause.raw_os_error(), Some(libc::ENETUNREACH));
    assert!(!shard.is_stopped());
}
fn assert_admission_timeout(result: anyhow::Result<Arc<UdpPool>>) {
    let error = result.err().expect("returned an invalid sibling");
    assert_eq!(error.to_string(), "DNS socket admission timed out");
    assert_eq!(packet_rejection(&error), Some(PacketRejection::Capacity));
}

#[tokio::test]
async fn numeric_route_failure_recovers_on_the_same_query_and_reuses_replacement() {
    let (addr, mut peers, echo) = echo_server().await;
    let pool = udp_pool(addr, &DnsSocketBudget::new(1));
    let old = shard(&pool, addr, false).await;
    let reply = old.exchange(&mock_dns_query(0x1234), None).await;
    assert_eq!(reply.unwrap(), mock_dns_response(0x1234));
    peers.recv().await.unwrap();
    old.fail_next_send(io::Error::from_raw_os_error(libc::ENETUNREACH));
    let previous = Arc::downgrade(&old);
    drop(old);
    let mut trace = BranchTrace::new(true);
    let attempt = exchange_attempts(
        &*pool,
        &Default::default(),
        Named("shards"),
        &mock_dns_query(5),
        honk_dns::query::IngressProfile::Internal,
        0,
        honk_dns::ir::EcsPolicy::Inherit,
        false,
        &mut trace,
    )
    .await;
    assert_eq!(attempt.unwrap().wire, mock_dns_response(5));
    let steps = trace.steps.unwrap();
    assert!(matches!(&steps[..], [Exchange { address: 1, .. }]));
    assert!(previous.upgrade().is_none());
    let peer = peers.recv().await.unwrap();
    let current = Arc::downgrade(&shard(&pool, addr, false).await);
    query(&pool, 6).await;
    assert_eq!(peers.recv().await.unwrap(), peer);
    assert!(peers.try_recv().is_err());
    assert!(current.upgrade().is_some());
    close(&pool, 1).await;
    echo.abort();
}

#[tokio::test]
async fn route_failure_preserves_pending_reply_and_wakes_one_credit_retry_on_drop() {
    for limit in [2, 1] {
        for cancel in [false, true] {
            let (server, addr, pool) = setup(limit).await;
            let mut pending = Box::pin(query(&pool, 1));
            let first = before_resolution(&mut pending, receive(&server)).await;
            let error = io::Error::from_raw_os_error(libc::EADDRNOTAVAIL);
            shard(&pool, addr, false).await.fail_next_send(error);
            let mut retry = pin!(query(&pool, 2));
            assert!(poll!(&mut retry).is_pending());
            assert_eq!(pool.retiring_transports.lock().udp_pools.len(), 1);
            assert!(poll!(&mut pending).is_pending());
            let respond = async || {
                let next = receive(&server).await;
                assert!(limit == 1 || next.0 != first.0);
                answer(&server, next).await;
            };
            let mut replacement = pin!(async { tokio::join!(retry, respond()) });
            if limit == 2 {
                time::timeout(DIAL, &mut replacement).await.unwrap();
                tokio::join!(query(&pool, 3), respond());
            } else {
                assert_eq!(pool.socket_budget.available_sockets(), 0);
                assert!(server.try_recv_from(&mut [0; 512]).is_err());
            }
            if !cancel {
                answer(&server, first).await;
                pending.as_mut().await;
            }
            drop(pending);
            if limit == 1 {
                time::timeout(DIAL, replacement).await.unwrap();
            }
            assert!(server.try_recv_from(&mut [0; 512]).is_err());
            close(&pool, limit).await;
        }
    }
}

#[tokio::test]
async fn capacity_attempt_does_not_pin_the_credit_while_waiting_for_creation() {
    if !in_child("capacity_attempt_does_not_pin_the_credit_while_waiting_for_creation") {
        let (addr, mut peers, echo) = echo_server().await;
        let pool = udp_pool(addr, &DnsSocketBudget::new(1));
        let primary = shard(&pool, addr, false).await;
        primary.exhaust_ids();
        let entry = &pool.entries["shards"];
        let gate = entry.udp_creation[0].acquire().await.unwrap();
        let mut retry = pin!(query(&pool, 7));
        assert!(poll!(&mut retry).is_pending());
        assert_eq!(Arc::strong_count(&primary), 2);
        primary.close().await;
        drop((primary, gate));
        retry.await;
        assert!(peers.try_recv().is_ok());
        assert!(peers.try_recv().is_err());
        close(&pool, 1).await;
        echo.abort();
    }
}

#[tokio::test]
async fn maintenance_detaches_borrowed_retiring_primary_but_keeps_idle_healthy_primary() {
    let (server, addr, pool) = setup(1).await;
    let entry = &pool.entries["shards"];
    let warmup = async { answer(&server, receive(&server).await).await };
    tokio::join!(query(&pool, 1), warmup);
    let idle = Instant::now() + Duration::from_secs(61);
    assert_eq!(pool.reap_udp_shards(idle), 0);
    assert_eq!(entry.udp.lock().current, Some(addr));
    let mut pending = pin!(query(&pool, 1));
    let packet = before_resolution(&mut pending, receive(&server)).await;
    let old = shard(&pool, addr, false).await;
    old.fail_next_send(io::Error::from_raw_os_error(libc::ENETDOWN));
    old.exchange(&mock_dns_query(1), None).await.unwrap_err();
    drop(old);
    assert_eq!(pool.reap_udp_shards(Instant::now()), 1);
    assert_eq!(entry.udp.lock().current, None);
    assert_eq!(pool.retiring_transports.lock().udp_pools.len(), 1);
    assert_eq!(pool.socket_budget.available_sockets(), 0);
    assert!(poll!(&mut pending).is_pending());
    answer(&server, packet).await;
    pending.await;
    pool.join_retired_transports().await;
    assert_eq!(pool.socket_budget.available_sockets(), 1);
    assert_eq!(pool.lifecycle_stats().tasks, 0);
    pool.close().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn repeated_route_failures_release_fds_and_tasks() {
    if !in_child("repeated_route_failures_release_fds_and_tasks") {
        let (_server, addr, pool) = setup(1).await;
        let fds = || std::fs::read_dir("/proc/self/fd").unwrap().count();
        let baseline = fds();
        for _ in 0..32 {
            let primary = shard(&pool, addr, false).await;
            retire_route(&primary).await;
            assert_eq!(primary.reusable_pending(), None);
            assert_eq!(pool.lifecycle_stats().tasks, 1);
        }
        close(&pool, 1).await;
        assert_eq!(fds(), baseline);
    }
}

#[tokio::test]
async fn expansion_waiter_never_pins_a_retiring_primary() {
    if !in_child("expansion_waiter_never_pins_a_retiring_primary") {
        for competing in [false, true] {
            let (_server, addr, pool) = setup(1).await;
            let entry = &pool.entries["shards"];
            let primary = shard(&pool, addr, false).await;
            let gate = entry.udp_creation[0].acquire().await.unwrap();
            let attempted = [Some(Arc::downgrade(&primary))];
            let first = pool.select_udp_pool(entry, addr, &attempted, true);
            let mut leader = pin!(OptionFuture::from(competing.then_some(first)));
            assert!(!competing || poll!(&mut leader).is_pending());
            let mut waiter = pin!(shard(&pool, addr, true));
            assert!(poll!(&mut waiter).is_pending());
            assert_eq!(Arc::strong_count(&primary), 2);
            retire_route(&primary).await;
            drop((primary, gate));
            let replace = async {
                let leader = leader.await.transpose().unwrap();
                let selected = waiter.await;
                assert!(leader.is_none_or(|p| Arc::ptr_eq(&p, &selected)));
                assert!(!Arc::downgrade(&selected).ptr_eq(attempted[0].as_ref().unwrap()));
                assert_eq!(selected.reusable_pending(), Some(0));
            };
            time::timeout(REPLACE, replace).await.unwrap();
            close(&pool, 1).await;
        }
    }
}

#[tokio::test]
async fn primary_replacement_reclaims_idle_and_finishing_siblings() {
    if !in_child("primary_replacement_reclaims_idle_and_finishing_siblings") {
        for busy in [false, true] {
            let (server, addr, pool) = setup(2).await;
            let primary = shard(&pool, addr, false).await;
            let mut pending = Box::pin(query(&pool, 1));
            let first = before_resolution(&mut pending, receive(&server)).await;
            let sibling = Arc::downgrade(&shard(&pool, addr, true).await);
            let mut request = pin!(query(&pool, 1));
            let sent = before_resolution(&mut request, receive(&server));
            let packet = OptionFuture::from(busy.then_some(sent)).await;
            retire_route(&primary).await;
            drop(primary);
            let mut replacement = pin!(shard(&pool, addr, false));
            assert!(poll!(&mut replacement).is_pending());
            assert_eq!(sibling.strong_count(), if busy { 2 } else { 1 });
            if let Some(packet) = packet {
                assert_ne!(first.0, packet.0);
                answer(&server, packet).await;
                request.await;
            }
            let selected = time::timeout(REPLACE, replacement).await.unwrap();
            assert!(sibling.upgrade().is_none());
            assert_eq!(selected.reusable_pending(), Some(0));
            assert!(poll!(&mut pending).is_pending());
            drop((selected, pending));
            close(&pool, 2).await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn fallback_revalidates_slot_and_state_after_admission_timeout() {
    if !in_child("fallback_revalidates_slot_and_state_after_admission_timeout") {
        for case in ["healthy", "retired", "detached", "pressure"] {
            let (server, addr, pool) = setup(2).await;
            let entry = &pool.entries["shards"];
            let primary = shard(&pool, addr, false).await;
            let mut pending = Box::pin(query(&pool, 1));
            let sent = before_resolution(&mut pending, receive(&server));
            OptionFuture::from((case == "pressure").then_some(sent)).await;
            let extra = shard(&pool, addr, true).await;
            retire_route(&primary).await;
            let mut replacement = pin!(pool.select_udp_pool(entry, addr, &[], false));
            if case == "pressure" {
                let sibling = Arc::downgrade(&extra);
                drop((primary, extra));
                assert_eq!(sibling.strong_count(), 1);
                let gate = entry.udp_creation[0].acquire().await.unwrap();
                assert!(poll!(&mut replacement).is_pending());
                time::advance(pool.dns_dial_timeout).await;
                drop(gate);
                // Observe reclamation in the admission poll, before cleanup can run.
                let Poll::Ready(result) = poll!(&mut replacement) else {
                    panic!("deadline did not expire")
                };
                assert_admission_timeout(result);
                let retired = sibling.upgrade().expect("unpolled cleanup owns the shard");
                assert!(retired.is_stopped());
                assert_eq!(retired.reusable_pending(), None);
            } else {
                assert!(poll!(&mut replacement).is_pending());
                if case == "detached" {
                    let detached = entry.udp.lock().pools[0].as_mut().unwrap().shards[1]
                        .take()
                        .unwrap();
                    assert!(Arc::ptr_eq(&extra, &detached));
                    pool.retire_udp_pools(vec![detached]);
                } else if case == "retired" {
                    retire_route(&extra).await;
                }
                time::advance(pool.dns_dial_timeout).await;
                let result = replacement.await;
                assert_eq!(extra.reusable_pending(), (case != "retired").then_some(0));
                match case {
                    "healthy" => assert!(Arc::ptr_eq(&result.unwrap(), &extra)),
                    _ => assert_admission_timeout(result),
                }
                drop((primary, extra));
            }
            drop(pending);
            close(&pool, 2).await;
        }
    }
}
