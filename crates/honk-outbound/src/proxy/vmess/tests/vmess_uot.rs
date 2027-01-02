use super::*;
use crate::proxy::request_observation_support::{milestones, observed};
use crate::proxy::uot::{self, stream::StreamUotTransport};
use crate::proxy::{
    DialFailureScope, MultiTargetTransport, PacketOutbound, PacketRejection, PacketTransport,
    PreparedUdpTransport, ProxyRegistry, SharedSourceContext, dial_failure_scope, node_failure,
    packet_rejection,
};
use crate::runtime::OutboundRuntimeRegistry;
use crate::test_support::{chain, socks5, socks5_relay};
use Transition::{BothHops, CloseExit, ExitOnly, Live, Shutdown};
use honk_config::group_graph::{Composed, compose};
use std::sync::atomic::AtomicBool;
use std::time::Duration;
use tokio::net::TcpListener;

const LIMIT: Duration = Duration::from_secs(5);
const FIRST: &[u8] = &[
    0, 1, 192, 0, 2, 1, 0, 53, 0, 192, 0, 2, 1, 0, 53, 0, 1, b'a',
];
const REPLY: &[u8] = &[0, 192, 0, 2, 7, 0, 80, 0, 1, b'r'];

fn target() -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 1], 53))
}

fn source_context() -> SharedSourceContext {
    SharedSourceContext {
        domain_id: 1,
        client: target(),
        reply_destination: None,
        packet_source: None,
    }
}

async fn read_upload(wire: &mut TcpStream) -> Vec<u8> {
    let header = read_request_header(wire).await;
    let magic = b"sp.v2.udp-over-tcp.arpa";
    assert_eq!(&header[37..42], &[1, 0, 0, 2, magic.len() as u8]);
    assert_eq!(&header[42..42 + magic.len()], magic);
    assert_eq!(read_first_chunk(wire, &header).await, FIRST);
    header
}

async fn discard<T: ?Sized>(listener: &TcpListener, loser: crate::proxy::PreparedUdpTransport<T>) {
    let (mut idle, _) = listener.accept().await.unwrap();
    tokio::task::yield_now().await;
    assert!(idle.read_u8().now_or_never().is_none());
    drop(loser);
    assert_eq!(idle.read(&mut [0]).await.unwrap(), 0);
}

async fn route_nodes(listener: &TcpListener) -> ([Node; 3], honk_config::route::Route) {
    let exit = vmess_at(listener.local_addr().unwrap(), true);
    let relay = socks5_relay(Vec::new(), false).await;
    let front = socks5("front", "127.0.0.1", relay.addr.port());
    let via = chain(&[&front, &exit]);
    let Composed::Routed(route) = compose(front.id, &[front.id], [exit.id]) else {
        unreachable!()
    };
    ([front, via, exit], route)
}

#[tokio::test]
async fn checked_route_and_shared_exit_preserve_wire_and_hop() {
    for shared in [false, true] {
        tokio::time::timeout(LIMIT, async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (nodes, route) = route_nodes(&listener).await;
            let [_, via, _] = &nodes;
            let (generation, _) = OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
                &nodes, 8, 8, 8, true, None,
            )
            .unwrap();
            let generation = Arc::new(generation);
            let registry = ProxyRegistry::default_resolver().unwrap();
            let source = async || {
                let r = generation.get(&via.id).unwrap();
                registry
                    .prepare_shared_source(r, target(), None, LIMIT, false, source_context())
                    .await
                    .unwrap()
            };
            if shared {
                discard(&listener, source().await).await;
            } else {
                for speculative in [false, true] {
                    let loser = registry
                        .prepare_udp_route(
                            generation.clone(),
                            &route,
                            target(),
                            None,
                            LIMIT,
                            speculative,
                        )
                        .await
                        .unwrap();
                    discard(&listener, loser).await;
                }
            }
            let peer = async {
                let (mut wire, _) = listener.accept().await.unwrap();
                let header = read_upload(&mut wire).await;
                wire.write_all(&response_wire(&header, &[REPLY, &[0xff]].concat()))
                    .await
                    .unwrap();
                wire.shutdown().await.unwrap();
            };
            let client = async {
                let t: Arc<dyn PacketTransport> = if shared {
                    source().await.commit().await.unwrap()
                } else {
                    registry
                        .dial_udp_route(generation.clone(), &route, target(), None, LIMIT)
                        .await
                        .unwrap()
                };
                assert!(t.send_packet_checked(b"revoked", &|| false).await.is_err());
                t.send_packet_checked(b"a", &|| true).await.unwrap();
                let err = t.recv_packet(&mut []).await.unwrap_err();
                assert_eq!(dial_failure_scope(&err), DialFailureScope::Unattributed);
                let mut buf = [0];
                let actual = t.recv_packet(&mut buf).await.unwrap();
                assert_eq!(actual, (1, "192.0.2.7:80".parse().unwrap()));
                assert_eq!(buf, *b"r");
                let err = t.recv_packet(&mut [0; 16]).await.unwrap_err();
                assert_eq!(dial_failure_scope(&err), DialFailureScope::Hop(1));
                assert!(node_failure(&err.into()));
            };
            tokio::join!(peer, client);
            generation.shutdown().await;
        })
        .await
        .unwrap();
    }
}

enum Transition {
    Live,
    Shutdown,
    ExitOnly,
    BothHops,
    CloseExit,
}

async fn check_commits(own_tasks: bool, transition: Transition) -> anyhow::Result<()> {
    async fn check<T: PacketTransport + ?Sized + 'static>(
        p: PreparedUdpTransport<T>,
        shutdown: bool,
    ) {
        if shutdown {
            let error = p.commit().await.expect_err("late commit succeeded");
            assert_eq!(packet_rejection(&error), Some(PacketRejection::Cancelled));
        } else {
            while tokio::task::coop::has_budget_remaining() {
                tokio::task::consume_budget().await;
            }
            p.commit().await.expect("live commit at zero budget");
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let (nodes, route) = route_nodes(&listener).await;
    let [front, via, exit] = &nodes;
    let build = OutboundRuntimeRegistry::build_reusing_with_dial_ceiling;
    let (generation, _) = build(&nodes, 8, 8, 8, own_tasks, None)?;
    let generation = Arc::new(generation);
    let registry = ProxyRegistry::default_resolver()?;
    let source = |id| {
        let r = generation.get(&id).unwrap();
        registry.prepare_shared_source(r, target(), None, LIMIT, false, source_context())
    };
    let leaf = source(exit.id).await?;
    let chain = source(via.id).await?;
    let direct = registry
        .dial_udp_transport_speculative(generation.clone(), exit.id, target(), None, LIMIT)
        .await?;
    let routed = registry
        .prepare_udp_route(generation.clone(), &route, target(), None, LIMIT, true)
        .await?;
    let exit_only = std::slice::from_ref(exit);
    let mut successor = None;
    if matches!(transition, ExitOnly | BothHops) {
        let full = matches!(transition, BothHops);
        let entries = if full { &nodes[..] } else { exit_only };
        let (next, reused) = build(entries, 8, 8, 8, own_tasks, Some(&generation))?;
        assert!(reused.contains(&exit.id));
        assert_eq!(reused.contains(&front.id), full);
        generation.mark_moved_out(reused);
        successor = Some(next);
    }
    match transition {
        CloseExit => generation.get(&exit.id).unwrap().close().await,
        Live => (),
        _ => generation.shutdown().await,
    }
    let closed = matches!(transition, Shutdown | CloseExit);
    let chain_closed = closed || matches!(transition, ExitOnly);
    check(direct, closed).await;
    check(leaf, closed).await;
    check(routed, chain_closed).await;
    check(chain, chain_closed).await;
    if matches!(transition, CloseExit) {
        let (next, reused) = build(exit_only, 8, 8, 8, own_tasks, Some(&generation))?;
        assert!(!reused.contains(&exit.id));
        successor = Some(next);
    }
    if matches!(transition, Live | CloseExit) {
        generation.shutdown().await;
    }
    if let Some(next) = successor {
        next.shutdown().await;
    }
    registry
        .dial_udp_transport(exit, target(), None, LIMIT)
        .await?;
    Ok(())
}

#[tokio::test]
async fn commit_requires_live_generation_and_all_physical_hops() -> anyhow::Result<()> {
    for own_tasks in [true, false] {
        for transition in [Shutdown, Live, BothHops, ExitOnly] {
            check_commits(own_tasks, transition).await?;
        }
    }
    check_commits(false, CloseExit).await
}

#[tokio::test]
async fn nonce_limits() {
    let session = fixed_session();
    let mut tx = BodyChunks::new(&session.req_key, &session.req_iv).unwrap();
    tx.next = Some(u16::MAX - 1);
    tx.seal_chunk(b"last").unwrap();
    assert!(crate::proxy::is_source_drained(
        &tx.seal_chunk(b"overflow").unwrap_err()
    ));
    tx.seal_chunk(&[]).unwrap();
    assert!(tx.seal_chunk(&[]).is_err());
    let mut sizes = ShakeSizeParser::new(&session.resp_iv);
    let mut wire = hex(RESP_HEADER_WIRE);
    wire.extend(sizes.encode_len(20));
    wire.extend(VmessHandler::seal_aad(
        &session.resp_key,
        &chunk_nonce(&session.resp_iv, u16::MAX),
        b"last",
        &[],
    ));
    wire.extend(sizes.encode_len(17)); // No body: exhaustion must win over EOF.
    let mut stream = response_stream(wire, session);
    stream.response.next = Some(u16::MAX);
    let mut last = [0; 4];
    stream.read_exact(&mut last).await.unwrap();
    assert_eq!(&last, b"last");
    let error = stream.read_u8().await.unwrap_err();
    assert!(crate::proxy::is_source_drained(&error));
    let e = anyhow::Error::new(error);
    assert_eq!(
        crate::proxy::packet_rejection(&e),
        Some(crate::proxy::PacketRejection::Cancelled)
    );
    assert!(!node_failure(&e));
}

fn bounded(lower: impl AsyncReadWrite + 'static) -> (StreamUotTransport, Arc<FrameBudget>) {
    let budget = Arc::new(FrameBudget::new(usize::from(u16::MAX) * CHUNK_MAX_LEN));
    let req = (vec![7], fixed_session());
    let stream = VmessStream::new(Box::new(lower), req, Some(budget.clone())).unwrap();
    let setup = uot::request(false, target(), None).unwrap();
    let io = StreamUotTransport::new(Box::new(stream), target(), None, setup, Some(false));
    (io.bounded(budget.clone(), None), budget)
}

#[tokio::test]
async fn partial_frame_admits_and_poisons() {
    let (io, _) = bounded(io::Cursor::new(vec![0u8; 2].into_boxed_slice())); // header + one frame byte
    let flag = AtomicBool::new(false);
    let send = io.send_to_checked(target(), None, b"a", Some(&flag), &|| true);
    assert_eq!(send.await.unwrap_err().kind(), io::ErrorKind::WriteZero);
    assert!(flag.load(Ordering::Acquire), "partial frame not admitted");
    assert!(io.frame_stream_torn());
}

#[tokio::test]
async fn whole_datagram_budget_includes_setup_and_flush() {
    let (wire, _peer) = tokio::io::duplex(128);
    let (first, credit) = bounded(wire);
    credit.remaining.store(FIRST.len() - 1, Ordering::Release);
    assert!(crate::proxy::is_source_drained(
        &first.send_packet(b"a").await.unwrap_err()
    ));
    let (wire, mut peer) = tokio::io::duplex(100000);
    let (io, budget) = bounded(wire);
    io.send_packet(&vec![1; 65535]).await.unwrap();
    assert_eq!(peer.read_u8().await.unwrap(), 7);
    let session = fixed_session();
    let mut body = BodyChunks::new(&session.req_key, &session.req_iv).unwrap();
    for n in [CHUNK_MAX_LEN; 4].into_iter().chain([88]) {
        assert_eq!(read_upload_chunk(&mut peer, &mut body).await.len(), n);
    }
    let actual = budget.remaining.load(Ordering::Acquire);
    assert_eq!(actual, (usize::from(u16::MAX) - 5) * CHUNK_MAX_LEN);
    budget.remaining.store(CHUNK_MAX_LEN, Ordering::Release);
    let admitted = AtomicBool::new(false);
    assert!(io.send_usable().await);
    let data = vec![0; CHUNK_MAX_LEN];
    let send = io.send_to_checked(target(), None, &data, Some(&admitted), &|| true);
    let e = send.await.unwrap_err();
    assert!(crate::proxy::is_source_drained(&e));
    assert!(!admitted.load(Ordering::Acquire) && !io.frame_stream_torn());
    assert!(!io.send_usable().await);
    assert!(peer.read_u8().now_or_never().is_none());
}

#[tokio::test]
async fn preparation_waits_for_commit_and_preserves_owner() {
    for action in ["drop", "owner", "expired", "commit"] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = vmess_at(listener.local_addr().unwrap(), true);
        let owner = Arc::new(crate::runtime::TaskOwner::production());
        let runtime = crate::runtime::NodeRuntime::try_ephemeral(&node).unwrap();
        let prepare =
            VmessHandler.dial_udp_transport_speculative_runtime(runtime, target(), None, LIMIT);
        let p = owner.scope(prepare).await.unwrap();
        let (mut wire, _) = listener.accept().await.unwrap();
        tokio::task::yield_now().await;
        assert!(wire.read_u8().now_or_never().is_none());
        match action {
            "drop" => drop(p),
            "owner" | "expired" => {
                if action == "expired" {
                    drop(owner);
                } else {
                    owner.close().await;
                }
                let actual = crate::proxy::packet_rejection(&p.commit().await.unwrap_err());
                assert_eq!(actual, Some(crate::proxy::PacketRejection::Cancelled));
            }
            _ => {
                let io = p.commit().await.unwrap();
                io.send_packet(b"a").await.unwrap();
                read_upload(&mut wire).await;
            }
        }
        let eof = tokio::time::timeout(LIMIT, wire.read(&mut [0]))
            .await
            .unwrap();
        assert_eq!(eof.unwrap(), 0);
    }
}

#[tokio::test]
async fn inline_flush_acknowledges_only_forwarded_frames() {
    use crate::runtime::flow_observation::Milestone::TargetRequestSent;
    for close in [false, true] {
        let owner = Arc::new(crate::runtime::TaskOwner::production());
        let (lower, mut peer) = tokio::io::duplex(1);
        let (creator, setup) = observed();
        let carrier = tokio::io::BufWriter::new(lower);
        let (io, _) = creator.sync_scope(|| owner.task_scope().sync_scope(|| bounded(carrier)));
        let (view, events) = observed();
        let send = owner.scope(async { Ok(view.scope(io.send_packet_confirmed(b"a")).await?) });
        let mut send = std::pin::pin!(send);
        assert!(futures_util::poll!(send.as_mut()).is_pending());
        assert_eq!(peer.read_u8().await.unwrap(), 7);
        assert!(futures_util::poll!(send.as_mut()).is_pending());
        assert_eq!(milestones(&events.lock(), TargetRequestSent), 0);
        if close {
            owner.close().await;
            assert!(tokio::time::timeout(LIMIT, send).await.unwrap().is_err());
        } else {
            let s = fixed_session();
            let mut body = BodyChunks::new(&s.req_key, &s.req_iv).unwrap();
            let (result, plain) = tokio::join!(
                tokio::time::timeout(LIMIT, send),
                read_upload_chunk(&mut peer, &mut body)
            );
            result.unwrap().unwrap();
            assert_eq!(plain, FIRST);
            assert_eq!(milestones(&events.lock(), TargetRequestSent), 1);
            owner.close().await;
        }
        assert!(setup.lock().is_empty());
    }
}
