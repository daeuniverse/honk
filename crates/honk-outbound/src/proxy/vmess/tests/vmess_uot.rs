use super::*;
use crate::proxy::request_observation_support::{milestones, observed};
use crate::proxy::uot::{self, stream::StreamUotTransport};
use crate::proxy::{
    DialFailureScope, MultiTargetTransport, PacketOutbound, PacketTransport, ProxyRegistry,
    SharedSourceContext, dial_failure_scope, node_failure,
};
use crate::runtime::OutboundRuntimeRegistry;
use crate::test_support::{chain, socks5, socks5_relay};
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
    assert_eq!(
        idle.read(&mut [0]).await.unwrap(),
        0,
        "uncommitted VMess header"
    );
}

#[tokio::test]
async fn checked_route_and_shared_exit_preserve_wire_and_hop() {
    for shared in [false, true] {
        tokio::time::timeout(LIMIT, async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let exit = vmess_at(listener.local_addr().unwrap(), true);
            let relay = socks5_relay(Vec::new(), false).await;
            let front = socks5("front", "127.0.0.1", relay.addr.port());
            let via = chain(&[&front, &exit]);
            let Composed::Routed(route) = compose(front.id, &[front.id], [exit.id]) else {
                unreachable!()
            };
            let id = via.id;
            let generation = Arc::new(OutboundRuntimeRegistry::build(&[front, via, exit]).unwrap());
            let registry = ProxyRegistry::default_resolver().unwrap();
            let source = async || {
                let context = SharedSourceContext {
                    domain_id: 1,
                    client: target(),
                    reply_destination: None,
                    packet_source: None,
                };
                let r = generation.get(&id).unwrap();
                registry
                    .prepare_shared_source(r, target(), None, LIMIT, false, context)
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
                assert_eq!(
                    t.recv_packet(&mut buf).await.unwrap(),
                    (1, "192.0.2.7:80".parse().unwrap())
                );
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

#[tokio::test]
async fn nonce_limits_and_closed_tail() {
    let session = fixed_session();
    let mut tx = BodyChunks::new(&session.req_key, &session.req_iv).unwrap();
    tx.next = Some(u16::MAX - 1);
    tx.seal_chunk(b"last").unwrap();
    assert!(crate::proxy::is_source_drained(
        &tx.seal_chunk(b"overflow").unwrap_err()
    ));
    tx.seal_chunk(&[]).unwrap();
    assert!(tx.seal_chunk(&[]).is_err());
    let mut rx = BodyChunks::new(&session.resp_key, &session.resp_iv).unwrap();
    rx.next = Some(u16::MAX);
    let data = VmessHandler::seal_aad(
        &session.resp_key,
        &chunk_nonce(&session.resp_iv, u16::MAX),
        b"last",
        &[],
    );
    assert_eq!(
        rx.open_chunk(&mut &data[..], data.len()).await.unwrap(),
        b"last"
    );
    let mut wire = &data[..];
    let e = rx.open_chunk(&mut wire, data.len()).await.unwrap_err();
    assert_eq!(wire, data);
    assert_eq!(
        crate::proxy::packet_rejection(&e),
        Some(crate::proxy::PacketRejection::Cancelled)
    );
    assert!(!node_failure(&e));
    let mut tail = vec![0; 65536];
    relay::append_tail(&mut tail, &[0; CHUNK_MAX_LEN]).unwrap();
    assert!(relay::append_tail(&mut tail, b"!").is_err());
    assert_eq!(tail.len(), 81902);
}

fn bounded(lower: impl AsyncReadWrite + 'static) -> (StreamUotTransport, Arc<FrameBudget>) {
    let budget = Arc::new(FrameBudget::new(usize::from(u16::MAX) * CHUNK_MAX_LEN));
    let req = (vec![7], fixed_session());
    let stream = VmessStream::spawn(Box::new(lower), req, Some(budget.clone()), None).unwrap();
    let setup = uot::request(false, target(), None).unwrap();
    let io = StreamUotTransport::new(Box::new(stream), target(), None, setup, Some(false));
    (io.bounded(budget.clone(), None), budget)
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
    assert_eq!(
        budget.remaining.load(Ordering::Acquire),
        (usize::from(u16::MAX) - 5) * CHUNK_MAX_LEN
    );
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
async fn relay_flush_acknowledges_only_forwarded_frames() {
    use crate::runtime::flow_observation::Milestone::TargetRequestSent;
    for close in [false, true] {
        let owner = Arc::new(crate::runtime::TaskOwner::production());
        let (lower, mut peer) = tokio::io::duplex(1);
        let (creator, setup) = observed();
        let carrier = tokio::io::BufWriter::new(lower);
        let (io, _) = creator.sync_scope(|| owner.task_scope().sync_scope(|| bounded(carrier)));
        assert_eq!(peer.read_u8().await.unwrap(), 7);
        let (view, events) = observed();
        let mut send = std::pin::pin!(view.scope(io.send_packet_confirmed(b"a")));
        assert!(futures_util::poll!(send.as_mut()).is_pending());
        let first = peer.read_u8().await.unwrap();
        assert!(futures_util::poll!(send.as_mut()).is_pending());
        assert_eq!(milestones(&events.lock(), TargetRequestSent), 0);
        if close {
            let closing = async {
                tokio::task::yield_now().await;
                owner.close().await
            };
            let (result, ()) = tokio::join!(tokio::time::timeout(LIMIT, send), closing);
            assert!(result.unwrap().is_err());
        } else {
            let s = fixed_session();
            let mut body = BodyChunks::new(&s.req_key, &s.req_iv).unwrap();
            let prefix = [first];
            let mut wire = prefix.as_slice().chain(peer);
            assert_eq!(read_upload_chunk(&mut wire, &mut body).await, FIRST);
            tokio::time::timeout(LIMIT, send).await.unwrap().unwrap();
            assert_eq!(milestones(&events.lock(), TargetRequestSent), 1);
            owner.close().await;
        }
        assert!(setup.lock().is_empty());
    }
}

#[tokio::test]
async fn preparation_waits_for_commit_and_preserves_owner() {
    for action in ["drop", "owner", "commit"] {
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
            "owner" => {
                owner.close().await;
                assert_eq!(
                    crate::proxy::packet_rejection(&p.commit().await.unwrap_err()),
                    Some(crate::proxy::PacketRejection::Cancelled)
                );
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
        owner.close().await;
    }
}
