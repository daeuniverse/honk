use super::*;

use crate::quic::QuicConnection as Connection;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, oneshot};
use tokio::time::timeout;

use crate::proxy::request_observation_support::{Events, milestones, observed};
use crate::proxy::trojan::TrojanHandler;
use crate::proxy::{AsyncReadWrite, UdpSocketTransport};
use crate::quic::{self, QuicBiStream};
use crate::runtime::flow_observation::{self, Milestone};

const TROJAN: &[u8] = b"95c7fbca92ac5083afda62a564a3d014fc3b72c9140e3cb99ea6bf12\r\n\x01\x01\xc0\x00\x02\x01\x01\xbb\r\n";

async fn connected() -> (Connection, Connection) {
    let (server, addr) = quic::testutil::server_endpoint(&[b"h3"], true).unwrap();
    let cfg = quic::client_config(&tls_node(skip_verify_tls()), &[b"h3"], Default::default())
        .await
        .unwrap();
    let (client, peer) = tokio::join!(Connection::connect_marked(addr, cfg, None, None), async {
        server.accept().await.unwrap().await.unwrap()
    });
    (client.unwrap(), peer)
}

async fn stream(client: &Connection) -> QuicBiStream {
    let (tx, rx) = client.open_bi().await.unwrap();
    QuicBiStream::new(tx, rx)
}

async fn trojan(carrier: impl AsyncReadWrite + 'static) -> anyhow::Result<ProxyStream> {
    let mut node = tls_node(TlsOptions {
        enabled: false,
        ..Default::default()
    });
    node.id = node.derive_id();
    let runtime = crate::runtime::NodeRuntime::try_ephemeral(&node)?;
    TrojanHandler
        .dial_over(
            runtime,
            Box::new(carrier),
            "192.0.2.1:443".parse().unwrap(),
            None,
            TunnelDialOptions::new(TIMEOUT),
        )
        .await
}

fn sent(events: &Events) -> usize {
    milestones(&events.lock(), Milestone::TargetRequestSent)
}

// Hold the suffix of a staged carrier write without changing the accepted prefix.
#[derive(Debug)]
struct SplitWrite<T> {
    io: T,
    before_pause: usize,
    resume: Option<oneshot::Receiver<()>>,
}

impl<T> SplitWrite<T> {
    fn new(io: T, before_pause: usize) -> (Self, oneshot::Sender<()>) {
        let (resume, receiver) = oneshot::channel();
        (
            Self {
                io,
                before_pause,
                resume: Some(receiver),
            },
            resume,
        )
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for SplitWrite<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.before_pause == 0
            && let Some(resume) = &mut self.resume
        {
            std::task::ready!(Pin::new(resume).poll(cx)).unwrap();
            self.resume = None;
        }
        let len = if self.resume.is_some() {
            self.before_pause.min(bytes.len())
        } else {
            bytes.len()
        };
        let written = std::task::ready!(Pin::new(&mut self.io).poll_write(cx, &bytes[..len]))?;
        self.before_pause = self.before_pause.saturating_sub(written);
        Poll::Ready(Ok(written))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for SplitWrite<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

#[tokio::test]
async fn final_request_needs_its_full_write_not_sibling_traffic() {
    timeout(TIMEOUT, async {
        let (client, server) = connected().await;
        let (carrier, resume) = SplitWrite::new(stream(&client).await, 17);
        let (observer, events) = observed();
        let mut dial = Box::pin(observer.scope(trojan(carrier)));
        assert!(futures_util::poll!(dial.as_mut()).is_pending());
        let (mut reply, mut rx) = server.accept_bi().await.unwrap();
        let mut prefix = [0; 17];
        rx.read_exact(&mut prefix).await.unwrap();
        assert_eq!(prefix, TROJAN[..17]);
        client
            .send_datagram(bytes::Bytes::from_static(b"other"))
            .await
            .unwrap();
        assert_eq!(server.read_datagram().await.unwrap(), b"other"[..]);
        assert_eq!(sent(&events), 0);
        resume.send(()).unwrap();
        let mut tunnel = dial.await.unwrap();
        assert_eq!(sent(&events), 1);
        tunnel.stream.shutdown().await.unwrap();
        assert_eq!(rx.read_to_end(TROJAN.len()).await.unwrap(), TROJAN[17..]);
        reply.finish().unwrap();
        assert_eq!(tunnel.stream.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(milestones(&events.lock(), Milestone::TargetConfirmed), 0);
    })
    .await
    .unwrap();
}

// Only entry establishment is substituted. ChainHandler selects the real final protocol and
// scopes the request exactly as it does for a production QUIC entry.
struct QuicEntry(Mutex<Option<Box<dyn AsyncReadWrite>>>);

#[async_trait::async_trait]
impl TcpOutbound for QuicEntry {
    async fn dial(
        &self,
        _: &Node,
        target_addr: SocketAddr,
        _: Option<&str>,
        _: Duration,
    ) -> anyhow::Result<ProxyStream> {
        Ok(ProxyStream {
            stream: self.0.lock().take().expect("one entry stream per attempt"),
            target_addr,
            target_domain: None,
        })
    }
}

#[derive(Clone, Debug)]
struct Retained(Arc<Mutex<QuicBiStream>>);

impl AsyncRead for Retained {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0.lock()).poll_read(cx, buf)
    }
}

impl AsyncWrite for Retained {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0.lock()).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0.lock()).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0.lock()).poll_shutdown(cx)
    }
}

async fn dispatch_trojan(
    carrier: impl AsyncReadWrite + 'static,
    generation: &Arc<crate::runtime::OutboundRuntimeRegistry>,
    dial: crate::proxy::DialRef<'_>,
) -> anyhow::Result<ProxyStream> {
    use crate::proxy::{ProtocolEntry, ProxyRegistry};
    let mut registry = ProxyRegistry::new();
    registry.register(ProtocolEntry::new(
        NodeProtocol::Hysteria2,
        Arc::new(QuicEntry(Mutex::new(Some(Box::new(carrier))))),
    ));
    registry.register(ProtocolEntry::new(
        NodeProtocol::Trojan,
        Arc::new(TrojanHandler),
    ));
    registry.register_chain();
    registry
        .dial_ref(
            Arc::clone(generation),
            dial,
            "192.0.2.1:443".parse().unwrap(),
            None,
            TIMEOUT,
        )
        .await
}

#[tokio::test]
async fn cancelling_a_partial_request_does_not_affect_a_sibling() {
    use crate::proxy::DialRef;
    use honk_config::group_graph::{Composed, compose};

    timeout(TIMEOUT, async {
        let (client, server) = connected().await;
        let entry = crate::test_support::node(
            "entry",
            "127.0.0.1",
            443,
            OutboundConfig::Hysteria2(Default::default()),
        );
        let mut exit = tls_node(Default::default());
        exit.id = exit.derive_id();
        let chain = crate::test_support::chain(&[&entry, &exit]);
        let id = chain.id;
        let Composed::Routed(route) = compose(entry.id, &[entry.id], [exit.id]) else {
            panic!("expected a QUIC-entry route");
        };
        let generation = Arc::new(
            crate::runtime::OutboundRuntimeRegistry::build(&[chain, entry, exit]).unwrap(),
        );
        for (dial_ref, accepted) in [DialRef::Node(id), DialRef::Route(&route)]
            .into_iter()
            .flat_map(|dial| [0, 17, TROJAN.len()].map(|accepted| (dial, accepted)))
        {
            let mut winner = stream(&client).await;
            winner.write_all(b"W").await.unwrap();
            let (_send, mut winner_rx) = server.accept_bi().await.unwrap();
            let mut marker = [0];
            winner_rx.read_exact(&mut marker).await.unwrap();
            assert_eq!(&marker, b"W");
            let (send, recv) = client.open_bi().await.unwrap();
            let loser_id = send.id();
            let mut retained = Retained(Arc::new(Mutex::new(QuicBiStream::new(send, recv))));
            let (carrier, _resume) = SplitWrite::new(retained.clone(), accepted);
            let loser_ctx = flow_observation::FlowContext {
                flow_id: uuid::Uuid::new_v4(),
                generation: 1,
                attempt_id: Some(uuid::Uuid::new_v4()),
                lookup_id: Some(uuid::Uuid::new_v4()),
                dns_purpose: "proxy_server",
            };
            let win_ctx = flow_observation::FlowContext {
                attempt_id: Some(uuid::Uuid::new_v4()),
                lookup_id: Some(uuid::Uuid::new_v4()),
                ..loser_ctx
            };
            let contexts = Arc::new(Mutex::new(Vec::new()));
            let captured = contexts.clone();
            let loser = flow_observation::FlowObserver::new(
                loser_ctx,
                Arc::new(move |ctx, event| {
                    if matches!(
                        event,
                        flow_observation::FlowEvent::Milestone {
                            milestone: Milestone::TargetRequestSent
                        }
                    ) {
                        captured.lock().push(ctx);
                    }
                }),
            );
            let win = loser.with_context(win_ctx);
            let mut dial = Box::pin(loser.scope(dispatch_trojan(carrier, &generation, dial_ref)));
            if accepted == TROJAN.len() {
                let returned = dial.await.unwrap();
                drop(returned);
            } else {
                assert!(futures_util::poll!(dial.as_mut()).is_pending());
                drop(dial);
            }
            let mut expected = Vec::new();
            if accepted == TROJAN.len() {
                expected.push(loser_ctx);
            }
            assert_eq!(*contexts.lock(), expected);
            let mut tunnel = win
                .scope(dispatch_trojan(winner, &generation, dial_ref))
                .await
                .unwrap();
            expected.push(win_ctx);
            tunnel.stream.shutdown().await.unwrap();
            assert_eq!(winner_rx.read_to_end(TROJAN.len()).await.unwrap(), TROJAN);
            retained.write_all(b"!").await.unwrap();
            retained.shutdown().await.unwrap();
            let (_send, mut loser_rx) = server.accept_bi().await.unwrap();
            assert_eq!(loser_rx.id(), loser_id);
            let bytes = loser_rx.read_to_end(accepted + 1).await.unwrap();
            assert_eq!(bytes.split_last(), Some((&b'!', &TROJAN[..accepted])));
            assert_eq!(
                contexts.lock().as_slice(),
                expected.as_slice(),
                "wrong or late event after cancellation at {accepted}"
            );
        }
    })
    .await
    .expect("cancelled loser blocked sibling delivery");
}

#[tokio::test]
async fn unobserved_and_masked_requests_preserve_the_wire() {
    timeout(TIMEOUT, async {
        let (client, server) = connected().await;
        let (observer, events) = observed();
        for mode in 0..3 {
            let dial = trojan(stream(&client).await);
            let mut tunnel = match mode {
                0 => dial.await,
                1 => observer.scope(flow_observation::without(dial)).await,
                _ => {
                    observer
                        .scope(flow_observation::without_target_milestones(dial))
                        .await
                }
            }
            .unwrap();
            tunnel.stream.shutdown().await.unwrap();
            let (_tx, mut rx) = server.accept_bi().await.unwrap();
            assert_eq!(rx.read_to_end(TROJAN.len()).await.unwrap(), TROJAN);
            assert_eq!(sent(&events), 0);
        }
    })
    .await
    .expect("masked request stalled");
}

#[tokio::test]
async fn queue_backed_carrier_reports_its_local_flush() {
    timeout(TIMEOUT, async {
        let (server, remote) = quic::testutil::server_endpoint(&[b"h3"], true).unwrap();
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let transport = Arc::new(UdpSocketTransport::new(Arc::new(socket), remote));
        let cfg = quic::client_config(&tls_node(skip_verify_tls()), &[b"h3"], Default::default())
            .await
            .unwrap();
        let (client, peer) = tokio::join!(
            Connection::connect_packet_transport(transport, remote, cfg, false, None),
            async { server.accept().await.unwrap().await.unwrap() }
        );
        let client = client.unwrap();
        let (observer, events) = observed();
        let mut tunnel = observer.scope(trojan(stream(&client).await)).await.unwrap();
        tunnel.stream.write_all(b"!").await.unwrap();
        tunnel.stream.shutdown().await.unwrap();
        let (mut tx, mut rx) = peer.accept_bi().await.unwrap();
        let bytes = rx.read_to_end(TROJAN.len() + 1).await.unwrap();
        assert_eq!(bytes.split_last(), Some((&b'!', TROJAN)));
        tx.write_all(b"ok").await.unwrap();
        let mut reply = [0; 2];
        tunnel.stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");
        assert_eq!(sent(&events), 1);
        assert!(client.shutdown(Duration::from_millis(50)).await);
    })
    .await
    .expect("queue-backed QUIC delivery timed out");
}

#[tokio::test]
async fn stopped_final_stream_preserves_ordinary_write_error() {
    timeout(TIMEOUT, async {
        let (client, server) = connected().await;
        for scatter in [false, true] {
            for observed_attempt in [false, true] {
                let (mut tx, rx) = client.open_bi().await.unwrap();
                tx.write_all(b"open").await.unwrap();
                let (_reply, mut stop) = server.accept_bi().await.unwrap();
                let code = 19;
                stop.stop(code).unwrap();
                assert_eq!(tx.stopped().await.unwrap(), Some(code));
                let (observer, events) = observed();
                let mut carrier = QuicBiStream::new(tx, rx);
                let dial = async {
                    if scatter {
                        let mut chunks = [bytes::Bytes::from_static(b"unchanged")];
                        let write =
                            std::future::poll_fn(|cx| carrier.poll_write_chunks(cx, &mut chunks));
                        let result = write.await;
                        assert_eq!(chunks[0].as_ref(), b"unchanged");
                        result?;
                        panic!("stopped scatter write succeeded");
                    }
                    trojan(carrier).await
                };
                let error = if observed_attempt {
                    observer.scope(dial).await
                } else {
                    dial.await
                }
                .unwrap_err();
                let io_error = error.downcast_ref::<io::Error>().unwrap();
                assert_eq!(io_error.kind(), io::ErrorKind::ConnectionReset);
                assert!(matches!(
                    io_error
                        .get_ref()
                        .and_then(|e| e.downcast_ref::<quic::StreamError>()),
                    Some(quic::StreamError::Stopped(actual)) if *actual == code
                ));
                assert!(!crate::proxy::node_failure(&error));
                assert_eq!(sent(&events), 0);
            }
        }
    })
    .await
    .expect("peer STOP did not reach the final write");
}

#[tokio::test]
async fn socks_setup_errors_do_not_retract_a_flushed_request() {
    timeout(TIMEOUT, async {
        let (client, server) = connected().await;
        for code in [None, Some(0x01), Some(0x05)] {
            let (observer, events) = observed();
            let node = crate::test_support::socks5("socks", "127.0.0.1", 1080);
            let dial = crate::proxy::socks5::Socks5Handler.dial_over(
                crate::runtime::NodeRuntime::try_ephemeral(&node).unwrap(),
                Box::new(stream(&client).await),
                "192.0.2.1:443".parse().unwrap(),
                None,
                TunnelDialOptions::new(TIMEOUT),
            );
            let peer = async {
                let (mut reply, mut rx) = server.accept_bi().await.unwrap();
                let mut greeting = [0; 3];
                rx.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                reply.write_all(&[5, 0]).await.unwrap();
                let mut connect = [0; 10];
                rx.read_exact(&mut connect).await.unwrap();
                assert_eq!(connect, [5, 1, 0, 1, 192, 0, 2, 1, 1, 187]);
                assert_eq!(sent(&events), 1);
                if let Some(code) = code {
                    reply
                        .write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
                        .await
                        .unwrap();
                }
                reply.finish().unwrap();
            };
            let (result, ()) = tokio::join!(observer.scope(dial), peer);
            let error = result.unwrap_err();
            match code {
                Some(code) => assert!(error.to_string().contains(&format!("(0x{code:02x})"))),
                None => assert_eq!(
                    error.downcast_ref::<io::Error>().unwrap().kind(),
                    io::ErrorKind::UnexpectedEof
                ),
            }
            assert_eq!(crate::proxy::target_failure(&error), code == Some(0x05));
            assert_eq!(milestones(&events.lock(), Milestone::TargetConfirmed), 0);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn graceful_websocket_close_drains_the_flushed_request() {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message;
    timeout(TIMEOUT, async {
        let (client, server) = connected().await;
        let dropped = Arc::new(Notify::new());
        let notify = dropped.clone();
        let carrier = stream(&client)
            .await
            .with_on_drop(move || notify.notify_one());
        let mut node = tls_node(Default::default());
        node.transport_mut().unwrap().transport = "ws".into();
        node.id = node.derive_id();
        let (observer, events) = observed();
        let dial = TrojanHandler.dial_over(
            crate::runtime::NodeRuntime::try_ephemeral(&node).unwrap(),
            Box::new(carrier),
            "192.0.2.1:443".parse().unwrap(),
            None,
            TunnelDialOptions::new(TIMEOUT),
        );
        let (tunnel, mut peer) = tokio::join!(observer.scope(dial), async {
            let (tx, rx) = server.accept_bi().await.unwrap();
            tokio_tungstenite::accept_async(QuicBiStream::new(tx, rx))
                .await
                .unwrap()
        });
        let mut tunnel = tunnel.unwrap();
        assert_eq!(sent(&events), 1);
        tunnel.stream.shutdown().await.unwrap();
        dropped.notified().await;
        assert_eq!(
            peer.next().await.unwrap().unwrap(),
            Message::Binary(TROJAN.into())
        );
        assert!(matches!(peer.next().await, Some(Ok(Message::Close(_)))));
        assert_eq!(sent(&events), 1);
    })
    .await
    .expect("graceful close lost the payload");
}

#[tokio::test]
async fn full_task_owner_survives_observed_final_quic_write() {
    timeout(TIMEOUT, async {
        let (client, server) = connected().await;
        let owner = Arc::new(crate::runtime::TaskOwner::default());
        let scope = owner.task_scope();
        let (wake, woke) = oneshot::channel();
        let (alive, witness) = oneshot::channel();
        scope
            .spawn(async {
                woke.await.unwrap();
                alive.send(()).unwrap();
            })
            .unwrap();
        for _ in 1..256 {
            scope.spawn(std::future::pending()).unwrap();
        }
        for observed_attempt in [false, true] {
            let (observer, events) = observed();
            let dial = trojan(stream(&client).await);
            let mut tunnel = if observed_attempt {
                owner.scope(observer.scope(dial)).await
            } else {
                owner.scope(dial).await
            }
            .unwrap();
            tunnel.stream.shutdown().await.unwrap();
            let (_, mut rx) = server.accept_bi().await.unwrap();
            assert_eq!(rx.read_to_end(TROJAN.len()).await.unwrap(), TROJAN);
            assert_eq!(sent(&events), usize::from(observed_attempt));
        }
        wake.send(()).unwrap();
        witness
            .await
            .expect("request observation aborted an admitted sibling");
        owner.close().await;
    })
    .await
    .expect("a request stalled with a full task owner");
}

mod grpc;
#[cfg(feature = "rprx")]
mod vmess;
