use super::*;

#[tokio::test]
async fn hy2_status_confirms_one_complete_wire_datagram_at_the_selected_port() {
    let base = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hop = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for hopping in [false, true] {
        for obfs in [false, true] {
            let raw = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let password = b"test-salamander".as_slice();
            let mut filter = Hy2PacketFilter::new(
                obfs.then(|| Arc::from(password)),
                hopping.then(|| {
                    (
                        vec![hop.local_addr().unwrap().port()],
                        Duration::from_secs(60),
                    )
                }),
            );
            let mut wire = Vec::new();
            let dst = filter
                .encode(base.local_addr().unwrap(), b"payload", &mut wire)
                .unwrap();
            raw.send_to(&wire, dst).await.unwrap();
            let mut bytes = [0; 64];
            let (n, from) = if hopping { &hop } else { &base }
                .recv_from(&mut bytes)
                .await
                .unwrap();
            assert_eq!(from, raw.local_addr().unwrap());
            let len = if obfs {
                assert_eq!(n, 7 + SALAMANDER_SALT_LEN);
                salamander_open(password, &mut bytes[..n]).unwrap()
            } else {
                n
            };
            assert_eq!(&bytes[..len], b"payload");
        }
    }
}
#[cfg(feature = "flow-observation")]
mod flow {
    use super::*;
    use crate::proxy::request_observation_support::{milestones, observed};
    use crate::quic::QuicBiStream;
    use crate::runtime::flow_observation::{
        Milestone, observe_chain_request, request_write, without_target_milestones,
    };

    #[tokio::test]
    async fn hy2_header_only_boundary_and_payload_suffix_are_distinct() {
        const FINAL: &[u8] = b"END";
        let name = format!(
            "{}.{}.{}.example:443",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60)
        );
        for offset in [-1isize, 0, 1, 3] {
            tokio::time::timeout(Duration::from_secs(5), async {
                // Encode once so the random padding is identical on both sides of the credit boundary.
                let name = if offset == 3 {
                    "s".repeat(1800)
                } else {
                    name.clone()
                };
                let header = Bytes::from(encode_tcp_request(&name));
                let credit = header.len().checked_add_signed(offset).unwrap();
                let mut server_config = testutil::server_config(&[b"h3"], true).unwrap();
                let split = offset == FINAL.len() as isize;
                server_config.options.stream_window = credit as u64;
                let server =
                    Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
                let address = server.local_addr().unwrap();
                let config = crate::quic::client_config(
                    &test_node(address.port(), TEST_PASSWORD),
                    &[b"h3"],
                    crate::quic::QuicClientOptions {
                        max_udp_payload_size: 1200,
                        disable_pmtud: true,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
                let (client, peer, socket) = testutil::gated(&server, config).await;
                if !split {
                    socket.release(Some(offset != 1));
                }
                let (send, recv) = client.open_bi().await.unwrap();
                let id = send.id();
                let (observer, events) = observed();
                let mut hy2 = observer
                    .scope(without_target_milestones(async {
                        Hy2TcpStream::new(QuicBiStream::new(send, recv), &name)
                    }))
                    .await;
                hy2.request = Some(header.clone());
                let dial = async {
                    let work = async {
                        assert_eq!(hy2.write(&[]).await.unwrap(), 0);
                        assert_eq!(hy2.request.as_ref(), Some(&header));
                        let first = futures_util::poll!(std::pin::pin!(hy2.write(FINAL)));
                        let app = match first {
                            Poll::Pending => 0,
                            Poll::Ready(n) => n.unwrap(),
                        };
                        assert_eq!(app, offset.max(0) as usize);
                        assert_eq!(
                            hy2.request.as_deref().unwrap_or_default(),
                            &header[credit.min(header.len())..]
                        );
                        let (mut reply, mut peer_rx) = peer.accept_bi().await.unwrap();
                        assert_eq!(peer_rx.id(), id);
                        let mut wire = vec![0; credit];
                        let mut seen = 0;
                        if split {
                            seen = peer_rx.read(&mut wire).await.unwrap();
                            assert!(seen > 0 && seen < header.len());
                            assert_eq!(&wire[..seen], &header[..seen]);
                            socket.held().await;
                            assert_eq!(socket.strict.load(Ordering::Relaxed), 0);
                            socket.release(None);
                        }
                        peer_rx.read_exact(&mut wire[seen..]).await.unwrap();
                        assert_eq!(
                            wire.split_at(credit.min(header.len())),
                            (&header[..credit.min(header.len())], &FINAL[..app])
                        );
                        assert_eq!(socket.strict.load(Ordering::Relaxed) != 0, app != 0);
                        assert_eq!(milestones(&events.lock(), Milestone::TargetRequestSent), 0);
                        socket.release(None);
                        hy2.write_all(&FINAL[app..]).await.unwrap();
                        hy2.flush().await.unwrap();
                        let mut rest = vec![0; header.len() + FINAL.len() - credit];
                        peer_rx.read_exact(&mut rest).await.unwrap();
                        wire.extend(rest);
                        assert_eq!(wire.split_at(header.len()), (&header[..], FINAL));
                        let status = u8::from(offset == 1);
                        reply.write_all(&[status, 0, 0, b'R']).await.unwrap();
                        reply.finish().unwrap();
                        Ok::<_, io::Error>(())
                    };
                    request_write(std::pin::pin!(work)).await?;
                    Ok(ProxyStream {
                        stream: Box::new(hy2),
                        target_addr: address,
                        target_domain: None,
                    })
                };
                let mut tunnel = observer.scope(observe_chain_request(dial)).await.unwrap();
                let result = tunnel.stream.read_u8().await;
                if offset == 1 {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
                    assert_eq!(milestones(&events.lock(), Milestone::TargetRequestSent), 0);
                } else {
                    assert_eq!(result.unwrap(), b'R');
                    while milestones(&events.lock(), Milestone::TargetRequestSent) == 0 {
                        tokio::task::yield_now().await;
                    }
                    assert_eq!(milestones(&events.lock(), Milestone::TargetRequestSent), 1);
                }
                assert_eq!(milestones(&events.lock(), Milestone::TargetConfirmed), 0);
            })
            .await
            .expect("Hy2 partial/scatter write stopped making progress");
        }
    }
}
