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

#[tokio::test]
async fn hy2_header_only_boundary_and_payload_suffix_are_distinct() {
    use crate::proxy::request_observation_support::{milestones, observed};
    use crate::quic::{QuicBiStream, QuicConnection};
    use crate::runtime::flow_observation::Milestone;

    const BODY: &[u8] = b"END";
    for offset in [-1isize, 0, 1, 3] {
        tokio::time::timeout(Duration::from_secs(5), async {
            // Encode once: the randomized padding sets the exact peer credit boundary.
            let name = "s".repeat(if offset == 3 { 1800 } else { 180 });
            let header = Bytes::from(encode_tcp_request(&name));
            let credit = header.len().checked_add_signed(offset).unwrap();
            let mut cfg = testutil::server_config(&[b"h3"], true).unwrap();
            cfg.options.stream_window = credit as u64;
            let server = Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = server.local_addr().unwrap();
            let cfg = crate::quic::client_config(
                &test_node(addr.port(), TEST_PASSWORD),
                &[b"h3"],
                Default::default(),
            )
            .await
            .unwrap();
            let (client, peer) = tokio::join!(
                QuicConnection::connect_marked(addr, cfg, None, None),
                async { server.accept().await.unwrap().await.unwrap() }
            );
            let client = client.unwrap();
            let (tx, rx) = client.open_bi().await.unwrap();
            let (observer, events) = observed();
            let mut hy2 =
                observer.sync_scope(|| Hy2TcpStream::new(QuicBiStream::new(tx, rx), &name));
            hy2.request = Some(header.clone());
            assert_eq!(hy2.write(&[]).await.unwrap(), 0);
            let app = match futures_util::poll!(std::pin::pin!(hy2.write(BODY))) {
                Poll::Ready(n) => n.unwrap(),
                Poll::Pending => 0,
            };
            assert_eq!(app, offset.max(0) as usize);
            assert_eq!(
                hy2.request.as_deref().unwrap_or_default(),
                &header[credit.min(header.len())..]
            );
            assert_eq!(
                milestones(&events.lock(), Milestone::TargetRequestSent),
                usize::from(offset >= 0)
            );
            let (mut reply, mut request) = peer.accept_bi().await.unwrap();
            let mut wire = vec![0; header.len() + BODY.len()];
            request.read_exact(&mut wire[..credit]).await.unwrap();
            hy2.write_all(&BODY[app..]).await.unwrap();
            hy2.flush().await.unwrap();
            request.read_exact(&mut wire[credit..]).await.unwrap();
            assert_eq!(wire.split_at(header.len()), (header.as_ref(), BODY));
            assert_eq!(milestones(&events.lock(), Milestone::TargetRequestSent), 1);
            assert_eq!(milestones(&events.lock(), Milestone::TargetConfirmed), 0);
            reply
                .write_all(&[u8::from(offset == 1), 0, 0, b'R'])
                .await
                .unwrap();
            if offset == 1 {
                assert_eq!(
                    hy2.read_u8().await.unwrap_err().kind(),
                    io::ErrorKind::ConnectionRefused
                );
            } else {
                assert_eq!(hy2.read_u8().await.unwrap(), b'R');
            }
            assert_eq!(
                milestones(&events.lock(), Milestone::TargetConfirmed),
                usize::from(offset != 1)
            );
        })
        .await
        .expect("Hy2 partial/scatter write stopped making progress");
    }
}
