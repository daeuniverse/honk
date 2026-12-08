use super::{connected, stream};
use crate::proxy::request_observation_support::{milestones, observed};
use crate::proxy::transport::grpc::wrap_grpc;
use crate::runtime::flow_observation::Milestone;
use bytes::Bytes;
use tokio::io::AsyncReadExt;

const REQUEST: &[u8] = b"0123456789abcdef";
const WIRE: &[u8] = b"\0\0\0\0\x12\x0a\x100123456789abcdef";
const MARKER: Bytes = Bytes::from_static(b"\0\0\0\0\x03\x0a\x01X");

async fn split_reader() {
    let (client, server) = connected().await;
    let node = super::super::tls_node(Default::default());
    let io = stream(&client).await;
    let (grpc, (mut h2, mut body, mut reply)) =
        tokio::join!(wrap_grpc(&node, Box::new(io)), async {
            let (send, recv) = server.accept_bi().await.unwrap();
            let mut h2 = h2::server::Builder::new()
                .initial_window_size(16)
                .handshake::<_, Bytes>(crate::quic::QuicBiStream::new(send, recv))
                .await
                .unwrap();
            let (request, mut respond) = h2.accept().await.unwrap().unwrap();
            assert_eq!(request.uri().path(), "/GunService/Tun");
            let mut reply = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            reply.send_data(MARKER, false).unwrap();
            (h2, request.into_body(), reply)
        });
    let mut grpc = grpc.unwrap();
    let mut ping = h2.ping_pong().unwrap();
    let exchange = async {
        let mut marker = [0];
        grpc.read_exact(&mut marker).await.unwrap();
        assert_eq!(marker, *b"X");
        let (observer, events) = observed();
        let sent = || milestones(&events.lock(), Milestone::TargetRequestSent);
        let (mut reader, mut writer) = tokio::io::split(grpc);
        let mut request = std::pin::pin!(
            observer.scope(crate::proxy::transport::write_request(&mut writer, REQUEST))
        );
        assert!(futures_util::poll!(request.as_mut()).is_pending());
        let peer = async {
            assert_eq!(sent(), 0);
            let first = body.data().await.unwrap().unwrap();
            assert_eq!(&first[..], &WIRE[..16]);
            assert_eq!(sent(), 0, "a prefix cannot prove the application write");

            ping.ping(h2::Ping::opaque()).await.unwrap();
            assert_eq!(sent(), 0);
            body.flow_control().release_capacity(first.len()).unwrap();
            let last = body.data().await.unwrap().unwrap();
            assert_eq!(&last[..], &WIRE[16..]);
            assert_eq!(sent(), 0);
            reply.send_data(MARKER, false).unwrap();
        };
        let ((), read) = tokio::join!(peer, reader.read_exact(&mut marker));
        read.unwrap();
        assert_eq!(marker, *b"X");
        request.await.unwrap();
        assert_eq!(sent(), 1);
    };
    tokio::select! {
        () = exchange => {}
        _ = h2.accept() => panic!("gRPC peer stopped or received a second request"),
    }
}

#[tokio::test]
async fn grpc_split_reader_drives_flow_controlled_data_and_control_frames() {
    tokio::time::timeout(super::super::TIMEOUT, split_reader())
        .await
        .unwrap();
}
