use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use super::{
    TransportOptions,
    peer::{Server, bounded, connect, settings},
};
use crate::quic::engine::{
    io::UdpFilter,
    server::{ServerEndpoint, server_config},
    testutil::Peer,
};
use bytes::Bytes;

const PAYLOAD: &[u8] = &[0x5a; 1350];

struct SentLengths(Arc<AtomicUsize>);

impl UdpFilter for SentLengths {
    fn encode(
        &mut self,
        peer: SocketAddr,
        packet: &[u8],
        wire: &mut Vec<u8>,
    ) -> io::Result<SocketAddr> {
        self.0.fetch_max(packet.len(), Ordering::Relaxed);
        wire.extend_from_slice(packet);
        Ok(peer)
    }

    fn decode(&mut self, source: SocketAddr, wire: &mut [u8]) -> Option<(SocketAddr, usize)> {
        Some((source, wire.len()))
    }
}

#[tokio::test]
async fn direct_receives_large_wire_datagram() {
    bounded(async {
        let mut peer = Peer::new();
        peer.config.set_max_send_udp_payload_size(1452);
        peer.config.discover_pmtu(false);
        let maximum = Arc::new(AtomicUsize::new(0));
        let (submitted, result) = tokio::sync::oneshot::channel();
        let mut submitted = Some(submitted);
        let server = Server::with(
            peer,
            Some(Box::new(SentLengths(maximum.clone()))),
            move |c| {
                if let Some(tx) = submitted.take() {
                    tx.send(c.dgram_send(PAYLOAD)).unwrap();
                }
            },
        )
        .await;
        let client = connect(server.addr, settings("direct-downlink", Default::default())).await;
        result
            .await
            .unwrap()
            .expect("peer must admit a single large DATAGRAM");
        assert_eq!(client.read_datagram().await.unwrap().as_ref(), PAYLOAD);
        let wire_len = maximum.load(Ordering::Relaxed);
        assert!(
            (PAYLOAD.len() + 1..=1452).contains(&wire_len),
            "wire length {wire_len}"
        );
        eprintln!(
            "direct peer maximum UDP wire length: {wire_len}; one DATAGRAM: {}",
            PAYLOAD.len()
        );
        client.close(0, b"done");
        server.expect_close(0, b"done").await;
    })
    .await;
}

#[tokio::test]
async fn accepted_server_receives_large_carrier_datagram() {
    bounded(async {
        let server = ServerEndpoint::server(
            server_config(&[b"h3"], true).unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let cfg = settings(
            "large-uplink",
            TransportOptions {
                max_udp_payload_size: Some(1452),
                disable_pmtud: true,
                ..Default::default()
            },
        );
        let (client, accepted) = tokio::join!(connect(server.local_addr().unwrap(), cfg), async {
            server.accept().await.unwrap().await.unwrap()
        });
        client
            .send_datagram(Bytes::from_static(PAYLOAD))
            .await
            .unwrap();
        let received =
            tokio::time::timeout(std::time::Duration::from_secs(3), accepted.read_datagram())
                .await
                .expect("accepted server dropped a large carrier DATAGRAM")
                .unwrap();
        assert_eq!(received.as_ref(), PAYLOAD);
    })
    .await;
}
