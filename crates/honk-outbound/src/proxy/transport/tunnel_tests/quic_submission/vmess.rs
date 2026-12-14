use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use futures_util::StreamExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio_tungstenite::{WebSocketStream, tungstenite::Message};

use super::super::{TIMEOUT, tls_node};
use super::{SplitWrite, connected};
use crate::proxy::TunnelDialOptions;
use crate::proxy::transport::wrap_tunnel;
use crate::proxy::vmess::test_support::UploadPeer;
use crate::quic::QuicBiStream;

struct Peer {
    ws: WebSocketStream<QuicBiStream>,
    buffered: Bytes,
}

// VMess sees a byte stream. A WebSocket message can cover part of a chunk or several chunks.
impl AsyncRead for Peer {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() != 0 {
            while self.buffered.is_empty() {
                self.buffered = match ready!(self.ws.poll_next_unpin(cx)).unwrap().unwrap() {
                    Message::Binary(bytes) => bytes,
                    _ => panic!("expected a WebSocket binary message"),
                };
            }
            let n = buf.remaining().min(self.buffered.len());
            buf.put_slice(&self.buffered[..n]);
            self.buffered.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn nested_vmess_ws_keeps_chunk_boundaries_and_the_terminal_frame() {
    tokio::time::timeout(TIMEOUT, async {
        let chunk = UploadPeer::CHUNK_LEN;
        let expected: Vec<_> = (0..2 * chunk + 19).map(|n| (n % 251) as u8).collect();
        let (client, server) = connected().await;
        let mut node = tls_node(Default::default());
        node.transport_mut().unwrap().transport = "ws".into();
        let (tx, rx) = client.open_bi().await.unwrap();
        let id = tx.id();
        let (ws, peer_ws) = tokio::join!(
            wrap_tunnel(
                &node,
                Box::new(QuicBiStream::new(tx, rx)),
                TunnelDialOptions::new(TIMEOUT),
            ),
            async {
                let (tx, rx) = server.accept_bi().await.unwrap();
                assert_eq!(rx.id(), id);
                tokio_tungstenite::accept_async(QuicBiStream::new(tx, rx))
                    .await
                    .unwrap()
            }
        );
        let header = UploadPeer::header();
        let (lower, release_suffix) =
            SplitWrite::new(ws.unwrap(), header.len() + UploadPeer::FULL_WIRE_LEN);
        let (mut vmess, mut upload) = UploadPeer::start(Box::new(lower));
        let mut peer = Peer {
            ws: peer_ws,
            buffered: Bytes::new(),
        };
        let mut received = vec![0; header.len()];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(received, header);
        let send = async {
            vmess.write_all(&expected).await.unwrap();
            vmess.shutdown().await.unwrap();
        };
        let read = async {
            assert_eq!(upload.read_chunk(&mut peer).await, expected[..chunk]);
            release_suffix.send(()).unwrap();
            let mut offset = chunk;
            while offset < expected.len() {
                let plain = upload.read_chunk(&mut peer).await;
                assert!(!plain.is_empty(), "premature VMess terminator");
                assert_eq!(plain, expected[offset..offset + plain.len()]);
                offset += plain.len();
            }
            assert!(upload.read_chunk(&mut peer).await.is_empty());
            assert!(peer.buffered.is_empty());
        };
        tokio::join!(send, read);
    })
    .await
    .expect("nested VMess/WS upload stalled");
}
