use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use quinn_proto::{DatagramEvent, Dir};

use super::super::{testutil::*, tx::TxBatch};

// rustls can require ChaCha20 without process-wide BoringSSL CPU feature overrides.
#[test]
fn chacha20_header_protection_interoperates_with_independent_peer() {
    let cfg = config(tls("chacha", "localhost", skip()), Default::default());
    let mut client = client(&cfg);
    let server_cfg = crate::quic::testutil::server_config_chacha20(&[b"h3"], true).unwrap();
    let mut endpoint =
        quinn_proto::Endpoint::new(Default::default(), Some(Arc::new(server_cfg)), true, None);
    let mut server: Option<(quinn_proto::ConnectionHandle, quinn_proto::Connection)> = None;
    let mut now = Instant::now();
    let mut wrote = false;
    let mut batch = TxBatch::default();
    let mut out = Vec::new();
    for _ in 0..500 {
        if !wrote && let Some(hs) = client.handshake_data() {
            assert_eq!(hs.cipher_suite, 0x1303);
            write(
                &mut client,
                0,
                &mut [Bytes::from_static(b"chacha-application")],
                0,
                false,
            );
            wrote = true;
        }
        client.pack_tx_batch_at(&mut batch, now, 16).unwrap();
        let ready = batch.ready_prefix(now);
        for seg in ready {
            let packet = BytesMut::from(&batch.slab[seg.bytes.clone()]);
            out.clear();
            match endpoint.handle(now, CLIENT, Some(SERVER.ip()), None, packet, &mut out) {
                Some(DatagramEvent::NewConnection(inc)) => {
                    server = Some(endpoint.accept(inc, now, &mut out, None).unwrap());
                }
                Some(DatagramEvent::ConnectionEvent(_, ev)) => {
                    server.as_mut().unwrap().1.handle_event(ev)
                }
                Some(DatagramEvent::Response(_)) => panic!("unexpected stateless response"),
                None => (),
            }
        }
        let n = ready.len();
        batch.commit_prefix(&mut client.receipts, n, true).notify();
        if let Some((id, conn)) = &mut server {
            if conn.poll_timeout().is_some_and(|t| t <= now) {
                conn.handle_timeout(now);
            }
            while let Some(e) = conn.poll_endpoint_events() {
                if let Some(e) = endpoint.handle_event(*id, e) {
                    conn.handle_event(e);
                }
            }
            loop {
                out.clear();
                let Some(tx) = conn.poll_transmit(now, 1, &mut out) else {
                    break;
                };
                let (result, events) = client.on_recv_batch(
                    now,
                    [(
                        &mut out[..tx.size],
                        quiche::RecvInfo {
                            from: SERVER,
                            to: CLIENT,
                        },
                    )],
                );
                events.notify();
                result.unwrap();
            }
            if let Some(id) = conn.streams().accept(Dir::Bi) {
                let mut recv = conn.recv_stream(id);
                let mut chunks = recv.read(true).unwrap();
                assert_eq!(
                    chunks.next(128).unwrap().unwrap().bytes,
                    b"chacha-application"[..]
                );
                let _ = chunks.finalize();
                assert!(wrote);
                return;
            }
        }
        now += Duration::from_millis(1);
        client.on_timeout_at(now).notify();
    }
    panic!("independent peer did not decrypt the application stream");
}
