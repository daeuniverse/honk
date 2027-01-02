//! Loopback peers for outbound and DNS protocol tests.
mod early;
pub use super::engine::server::{
    H3Server, ServerConfig, ServerEndpoint, server_config, server_endpoint,
};
pub use super::engine::test_support::DatagramQueue;
pub use early::{EarlyDataServer, EarlyFlight};
pub use quiche::h3::qpack::Decoder as QpackDecoder;

tokio::task_local! {
    pub static DRIVER_STARTS: tokio::sync::mpsc::UnboundedSender<super::QuicConnection>;
}

pub fn exporter_token(
    connection: &super::QuicConnection,
    label: &[u8],
    context: &[u8],
) -> anyhow::Result<[u8; 32]> {
    let mut token = [0; 32];
    connection.export_keying_material(&mut token, label, context)?;
    Ok(token)
}

#[cfg(test)]
pub(crate) use observation_helpers::*;
#[cfg(test)]
mod observation_helpers {
    use std::sync::Arc;
    pub(crate) struct ReceiveMutex<T>(tokio::sync::Mutex<T>);

    thread_local! { static RX_LOCKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

    impl<T> ReceiveMutex<T> {
        pub(crate) fn new(value: T) -> Self {
            Self(tokio::sync::Mutex::new(value))
        }

        pub(crate) async fn lock(&self) -> tokio::sync::MutexGuard<'_, T> {
            let guard = self.0.lock().await;
            RX_LOCKS.set(RX_LOCKS.get() + 1);
            guard
        }
    }

    pub(crate) async fn check_cancelled_receiver(
        transport: &dyn crate::proxy::PacketTransport,
        reply: impl Future<Output = ()>,
        expected: std::net::SocketAddr,
    ) {
        let (mut first, mut second) = ([0; 32], [0; 32]);
        let ((n, peer), before) = {
            let mut survivor = std::pin::pin!(transport.recv_packet(&mut second));
            {
                let mut cancelled = std::pin::pin!(transport.recv_packet(&mut first));
                assert!(futures_util::poll!(cancelled.as_mut()).is_pending());
                assert!(futures_util::poll!(survivor.as_mut()).is_pending());
            }
            let before = RX_LOCKS.get();
            reply.await;
            let (n, peer) = tokio::time::timeout(std::time::Duration::from_secs(5), survivor)
                .await
                .unwrap()
                .unwrap();
            ((n, peer), before)
        };
        assert_eq!((peer, &second[..n]), (expected, &b"reply"[..]));
        assert_eq!(
            RX_LOCKS.get() - before,
            1,
            "association acquisitions for delivered frame"
        );
    }

    pub(crate) fn check_compact_fragments<T>(
        wire: &[u8],
        decode: impl Fn(bytes::Bytes) -> T,
        payload: impl Fn(T) -> bytes::Bytes,
    ) {
        use crate::quic::defrag::Defragmenter;

        let mut storage = vec![0; 2_564_096];
        storage[8192..8192 + wire.len()].copy_from_slice(wire);
        let owner: Arc<[u8]> = storage.into();
        let witness = Arc::downgrade(&owner);
        let batch = bytes::Bytes::from_owner(owner);
        let (tx, mut rx) = tokio::sync::mpsc::channel(2);
        for _ in 0..2 {
            assert!(
                tx.try_send(decode(batch.slice(8192..8192 + wire.len())))
                    .is_ok()
            );
        }
        let mut defrag = Defragmenter::new(128);
        let peer = "192.0.2.1:53".parse().unwrap();
        let mut out = [0; 2];
        assert!(
            defrag
                .feed(
                    7,
                    0,
                    2,
                    Some(peer),
                    payload(rx.try_recv().unwrap()),
                    &mut out
                )
                .is_none()
        );
        drop(batch);
        assert!(
            witness.upgrade().is_none(),
            "queued or pending fragment retained the receive batch"
        );
        assert_eq!(
            defrag.feed(7, 1, 2, None, payload(rx.try_recv().unwrap()), &mut out),
            Some(Ok((2, peer)))
        );
        assert_eq!(&out, b"xx");
    }

    pub(crate) async fn check_paused_session<M>(
        transport: &dyn crate::proxy::PacketTransport,
        rx: &ReceiveMutex<(
            tokio::sync::mpsc::Receiver<M>,
            crate::quic::defrag::Defragmenter,
        )>,
        health: &crate::quic::QuicPathHealth,
    ) {
        health.enable_telemetry();
        let drops = || crate::quic::quic_stats_snapshot().session_rx_drops;
        let before = drops();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for id in 0..512u16 {
                transport.send_packet(&id.to_be_bytes()).await.unwrap();
                // Pace the wire, not the consumer: all replies remain in its session queue.
                if id % 32 == 31 {
                    while rx.lock().await.0.len() != usize::from(id) + 1 {
                        assert_eq!(drops(), before, "paused session dropped a reply");
                        tokio::task::yield_now().await;
                    }
                }
            }
            let mut seen = [false; 512];
            for _ in 0..512 {
                let mut data = [0; 2];
                assert_eq!(
                    transport.recv_packet(&mut data).await.unwrap(),
                    (2, transport.relay_addr())
                );
                assert!(
                    !std::mem::replace(&mut seen[usize::from(u16::from_be_bytes(data))], true),
                    "duplicate reply"
                );
            }
            assert_eq!(drops(), before);
        })
        .await
        .expect("512 distinct replies must reach the paused receiver");
    }
}
