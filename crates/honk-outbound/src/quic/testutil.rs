//! Loopback peers for outbound and DNS protocol tests.
mod early;
pub use super::engine::server::{
    H3Server, ServerConfig, ServerEndpoint, server_config, server_endpoint,
};
pub use early::{EarlyDataServer, EarlyFlight};
pub use quiche::h3::qpack::Decoder as QpackDecoder;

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
        let mut cancelled = transport.recv_packet(&mut first);
        let mut survivor = transport.recv_packet(&mut second);
        assert!(futures_util::poll!(&mut cancelled).is_pending());
        assert!(futures_util::poll!(&mut survivor).is_pending());
        drop(cancelled);
        let before = RX_LOCKS.get();
        reply.await;
        let (n, peer) = tokio::time::timeout(std::time::Duration::from_secs(5), survivor)
            .await
            .unwrap()
            .unwrap();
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

#[cfg(all(test, feature = "flow-observation"))]
pub(crate) use gate::*;
#[cfg(all(test, feature = "flow-observation"))]
mod gate {
    use super::super::{DirectUdp, QuicClientConfig, QuicConnection};
    use futures_util::task::AtomicWaker;
    use parking_lot::Mutex;
    use std::{
        net::SocketAddr,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
        },
        task::Poll,
    };
    use tokio::sync::Notify;
    #[derive(Debug, PartialEq)]
    pub(crate) enum Permit {
        Open,
        Armed,
        Held,
        One(bool),
    }
    pub(crate) struct SubmissionGate {
        pub permit: Mutex<Permit>,
        pub strict: AtomicUsize,
        pub pause_recv: AtomicBool,
        pub recv_waker: AtomicWaker,
        ready: Notify,
        blocked: Notify,
    }
    impl SubmissionGate {
        pub fn hold(&self) {
            *self.permit.lock() = Permit::Armed;
        }
        pub async fn held(&self) {
            while *self.permit.lock() != Permit::Held {
                self.blocked.notified().await;
            }
        }
        pub fn release(&self, one: Option<bool>) {
            *self.permit.lock() = one.map_or(Permit::Open, Permit::One);
            self.ready.notify_one();
        }
        pub async fn submitting(&self, relevant: impl Fn() -> bool) -> bool {
            loop {
                let wake = self.ready.notified();
                if !relevant() {
                    return true;
                }
                {
                    let mut p = self.permit.lock();
                    match *p {
                        Permit::Armed | Permit::Held => {
                            *p = Permit::Held;
                            self.blocked.notify_one();
                        }
                        Permit::Open => {
                            self.strict.fetch_add(1, Relaxed);
                            return true;
                        }
                        Permit::One(ok) => {
                            *p = Permit::Armed;
                            self.strict.fetch_add(1, Relaxed);
                            return ok;
                        }
                    }
                }
                wake.await;
            }
        }
        pub async fn receive(&self) {
            std::future::poll_fn(|cx| {
                self.recv_waker.register(cx.waker());
                if self.pause_recv.load(Relaxed) {
                    Poll::Pending
                } else {
                    Poll::Ready(())
                }
            })
            .await;
        }
    }
    pub async fn gated(
        server: &super::ServerEndpoint,
        config: Arc<QuicClientConfig>,
    ) -> (QuicConnection, QuicConnection, Arc<SubmissionGate>) {
        let gate = Arc::new(SubmissionGate {
            permit: Mutex::new(Permit::Armed),
            strict: Default::default(),
            pause_recv: Default::default(),
            recv_waker: Default::default(),
            ready: Default::default(),
            blocked: Default::default(),
        });
        let mut io =
            DirectUdp::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap(), None).unwrap();
        io.gate = Some(gate.clone());
        let remote: SocketAddr = server.local_addr().unwrap();
        let (client, peer) = tokio::join!(
            QuicConnection::connect_direct(io, remote, config, None, None),
            async { server.accept().await.unwrap().await.unwrap() }
        );
        (client.unwrap(), peer, gate)
    }
}
