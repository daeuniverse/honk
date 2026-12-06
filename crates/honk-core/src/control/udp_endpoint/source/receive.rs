use super::reply::{ReplyNotifications, SourceReplyPipeline};
use super::*;
use honk_netstack::{MemoryBudget, MemoryReservation};
use honk_outbound::proxy::MAX_NATIVE_DATAGRAMS;

pub(super) struct ReceiveSlots {
    slots: Vec<DatagramSlot>,
    // Drop wire storage before refunding either tier's grant.
    grants: [Option<MemoryReservation>; 2],
}
impl ReceiveSlots {
    pub(super) fn new() -> Self {
        Self {
            slots: vec![DatagramSlot::new(budget::RECEIVE_BYTES)],
            grants: [None, None],
        }
    }
    pub(super) fn buffers(&mut self) -> &mut [DatagramSlot] {
        &mut self.slots
    }
    pub(super) fn grow(
        &mut self,
        count: usize,
        backlog: impl FnOnce() -> bool,
        budget: Option<&Arc<MemoryBudget>>,
    ) {
        let old = self.slots.len();
        let (next, tier) = match old {
            1 => (4, 0),
            4 => (MAX_NATIVE_DATAGRAMS, 1),
            _ => return,
        };
        let Some(budget) = budget else {
            return;
        };
        // One DNS reply always fills a single slot. Prove backlog before retaining more memory.
        if count != old || !backlog() {
            return;
        }
        let Some(credit) =
            budget.reserve((next - old) * (budget::RECEIVE_BYTES + size_of::<DatagramSlot>()))
        else {
            return;
        };
        self.slots.reserve_exact(next - old);
        self.slots
            .resize_with(next, || DatagramSlot::new(budget::RECEIVE_BYTES));
        self.grants[tier] = Some(credit);
    }
}

pub(super) async fn deliver(
    pool: &UdpEndpointPool,
    pipe: &mut SourceReplyPipeline<'_>,
    mut slots: &mut [DatagramSlot],
) -> io::Result<()> {
    let owner = pipe.owner;
    let mut notices = ReplyNotifications::default();
    while let Some((slot, tail)) = slots.split_first_mut() {
        slots = tail;
        if !owner.is_ready() {
            break;
        }
        let Some((payload, peer)) = slot.take_packet()? else {
            notices.flush();
            pipe.flush_all().await;
            continue;
        };
        let target = pool.classify_source_reply(owner, peer);
        let mut run = [&[][..]; MAX_NATIVE_DATAGRAMS];
        run[0] = payload;
        let followers = if matches!(target, reply::SourceReplyTarget::Flow { .. }) {
            slots.iter().take(run.len()-1).take_while(|slot| matches!(&slot.packet, Ok(Some((range, next))) if *next == peer && slot.wire.get(range.clone()).is_some())).count()
        } else {
            0
        };
        let (same, tail) = slots.split_at_mut(followers);
        slots = tail;
        for (out, slot) in run[1..].iter_mut().zip(same) {
            *out = slot.take_packet()?.expect("checked same-peer reply").0;
        }
        let result =
            deliver_source_reply_batch(pool, pipe, peer, target, &run[..=followers], &mut notices)
                .await;
        match result {
            SourceReplyDisposition::Delivered if owner.is_ready() => {
                owner.report_available();
                pipe.last_reply = tokio::time::Instant::now();
            }
            SourceReplyDisposition::Observed if owner.is_ready() => {
                notices.flush();
                owner.note_reply();
                pipe.last_reply = tokio::time::Instant::now();
            }
            _ => notices.flush(),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use honk_outbound::proxy::{PacketTransport, ProxyRegistry};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn queued_quic_replies_grow_actual_receive_slots() {
        use crate::control::tests::support::{QuicUdpMode, QuicUdpPeer};
        for mode in [QuicUdpMode::Hysteria2, QuicUdpMode::TuicDatagram] {
            tokio::time::timeout(Duration::from_secs(5), async {
                let mut peer = QuicUdpPeer::start(mode, "127.0.0.1:0".parse().unwrap())
                    .await
                    .unwrap();
                let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let addr = target.local_addr().unwrap();
                let generation = Arc::new(
                    OutboundRuntimeRegistry::build(std::slice::from_ref(&peer.node)).unwrap(),
                );
                let registry = ProxyRegistry::default_resolver().unwrap();
                let dial = || {
                    registry.dial_udp_transport_runtime(
                        Arc::clone(&generation),
                        peer.node.id,
                        addr,
                        None,
                        Duration::from_secs(2),
                    )
                };
                let udp = dial().await.unwrap();
                let marker = dial().await.unwrap();
                udp.send_packet(b"data").await.unwrap();
                let data = peer.packets.recv().await.unwrap();
                marker.send_packet(b"marker").await.unwrap();
                let barrier = peer.packets.recv().await.unwrap();
                assert_eq!(data.connection, barrier.connection);
                assert_ne!(data.session, barrier.session);
                let mut slots = ReceiveSlots::new();
                let memory = MemoryBudget::new(4 << 20);
                peer.reply(&data, addr, &[0]).await.unwrap();
                turn(&*udp, &mut slots, &memory, &[0], addr, 1).await;
                for i in 1..=6 {
                    peer.reply(&data, addr, &[i]).await.unwrap();
                }
                // Receiving the later association's marker witnesses dispatch of the burst.
                peer.reply(&barrier, addr, b"m").await.unwrap();
                let mut proof = [0];
                assert_eq!(marker.recv_packet(&mut proof).await.unwrap(), (1, addr));
                assert_eq!(proof, *b"m");
                turn(&*udp, &mut slots, &memory, &[1], addr, 4).await;
                turn(&*udp, &mut slots, &memory, &[2, 3, 4, 5], addr, 16).await;
                turn(&*udp, &mut slots, &memory, &[6], addr, 16).await;
                assert!(!udp.receive_backlog());
                peer.close().await.unwrap();
                assert_eq!(
                    udp.recv_packets(slots.buffers()).await.unwrap_err().kind(),
                    io::ErrorKind::ConnectionAborted
                );
            })
            .await
            .expect("loopback QUIC batch and teardown");
        }
    }

    async fn turn(
        transport: &dyn PacketTransport,
        slots: &mut ReceiveSlots,
        memory: &Arc<MemoryBudget>,
        expected: &[u8],
        peer: SocketAddr,
        next_capacity: usize,
    ) {
        let count = transport.recv_packets(slots.buffers()).await.unwrap();
        assert_eq!(count, expected.len(), "ordered batch length");
        for (slot, byte) in slots.buffers()[..count].iter_mut().zip(expected) {
            assert_eq!(
                slot.take_packet().unwrap(),
                Some((std::slice::from_ref(byte), peer))
            );
        }
        slots.grow(count, || transport.receive_backlog(), Some(memory));
        assert_eq!(
            slots.buffers().len(),
            next_capacity,
            "backlog-driven slot capacity"
        );
    }

    #[tokio::test]
    async fn anytls_burst_grows_actual_receive_slots() {
        use honk_config::node::{AnyTlsConfig, Node, OutboundConfig, TlsOptions};
        use tokio_rustls::{TlsAcceptor, rustls};
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (burst, start_burst) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut wire = TlsAcceptor::from(Arc::new(tls))
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            let mut digest = [0; 32];
            wire.read_exact(&mut digest).await.unwrap();
            let padding = wire.read_u16().await.unwrap();
            wire.read_exact(&mut vec![0; usize::from(padding)])
                .await
                .unwrap();
            let sid = loop {
                let cmd = wire.read_u8().await.unwrap();
                let sid = wire.read_u32().await.unwrap();
                let len = wire.read_u16().await.unwrap();
                wire.read_exact(&mut vec![0; usize::from(len)])
                    .await
                    .unwrap();
                if cmd == 2 {
                    break sid;
                }
            };
            let mut start_burst = Some(start_burst);
            for range in [0..1u8, 1..7] {
                if range.start != 0 {
                    start_burst.take().unwrap().await.unwrap();
                }
                let mut psh = vec![2];
                psh.extend(sid.to_be_bytes());
                psh.extend(((range.len() * 10) as u16).to_be_bytes());
                for byte in range {
                    psh.extend([0, 192, 0, 2, 1, 0, 53, 0, 1, byte]);
                }
                wire.write_all(&psh).await.unwrap();
            }
            wire.shutdown().await.unwrap();
        });
        let mut node = Node {
            name: "anytls-burst".into(),
            host: addr.ip().to_string(),
            address: addr.to_string(),
            port: addr.port(),
            outbound: OutboundConfig::AnyTls(AnyTlsConfig {
                password: Some("burst".into()),
                tls: TlsOptions {
                    sni: Some("localhost".into()),
                    skip_cert_verify: true,
                    ..Default::default()
                },
                ..Default::default()
            }),
            ..Default::default()
        };
        node.id = node.derive_id();
        let peer = "192.0.2.1:53".parse().unwrap();
        let transport = ProxyRegistry::default_resolver()
            .unwrap()
            .dial_udp_transport(&node, peer, None, Duration::from_secs(3))
            .await
            .unwrap();
        let mut slots = ReceiveSlots::new();
        let memory = MemoryBudget::new(4 << 20);
        tokio::time::timeout(Duration::from_secs(3), async {
            turn(&*transport, &mut slots, &memory, &[0], peer, 1).await;
            burst.send(()).unwrap();
            turn(&*transport, &mut slots, &memory, &[1], peer, 4).await;
            turn(&*transport, &mut slots, &memory, &[2, 3, 4, 5], peer, 16).await;
            turn(&*transport, &mut slots, &memory, &[6], peer, 16).await;
        })
        .await
        .unwrap();
        server.await.unwrap();
        drop(slots);
        assert_eq!(memory.used(), 0);
    }
}
