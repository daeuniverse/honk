use super::{
    super::{
        config::TransportOptions, error::ConnectionError, handle::QuicConnection,
        probe::quic_handshake_probe,
    },
    peer::*,
};
use crate::{
    alive::{AliveDialerSet, HealthCheckError, ProbeCancellation},
    proxy::{PacketRejection, PacketTransport, QuicSendToken},
};
use bytes::Bytes;
use parking_lot::Mutex;
use std::{
    future::poll_fn,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    },
    time::Duration,
};
use tokio::{net::UdpSocket, sync::Notify};

#[derive(Debug, Default)]
struct WritePause {
    entered: Notify,
    resume: Notify,
    finished: Notify,
}

#[derive(Debug)]
struct Carrier {
    socket: UdpSocket,
    max_payload: u16,
    remote: SocketAddr,
    strict: AtomicBool,
    cancelled: AtomicUsize,
    confirmed: AtomicUsize,
    ordinary: AtomicUsize,
    successes: AtomicUsize,
    timeouts: AtomicUsize,
    failures: AtomicUsize,
    error: Mutex<Option<io::Error>>,
    recv_error: Mutex<Option<io::Error>>,
    pause_write: Mutex<Option<Arc<WritePause>>>,
    oversized: AtomicBool,
    hang: AtomicBool,
    full_cone: bool,
    foreign_source: bool,
    caller: Option<Option<tokio::task::Id>>,
}
struct InFlight<'a>(&'a Carrier, bool);
impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        if !self.1 && self.0.strict.load(SeqCst) {
            self.0.cancelled.fetch_add(1, SeqCst);
            assert!(
                std::thread::panicking(),
                "pending framed operation cancelled inside select"
            );
        }
    }
}
impl Carrier {
    async fn new(remote: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            socket: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            remote,
            max_payload: 65_507,
            strict: false.into(),
            cancelled: 0.into(),
            confirmed: 0.into(),
            ordinary: 0.into(),
            successes: 0.into(),
            timeouts: 0.into(),
            failures: 0.into(),
            error: Default::default(),
            recv_error: Default::default(),
            pause_write: Default::default(),
            oversized: false.into(),
            hang: false.into(),
            full_cone: false,
            foreign_source: false,
            caller: None,
        })
    }
    fn in_flight(&self) -> InFlight<'_> {
        if let Some(id) = self.caller {
            assert_eq!(tokio::task::try_id(), id, "carrier moved off probe caller");
        }
        InFlight(self, false)
    }
    async fn write(&self, data: &[u8]) -> io::Result<()> {
        let mut g = self.in_flight();
        tokio::task::yield_now().await;
        if self.hang.swap(false, SeqCst) {
            return std::future::pending().await;
        }
        let pause = self.pause_write.lock().take();
        if let Some(pause) = &pause {
            pause.entered.notify_one();
            pause.resume.notified().await;
        }
        let fault = self.error.lock().take();
        let result = if let Some(e) = fault {
            Err(e)
        } else {
            self.socket.send_to(data, self.remote).await.map(|_| ())
        };
        g.1 = true;
        if let Some(pause) = pause
            && result.is_ok()
        {
            pause.finished.notify_one();
        }
        result
    }
    async fn connect(self: &Arc<Self>) -> QuicConnection {
        bounded(QuicConnection::connect_packet_transport(
            self.clone(),
            self.remote,
            settings(
                "packet-io",
                TransportOptions {
                    keep_alive: Some(Duration::from_millis(3)),
                    ..Default::default()
                },
            ),
            true,
            None,
        ))
        .await
        .unwrap()
    }
}
#[tokio::test]
async fn packet_mtu_respects_the_framing_limit() {
    use super::super::io::{DriverIo, PacketTransportIo};
    let remote = "127.0.0.1:443".parse().unwrap();
    let mut carrier = Carrier::new(remote).await;
    Arc::get_mut(&mut carrier).unwrap().max_payload = 8190;
    use super::super::config::PacketMtu;
    let mtu = |send, recv| Some(PacketMtu { send, recv });
    let direct = DriverIo::packet(PacketTransportIo::new(carrier.clone(), remote, false).unwrap());
    assert_eq!(direct.packet_mtu(None), mtu(1252, 1252));
    let mut routed = PacketTransportIo::new(carrier, remote, true).unwrap();
    routed.outer_hop = Some(0);
    let driver = DriverIo::packet(routed);
    assert_eq!(driver.packet_mtu(None), mtu(1252, 8190));
    assert_eq!(driver.packet_mtu(Some(9000)), mtu(8190, 8190));
    assert_eq!(driver.packet_mtu(Some(1252)), mtu(1252, 1252));
    struct Framing;
    impl crate::quic::UdpFilter for Framing {
        fn overhead(&self) -> u16 {
            8
        }
        fn encode(&mut self, _: SocketAddr, _: &[u8], _: &mut Vec<u8>) -> io::Result<SocketAddr> {
            unreachable!()
        }
        fn decode(&mut self, _: SocketAddr, _: &mut [u8]) -> Option<(SocketAddr, usize)> {
            unreachable!()
        }
    }
    let filtered = driver.with_filter(Some(Box::new(Framing)));
    assert_eq!(filtered.packet_mtu(None), mtu(1244, 8182));
    assert_eq!(filtered.packet_mtu(Some(9000)), mtu(8182, 8182));
    assert_eq!(filtered.packet_mtu(Some(1208)), mtu(1200, 1200));
    assert_eq!(filtered.packet_mtu(Some(1207)), mtu(1199, 1199));
}

impl PacketTransport for Carrier {
    fn max_payload_size(&self) -> u16 {
        self.max_payload
    }
    fn relay_addr(&self) -> SocketAddr {
        self.remote
    }
    fn allows_full_cone_replies(&self) -> bool {
        self.full_cone
    }
    fn send_timeout(&self) -> Duration {
        if self.hang.load(SeqCst) {
            Duration::ZERO
        } else {
            Duration::from_secs(2)
        }
    }
    fn send_timeout_is_congestion(&self) -> bool {
        true
    }
    fn record_quic_send_started(&self) -> QuicSendToken {
        QuicSendToken::new(0, 0, 0)
    }
    fn record_quic_send_success(&self, _: QuicSendToken) {
        self.successes.fetch_add(1, SeqCst);
    }
    fn record_quic_send_timeout(&self, _: QuicSendToken) {
        self.timeouts.fetch_add(1, SeqCst);
    }
    fn record_quic_send_failure(&self, _: QuicSendToken) {
        self.failures.fetch_add(1, SeqCst);
    }
    fn start_send<'a>(
        &'a self,
        send: crate::proxy::PacketSend<'a>,
    ) -> crate::proxy::SendUdpFuture<'a> {
        if send.current.is_some() {
            return crate::proxy::SendUdpFuture::Rejected(crate::proxy::PacketRejection::Policy);
        }
        crate::proxy::SendUdpFuture::stateful(async move {
            let data = send.data;
            if send.confirmed {
                &self.confirmed
            } else {
                &self.ordinary
            }
            .fetch_add(1, SeqCst);
            self.write(data).await
        })
    }
    fn receive<'a>(
        &'a self,
        mut slots: crate::proxy::PacketSlots<'a>,
    ) -> crate::proxy::RecvUdpFuture<'a> {
        crate::proxy::RecvUdpFuture::new(async move {
            let buf = slots.first()?;
            let result: std::io::Result<(usize, std::net::SocketAddr)> = async {
                let mut g = self.in_flight();
                tokio::task::yield_now().await;
                let fault = self.recv_error.lock().take();
                let result = if let Some(e) = fault {
                    Err(e)
                } else if self.oversized.load(SeqCst) {
                    Ok((buf.len() + 1, self.remote))
                } else {
                    let mut wire = tokio::io::ReadBuf::new(buf);
                    std::future::poll_fn(|cx| self.socket.poll_recv_from(cx, &mut wire))
                        .await
                        .map(|mut peer| {
                            let n = wire.filled().len();
                            if self.foreign_source {
                                peer.set_port(0);
                            }
                            (n, peer)
                        })
                };
                g.1 = true;
                result
            }
            .await;
            Ok(slots.filled(result?))
        })
    }
}

#[tokio::test]
async fn pending_packet_operations_survive_timer_and_wake_turns() {
    bounded(async {
        let server = Server::new(echo()).await;
        let io = Carrier::new(server.addr).await;
        io.strict.store(true, SeqCst);
        let conn = io.connect().await;
        for i in 0..6 {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            let data = vec![i; 4096];
            send.write_all(&data).await.unwrap();
            drop(send);
            let churn = async {
                for _ in 0..8 {
                    conn.shared().timer_changed.notify_one();
                    conn.shared().tx_wake.notify_one();
                    tokio::task::yield_now().await;
                }
                tokio::time::sleep(Duration::from_millis(4)).await;
            };
            let (_, r) = tokio::join!(churn, recv.read_to_end(4096));
            assert_eq!(r.unwrap(), data);
        }
        let pause = Arc::new(WritePause::default());
        *io.pause_write.lock() = Some(pause.clone());
        conn.send_datagram(Bytes::from_static(b"last frame"))
            .await
            .unwrap();
        pause.entered.notified().await;
        io.strict.store(false, SeqCst);
        assert_eq!(io.cancelled.load(SeqCst), 0);
        assert_eq!(io.confirmed.load(SeqCst), 1);
        assert!(io.ordinary.load(SeqCst) > 6);
        conn.close(0, b"shutdown");
        pause.resume.notify_one();
        pause.finished.notified().await;
        assert!(conn.shutdown(Duration::from_secs(1)).await);
        server.expect_close(0, b"shutdown").await;
    })
    .await;
}

#[tokio::test]
async fn packet_owner_stop_drains_or_bounds_admitted_write() {
    for resume in [true, false] {
        let server = Server::new(echo()).await;
        let io = Carrier::new(server.addr).await;
        let addr = io.socket.local_addr().unwrap();
        let credits = Arc::new(tokio::sync::Semaphore::new(1));
        let carrier = crate::proxy::packet_transport_with_owner(
            io.clone(),
            credits.clone().try_acquire_owned().unwrap(),
        );
        let owner = Arc::new(crate::runtime::TaskOwner::default());
        let conn = QuicConnection::connect_packet_transport(
            carrier,
            server.addr,
            settings("stop", Default::default()),
            false,
            Some(&owner),
        )
        .await
        .unwrap();
        conn.send_datagram(Bytes::from_static(b"fence"))
            .await
            .unwrap();
        assert_eq!(bounded(conn.read_datagram()).await.unwrap(), &b"fence"[..]);
        assert!(!conn.shared().core.lock().gso_enabled);
        assert!(!conn.revalidate_pmtu_for_test());
        assert_eq!(conn.stats().sent_pmtud_probes, 0);
        let pause = Arc::new(WritePause::default());
        *io.pause_write.lock() = Some(pause.clone());
        conn.send_datagram(Bytes::from_static(b"in flight"))
            .await
            .unwrap();
        bounded(pause.entered.notified()).await;
        drop(io);
        owner.abort();
        let _ = bounded(conn.closed()).await;
        assert_eq!(
            credits.available_permits(),
            0,
            "owner aborted a write already handed to the carrier"
        );
        if resume {
            pause.resume.notify_one();
            bounded(pause.finished.notified()).await;
            server.expect_close(0, b"outbound runtime closed").await;
        }
        tokio::time::timeout(Duration::from_secs(3), owner.close())
            .await
            .unwrap();
        assert_eq!(credits.available_permits(), 1);
        std::net::UdpSocket::bind(addr).unwrap();
    }
}

#[tokio::test]
async fn packet_congestion_settles_only_its_deadline_token() {
    bounded(async {
        for timeout in [false, true] {
            let server = Server::new(echo()).await;
            let io = Carrier::new(server.addr).await;
            let conn = QuicConnection::connect_packet_transport(
                io.clone(),
                server.addr,
                settings("loss", Default::default()),
                true,
                None,
            )
            .await
            .unwrap();
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            // A peer echo fences handshake traffic before arming the next application submission.
            send.write_all(b"ready").await.unwrap();
            let mut fence = [0; 5];
            tokio::io::AsyncReadExt::read_exact(&mut recv, &mut fence)
                .await
                .unwrap();
            if timeout {
                io.hang.store(true, SeqCst);
            } else {
                *io.error.lock() = Some(io::ErrorKind::WouldBlock.into());
            }
            send.write_all(b"packet-local loss").await.unwrap();
            drop(send);
            assert_eq!(recv.read_to_end(32).await.unwrap(), b"packet-local loss");
            assert!(conn.close_reason().is_none());
            assert_eq!(io.timeouts.load(SeqCst), usize::from(timeout));
            assert_eq!(io.failures.load(SeqCst), usize::from(!timeout));
            assert!(conn.shutdown(Duration::from_secs(1)).await);
        }
    })
    .await;
}

#[tokio::test]
async fn fatal_carrier_errors_preserve_rejection_and_normalize_reset() {
    bounded(async {
        for refusal in [
            None,
            Some(crate::fault::LocalRefusal::Packet(PacketRejection::Policy)),
            Some(crate::fault::LocalRefusal::Capability),
        ] {
            let server = Server::new(echo()).await;
            let io = Carrier::new(server.addr).await;
            let conn = io.connect().await;
            *io.error.lock() = Some(match refusal {
                Some(crate::fault::LocalRefusal::Packet(r)) => r.into(),
                Some(cause) => io::Error::new(io::ErrorKind::Unsupported, cause),
                None => io::ErrorKind::ConnectionReset.into(),
            });
            conn.send_datagram(Bytes::from_static(b"fault"))
                .await
                .unwrap();
            let ConnectionError::CarrierLost(e) = conn.closed().await else {
                panic!("lost carrier cause")
            };
            if let Some(refusal) = refusal {
                assert_eq!(crate::fault::local_refusal(e.as_ref()), Some(refusal));
                assert!(
                    !e.get_ref()
                        .is_some_and(|inner| inner.is::<crate::SharedError>())
                );
            } else {
                assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted);
                assert!(e.get_ref().unwrap().is::<crate::SharedError>());
            }
        }
    })
    .await;
}

#[tokio::test]
async fn probe_measures_handshake_and_flushes_close_in_callers_task() {
    bounded(async {
        let server = Server::new(echo()).await;
        let mut io = Carrier::new(server.addr).await;
        Arc::get_mut(&mut io).unwrap().caller = Some(tokio::task::try_id());
        let weak = Arc::downgrade(&io);
        let measured = quic_handshake_probe(
            io,
            server.addr,
            settings("probe", Default::default()),
            Duration::from_secs(2),
            Default::default(),
        )
        .await
        .unwrap();
        assert!(measured.latency > Duration::ZERO);
        assert!(weak.upgrade().is_none());
        server.expect_close(0, b"probe").await;
    })
    .await;
}

#[tokio::test]
async fn probe_and_packet_carrier_skip_dynamic_ech_discovery() {
    if crate::bootstrap::run_global_test_in_child(
        "quic::engine::tests::packet::probe_and_packet_carrier_skip_dynamic_ech_discovery",
    ) {
        return;
    }
    let mut node =
        honk_config::node::Node::from_share_link("hy2://p@node.test:443?ech=1&sni=127.0.0.1")
            .unwrap();
    node.tls_mut().unwrap().skip_cert_verify = true;
    let config = crate::quic::client_config(&node, &[b"h3"], Default::default())
        .await
        .unwrap();
    let server = Server::new(echo()).await;
    quic_handshake_probe(
        Carrier::new(server.addr).await,
        server.addr,
        config.clone(),
        Duration::from_secs(2),
        Default::default(),
    )
    .await
    .unwrap();
    let server = Server::new(echo()).await;
    let connection = QuicConnection::start_packet(
        Carrier::new(server.addr).await,
        server.addr,
        None,
        config,
        None,
        0,
    )
    .unwrap()
    .handshake(Duration::from_secs(2))
    .await
    .unwrap();
    connection.close(0, b"done");
    let ip_config = crate::quic::client_config(&node, &[b"h3"], Default::default())
        .await
        .unwrap();
    crate::test_support::forbid_ech_lookup("unexpected DNS during packet handshake");
    let err = QuicConnection::start_packet(
        Carrier::new(server.addr).await,
        server.addr,
        None,
        ip_config.clone(),
        None,
        0,
    )
    .unwrap_err();
    assert!(crate::proxy::tunnel_unsupported(&err));
    let direct = ip_config.discover_ech().await.err().unwrap();
    assert_eq!(direct.to_string(), "ECH requires a DNS name");
    assert_eq!(
        crate::fault::local_refusal(&direct),
        Some(crate::fault::LocalRefusal::Capability)
    );
    node.tls_mut().unwrap().ech_query_server_name = Some("owner.test".into());
    let explicit = crate::quic::client_config(&node, &[b"h3"], Default::default())
        .await
        .unwrap();
    crate::bootstrap::set_ech_resolver(None);
    let carrier = Carrier::new(server.addr).await;
    let error = quic_handshake_probe(
        carrier.clone(),
        server.addr,
        explicit.clone(),
        Duration::from_secs(1),
        Default::default(),
    )
    .await
    .unwrap_err();
    assert!(crate::proxy::tunnel_unsupported(&error));
    assert_eq!(carrier.ordinary.load(SeqCst), 0);
    let err = QuicConnection::start_packet(
        Carrier::new(server.addr).await,
        server.addr,
        None,
        explicit,
        None,
        0,
    )
    .unwrap_err();
    assert!(crate::proxy::tunnel_unsupported(&err));
}

#[tokio::test]
async fn probe_timeout_and_mid_handshake_cancellation_release_carrier() {
    bounded(async {
        for stop in [false, true] {
            let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let remote = silent.local_addr().unwrap();
            let io = Carrier::new(remote).await;
            let weak = Arc::downgrade(&io);
            let alive = AliveDialerSet::new();
            let permit = alive.acquire_health_probe().unwrap();
            let probe = async {
                let r = quic_handshake_probe(
                    io,
                    remote,
                    settings("probe-wait", Default::default()),
                    if stop {
                        Duration::from_secs(5)
                    } else {
                        Duration::from_millis(60)
                    },
                    permit.cancellation(),
                )
                .await;
                drop(permit);
                r
            };
            let (result, ()) = tokio::join!(probe, async {
                let mut wire = [0; 1500];
                assert!(silent.recv_from(&mut wire).await.unwrap().0 >= 1200);
                if stop {
                    alive.shutdown_health_checks().await.unwrap();
                }
            });
            let e = result.unwrap_err();
            if stop {
                assert_eq!(
                    e.downcast_ref::<HealthCheckError>(),
                    Some(&HealthCheckError::Stopped)
                );
            } else {
                assert!(e.to_string().contains("QUIC handshake timeout"));
            }
            assert!(weak.upgrade().is_none());
        }
    })
    .await;
}

#[tokio::test]
async fn probe_rejects_wrong_relay_oversize_and_typed_transport_refusal() {
    bounded(async {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = silent.local_addr().unwrap();
    for k in 0..3 {
        let io = Carrier::new(remote).await;
        if k == 1 { io.oversized.store(true, SeqCst); }
        if k == 2 { *io.recv_error.lock() = Some(PacketRejection::Capacity.into()); }
        let target = if k == 0 { SocketAddr::new(remote.ip(),0) } else {remote};
        let e = quic_handshake_probe(io, target, settings("fault-probe", Default::default()), Duration::from_secs(1), ProbeCancellation::default()).await.unwrap_err();
        match k {
            0 => assert_eq!(e.downcast_ref::<io::Error>().unwrap().kind(), io::ErrorKind::InvalidInput),
            1 => assert!(matches!(e.downcast_ref::<ConnectionError>(), Some(ConnectionError::CarrierLost(e)) if e.kind() == io::ErrorKind::InvalidData)),
            _ => assert_eq!(e.downcast_ref::<PacketRejection>(), Some(&PacketRejection::Capacity)),
        }
    }
}).await;
}

#[tokio::test]
async fn oversized_complete_datagram_does_not_retire_full_cone_carrier() {
    bounded(async {
        let server = Server::new(echo()).await;
        let mut io = Carrier::new(server.addr).await;
        let carrier = Arc::get_mut(&mut io).unwrap();
        carrier.full_cone = true;
        carrier.foreign_source = true;
        let source = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        source
            .send_to(&[0x5a; 1500], carrier.socket.local_addr().unwrap())
            .await
            .unwrap();
        let conn = io.connect().await;
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let mut chunks = [Bytes::from_static(b"framed")];
        assert_eq!(
            poll_fn(|cx| send.poll_chunks(cx, &mut chunks))
                .await
                .unwrap(),
            6
        );
        send.finish().unwrap();
        assert_eq!(recv.read_to_end(6).await.unwrap(), b"framed");
        assert!(conn.shutdown(Duration::from_secs(1)).await);
        server.expect_close(0, b"shutdown").await;
    })
    .await;
}

#[tokio::test]
async fn only_full_cone_carriers_can_project_foreign_reply_sources() {
    bounded(async {
        for enabled in [false, true] {
            let server = Server::new(echo()).await;
            let mut io = Carrier::new(server.addr).await;
            let c = Arc::get_mut(&mut io).unwrap();
            c.full_cone = enabled;
            c.foreign_source = true;
            let deadline = if enabled {
                Duration::from_secs(2)
            } else {
                Duration::from_millis(80)
            };
            let result = quic_handshake_probe(
                io,
                server.addr,
                settings("foreign-reply", Default::default()),
                deadline,
                Default::default(),
            )
            .await;
            if enabled {
                result.unwrap();
                server.expect_close(0, b"probe").await;
            } else {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("QUIC handshake timeout")
                );
            }
        }
    })
    .await;
}
