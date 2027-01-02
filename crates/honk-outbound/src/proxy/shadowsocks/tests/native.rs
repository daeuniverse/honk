use super::peer::{METHODS_2022, Peer2022};
use super::*;
use crate::proxy::{
    AtomicDatagrams, BatchSendError, DatagramSlot, PacketRejection, ProxyRegistry,
    io_packet_rejection,
};
use std::cell::RefCell;
use std::future::poll_fn;
use std::sync::Weak;
use tokio::net::UdpSocket;

thread_local! {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(in crate::proxy::shadowsocks) static REFUSE_GSO: Cell<Option<usize>> = const { Cell::new(None) };
    // A test may inspect the exact socket/session returned through the erased registry interface.
    static PREPARED: RefCell<Option<Weak<SsUdpTransport>>> = const { RefCell::new(None) };
}

pub(in crate::proxy::shadowsocks) fn observe_preparation(transport: &Arc<SsUdpTransport>) {
    PREPARED.with_borrow_mut(|slot| {
        if let Some(slot) = slot {
            *slot = Arc::downgrade(transport);
        }
    });
}

struct Wire {
    remote: UdpSocket,
    transport: Arc<dyn MultiTargetTransport>,
    exact: Arc<SsUdpTransport>,
    target: SocketAddr,
}

impl Wire {
    async fn new(method: &str, password: &str, outer: &str, port: u16) -> Self {
        let remote = UdpSocket::bind(outer).await.unwrap();
        let server = remote.local_addr().unwrap();
        let mut node = legacy_node(server, method);
        node.host = server.ip().to_string();
        node.address = server.to_string();
        let honk_config::node::OutboundConfig::Shadowsocks(opts) = &mut node.outbound else {
            unreachable!()
        };
        opts.password = Some(password.into());
        node.id = node.derive_id();
        let runtime = crate::runtime::NodeRuntime::try_ephemeral(&node).unwrap();
        let target = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 7).into(), port);
        PREPARED.set(Some(Weak::new()));
        let transport = ProxyRegistry::default_resolver()
            .unwrap()
            .prepare_shared_source(
                runtime,
                target,
                Some("Exact.test"),
                STEP,
                false,
                crate::proxy::SharedSourceContext {
                    domain_id: 0,
                    client: "127.0.0.1:4567".parse().unwrap(),
                    reply_destination: None,
                    packet_source: None,
                },
            )
            .await
            .unwrap()
            .commit()
            .await
            .unwrap();
        let exact = PREPARED
            .take()
            .unwrap()
            .upgrade()
            .expect("registry must return the prepared association");
        Self {
            remote,
            transport,
            exact,
            target,
        }
    }

    fn native(&self) -> &dyn AtomicDatagrams {
        self.transport
            .atomic_datagrams()
            .expect("SS native datagrams")
    }
    fn session(&self) -> &Ss2022UdpSession {
        let SsUdpCrypto::V2022(s) = &self.exact.crypto else {
            panic!("expected SS2022 session")
        };
        s
    }
    async fn send(&self, data: &[&[u8]]) -> io::Result<usize> {
        tokio::time::timeout(
            STEP,
            poll_fn(|cx| self.native().poll_send_batch(cx, self.target, None, data)),
        )
        .await
        .unwrap()
        .map_err(|e| match e {
            BatchSendError::Io(e) => e,
            BatchSendError::Fragmented => panic!("Shadowsocks cannot request QUIC fragmentation"),
        })
    }
    async fn frame(&self) -> (Vec<u8>, SocketAddr) {
        let mut b = vec![0; 65536];
        let (n, addr) = tokio::time::timeout(STEP, self.remote.recv_from(&mut b))
            .await
            .unwrap()
            .unwrap();
        b.truncate(n);
        (b, addr)
    }
    async fn start(&self, peer: &Peer2022) -> (u64, SocketAddr) {
        assert_eq!(self.send(&[b"start"]).await.unwrap(), 1);
        let (p, addr) = self.frame().await;
        (peer.open(&p).session_id, addr)
    }
    async fn receive(&self, slots: &mut [DatagramSlot]) -> usize {
        tokio::time::timeout(STEP, self.transport.recv_packets(slots))
            .await
            .unwrap()
            .unwrap()
    }
}

fn identities() -> (Vec<Vec<u8>>, String) {
    use base64::Engine;
    let ids = vec![(16..32).collect::<Vec<u8>>(), (32..48).collect()];
    let mut keys: Vec<_> = ids
        .iter()
        .map(|k| base64::engine::general_purpose::STANDARD.encode(k))
        .collect();
    keys.push(METHODS_2022[0].1.into());
    (ids, keys.join(":"))
}

#[tokio::test]
async fn warm_codec_allocations() {
    if crate::bootstrap::run_global_test_in_child(
        "proxy::shadowsocks::tests::native::warm_codec_allocations",
    ) {
        return;
    }
    let (ids, multi) = identities();
    for (method, key, chain) in [
        ("aes-128-gcm", PASSWORD, &[][..]),
        ("chacha20-ietf-poly1305", PASSWORD, &[]),
        (METHODS_2022[0].0, METHODS_2022[0].1, &[]),
        (METHODS_2022[2].0, METHODS_2022[2].1, &[]),
        (METHODS_2022[0].0, multi.as_str(), &ids),
    ] {
        let w = Wire::new(method, key, "127.0.0.1:0", 53).await;
        let peer = is_2022_method(method).then(|| Peer2022::new(method));
        let legacy = peer.is_none().then(|| LegacyPeer::new(method, key));
        let mut slot = [DatagramSlot::new(65536)];
        for (i, data) in [[0u8; 2048].as_slice(), b"query", b"warm"]
            .into_iter()
            .enumerate()
        {
            let sent = poll_fn(|cx| {
                let r = stats_alloc::Region::new(crate::test_support::ALLOCATOR);
                let result = w
                    .native()
                    .poll_send_batch(cx, w.target, Some("Exact.test"), &[data]);
                let delta = r.change();
                if i > 0 {
                    assert_eq!(
                        (delta.allocations, delta.reallocations),
                        (0, 0),
                        "warm SS TX allocated: {method}"
                    );
                }
                result
            })
            .await
            .unwrap();
            assert_eq!(sent, 1);
            let (frame, from) = w.frame().await;
            let outgoing = [wire_domain("Exact.test", 53).as_slice(), data].concat();
            let reply = if let Some(peer) = &peer {
                let p = peer.open_with_identities(&frame, chain);
                assert_eq!(p.rest, outgoing);
                if i != 0 {
                    assert!((1..=900 - data.len()).contains(&p.padding));
                }
                peer.seal_raw(
                    1,
                    aead2022::unix_timestamp(),
                    p.session_id,
                    17,
                    i as u64,
                    &[1, 2],
                    &[wire_domain("EXACT.test", 53).as_slice(), data].concat(),
                )
            } else {
                // stats_alloc counts Rust only; the safe legacy API still constructs one C ctx per salt per direction.
                let peer = legacy.as_ref().unwrap();
                assert_eq!(peer.open(&frame), outgoing);
                peer.seal(&[wire_domain("EXACT.test", 53).as_slice(), data].concat())
            };
            w.remote.send_to(&reply, from).await.unwrap();
            let n = {
                let mut receive = std::pin::pin!(w.transport.recv_packets(&mut slot));
                poll_fn(|cx| {
                    let r = stats_alloc::Region::new(crate::test_support::ALLOCATOR);
                    let result = receive.as_mut().poll(cx);
                    let delta = r.change();
                    if i > 0 {
                        assert_eq!(
                            (delta.allocations, delta.reallocations),
                            (0, 0),
                            "warm SS RX allocated: {method}"
                        );
                    }
                    result
                })
                .await
                .unwrap()
            };
            assert_eq!(n, 1);
            assert_eq!(slot[0].take_packet().unwrap(), Some((data, w.target)));
        }
    }
}

#[tokio::test]
async fn authenticated_address_then_replay_commit() {
    for (method, key) in [METHODS_2022[0], METHODS_2022[2]] {
        let w = Wire::new(method, key, "127.0.0.1:0", 99).await;
        let peer = Peer2022::new(method);
        let (client, from) = w.start(&peer).await;
        let addr = wire_addr(w.target);
        let good = |pid| peer.seal(client, 1, pid, &addr, b"ok");
        let mut corrupt = good(1);
        *corrupt.last_mut().unwrap() ^= 1;
        let mut slots = [DatagramSlot::new(2048)];
        for (frame, wanted) in [
            (good(0), true),
            (corrupt, false),
            (good(1), true),
            (peer.seal(client, 1, 2, &[3, 0, 0, 99], b"x"), false),
            (good(2), true),
            (
                peer.seal(client, 1, 3, &wire_domain("unmapped.test", 99), b"x"),
                false,
            ),
            (good(3), false),
            (good(4), true),
        ] {
            w.remote.send_to(&frame, from).await.unwrap();
            assert_eq!(w.receive(&mut slots).await, 1);
            assert_eq!(
                slots[0].take_packet().unwrap(),
                wanted.then_some((b"ok".as_slice(), w.target)),
                "authenticated replay commit boundary"
            );
        }
        // Exact seconds without scheduler races, on the very same live receiver's replay state.
        let t = aead2022::unix_timestamp() + 120;
        let check = |sid, pid, ts, now| {
            let mut p = peer.seal_raw(
                1,
                ts,
                client,
                sid,
                pid,
                &[0; 901],
                &[addr.as_slice(), b"ok"].concat(),
            );
            w.session()
                .open_packet_at(&mut p, now)
                .is_ok_and(|d| d.payload == b"ok")
        };
        assert!(check(1, 5, t - 30, t));
        assert!(check(1, 6, t + 30, t));
        assert!(!check(1, 7, t - 31, t));
        assert!(!check(1, 7, t + 31, t));
        assert!(check(1, 7, t, t));
        assert!(check(2, 0, t, t));
        assert!(check(1, 8, t + 10, t + 10));
        assert!(!check(1, 8, t + 10, t + 10));
        assert!(!check(3, 0, t + 69, t + 69));
        assert!(check(3, 0, t + 70, t + 70));
        assert!(!check(2, 0, t + 70, t + 70));
    }
}

#[tokio::test]
async fn multi_eih_matches_peer() {
    let (ids, key) = identities();
    let method = METHODS_2022[0].0;
    let w = Wire::new(method, &key, "127.0.0.1:0", 443).await;
    let peer = Peer2022::new(method);
    assert_eq!(w.send(&[b"two EIH"]).await.unwrap(), 1);
    let (wire, from) = w.frame().await;
    let packet = peer.open_with_identities(&wire, &ids);
    assert_eq!(
        packet.rest,
        [wire_addr(w.target).as_slice(), b"two EIH"].concat()
    );
    w.remote
        .send_to(
            &peer.seal(packet.session_id, 5, 0, &wire_addr(w.target), b"last key"),
            from,
        )
        .await
        .unwrap();
    let mut s = [DatagramSlot::new(256)];
    assert_eq!(w.receive(&mut s).await, 1);
    assert_eq!(
        s[0].take_packet().unwrap(),
        Some((b"last key".as_slice(), w.target))
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn id_exhaustion_never_reuses_zero() {
    for (method, key) in [METHODS_2022[0], METHODS_2022[2]] {
        let w = Wire::new(method, key, "127.0.0.1:0", 443).await;
        let peer = Peer2022::new(method);
        w.session().set_next_test_id(u64::MAX - 2);
        assert_eq!(
            w.send(&[b"a", b"b", b"c"]).await.unwrap(),
            2,
            "only the two unspent IDs may reach wire"
        );
        for (id, data) in [(u64::MAX - 2, b'a'), (u64::MAX - 1, b'b')] {
            let p = peer.open(&w.frame().await.0);
            assert_eq!((p.packet_id, p.rest[7]), (id, data));
        }
        let admitted = AtomicBool::new(false);
        for _ in 0..2 {
            let error = w
                .native()
                .send_one(w.target, None, b"exhausted", Some(&admitted), None)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("packet ID exhausted"));
        }
        assert!(!admitted.load(Ordering::Acquire));
        assert_eq!(
            w.remote.try_recv(&mut [0; 64]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[tokio::test]
async fn two_directions_make_progress() {
    let (method, key) = METHODS_2022[0];
    let w = Wire::new(method, key, "127.0.0.1:0", 443).await;
    let peer = Peer2022::new(method);
    let (locked, ready) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    let exact = Arc::clone(&w.exact);
    let rx = std::thread::spawn(move || {
        let SsUdpCrypto::V2022(session) = &exact.crypto else {
            unreachable!()
        };
        session.pause_test_rx(|| {
            locked.send(()).unwrap();
            wait.recv_timeout(STEP).expect("TX waited on paused RX");
        });
    });
    ready.await.unwrap();
    let (client, from) = w.start(&peer).await;
    release.send(()).unwrap();
    rx.join().unwrap();
    w.remote
        .send_to(
            &peer.seal(client, 3, 0, &wire_addr(w.target), b"resumed"),
            from,
        )
        .await
        .unwrap();
    let mut slots = [DatagramSlot::new(256)];
    assert_eq!(w.receive(&mut slots).await, 1);
    assert_eq!(
        slots[0].take_packet().unwrap(),
        Some((b"resumed".as_slice(), w.target))
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn tx_partial_prefix_fresh_ids() {
    use std::os::fd::AsRawFd;
    let (method, key) = METHODS_2022[0];
    let w = Wire::new(method, key, "[::1]:0", 443).await;
    let peer = Peer2022::new(method);
    // Only this connected socket sees the smaller MTU: the oversized item fits in our arena but not on wire.
    for (opt, value) in [(libc::IPV6_MTU, 1280i32), (libc::IPV6_DONTFRAG, 1)] {
        // SAFETY: this live IPv6 datagram FD takes a borrowed int for both options.
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    w.exact.socket.as_raw_fd(),
                    libc::IPPROTO_IPV6,
                    opt,
                    (&value as *const i32).cast(),
                    size_of_val(&value) as _,
                )
            },
            0,
            "{}",
            io::Error::last_os_error()
        );
    }
    let big = [0u8; 2000];
    let batch: [&[u8]; 4] = [b"first", b"", &big, b"last"];
    let n = w.send(&batch).await.unwrap();
    assert_eq!(n, 2, "native SS TX committed the wrong prefix");
    let error = w.send(&batch[n..]).await.unwrap_err();
    assert_eq!(
        io_packet_rejection(&error),
        Some(PacketRejection::InvalidSize)
    );
    assert_eq!(w.send(&batch[n + 1..]).await.unwrap(), 1);
    let mut ids = Vec::new();
    for data in [batch[0], batch[1], batch[3]] {
        let p = peer.open(&w.frame().await.0);
        ids.push(p.packet_id);
        assert_eq!(&p.rest[7..], data);
    }
    assert_eq!(&ids[..2], &[0, 1]);
    assert!(
        ids[2] >= 6,
        "unsubmitted ciphertext IDs must stay spent: {ids:?}"
    );
    assert_eq!(
        w.remote.try_recv(&mut [0; 128]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let error = w.send(&[&[0u8; 65536]]).await.unwrap_err();
    assert_eq!(
        io_packet_rejection(&error),
        Some(PacketRejection::InvalidSize)
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn rx_mixed_batch_keeps_tail() {
    let (method, key) = METHODS_2022[0];
    let w = Wire::new(method, key, "127.0.0.1:0", 443).await;
    let peer = Peer2022::new(method);
    let (client, from) = w.start(&peer).await;
    let addr = wire_addr(w.target);
    let first = peer.seal(client, 1, 0, &addr, b"one");
    let mut bad = peer.seal(client, 1, 1, &addr, b"bad");
    *bad.last_mut().unwrap() ^= 1;
    for frame in [
        first.clone(),
        bad,
        first,
        peer.seal(client, 1, 1, &[7], b"bad type"),
        peer.seal(client, 1, 1, &addr, b"two"),
        vec![0; 512],
    ] {
        w.remote.send_to(&frame, from).await.unwrap();
    }
    let mut slots: Vec<_> = (0..8).map(|_| DatagramSlot::new(128)).collect();
    assert_eq!(
        w.receive(&mut slots).await,
        6,
        "native SS RX did not consume the ready wire prefix"
    );
    for (slot, data) in slots.iter_mut().zip([
        Some(b"one".as_slice()),
        None,
        None,
        None,
        Some(b"two".as_slice()),
        None,
    ]) {
        assert_eq!(slot.take_packet().unwrap(), data.map(|p| (p, w.target)));
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn gso_refusal_is_sticky_only_for_this_transport() {
    let (method, key) = METHODS_2022[0];
    REFUSE_GSO.set(Some(0));
    for attempts in 1..=2 {
        let w = Wire::new(method, key, "127.0.0.1:0", 443).await;
        let peer = Peer2022::new(method);
        for first in [0u8, 2, 4] {
            assert_eq!(w.send(&[&[first], &[first + 1]]).await.unwrap(), 2);
            for id in [first, first + 1] {
                let packet = peer.open(&w.frame().await.0);
                assert_eq!(packet.packet_id, u64::from(id));
                assert_eq!(packet.rest[7..], [id]);
            }
        }
        assert_eq!(REFUSE_GSO.get(), Some(attempts));
    }
    REFUSE_GSO.set(None);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn segmented_batch_preserves_ids_replay_and_unread_tail() {
    use honk_io::udp::BackendKind;
    for (method, key) in METHODS_2022 {
        let w = Wire::new(method, key, "127.0.0.1:0", 443).await;
        let peer = Peer2022::new(method);
        assert_eq!(w.send(&[b"a", b"b", b"c"]).await.unwrap(), 3);
        let (first, from) = w.frame().await;
        let client = peer.open(&first).session_id;
        for (id, frame) in [first, w.frame().await.0, w.frame().await.0]
            .iter()
            .enumerate()
        {
            let p = peer.open(frame);
            assert_eq!(
                (p.session_id, p.packet_id, p.rest[7]),
                (client, id as u64, b'a' + id as u8)
            );
        }
        assert!(!w.exact.gro.active());
        let gro = w.exact.gro.enable(&w.exact.socket);
        let addr = wire_addr(w.target);
        let seal = |id| peer.seal(client, 1, id, &addr, &[id as u8]);
        let mut corrupt = seal(1);
        *corrupt.last_mut().unwrap() ^= 1;
        let frames = [
            seal(0),
            seal(0),
            corrupt,
            seal(1),
            seal(2),
            seal(3),
            seal(4),
        ];
        let mut gso = true;
        let sent = BackendKind::Epoll
            .send_segmented(
                &w.remote,
                &from.into(),
                &frames.concat(),
                frames[0].len() as u16,
                &mut gso,
            )
            .unwrap();
        assert_eq!(sent, frames.len());
        let mut slots = [DatagramSlot::new(256), DatagramSlot::new(256)];
        for (turn, want) in [[Some(0), None], [None, Some(1)], [Some(2), Some(3)]]
            .into_iter()
            .enumerate()
        {
            assert_eq!(w.receive(&mut slots).await, 2);
            for (slot, value) in slots.iter_mut().zip(want) {
                assert_eq!(
                    slot.take_packet().unwrap(),
                    value.as_ref().map(|b| (std::slice::from_ref(b), w.target))
                );
            }
            assert!(w.transport.receive_backlog(), "turn {turn}");
            if gro && gso {
                assert!(w.exact.gro.pending(), "tail must be in transport custody");
                assert!(w.transport.continue_receive_burst());
                assert!(
                    w.transport.continue_receive_burst(),
                    "GRO tail survives the full hint"
                );
            }
        }
        let mut last = [0];
        assert_eq!(
            tokio::time::timeout(STEP, w.transport.recv_packet(&mut last))
                .await
                .unwrap()
                .unwrap(),
            (1, w.target)
        );
        assert_eq!(last, [4]);
        assert!(!w.transport.receive_backlog());
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn full_receive_hint_is_one_shot_and_only_bulk_tunes_the_socket() {
    use crate::util::receive_limits::{read, rmem_max};
    use honk_io::udp::MAX_RECEIVE;
    let (method, key) = METHODS_2022[0];
    let w = Wire::new(method, key, "127.0.0.1:0", 443).await;
    let (_, from) = w.start(&Peer2022::new(method)).await;
    let credit =
        Arc::new(honk_quota::reserve_with_cap(&honk_quota::MemoryBudget::new(1), None, 1).unwrap());
    let sock = socket2::SockRef::from(&w.exact.socket);
    sock.set_recv_buffer_size(16384).unwrap();
    let initial = sock.recv_buffer_size().unwrap();
    for n in [1, MAX_RECEIVE / 2] {
        w.transport.receive_batch_width(n, &credit);
        assert_eq!(sock.recv_buffer_size().unwrap(), initial);
    }
    let width = w.transport.receive_batch_width(MAX_RECEIVE, &credit);
    let bulk = sock.recv_buffer_size().unwrap();
    assert!(bulk >= initial);
    if rmem_max(read).is_some_and(|n| n > initial as u64) {
        assert!(bulk > initial);
    }
    sock.set_recv_buffer_size(16384).unwrap();
    w.transport.receive_batch_width(MAX_RECEIVE, &credit);
    assert_eq!(sock.recv_buffer_size().unwrap(), initial);
    let mut slots: Vec<_> = (0..width).map(|_| DatagramSlot::new(256)).collect();
    let records = if w.exact.gro.active() {
        MAX_RECEIVE / 2 - 1
    } else {
        width
    };
    for consume in [true, false] {
        for _ in 0..records {
            w.remote.send_to(b"bad", from).await.unwrap();
        }
        assert_eq!(w.receive(&mut slots).await, records);
        assert!(!w.transport.receive_backlog());
        if consume {
            assert!(w.transport.continue_receive_burst());
        } else {
            assert!(
                futures_util::poll!(std::pin::pin!(w.transport.recv_packets(&mut slots)))
                    .is_pending()
            );
        }
        assert!(!w.transport.continue_receive_burst());
    }
    w.remote.send_to(b"bad", from).await.unwrap();
    assert_eq!(w.receive(&mut slots).await, 1);
    assert!(!w.transport.continue_receive_burst());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn ss_continue_burst_no_peek() {
    let (method, key) = METHODS_2022[0];
    let w = Wire::new(method, key, "127.0.0.1:0", 443).await;
    let (_, from) = w.start(&Peer2022::new(method)).await;
    let mut slots = [(); 2].map(|_| DatagramSlot::new(256));
    w.remote.send_to(b"bad", from).await.unwrap();
    assert_eq!(w.receive(&mut slots).await, 1);
    assert!(!w.exact.gro.pending());
    w.remote.send_to(b"late", from).await.unwrap();
    let late = w.transport.continue_receive_burst();
    assert_eq!(w.receive(&mut slots).await, 1);
    assert!(!w.transport.continue_receive_burst());
    assert!(!late, "late packet changed a short SS batch");
    assert!(
        w.exact
            .socket
            .try_io(tokio::io::Interest::READABLE, || Ok(()))
            .is_ok()
    );
    for _ in 0..2 {
        w.remote.send_to(b"bad", from).await.unwrap();
    }
    assert_eq!(w.receive(&mut slots).await, 2);
    assert!(w.transport.continue_receive_burst());
    assert!(!w.transport.continue_receive_burst());
}
