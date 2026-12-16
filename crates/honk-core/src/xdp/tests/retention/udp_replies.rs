use super::*;
use std::task::Waker;

fn folded_words(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|p| u32::from(u16::from_be_bytes([p[0], *p.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 65535 {
        sum = (sum & 65535) + (sum >> 16);
    }
    sum as u16
}

fn udp_zero_payload(src: SocketAddr, dst: SocketAddr) -> [u8; 2] {
    let mut words = Vec::new();
    match (src.ip(), dst.ip()) {
        (std::net::IpAddr::V4(s), std::net::IpAddr::V4(d)) => {
            words.extend(s.octets());
            words.extend(d.octets());
        }
        (std::net::IpAddr::V6(s), std::net::IpAddr::V6(d)) => {
            words.extend(s.octets());
            words.extend(d.octets());
        }
        _ => unreachable!(),
    }
    for v in [17, 10, src.port(), dst.port(), 10] {
        words.extend(v.to_be_bytes());
    }
    (!folded_words(&words)).to_be_bytes()
}

fn complete_udp(bytes: &mut [u8], frame: TxFrame, expected: bool) {
    let ip = wire::parse_ip(&bytes[frame.l2_len..frame.len]).unwrap();
    if expected {
        assert_eq!(
            frame.csum,
            honk_netstack::TxCsum::Partial {
                start: ip.payload.start as u16,
                offset: 6
            }
        );
        let seg = &mut bytes[frame.l2_len + ip.payload.start..frame.len];
        let ck = !folded_words(seg);
        seg[6..8].copy_from_slice(&(if ck == 0 { u16::MAX } else { ck }).to_be_bytes());
    } else {
        assert_eq!(frame.csum, honk_netstack::TxCsum::Full);
    }
    assert!(wire::udp::verify_checksum(
        ip.src,
        ip.dst,
        &bytes[frame.l2_len + ip.payload.start..frame.len]
    ));
}

fn pop(realm: &mut Realm) -> OutputLease {
    let mut out = [None];
    assert_eq!(
        realm
            .poll_outputs(
                &mut Context::from_waker(Waker::noop()),
                TxClass::Bulk,
                1,
                &mut out
            )
            .0,
        Poll::Ready(Some(1))
    );
    out[0].take().unwrap()
}

async fn close(scope: PacketScope, owner: PacketOwner, mut realm: Realm) {
    let budget = scope.budget();
    scope.shutdown(true);
    realm
        .driver
        .service_closing(&mut Context::from_waker(Waker::noop()), Instant::now());
    drop(realm);
    owner.run().await;
    drop(scope);
    assert_eq!(budget.used(), 0);
}

struct ReplyWake(AtomicBool);
impl std::task::Wake for ReplyWake {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

#[tokio::test]
async fn close_during_generated_publication_preserves_only_the_real_prefix() {
    let client = "192.0.2.1:41000".parse().unwrap();
    let remote = "198.51.100.9:443".parse().unwrap();
    let (scope, owner, driver, sender) =
        PacketScope::udp_reply_fixture(client, remote, path(), honk_netstack::TxCaps::NONE);
    let mut realm = output_realm(driver, path(), 1280);
    realm.driver.enable_generated_udp();
    let payloads = [&b"first"[..], b"second"];
    let mut send = Box::pin(sender.send_batch(&payloads, client));
    assert!(futures::poll!(&mut send).is_pending());
    let mut frame = [0; 1302];
    let mut receipt = None;
    std::thread::scope(|threads| {
        let (start, entered) = std::sync::mpsc::channel();
        let (stopped, done) = std::sync::mpsc::channel();
        let closing = scope.clone();
        threads.spawn(move || {
            entered.recv().unwrap();
            closing.shutdown(true);
            stopped.send(()).unwrap();
        });
        scope.with_udp_replies(payloads.len(), |batch| {
            assert!(
                realm
                    .generate_udp_head(batch, 10, &mut frame, |_, o| {
                        start.send(()).unwrap();
                        done.recv_timeout(std::time::Duration::from_secs(2))
                            .expect("close blocked on encoder");
                        assert!(
                            send.as_mut()
                                .poll(&mut Context::from_waker(Waker::noop()))
                                .is_pending()
                        );
                        receipt = Some(o);
                        Ok(())
                    })
                    .unwrap()
            );
        });
    });
    let sent = send.await;
    assert_eq!((sent.accepted, sent.bytes), (1, 5));
    assert_eq!(sent.error.unwrap().kind(), io::ErrorKind::ConnectionAborted);
    assert!(scope.retains_gateway_work(client, remote, wire::PROTO_UDP));
    assert!(realm.driver.complete_local(&mut receipt.unwrap()));
    assert!(!scope.retains_gateway_work(client, remote, wire::PROTO_UDP));
    drop(sender);
    close(scope, owner, realm).await;
}

#[tokio::test]
async fn panicking_publisher_releases_claims_without_replaying_the_failed_tail() {
    let client = "192.0.2.1:41000".parse().unwrap();
    let remote = "198.51.100.9:443".parse().unwrap();
    let (scope, owner, driver, sender) =
        PacketScope::udp_reply_fixture(client, remote, path(), honk_netstack::TxCaps::NONE);
    let mut realm = output_realm(driver, path(), 1280);
    realm.driver.enable_generated_udp();
    let packets = [&b"yes"[..], b"uncertain", b"tail"];
    let mut send = Box::pin(sender.send_batch(&packets, client));
    assert!(futures::poll!(&mut send).is_pending());
    let mut frame = [0; 1302];
    let mut published = None;
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| scope.with_udp_replies(
            packets.len(),
            |batch| {
                assert!(
                    realm
                        .generate_udp_head(batch, 10, &mut frame, |_, o| {
                            published = Some(o);
                            Ok(())
                        })
                        .unwrap()
                );
                let _ = realm.generate_udp_head(batch, 10, &mut frame, |_, _| {
                    panic!("interrupted publication")
                });
            }
        )))
        .is_err()
    );
    let sent = send.await;
    assert_eq!((sent.accepted, sent.bytes), (1, 3));
    assert!(sent.error.is_some());
    assert_eq!(scope.with_udp_replies(usize::MAX, |b| b.queued()), 0);
    assert!(realm.driver.complete_local(&mut published.unwrap()));
    drop(sender);
    close(scope, owner, realm).await;
}

#[tokio::test]
async fn udp_generated_wire_matches_cpu_including_empty_and_vlan() {
    for (client, remote) in [
        ("192.0.2.1:41000", "198.51.100.9:443"),
        ("[2001:db8::1]:41000", "[2001:db8::9]:443"),
    ] {
        let client: SocketAddr = client.parse().unwrap();
        let remote = remote.parse().unwrap();
        for (offload_direct, offload_cpu) in [(false, false), (true, false), (false, true)] {
            for tags in 0..=2 {
                let mut path = path();
                path.vlan_count = tags;
                for i in usize::from(tags)..2 {
                    path.vlan_proto[i] = 0;
                    path.vlan_tci[i] = 0;
                }
                let (scope, owner, driver, sender) = PacketScope::udp_reply_fixture(
                    client,
                    remote,
                    path,
                    if offload_direct {
                        crate::xdp::config::XDP_CHECKSUM_CAPS
                    } else {
                        honk_netstack::TxCaps::NONE
                    },
                );
                let mut direct = output_realm(driver, path, 1280);
                direct.driver.enable_generated_udp();
                let (cpu_scope, cpu_owner, driver, cpu_sender) = PacketScope::udp_reply_fixture(
                    client,
                    remote,
                    path,
                    if offload_cpu {
                        crate::xdp::config::XDP_CHECKSUM_CAPS
                    } else {
                        honk_netstack::TxCaps::NONE
                    },
                );
                let mut cpu = output_realm(driver, path, 1280);
                let mut cx = Context::from_waker(Waker::noop());
                let zero = udp_zero_payload(remote, client);
                for payload in [&[][..], b"different on the wire", &[0xa7; 1231], &zero] {
                    let mut queued = std::pin::pin!(cpu_sender.send_to(payload, client));
                    assert!(queued.as_mut().poll(&mut cx).is_pending());
                    cpu.driver.service(&mut cx, Instant::now());
                    assert_eq!(queued.await.unwrap(), payload.len());
                    let output = pop(&mut cpu);
                    let header = cpu
                        .output_header(
                            output.peer_hold().unwrap().original_path(),
                            10,
                            client.is_ipv6(),
                        )
                        .unwrap();
                    let mut reference = vec![0; header.len() + output.packet().len()];
                    fill_output(&mut [&mut reference], &header, output.packet()).unwrap();
                    let tx = output.transmit();
                    complete_udp(
                        &mut reference,
                        TxFrame {
                            l2_len: header.len(),
                            len: header.len() + tx.len,
                            csum: tx.csum,
                        },
                        offload_cpu,
                    );
                    if payload == zero {
                        let at = header.len() + wire::ip_header_len(client.is_ipv6()) + 6;
                        assert_eq!(reference[at..at + 2], [255, 255]);
                    }
                    output.release();
                    let mut send = std::pin::pin!(sender.send_to(payload, client));
                    let notice = Arc::new(ReplyWake(false.into()));
                    let waker = Waker::from(Arc::clone(&notice));
                    assert!(
                        send.as_mut()
                            .poll(&mut Context::from_waker(&waker))
                            .is_pending()
                    );
                    let mut frame = vec![0xa5; direct.generated.unwrap().1];
                    let mut receipt = None;
                    let mut published = None;
                    direct
                        .udp_reply_scope()
                        .unwrap()
                        .with_udp_replies(1, |batch| {
                            assert!(
                                direct
                                    .generate_udp_head(batch, 10, &mut frame, |n, retained| {
                                        assert_eq!(n.len, reference.len());
                                        assert_eq!(n.l2_len, header.len());
                                        published = Some(n);
                                        receipt = Some(retained);
                                        Ok(())
                                    })
                                    .unwrap()
                            );
                            assert!(
                                !notice.0.load(Ordering::Acquire),
                                "unpublished reply woke its waiter"
                            );
                        });
                    assert!(notice.0.load(Ordering::Acquire));
                    assert_eq!(send.await.unwrap(), payload.len());
                    complete_udp(&mut frame, published.unwrap(), offload_direct);
                    assert_eq!(frame[..reference.len()], reference);
                    let Some(mut output) = receipt else {
                        panic!("missing direct sidecar")
                    };
                    assert!(output.cpu_bytes(1).is_none() && output.local_peer.is_some());
                    assert!(direct.driver.complete_local(&mut output));
                }
                drop((sender, cpu_sender));
                close(scope, owner, direct).await;
                close(cpu_scope, cpu_owner, cpu).await;
            }
        }
    }
}

#[tokio::test]
async fn older_udp_cpu_frame_is_sent_before_a_new_direct_reply() {
    let client = "192.0.2.1:43000".parse().unwrap();
    let remote = "198.51.100.9:443".parse().unwrap();
    let (scope, owner, driver, sender) =
        PacketScope::udp_reply_fixture(client, remote, path(), honk_netstack::TxCaps::NONE);
    let mut realm = output_realm(driver, path(), 1280);
    let mut cx = Context::from_waker(Waker::noop());
    {
        let mut first = std::pin::pin!(sender.send_to(b"earlier CPU", client));
        assert!(first.as_mut().poll(&mut cx).is_pending());
        realm.driver.service(&mut cx, Instant::now());
        assert_eq!(first.await.unwrap(), 11);
        realm.driver.enable_generated_udp();
        let mut next = std::pin::pin!(sender.send_to(b"later direct", client));
        assert!(next.as_mut().poll(&mut cx).is_pending());
        let mut frame = [0; 1302];
        let mut early = None;
        if let Some(eligible) = realm.udp_reply_scope() {
            eligible
                .with_udp_replies(1, |batch| {
                    realm.generate_udp_head(batch, 10, &mut frame, |n, owner| {
                        early = Some((n, owner));
                        Ok(())
                    })
                })
                .unwrap();
        }
        assert!(
            early.is_none(),
            "queued CPU frame must precede direct UDP; premature payload: {:?}",
            &frame[50..62]
        );
        let first = pop(&mut realm);
        assert!(first.packet().ends_with(b"earlier CPU"));
        realm.pending[1] = Some((first, path()));
        assert!(realm.udp_reply_scope().is_none());
        realm.pending[1].take().unwrap().0.release();
        let layout = realm.generated.take();
        assert!(
            realm.udp_reply_scope().is_none(),
            "multi-member/SG realm has no generated layout"
        );
        realm.generated = layout;
        let mut receipt = None;
        realm
            .udp_reply_scope()
            .unwrap()
            .with_udp_replies(1, |batch| {
                assert!(
                    realm
                        .generate_udp_head(batch, 10, &mut frame, |n, o| {
                            assert_eq!(n.len, 22 + 28 + 12);
                            receipt = Some(o);
                            Ok(())
                        })
                        .unwrap()
                )
            });
        assert_eq!(next.await.unwrap(), 12);
        assert!(frame[..22 + 28 + 12].ends_with(b"later direct"));
        drop(receipt);
        let mut invalid = std::pin::pin!(sender.send_to(b"changed ifindex", client));
        assert!(invalid.as_mut().poll(&mut cx).is_pending());
        realm.udp_reply_scope().unwrap().with_udp_replies(1, |b| {
            assert!(
                !realm
                    .generate_udp_head(b, 11, &mut frame, |_, _| panic!("changed path transmitted"))
                    .unwrap()
            )
        });
        assert!(invalid.await.is_err());
    }
    drop(sender);
    close(scope, owner, realm).await;
}

#[tokio::test]
async fn fragmented_udp_refuses_busy_without_confirmation_or_lost_credit() {
    let client = "[2001:db8::1]:41000".parse().unwrap();
    let remote = "[2001:db8::9]:443".parse().unwrap();
    let (scope, owner, driver, sender) =
        PacketScope::udp_reply_fixture(client, remote, path(), honk_netstack::TxCaps::NONE);
    let mut realm = output_realm(driver, path(), 1280);
    realm.driver.enable_generated_udp();
    let budget = scope.budget();
    let mut frame = [0; 1302];
    let mut cx = Context::from_waker(Waker::noop());
    let payload = [0xb3; 3000];
    {
        let mut send = std::pin::pin!(sender.send_to(&payload, client));
        assert!(send.as_mut().poll(&mut cx).is_pending());
        let pressure = budget.reserve(budget.limit() - budget.used()).unwrap();
        realm.udp_reply_scope().unwrap().with_udp_replies(1, |b| {
            assert!(
                !realm
                    .generate_udp_head(b, 10, &mut frame, |_, _| panic!("fragment encoded in UMEM"))
                    .unwrap()
            )
        });
        let err = send.await.unwrap_err();
        assert_eq!(
            err.get_ref()
                .unwrap()
                .downcast_ref::<honk_netstack::UdpError>(),
            Some(&honk_netstack::UdpError::Busy)
        );
        drop(pressure);
        let mut send = std::pin::pin!(sender.send_to(&payload, client));
        assert!(send.as_mut().poll(&mut cx).is_pending());
        realm.udp_reply_scope().unwrap().with_udp_replies(1, |b| {
            assert!(
                !realm
                    .generate_udp_head(b, 10, &mut frame, |_, _| panic!("fragment encoded in UMEM"))
                    .unwrap()
            )
        });
        assert_eq!(send.await.unwrap(), payload.len());
        let output = pop(&mut realm);
        assert!(fragment_bytes(output.packet()).2);
        output.release();
        let mut later = std::pin::pin!(sender.send_to(b"later", client));
        assert!(later.as_mut().poll(&mut cx).is_pending());
        assert!(
            realm.udp_reply_scope().is_none(),
            "older UDP fragment train"
        );
    }
    drop(sender);
    close(scope, owner, realm).await;
}

pub(in crate::xdp::tests) async fn real_cq(
    port: &mut Port<Retained>,
    ifindex: u32,
) -> anyhow::Result<()> {
    let mut path = path();
    path.vlan_count = 0;
    path.vlan_proto = [0; 2];
    path.vlan_tci = [0; 2];
    path.mac = [2, 0, 0, 0, 0, 0x20];
    let client = "192.0.2.2:44120".parse()?;
    let remote = "198.51.100.2:18080".parse()?;
    let (scope, owner, driver, sender) =
        PacketScope::udp_reply_fixture(client, remote, path, honk_netstack::TxCaps::NONE);
    let mut realm = output_realm(driver, path, 1280);
    realm.link.path.physical_ifindex = ifindex;
    realm.link.mac = [2, 0, 0, 0, 0, 0x10];
    realm.driver.enable_generated_udp();
    let before = port.counters();
    assert_eq!(before.submitted, before.completed);
    let mut sends = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    for payload in [&[][..], b"second", b"third"] {
        let mut send = Box::pin(sender.send_to(payload, client));
        assert!(send.as_mut().poll(&mut cx).is_pending());
        sends.push(send);
    }
    let mut edges = TxEdges::default();
    let (work, kick) =
        port.transmit_batch(|port| realm.transmit_udp_replies(port, ifindex, 3, &mut edges));
    assert_eq!(edges.emitted, 2);
    assert_eq!(work?, (2, false));
    kick?;
    assert_eq!(
        (
            port.counters().submitted - before.submitted,
            port.counters().completed - before.completed
        ),
        (2, 0)
    );
    assert!(matches!(
        sends[0].as_mut().poll(&mut cx),
        Poll::Ready(Ok(0))
    ));
    assert!(matches!(
        sends[1].as_mut().poll(&mut cx),
        Poll::Ready(Ok(6))
    ));
    let (work, kick) =
        port.transmit_batch(|port| realm.transmit_udp_replies(port, ifindex, 1, &mut edges));
    assert_eq!(work?, (0, false));
    kick?;
    assert!(sends[2].as_mut().poll(&mut cx).is_pending());
    let mut returned = 0;
    for target in [2, 3] {
        while returned < target {
            port.kick()?;
            port.complete(|outputs| {
                for entry in outputs.iter_mut().flatten() {
                    let sidecar = entry;
                    assert!(sidecar.cpu_bytes(1).is_none() && sidecar.local_peer.is_some());
                    assert!(realm.driver.complete_local(sidecar));
                    returned += 1;
                }
            })?;
            if returned < target {
                tokio::task::yield_now().await;
            }
        }
        if target == 2 {
            let (work, kick) = port
                .transmit_batch(|port| realm.transmit_udp_replies(port, ifindex, 1, &mut edges));
            assert_eq!(work?, (1, false));
            kick?;
            assert!(matches!(
                sends[2].as_mut().poll(&mut cx),
                Poll::Ready(Ok(5))
            ));
        }
    }
    assert_eq!(
        (
            port.counters().submitted - before.submitted,
            port.counters().completed - before.completed
        ),
        (3, 3)
    );
    drop(sends);
    drop(sender);
    close(scope, owner, realm).await;
    println!("UDP_SLOT_CQ submitted=3 completed=3 pinned_direct=3 blocked=1 reply_budget_return=0");
    Ok(())
}
