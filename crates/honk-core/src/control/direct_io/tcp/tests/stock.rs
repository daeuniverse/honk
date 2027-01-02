use super::*;
use honk_config::{
    node::{Node, OutboundConfig},
    types::NodeProtocol::{self, *},
};
use honk_outbound::proxy::{AsyncReadWrite, ProxyRegistry, ProxyStream};
#[cfg(feature = "rprx")]
use honk_outbound::transport_quality::TransportQuality;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream as Tcp,
    time::timeout,
};
use tokio_rustls::rustls::{ServerConfig, crypto::aws_lc_rs, pki_types::PrivatePkcs8KeyDer};
const SEC: Duration = Duration::from_secs(2);
type Tls = tokio_rustls::server::TlsStream<Tcp>;

pub(in crate::control) async fn dial(
    protocol: NodeProtocol,
    tls: bool,
    vision: bool,
) -> anyhow::Result<(ProxyStream, Option<Tls>, Option<Tcp>)> {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    if !tls {
        let sock = socket2::SockRef::from(&l);
        sock.set_tcp_mss(512)?;
        sock.set_recv_buffer_size(2048)?;
    }
    let a = l.local_addr()?;
    let mut n = Node {
        host: a.ip().to_string(),
        address: a.to_string(),
        port: a.port(),
        outbound: OutboundConfig::from_protocol(protocol),
        ..Default::default()
    };
    let uuid = Some("05050505-0505-0505-0505-050505050505".into());
    match protocol {
        Trojan => n.trojan_mut().unwrap().password = Some("test".into()),
        VMess => n.vmess_mut().unwrap().uuid = uuid,
        VLess => {
            let v = n.vless_mut().unwrap();
            v.uuid = uuid;
            v.flow = vision.then(|| "xtls-rprx-vision".into());
        }
        _ => unreachable!(),
    }
    let opts = n.tls_mut().unwrap();
    opts.enabled = tls;
    opts.skip_cert_verify = true;
    opts.sni = Some("localhost".into());
    n.id = n.derive_id();
    let reg = ProxyRegistry::default_resolver()?;
    let (p, peer) = tokio::join!(reg.dial(&n, a, None, SEC), async {
        let tcp = l.accept().await?.0;
        tcp.set_nodelay(true)?;
        if !tls {
            return Ok::<_, anyhow::Error>((None, Some(tcp)));
        }
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let config = ServerConfig::builder_with_provider(aws_lc_rs::default_provider().into())
            .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
            )?;
        let mut server = tokio_rustls::TlsAcceptor::from(Arc::new(config))
            .accept(tcp)
            .await?;
        server.flush().await?;
        Ok((Some(server), None))
    });
    let (server, tcp) = peer?;
    let p = p?;
    Ok((p, server, tcp))
}
pub(in crate::control::direct_io::tcp) fn prepare(
    b: &Arc<MemoryBudget>,
    p: ProxyStream,
    protocol: NodeProtocol,
) -> (DirectAttach, DirectObserver) {
    let (extra, storage) =
        DirectAttach::proxy_credit(b, p.packet_extra(protocol).unwrap(), p.is_plain_ss()).unwrap();
    let mut c = p.into_packet_tcp(protocol).unwrap();
    c.fund(storage);
    let (_, _, _, progress) = attach(b);
    let credit = DirectAttach::credit(|n| b.reserve(n)).unwrap();
    DirectAttach::proxy(c, &progress, credit, true, extra)
}

pub(in crate::control::direct_io::tcp) fn queue() -> (Arc<MemoryBudget>, DirectReactor) {
    let budget = MemoryBudget::new(4 << 20);
    let r = bound_reactor(1, &budget);
    (budget, r)
}

#[tokio::test]
async fn t2br_stock_fin_and_fallback() -> anyhow::Result<()> {
    for (protocol, tls) in [
        (Trojan, false),
        (Trojan, true),
        (VLess, true),
        (VMess, false),
        (VMess, true),
    ] {
        if protocol != Trojan && !cfg!(feature = "rprx") {
            continue;
        }
        let (mut client, cid, mut st, id, now) = connected();
        let (b, mut r) = queue();
        let base = b.used();
        let (p, mut server, mut raw) = dial(protocol, tls, false).await?;
        let (a, mut o) = prepare(&b, p, protocol);
        let fd = attachment_fd(&a);
        if protocol == Trojan && tls {
            wait_for_fd(fd, libc::POLLIN);
        }
        let ep = &r.epoll.as_ref().unwrap().fd;
        ep.add(fd, READ_INTEREST, 15)?;
        let a = r.attach(id, a, now).unwrap_err();
        r.epoll.as_ref().unwrap().fd.delete(&*a.socket)?;
        a.reject();
        let proxy = {
            let Some(DirectOutcome::FallbackProxy(p)) = expect_update(&mut o).1 else {
                panic!()
            };
            assert_eq!(p.codec.socket().as_raw_fd(), fd);
            ProxyStream::new(p.codec.restore_packet()?, "127.0.0.1:80".parse()?, None)
        };
        drop(o);
        let (a, mut o) = prepare(&b, proxy, protocol);
        let h = attach_flow(&mut r, id, a, now);
        dispatch(&mut r);
        r.service(&mut st, now)?;
        let peer: &mut dyn AsyncReadWrite = match &mut server {
            Some(s) => s,
            None => raw.as_mut().unwrap(),
        };
        if protocol == VMess {
            assert!(matches!(
                timeout(SEC, peer.read(&mut [0; 512])).await,
                Ok(Ok(60..))
            ));
            assert_eq!(expect_update(&mut o).0.upload, 0);
        } else {
            if protocol == Trojan && tls {
                assert_eq!(dispatch(&mut r), 0, "ticket not drained");
            }
            let mut request = vec![0; if protocol == Trojan { 68 } else { 26 }];
            timeout(SEC, peer.read_exact(&mut request)).await??;
            if protocol == VLess {
                peer.write_all(&[0, 2, 8, 9]).await?;
            }
            peer.write_all(b"answer").await?;
            wait_for_fd(fd, libc::POLLIN);
            dispatch(&mut r);
            r.service(&mut st, now)?;
            assert_eq!(expect_update(&mut o).0.download, 6);
            transfer(&mut st, &mut client, now);
            let mut got = [0; 6];
            assert_eq!(client.tcp_read(cid, &mut got), Ok(6));
            assert_eq!(&got, b"answer");
        }
        client.tcp_shutdown(cid).unwrap();
        transfer(&mut client, &mut st, now);
        r.mark_ready(h);
        r.service(&mut st, now)?;
        if protocol == VMess {
            timeout(SEC, peer.read_exact(&mut [0; 18])).await??;
            assert!(
                timeout(Duration::from_millis(35), peer.read_u8())
                    .await
                    .is_err(),
                "VMess sent FIN or close_notify"
            );
            r.abort(h);
        } else {
            if let Some(t) = server.as_ref() {
                let mut alert = [0; 5];
                assert_eq!(timeout(SEC, t.get_ref().0.peek(&mut alert)).await??, 5);
                assert_eq!(alert, [23, 3, 3, 0, 19], "missing encrypted close_notify");
            }
            let peer: &mut dyn AsyncReadWrite = match &mut server {
                Some(t) => t,
                None => raw.as_mut().unwrap(),
            };
            assert_eq!(timeout(SEC, peer.read(&mut [0])).await??, 0);
            if let Some(t) = server.as_mut() {
                assert_eq!(timeout(SEC, t.get_mut().0.read(&mut [0])).await??, 0);
            }
            r.abort(h);
        }
        drop(o);
        assert_eq!(b.used(), base);
    }
    Ok(())
}
#[cfg(feature = "rprx")]
fn vision_response(command: u8, body: &[u8]) -> Vec<u8> {
    let mut wire = vec![0, 0];
    wire.extend([5; 16]);
    wire.extend([command, 0, body.len() as u8, 0, 0]);
    wire.extend(body);
    wire
}
#[cfg(feature = "rprx")]
#[tokio::test]
async fn t2br_vision_inplace_downgrade() -> anyhow::Result<()> {
    async fn frame(t: &mut Tls, command: u8, body: &[u8]) -> io::Result<()> {
        let mut head = [0; 5];
        timeout(SEC, t.read_exact(&mut head)).await??;
        assert_eq!(head[0], command);
        assert_eq!(u16::from_be_bytes([head[1], head[2]]) as usize, body.len());
        let mut data = vec![0; body.len() + u16::from_be_bytes([head[3], head[4]]) as usize];
        t.read_exact(&mut data).await?;
        assert_eq!(&data[..body.len()], body);
        Ok(())
    }
    for down_first in [false, true] {
        let q = Arc::new(TransportQuality::default());
        q.enable();
        let (p, t, _) = q.clone().scope(dial(VLess, true, true)).await?;
        let mut t = t.unwrap();
        let mut request = [0; 18];
        t.read_exact(&mut request).await?;
        t.read_exact(&mut vec![0; request[17] as usize + 8 + 16])
            .await?;
        frame(&mut t, 0, &[]).await?;
        let (mut cl, cid, mut st, id, now) = connected();
        let (b, mut r) = queue();
        let base = b.used();
        let extra = p.packet_extra(VLess).unwrap();
        assert!(extra > 65536);
        let (a, o) = prepare(&b, p, VLess);
        let fd = attachment_fd(&a);
        let h = attach_flow(&mut r, id, a, now);
        let cap = r.tcp_cap.upgrade().unwrap();
        let before = (b.used(), cap.limit.used());
        let token = r.slots[h.index].watch_generation;
        let hello = [22, 3, 3, 0, 8, 1, 0, 0, 4, 9, 9, 9, 9];
        let app = [23, 3, 3, 0, 2, 7, 8];
        let upload = |r: &mut DirectReactor, cl: &mut Stack, st: &mut Stack, data: &[u8]| {
            assert_eq!(cl.tcp_write(cid, data), Ok(data.len()));
            transfer(cl, st, now);
            r.mark_ready(h);
            r.service(st, now).unwrap();
        };
        upload(&mut r, &mut cl, &mut st, &hello);
        frame(&mut t, 0, &hello).await?;
        let mut hello = vec![22, 3, 3, 0, 50, 2, 0, 0, 46, 3, 3];
        hello.extend([17; 32]);
        hello.extend([0, 19, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
        let response = vision_response(if down_first { 2 } else { 0 }, &hello);
        t.write_all(&response).await?;
        wait_for_fd(fd, libc::POLLIN);
        dispatch(&mut r);
        r.service(&mut st, now)?;
        assert_eq!((b.used(), cap.limit.used()), before);
        transfer(&mut st, &mut cl, now);
        transfer(&mut cl, &mut st, now);
        let mut body = [0; 55];
        assert_eq!(cl.tcp_read(cid, &mut body), Ok(55));
        assert_eq!(&body, &response[23..]);
        upload(&mut r, &mut cl, &mut st, &app);
        frame(&mut t, 2, &app).await?;
        if !down_first {
            assert_eq!((b.used(), cap.limit.used()), before);
            t.write_all(&[2, 0, 1, 0, 0, 88]).await?;
            wait_for_fd(fd, libc::POLLIN);
            dispatch(&mut r);
            r.service(&mut st, now)?;
        }
        let slot = &r.slots[h.index];
        assert_eq!(slot.watch_generation, token);
        assert!(!slot.epoll_et);
        assert_eq!(slot.pump.as_ref().unwrap().socket().as_raw_fd(), fd);
        assert_eq!((b.used() + extra, cap.limit.used() + extra), before);
        assert!(Arc::strong_count(&q) > 1);
        t.get_mut().0.write_all(b"xyz").await?;
        wait_for_fd(fd, libc::POLLIN);
        dispatch(&mut r);
        r.service(&mut st, now)?;
        assert_eq!(
            r.slots[h.index]
                .pump
                .as_ref()
                .unwrap()
                .stats(now)
                .proxy_to_client,
            58 + u64::from(!down_first)
        );
        cl.tcp_shutdown(cid).unwrap();
        transfer(&mut cl, &mut st, now);
        r.mark_ready(h);
        r.service(&mut st, now)?;
        assert_eq!(timeout(SEC, t.get_mut().0.read(&mut [0])).await??, 0);
        r.abort(h);
        drop((o, cap));
        assert_eq!(b.used(), base);
    }
    Ok(())
}

#[cfg(feature = "rprx")]
#[tokio::test]
async fn t2br_vision_check_error_and_runnable_inbox() -> anyhow::Result<()> {
    for (command, drain) in [(2, false), (99, true), (99, false)] {
        vision_prefix(command, drain).await?;
    }
    Ok(())
}
#[cfg(feature = "rprx")]
async fn vision_prefix(command: u8, drain: bool) -> anyhow::Result<()> {
    use honk_outbound::proxy::NodeFailure;
    let (p, peer, _) = dial(VLess, true, true).await?;
    let mut peer = peer.unwrap();
    let (mut cl, cid, mut st, id, now) = connected();
    let (b, mut r) = queue();
    let (a, mut o) = prepare(&b, p, VLess);
    let fd = attachment_fd(&a);
    let h = attach_flow(&mut r, id, a, now);
    peer.write_all(&vision_response(command, b"ok")).await?;
    wait_for_fd(fd, libc::POLLIN);
    // Stop at the prefix, before the pump sees another socket edge.
    let pump = r.slots[h.index].pump.as_mut().unwrap();
    let c = pump.progress.proxy.as_mut().unwrap();
    let mut buf = [0; 3];
    let n = if command == 2 { 1 } else { 3 };
    c.try_read_step(&mut [io::IoSliceMut::new(&mut buf[..n])])?;
    if command == 2 {
        assert_eq!(buf[0], b'o');
        r.service(&mut st, now)?;
        assert_eq!(expect_update(&mut o).0.download, 1, "Vision inbox stranded");
        r.abort(h);
        return Ok(());
    }
    assert_eq!(&buf, b"ok\0");
    socket2::SockRef::from(peer.get_ref().0).set_linger(Some(Duration::ZERO))?;
    drop(peer);
    wait_for_fd(fd, libc::POLLERR);
    let err = if drain {
        pump.finish_drain(&mut st, now).unwrap_err()
    } else {
        cl.tcp_write(cid, b"x").unwrap();
        transfer(&mut cl, &mut st, now);
        r.service(&mut st, now)?;
        let Some(DirectOutcome::Finished(Err(e))) = expect_update(&mut o).1 else {
            panic!()
        };
        e
    };
    let e = err.downcast::<io::Error>()?;
    assert_eq!(e.kind(), io::ErrorKind::InvalidData, "late Vision reset");
    assert!(e.get_ref().unwrap().is::<NodeFailure>());
    Ok(())
}

#[tokio::test]
async fn t2br_raw_blocked_client_rst() -> anyhow::Result<()> {
    let (mut cl, cid, mut st, id, now) = connected();
    let (budget, mut r) = queue();
    let base = budget.used();
    let (p, _, peer) = dial(Trojan, false, false).await?;
    let peer = peer.unwrap();
    let (a, mut obs) = prepare(&budget, p, Trojan);
    socket2::SockRef::from(&*a.socket).set_send_buffer_size(1024)?;
    let fd_path = format!("/proc/self/fd/{}", attachment_fd(&a));
    let socket_id = std::fs::read_link(&fd_path)?;
    // Fill both queues, allowing the delayed ACK to release its last credit.
    let mut socket = &*a.socket;
    for ms in [0, 60] {
        tokio::time::sleep(Duration::from_millis(ms)).await;
        while let Ok(n) = socket.write(&[0; 16384]) {
            assert_ne!(n, 0);
        }
    }
    assert_eq!(cl.tcp_write(cid, b"x"), Ok(1));
    transfer(&mut cl, &mut st, now);
    let h = attach_flow(&mut r, id, a, now);
    mark_stack_events(&mut st, &mut r, (id, h));
    r.service(&mut st, now)?;
    let pump = r.slots[h.index].pump.as_ref().unwrap();
    assert!(pump.wants_write_epoll() && !pump.draining());
    assert!(!pump.progress.proxy.as_ref().unwrap().has_pending_write());
    assert_eq!(dispatch(&mut r), 0);
    assert_eq!(expect_update(&mut obs).0.upload, 0);
    cl.tcp_abort(cid);
    transfer(&mut cl, &mut st, now);
    assert_eq!(&*st.tcp_peek_rx(id, 1).unwrap().0[0], b"x");
    mark_stack_events(&mut st, &mut r, (id, h));
    assert_eq!(r.ready.len(), 1);
    r.service(&mut st, now)?;
    assert!(r.live_index(h).is_none());
    assert_eq!((r.free.len(), r.epoll_waiters()), (1, 0));
    assert_ne!(std::fs::read_link(fd_path).ok(), Some(socket_id));
    let (end, Some(DirectOutcome::Finished(Err(e)))) = expect_update(&mut obs) else {
        panic!()
    };
    assert_eq!((end.upload, end.download), (0, 0));
    assert!(e.is::<crate::relay::ClientIoError>());
    assert_eq!(
        e.downcast::<io::Error>().unwrap().kind(),
        io::ErrorKind::ConnectionReset
    );
    drop(obs);
    assert!(r.tcp_cap.upgrade().is_none());
    assert_eq!(budget.used(), base);
    drop(peer);
    Ok(())
}
