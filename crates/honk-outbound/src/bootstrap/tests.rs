use super::*;
use std::net::Ipv4Addr;
#[cfg(feature = "socket-protect")]
use std::net::Ipv6Addr;

#[test]
fn test_parse_resolver() {
    let r = BootstrapResolver::parse("udp://8.8.8.8:53").unwrap();
    assert_eq!(r.server, "8.8.8.8:53".parse().unwrap());
    assert!(!r.use_tcp);
    let r = BootstrapResolver::parse("tcp://1.1.1.1:53").unwrap();
    assert!(r.use_tcp);
    let r = BootstrapResolver::parse("9.9.9.9:53").unwrap();
    assert!(!r.use_tcp);
    assert!(BootstrapResolver::parse("").is_none());
    assert!(BootstrapResolver::parse("not-an-addr").is_none());
}

#[test]
fn test_build_and_parse_roundtrip() {
    let max = [
        "x".repeat(63),
        "y".repeat(63),
        "z".repeat(63),
        "a".repeat(61),
    ]
    .join(".");
    assert_eq!(build_query(&max, 1).unwrap().len(), 271);
    for invalid in ["", "a..b", "bad..", &"a".repeat(64), &format!("{max}a")] {
        assert!(build_query(invalid, 1).is_err());
    }
    let q = build_query("a.", 1).unwrap();
    let ip = IpAddr::from([93, 184, 216, 34]);
    let mut resp = addr_response(&q, &[ip, ip]);
    let offset = q.len();
    for pos in [offset + 16, offset] {
        resp.splice(pos..pos + 2, [1, b'b']);
        resp.insert(pos + 2, 0);
    }
    resp[7] = 4;
    resp.extend_from_slice(&[1, b'c', 0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 1, 2, 3, 4]);
    resp.extend_from_slice(&[192, 12, 0, 5, 0, 1, 0, 0, 0, 3, 0, 2, 192, offset as u8]);
    let parsed = parse_answers(&resp, 1).unwrap();
    assert_eq!(parsed.ips, [ip]);
    assert_eq!(parsed.min_ttl, Some(3));
    for (index, value) in [(3, 1), (1, 255), (1, 12)] {
        let mut bad = resp.clone();
        bad[resp.len() - index] = value;
        assert!(parse_answers(&bad, 1).is_err());
    }
    resp[3] = 3;
    assert!(parse_answers(&resp, 1).unwrap().ips.is_empty());
    resp[3] = 2;
    assert!(parse_answers(&resp, 1).is_err());
}

#[tokio::test]
async fn test_resolve_literal_ip_skips_lookup() {
    let ips = resolve("1.2.3.4").await.unwrap();
    assert_eq!(ips, vec!["1.2.3.4".parse::<IpAddr>().unwrap()]);
}

#[tokio::test]
async fn local_answers_bypass_network_admission_even_after_its_deadline() {
    use crate::proxy::PacketRejection;

    let hosts = tokio::fs::read_to_string("/etc/hosts").await.unwrap();
    let localhost = hosts_addresses(&hosts, "localhost");
    assert!(!localhost.is_empty());
    let refuse = || std::future::ready(Err::<(), _>(io::Error::from(PacketRejection::Capacity)));
    let local = |host| {
        resolve_records(
            None,
            host,
            DnsStrategy::Both,
            Some(Instant::now()),
            refuse,
            &|| panic!(),
        )
    };
    for (host, expected) in [
        ("192.0.2.1", vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]),
        ("[2001:db8::1]", vec!["2001:db8::1".parse().unwrap()]),
        ("localhost", localhost),
    ] {
        assert_eq!(local(host).await.unwrap().ips, expected);
    }
    {
        let registry = crate::runtime::OutboundRuntimeRegistry::build(&[]).unwrap();
        let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let resolved = registry
            .scope_pinned_dials("pinned.invalid", address, local("pinned.invalid"))
            .await
            .unwrap();
        assert_eq!(resolved.ips, vec![address]);
    }
}

#[tokio::test]
async fn configured_admission_refusal_cannot_fall_back_to_hosts() {
    use crate::proxy::{PacketRejection, packet_rejection};

    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = BootstrapResolver::parse(&format!("udp://{}", silent.local_addr().unwrap()));
    let mut admissions = 0;
    let error = resolve_records(
        resolver,
        "localhost",
        DnsStrategy::Both,
        Some(Instant::now() + Duration::from_secs(1)),
        || {
            admissions += 1;
            std::future::ready(Err::<(), _>(io::Error::from(PacketRejection::Capacity)))
        },
        &|| panic!(),
    )
    .await
    .unwrap_err();
    assert_eq!(admissions, 1);
    assert_eq!(
        packet_rejection(&anyhow::Error::new(error)),
        Some(PacketRejection::Capacity)
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(20), silent.recv_from(&mut [0; 512]))
            .await
            .is_err(),
        "admission refusal created a configured DNS socket"
    );
}

fn qtype(query: &[u8]) -> u16 {
    u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]])
}

/// A reply to `query` answering with the entries of `ips` in the queried family.
fn addr_response(query: &[u8], ips: &[IpAddr]) -> Vec<u8> {
    let qtype = qtype(query);
    let mut resp = query.to_vec();
    resp[2] = 0x81;
    resp[3] = 0x80;
    let mut count = 0u16;
    for ip in ips {
        let rdata = match (qtype, ip) {
            (1, IpAddr::V4(ip)) => ip.octets().to_vec(),
            (28, IpAddr::V6(ip)) => ip.octets().to_vec(),
            _ => continue,
        };
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&qtype.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(&rdata);
        count += 1;
    }
    resp[6..8].copy_from_slice(&count.to_be_bytes());
    resp
}

/// Loopback UDP DNS stub sending every datagram of `replies(query)` per query.
async fn spawn_udp_stub(replies: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + 'static) -> SocketAddr {
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    spawn_udp_stub_on(server, replies)
}

fn spawn_udp_stub_on(
    server: tokio::net::UdpSocket,
    replies: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + 'static,
) -> SocketAddr {
    let addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            for reply in replies(&buf[..n]) {
                server.send_to(&reply, peer).await.unwrap();
            }
        }
    });
    addr
}

// Model either kind of system configuration without changing /etc/resolv.conf or other tests.
tokio::task_local! {
    pub(super) static SYSTEM_NAMESERVER: Option<BootstrapResolver>;
}

#[tokio::test(start_paused = true)]
async fn configured_timeout_survives_missing_system_nameserver() {
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = udp(silent.local_addr().unwrap());
    let error = SYSTEM_NAMESERVER
        .scope(None, resolve_with(Some(resolver), "timeout.invalid"))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn missing_system_nameserver_distinguishes_socket_empty_and_unconfigured() {
    // Hold the port without listening, so the resolver gets a real connect error.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let refused = BootstrapResolver {
        server: socket.local_addr().unwrap(),
        use_tcp: true,
    };
    let empty = udp(spawn_udp_stub(|q| vec![addr_response(q, &[])]).await);
    let lookup =
        |resolver| SYSTEM_NAMESERVER.scope(None, resolve_with(resolver, "missing.invalid"));
    let error = lookup(Some(refused)).await.unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::ECONNREFUSED));
    let error = lookup(Some(empty)).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(error.to_string().contains("no usable addresses"));
    let error = lookup(None).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(error.to_string().contains("no DNS resolver available"));
}

async fn failing_resolver() -> BootstrapResolver {
    udp(spawn_udp_stub(|q| {
        let mut response = addr_response(q, &[]);
        response[3] |= 2; // SERVFAIL
        vec![response]
    })
    .await)
}

#[tokio::test]
async fn hosts_and_system_lookup_still_supersede_prior_failures() {
    let empty = udp(spawn_udp_stub(|q| vec![addr_response(q, &[])]).await);
    let address = IpAddr::from([192, 0, 2, 7]);
    let system = udp(spawn_udp_stub(move |q| vec![addr_response(q, &[address])]).await);
    let lookup =
        |server, host| SYSTEM_NAMESERVER.scope(Some(server), resolve_with(Some(empty), host));
    let hosts = tokio::fs::read_to_string("/etc/hosts").await.unwrap();
    assert_eq!(
        lookup(system, "localhost").await.unwrap(),
        hosts_addresses(&hosts, "localhost")
    );
    assert_eq!(lookup(system, "system.invalid").await.unwrap(), [address]);
    let error = lookup(failing_resolver().await, "system.invalid")
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "bootstrap DNS RCODE 2");
}

#[cfg(feature = "socket-protect")]
#[tokio::test]
async fn last_mobile_fallback_error_survives_missing_system_nameserver() {
    if run_global_test_in_child(
        "bootstrap::tests::last_mobile_fallback_error_survives_missing_system_nameserver",
    ) {
        return;
    }
    let empty = udp(spawn_udp_stub(|q| vec![addr_response(q, &[])]).await);
    set_fallback_resolvers(vec![empty.server, failing_resolver().await.server]);
    let error = SYSTEM_NAMESERVER
        .scope(None, resolve_with(Some(empty), "mobile.invalid"))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert_eq!(error.to_string(), "bootstrap DNS RCODE 2");
}

/// End-to-end: a stub UDP DNS server on loopback answering A records,
/// installed as the global bootstrap resolver.
#[tokio::test]
async fn test_resolve_via_bootstrap_udp() {
    if run_global_test_in_child("bootstrap::tests::test_resolve_via_bootstrap_udp") {
        return;
    }
    let a = IpAddr::V4(Ipv4Addr::new(10, 9, 8, 7));
    let server_addr = spawn_udp_stub(move |query| vec![addr_response(query, &[a])]).await;

    set_global(BootstrapResolver::parse(&format!("udp://{}", server_addr)));
    let ips = resolve("node.example.com").await.unwrap();
    set_global(None);
    assert_eq!(ips, vec![a]);
}

#[tokio::test]
async fn claimed_node_host_replaces_bootstrap_only_on_the_global_path() {
    if run_global_test_in_child(
        "bootstrap::tests::claimed_node_host_replaces_bootstrap_only_on_the_global_path",
    ) {
        return;
    }
    struct Claim;
    impl NodeHostResolver for Claim {
        fn lookup(&self, host: &str) -> Option<NodeHostLookup> {
            let answer = match host {
                "localhost" => Ok(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))]),
                "failing.invalid" | "192.0.2.9" => Err(io::Error::other("claimed lookup failed")),
                _ => return None,
            };
            Some(Box::pin(std::future::ready(answer)))
        }
    }
    set_node_host_resolver(Some(Arc::new(Claim)));

    assert_eq!(
        resolve("localhost").await.unwrap(),
        [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))]
    );
    assert_eq!(
        resolve("failing.invalid").await.unwrap_err().to_string(),
        "claimed lookup failed",
        "a claimed host never falls back to bootstrap resolution"
    );
    assert_eq!(
        resolve("192.0.2.9").await.unwrap(),
        [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))]
    );
    // DNS upstream hosts resolve through the explicit-resolver path, which a
    // claim must not reach or a provider DoH host could recurse into itself.
    let hosts = tokio::fs::read_to_string("/etc/hosts").await.unwrap();
    assert_eq!(
        resolve_with(None, "localhost").await.unwrap(),
        hosts_addresses(&hosts, "localhost")
    );
    set_node_host_resolver(None);
}

#[tokio::test(start_paused = true)]
async fn asymmetric_grace_and_fixed_resends() {
    use tokio::time::advance;
    for (ty, ms) in [(1, 500), (28, 1000), (0, 3000)] {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let round = udp(socket.local_addr().unwrap()).round(None, &|| Ok(()));
        let start = Instant::now();
        let strategy = if ty == 0 {
            DnsStrategy::Ipv4Only
        } else {
            DnsStrategy::Both
        };
        let mut op = Box::pin(round.query("clock.test", strategy));
        let mut seen = Vec::new();
        let mut buf = [0; 512];
        // Keep virtual time still while loopback I/O becomes ready.
        let runnable = tokio::spawn(async {
            loop {
                tokio::task::yield_now().await;
            }
        });
        for at in [0, 399, 401, 1199, 1201].into_iter().filter(|at| *at < ms) {
            advance(start + Duration::from_millis(at) - Instant::now()).await;
            for _ in 0..32 {
                assert!(futures_util::poll!(&mut op).is_pending());
                if let Ok((n, peer)) = socket.try_recv_from(&mut buf) {
                    let q = &buf[..n];
                    let ip = if ty == 28 {
                        IpAddr::from([1; 16])
                    } else {
                        IpAddr::from([1; 4])
                    };
                    let mut r = addr_response(q, &[ip]);
                    if qtype(q) != ty {
                        seen.push((at, peer, q.to_vec()));
                        r[0] ^= 1;
                    }
                    socket.send_to(&r, peer).await.unwrap();
                }
                tokio::task::yield_now().await;
            }
        }
        runnable.abort();
        let result = op.await;
        assert_eq!(result.is_ok(), ty != 0);
        assert_eq!(start.elapsed().as_millis(), ms.into());
        let expected = &[0, 401, 1201][..if ty == 0 { 3 } else { 2 }];
        assert_eq!(seen.iter().map(|v| v.0).collect::<Vec<_>>(), expected);
        assert!(seen.iter().all(|v| v.1 == seen[0].1 && v.2 == seen[0].2));
    }
}

#[tokio::test]
async fn invalid_tcp_frames_are_terminal() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let resolver = BootstrapResolver {
        server: listener.local_addr().unwrap(),
        use_tcp: true,
    };
    for index in [0, 2, 13] {
        let round = resolver.round(None, &|| Ok(()));
        let server = async {
            let (mut io, _) = listener.accept().await.unwrap();
            let mut q = vec![0; io.read_u16().await.unwrap().into()];
            io.read_exact(&mut q).await.unwrap();
            q[2] = 0x80;
            q[index] ^= 2;
            if index == 0 {
                q.truncate(11);
            }
            io.write_u16(q.len() as u16).await.unwrap();
            io.write_all(&q).await.unwrap();
        };
        let (r, ()) = tokio::join!(round.query_family("tcp.test", 1), server);
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }
}

#[tokio::test]
async fn truncated_udp_answer_retries_over_tcp() {
    if run_global_test_in_child("bootstrap::tests::truncated_udp_answer_retries_over_tcp") {
        return;
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));
    let mut retries = 7;
    let (tcp, udp) = loop {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        match tokio::net::UdpSocket::bind(tcp.local_addr().unwrap()).await {
            Ok(udp) => break (tcp, udp),
            Err(error) if error.kind() == io::ErrorKind::AddrInUse && retries > 0 => retries -= 1,
            Err(error) => panic!("bind UDP DNS stub: {error}"),
        }
    };
    // UDP only returns an empty truncated reply; the answer exists only over TCP.
    let server = spawn_udp_stub_on(udp, |query| {
        let mut truncated = addr_response(query, &[]);
        truncated[2] |= 0x02;
        vec![truncated]
    });
    let stall = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let tcp_started = std::sync::Arc::new(tokio::sync::Notify::new());
    let peer_stall = std::sync::Arc::clone(&stall);
    let peer_started = std::sync::Arc::clone(&tcp_started);
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let stall = std::sync::Arc::clone(&peer_stall);
            let tcp_started = std::sync::Arc::clone(&peer_started);
            tokio::spawn(async move {
                let mut query = vec![0; stream.read_u16().await.unwrap() as usize];
                stream.read_exact(&mut query).await.unwrap();
                tcp_started.notify_waiters();
                if stall.load(std::sync::atomic::Ordering::Acquire) {
                    let _ = stream.read_u8().await;
                    return;
                }
                let response = addr_response(&query, &[a]);
                stream.write_u16(response.len() as u16).await.unwrap();
                stream.write_all(&response).await.unwrap();
            });
        }
    });

    let resolver = BootstrapResolver::parse(&format!("udp://{server}")).unwrap();
    let events = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
    let parent = uuid::Uuid::new_v4();
    let observer = {
        use crate::runtime::flow_observation::{FlowContext, FlowObserver};
        let events = std::sync::Arc::clone(&events);
        FlowObserver::new(
            FlowContext {
                flow_id: uuid::Uuid::new_v4(),
                generation: 19,
                attempt_id: None,
                lookup_id: Some(parent),
                dns_purpose: "proxy_server",
            },
            std::sync::Arc::new(move |_, event| events.lock().push(event)),
        )
    };
    let query = resolver.query("many-records.invalid");
    let ips = observer.scope(query).await.unwrap();
    assert_eq!(ips, vec![a]);
    {
        use crate::runtime::flow_observation::FlowEvent;

        set_global(Some(resolver));
        let ech = observer.scope(query_ech_config("ech.invalid")).await;
        set_global(None);
        assert_eq!(ech.unwrap(), None);

        stall.store(true, std::sync::atomic::Ordering::Release);
        let round = resolver.round(None, &|| Ok(()));
        let error = observer
            .scope(round.query_family("timeout.invalid", 1))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let round = resolver.round(None, &|| Ok(()));
        let mut cancelled = Box::pin(observer.scope(round.query_family("cancel.invalid", 1)));
        tokio::select! {
            result = &mut cancelled => panic!("silent TCP peer completed: {result:?}"),
            _ = tcp_started.notified() => {}
        }
        drop(cancelled);

        let events = events.lock();
        let lookups: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                FlowEvent::Dns(lookup) => Some(lookup),
                _ => None,
            })
            .collect();
        assert_eq!(lookups.len(), 10);
        for lookup in &lookups {
            assert_eq!(lookup.parent_lookup_id, Some(parent));
            let transport = if lookup.status == "started" {
                "udp"
            } else {
                "tcp"
            };
            assert_eq!(lookup.upstream_transport, Some(transport));
            assert_eq!(lookup.carrier_transport, Some(transport));
        }
        for (status, count) in [("succeeded", 3), ("failed", 1), ("cancelled", 1)] {
            assert_eq!(
                lookups
                    .iter()
                    .filter(|lookup| lookup.status == status)
                    .count(),
                count
            );
        }
    }
}

fn mismatched_replies(query: &[u8], ip: IpAddr) -> Vec<Vec<u8>> {
    let n = query.len();
    let mut large = addr_response(query, &[ip]);
    large.resize(1501, 0);
    let mut wrong = vec![large];
    for (index, mask) in [
        (0, 1),
        (2, 128),
        (2, 8),
        (5, 1),
        (13, 1),
        (n - 3, 1),
        (n - 1, 1),
    ] {
        let mut reply = addr_response(query, &[ip]);
        reply[index] ^= mask;
        wrong.push(reply);
    }
    wrong
}

#[tokio::test]
async fn udp_exchange_accepts_only_the_reply_matching_the_query() {
    let good = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let spoofed = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 66));
    let server = spawn_udp_stub(move |query| {
        let mut replies = mismatched_replies(query, spoofed);
        let mut reply = addr_response(query, &[good]);
        reply[12..query.len() - 4].make_ascii_uppercase();
        replies.push(reply);
        replies
    })
    .await;
    let resolver = BootstrapResolver::parse(&format!("udp://{server}")).unwrap();
    assert_eq!(
        resolver.query("node.example.com").await.unwrap(),
        vec![good]
    );

    let spoof_only = spawn_udp_stub(move |query| mismatched_replies(query, spoofed)).await;
    let resolver = BootstrapResolver::parse(&format!("udp://{spoof_only}")).unwrap();
    let accepted = tokio::time::timeout(
        Duration::from_millis(300),
        resolver
            .round(None, &|| Ok(()))
            .query_raw("node.example.com", 1, None),
    )
    .await;
    assert!(
        accepted.is_err(),
        "a reply that does not match the query must not be accepted"
    );
}

/// Build a DNS response carrying one HTTPS (65) answer for the query's
/// question, with the given priority and `ech` SvcParam (or none).
fn make_https_response(query: &[u8], priority: u16, ech: Option<&[u8]>, ttl: u32) -> Vec<u8> {
    let mut resp = query.to_vec();
    resp[2] = 0x81;
    resp[3] = 0x80;
    resp[6] = 0;
    resp[7] = 1; // ancount = 1
    resp.extend_from_slice(&[0xC0, 0x0C]); // name pointer to question
    resp.extend_from_slice(&65u16.to_be_bytes()); // TYPE HTTPS
    resp.extend_from_slice(&1u16.to_be_bytes()); // IN
    resp.extend_from_slice(&ttl.to_be_bytes());
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&priority.to_be_bytes());
    rdata.push(0); // target name = root
    if let Some(ech) = ech {
        rdata.extend_from_slice(&5u16.to_be_bytes()); // SvcParam key ech
        rdata.extend_from_slice(&(ech.len() as u16).to_be_bytes());
        rdata.extend_from_slice(ech);
    }
    resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    resp.extend_from_slice(&rdata);
    resp
}

#[test]
fn test_parse_https_rr_ech() {
    let query = build_query("example.com", 65).unwrap();
    let ech = b"\x00\x01fake-ech-config";
    // ServiceMode (priority >= 1) with an ech param.
    let resp = make_https_response(&query, 1, Some(ech), 300);
    assert_eq!(
        parse_https_rr_ech(&resp),
        Some((ech.to_vec(), 300)),
        "ServiceMode HTTPS RR with ech param"
    );

    // AliasMode (priority 0) carries no SvcParams — skipped even when
    // bytes shaped like params follow (they are part of the TargetName).
    let resp = make_https_response(&query, 0, Some(ech), 300);
    assert_eq!(parse_https_rr_ech(&resp), None);

    // ServiceMode without an ech param.
    let resp = make_https_response(&query, 1, None, 300);
    assert_eq!(parse_https_rr_ech(&resp), None);
}

/// End-to-end: stub UDP DNS server answering HTTPS records with an ech
/// SvcParam, installed as the global bootstrap resolver.
#[tokio::test]
async fn test_query_ech_config_via_bootstrap_udp() {
    if run_global_test_in_child("bootstrap::tests::test_query_ech_config_via_bootstrap_udp") {
        return;
    }
    let ech = b"\x00\x02real-ech-bytes";
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, peer) = server.recv_from(&mut buf).await.unwrap();
        let resp = make_https_response(&buf[..n], 1, Some(ech), 120);
        server.send_to(&resp, peer).await.unwrap();
    });

    set_global(BootstrapResolver::parse(&format!("udp://{}", server_addr)));
    let got = query_ech_config("node.example.com").await.unwrap();
    set_global(None);
    assert_eq!(got, Some((ech.to_vec(), 120)));

    // IP literals never hit the network.
    assert_eq!(query_ech_config("1.2.3.4").await.unwrap(), None);
}

#[tokio::test]
async fn observed_bootstrap_lookup_preserves_source_lineage_and_cancellation() {
    use crate::runtime::flow_observation::{FlowContext, FlowEvent, FlowObserver};
    use std::sync::Arc;
    let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    let parent = uuid::Uuid::new_v4();
    let attempt = uuid::Uuid::new_v4();
    let observer = FlowObserver::new(
        FlowContext {
            flow_id: uuid::Uuid::new_v4(),
            generation: 19,
            attempt_id: Some(attempt),
            lookup_id: Some(parent),
            dns_purpose: "dial_target",
        },
        Arc::new(move |context, event| captured.lock().push((context, event))),
    );
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = udp(server.local_addr().unwrap());
    let peer = tokio::spawn(async move {
        let mut buf = [0; 512];
        let (size, peer) = server.recv_from(&mut buf).await.unwrap();
        let response = addr_response(&buf[..size], &[[127, 0, 0, 9].into()]);
        server.send_to(&response, peer).await.unwrap();
        server
    });
    let round = resolver.round(None, &|| Ok(()));
    let (addresses, selection) = observer
        .scope(crate::runtime::flow_observation::observe_resolution(
            round.query_family("target.example", 1),
        ))
        .await;
    let addresses = addresses.unwrap().ips;
    assert_eq!(addresses, ["127.0.0.9".parse::<IpAddr>().unwrap()]);
    assert!(events.lock().iter().all(|(_, event)| match event {
        FlowEvent::Dns(lookup) => lookup.selected_ip.is_none(),
        _ => true,
    }));
    selection.unwrap().selected_ip(addresses[0]);
    let server = peer.await.unwrap();
    let mut cancelled = Box::pin(observer.scope(round.query_family("cancel.example", 28)));
    let mut query = [0; 512];
    tokio::select! {
        result = &mut cancelled => panic!("silent DNS peer unexpectedly completed: {result:?}"),
        result = server.recv_from(&mut query) => { result.unwrap(); }
    }
    drop(cancelled);
    let events = events.lock();
    let lookups: Vec<_> = events
        .iter()
        .filter_map(|(context, event)| match event {
            FlowEvent::Dns(lookup) => {
                assert_eq!(context.generation, 19);
                assert_eq!(lookup.parent_lookup_id, Some(parent));
                assert_eq!(lookup.attempt_id, Some(attempt));
                assert_eq!(lookup.purpose, "dial_target");
                assert_eq!(lookup.source, "upstream");
                assert_eq!(lookup.upstream_transport, Some("udp"));
                Some(lookup)
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        lookups
            .iter()
            .map(|lookup| lookup.status)
            .collect::<Vec<_>>(),
        ["started", "succeeded", "succeeded", "started", "cancelled"]
    );
    assert_eq!(lookups[0].lookup_id, lookups[1].lookup_id);
    assert_eq!(lookups[1].lookup_id, lookups[2].lookup_id);
    assert_eq!(lookups[2].selected_ip, Some(addresses[0]));
    assert_eq!(lookups[3].lookup_id, lookups[4].lookup_id);
    assert_ne!(lookups[0].lookup_id, lookups[3].lookup_id);
}

#[test]
fn system_hosts_matches_aliases_and_address_families() {
    let hosts = "# 192.0.2.1 hidden\n\
                 127.0.0.1 localhost alias # ignored\n\
                 ::1 LOCALHOST ip6-localhost\n\
                 127.0.0.1 localhost\n\
                 invalid localhost\n\
                 192.0.2.2 localhost.example\n";
    assert_eq!(
        hosts_addresses(hosts, "LocalHost."),
        vec![
            "127.0.0.1".parse::<IpAddr>().unwrap(),
            "::1".parse::<IpAddr>().unwrap()
        ]
    );
    assert_eq!(
        hosts_addresses(hosts, "alias"),
        vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
    );
    assert!(hosts_addresses(hosts, "ignored").is_empty());
    assert!(hosts_addresses(hosts, "hidden").is_empty());
}

#[cfg(feature = "socket-protect")]
#[tokio::test]
async fn network_fallback_supplies_addresses_and_https_records() {
    if crate::bootstrap::run_global_test_in_child(
        "bootstrap::tests::network_fallback_supplies_addresses_and_https_records",
    ) {
        return;
    }
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    set_global(None);
    set_fallback_resolvers(vec![socket.local_addr().unwrap()]);
    let ips: [IpAddr; 2] = ["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
    let peer = tokio::spawn(async move {
        let mut types = Vec::new();
        let mut buf = [0; 512];
        for _ in 0..3 {
            let (n, addr) = socket.recv_from(&mut buf).await.unwrap();
            let q = &buf[..n];
            let ty = qtype(q);
            types.push(ty);
            let answer = if ty == 65 {
                make_https_response(q, 1, Some(b"ECH"), 97)
            } else {
                addr_response(q, &ips)
            };
            socket.send_to(&answer, addr).await.unwrap();
        }
        types.sort_unstable();
        types
    });
    assert_eq!(resolve("mobile.invalid").await.unwrap(), ips);
    assert_eq!(
        query_ech_config("mobile.invalid").await.unwrap(),
        Some((b"ECH".to_vec(), 97))
    );
    assert_eq!(peer.await.unwrap(), [1, 28, 65]);
    crate::util::protect_tests::install(|_| Err(io::Error::from_raw_os_error(libc::EPERM)));
    set_fallback_resolvers(vec!["192.0.2.1:53".parse().unwrap()]);
    // localhost is in /etc/hosts; a protection refusal must not fall through to it.
    for error in [
        resolve("localhost").await.unwrap_err(),
        query_ech_config("mobile.invalid").await.unwrap_err(),
        crate::tls::discover_ech_config("ech-mobile.invalid")
            .await
            .unwrap_err(),
    ] {
        assert!(crate::util::socket_protection_refused(&error));
    }
}

#[cfg(feature = "socket-protect")]
#[tokio::test]
async fn underlying_network_owns_records_and_failure_never_reopens_dns() {
    use crate::util::ProtectPolicy;
    if run_global_test_in_child(
        "bootstrap::tests::underlying_network_owns_records_and_failure_never_reopens_dns",
    ) {
        return;
    }
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = socket.local_addr().unwrap();
    set_fallback_resolvers(vec![server]);
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let worker = std::thread::current().id();
    ProtectPolicy::set_engine_resolver(Some(Arc::new(move |host| {
        assert_ne!(worker, std::thread::current().id());
        match host {
            "dual.invalid" => Ok(vec![v6, v4]),
            "v6.invalid" => Ok(vec![v6]),
            "localhost" => Ok(Vec::new()),
            _ => Err(io::ErrorKind::PermissionDenied.into()),
        }
    })));
    let resolver = udp(server);
    let records = resolve_records(
        Some(resolver),
        "dual.invalid",
        DnsStrategy::Ipv4Only,
        None,
        || std::future::ready(Ok(())),
        &|| panic!("raw DNS charge"),
    )
    .await
    .unwrap();
    assert_eq!(records.ips, [v4]);
    assert_eq!(resolver.query("dual.invalid").await.unwrap(), [v6, v4]);
    assert_eq!(query_ech_config("dual.invalid").await.unwrap(), None);
    let requests = async {
        assert_eq!(
            resolve_with(None, "bad.invalid").await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            resolve_with(None, "localhost").await.unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(resolver.query("bad.invalid").await.is_err());
        assert!(
            resolve_records(
                None,
                "v6.invalid",
                DnsStrategy::Ipv4Only,
                None,
                || std::future::ready(Ok(())),
                &|| Ok(())
            )
            .await
            .is_err()
        );
    };
    let mut packet = [0; 512];
    tokio::select! { biased;
        r=socket.recv_from(&mut packet)=>panic!("underlying lookup leaked fallback datagram: {r:?}"),
        ()=requests=>(),
        ()=tokio::time::sleep(Duration::from_secs(1))=>panic!("host failure was not terminal"),
    }
    assert_eq!(
        socket.try_recv(&mut packet).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    ProtectPolicy::set_engine_resolver(None);
    let address = spawn_udp_stub(move |q| vec![addr_response(q, &[v4])]).await;
    set_fallback_resolvers(vec![address]);
    assert_eq!(resolve_with(None, "restored.invalid").await.unwrap(), [v4]);
}

#[cfg(feature = "socket-protect")]
#[tokio::test]
async fn underlying_lookup_obeys_deadline_and_rejects_old_network() {
    use crate::util::{ProtectPolicy, advance_network_epoch};
    if run_global_test_in_child(
        "bootstrap::tests::underlying_lookup_obeys_deadline_and_rejects_old_network",
    ) {
        return;
    }
    let (started, mut entered) = tokio::sync::mpsc::unbounded_channel();
    let (release, wait) = std::sync::mpsc::channel();
    let wait = std::sync::Mutex::new(wait);
    ProtectPolicy::set_engine_resolver(Some(Arc::new(move |_| {
        started.send(()).unwrap();
        wait.lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(3))
            .unwrap();
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    })));
    let old = tokio::spawn(resolve("held.invalid"));
    entered.recv().await.unwrap();
    advance_network_epoch();
    release.send(()).unwrap();
    assert_eq!(
        old.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    let deadline = Instant::now() + Duration::from_millis(75);
    let error = resolve_records(
        None,
        "slow.invalid",
        DnsStrategy::Both,
        Some(deadline),
        || std::future::ready(Ok(())),
        &|| Ok(()),
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(Instant::now() < deadline + Duration::from_millis(500));
    release.send(()).unwrap();
}

#[cfg(feature = "socket-protect")]
#[tokio::test]
async fn tunnel_family_policy_applies_to_bootstrap_wire_and_node_claims() {
    use crate::util::{ProtectPolicy, SocketProtector, set_protect_policy};
    if run_global_test_in_child(
        "bootstrap::tests::tunnel_family_policy_applies_to_bootstrap_wire_and_node_claims",
    ) {
        return;
    }
    struct Network;
    impl SocketProtector for Network {
        fn protect(&self, _: std::os::fd::RawFd) -> io::Result<()> {
            panic!("loopback resolver is exempt")
        }
    }
    impl NodeHostResolver for Network {
        fn lookup(&self, host: &str) -> Option<NodeHostLookup> {
            let mut addresses = vec![IpAddr::V6(Ipv6Addr::LOCALHOST)];
            if host == "dual.invalid" {
                addresses.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
            }
            Some(Box::pin(std::future::ready(Ok(addresses))))
        }
    }
    let (send, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let server = spawn_udp_stub(move |q| {
        send.send(qtype(q)).unwrap();
        vec![addr_response(q, &[v6, v4])]
    })
    .await;
    set_node_host_resolver(Some(Arc::new(Network)));
    ProtectPolicy::Active(Arc::new(Network)).install(None, true);
    assert_eq!(resolve("dual.invalid").await.unwrap(), [v4]);
    assert!(resolve("v6.invalid").await.is_err());
    assert_eq!(udp(server).query("dual.invalid").await.unwrap(), [v4]);
    assert_eq!(seen.try_recv().unwrap(), 1);
    assert!(seen.try_recv().is_err());
    set_protect_policy(ProtectPolicy::Inactive);
    assert_eq!(resolve("dual.invalid").await.unwrap(), [v6, v4]);
    assert_eq!(udp(server).query("dual.invalid").await.unwrap(), [v4, v6]);
}
