//! Fixtures shared by test suites of different modules. A suite's own
//! helpers stay with that suite.

pub(crate) mod chain_quic;
pub(crate) mod chain_relay;
pub(crate) mod stream_frame;

use crate::proxy::shadowsocks::{
    AeadCipher, CipherConf, ShadowsocksHandler, decrypt_chunks_in_place, hkdf_sha1_derive,
    seal_chunks_into,
};
use honk_config::node::{Node, OutboundConfig};
use rand::Rng;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// The test binary's allocator, counting so a test can assert that a path
/// allocates nothing. Measure in a child process: the counters are global.
#[global_allocator]
pub(crate) static ALLOCATOR: &stats_alloc::StatsAlloc<std::alloc::System> =
    &stats_alloc::INSTRUMENTED_SYSTEM;

pub(crate) fn counting_waker() -> (Arc<std::sync::atomic::AtomicUsize>, std::task::Waker) {
    struct CountingWaker(Arc<std::sync::atomic::AtomicUsize>);
    impl std::task::Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let waker = std::task::Waker::from(Arc::new(CountingWaker(Arc::clone(&count))));
    (count, waker)
}

#[cfg(feature = "socket-protect")]
pub(crate) struct EpochAdvanceResolver(pub std::net::IpAddr);

#[cfg(feature = "socket-protect")]
impl crate::bootstrap::NodeHostResolver for EpochAdvanceResolver {
    fn lookup(&self, _: &str) -> Option<crate::bootstrap::NodeHostLookup> {
        let ip = self.0;
        Some(Box::pin(async move {
            crate::util::advance_network_epoch();
            Ok(vec![ip])
        }))
    }
}

pub(crate) fn node(name: &str, host: &str, port: u16, outbound: OutboundConfig) -> Node {
    let mut node = Node {
        name: name.into(),
        address: format!("{host}:{port}"),
        host: host.into(),
        port,
        outbound,
        ..Default::default()
    };
    node.id = node.derive_id();
    node
}

pub(crate) fn socks5(name: &str, host: &str, port: u16) -> Node {
    node(name, host, port, OutboundConfig::Socks5(Default::default()))
}

pub(crate) fn chain(hops: &[&Node]) -> Node {
    Node::chain_from_nodes("via", hops).unwrap()
}

pub(crate) fn assert_score_failure_scope(
    via: &Node,
    outcomes: &[crate::group::ScoreOutcome],
    setup_completed: bool,
    exact_failures: usize,
    aggregate_failures: usize,
) {
    use crate::alive::{IpVersion, ProbeDomain};
    use crate::group::{GroupManager, ScoreOutcome, ScoreSelectionContext, SelectionNetwork};
    use honk_config::group::{Group, GroupPolicy};

    let alternate = socks5("alternate", "127.0.0.1", 1);
    let group = Group {
        name: "score".into(),
        policy: GroupPolicy::Score,
        nodes: vec![via.id, alternate.id],
        ..Default::default()
    };
    let manager = GroupManager::new(&[group], &[via.clone(), alternate]);
    let same_target = ScoreSelectionContext {
        network: SelectionNetwork::Tcp,
        probe_domain: ProbeDomain::Tcp,
        target_family: Some(IpVersion::V4),
        health_family: IpVersion::V4,
        target: Some(TCP_TARGET.parse::<SocketAddr>().unwrap().into()),
    };
    let other_target = ScoreSelectionContext {
        target: Some("198.51.100.2:80".parse::<SocketAddr>().unwrap().into()),
        ..same_target.clone()
    };
    let now = std::time::Instant::now();
    let report = |outcome, setup| {
        manager
            .score_route_for_group("score", via.id, same_target.clone())
            .unwrap()
            .admit(now)
            .unwrap()
            .finish(outcome, setup, false, now)
    };
    for &outcome in outcomes {
        report(outcome, setup_completed);
    }
    for (ctx, count, limit, calibration) in [
        (
            &same_target,
            exact_failures.saturating_sub(aggregate_failures),
            2,
            ScoreOutcome::TargetFailure,
        ),
        (
            &other_target,
            aggregate_failures,
            3,
            ScoreOutcome::NodeFailure,
        ),
    ] {
        for added in 0..=limit {
            let id = manager.selection_plan_for_target("score", ctx).entries[0]
                .node
                .id;
            assert_eq!(id != via.id, count + added >= limit, "{ctx:?}");
            if added != limit && count + added < limit {
                report(calibration, true);
            }
        }
    }
}

/// A no-auth SOCKS5 server that relays CONNECT over real sockets, resolving
/// domains through `hosts`, or refuses every request with "connection
/// refused" while `refuse` is set. Records each requested target as written
/// on the wire.
pub(crate) struct Socks5Relay {
    pub(crate) addr: SocketAddr,
    pub(crate) refuse: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Socks5Relay {
    pub(crate) fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

pub(crate) async fn socks5_relay(
    hosts: Vec<(&'static str, SocketAddr)>,
    refuse: bool,
) -> Socks5Relay {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&requests);
    let refuse = Arc::new(AtomicBool::new(refuse));
    let refusing = Arc::clone(&refuse);
    tokio::spawn(async move {
        loop {
            let (mut client, _) = listener.accept().await.unwrap();
            let hosts = hosts.clone();
            let log = Arc::clone(&log);
            let refuse = refusing.load(Ordering::SeqCst);
            tokio::spawn(async move {
                let mut greeting = [0u8; 2];
                client.read_exact(&mut greeting).await.unwrap();
                let mut methods = vec![0u8; greeting[1] as usize];
                client.read_exact(&mut methods).await.unwrap();
                client.write_all(&[5, 0]).await.unwrap();
                let mut head = [0u8; 4];
                client.read_exact(&mut head).await.unwrap();
                let (host, upstream) = match head[3] {
                    1 => {
                        let mut raw = [0u8; 4];
                        client.read_exact(&mut raw).await.unwrap();
                        let port = client.read_u16().await.unwrap();
                        let addr = SocketAddr::from((raw, port));
                        (addr.to_string(), addr)
                    }
                    3 => {
                        let len = client.read_u8().await.unwrap();
                        let mut domain = vec![0u8; len as usize];
                        client.read_exact(&mut domain).await.unwrap();
                        let domain = String::from_utf8(domain).unwrap();
                        let port = client.read_u16().await.unwrap();
                        let (_, upstream) = *hosts
                            .iter()
                            .find(|(name, _)| *name == domain)
                            .expect("test relay knows every domain");
                        (format!("{domain}:{port}"), upstream)
                    }
                    other => panic!("unexpected SOCKS5 address type {other}"),
                };
                log.lock().unwrap().push(host);
                if refuse {
                    client
                        .write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])
                        .await
                        .unwrap();
                    return;
                }
                let mut upstream = TcpStream::connect(upstream).await.unwrap();
                client
                    .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    Socks5Relay {
        addr,
        refuse,
        requests,
    }
}

pub(crate) const TCP_TARGET: &str = "93.184.216.34:80";
pub(crate) const TCP_TARGET_HEADER: [u8; 7] = [1, 93, 184, 216, 34, 0, 80];

pub(crate) async fn mock_legacy_tcp_server<S: AsyncRead + AsyncWrite + Unpin>(
    mut server: S,
    mut expected_target: &[u8],
) {
    let method = "aes-128-gcm";
    let password = "test-password";
    let conf = CipherConf::for_method(method).unwrap();
    let master = ShadowsocksHandler::master_key(password, conf.key_len);

    let mut c2s_salt = vec![0u8; conf.salt_len];
    server.read_exact(&mut c2s_salt).await.unwrap();
    let mut c2s_subkey = vec![0u8; conf.key_len];
    hkdf_sha1_derive(&master, &c2s_salt, &mut c2s_subkey);
    let c2s_cipher = AeadCipher::new(method, &c2s_subkey).unwrap();
    let mut c2s_nonce = vec![0u8; conf.nonce_len];

    let mut s2c_salt = vec![0u8; conf.salt_len];
    rand::rng().fill_bytes(&mut s2c_salt);
    server.write_all(&s2c_salt).await.unwrap();
    let mut s2c_subkey = vec![0u8; conf.key_len];
    hkdf_sha1_derive(&master, &s2c_salt, &mut s2c_subkey);
    let s2c_cipher = AeadCipher::new(method, &s2c_subkey).unwrap();
    let mut s2c_nonce = vec![0u8; conf.nonce_len];

    let mut buf = vec![0u8; 262144];
    let mut carry = 0usize;
    let mut pending_len = None;
    loop {
        let n = server.read(&mut buf[carry..]).await.unwrap();
        if n == 0 {
            return;
        }
        let total = carry + n;
        let (out_len, rest) = decrypt_chunks_in_place(
            &c2s_cipher,
            &mut c2s_nonce,
            &mut pending_len,
            &mut buf,
            total,
            conf.tag_len,
        )
        .unwrap();
        if out_len > 0 {
            let start = expected_target.len().min(out_len);
            assert_eq!(&buf[..start], &expected_target[..start], "target address");
            expected_target = &expected_target[start..];
            if start < out_len {
                let upper: Vec<u8> = buf[start..out_len]
                    .iter()
                    .map(|b| b.to_ascii_uppercase())
                    .collect();
                let mut sealed = Vec::new();
                seal_chunks_into(&s2c_cipher, &mut s2c_nonce, &upper, &mut sealed).unwrap();
                server.write_all(&sealed).await.unwrap();
            }
        }
        if rest > 0 {
            buf.copy_within(out_len..out_len + rest, 0);
        }
        carry = rest;
    }
}

/// Writes ~1MB in 8 uneven writes and expects it back uppercased.
pub(crate) async fn assert_legacy_bulk_echo<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
) {
    let payload: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
    let mut off = 0;
    for chunk in [3usize, 65536, 17, 262144, 999, 400_000, 131071, 271_329] {
        let end = (off + chunk).min(payload.len());
        stream.write_all(&payload[off..end]).await.unwrap();
        off = end;
    }
    assert_eq!(off, payload.len());

    let mut received = vec![0u8; payload.len()];
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        stream.read_exact(&mut received),
    )
    .await
    .expect("echo timed out")
    .unwrap();
    let expected: Vec<u8> = payload.iter().map(|b| b.to_ascii_uppercase()).collect();
    assert_eq!(received, expected);
}

pub(crate) fn forbid_ech_lookup(message: &'static str) {
    struct Forbidden(&'static str);
    impl crate::bootstrap::EchResolver for Forbidden {
        fn lookup(&self, _: &str) -> std::io::Result<Option<crate::bootstrap::EchLookup>> {
            panic!("{}", self.0)
        }
    }
    crate::bootstrap::set_ech_resolver(Some(Arc::new(Forbidden(message))));
}

/// Build a DNS response carrying one HTTPS (65) answer for the query's
/// question, with the given priority and `ech` SvcParam (or none).
pub(crate) fn make_https_response(
    query: &[u8],
    priority: u16,
    ech: Option<&[u8]>,
    ttl: u32,
) -> Vec<u8> {
    let mut resp = query.to_vec();
    resp[2..4].copy_from_slice(&[0x81, 0x80]);
    resp[6..8].copy_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&[0xc0, 0x0c, 0, 65, 0, 1]); // question owner, HTTPS, IN
    resp.extend_from_slice(&ttl.to_be_bytes());
    let mut rdata = priority.to_be_bytes().to_vec();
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

pub(crate) fn assert_ech_capability_refusal(error: &anyhow::Error) {
    use crate::fault::{FaultOrigin, FaultPhase, HealthEffect, LocalRefusal, local_refusal};
    let message = format!("{error:#}");
    assert!(
        message.contains("ECH query_server_name requires dns.ech_upstream"),
        "{message}"
    );
    assert_eq!(
        local_refusal(error.as_ref()),
        Some(LocalRefusal::Capability)
    );
    let origin = FaultOrigin::from_error(error, FaultPhase::PreSetup);
    assert_eq!(
        origin,
        FaultOrigin::LocalRefusal {
            kind: LocalRefusal::Capability
        }
    );
    assert_eq!(
        origin.to_score_outcome(),
        crate::group::ScoreOutcome::Rejected
    );
    assert_eq!(origin.bare_health_effect(), HealthEffect::None);
    assert_eq!(
        crate::proxy::dial_failure_scope(error.as_ref()),
        crate::proxy::DialFailureScope::LocalRejection
    );
}
