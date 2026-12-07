use super::*;
use crate::dns::forwarder::{DnsForwarder, DnsUpstreamPool};
use crate::routing::Router;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpSocket, TcpStream};

#[cfg(feature = "dns-syslog")]
mod syslog;

struct FixedAddressUpstream {
    address: [u8; 4],
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl DnsUpstreamPool for FixedAddressUpstream {
    async fn query(&self, _name: &str, raw: &[u8]) -> anyhow::Result<Vec<u8>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(a_response(raw, self.address))
    }
}

struct TestRuntimeTransport;

#[async_trait::async_trait]
impl crate::dns::runtime::RuntimeTransport for TestRuntimeTransport {
    async fn close(&self) {}
}

fn a_response(query: &[u8], address: [u8; 4]) -> Vec<u8> {
    let mut response = query.to_vec();
    response[2] = 0x81;
    response[3] = 0x80;
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&[
        0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, address[0], address[1], address[2], address[3],
    ]);
    response
}
fn forwarder_with_config(
    address: [u8; 4],
    config: &honk_config::dns::DnsConfig,
) -> (Arc<DnsForwarder>, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let upstream = Arc::new(FixedAddressUpstream {
        address,
        calls: Arc::clone(&calls),
    });
    let router = Arc::new(
        crate::dns::routing::DnsRouter::new_from_dns_config(config).expect("test DNS router"),
    );
    let forwarder = Arc::new(
        DnsForwarder::new(
            upstream,
            Arc::new(tokio::sync::Mutex::new(crate::dns::cache::DnsCache::new(
                16,
            ))),
            router,
        )
        .with_cache_enabled(false),
    );
    (forwarder, calls)
}

fn forwarder(address: [u8; 4]) -> (Arc<DnsForwarder>, Arc<AtomicUsize>) {
    forwarder_with_config(address, &honk_config::dns::DnsConfig::default())
}
pub(in crate::control) fn controller_with_config(
    address: [u8; 4],
    config: &honk_config::dns::DnsConfig,
    udp_query_limit: usize,
) -> (Arc<DnsController>, Arc<AtomicUsize>) {
    let (forwarder, calls) = forwarder_with_config(address, config);
    let controller = Arc::new(DnsController::new(
        forwarder,
        Arc::new(tokio::sync::RwLock::new(Box::new(
            crate::ebpf::mock::MockEbpfBackend::new(),
        ))),
        Arc::new(tokio::sync::RwLock::new(
            Router::new(&[], "direct").expect("test traffic router"),
        )),
        udp_query_limit,
    ));
    (controller, calls)
}

pub(in crate::control) fn controller(address: [u8; 4]) -> (Arc<DnsController>, Arc<AtomicUsize>) {
    controller_with_config(address, &honk_config::dns::DnsConfig::default(), 256)
}
pub(in crate::control) fn start_listener(
    bind: &str,
    controller: Arc<DnsController>,
) -> (DnsListener, SocketAddr, Arc<DrainTracker>) {
    start_listener_with_connection_limit(bind, controller, 16)
}

fn start_listener_with_connection_limit(
    bind: &str,
    controller: Arc<DnsController>,
    connection_permits: usize,
) -> (DnsListener, SocketAddr, Arc<DrainTracker>) {
    let endpoint = DnsBindEndpoint::parse(bind).expect("dns.bind endpoint");
    let bound = BoundDnsListener::bind(&endpoint, None).expect("bind standalone DNS");
    let address = bound.local_addr();
    let drain = Arc::new(DrainTracker::new().with_drain_timeout(Duration::from_millis(20)));
    let listener = bound
        .spawn(
            controller,
            Arc::new(Semaphore::new(connection_permits)),
            Arc::new(StatsManager::new()),
            Arc::clone(&drain),
            None,
            crate::control::PublishedGenerationHandle::for_config(Default::default()),
            ScopeId::HOST,
        )
        .expect("spawn standalone DNS");
    (listener, address, drain)
}

pub(in crate::control) async fn stop_listener(listener: &mut DnsListener, drain: &DrainTracker) {
    listener.stop_accepting();
    drain.drain().await.expect("drain standalone DNS");
    listener
        .abort_and_join()
        .await
        .expect("join standalone DNS");
    assert_eq!(
        drain.active_count(),
        0,
        "abort_and_join returned before listener children terminated"
    );
}

pub(in crate::control) fn query(domain: &str, txid: u16) -> Vec<u8> {
    let mut query = crate::dns::forwarder::build_dns_query(domain, 1);
    query[..2].copy_from_slice(&txid.to_be_bytes());
    query
}

fn multi_query(first: &str, second: &str, txid: u16) -> Vec<u8> {
    let mut wire = query(first, txid);
    let second = query(second, txid);
    wire[4..6].copy_from_slice(&2u16.to_be_bytes());
    wire.extend_from_slice(&second[12..]);
    wire
}

pub(in crate::control) async fn udp_exchange(address: SocketAddr, query: &[u8]) -> Vec<u8> {
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind UDP client");
    client
        .send_to(query, address)
        .await
        .expect("send UDP query");
    let mut response = [0u8; 512];
    let length = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut response))
        .await
        .expect("UDP response timeout")
        .expect("receive UDP response");
    response[..length].to_vec()
}

pub(in crate::control) async fn read_tcp_frame(stream: &mut TcpStream) -> Vec<u8> {
    let mut response = Vec::new();
    crate::dns::transport::read_length_prefixed_into(
        stream,
        &mut response,
        Some(Duration::from_secs(2)),
    )
    .await
    .expect("read TCP DNS response");
    response
}

#[test]
fn selected_transports_and_dual_port_zero_are_exact() {
    let udp_endpoint = DnsBindEndpoint::parse("udp://127.0.0.1:0").unwrap();
    let udp = BoundDnsListener::bind(&udp_endpoint, None).unwrap();
    assert!(udp.has_udp());
    assert!(!udp.has_tcp());
    drop(udp);

    let tcp_endpoint = DnsBindEndpoint::parse("tcp://127.0.0.1:0").unwrap();
    let tcp = BoundDnsListener::bind(&tcp_endpoint, None).unwrap();
    assert!(tcp.has_tcp());
    assert!(!tcp.has_udp());
    drop(tcp);

    let dual_endpoint = DnsBindEndpoint::parse("tcp+udp://127.0.0.1:0").unwrap();
    let dual = BoundDnsListener::bind(&dual_endpoint, None).unwrap();
    assert!(dual.has_tcp());
    assert!(dual.has_udp());
    assert_eq!(dual.tcp_local_addr(), dual.udp_local_addr());
    assert_ne!(dual.local_addr().port(), 0);
}

#[test]
fn prepared_bind_retains_resolved_candidates_and_transports() {
    let mut config = honk_config::Config::default();
    assert!(
        crate::control::packet_endpoint::PacketEndpoints::prepare_dns_bind(&config)
            .unwrap()
            .is_none()
    );
    config.dns.bind = "tcp+udp://localhost:0".into();
    let prepared = crate::control::packet_endpoint::PacketEndpoints::prepare_dns_bind(&config)
        .unwrap()
        .unwrap();
    assert_eq!(
        prepared.endpoint,
        config.dns.bind_endpoint().unwrap().unwrap()
    );
    assert!(!prepared.candidates.is_empty());
    assert!(
        prepared
            .candidates
            .iter()
            .all(|address| address.port() == 0)
    );
    let retained = PreparedDnsBind {
        endpoint: DnsBindEndpoint::parse("tcp+udp://never-resolve.invalid:0").unwrap(),
        candidates: vec!["127.0.0.1:0".parse().unwrap()],
    };
    let bound = BoundDnsListener::bind_prepared(&retained, None).unwrap();
    assert!(bound.has_tcp() && bound.has_udp());
    assert_eq!(bound.tcp_local_addr(), bound.udp_local_addr());
    assert!(bound.local_addr().ip().is_loopback());
}

#[test]
fn standalone_listener_capacities_and_profiles_are_exact() {
    assert_eq!(standalone_tcp_capacity(0), 0);
    assert_eq!(standalone_tcp_capacity(1), 1);
    assert_eq!(standalone_tcp_capacity(8), 2);

    let mut wire = query("large-response.example", 0x5151);
    wire[10..12].copy_from_slice(&1u16.to_be_bytes());
    wire.extend_from_slice(&[0, 0, 41, 0xff, 0xff, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        validate_exact_dns_query(&wire).unwrap().ingress(),
        crate::dns::query::IngressProfile::Udp {
            advertised_size: u16::MAX
        }
    );
    let mut undersized = wire.clone();
    let opt_class = undersized.len() - 8;
    undersized[opt_class..opt_class + 2].copy_from_slice(&1u16.to_be_bytes());
    assert_eq!(
        validate_exact_dns_query(&undersized).unwrap().ingress(),
        crate::dns::query::IngressProfile::Udp { advertised_size: 1 }
    );

    let mut opcode_query = query("opcode.example", 0x5252);
    opcode_query[2..4].copy_from_slice(&0x2900u16.to_be_bytes());
    let opcode_error = minimal_dns_error_response(&opcode_query, 5);
    assert_eq!(
        u16::from_be_bytes([opcode_error[2], opcode_error[3]]) & 0x7800,
        0x2800
    );
}

#[test]
fn dual_bind_failure_releases_first_transport_atomically() {
    // Another test's ephemeral UDP client can take the probed port; a leak
    // fails every attempt, a collision almost never repeats.
    for _ in 0..8 {
        let occupied_tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = occupied_tcp.local_addr().unwrap();
        let endpoint = DnsBindEndpoint::parse(&format!("tcp+udp://{address}")).unwrap();

        assert!(BoundDnsListener::bind(&endpoint, None).is_err());
        if std::net::UdpSocket::bind(address).is_ok() {
            return;
        }
    }
    panic!("failed dual bind must release its first UDP socket");
}

#[test]
fn wildcard_ipv6_sockets_explicitly_enable_dual_stack() {
    let endpoint = DnsBindEndpoint::parse("tcp+udp://:0").unwrap();
    let bound = BoundDnsListener::bind(&endpoint, None).unwrap();
    if bound.local_addr().is_ipv6() {
        assert!(
            !socket2::SockRef::from(bound.tcp.as_ref().unwrap())
                .only_v6()
                .unwrap()
        );
        assert!(
            !socket2::SockRef::from(bound.udp.as_ref().unwrap())
                .only_v6()
                .unwrap()
        );
    }
}

#[tokio::test]
async fn native_log_records_bound_udp_success_and_header_only_refusal() {
    let (controller, _) = controller([192, 0, 2, 10]);
    let api = Arc::new(crate::observe::DnsRecorder::new(
        "bound-log".into(),
        std::sync::Weak::new(),
        true,
    ));
    controller.dns_service().observer.attach(&api);
    let (mut listener, address, drain) =
        start_listener("udp://127.0.0.1:0", Arc::clone(&controller));
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = client.local_addr().unwrap();
    let mut bytes = [0; 512];
    client
        .send_to(&query("accepted.example", 1), address)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), client.recv(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bytes[3] & 15, 0);
    stop_listener(&mut listener, &drain).await;
    let (saturated, _) =
        controller_with_config([192, 0, 2, 10], &honk_config::dns::DnsConfig::default(), 0);
    saturated.dns_service().observer.attach(&api);
    let (mut listener, address, drain) = start_listener("udp://127.0.0.1:0", saturated);
    client
        .send_to(&query("refused.example", 2), address)
        .await
        .unwrap();
    let length = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(length, 12);
    assert_eq!(bytes[3] & 15, 5);
    stop_listener(&mut listener, &drain).await;
    let log = api.view();
    assert_eq!(log.len(), 2);
    assert_eq!(
        crate::dns::response::presentation::answers::status(&log[log.len() - 1].response),
        "REFUSED"
    );
    assert_eq!(log[log.len() - 1].question.name, "refused.example.");
    assert_eq!(
        log[log.len() - 1].source.unwrap().to_string(),
        source.to_string()
    );
    assert_eq!(
        crate::dns::forwarder::extract_answer_ips(&log[log.len() - 2].response)[0].to_string(),
        "192.0.2.10"
    );
}

#[tokio::test]
async fn listener_start_is_not_logged_when_socket_adoption_fails() {
    struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
    impl io::Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer({
            let captured = Arc::clone(&captured);
            move || Capture(Arc::clone(&captured))
        })
        .finish();
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    tcp.set_nonblocking(true).unwrap();
    // epoll refuses a character device, so adopting this "socket" fails.
    let udp = std::net::UdpSocket::from(std::os::fd::OwnedFd::from(
        std::fs::File::open("/dev/null").unwrap(),
    ));
    udp.set_nonblocking(true).unwrap();
    let bound = BoundDnsListener {
        local_addr: tcp.local_addr().unwrap(),
        tcp: Some(tcp),
        udp: Some(udp),
    };
    let (controller, _) = controller([192, 0, 2, 10]);

    let result = tracing::subscriber::with_default(subscriber, || {
        bound.spawn(
            controller,
            Arc::new(Semaphore::new(16)),
            Arc::new(StatsManager::new()),
            Arc::new(DrainTracker::new()),
            None,
            crate::control::PublishedGenerationHandle::for_config(Default::default()),
            ScopeId::HOST,
        )
    });

    assert!(result.is_err());
    let logs = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
    assert!(!logs.contains("Standalone DNS listener started"), "{logs}");
}

#[tokio::test]
async fn udp_listener_routes_query_and_reports_malformed_and_admission_errors() {
    let (controller, calls) = controller([192, 0, 2, 10]);
    let (mut listener, address, drain) =
        start_listener("udp://127.0.0.1:0", Arc::clone(&controller));

    let valid = query("udp.example", 0x1010);
    let response = udp_exchange(address, &valid).await;
    assert_eq!(&response[..2], &valid[..2]);
    assert!(response.windows(4).any(|window| window == [192, 0, 2, 10]));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let multi = multi_query("first.multi.example", "second.multi.example", 0x1110);
    let response = udp_exchange(address, &multi).await;
    assert_eq!(response[3] & 0x0f, 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let mut malformed = query("malformed.example", 0x2020);
    malformed[4..6].copy_from_slice(&2u16.to_be_bytes());
    let response = udp_exchange(address, &malformed).await;
    assert_eq!(response[3] & 0x0f, 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    stop_listener(&mut listener, &drain).await;

    let (saturated_controller, saturated_calls) =
        controller_with_config([192, 0, 2, 10], &honk_config::dns::DnsConfig::default(), 0);
    let (mut saturated, saturated_address, saturated_drain) =
        start_listener("udp://127.0.0.1:0", saturated_controller);
    let refused = udp_exchange(saturated_address, &query("busy.example", 0x3030)).await;
    assert_eq!(refused[3] & 0x0f, 5);
    assert_eq!(saturated_calls.load(Ordering::SeqCst), 0);
    stop_listener(&mut saturated, &saturated_drain).await;
}
#[tokio::test]
async fn standalone_listeners_route_by_exact_peer_source() {
    let mut config = honk_config::dns::DnsConfig::default();
    config.routing.request.rules = vec![honk_config::dns::DnsRequestRule {
        conditions: vec![honk_config::dns::DnsCond::Sip {
            not: false,
            cidrs: vec!["127.0.0.42/32".into()],
        }],
        action: honk_config::dns::DnsRequestAction::Upstream("default".into()),
    }];
    config.routing.request.fallback = honk_config::dns::DnsRequestAction::Reject;
    let (controller, calls) = controller_with_config([192, 0, 2, 30], &config, 256);
    let (mut listener, address, drain) = start_listener("tcp+udp://127.0.0.1:0", controller);

    let udp_client = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 42), 0))
        .await
        .expect("bind source-routed UDP client");
    udp_client
        .send_to(&query("udp-source.example", 0x4040), address)
        .await
        .expect("send source-routed UDP query");
    let mut udp_response = [0u8; 512];
    let udp_length =
        tokio::time::timeout(Duration::from_secs(2), udp_client.recv(&mut udp_response))
            .await
            .expect("source-routed UDP response timeout")
            .expect("receive source-routed UDP response");
    assert!(
        udp_response[..udp_length]
            .windows(4)
            .any(|window| window == [192, 0, 2, 30])
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let rejected_udp = udp_exchange(address, &query("udp-fallback.example", 0x4041)).await;
    assert_eq!(u16::from_be_bytes([rejected_udp[6], rejected_udp[7]]), 0);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let tcp_socket = TcpSocket::new_v4().expect("create source-routed TCP socket");
    tcp_socket
        .bind(SocketAddr::new(Ipv4Addr::new(127, 0, 0, 42).into(), 0))
        .expect("bind source-routed TCP client");
    let mut tcp_client = tcp_socket
        .connect(address)
        .await
        .expect("connect source-routed TCP client");
    let tcp_query = query("tcp-source.example", 0x4042);
    crate::dns::transport::write_length_prefixed(&mut tcp_client, &tcp_query)
        .await
        .expect("write source-routed TCP query");
    let tcp_response = read_tcp_frame(&mut tcp_client).await;
    assert!(
        tcp_response
            .windows(4)
            .any(|window| window == [192, 0, 2, 30])
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    drop(tcp_client);

    let mut rejected_tcp = TcpStream::connect(address)
        .await
        .expect("connect fallback TCP client");
    let rejected_query = query("tcp-fallback.example", 0x4043);
    crate::dns::transport::write_length_prefixed(&mut rejected_tcp, &rejected_query)
        .await
        .expect("write fallback TCP query");
    let rejected_response = read_tcp_frame(&mut rejected_tcp).await;
    assert_eq!(
        u16::from_be_bytes([rejected_response[6], rejected_response[7]]),
        0
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    stop_listener(&mut listener, &drain).await;
}

#[tokio::test]
async fn wildcard_udp_reply_uses_the_queried_local_address() {
    let (controller, _) = controller([192, 0, 2, 20]);
    let (mut listener, address, drain) = start_listener("udp://0.0.0.0:0", controller);
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind UDP client");
    let destination = SocketAddr::new(Ipv4Addr::new(127, 0, 0, 2).into(), address.port());
    client
        .send_to(&query("reply-source.example", 0x4141), destination)
        .await
        .expect("send wildcard UDP query");

    let mut response = [0u8; 512];
    let (_, response_source) =
        tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut response))
            .await
            .expect("wildcard UDP response timeout")
            .expect("receive wildcard UDP response");
    assert_eq!(response_source.ip(), destination.ip());

    stop_listener(&mut listener, &drain).await;
}

#[tokio::test]
async fn tcp_listener_serves_persistent_frames_and_closes_malformed_connections() {
    let (controller, calls) = controller([198, 51, 100, 11]);
    let (mut listener, address, drain) = start_listener("tcp://127.0.0.1:0", controller);
    let mut client = TcpStream::connect(address).await.expect("connect TCP DNS");

    for (domain, txid) in [("first.example", 0x1111), ("second.example", 0x2222)] {
        let query = query(domain, txid);
        crate::dns::transport::write_length_prefixed(&mut client, &query)
            .await
            .expect("write TCP DNS query");
        let response = read_tcp_frame(&mut client).await;
        assert_eq!(&response[..2], &query[..2]);
        assert!(
            response
                .windows(4)
                .any(|window| window == [198, 51, 100, 11])
        );
    }

    let multi = multi_query("first.tcp.multi", "second.tcp.multi", 0x3333);
    crate::dns::transport::write_length_prefixed(&mut client, &multi)
        .await
        .expect("write multi-question TCP DNS query");
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut byte))
        .await
        .expect("multi-question TCP close timeout")
        .expect("read multi-question TCP close");
    assert_eq!(read, 0);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    drop(client);

    let mut malformed_client = TcpStream::connect(address)
        .await
        .expect("connect malformed TCP DNS");
    crate::dns::transport::write_length_prefixed(&mut malformed_client, &[0u8; 12])
        .await
        .expect("write malformed TCP DNS frame");
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), malformed_client.read(&mut byte))
        .await
        .expect("malformed TCP close timeout")
        .expect("read malformed TCP close");
    assert_eq!(read, 0);

    stop_listener(&mut listener, &drain).await;
}

#[tokio::test]
async fn tcp_listener_preserves_global_connection_capacity() {
    let (controller, _) = controller([203, 0, 113, 20]);
    let (mut listener, address, drain) =
        start_listener_with_connection_limit("tcp://127.0.0.1:0", controller, 4);
    let first = TcpStream::connect(address)
        .await
        .expect("connect first idle TCP DNS client");
    tokio::time::timeout(Duration::from_secs(1), async {
        while drain.active_count() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("first standalone TCP connection must be tracked");

    let mut second = TcpStream::connect(address)
        .await
        .expect("connect excess TCP DNS client");
    let mut byte = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), second.read(&mut byte))
        .await
        .expect("excess TCP DNS close timeout")
        .expect("read excess TCP DNS close");
    assert_eq!(read, 0);
    assert_eq!(drain.active_count(), 1);

    drop(first);
    stop_listener(&mut listener, &drain).await;
}

#[tokio::test]
async fn shutdown_releases_listener_address_for_rebind() {
    let (controller, _) = controller([203, 0, 113, 12]);
    // A freed ephemeral port can be taken before the rebind below. A loopback
    // address of its own keeps it off the shared 127.0.0.1 port pool; wildcard
    // binds elsewhere can still take it, so this narrows the race only.
    let (mut listener, address, drain) = start_listener("tcp+udp://127.0.0.77:0", controller);
    let mut closed_client = TcpStream::connect(address)
        .await
        .expect("connect malformed TCP DNS client");
    let multi = multi_query("restart.first", "restart.second", 0x5252);
    crate::dns::transport::write_length_prefixed(&mut closed_client, &multi)
        .await
        .expect("write rejected TCP DNS query");
    let mut byte = [0u8; 1];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), closed_client.read(&mut byte))
            .await
            .expect("rejected TCP close timeout")
            .expect("read rejected TCP close"),
        0
    );
    drop(closed_client);
    let _idle_client = TcpStream::connect(address)
        .await
        .expect("connect idle TCP DNS client");
    tokio::time::timeout(Duration::from_secs(1), async {
        while drain.active_count() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("listener must track the idle TCP connection");
    stop_listener(&mut listener, &drain).await;

    let endpoint = DnsBindEndpoint::parse(&format!("tcp+udp://{address}")).unwrap();
    let rebound = BoundDnsListener::bind(&endpoint, None)
        .expect("joined listener supervisors must release both sockets");
    assert_eq!(rebound.tcp_local_addr(), Some(address));
    assert_eq!(rebound.udp_local_addr(), Some(address));
}

#[tokio::test]
async fn listener_queries_acquire_the_newly_published_runtime() {
    let (controller, first_calls) = controller([192, 0, 2, 1]);
    let (mut listener, address, drain) =
        start_listener("udp://127.0.0.1:0", Arc::clone(&controller));

    let first = udp_exchange(address, &query("before.example", 0x4141)).await;
    assert!(first.windows(4).any(|window| window == [192, 0, 2, 1]));
    assert_eq!(first_calls.load(Ordering::SeqCst), 1);

    let (replacement_forwarder, replacement_calls) = forwarder([192, 0, 2, 2]);
    let provider = controller.runtime_provider();
    let (generation, projection) = {
        let current = provider.current();
        (
            current.generation().get().saturating_add(1),
            Arc::clone(current.routing_projection()),
        )
    };
    provider.publish(crate::dns::runtime::DnsRuntime::new(
        crate::dns::runtime::DnsRuntimeParts {
            generation: crate::dns::runtime::RuntimeGeneration::new(generation),
            forwarder: replacement_forwarder,
            routing_projection: projection,
            outbound_runtime: None,
            transport: Arc::new(TestRuntimeTransport),
        },
    ));

    let second = udp_exchange(address, &query("after.example", 0x4242)).await;
    assert!(second.windows(4).any(|window| window == [192, 0, 2, 2]));
    assert_eq!(first_calls.load(Ordering::SeqCst), 1);
    assert_eq!(replacement_calls.load(Ordering::SeqCst), 1);

    stop_listener(&mut listener, &drain).await;
}

#[tokio::test]
async fn supervisor_panic_is_a_listener_shutdown_failure() {
    // Another test's ephemeral socket can take the released port before the
    // rebind; a leaked socket fails every attempt, a collision almost never repeats.
    for _ in 0..8 {
        let (controller, _) = controller([203, 0, 113, 12]);
        let (mut listener, address, drain) = start_listener("tcp+udp://127.0.0.1:0", controller);
        listener
            .supervisors
            .spawn(async { panic!("DNS supervisor failed") });
        assert!(listener.abort_and_join().await.is_err());
        assert_eq!(drain.active_count(), 0);
        let endpoint = DnsBindEndpoint::parse(&format!("tcp+udp://{address}")).unwrap();
        if BoundDnsListener::bind(&endpoint, None).is_ok() {
            return;
        }
    }
    panic!("failed shutdown must still join healthy supervisors");
}

#[tokio::test]
async fn query_start_spawns_only_unfinished_work_and_retains_panics() {
    let (phase_tx, phase) = watch::channel(ListenerPhase::Running);
    let mut children = JoinSet::new();
    let mut failure = None;

    start_query(&mut children, &phase, &mut failure, Box::pin(async {})).await;
    assert!(children.is_empty(), "a ready answer needs no child task");

    let (release, wait) = tokio::sync::oneshot::channel::<()>();
    let pending = Box::pin(async move {
        let _ = wait.await;
    });
    start_query(&mut children, &phase, &mut failure, pending).await;
    assert_eq!(children.len(), 1, "unfinished work must stay joined");
    release.send(()).unwrap();
    children.join_next().await.unwrap().unwrap();

    phase_tx.send(ListenerPhase::Abort).unwrap();
    let guard = Arc::new(());
    let held = Arc::clone(&guard);
    let stalled = Box::pin(async move {
        let _held = held;
        std::future::pending::<()>().await;
    });
    start_query(&mut children, &phase, &mut failure, stalled).await;
    assert!(children.is_empty());
    assert_eq!(
        Arc::strong_count(&guard),
        1,
        "aborted unfinished work must release what it owns"
    );

    assert!(failure.is_none());
    let panicking = Box::pin(async {
        panic!("standalone query failed");
    });
    start_query(&mut children, &phase, &mut failure, panicking).await;
    assert!(failure.is_some(), "a query panic must fail teardown");
}

#[tokio::test]
async fn packet_scoped_bound_dns_keeps_udp_and_each_tcp_frame_current() {
    use crate::control::netstack::{PacketScope, RuntimeLimits};
    use crate::dns::runtime::{
        DnsRuntime, DnsRuntimeParts, DnsServiceProvider, RoutingProjectionSnapshot,
        RuntimeGeneration,
    };
    use honk_config::routing::{RoutingCondition, RoutingOutbound, RoutingRule};

    tokio::time::timeout(Duration::from_secs(10), async {
        let router = Arc::new(
            Router::new(
                &[RoutingRule {
                    name: "packet-domain".into(),
                    condition: RoutingCondition {
                        domain_suffix: vec!["example.com".into()],
                        ..Default::default()
                    },
                    outbound: RoutingOutbound::Simple("block".into()),
                    priority: 0,
                    must: false,
                    mark: None,
                }],
                "direct",
            )
            .unwrap(),
        );
        let projection = Arc::new(RoutingProjectionSnapshot::new(1, Arc::clone(&router)));
        let (first_forwarder, _) = forwarder([192, 0, 2, 10]);
        let provider = Arc::new(DnsServiceProvider::new(DnsRuntime::new(DnsRuntimeParts {
            generation: RuntimeGeneration::new(1),
            forwarder: first_forwarder,
            routing_projection: Arc::clone(&projection),
            outbound_runtime: None,
            transport: Arc::new(TestRuntimeTransport),
        })));
        let controller = Arc::new(DnsController::new_with_runtime(
            Arc::clone(&provider),
            Arc::new(tokio::sync::RwLock::new(Box::new(
                crate::ebpf::mock::MockEbpfBackend::new(),
            ))),
            16,
        ));
        let budget = honk_netstack::MemoryBudget::new(16 << 20);
        let pairs: Vec<_> = (0..2)
            .map(|_| {
                let mut config = honk_netstack::Config::new([61; 32]);
                config.mode = honk_netstack::Mode::Transparent {
                    exclude: Default::default(),
                };
                config.max_flows = 1;
                config.memory_limit = 2 << 20;
                PacketScope::new(
                    config,
                    Arc::clone(&budget),
                    RuntimeLimits {
                        max_slots: 1,
                        control_frames: 1,
                        bulk_frames: 1,
                        max_waiters: 1,
                    },
                    std::time::Instant::now(),
                )
                .unwrap()
            })
            .collect();
        let scopes: Vec<_> = pairs.iter().map(|pair| pair.0.clone()).collect();
        controller.register_packet_scopes(&scopes).unwrap();
        let fact_scope = scopes[0].scope();
        let bound = BoundDnsListener::bind(
            &DnsBindEndpoint::parse("tcp+udp://127.0.0.1:0").unwrap(),
            None,
        )
        .unwrap();
        let address = bound.local_addr();
        let drain = Arc::new(DrainTracker::new().with_drain_timeout(Duration::from_millis(20)));
        let mut listener = bound
            .spawn(
                Arc::clone(&controller),
                Arc::new(Semaphore::new(16)),
                Arc::new(StatsManager::new()),
                Arc::clone(&drain),
                None,
                crate::control::PublishedGenerationHandle::for_config(Default::default()),
                fact_scope,
            )
            .unwrap();
        let mut tcp = TcpStream::connect(address).await.unwrap();
        for (generation, expected) in [(1, [192, 0, 2, 10]), (2, [192, 0, 2, 11])] {
            if generation == 2 {
                let (replacement, _) = forwarder(expected);
                provider.publish(DnsRuntime::new(DnsRuntimeParts {
                    generation: RuntimeGeneration::new(generation),
                    forwarder: replacement,
                    routing_projection: Arc::clone(&projection),
                    outbound_runtime: None,
                    transport: Arc::new(TestRuntimeTransport),
                }));
            }
            let udp_answer =
                udp_exchange(address, &query("udp.example.com", generation as u16)).await;
            assert!(udp_answer.ends_with(&expected));
            crate::dns::transport::write_length_prefixed(
                &mut tcp,
                &query("tcp.example.com", generation as u16),
            )
            .await
            .unwrap();
            assert!(read_tcp_frame(&mut tcp).await.ends_with(&expected));
            let ip = IpAddr::V4(Ipv4Addr::from(expected));
            let bitmap = controller
                .packet_domain_bitmap(fact_scope, ip, &router, 1)
                .unwrap()
                .bitmap
                .unwrap();
            assert_ne!(bitmap.bitmap[0], 0);
            assert!(
                controller
                    .packet_domain_bitmap(scopes[1].scope(), ip, &router, 1)
                    .unwrap()
                    .bitmap
                    .is_none()
            );
            assert!(
                controller
                    .routing_projection()
                    .project(&projection)
                    .is_empty()
            );
        }
        provider.begin_pause();
        crate::dns::transport::write_length_prefixed(&mut tcp, &query("paused.example.com", 3))
            .await
            .unwrap();
        assert_eq!(read_tcp_frame(&mut tcp).await[3] & 15, 5);
        assert_eq!(
            udp_exchange(address, &query("paused.example.com", 4)).await[3] & 15,
            5
        );
        drop(tcp);
        stop_listener(&mut listener, &drain).await;
        provider.finish_pause().await.unwrap();
        controller.shutdown(Duration::from_secs(1)).await;
    })
    .await
    .expect("bound DNS must use its registered scope and current per-frame admission");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn host_bound_dns_serves_offline_and_learns_live_loopback_queries() {
    use crate::control::netstack::auxiliary_scope;
    use crate::dns::runtime::{
        DnsRuntime, DnsRuntimeParts, DnsServiceProvider, RoutingProjectionSnapshot,
        RuntimeGeneration,
    };

    let router = Arc::new(
        Router::from_config(
            &honk_config::parser::parse_dae_config(
                "routing { domain(suffix: example.com) -> block\n fallback: direct }",
            )
            .unwrap()
            .routing,
        )
        .unwrap(),
    );
    let expected = [192, 0, 2, 53];
    let (forwarder, _) = forwarder(expected);
    let controller = Arc::new(DnsController::new_with_runtime(
        Arc::new(DnsServiceProvider::new(DnsRuntime::new(DnsRuntimeParts {
            generation: RuntimeGeneration::new(1),
            forwarder,
            routing_projection: Arc::new(RoutingProjectionSnapshot::new(1, Arc::clone(&router))),
            outbound_runtime: None,
            transport: Arc::new(TestRuntimeTransport),
        }))),
        Arc::new(tokio::sync::RwLock::new(Box::new(
            crate::ebpf::mock::MockEbpfBackend::new(),
        ))),
        16,
    ));
    let budget = honk_netstack::MemoryBudget::new(8 << 20);
    let (port, owner) = auxiliary_scope(1500, &budget).unwrap();
    let shared = ScopeId::allocate().unwrap();
    let standalone = ScopeId::allocate().unwrap();
    let ports = std::slice::from_ref(&port);
    let projection = controller.routing_projection();
    projection
        .register_host_scopes(shared, standalone, ports, &budget)
        .unwrap();
    controller.register_packet_scopes(ports).unwrap();

    let scopes = controller.listener_query_scopes(standalone);
    for peer in ["127.0.0.2:1234", "[::1]:1234", "[::ffff:127.0.0.1]:1234"] {
        assert_eq!(peer_query_scope(peer.parse().unwrap(), scopes), scopes.1);
    }
    for peer in [
        "192.0.2.1:1234",
        "[::ffff:192.0.2.1]:1234",
        "[::127.0.0.1]:1234",
    ] {
        assert_eq!(peer_query_scope(peer.parse().unwrap(), scopes), scopes.0);
    }

    let bound = BoundDnsListener::bind(
        &DnsBindEndpoint::parse("tcp+udp://127.0.0.1:0").unwrap(),
        None,
    )
    .unwrap();
    let address = bound.local_addr();
    let drain = Arc::new(DrainTracker::new().with_drain_timeout(Duration::from_millis(20)));
    let mut listener = bound
        .spawn(
            Arc::clone(&controller),
            Arc::new(Semaphore::new(16)),
            Arc::new(StatsManager::new()),
            Arc::clone(&drain),
            None,
            crate::control::PublishedGenerationHandle::for_config(Default::default()),
            standalone,
        )
        .unwrap();
    let learned = |scope| {
        controller
            .packet_domain_bitmap(scope, expected.into(), &router, 1)
            .unwrap()
            .bitmap
            .is_some()
    };
    let mut tcp = TcpStream::connect(address).await.unwrap();
    let exchange_tcp = async |stream: &mut TcpStream, id| {
        crate::dns::transport::write_length_prefixed(stream, &query("tcp.example.com", id))
            .await
            .unwrap();
        read_tcp_frame(stream).await
    };
    assert!(exchange_tcp(&mut tcp, 1).await.ends_with(&expected));
    assert!(
        udp_exchange(address, &query("udp.example.com", 2))
            .await
            .ends_with(&expected)
    );
    assert!(!learned(standalone));

    let mut driver = owner.hand_off();
    driver.resume_auxiliary(1500, || true).unwrap();
    projection
        .set_host_binding(port.scope(), port.binding(), true)
        .unwrap();
    assert!(!learned(shared));
    assert!(
        udp_exchange(address, &query("udp.example.com", 3))
            .await
            .ends_with(&expected)
    );
    assert!(learned(port.scope()));
    projection
        .set_host_binding(port.scope(), port.binding(), false)
        .unwrap();
    assert!(exchange_tcp(&mut tcp, 4).await.ends_with(&expected));

    driver.begin_auxiliary_pause().unwrap();
    driver.drain_auxiliary().await.unwrap();
    driver.resume_auxiliary(1500, || true).unwrap();
    projection
        .set_host_binding(port.scope(), port.binding(), true)
        .unwrap();
    assert!(!learned(shared));
    assert!(exchange_tcp(&mut tcp, 5).await.ends_with(&expected));
    assert!(learned(shared));
    assert!(!learned(standalone));

    drop(tcp);
    stop_listener(&mut listener, &drain).await;
    projection
        .set_host_binding(port.scope(), port.binding(), false)
        .unwrap();
    drop(driver);
    owner.shutdown().await;
    controller.shutdown(Duration::from_secs(1)).await;
}

#[cfg(all(target_os = "linux", feature = "packet-ebpf"))]
#[test]
#[ignore = "requires the disposable kernel VM gate and SO_MARK privileges"]
fn tun_prepared_listener_marks_tcp_udp_and_accepted_sockets() {
    std::thread::spawn(|| {
        crate::test_support::netns::enter_with_loopback().unwrap();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                for endpoint in ["tcp+udp://127.0.0.1:0", "tcp+udp://[::1]:0"] {
                    let prepared =
                        PreparedDnsBind::new(DnsBindEndpoint::parse(endpoint).unwrap()).unwrap();
                    let mut bound =
                        BoundDnsListener::bind_prepared(&prepared, Some(0x100)).unwrap();
                    assert_eq!(
                        socket2::SockRef::from(bound.tcp.as_ref().unwrap())
                            .mark()
                            .unwrap(),
                        0x100
                    );
                    assert_eq!(
                        socket2::SockRef::from(bound.udp.as_ref().unwrap())
                            .mark()
                            .unwrap(),
                        0x100
                    );
                    let address = bound.local_addr();
                    let listener = TcpListener::from_std(bound.tcp.take().unwrap()).unwrap();
                    let (client, accepted) =
                        tokio::join!(TcpStream::connect(address), listener.accept());
                    let client = client.unwrap();
                    let (accepted, _) = accepted.unwrap();
                    assert_eq!(socket2::SockRef::from(&accepted).mark().unwrap(), 0x100);
                    drop((client, accepted));
                }
            });
    })
    .join()
    .unwrap();
}
