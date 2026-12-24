use super::wire::{
    AUTH_PADDING_MAX, AUTH_PADDING_MIN, FRAME_TYPE_TCP_REQUEST, HEADER_AUTH, HEADER_CC_RX,
    HEADER_PADDING, HEADER_UDP, MAX_ADDRESS_LENGTH, MAX_FIELD_SECTION, MAX_PADDING_LENGTH,
    STATUS_AUTH_OK, URL_HOST, URL_PATH, decode_udp_message, encode_tcp_request, encode_udp_message,
    fragment_udp_message, random_padding, read_varint_stream, skip_bytes, write_varint,
};
use super::*;
use crate::quic::{UdpFilter as _, testutil::ServerEndpoint as Endpoint};
use crate::quic::{recv_read_exact as read_exact, testutil};
use std::time::Instant;

use std::sync::atomic::AtomicBool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

mod chain_failure;

impl Hysteria2Handler {
    pub(crate) fn salamander_filter() -> Box<dyn crate::quic::UdpFilter> {
        Box::new(Hy2PacketFilter::new(
            Some(TEST_PASSWORD.as_bytes().into()),
            None,
        ))
    }
}

pub(super) const TEST_PASSWORD: &str = "hy2-test-password";

pub(super) fn test_node(port: u16, password: &str) -> Node {
    Node {
        name: "hy2-test".to_string(),
        host: "127.0.0.1".to_string(),
        address: format!("127.0.0.1:{port}"),
        port,
        outbound: honk_config::node::OutboundConfig::Hysteria2(
            honk_config::node::Hysteria2Config {
                auth: Some(password.to_string()),
                quic: honk_config::node::QuicOptions {
                    disable_mtu_discovery: true,
                    tls: honk_config::node::TlsOptions {
                        skip_cert_verify: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
        ),
        ..Default::default()
    }
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Huffman-encode per RFC 7541 §5.2 (test-side mirror of the quic-go
/// QPACK encoder; unused in production code, which never Huffman-encodes).
fn huffman_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc: u64 = 0;
    let mut nbits: u32 = 0;
    for &b in data {
        let (code, len) = HUFFMAN_TABLE[b as usize];
        acc = (acc << len) | u64::from(code);
        nbits += u32::from(len);
        while nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
        }
    }
    if nbits > 0 {
        out.push(((acc << (8 - nbits)) | ((1u64 << (8 - nbits)) - 1)) as u8);
    }
    out
}

/// Encode a field section byte-for-byte like quic-go's QPACK encoder
/// (`qpack/encoder.go`): exact static matches, then static name
/// references, then Huffman-coded literal names/values. Covers the static
/// entries the test server emits.
fn qpack_test_encode(fields: &[(&str, &str)]) -> Vec<u8> {
    const FULL: &[(&str, &str, u64)] = &[
        (":path", "/", 1),
        ("content-length", "0", 4),
        (":method", "POST", 20),
        (":scheme", "https", 23),
        (":status", "103", 24),
        (":status", "200", 25),
        (":status", "304", 26),
        (":status", "404", 27),
        (":status", "503", 28),
    ];
    const NAME: &[(&str, u64)] = &[
        (":authority", 0),
        (":path", 1),
        ("content-length", 4),
        (":status", 24),
        ("user-agent", 95),
    ];
    let mut out = vec![0x00, 0x00];
    for &(name, value) in fields {
        if let Some(&(_, _, idx)) = FULL.iter().find(|&&(n, v, _)| n == name && v == value) {
            write_prefixed_int(&mut out, 6, 0xc0, idx);
            continue;
        }
        if let Some(&(_, idx)) = NAME.iter().find(|&&(n, _)| n == name) {
            write_prefixed_int(&mut out, 4, 0x50, idx);
            let encoded = huffman_encode(value.as_bytes());
            write_prefixed_int(&mut out, 7, 0x80, encoded.len() as u64);
            out.extend_from_slice(&encoded);
            continue;
        }
        let name_encoded = huffman_encode(name.as_bytes());
        write_prefixed_int(&mut out, 3, 0x28, name_encoded.len() as u64);
        out.extend_from_slice(&name_encoded);
        let value_encoded = huffman_encode(value.as_bytes());
        write_prefixed_int(&mut out, 7, 0x80, value_encoded.len() as u64);
        out.extend_from_slice(&value_encoded);
    }
    out
}

fn filtered_endpoint(accept: impl FnMut(usize) -> bool + Send + 'static) -> Endpoint {
    struct Ingress<F>(F);

    impl<F: FnMut(usize) -> bool + Send + 'static> crate::quic::UdpFilter for Ingress<F> {
        fn encode(
            &mut self,
            dest: SocketAddr,
            packet: &[u8],
            out: &mut Vec<u8>,
        ) -> io::Result<SocketAddr> {
            out.extend_from_slice(packet);
            Ok(dest)
        }

        fn decode(&mut self, source: SocketAddr, packet: &mut [u8]) -> Option<(SocketAddr, usize)> {
            (self.0)(packet.len()).then_some((source, packet.len()))
        }
    }

    let mut config = testutil::server_config(&[b"h3"], true).unwrap();
    config.options.disable_pmtud = true;
    Endpoint::filtered(
        config,
        "127.0.0.1:0".parse().unwrap(),
        Some(Box::new(Ingress(accept))),
    )
    .unwrap()
}

/// Minimal hysteria2 server: H3 auth exchange (password check, 233/404),
/// TCP 0x401 streams answered OK and echoed, UDP datagrams echoed
/// verbatim. Responses are encoded with the same QPACK forms (Huffman
/// included) that quic-go produces.
pub(super) async fn start_server(password: &'static str) -> SocketAddr {
    start_server_with_response(password, Duration::ZERO, 0).await
}

async fn start_server_with_response(
    password: &'static str,
    response_delay: Duration,
    response_status: u8,
) -> SocketAddr {
    start_server_config(password, response_delay, response_status, true).await
}

async fn start_server_with_udp(password: &'static str, udp_enabled: bool) -> SocketAddr {
    start_server_config(password, Duration::ZERO, 0, udp_enabled).await
}

async fn start_server_config(
    password: &'static str,
    response_delay: Duration,
    response_status: u8,
    udp_enabled: bool,
) -> SocketAddr {
    let (endpoint, addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                handle_connection(conn, password, response_delay, response_status, udp_enabled)
                    .await;
            });
        }
    });
    addr
}

/// Same server behind a salamander-obfuscated socket.
async fn start_obfs_server(password: &'static str, obfs_password: &'static [u8]) -> SocketAddr {
    let config = testutil::server_config(&[b"h3"], true).unwrap();
    let endpoint = Endpoint::filtered(
        config,
        "127.0.0.1:0".parse().unwrap(),
        Some(Box::new(Hy2PacketFilter::new(
            Some(Arc::from(obfs_password)),
            None,
        ))),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                handle_connection(conn, password, Duration::ZERO, 0, true).await;
            });
        }
    });
    addr
}

async fn handle_connection(
    conn: crate::quic::QuicConnection,
    password: &'static str,
    response_delay: Duration,
    response_status: u8,
    udp_enabled: bool,
) {
    let authenticated = Arc::new(AtomicBool::new(false));
    // Uni streams: the client preface (control + QPACK encoder/decoder).
    // Drain them; their content is not needed by this minimal server.
    let uni_conn = conn.clone();
    tokio::spawn(async move {
        loop {
            let Ok(mut recv) = uni_conn.accept_uni().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while matches!(recv.read(&mut buf).await, Ok(n) if n != 0) {}
            });
        }
    });
    // Bi streams: auth requests and TCP 0x401 streams.
    let bi_conn = conn.clone();
    let bi_auth = Arc::clone(&authenticated);
    tokio::spawn(async move {
        loop {
            let Ok((send, recv)) = bi_conn.accept_bi().await else {
                break;
            };
            let auth = Arc::clone(&bi_auth);
            tokio::spawn(async move {
                handle_server_stream(
                    send,
                    recv,
                    auth,
                    password,
                    response_delay,
                    response_status,
                    udp_enabled,
                )
                .await;
            });
        }
    });
    // Datagrams: echo UDP messages back verbatim.
    loop {
        let Ok(data) = conn.read_datagram().await else {
            break;
        };
        let _ = conn.send_datagram(data).await;
    }
}

async fn handle_server_stream(
    mut send: crate::quic::QuicSendStream,
    mut recv: crate::quic::QuicRecvStream,
    authenticated: Arc<AtomicBool>,
    password: &str,
    response_delay: Duration,
    response_status: u8,
    udp_enabled: bool,
) {
    let Ok(frame_type) = read_varint_stream(&mut recv).await else {
        return;
    };
    match frame_type {
        H3_FRAME_HEADERS => {
            handle_auth_request(
                &mut send,
                &mut recv,
                &authenticated,
                password,
                udp_enabled,
                Some("0"),
            )
            .await
        }
        FRAME_TYPE_TCP_REQUEST if authenticated.load(Ordering::Relaxed) => {
            handle_tcp_request(&mut send, &mut recv, response_delay, response_status).await
        }
        _ => {}
    }
}

async fn accept_auth(conn: &QuicConnection, password: &str, udp: bool, rx: Option<&str>) -> bool {
    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
    assert_eq!(
        read_varint_stream(&mut recv).await.unwrap(),
        H3_FRAME_HEADERS
    );
    let authenticated = AtomicBool::new(false);
    handle_auth_request(&mut send, &mut recv, &authenticated, password, udp, rx).await;
    authenticated.load(Ordering::Relaxed)
}

async fn handle_auth_request(
    send: &mut QuicSendStream,
    recv: &mut crate::quic::QuicRecvStream,
    authenticated: &AtomicBool,
    password: &str,
    server_udp_enabled: bool,
    server_rx: Option<&str>,
) {
    let Ok(len) = read_varint_stream(recv).await else {
        return;
    };
    if len > MAX_FIELD_SECTION {
        return;
    }
    let mut payload = vec![0u8; len as usize];
    if read_exact(recv, &mut payload).await.is_err() {
        return;
    }
    let Ok(fields) = qpack_decode_field_section(&payload) else {
        return;
    };
    let get = |name: &str| {
        fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    };
    let authed = get(":method") == Some("POST")
        && get(":authority") == Some(URL_HOST)
        && get(":path") == Some(URL_PATH)
        && get(HEADER_AUTH) == Some(password);
    let (status, udp_enabled) = if authed {
        (STATUS_AUTH_OK, server_udp_enabled)
    } else {
        (404u16, false)
    };
    if authed {
        authenticated.store(true, Ordering::Relaxed);
    }
    let padding = random_padding(AUTH_PADDING_MIN, AUTH_PADDING_MAX);
    let status_str = status.to_string();
    let mut fields = vec![
        (":status", status_str.as_str()),
        (HEADER_UDP, if udp_enabled { "true" } else { "false" }),
        (HEADER_PADDING, padding.as_str()),
        ("content-length", "0"),
    ];
    fields.extend(server_rx.map(|rate| (HEADER_CC_RX, rate)));
    let section = qpack_test_encode(&fields);
    if send.write_all(&h3_headers_frame(&section)).await.is_err() {
        return;
    }
    let _ = send.finish();
}

async fn handle_tcp_request(
    send: &mut crate::quic::QuicSendStream,
    recv: &mut crate::quic::QuicRecvStream,
    response_delay: Duration,
    response_status: u8,
) {
    let Ok(addr_len) = read_varint_stream(recv).await else {
        return;
    };
    if addr_len == 0 || addr_len > MAX_ADDRESS_LENGTH {
        return;
    }
    let mut addr = vec![0u8; addr_len as usize];
    if read_exact(recv, &mut addr).await.is_err() {
        return;
    }
    let Ok(padding_len) = read_varint_stream(recv).await else {
        return;
    };
    if padding_len > MAX_PADDING_LENGTH || skip_bytes(recv, padding_len).await.is_err() {
        return;
    }
    let mut first_payload = [0; 8192];
    let first_payload_len = if response_status == 0 {
        match recv.read(&mut first_payload).await {
            Ok(count) if count != 0 => count,
            _ => return,
        }
    } else {
        0
    };
    tokio::time::sleep(response_delay).await;
    let padding = random_padding(128, 1024);
    let mut response = vec![response_status];
    write_varint(&mut response, usize::from(response_status != 0) as u64 * 6);
    if response_status != 0 {
        response.extend_from_slice(b"denied");
    }
    write_varint(&mut response, padding.len() as u64);
    response.extend_from_slice(padding.as_bytes());
    response.extend_from_slice(&first_payload[..first_payload_len]);
    if send.write_all(&response).await.is_err() {
        return;
    }
    let mut buffer = [0; 8192];
    loop {
        match recv.read(&mut buffer).await {
            Ok(count) if count != 0 => {
                if send.write_all(&buffer[..count]).await.is_err() {
                    return;
                }
            }
            _ => return,
        }
    }
}

#[test]
fn test_varint_boundaries() {
    let mut out = Vec::new();
    write_varint(&mut out, 0);
    assert_eq!(out, [0x00]);
    out.clear();
    write_varint(&mut out, 63);
    assert_eq!(out, [0x3f]);
    out.clear();
    write_varint(&mut out, 64);
    assert_eq!(out, [0x40, 0x40]);
    out.clear();
    write_varint(&mut out, 16383);
    assert_eq!(out, [0x7f, 0xff]);
    out.clear();
    write_varint(&mut out, 16384);
    assert_eq!(out, [0x80, 0x00, 0x40, 0x00]);
    out.clear();
    // The hysteria2 TCP request frame type must serialize to [0x44, 0x01].
    write_varint(&mut out, FRAME_TYPE_TCP_REQUEST);
    assert_eq!(out, [0x44, 0x01]);
    out.clear();
    write_varint(&mut out, 0xcafe_babe_dead_beef);
    assert_eq!(out.len(), 8);
    assert_eq!(out[0] & 0xc0, 0xc0);
}

#[test]
fn test_prefixed_int_roundtrip() {
    for value in [0u64, 10, 62, 63, 64, 1000, 65536, 1 << 20] {
        let mut out = Vec::new();
        write_prefixed_int(&mut out, 6, 0xc0, value);
        let mut cursor = &out[..];
        let first = cursor[0];
        cursor = &cursor[1..];
        assert_eq!(read_prefixed_int(&mut cursor, first, 6).unwrap(), value);
        assert!(cursor.is_empty());
    }
    // 3-bit prefix with continuation (as used for literal header names).
    let mut out = Vec::new();
    write_prefixed_int(&mut out, 3, 0x20, 13);
    let first = out[0];
    let mut cursor = &out[1..];
    assert_eq!(read_prefixed_int(&mut cursor, first, 3).unwrap(), 13);
}

#[test]
fn test_huffman_rfc_vector() {
    // RFC 7541 Appendix C.4.1: "www.example.com".
    let encoded = unhex("f1e3c2e5f23a6ba0ab90f4ff");
    assert_eq!(
        huffman_decode(&encoded).as_deref(),
        Some(b"www.example.com".as_slice())
    );
    assert_eq!(huffman_encode(b"www.example.com"), encoded);
}

#[test]
fn test_huffman_roundtrip() {
    for s in [
        "hysteria",
        "hysteria-auth",
        "s3cret-password!!",
        "abcdefghijklmnopqrstuvwxyz0123456789",
        "true",
        "233",
        "/auth",
    ] {
        let encoded = huffman_encode(s.as_bytes());
        assert_eq!(huffman_decode(&encoded).as_deref(), Some(s.as_bytes()));
    }
}

/// Golden vectors produced by the real quic-go qpack encoder (see
/// `sing-box/vendor/github.com/quic-go/qpack/encoder.go`).
const GOLDEN_AUTH_OK_RESPONSE: &str = "00005f0983132cff2f029fd2125b0c35ad92bf834d96972f039fd2125b0c358845acf381072f059fd2125b0c35ab1c921aa9bf9b1c6490b2cd39ba75a29a8f5f6b109b7bf8f3ebd802265a6dc75e7fc4";
const GOLDEN_AUTH_REJECT_RESPONSE: &str = "0000db54820bff";
const GOLDEN_AUTH_REQUEST: &str = "000050869fd2125b0c3fd451846076a67fd72f029fd2125b0c35876a678b4324b0a95ab1a11e0f649f2f039fd2125b0c358845acf381072f059fd2125b0c35ab1c921aa9bf8986edebf830e2c7932fc45f5085ed6988b4c7";

#[test]
fn test_qpack_decode_golden_auth_ok_response() {
    let fields = qpack_decode_field_section(&unhex(GOLDEN_AUTH_OK_RESPONSE)).unwrap();
    let get = |name: &str| {
        fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(get(":status"), Some("233"));
    assert_eq!(get("hysteria-udp"), Some("true"));
    assert_eq!(get("hysteria-cc-rx"), Some("0"));
    assert_eq!(
        get("hysteria-padding"),
        Some("abcdefghijklmnopqrstuvwxyz0123456789")
    );
    assert_eq!(get("content-length"), Some("0"));
}

#[test]
fn test_qpack_decode_golden_auth_reject_response() {
    let fields = qpack_decode_field_section(&unhex(GOLDEN_AUTH_REJECT_RESPONSE)).unwrap();
    assert_eq!(
        fields,
        vec![
            (":status".to_string(), "404".to_string()),
            ("content-length".to_string(), "19".to_string()),
        ]
    );
}

#[test]
fn test_qpack_decode_golden_auth_request() {
    let fields = qpack_decode_field_section(&unhex(GOLDEN_AUTH_REQUEST)).unwrap();
    let get = |name: &str| {
        fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(get(":authority"), Some("hysteria"));
    assert_eq!(get(":method"), Some("POST"));
    assert_eq!(get(":path"), Some("/auth"));
    assert_eq!(get(":scheme"), Some("https"));
    assert_eq!(get("hysteria-auth"), Some("s3cret-password"));
    assert_eq!(get("hysteria-cc-rx"), Some("0"));
    assert_eq!(get("hysteria-padding"), Some("ABCDEFGHIJ"));
    assert_eq!(get("content-length"), Some("0"));
    assert_eq!(get("user-agent"), Some("quic-go"));
}

/// The test-side encoder must reproduce quic-go's exact bytes for the
/// same field list — this anchors both the Huffman table and the QPACK
/// field-line forms against the reference implementation.
#[test]
fn test_qpack_encode_parity_with_quic_go() {
    let encoded = qpack_test_encode(&[
        (":status", "233"),
        ("hysteria-udp", "true"),
        ("hysteria-cc-rx", "0"),
        ("hysteria-padding", "abcdefghijklmnopqrstuvwxyz0123456789"),
        ("content-length", "0"),
    ]);
    assert_eq!(encoded, unhex(GOLDEN_AUTH_OK_RESPONSE));
}

#[test]
fn test_blake2b256_vectors() {
    // Reference values from Python's hashlib.blake2b(digest_size=32).
    assert_eq!(
        blake2b256(b""),
        unhex("0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8").as_slice()
    );
    assert_eq!(
        blake2b256(b"abc"),
        unhex("bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319").as_slice()
    );
    // Exactly one full block, and a multi-block input (300 bytes of 0xab).
    assert_eq!(
        blake2b256(&[0xabu8; 128]),
        unhex("e28dbbbacc7cafa062f8c043bf25ec6043bfa25fb32ab91881e09c0a300290d2").as_slice()
    );
    assert_eq!(
        blake2b256(&[0xabu8; 300]),
        unhex("2a5e8e68fa2411e915a353ab9e3f23aea5fa4db80aff0134f82eea790745e7c5").as_slice()
    );
}

#[test]
fn salamander_filter_reuses_wire_and_validates_source_before_open() {
    let peer: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let mut wire = vec![0x55; 1512];
    for obfs in [true, false] {
        let mut filter = Hy2PacketFilter::new(
            obfs.then(|| Arc::from(&b"test"[..])),
            Some((vec![8443], Duration::from_secs(60))),
        );
        for data in [&[0x5a; 1280][..], b"next", b""] {
            let to = filter.encode(peer, data, &mut wire).unwrap();
            assert_eq!(to.port(), 8443);
            assert_eq!(wire.len(), data.len() + usize::from(filter.overhead()));
            let mut packet = wire.clone();
            assert_eq!(filter.decode(peer, &mut packet), None);
            assert_eq!(packet, wire);
            if obfs && data.is_empty() {
                assert_eq!(filter.decode(to, &mut packet), None);
            } else {
                assert_eq!(filter.decode(to, &mut packet), Some((peer, data.len())));
                assert_eq!(&packet[..data.len()], data);
                if obfs {
                    let mut wrong = Hy2PacketFilter::new(Some(Arc::from(&b"other"[..])), None);
                    let mut bad = wire.clone();
                    wrong.decode(to, &mut bad).unwrap();
                    assert_ne!(&bad[..data.len()], data);
                }
            }
        }
    }
}

#[test]
fn test_udp_message_codec_roundtrip() {
    let pkt = encode_udp_message(0xdead_beef, 42, 0, 1, ["8.8.8.8:53", ""], b"payload");
    assert_eq!(&pkt[..4], &[0xde, 0xad, 0xbe, 0xef]);
    let msg = decode_udp_message(pkt.into()).unwrap();
    assert_eq!(msg.session_id, 0xdead_beef);
    assert_eq!(msg.packet_id, 42);
    assert_eq!(msg.frag_total, 1);
    assert_eq!(msg.frag_id, 0);
    assert_eq!(
        msg.addr,
        super::super::addr::SocksAddr::new("8.8.8.8:53".parse().unwrap(), None).unwrap()
    );
    assert_eq!(msg.data.as_ref(), b"payload");
}

#[test]
fn test_fragmentation_and_defrag() {
    let data = vec![0xabu8; 3000];
    let mut frames = fragment_udp_message(1, 99, ["8.8.8.8:53", ""], &data, 1200).unwrap();
    let frags = frames.as_mut_slice();
    assert_eq!(frags.len(), 3);
    assert!(frags.iter().all(|f| f.len() <= 1200));
    // Every fragment repeats the full header (sing parity).
    let mut defrag = Defragmenter::new(MAX_UDP_SIZE);
    let mut buf = vec![0; data.len()];
    let mut out = None;
    for pkt in frags.iter_mut().rev() {
        let msg = decode_udp_message(std::mem::take(pkt)).unwrap();
        let peer = "8.8.8.8:53".parse().unwrap();
        assert_eq!(
            msg.addr,
            super::super::addr::SocksAddr::new(peer, None).unwrap()
        );
        out = defrag
            .feed(
                msg.packet_id,
                msg.frag_id,
                msg.frag_total,
                Some(peer),
                msg.data,
                &mut buf,
            )
            .or(out);
    }
    assert_eq!(
        out.unwrap().unwrap(),
        (data.len(), "8.8.8.8:53".parse().unwrap())
    );
    assert_eq!(buf, data);
}

#[test]
fn native_frame_allocations_and_wire() {
    if crate::bootstrap::run_global_test_in_child(
        "proxy::hysteria2::tests::native_frame_allocations_and_wire",
    ) {
        return;
    }
    for addr in ["192.0.2.1:53", "example.org:443"] {
        for len in [0usize, 8, 9, 23] {
            let payload = &b"abcdefghijklmnopqrstuvwxyz"[..len];
            let mtu = 9 + addr.len() + 8;
            let encode =
                || fragment_udp_message(0x01020304, 0xfffe, [addr, ""], payload, mtu).unwrap();
            drop(encode());
            let region = stats_alloc::Region::new(crate::test_support::ALLOCATOR);
            let mut frames = encode();
            let delta = region.change();
            let total = len.div_ceil(8).max(1);
            assert_eq!(
                (delta.allocations, delta.reallocations),
                (total + usize::from(total > 1), 0),
                "Hy2 framing allocations"
            );
            let frames = frames.as_mut_slice();
            assert_eq!(frames.len(), total);
            for (id, frame) in frames.iter().enumerate() {
                let mut expected = vec![
                    1,
                    2,
                    3,
                    4,
                    0xff,
                    0xfe,
                    id as u8,
                    total as u8,
                    addr.len() as u8,
                ];
                expected.extend_from_slice(addr.as_bytes());
                expected.extend_from_slice(&payload[id * 8..((id + 1) * 8).min(len)]);
                assert_eq!(frame.as_ref(), expected);
            }
        }
    }
}

#[test]
fn test_udp_message_rejects_invalid_fragments() {
    let mut zero_total = encode_udp_message(1, 2, 0, 1, ["x:1", ""], b"payload");
    zero_total[7] = 0;
    assert!(decode_udp_message(zero_total.into()).is_none());

    let out_of_range = encode_udp_message(1, 2, 1, 1, ["x:1", ""], b"payload");
    assert!(decode_udp_message(out_of_range.into()).is_none());

    let empty = encode_udp_message(1, 2, 0, 1, ["x:1", ""], b"");
    assert!(decode_udp_message(empty.into()).is_none());
}

#[tokio::test]
async fn test_short_salamander_password_rejected_before_dial() {
    let mut node = test_node(443, TEST_PASSWORD);
    node.hysteria2_mut().unwrap().obfs = Some("abc".to_string());
    let result = Hysteria2Handler::new().build_client(&node, None).await;
    let error = match result {
        Ok(_) => panic!("short Salamander password must be rejected"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("at least 4 bytes"));
}

#[tokio::test]
async fn test_invalid_port_hopping_rejected_before_dial() {
    let mut node = test_node(443, TEST_PASSWORD);
    for spec in ["0-10", "443,443", "443-445,445-446"] {
        node.hysteria2_mut().unwrap().port_hopping = Some(spec.to_string());
        let error = match Hysteria2Handler::new().build_client(&node, None).await {
            Ok(_) => panic!("invalid port hopping list must be rejected"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("invalid port hopping list"));
    }
}

#[tokio::test]
async fn upload_congestion_is_scoped_to_authenticated_connections() {
    const TIMEOUT: Duration = Duration::from_secs(5);
    tokio::time::timeout(Duration::from_secs(15), async {
        let drop_next = Arc::new(AtomicBool::new(false));
        let armed = Arc::clone(&drop_next);
        let endpoint =
            filtered_endpoint(move |len| len < 1000 || !armed.swap(false, Ordering::Relaxed));
        let serve = async |password: &str, rx: Option<&str>| {
            let peer = endpoint.accept().await.unwrap().await.unwrap();
            assert_eq!(
                accept_auth(&peer, password, true, rx).await,
                password == TEST_PASSWORD
            );
            peer
        };
        let mut node = test_node(endpoint.local_addr().unwrap().port(), TEST_PASSWORD);
        node.hysteria2_mut().unwrap().up_mbps = Some(100);
        let handler = Hysteria2Handler::new();
        let client = handler.build_client(&node, None).await.unwrap();

        let mut rejected = None;
        let attempt = client.quic.connection_with(TIMEOUT, async |conn| {
            conn.assert_gcongestion(None);
            let result = client.authenticate(conn.clone()).await;
            conn.assert_gcongestion(None);
            rejected = Some(conn);
            result
        });
        let (result, _peer) = tokio::join!(attempt, serve("wrong-password", Some("2500000")));
        assert!(result.err().unwrap().to_string().contains("404"));
        assert!(rejected.unwrap().close_reason().is_some());

        // Keep both ends alive so a redial cannot recycle an earlier connection's ID.
        let mut live = HashMap::new();
        let local = Some(12_500_000);
        for (rx, rate) in [
            (Some("auto"), None),
            (Some("0"), local),
            (Some("25000000"), local),
            (Some("002500000"), Some(2_500_000)),
            (None, local),
            (Some(""), local),
            (Some("invalid"), local),
            (Some("+1"), local),
            (Some("-100"), local),
            (Some("123abc"), local),
            (Some("99999999999999999999999999"), local),
            (Some(" 1"), local),
            (Some("1 "), local),
            (Some("AUTO"), local),
            (Some("auto "), local),
        ] {
            let (result, peer) = tokio::join!(client.connection(TIMEOUT), serve(TEST_PASSWORD, rx));
            let (conn, state) = result.unwrap();
            conn.assert_gcongestion(rate);
            let (cached, reused) = client.connection(TIMEOUT).await.unwrap();
            assert!(Arc::ptr_eq(&state, &reused));
            cached.assert_gcongestion(rate);
            assert!(
                live.insert(conn.stable_id(), (conn, state, peer, rate))
                    .is_none()
            );
            client.quic.release_cached().await;
        }
        let (result, peer) = tokio::join!(
            client.connection(TIMEOUT),
            serve(TEST_PASSWORD, Some("2500000"))
        );
        let (conn, state) = result.unwrap();
        let base_rate = 2_500_000;
        conn.assert_gcongestion(Some(base_rate));

        // Lose one full STREAM packet after auth. Complete the round trip so
        // Brutal has at least 50 delivery samples before checking the cache.
        drop_next.store(true, Ordering::Relaxed);
        let (mut upload, mut response) = conn.open_bi().await.unwrap();
        let payload = &[0; 96 * 1024];
        upload.write_all(payload).await.unwrap();
        upload.finish().unwrap();
        let (mut reply, mut request) = peer.accept_bi().await.unwrap();
        assert_eq!(request.read_to_end(payload.len()).await.unwrap(), payload);
        reply.finish().unwrap();
        response.read_to_end(0).await.unwrap();
        assert!(!drop_next.load(Ordering::Relaxed));
        let boosted = conn.brutal_rate_bytes_per_sec().unwrap();
        assert!(boosted > base_rate, "Brutal rate stayed at {boosted}");
        let (reused_conn, reused) = client.connection(TIMEOUT).await.unwrap();
        assert!(Arc::ptr_eq(&state, &reused));
        reused_conn.assert_gcongestion(Some(boosted));

        for (conn, _, _, rate) in live.values() {
            assert!(conn.close_reason().is_none());
            conn.assert_gcongestion(*rate);
        }
        client.quic.force_close().await;

        for up in [None, Some(0)] {
            node.hysteria2_mut().unwrap().up_mbps = up;
            let client = handler.build_client(&node, None).await.unwrap();
            let (result, _peer) = tokio::join!(
                client.connection(TIMEOUT),
                serve(TEST_PASSWORD, Some("2500000"))
            );
            result.unwrap().0.assert_gcongestion(None);
            client.quic.force_close().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn test_downlink_mbps_is_serialized_as_bytes_per_second() {
    let mut node = test_node(443, TEST_PASSWORD);
    node.hysteria2_mut().unwrap().down_mbps = Some(1);
    let client = Hysteria2Handler::new()
        .build_client(&node, None)
        .await
        .unwrap();
    let frame = client.auth_request_frame();
    let mut offset = 0;
    assert_eq!(parse_varint(&frame, &mut offset), Some(H3_FRAME_HEADERS));
    let section_len = parse_varint(&frame, &mut offset).unwrap() as usize;
    let section = &frame[offset..offset + section_len];
    let fields = qpack_decode_field_section(section).unwrap();
    assert_eq!(
        fields
            .iter()
            .find(|(name, _)| name == HEADER_CC_RX)
            .map(|(_, value)| value.as_str()),
        Some("125000")
    );
}

#[test]
fn test_tcp_request_frame_shape() {
    let req = encode_tcp_request("example.com:443");
    assert_eq!(&req[..2], &[0x44, 0x01]); // frame type 0x401
    assert_eq!(req[2], 15); // address length
    assert_eq!(&req[3..18], b"example.com:443");
    // Padding length varint (1 byte, or 2 bytes when >= 256) + padding.
    let first = req[18];
    let (pad_len, pad_len_bytes) = if first >> 6 == 0 {
        (first as usize, 1)
    } else {
        ((((first & 0x3f) as usize) << 8) | req[19] as usize, 2)
    };
    assert!((64..512).contains(&pad_len));
    assert_eq!(req.len(), 18 + pad_len_bytes + pad_len);
}

#[tokio::test]
async fn routed_hy2_prefixes_tcp_udp_hopping_salamander() {
    let server = start_obfs_server(TEST_PASSWORD, b"secret-salt").await;
    let mut q = test_node(server.port(), TEST_PASSWORD);
    q.hysteria2_mut().unwrap().obfs = Some("secret-salt".into());
    crate::test_support::chain_quic::prefixes(q, server, true).await;
}

#[tokio::test]
async fn routed_hy2_domain_tcp_udp_hopping_salamander() {
    if crate::bootstrap::run_global_test_in_child(
        "proxy::hysteria2::tests::routed_hy2_domain_tcp_udp_hopping_salamander",
    ) {
        return;
    }
    let server = start_obfs_server(TEST_PASSWORD, b"secret-salt").await;
    let mut q = test_node(server.port(), TEST_PASSWORD);
    q.hysteria2_mut().unwrap().obfs = Some("secret-salt".into());
    crate::test_support::chain_quic::named_prefixes(q, server, true).await;
}

#[tokio::test]
async fn numeric_and_pinned_hopping_validate_the_wire_source_port() {
    let server = start_server(TEST_PASSWORD).await;
    crate::test_support::chain_quic::numeric_hopping_ports(
        test_node(server.port(), TEST_PASSWORD),
        server,
    )
    .await;
}

#[tokio::test]
async fn routed_salamander_rejects_short_initial() {
    let mut q = test_node(443, TEST_PASSWORD);
    q.hysteria2_mut().unwrap().obfs = Some("secret-salt".into());
    crate::test_support::chain_quic::mtu_floor(q).await;
}

#[tokio::test]
async fn test_dial_tcp_echo() {
    let server_addr = start_server(TEST_PASSWORD).await;
    let node = test_node(server_addr.port(), TEST_PASSWORD);
    let handler = Hysteria2Handler::new();
    let target: SocketAddr = "93.184.216.34:80".parse().unwrap();

    let mut stream = handler
        .dial(&node, target, None, Duration::from_secs(5))
        .await
        .expect("dial should succeed");
    stream.stream.write_all(b"hello hy2").await.unwrap();
    let mut buf = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(1), stream.stream.read_exact(&mut buf))
        .await
        .expect("TCP echo timed out")
        .unwrap();
    assert_eq!(&buf, b"hello hy2");
}

#[tokio::test]
async fn test_dial_tcp_does_not_wait_for_response() {
    // The server answers the TCP request only after a long delay; the dial
    // must return well before that, otherwise it waited for the response. The
    // margins are wide because the QUIC handshake alone can take tens of
    // milliseconds on a loaded CI runner.
    let server_addr = start_server_with_response(TEST_PASSWORD, Duration::from_secs(2), 0).await;
    let node = test_node(server_addr.port(), TEST_PASSWORD);
    let handler = Hysteria2Handler::new();
    let target: SocketAddr = "93.184.216.34:80".parse().unwrap();

    let stream = tokio::time::timeout(
        Duration::from_secs(1),
        handler.dial(&node, target, None, Duration::from_secs(5)),
    )
    .await
    .expect("dial waited for the delayed TCP response")
    .expect("dial should open the QUIC stream");
    let mut stream = stream;

    stream.stream.write_all(b"fast open").await.unwrap();
    let mut output = [0u8; 9];
    tokio::time::timeout(
        Duration::from_secs(5),
        stream.stream.read_exact(&mut output),
    )
    .await
    .expect("TCP echo timed out")
    .unwrap();
    assert_eq!(&output, b"fast open");
}

#[tokio::test]
async fn test_first_read_sends_tcp_request_and_reports_response_error() {
    let server_addr = start_server_with_response(TEST_PASSWORD, Duration::ZERO, 1).await;
    let node = test_node(server_addr.port(), TEST_PASSWORD);
    let handler = Hysteria2Handler::new();
    let target: SocketAddr = "93.184.216.34:80".parse().unwrap();
    let mut stream = handler
        .dial(&node, target, None, Duration::from_secs(5))
        .await
        .unwrap();
    let error = tokio::time::timeout(Duration::from_secs(1), stream.stream.read_u8())
        .await
        .expect("first read did not send the Hysteria2 TCP request")
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
    assert_eq!(
        crate::group::ScoreOutcome::from_io_error(&error),
        crate::group::ScoreOutcome::TargetFailure
    );
}

#[tokio::test]
async fn observed_target_requires_deferred_request_and_positive_response() {
    use crate::runtime::flow_observation::{FlowContext, FlowEvent, FlowObserver};
    for status in [0, 1] {
        let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let observer = FlowObserver::new(
            FlowContext {
                flow_id: uuid::Uuid::new_v4(),
                generation: 1,
                attempt_id: None,
                lookup_id: None,
                dns_purpose: "proxy_server",
            },
            {
                let events = Arc::clone(&events);
                Arc::new(move |_, event| events.lock().push(event))
            },
        );
        let address = start_server_with_response(TEST_PASSWORD, Duration::ZERO, status).await;
        let node = test_node(address.port(), TEST_PASSWORD);
        let mut stream = observer
            .scope(Hysteria2Handler::new().dial(
                &node,
                "93.184.216.34:80".parse().unwrap(),
                None,
                Duration::from_secs(2),
            ))
            .await
            .unwrap();
        assert!(!events.lock().iter().any(|event| matches!(
            event,
            FlowEvent::Milestone {
                milestone: crate::runtime::flow_observation::Milestone::TargetRequestSent
                    | crate::runtime::flow_observation::Milestone::TargetConfirmed
            }
        )));
        // I/O is deliberately outside the dial scope: the exclusive stream owns its evidence.
        stream.stream.write_all(b"x").await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), stream.stream.read_u8())
            .await
            .unwrap();
        if status == 0 {
            assert_eq!(reply.unwrap(), b'x');
        } else {
            assert_eq!(reply.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        }
        let milestones: Vec<_> = events
            .lock()
            .iter()
            .filter_map(|event| match event {
                FlowEvent::Milestone { milestone } if milestone.as_str().starts_with("target_") => {
                    Some(milestone.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            milestones,
            if status == 0 {
                vec!["target_request_sent", "target_confirmed"]
            } else {
                vec!["target_request_sent"]
            }
        );
    }
}

#[tokio::test]
async fn test_dial_tcp_domain_echo() {
    let server_addr = start_server(TEST_PASSWORD).await;
    let node = test_node(server_addr.port(), TEST_PASSWORD);
    let handler = Hysteria2Handler::new();
    let target: SocketAddr = "93.184.216.34:443".parse().unwrap();

    let mut stream = handler
        .dial(&node, target, Some("example.com"), Duration::from_secs(5))
        .await
        .expect("dial should succeed");
    stream.stream.write_all(b"domain").await.unwrap();
    let mut buf = [0u8; 6];
    stream.stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"domain");
}

#[tokio::test]
async fn test_wrong_password_rejected() {
    let server_addr = start_server(TEST_PASSWORD).await;
    let node = test_node(server_addr.port(), "wrong-password");
    let handler = Hysteria2Handler::new();
    let target: SocketAddr = "93.184.216.34:80".parse().unwrap();

    let result = handler
        .dial(&node, target, None, Duration::from_secs(5))
        .await;
    let err = result.expect_err("bad password must fail the dial");
    assert!(!crate::proxy::target_failure(&err));
    assert!(
        format!("{err:#}").contains("authentication failed, status code: 404"),
        "unexpected error: {err:#}"
    );
    assert!(!handler.test_connectivity(&node).await);
}

#[tokio::test]
async fn test_udp_disabled_server_rejected() {
    let server_addr = start_server_with_udp(TEST_PASSWORD, false).await;
    let node = test_node(server_addr.port(), TEST_PASSWORD);
    let target: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let error = match Hysteria2Handler::new()
        .dial_udp_transport(&node, target, None, Duration::from_secs(5))
        .await
    {
        Ok(_) => panic!("UDP-disabled server must reject packet transport"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("UDP disabled by server"));
}

#[tokio::test]
async fn test_udp_transport_datagram_echo() {
    let server_addr = start_server(TEST_PASSWORD).await;
    let node = test_node(server_addr.port(), TEST_PASSWORD);
    let handler = Hysteria2Handler::new();
    let target: SocketAddr = "8.8.8.8:53".parse().unwrap();

    let transport = handler
        .dial_udp_transport(&node, target, None, Duration::from_secs(5))
        .await
        .expect("dial_udp_transport should succeed");
    assert_eq!(transport.relay_addr(), target);
    transport.send_packet(b"dns-query").await.unwrap();
    let mut buf = [0u8; 256];
    let (n, src) = tokio::time::timeout(Duration::from_secs(5), transport.recv_packet(&mut buf))
        .await
        .expect("reply timed out")
        .unwrap();
    assert_eq!(src, target);
    assert_eq!(&buf[..n], b"dns-query");
}

#[tokio::test]
async fn udp_local_carrier_close_is_not_node_failure() {
    let server_addr = start_server(TEST_PASSWORD).await;
    let node = test_node(server_addr.port(), TEST_PASSWORD);
    let handler = Hysteria2Handler::new();
    let client = handler.build_client(&node, None).await.unwrap();
    let timeout = Duration::from_secs(5);
    let transport = handler
        .udp_transport_via_client(
            Arc::clone(&client),
            "192.0.2.53:53".parse().unwrap(),
            None,
            timeout,
            true,
        )
        .await
        .unwrap();
    let (conn, _) = client.connection(timeout).await.unwrap();
    crate::proxy::tests::assert_udp_local_close_is_not_node_failure(conn, &*transport, timeout)
        .await;
}

#[tokio::test]
async fn udp_peer_carrier_close_fans_out_single_episode_across_ten_flows() {
    let (endpoint, server_addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    let (peer_tx, mut peer_rx) = tokio::sync::mpsc::channel(4);
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let peer_tx = peer_tx.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let _ = peer_tx.send(conn.clone()).await;
                handle_connection(conn, TEST_PASSWORD, Duration::ZERO, 0, true).await;
            });
        }
    });
    let node = test_node(server_addr.port(), TEST_PASSWORD);
    let handler = Hysteria2Handler::new();
    let client = handler.build_client(&node, None).await.unwrap();
    let timeout = Duration::from_secs(5);
    let mut transports = Vec::with_capacity(10);
    for i in 0..10u16 {
        let target: SocketAddr = format!("192.0.2.53:{}", 5000 + i).parse().unwrap();
        transports.push(
            handler
                .udp_transport_via_client(Arc::clone(&client), target, None, timeout, true)
                .await
                .unwrap(),
        );
    }
    let peer_conn = tokio::time::timeout(timeout, peer_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let refs: Vec<&dyn PacketTransport> = transports
        .iter()
        .map(|t| &**t as &dyn PacketTransport)
        .collect();
    let ep1 =
        crate::proxy::tests::assert_udp_peer_close_shares_single_episode(peer_conn, &refs, timeout)
            .await;
    // A second physical connection produces a distinct episode.
    let t2 = handler
        .udp_transport_via_client(
            Arc::clone(&client),
            "192.0.2.53:6000".parse().unwrap(),
            None,
            timeout,
            true,
        )
        .await
        .unwrap();
    let peer_conn2 = tokio::time::timeout(timeout, peer_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let ep2 = crate::proxy::tests::assert_udp_peer_close_shares_single_episode(
        peer_conn2,
        &[&*t2 as &dyn PacketTransport],
        timeout,
    )
    .await;
    assert_ne!(ep1, ep2);
}

#[tokio::test]
async fn test_udp_transport_size_rejection_preserves_fragmented_echo() {
    let server_addr = start_server(TEST_PASSWORD).await;
    let node = test_node(server_addr.port(), TEST_PASSWORD);
    let handler = Hysteria2Handler::new();
    let target: SocketAddr = "8.8.8.8:53".parse().unwrap();

    let transport = handler
        .dial_udp_transport(&node, target, None, Duration::from_secs(5))
        .await
        .expect("dial_udp_transport should succeed");
    let oversized = vec![0; MAX_UDP_SIZE + 1];
    let error = futures_util::FutureExt::now_or_never(transport.send_packet(&oversized))
        .expect("local refusal must not wait for I/O")
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(
        crate::proxy::io_packet_rejection(&error),
        Some(crate::proxy::PacketRejection::InvalidSize)
    );
    assert_eq!(
        crate::proxy::packet_error_class(&error),
        crate::proxy::PacketErrorClass::Rejected
    );
    // Exercise the protocol's inclusive maximum across multiple fragments.
    let payload = vec![0x5au8; MAX_UDP_SIZE];
    transport.send_packet(&payload).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let (n, src) = tokio::time::timeout(Duration::from_secs(5), transport.recv_packet(&mut buf))
        .await
        .expect("reply timed out")
        .unwrap();
    assert_eq!(src, target);
    assert_eq!(&buf[..n], payload.as_slice());
}

#[tokio::test]
async fn test_salamander_obfs_tcp_udp_echo() {
    let server_addr = start_obfs_server(TEST_PASSWORD, b"obfs-secret").await;
    let mut node = test_node(server_addr.port(), TEST_PASSWORD);
    node.hysteria2_mut().unwrap().obfs = Some("obfs-secret".to_string());
    let handler = Hysteria2Handler::new();
    let target: SocketAddr = "93.184.216.34:80".parse().unwrap();

    let mut stream = handler
        .dial(&node, target, None, Duration::from_secs(5))
        .await
        .expect("dial through salamander obfs should succeed");
    stream.stream.write_all(b"obfs hello").await.unwrap();
    let mut buf = [0u8; b"obfs hello".len()];
    tokio::time::timeout(Duration::from_secs(5), stream.stream.read_exact(&mut buf))
        .await
        .expect("TCP echo timed out")
        .unwrap();
    assert_eq!(&buf, b"obfs hello");

    let udp_target: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let transport = handler
        .dial_udp_transport(&node, udp_target, None, Duration::from_secs(5))
        .await
        .expect("dial_udp_transport through salamander obfs should succeed");
    transport.send_packet(b"obfs-dns").await.unwrap();
    let mut buf = [0u8; 256];
    let (n, src) = tokio::time::timeout(Duration::from_secs(5), transport.recv_packet(&mut buf))
        .await
        .expect("reply timed out")
        .unwrap();
    assert_eq!(src, udp_target);
    assert_eq!(&buf[..n], b"obfs-dns");
}

#[tokio::test]
async fn test_salamander_wrong_obfs_password_rejected() {
    let server_addr = start_obfs_server(TEST_PASSWORD, b"obfs-secret").await;
    let mut node = test_node(server_addr.port(), TEST_PASSWORD);
    node.hysteria2_mut().unwrap().obfs = Some("wrong-obfs-password".to_string());
    let handler = Hysteria2Handler::new();
    let target: SocketAddr = "93.184.216.34:80".parse().unwrap();

    // The QUIC handshake cannot complete through mismatched obfuscation;
    // the short connect timeout bounds the failure.
    let result = handler
        .dial(&node, target, None, Duration::from_secs(1))
        .await;
    assert!(result.is_err(), "wrong obfs password must fail the dial");
}

// --- E2E against a real, officially-deployed hysteria2 server ---
//
// Gated on environment variables so CI is unaffected:
//   HONK_HY2_SERVER=host:port   (required; tests skip silently without it)
//   HONK_HY2_PASSWORD=...       (server auth password)
//   HONK_HY2_OBFS=...           (optional salamander obfs password)
//   HONK_HY2_PIN=...            (optional leaf certificate SHA-256)
//   HONK_HY2_INSECURE=1         (optional, only for self-signed fixtures)
//   HONK_HY2_MTU=1252          (optional QUIC UDP payload cap)
//   HONK_HY2_ECHO_TARGET=host:port / HONK_HY2_ECHO_BYTES=3000
//   HONK_HY2_EXPECT_UDP_DISABLED=1 (run the disabled-UDP refusal check)
//   HONK_HY2_EXPECT_CONNECT_FAILURE=auth|pin|obfs

fn e2e_node() -> Option<Node> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let server = std::env::var("HONK_HY2_SERVER").ok()?;
    let (host, port) = server.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    Some(Node {
        name: "hy2-e2e".to_string(),
        host: host.to_string(),
        address: server,
        port,
        outbound: honk_config::node::OutboundConfig::Hysteria2(
            honk_config::node::Hysteria2Config {
                auth: std::env::var("HONK_HY2_PASSWORD").ok(),
                obfs: std::env::var("HONK_HY2_OBFS")
                    .ok()
                    .filter(|s| !s.is_empty()),
                up_mbps: std::env::var("HONK_HY2_UP_MBPS")
                    .ok()
                    .and_then(|v| v.parse().ok()),
                down_mbps: std::env::var("HONK_HY2_DOWN_MBPS")
                    .ok()
                    .and_then(|v| v.parse().ok()),
                port_hopping: std::env::var("HONK_HY2_MPORT")
                    .ok()
                    .filter(|s| !s.is_empty()),
                hop_interval: std::env::var("HONK_HY2_MHOP")
                    .ok()
                    .and_then(|v| v.parse().ok()),
                init_stream_recv_window: std::env::var("HONK_HY2_STREAM_RWND")
                    .ok()
                    .and_then(|v| v.parse().ok()),
                init_conn_recv_window: std::env::var("HONK_HY2_CONN_RWND")
                    .ok()
                    .and_then(|v| v.parse().ok()),
                quic: honk_config::node::QuicOptions {
                    disable_mtu_discovery: std::env::var("HONK_HY2_DISABLE_PMTUD")
                        .ok()
                        .and_then(|v| v.parse::<u8>().ok())
                        .is_some_and(|v| v == 1),
                    mtu: std::env::var("HONK_HY2_MTU")
                        .ok()
                        .and_then(|value| value.parse().ok()),
                    tls: honk_config::node::TlsOptions {
                        pin_sha256: std::env::var("HONK_HY2_PIN").ok().filter(|s| !s.is_empty()),
                        skip_cert_verify: std::env::var("HONK_HY2_INSECURE")
                            .ok()
                            .and_then(|v| v.parse::<u8>().ok())
                            .is_some_and(|v| v == 1),
                        ..Default::default()
                    },
                },
            },
        ),
        ..Default::default()
    })
}

#[tokio::test]
async fn test_e2e_real_server_expected_connect_failure() {
    let Ok(mode) = std::env::var("HONK_HY2_EXPECT_CONNECT_FAILURE") else {
        eprintln!("HONK_HY2_EXPECT_CONNECT_FAILURE unset; skipping negative e2e");
        return;
    };
    let mut node = e2e_node().expect("HONK_HY2_SERVER required for negative e2e");
    let hy2 = node.hysteria2_mut().unwrap();
    match mode.as_str() {
        "auth" => hy2.auth = Some("known-invalid-auth".to_string()),
        "pin" => hy2.quic.tls.pin_sha256 = Some("00".repeat(32)),
        "obfs" => hy2.obfs = Some("known-invalid-obfs".to_string()),
        _ => panic!("HONK_HY2_EXPECT_CONNECT_FAILURE must be auth, pin, or obfs"),
    }
    let target: SocketAddr = "104.18.0.204:80".parse().unwrap();
    assert!(
        Hysteria2Handler::new()
            .dial(
                &node,
                target,
                Some("www.gstatic.com"),
                Duration::from_secs(10),
            )
            .await
            .is_err(),
        "{mode} failure must fail closed"
    );
}

#[tokio::test]
async fn test_e2e_real_server_tcp_http() {
    let Some(node) = e2e_node() else {
        eprintln!("HONK_HY2_SERVER unset; skipping real-server e2e");
        return;
    };
    let handler = Hysteria2Handler::new();
    let target: SocketAddr = "104.18.0.204:80".parse().unwrap(); // www.gstatic.com
    let mut stream = handler
        .dial(
            &node,
            target,
            Some("www.gstatic.com"),
            Duration::from_secs(10),
        )
        .await
        .expect("dial through real server should succeed");
    stream
        .stream
        .write_all(
            b"GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(15),
        stream.stream.read_to_end(&mut response),
    )
    .await
    .expect("response timed out")
    .unwrap();
    let head = String::from_utf8_lossy(&response);
    assert!(
        head.starts_with("HTTP/1.1 204"),
        "expected 204 from generate_204, got: {}",
        &head[..head.len().min(200)]
    );
}

#[tokio::test]
async fn test_e2e_real_server_udp_disabled() {
    if std::env::var("HONK_HY2_EXPECT_UDP_DISABLED").as_deref() != Ok("1") {
        eprintln!("HONK_HY2_EXPECT_UDP_DISABLED != 1; skipping disabled-UDP e2e");
        return;
    }
    let node = e2e_node().expect("HONK_HY2_SERVER required for disabled-UDP e2e");
    let target: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let error = match Hysteria2Handler::new()
        .dial_udp_transport(&node, target, None, Duration::from_secs(10))
        .await
    {
        Ok(_) => panic!("UDP-disabled server must reject packet transport"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("UDP disabled by server"));
}

#[tokio::test]
async fn test_e2e_real_server_udp_echo() {
    let Ok(target) = std::env::var("HONK_HY2_ECHO_TARGET").map(|value| {
        value
            .parse::<SocketAddr>()
            .expect("invalid HONK_HY2_ECHO_TARGET")
    }) else {
        eprintln!("HONK_HY2_ECHO_TARGET unset; skipping UDP echo e2e");
        return;
    };
    let node = e2e_node().expect("HONK_HY2_SERVER required for UDP echo e2e");
    let bytes = std::env::var("HONK_HY2_ECHO_BYTES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(3000usize);
    assert!(bytes <= MAX_UDP_SIZE);
    let payload: Vec<u8> = (0..bytes).map(|index| index as u8).collect();
    let transport = Hysteria2Handler::new()
        .dial_udp_transport(&node, target, None, Duration::from_secs(10))
        .await
        .expect("remote UDP echo transport should connect");
    transport.send_packet(&payload).await.unwrap();
    let mut response = vec![0; MAX_UDP_SIZE];
    let (received, source) =
        tokio::time::timeout(Duration::from_secs(5), transport.recv_packet(&mut response))
            .await
            .expect("remote UDP echo timed out")
            .unwrap();
    assert_eq!(source, target);
    assert_eq!(&response[..received], payload);
}

#[tokio::test]
async fn test_e2e_real_server_udp_dns() {
    let Some(node) = e2e_node() else {
        eprintln!("HONK_HY2_SERVER unset; skipping real-server e2e");
        return;
    };
    let handler = Hysteria2Handler::new();
    let target: SocketAddr = std::env::var("HONK_HY2_UDP_TARGET")
        .unwrap_or_else(|_| "8.8.8.8:53".to_string())
        .parse()
        .expect("invalid HONK_HY2_UDP_TARGET");
    let transport = handler
        .dial_udp_transport(&node, target, None, Duration::from_secs(10))
        .await
        .expect("dial_udp_transport through real server should succeed");
    if std::env::var("HONK_HY2_DELAY_MS").is_ok() {
        let ms: u64 = std::env::var("HONK_HY2_DELAY_MS").unwrap().parse().unwrap();
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }

    // Minimal DNS query: example.com A, RD=1.
    let mut query = vec![
        0x12, 0x34, // id
        0x01, 0x00, // flags: RD
        0x00, 0x01, // qdcount
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // an/ns/ar count
    ];
    for label in ["example", "com"] {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]); // root, A, IN

    // QUIC datagrams are fire-and-forget: a single packet lost on a
    // throttled path kills the exchange, so retry like a real stub resolver.
    let mut buf = vec![0u8; 2048];
    let mut received = None;
    for attempt in 0..5 {
        transport.send_packet(&query).await.unwrap();
        match tokio::time::timeout(Duration::from_secs(4), transport.recv_packet(&mut buf)).await {
            Ok(Ok((n, _))) => {
                received = Some(n);
                break;
            }
            _ => eprintln!("DNS attempt {attempt} timed out; retrying"),
        }
    }
    let n = received.expect("DNS reply timed out on all attempts");
    assert!(n >= 12, "DNS reply too short: {n} bytes");
    assert_eq!(&buf[0..2], &[0x12, 0x34], "DNS id mismatch");
    assert_eq!(buf[3] & 0x0f, 0, "DNS rcode must be NOERROR");
    assert!(
        u16::from_be_bytes([buf[6], buf[7]]) >= 1,
        "expected at least one answer"
    );
}

// --- Temporary port-hopping stall soak (env-gated, not for CI) ---
//
//   HONK_HY2_SERVER / HONK_HY2_PASSWORD / HONK_HY2_MPORT / HONK_HY2_MHOP
//   HONK_HY2_SOAK_TARGET=host:port   TCP: HTTP file server to download from
//   HONK_HY2_SOAK_PATH=/bigfile.bin  TCP: URL path (default /bigfile.bin)
//   HONK_HY2_SOAK_UDP_TARGET=h:p     UDP: echo server address
//   HONK_HY2_SOAK_SECS=120           UDP: soak duration (default 120s)

#[tokio::test]
async fn test_e2e_real_server_hop_soak_tcp() {
    let Some(node) = e2e_node() else {
        eprintln!("HONK_HY2_SERVER unset; skipping hop soak");
        return;
    };
    let Ok(target) = std::env::var("HONK_HY2_SOAK_TARGET").map(|v| {
        v.parse::<SocketAddr>()
            .expect("invalid HONK_HY2_SOAK_TARGET")
    }) else {
        eprintln!("HONK_HY2_SOAK_TARGET unset; skipping TCP soak");
        return;
    };
    let path = std::env::var("HONK_HY2_SOAK_PATH").unwrap_or_else(|_| "/bigfile.bin".into());
    let handler = Hysteria2Handler::new();
    let started = std::time::Instant::now();
    let mut stream = handler
        .dial(&node, target, None, Duration::from_secs(10))
        .await
        .expect("soak dial should succeed");
    stream
        .stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
    // Per-read stall detector: any read gap > 10s counts as 断流.
    let mut total = 0usize;
    let mut buf = vec![0u8; 64 * 1024];
    let mut stalls = 0u32;
    loop {
        match tokio::time::timeout(Duration::from_secs(10), stream.stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => total += n,
            Ok(Err(e)) => panic!("read error after {total} bytes: {e}"),
            Err(_) => {
                stalls += 1;
                eprintln!(
                    "STALL #{stalls}: no data for 10s at {total} bytes, t+{:?}",
                    started.elapsed()
                );
                if stalls >= 3 {
                    panic!("connection stalled 3 times; 断流 reproduced at {total} bytes");
                }
            }
        }
    }
    eprintln!(
        "TCP soak done: {total} bytes in {:?}, stalls={stalls}",
        started.elapsed()
    );
    assert!(total > 0);
    assert_eq!(stalls, 0, "stalls detected during soak");
}

#[tokio::test]
async fn test_e2e_real_server_hop_soak_udp() {
    let Some(node) = e2e_node() else {
        eprintln!("HONK_HY2_SERVER unset; skipping hop soak");
        return;
    };
    let Ok(target) = std::env::var("HONK_HY2_SOAK_UDP_TARGET").map(|v| {
        v.parse::<SocketAddr>()
            .expect("invalid HONK_HY2_SOAK_UDP_TARGET")
    }) else {
        eprintln!("HONK_HY2_SOAK_UDP_TARGET unset; skipping UDP soak");
        return;
    };
    let secs: u64 = std::env::var("HONK_HY2_SOAK_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(120);
    let handler = Hysteria2Handler::new();
    let transport = handler
        .dial_udp_transport(&node, target, None, Duration::from_secs(10))
        .await
        .expect("udp dial should succeed");
    let started = std::time::Instant::now();
    let mut sent = 0u32;
    let mut lost = 0u32;
    let mut buf = [0u8; 256];
    while started.elapsed() < Duration::from_secs(secs) {
        sent += 1;
        let pkt = sent.to_be_bytes();
        transport.send_packet(&pkt).await.unwrap();
        match tokio::time::timeout(Duration::from_secs(3), transport.recv_packet(&mut buf)).await {
            Ok(Ok((n, _))) => assert_eq!(&buf[..n], &pkt, "echo payload mismatch"),
            _ => {
                lost += 1;
                eprintln!("LOST seq={sent} at t+{:?}", started.elapsed());
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    eprintln!(
        "UDP soak done: sent={sent} lost={lost} in {:?}",
        started.elapsed()
    );
    assert!(sent > 0);
    assert_eq!(lost, 0, "{lost}/{sent} datagrams lost across hops");
}

#[test]
fn test_parse_port_hopping() {
    assert_eq!(parse_port_hopping("8080"), Some(vec![8080]));
    assert_eq!(
        parse_port_hopping("20000-20003"),
        Some(vec![20000, 20001, 20002, 20003])
    );
    assert_eq!(
        parse_port_hopping("8080, 9000-9001"),
        Some(vec![8080, 9000, 9001])
    );
    assert_eq!(parse_port_hopping(""), None);
    assert_eq!(parse_port_hopping("abc"), None);
    assert_eq!(parse_port_hopping("9000-8000"), None);
    assert_eq!(parse_port_hopping("0"), None);
    assert_eq!(parse_port_hopping("0-10"), None);
}

#[test]
fn test_embedded_hop_spec_parity_with_share_link_parser() {
    for spec in [
        "123,5000-6000",
        "8080, 9000-9001",
        "5000-5000",
        " 443 , 5000 ",
    ] {
        let link = format!("hysteria2://pass@example.com:{spec}/");
        assert!(Node::from_share_link(&link).is_ok(), "{spec}");
        assert!(parse_port_hopping(spec).is_some(), "{spec}");
    }
    for spec in [
        "0-10",
        "9000-8000",
        "abc-def",
        "443,-500",
        "0,6000",
        "65536-65537",
    ] {
        let link = format!("hysteria2://pass@example.com:{spec}/");
        assert!(Node::from_share_link(&link).is_err(), "{spec}");
        assert!(parse_port_hopping(spec).is_none(), "{spec}");
    }
    // Empty segments are intentionally stricter at parse time than at dial.
    let link = "hysteria2://pass@example.com:443,/";
    assert!(Node::from_share_link(link).is_err());
    assert!(parse_port_hopping("443,").is_some());
}

#[test]
fn test_hop_state_rotation() {
    let mut hop = HopState::new(vec![], Duration::from_millis(10));
    assert_eq!(hop.port(8443), 8443);

    let mut hop = HopState::new(vec![20000], Duration::from_millis(10));
    assert_eq!(hop.port(8443), 20000);
    assert_eq!(hop.port(8443), 20000);

    let mut hop = HopState::new(vec![20000, 20001, 20002], Duration::from_millis(10));
    let mut seen = std::collections::HashSet::new();
    for _ in 0..10 {
        hop.last_hop = Instant::now() - Duration::from_secs(1);
        let port = hop.port(8443);
        assert!((20000..=20002).contains(&port));
        seen.insert(port);
    }
    assert!(seen.len() > 1, "hops should visit multiple ports: {seen:?}");
}

mod quic_submission;
mod source_udp;

#[cfg(feature = "socket-protect")]
#[tokio::test]
async fn network_policy_protects_salamander_before_first_datagram() {
    if crate::bootstrap::run_global_test_in_child(
        "proxy::hysteria2::tests::network_policy_protects_salamander_before_first_datagram",
    ) {
        return;
    }
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut node = test_node(server.local_addr().unwrap().port(), TEST_PASSWORD);
    if let honk_config::node::OutboundConfig::Hysteria2(hy) = &mut node.outbound {
        hy.obfs = Some("test-salamander-password".into());
    }
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c = calls.clone();
    crate::util::protect_tests::install(move |_| {
        c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    });
    let client = Hysteria2Handler::new()
        .build_client(&node, None)
        .await
        .unwrap();
    let attempt = client.connection(Duration::from_secs(2));
    tokio::pin!(attempt);
    let mut buf = [0; 1500];
    tokio::select! {res=&mut attempt=>panic!("unexpected handshake result: {:?}",res.err()),packet=tokio::time::timeout(Duration::from_secs(1),server.recv_from(&mut buf))=>{let (n,_)=packet.unwrap().unwrap();assert!(n>=1200);}}
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[tokio::test]
async fn production_auth_omits_h3_datagram_and_keeps_native_stream_and_first_datagram() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (ep, addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
        let peer = tokio::spawn(async move {
            let c = ep.accept().await.unwrap().await.unwrap();
            assert!(c.max_datagram_size().is_some());
            let mut control = c.accept_uni().await.unwrap();
            assert_eq!(read_varint_stream(&mut control).await.unwrap(), 0);
            assert_eq!(read_varint_stream(&mut control).await.unwrap(), 4);
            let size = usize::try_from(read_varint_stream(&mut control).await.unwrap()).unwrap();
            let mut bytes = vec![0; size];
            read_exact(&mut control, &mut bytes).await.unwrap();
            fn take(s: &mut &[u8]) -> u64 {
                let width = 1usize << (s[0] >> 6);
                let (b, r) = s.split_at(width);
                *s = r;
                b[1..]
                    .iter()
                    .fold(u64::from(b[0] & 63), |v, b| v << 8 | u64::from(*b))
            }
            let mut settings = std::collections::BTreeMap::new();
            let mut b = bytes.as_slice();
            while !b.is_empty() {
                let k = take(&mut b);
                assert!(settings.insert(k, take(&mut b)).is_none());
            }
            assert_eq!(settings.get(&8), Some(&1));
            assert!(
                !settings.contains_key(&0x33) && !settings.contains_key(&0x276),
                "advertised H3 DATAGRAM: {settings:?}"
            );
            assert!(accept_auth(&c, TEST_PASSWORD, true, Some("0")).await);
            let (mut tx, mut rx) = c.accept_bi().await.unwrap();
            assert_eq!(
                read_varint_stream(&mut rx).await.unwrap(),
                FRAME_TYPE_TCP_REQUEST
            );
            handle_tcp_request(&mut tx, &mut rx, Duration::ZERO, 0).await;
            let data = c.read_datagram().await.unwrap();
            c.send_datagram(data).await.unwrap();
            c.closed().await;
        });
        let handler = Hysteria2Handler::new();
        let client = handler
            .build_client(&test_node(addr.port(), TEST_PASSWORD), None)
            .await
            .unwrap();
        let target = "192.0.2.6:443".parse().unwrap();
        let t = Duration::from_secs(2);
        let mut tcp = handler
            .dial_via_client(client.clone(), target, None, t)
            .await
            .unwrap();
        tcp.stream.write_all(b"stream").await.unwrap();
        tcp.stream.shutdown().await.unwrap();
        let mut bytes = [0; 6];
        tcp.stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"stream");
        let udp = handler
            .udp_transport_via_client(client.clone(), target, None, t, true)
            .await
            .unwrap();
        udp.send_packet(b"first").await.unwrap();
        let (n, from) = udp.recv_packet(&mut bytes).await.unwrap();
        assert_eq!((&bytes[..n], from), (&b"first"[..], target));
        client.quic.force_close().await;
        peer.await.unwrap();
    })
    .await
    .unwrap();
}
