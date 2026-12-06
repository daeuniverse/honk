use super::tests::skip_verify_node;
use super::*;
use base64::Engine as _;

#[test]
fn boring_quic_client_config_rejects_malformed_ech_config_list() {
    static ECH_CONFIG_LIST: &[u8] = include_bytes!("../../../tests/fixtures/echconfiglist");
    let aa_bytes = base64::engine::general_purpose::STANDARD
        .decode("AA==")
        .unwrap();
    let truncated = ECH_CONFIG_LIST[..ECH_CONFIG_LIST.len() - 1].to_vec();

    for (label, bytes) in [
        ("AA==", aa_bytes),
        ("empty", Vec::new()),
        ("zero-len", vec![0, 0]),
        ("truncated", truncated),
    ] {
        let err = match BoringQuicClientConfig::new(BoringQuicOptions {
            alpn_wire: b"\x02h3".to_vec(),
            ech_config_list: Some(Arc::new(bytes)),
            ..Default::default()
        }) {
            Ok(_) => panic!("{label}: malformed ECHConfigList must fail closed"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("invalid ECHConfigList"),
            "{label}: unexpected error: {err:#}"
        );
    }
}

/// Parse extension types from a raw TLS ClientHello handshake message (without
/// any 5-byte TLS record header).
pub(super) fn parse_client_hello_extensions(handshake: &[u8]) -> Vec<u16> {
    assert_eq!(
        handshake.first().copied(),
        Some(0x01),
        "expected ClientHello"
    );
    let msg_len = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
    let body = &handshake[4..4 + msg_len];
    let mut i = 2 + 32; // legacy_version + random
    i += 1 + body[i] as usize; // legacy_session_id
    let cs_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2 + cs_len;
    i += 1 + body[i] as usize; // legacy_compression_methods
    let exts_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2;
    let exts_end = i + exts_len;
    assert!(exts_end <= body.len(), "ClientHello extensions exceed body");
    let mut exts = Vec::new();
    while i + 4 <= exts_end {
        let ext_type = u16::from_be_bytes([body[i], body[i + 1]]);
        let ext_len = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
        i += 4 + ext_len;
        exts.push(ext_type);
    }
    assert_eq!(i, exts_end, "malformed ClientHello extensions");
    exts
}

#[test]
fn boring_quic_chrome_sends_ech_grease_for_unsupported_ech_config_list() {
    // Non-default initial_max_data (16) so TransportParameters::write emits non-empty bytes.
    let params = TransportParameters::read(Side::Server, &mut &[0x04, 0x01, 0x10][..]).unwrap();
    // Structurally valid ECHConfigList carrying only unknown version 0xfe0e.
    let unsupported_version = vec![0x00, 0x07, 0xfe, 0x0e, 0x00, 0x03, 0x01, 0x02, 0x03];

    for chrome in [true, false] {
        let cfg = Arc::new(
            BoringQuicClientConfig::new(BoringQuicOptions {
                alpn_wire: b"\x02h3".to_vec(),
                skip_cert_verify: true,
                chrome,
                ech_config_list: Some(Arc::new(unsupported_version.clone())),
                ..Default::default()
            })
            .unwrap(),
        );
        let mut session =
            crypto::ClientConfig::start_session(cfg, 1, "localhost", &params).unwrap();
        let mut client_hello = Vec::new();
        session.write_handshake(&mut client_hello);
        let exts = parse_client_hello_extensions(&client_hello);
        assert_eq!(
            exts.contains(&0xfe0d),
            chrome,
            "chrome={chrome}: unexpected ECH GREASE presence in QUIC ClientHello"
        );
    }
}

#[tokio::test]
async fn quic_client_config_rejects_malformed_ech_without_dns_discovery() {
    use std::sync::atomic::Ordering;

    if crate::bootstrap::run_global_test_in_child(
        "quic::boring::ech_tests::quic_client_config_rejects_malformed_ech_without_dns_discovery",
    ) {
        return;
    }

    static ECH_CONFIG_LIST: &[u8] = include_bytes!("../../../tests/fixtures/echconfiglist");
    let (dns_addr, dns_count) = crate::test_support::spawn_https_dns(None, 120).await;
    crate::bootstrap::set_global(crate::bootstrap::BootstrapResolver::parse(&format!(
        "udp://{dns_addr}"
    )));

    let valid_b64 = base64::engine::general_purpose::STANDARD.encode(ECH_CONFIG_LIST);
    let temp = tempfile::tempdir().unwrap();
    let malformed_file = temp.path().join("malformed.txt");
    std::fs::write(&malformed_file, "AA==").unwrap();
    let valid_file = temp.path().join("valid.txt");
    std::fs::write(&valid_file, &valid_b64).unwrap();
    let missing_path = temp.path().join("missing.txt");

    let base_node = || {
        let mut node = skip_verify_node();
        node.name = "quic-ech".into();
        node.host = "quic-ech-discovery.test".into();
        node.address = "quic-ech-discovery.test:443".into();
        node.port = 443;
        node.tls_mut().unwrap().ech_enabled = true;
        node
    };

    let mut bad_inline = base_node();
    bad_inline.tls_mut().unwrap().ech_config = Some("AA==".into());
    assert!(
        crate::quic::client_config(&bad_inline, &[b"h3"], Default::default())
            .await
            .is_err()
    );
    assert_eq!(dns_count.load(Ordering::SeqCst), 0);

    let mut bad_file = base_node();
    bad_file.tls_mut().unwrap().ech_config_path =
        Some(malformed_file.to_string_lossy().into_owned());
    assert!(
        crate::quic::client_config(&bad_file, &[b"h3"], Default::default())
            .await
            .is_err()
    );
    assert_eq!(dns_count.load(Ordering::SeqCst), 0);

    let mut missing_file = base_node();
    missing_file.tls_mut().unwrap().ech_config_path =
        Some(missing_path.to_string_lossy().into_owned());
    assert!(
        crate::quic::client_config(&missing_file, &[b"h3"], Default::default())
            .await
            .is_err()
    );
    assert_eq!(dns_count.load(Ordering::SeqCst), 0);

    let mut static_inline = base_node();
    static_inline.tls_mut().unwrap().ech_config = Some(valid_b64);
    assert!(
        crate::quic::client_config(&static_inline, &[b"h3"], Default::default())
            .await
            .is_ok()
    );
    assert_eq!(dns_count.load(Ordering::SeqCst), 0);

    let mut static_file = base_node();
    static_file.tls_mut().unwrap().ech_config_path =
        Some(valid_file.to_string_lossy().into_owned());
    assert!(
        crate::quic::client_config(&static_file, &[b"h3"], Default::default())
            .await
            .is_ok()
    );
    assert_eq!(dns_count.load(Ordering::SeqCst), 0);

    let discovery_only = base_node();
    assert!(
        crate::quic::client_config(&discovery_only, &[b"h3"], Default::default())
            .await
            .is_ok()
    );
    assert_eq!(
        dns_count.load(Ordering::SeqCst),
        1,
        "discovery-only QUIC node must query DNS HTTPS RR"
    );

    crate::bootstrap::set_global(None);
}
