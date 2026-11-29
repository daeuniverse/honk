use super::tests::{loopback_connect, server_cert, spawn_server, test_node};
use super::*;
use base64::Engine as _;
use base64::engine::general_purpose;
use boring::pkey::PKey;
use boring::ssl::{ExtensionType, SslAcceptor};
use std::io::Read;
use std::net::TcpListener;
use std::thread;

fn encode_ech_config_list(configs: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = configs.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(2 + total);
    out.extend_from_slice(&(total as u16).to_be_bytes());
    for config in configs {
        out.extend_from_slice(config);
    }
    out
}

fn encode_ech_config(version: u16, contents: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + contents.len());
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    out.extend_from_slice(contents);
    out
}

fn encode_ech_contents(
    kem_id: u16,
    public_key: &[u8],
    cipher_suites: &[u8],
    public_name: &[u8],
    extensions: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0x01); // config_id
    out.extend_from_slice(&kem_id.to_be_bytes());
    out.extend_from_slice(&(public_key.len() as u16).to_be_bytes());
    out.extend_from_slice(public_key);
    out.extend_from_slice(&(cipher_suites.len() as u16).to_be_bytes());
    out.extend_from_slice(cipher_suites);
    out.push(64); // maximum_name_length
    out.push(public_name.len() as u8);
    out.extend_from_slice(public_name);
    out.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    out.extend_from_slice(extensions);
    out
}

#[test]
fn ech_config_list_validation_matches_boringssl() {
    static ECH_CONFIG: &[u8] = include_bytes!("../../tests/fixtures/echconfig");
    static ECH_CONFIG_LIST: &[u8] = include_bytes!("../../tests/fixtures/echconfiglist");

    let ctx = SslConnector::builder(SslMethod::tls()).unwrap().build();
    let boring_accepts = |bytes: &[u8]| {
        let mut cfg = ctx.configure().unwrap();
        cfg.set_ech_config_list(bytes).is_ok()
    };

    let valid_contents =
        encode_ech_contents(0x0020, &[7u8; 32], &[0, 1, 0, 1], b"ech.example", &[]);
    let mut trailing_contents = valid_contents.clone();
    trailing_contents.push(0x00);
    let mut trailing_list = ECH_CONFIG_LIST.to_vec();
    trailing_list.push(0x00);

    let cases = [
        ("real fixture", ECH_CONFIG_LIST.to_vec(), true),
        (
            "multi-entry list",
            encode_ech_config_list(&[
                ECH_CONFIG.to_vec(),
                encode_ech_config(0xfe0d, &valid_contents),
            ]),
            true,
        ),
        (
            "unknown version 0xfe0e",
            encode_ech_config_list(&[encode_ech_config(0xfe0e, b"\x01\x02\x03")]),
            true,
        ),
        (
            "non-LDH non-empty public_name",
            encode_ech_config_list(&[encode_ech_config(
                0xfe0d,
                &encode_ech_contents(0x0020, &[7u8; 32], &[0, 1, 0, 1], b"bad_name!.example", &[]),
            )]),
            true,
        ),
        (
            "empty public_name",
            encode_ech_config_list(&[encode_ech_config(
                0xfe0d,
                &encode_ech_contents(0x0020, &[7u8; 32], &[0, 1, 0, 1], b"", &[]),
            )]),
            false,
        ),
        (
            "empty public_key",
            encode_ech_config_list(&[encode_ech_config(
                0xfe0d,
                &encode_ech_contents(0x0020, &[], &[0, 1, 0, 1], b"ech.example", &[]),
            )]),
            false,
        ),
        (
            "misaligned cipher_suites",
            encode_ech_config_list(&[encode_ech_config(
                0xfe0d,
                &encode_ech_contents(0x0020, &[7u8; 32], &[0, 1, 0], b"ech.example", &[]),
            )]),
            false,
        ),
        (
            "empty cipher_suites",
            encode_ech_config_list(&[encode_ech_config(
                0xfe0d,
                &encode_ech_contents(0x0020, &[7u8; 32], &[], b"ech.example", &[]),
            )]),
            false,
        ),
        (
            "high-bit mandatory extension",
            encode_ech_config_list(&[encode_ech_config(
                0xfe0d,
                &encode_ech_contents(
                    0x0020,
                    &[7u8; 32],
                    &[0, 1, 0, 1],
                    b"ech.example",
                    &[0x80, 0x01, 0x00, 0x02, 0xaa, 0xbb],
                ),
            )]),
            true,
        ),
        ("truncated outer header", vec![0x00], false),
        (
            "truncated config header",
            vec![0x00, 0x03, 0xfe, 0x0d, 0x00],
            false,
        ),
        (
            "truncated config contents",
            ECH_CONFIG_LIST[..ECH_CONFIG_LIST.len() - 1].to_vec(),
            false,
        ),
        (
            "truncated extension",
            encode_ech_config_list(&[encode_ech_config(
                0xfe0d,
                &encode_ech_contents(
                    0x0020,
                    &[7u8; 32],
                    &[0, 1, 0, 1],
                    b"ech.example",
                    &[0x00, 0x01, 0x00, 0x04, 0xaa, 0xbb],
                ),
            )]),
            false,
        ),
        (
            "trailing bytes inside config contents",
            encode_ech_config_list(&[encode_ech_config(0xfe0d, &trailing_contents)]),
            false,
        ),
        ("trailing bytes after list", trailing_list, false),
        ("empty slice", Vec::new(), false),
        ("empty list", vec![0x00, 0x00], false),
        (
            "AA==",
            general_purpose::STANDARD.decode("AA==").unwrap(),
            false,
        ),
    ];

    for (label, bytes, expected) in cases {
        let config_ok = validate_ech_config_list(&bytes).is_ok();
        let boring_ok = boring_accepts(&bytes);
        assert_eq!(
            config_ok, boring_ok,
            "{label}: honk-config ({config_ok}) != BoringSSL ({boring_ok})"
        );
        assert_eq!(
            config_ok, expected,
            "{label}: unexpected validation outcome"
        );
    }
    assert!(decode_and_validate_ech_config_list("AA==").is_err());
}

#[test]
fn load_ech_config_list_validates_and_preserves_io_error() {
    let mut inline = test_node();
    inline.name = "bad-inline".into();
    inline.tls_mut().unwrap().ech_config = Some("AA==".into());
    let err = load_ech_config_list_with_reader(&inline, |_| unreachable!()).unwrap_err();
    assert!(err.to_string().contains("ech_config"), "{err:#}");

    let mut path_node = test_node();
    path_node.name = "bad-path".into();
    path_node.tls_mut().unwrap().ech_config_path = Some("/missing/ech.txt".into());

    let err = load_ech_config_list_with_reader(&path_node, |_| {
        Err(anyhow::Error::new(io::Error::new(
            io::ErrorKind::NotFound,
            "missing",
        )))
    })
    .unwrap_err();
    let io_err = err
        .chain()
        .find_map(|cause| cause.downcast_ref::<io::Error>())
        .expect("typed io::Error must survive load_ech_config_list_with_reader");
    assert_eq!(io_err.kind(), io::ErrorKind::NotFound);

    let err = load_ech_config_list_with_reader(&path_node, |_| Ok("AA==".into())).unwrap_err();
    assert!(err.to_string().contains("ech_config_path"), "{err:#}");
    assert!(
        err.chain()
            .find_map(|cause| cause.downcast_ref::<io::Error>())
            .is_none()
    );
}

#[tokio::test]
async fn discover_ech_config_negatively_caches_malformed_https_rr() {
    use std::sync::atomic::Ordering as AOrd;
    use tokio::io::AsyncWriteExt;

    if crate::bootstrap::run_global_test_in_child(
        "tls::ech_tests::discover_ech_config_negatively_caches_malformed_https_rr",
    ) {
        return;
    }

    let (addr, count) =
        crate::test_support::spawn_https_dns(Some(b"\x00\x01bad".to_vec()), 120).await;
    crate::bootstrap::set_global(crate::bootstrap::BootstrapResolver::parse(&format!(
        "udp://{addr}"
    )));

    assert_eq!(discover_ech_config("malformed-ech.test").await, None);
    assert_eq!(discover_ech_config("malformed-ech.test").await, None);
    assert_eq!(
        count.load(AOrd::SeqCst),
        1,
        "second lookup must hit negative cache"
    );

    let mut node = test_node();
    node.tls_mut().unwrap().ech_enabled = true;
    let (cert, key) = server_cert();
    let (port, server) = spawn_server(&cert, &key);
    let mut stream = loopback_connect(&node, true, port)
        .await
        .expect("malformed discovered ECH must fail open");
    assert!(!stream.ssl().ech_accepted());
    stream.write_all(b"ok").await.unwrap();
    stream.shutdown().await.unwrap();
    assert_eq!(server.join().unwrap(), b"ok");
    assert_eq!(count.load(AOrd::SeqCst), 2);
    assert_eq!(discover_ech_config("localhost").await, None);
    assert_eq!(count.load(AOrd::SeqCst), 2);

    crate::bootstrap::set_global(None);
}

struct ObservedEch {
    received: Vec<u8>,
    saw_ech_ext: bool,
}

fn spawn_ech_ext_server(cert_pem: &str, key_pem: &str) -> (u16, thread::JoinHandle<ObservedEch>) {
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor
        .set_certificate(&X509::from_pem(cert_pem.as_bytes()).unwrap())
        .unwrap();
    acceptor
        .set_private_key(&PKey::private_key_from_pem(key_pem.as_bytes()).unwrap())
        .unwrap();
    let saw_ech = Arc::new(AtomicBool::new(false));
    let capture = Arc::clone(&saw_ech);
    acceptor.set_select_certificate_callback(move |client_hello| {
        capture.store(
            client_hello
                .get_extension(ExtensionType::from(0xfe0d))
                .is_some(),
            Ordering::Release,
        );
        Ok(())
    });
    let acceptor = acceptor.build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut tls = acceptor.accept(stream).unwrap();
        let mut received = Vec::new();
        tls.read_to_end(&mut received).ok();
        ObservedEch {
            received,
            saw_ech_ext: saw_ech.load(Ordering::Acquire),
        }
    });
    (port, handle)
}

#[tokio::test]
async fn unsupported_ech_config_sends_grease_in_chrome_mode() {
    use tokio::io::AsyncWriteExt;

    if crate::bootstrap::run_global_test_in_child(
        "tls::ech_tests::unsupported_ech_config_sends_grease_in_chrome_mode",
    ) {
        return;
    }

    let cases = [
        (
            "unknown-version",
            encode_ech_config_list(&[encode_ech_config(0xfe0e, b"\x01\x02\x03")]),
        ),
        (
            "unsupported-kem",
            encode_ech_config_list(&[encode_ech_config(
                0xfe0d,
                &encode_ech_contents(0x9999, &[7u8; 32], &[0, 1, 0, 1], b"ech.example", &[]),
            )]),
        ),
    ];

    for (label, list) in cases {
        let encoded = general_purpose::STANDARD.encode(&list);
        for chrome in [true, false] {
            let mut node = test_node();
            let tls = node.tls_mut().unwrap();
            tls.ech_enabled = true;
            tls.ech_config = Some(encoded.clone());

            let (cert, key) = server_cert();
            let (port, server) = spawn_ech_ext_server(&cert, &key);
            let mut stream = loopback_connect(&node, chrome, port)
                .await
                .unwrap_or_else(|e| panic!("{label} chrome={chrome}: {e:?}"));
            assert!(!stream.ssl().ech_accepted(), "{label} chrome={chrome}");
            stream.write_all(b"ok").await.unwrap();
            stream.shutdown().await.unwrap();
            let observed = server.join().unwrap();
            assert_eq!(observed.received, b"ok", "{label} chrome={chrome}");
            assert_eq!(
                observed.saw_ech_ext, chrome,
                "{label} chrome={chrome}: unexpected ECH GREASE presence"
            );
        }
    }
}
