use std::sync::Arc;

use boring::{
    ssl::{SslAlert, SslVerifyError, SslVerifyMode},
    x509::store::X509StoreBuilder,
};
use bytes::Bytes;

use super::super::{
    config::QuicClientConfig,
    error::ConnectionError,
    testutil::*,
    tls::{PreparedTls, TICKETS, TicketCache, TlsOptions},
};

#[test]
fn resumed_handshake_consumes_rotating_tickets_and_uses_new_stream_limits() {
    let cfg = config(tls("rotate", "localhost", skip()), Default::default());
    let key = cfg.session.ticket_key.as_ref().unwrap();
    let mut peer = Peer::new();
    peer.config.set_initial_max_streams_bidi(4);
    let mut first = Pipe::new(&cfg, &mut peer);
    assert!(first.client.offered_ticket.is_none());
    first.deliver_to_server();
    first.deliver_to_client(1500);
    first.deliver_to_server();
    let mut tickets = Vec::new();
    let mut buf = [0; 128];
    while let Ok((n, info)) = first.server.send_on_path_with_meta_at(
        &mut buf,
        None,
        None,
        first.now,
        quiche::SendMode::Normal,
        |_, _| {},
    ) {
        let res = first.client.on_recv_batch(
            first.now,
            [(
                &mut buf[..n],
                quiche::RecvInfo {
                    from: info.from,
                    to: info.to,
                },
            )],
        );
        res.unwrap();
        first.client.collect_events().notify();
        assert!(first.client.conn.take_tls_session_der().is_none());
        if let Some(der) = TICKETS.lock().get(key)
            && tickets.last() != Some(&der)
        {
            tickets.push(der);
        }
    }
    assert!(tickets.len() >= 2, "must receive distinct complete tickets");
    first.handshake().unwrap();
    assert_eq!(first.client.conn.peer_streams_left_bidi(), 4);
    peer.config.set_initial_max_streams_bidi(1);
    let mut second = Pipe::new(&cfg, &mut peer);
    assert_eq!(second.client.offered_ticket, tickets.last().cloned());
    second.handshake().unwrap();
    let hs = second.client.handshake_data().unwrap();
    assert!(hs.session_reused && !hs.early_data_accepted && second.server.is_resumed());
    assert_eq!(second.client.conn.peer_streams_left_bidi(), 1);
    assert_eq!(
        write(&mut second.client, 0, &mut [Bytes::from_static(b"request")]),
        7
    );
    assert!(
        second
            .client
            .accept_chunks(4, &mut [Bytes::from_static(b"blocked")])
            .is_pending()
    );
    second.turn();
    assert!(second.server.peer_error().is_none());
    assert_eq!(
        second.client.conn.set_tls_session_1rtt(&tickets[0]),
        Err(quiche::Error::InvalidState)
    );
    let mut started = client(&cfg);
    assert!(
        started
            .conn
            .send_on_path_with_meta_at(
                &mut [0; 1500],
                None,
                None,
                first.now,
                quiche::SendMode::Normal,
                |_, _| {}
            )
            .is_ok()
    );
    assert_eq!(
        started.conn.set_tls_session_1rtt(&tickets[0]),
        Err(quiche::Error::InvalidState)
    );
}

#[test]
fn verification_policy_and_pin_never_share_resumption() {
    let mut peer = Peer::new();
    let open = config(
        tls("pin-isolation", "localhost", skip()),
        Default::default(),
    );
    Pipe::new(&open, &mut peer).handshake().unwrap();
    let key = open.session.ticket_key.as_ref().unwrap();
    let ticket = TICKETS.lock().get(key).unwrap();
    let strict = config(
        tls("pin-isolation", "localhost", Default::default()),
        Default::default(),
    );
    let mut verify = Pipe::new(&strict, &mut peer);
    assert!(verify.client.offered_ticket.is_none());
    assert!(matches!(
        verify.handshake(),
        Err(ConnectionError::TlsAlert(_))
    ));
    for (pin, pass) in [(peer.pin(), true), ([0; 32], false)] {
        let cfg = config(
            tls(
                "pin-isolation",
                "localhost",
                TlsOptions {
                    pin_sha256: Some(pin),
                    ..skip()
                },
            ),
            Default::default(),
        );
        let mut p = Pipe::new(&cfg, &mut peer);
        assert!(p.client.offered_ticket.is_none());
        if pass {
            p.handshake().unwrap();
            p.turn();
            assert!(!p.client.handshake_data().unwrap().session_reused);
        } else {
            assert!(matches!(p.handshake(), Err(ConnectionError::TlsAlert(42))));
        }
        assert_eq!(TICKETS.lock().get(key), Some(ticket.clone()));
    }
}

#[test]
fn rejected_cached_ticket_falls_back_to_verified_1rtt() {
    let mut peer = Peer::new();
    for (name, valid) in [("localhost", true), ("wrong.test", false)] {
        let mut policy = tls("rejected-ticket", name, Default::default());
        let mut roots = X509StoreBuilder::new().unwrap();
        roots.add_cert(peer.cert.clone()).unwrap();
        policy.builder.set_verify_cert_store(roots.build()).unwrap();
        let key = Arc::clone(policy.session.ticket_key.as_ref().unwrap());
        TICKETS.lock().insert(Arc::clone(&key), Bytes::new());

        let mut pipe = Pipe::new(&config(policy, Default::default()), &mut peer);
        assert!(pipe.client.offered_ticket.is_none());
        assert!(TICKETS.lock().get(&key).is_none());
        if valid {
            pipe.handshake().unwrap();
            let hs = pipe.client.handshake_data().unwrap();
            assert!(!hs.session_reused && !hs.early_data_accepted);
        } else {
            assert!(matches!(
                pipe.handshake(),
                Err(ConnectionError::TlsAlert(_))
            ));
        }
    }
}

#[test]
fn failed_handshake_evicts_only_the_session_it_offered() {
    let mut peer = Peer::new();
    let cfg = config(
        tls("compare-evict", "localhost", skip()),
        Default::default(),
    );
    Pipe::new(&cfg, &mut peer).handshake().unwrap();
    let key = cfg.session.ticket_key.as_ref().unwrap();
    let mut stale = Pipe::new(&cfg, &mut peer);
    let mut rejected = Pipe::new(&cfg, &mut peer);
    let old = stale.client.offered_ticket.clone().unwrap();
    rejected
        .client
        .carrier_lost(std::io::Error::other("handshake carrier lost"))
        .notify();
    assert!(TICKETS.lock().get(key).is_none());
    let mut replacement = Pipe::new(&cfg, &mut peer);
    replacement.handshake().unwrap();
    let new = TICKETS.lock().get(key).unwrap();
    assert_ne!(old, new);
    stale
        .client
        .carrier_lost(std::io::Error::other("stale carrier lost"))
        .notify();
    assert_eq!(TICKETS.lock().get(key), Some(new));
}

#[test]
fn ticket_cache_evicts_fifo_at_64_entries() {
    let mut cache = TicketCache::default();
    for i in 0..64 {
        cache.insert(Arc::from(i.to_string()), Bytes::from_static(b"old"));
    }
    cache.insert(Arc::from("0"), Bytes::from_static(b"renewed"));
    assert!(cache.get("1").is_some());
    cache.insert(Arc::from("64"), Bytes::from_static(b"new"));
    assert!(cache.get("1").is_none());
    assert_eq!(cache.get("0").unwrap(), b"renewed"[..]);
}

#[test]
fn ipv4_san_verification_sni_and_chrome_grease() {
    check_sans(&[
        ("127.0.0.1", "127.0.0.1", true),
        ("127.0.0.1", "127.0.0.2", false),
        ("localhost", "127.0.0.1", false),
    ]);
}

#[test]
fn ipv6_san_verification_sni_and_chrome_grease() {
    check_sans(&[
        ("2001:db8::1", "2001:db8::1", true),
        ("2001:db8::1", "2001:db8::2", false),
    ]);
}

#[test]
fn dns_san_verification_sni_and_chrome_grease() {
    check_sans(&[
        ("localhost", "localhost", true),
        ("localhost", "other.test", false),
        ("*.example.com", "foo.example.com", true),
        ("f*.example.com", "foo.example.com", false),
    ]);
}

fn check_sans(cases: &[(&str, &str, bool)]) {
    use boring::ssl::ExtensionType;

    for &(san, name, valid) in cases {
        for chrome in [false, true] {
            let received = Arc::new(parking_lot::Mutex::new(None));
            let capture = received.clone();
            let mut peer = Peer::with_sans(&[san], |builder| {
                builder.set_select_certificate_callback(move |hello| {
                    *capture.lock() = Some((
                        hello.get_extension(ExtensionType::SERVER_NAME).is_some(),
                        hello
                            .get_extension(ExtensionType::ENCRYPTED_CLIENT_HELLO)
                            .is_some(),
                    ));
                    Ok(())
                });
            });
            let identity = format!("verify-{san}-{chrome}");
            let mut t = tls(
                &identity,
                name,
                TlsOptions {
                    chrome,
                    ..Default::default()
                },
            );
            let mut roots = X509StoreBuilder::new().unwrap();
            roots.add_cert(peer.cert.clone()).unwrap();
            t.builder.set_verify_cert_store(roots.build()).unwrap();
            let cfg = config(t, Default::default());
            let conn = cfg
                .connect(
                    &quiche::ConnectionId::from_ref(b"client01"),
                    CLIENT,
                    SERVER,
                    chrome.then_some(super::super::config::PacketMtu::symmetric(1200)),
                )
                .unwrap();
            let mut pipe = Pipe::with_client(conn, &mut peer);
            assert!(pipe.client.offered_ticket.is_none());
            let result = pipe.handshake();
            let dns = name.parse::<std::net::IpAddr>().is_err();
            assert_eq!(
                *received.lock(),
                Some((dns, chrome)),
                "ClientHello for {name}"
            );
            assert_eq!(pipe.server.server_name(), dns.then_some(name));
            assert_eq!(result.is_ok(), valid, "SAN {san}, name {name}: {result:?}");
            if !valid {
                assert!(matches!(result, Err(ConnectionError::TlsAlert(_))));
            }
        }
    }
}

#[tokio::test]
async fn ipv6_share_links_use_effective_quic_name_without_rewriting_identity() {
    use honk_config::node::Node;
    let uuid = "00000000-0000-4000-8000-000000000001";
    for scheme in [
        "hysteria2://secret".to_owned(),
        format!("tuic://{uuid}:secret"),
        format!("juicity://{uuid}:secret"),
    ] {
        for (query, expected) in [
            ("", "2001:db8::1"),
            ("?sni=edge.example", "edge.example"),
            ("?sni=%5B::1%5D", "::1"),
        ] {
            let node =
                Node::from_share_link(&format!("{scheme}@[2001:db8::1]:443/{query}")).unwrap();
            let identity = node.derive_id();
            let t = PreparedTls::for_node(&node, &[b"h3"]).await.unwrap();
            assert_eq!(t.session.name, expected, "{scheme} {query}");
            assert_eq!(node.host(), "[2001:db8::1]");
            assert_eq!(node.derive_id(), identity);
        }
    }
}

fn invalid_names() -> [String; 4] {
    [
        String::new(),
        "a\0b".into(),
        "x".repeat(256),
        "é".repeat(128),
    ]
}

#[tokio::test]
async fn invalid_quic_names_rejected_for_nodes_even_with_skip_or_pin() {
    use honk_config::node::Node;
    let mut node = Node::from_share_link("hysteria2://secret@127.0.0.1:443/").unwrap();
    for name in invalid_names() {
        for (skip, pin) in [(false, None), (true, None), (true, Some("00".repeat(32)))] {
            let options = node.tls_mut().unwrap();
            options.sni = Some(name.clone());
            options.skip_cert_verify = skip;
            options.pin_sha256 = pin;
            let err = PreparedTls::for_node(&node, &[b"h3"])
                .await
                .err()
                .expect("bad node name");
            assert_eq!(err.to_string(), "invalid QUIC TLS server name");
        }
    }
}

#[test]
fn invalid_quic_names_rejected_for_dns_and_ipv6_normalized() {
    for name in invalid_names() {
        for doh3 in [false, true] {
            assert!(
                QuicClientConfig::for_dns("localhost", 443, &name, doh3).is_err(),
                "DNS: {name:?}"
            );
        }
    }
    for name in ["[::1]", "[not-ipv6]", &"a".repeat(255)] {
        let cfg = QuicClientConfig::for_dns("resolver.example", 443, name, true).unwrap();
        let expected = if name == "[::1]" { "::1" } else { name };
        assert_eq!(cfg.session.name, expected);
    }
}

#[test]
fn unknown_ca_flushes_typed_transport_close_to_peer() {
    let mut options = tls("alert", "localhost", Default::default());
    options
        .builder
        .set_custom_verify_callback(SslVerifyMode::PEER, |_| {
            Err(SslVerifyError::Invalid(SslAlert::UNKNOWN_CA))
        });
    let mut p = Pipe::new(&config(options, Default::default()), &mut Peer::new());
    assert!(matches!(p.handshake(), Err(ConnectionError::TlsAlert(48))));
    assert!(p.deliver_to_server() > 0);
    let close = p.server.peer_error().unwrap();
    assert!(!close.is_app);
    assert_eq!(close.error_code, 0x100 + 48);
    assert!(matches!(
        ConnectionError::from(close),
        ConnectionError::TlsAlert(48)
    ));
}

#[test]
fn chrome_grease_connects_but_real_ech_fails_closed_against_plain_peer() {
    let mut peer = Peer::new();
    let cfg = config(
        tls(
            "chrome-grease",
            "localhost",
            TlsOptions {
                chrome: true,
                ..skip()
            },
        ),
        Default::default(),
    );
    let mut grease = Pipe::new(&cfg, &mut peer);
    grease.handshake().unwrap();
    let list = include_bytes!("../../../../tests/fixtures/echconfiglist");
    let cfg = config(
        tls(
            "ech-real",
            "localhost",
            TlsOptions {
                chrome: true,
                ech: Some(list.to_vec()),
                ..skip()
            },
        ),
        Default::default(),
    );
    let key = cfg.session.ticket_key.as_ref().unwrap();
    TICKETS.lock().insert(Arc::clone(key), Bytes::new());
    let mut ech = Pipe::new(&cfg, &mut peer);
    assert!(matches!(ech.handshake(), Err(ConnectionError::TlsAlert(_))));
    assert_ne!(ech.server.server_name(), Some("localhost"));
}

#[test]
fn quic_ech_rejects_bad_wire_and_greases_unknown_versions() {
    use boring::ssl::ExtensionType;
    for bytes in [vec![], vec![0], vec![0, 4, 0xfe, 13, 0, 0]] {
        assert!(
            PreparedTls::new(
                "bad",
                443,
                "localhost",
                &[b"h3"],
                TlsOptions {
                    ech: Some(bytes),
                    ..skip()
                }
            )
            .is_err()
        );
    }
    for chrome in [false, true] {
        let seen = Arc::new(parking_lot::Mutex::new(None));
        let event = seen.clone();
        let mut peer = Peer::with_sans(&["localhost"], |builder| {
            builder.set_select_certificate_callback(move |hello| {
                *event.lock() = Some(
                    hello
                        .get_extension(ExtensionType::ENCRYPTED_CLIENT_HELLO)
                        .is_some(),
                );
                Ok(())
            });
        });
        let prepared = tls(
            "unknown-ech",
            "localhost",
            TlsOptions {
                chrome,
                ech: Some(vec![0, 4, 0xfe, 14, 0, 0]),
                ..skip()
            },
        );
        let mut pipe = Pipe::new(&config(prepared, Default::default()), &mut peer);
        pipe.handshake().unwrap();
        assert_eq!(*seen.lock(), Some(chrome));
    }
}
