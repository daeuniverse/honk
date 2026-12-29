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
    assert!(first.client.tickets.offered.is_none());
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
    assert_eq!(second.client.tickets.offered, tickets.last().cloned());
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
    assert!(verify.client.tickets.offered.is_none());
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
        assert!(p.client.tickets.offered.is_none());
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
        assert!(pipe.client.tickets.offered.is_none());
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
    let old = stale.client.tickets.offered.clone().unwrap();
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
                    &Default::default(),
                )
                .unwrap();
            let mut pipe = Pipe::with_client(conn, &mut peer);
            assert!(pipe.client.tickets.offered.is_none());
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

#[test]
fn ipv6_share_links_use_effective_quic_name_without_rewriting_identity() {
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
            let t = PreparedTls::for_node(&node, &[b"h3"]).unwrap();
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

#[test]
fn invalid_quic_names_rejected_for_nodes_even_with_skip_or_pin() {
    use honk_config::node::Node;
    let mut node = Node::from_share_link("hysteria2://secret@127.0.0.1:443/").unwrap();
    for name in invalid_names() {
        for (skip, pin) in [(false, None), (true, None), (true, Some("00".repeat(32)))] {
            let options = node.tls_mut().unwrap();
            options.sni = Some(name.clone());
            options.skip_cert_verify = skip;
            options.pin_sha256 = pin;
            let err = PreparedTls::for_node(&node, &[b"h3"])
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

fn ech_peer(name: &str) -> Peer {
    use boring::{hpke::HpkeKey, ssl::SslEchKeys};
    Peer::with_sans(&[name], |builder| {
        let key = HpkeKey::dhkem_p256_sha256(include_bytes!("../../../../tests/fixtures/echkey"))
            .unwrap();
        let mut keys = SslEchKeys::builder().unwrap();
        keys.add_key(
            true,
            include_bytes!("../../../../tests/fixtures/echconfig"),
            key,
        )
        .unwrap();
        builder.set_ech_keys(&keys.build()).unwrap();
    })
}

#[test]
fn quic_tickets_are_isolated_in_both_directions_across_ech_dials() {
    let mut peer = ech_peer("localhost");
    let mut node = honk_config::node::Node::from_share_link(
        "hy2://p@ticket-isolation.test:443?ech=1&sni=localhost",
    )
    .unwrap();
    node.tls_mut().unwrap().skip_cert_verify = true;
    let cfg = config(
        PreparedTls::for_node(&node, &[b"h3"]).unwrap(),
        Default::default(),
    );
    let dial = |ech: bool| {
        let discovery = crate::tls::EchDiscovery {
            config: ech.then(|| {
                Arc::from(include_bytes!("../../../../tests/fixtures/echconfiglist").as_slice())
            }),
            required: ech,
        };
        client_with_discovery(&cfg, &discovery)
    };
    let first = dial(false);
    assert!(first.tickets.offered.is_none());
    let plain_key = first.tickets.key.clone().unwrap();
    Pipe::with_client(first, &mut peer).handshake().unwrap();
    let plain_ticket = TICKETS.lock().get(&plain_key).unwrap();
    let encrypted = dial(true);
    assert!(
        encrypted.tickets.offered.is_none(),
        "plain ticket offered on ECH dial"
    );
    let ech_key = encrypted.tickets.key.clone().unwrap();
    let mut rejected = Pipe::with_client(dial(true), &mut Peer::new());
    assert!(
        rejected.handshake().is_err(),
        "a peer without ECH keys cannot complete a strict dial"
    );
    assert!(TICKETS.lock().get(&ech_key).is_none());
    let mut pipe = Pipe::with_client(encrypted, &mut peer);
    pipe.handshake().unwrap();
    assert!(pipe.client.conn.as_mut().ech_accepted());
    let encrypted_ticket = TICKETS.lock().get(&ech_key).unwrap();
    assert_ne!(plain_ticket, encrypted_ticket);
    assert_eq!(
        dial(false).tickets.offered,
        Some(plain_ticket),
        "ECH ticket crossed into plain dial"
    );
    assert_eq!(dial(true).tickets.offered, Some(encrypted_ticket));
}

#[test]
fn strict_ech_rejects_a_completed_plain_handshake_before_ticket_publication() {
    let cfg = config(
        tls("strict-ech-rejection", "localhost", skip()),
        Default::default(),
    );
    let key = cfg.session.ticket_key.as_ref().unwrap();
    let mut pipe = Pipe::new(&cfg, &mut Peer::new());
    // Inject an unaccepted TLS result at the post-handshake boundary, independently
    // of BoringSSL's own early ECH_REJECTED alert for a real offer.
    pipe.client.require_ech = true;
    let result = pipe.handshake();
    assert!(pipe.client.conn.is_established());
    let close = pipe
        .client
        .conn
        .local_error()
        .expect("ECH refusal must send CONNECTION_CLOSE");
    assert!(!close.is_app);
    assert_eq!(close.error_code, 0x0150);
    assert_eq!(close.reason, b"ech required");
    assert!(matches!(
        result,
        Err(ConnectionError::Quic(quiche::Error::TlsFail))
    ));
    pipe.turn();
    assert!(TICKETS.lock().get(key).is_none());
}

#[test]
fn quic_does_not_store_unaccepted_ech_tickets() {
    let cfg = config(
        tls("unaccepted-ech", "localhost", skip()),
        Default::default(),
    );
    let mut pipe = Pipe::new(&cfg, &mut Peer::new());
    let key = cfg.session.ticket_key.as_ref().unwrap();
    pipe.client.tickets.ech = true;
    pipe.handshake().unwrap();
    assert!(!pipe.client.conn.as_mut().ech_accepted());
    assert!(TICKETS.lock().get(key).is_none());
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

#[tokio::test]
async fn explicit_ech_quic_owner_is_not_sni_or_ip_san_and_partitions_tickets() {
    use crate::bootstrap::{EchLookup, EchResolver};
    if crate::bootstrap::run_global_test_in_child(
        "quic::engine::tests::tls::explicit_ech_quic_owner_is_not_sni_or_ip_san_and_partitions_tickets",
    ) {
        return;
    }
    #[derive(Default)]
    struct Resolver(parking_lot::Mutex<Vec<String>>);
    impl EchResolver for Resolver {
        fn lookup(&self, host: &str) -> std::io::Result<Option<EchLookup>> {
            self.0.lock().push(host.into());
            let mut reply = vec![0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
            for label in host.split('.') {
                reply.push(label.len() as u8);
                reply.extend_from_slice(label.as_bytes());
            }
            reply.extend_from_slice(&[
                0, 0, 65, 0, 1, 192, 12, 0, 65, 0, 1, 0, 0, 0, 0, 0, 71, 0, 1, 0, 0, 5, 0, 64,
            ]);
            reply.extend_from_slice(include_bytes!("../../../../tests/fixtures/echconfiglist"));
            Ok(Some(Box::pin(std::future::ready(Ok(reply)))))
        }
    }
    let resolver = Arc::new(Resolver::default());
    crate::bootstrap::set_ech_resolver(Some(resolver.clone()));
    for name in ["origin.test", "127.0.0.1"] {
        let mut peer = ech_peer(name);
        let mut keys = std::collections::HashSet::new();
        let mut queries = vec!["first.test", "second.test"];
        if name == "origin.test" {
            queries.extend(["1", "origin.test"]);
        }
        for owner in queries {
            let node = honk_config::node::Node::from_share_link(&format!(
                "hy2://p@peer.test:443?ech={owner}&sni={name}"
            ))
            .unwrap();
            let mut tls = PreparedTls::for_node(&node, &[b"h3"]).unwrap();
            let mut roots = X509StoreBuilder::new().unwrap();
            roots.add_cert(peer.cert.clone()).unwrap();
            tls.builder.set_verify_cert_store(roots.build()).unwrap();
            let config = config(tls, Default::default());
            assert_eq!(config.session.name, name);
            let discovery = config.discover_ech().await.unwrap();
            assert_eq!(
                resolver.0.lock().pop().as_deref(),
                Some(if owner == "1" { name } else { owner }),
                "wrong QUIC HTTPS RR owner"
            );
            let connect = || client_with_discovery(&config, &discovery);
            let core = connect();
            assert!(
                core.tickets.offered.is_none(),
                "a different query owner must not resume this session"
            );
            assert!(keys.insert(core.tickets.key.clone().unwrap()));
            let mut pipe = Pipe::with_client(core, &mut peer);
            pipe.handshake().unwrap();
            assert!(pipe.client.conn.as_mut().ech_accepted());
            assert_eq!(
                pipe.server.server_name(),
                (name == "origin.test").then_some(name)
            );
            assert!(
                connect().tickets.offered.is_some(),
                "same query owner should reuse its own ticket"
            );
        }
    }
}

#[test]
fn unknown_static_ech_never_offers_a_cached_quic_ticket() {
    let identity = "unknown-static-psk.test";
    let mut peer = ech_peer("localhost");
    let session = |list: &[u8]| {
        config(
            tls(
                identity,
                "localhost",
                TlsOptions {
                    ech: Some(list.to_vec()),
                    ..skip()
                },
            ),
            Default::default(),
        )
    };
    let real = session(include_bytes!("../../../../tests/fixtures/echconfiglist"));
    let first = client(&real);
    let key = first.tickets.key.clone().unwrap();
    Pipe::with_client(first, &mut peer).handshake().unwrap();
    let ticket = TICKETS.lock().get(&key).expect("peer issued an ECH ticket");
    let unknown = client(&session(&[0, 4, 0xfe, 14, 0, 0]));
    assert!(
        unknown.tickets.offered.is_none(),
        "unselectable list offered a PSK"
    );
    assert!(unknown.tickets.key.is_none());
    assert_eq!(client(&real).tickets.offered, Some(ticket));
}
