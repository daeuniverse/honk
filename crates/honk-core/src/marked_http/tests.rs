use std::time::Duration;

#[test]
fn android_download_roots_match_the_published_trust_anchors() {
    let roots = super::android_download_roots().unwrap();
    let expected = webpki_roots::TLS_SERVER_ROOTS;
    assert_eq!(roots.len(), expected.len());
    for anchor in expected {
        assert!(roots.roots.iter().any(|root| root.subject == anchor.subject
            && root.subject_public_key_info == anchor.subject_public_key_info));
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires root and an isolated network namespace"]
fn marked_downloads_netns() {
    const CHILD: &str = "HONK_MARKED_HTTP_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "marked_http::tests::marked_downloads_netns",
                "--ignored",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env_remove("HTTP_PROXY")
            .env_remove("HTTPS_PROXY")
            .env_remove("ALL_PROXY")
            .env_remove("http_proxy")
            .env_remove("https_proxy")
            .env_remove("all_proxy")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).unwrap();
    honk_outbound::util::init_dae_socket_mark(0x200, false).unwrap();
    for args in [
        vec!["link", "set", "lo", "up"],
        vec!["addr", "add", "198.18.0.1/32", "dev", "lo"],
        vec![
            "-4",
            "route",
            "del",
            "local",
            "198.18.0.1/32",
            "dev",
            "lo",
            "table",
            "local",
        ],
        vec![
            "-4",
            "route",
            "add",
            "local",
            "198.18.0.1/32",
            "dev",
            "lo",
            "table",
            "200",
            "src",
            "127.0.0.1",
        ],
        vec![
            "-6",
            "route",
            "add",
            "local",
            "2001:db8::1/128",
            "dev",
            "lo",
            "table",
            "200",
        ],
        vec![
            "-4",
            "rule",
            "add",
            "fwmark",
            "0x200/0xffffffff",
            "lookup",
            "200",
        ],
        vec![
            "-6",
            "rule",
            "add",
            "fwmark",
            "0x200/0xffffffff",
            "lookup",
            "200",
        ],
    ] {
        let output = std::process::Command::new("ip")
            .args(&args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "ip {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for (bind, address) in [("0.0.0.0:0", "198.18.0.1"), ("[::]:0", "2001:db8::1")] {
            let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
            let target = std::net::SocketAddr::new(address.parse().unwrap(), listener.local_addr().unwrap().port());
            assert!(tokio::net::TcpStream::connect(target).await.is_err(), "unmarked dial must have no route");
            let server = tokio::spawn(async move {
                for _ in 0..3 {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut headers = Vec::new();
                    let mut byte = [0];
                    while !headers.ends_with(b"\r\n\r\n") {
                        stream.read_exact(&mut byte).await.unwrap();
                        headers.push(byte[0]);
                    }
                    let body = "socks5://127.0.0.1:1080#marked";
                    let response = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n", body.len());
                    stream.write_all(response.as_bytes()).await.unwrap();
                }
            });
            let sub = honk_config::subscription::Subscription { url: format!("http://{target}/subscription"), download_detour: "direct".into(), ..Default::default() };
            let nodes = crate::subscription::SubscriptionManager::new().unwrap().fetch(&sub).await.unwrap();
            assert_eq!(nodes[0].name, "marked");
            // An empty detour leaves the fetch to routing, whose fallback here is `direct`.
            {
                let manager = crate::subscription::SubscriptionManager::new().unwrap();
                manager.route_through(direct_routing());
                let sub = honk_config::subscription::Subscription { download_detour: String::new(), ..sub };
                assert_eq!(manager.fetch(&sub).await.unwrap()[0].name, "marked");
            }
            let url = url::Url::parse(&format!("http://{target}/archive")).unwrap();
            let response = super::Client::new().unwrap().get(&url, &http::HeaderMap::new(), Duration::from_secs(1)).await.unwrap();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
            let reply = super::read(response, |_, _| true, deadline.into(), 64).await.unwrap();
            assert_eq!(&*reply.body, b"socks5://127.0.0.1:1080#marked");
            server.await.unwrap();
        }
    });
}

#[cfg(target_os = "linux")]
fn direct_routing() -> crate::download_route::SharedOutbounds {
    use std::sync::Arc;
    let config = honk_config::Config::default();
    crate::download_route::SharedOutbounds {
        published: {
            let router = Arc::new(crate::routing::Router::new(&[], "direct").unwrap());
            let groups = Arc::new(honk_outbound::group::GroupManager::new(
                &config.groups,
                &config.nodes,
            ));
            let runtime =
                Arc::new(honk_outbound::runtime::OutboundRuntimeRegistry::build(&[]).unwrap());
            crate::control::PublishedGenerationHandle::fixture(
                Arc::new(config),
                router,
                groups,
                runtime,
            )
        },
        proxy_registry: Arc::new(honk_outbound::proxy::ProxyRegistry::new()),
    }
}

async fn credential_request(headers: &http::HeaderMap) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut byte = [0];
        while !request.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await.unwrap();
            request.push(byte[0]);
        }
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        String::from_utf8(request).unwrap()
    });
    let url = url::Url::parse(&format!("http://us%40er:p%3Ass@127.0.0.1:{port}/sub")).unwrap();
    let response = super::Client::new()
        .unwrap()
        .get(&url, headers, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(response.status(), 204);
    let request = server.await.unwrap();
    assert!(request.starts_with("GET /sub HTTP/1.1\r\n"), "{request}");
    request
}

#[tokio::test]
async fn url_credentials_become_basic_authorization() {
    use base64::Engine;
    let request = credential_request(&http::HeaderMap::new()).await;
    let authorization = request
        .lines()
        .find_map(|line| line.strip_prefix("authorization: "))
        .expect("URL credentials must produce an Authorization header");
    assert_eq!(
        authorization,
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("us@er:p:ss")
        )
    );
}

#[tokio::test]
async fn explicit_authorization_overrides_url_credentials() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::AUTHORIZATION,
        "Bearer explicit".parse().unwrap(),
    );
    let request = credential_request(&headers).await;
    let authorization: Vec<_> = request
        .lines()
        .filter_map(|line| line.strip_prefix("authorization: "))
        .collect();
    assert_eq!(authorization, ["Bearer explicit"]);
}

fn compress(coding: &str, plain: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut wire = Vec::new();
    match coding {
        "gzip" | "x-gzip" => {
            let mut gzip = flate2::write::GzEncoder::new(&mut wire, Default::default());
            gzip.write_all(plain).unwrap();
            gzip.finish().unwrap();
        }
        "br" => brotli::CompressorWriter::new(&mut wire, 4096, 3, 18)
            .write_all(plain)
            .unwrap(),
        _ => wire.extend_from_slice(plain),
    }
    wire
}

/// Split the coding header, body and trailer across HTTP chunks. An unfinished
/// response must be rejected before EOF and the driver must close the socket.
async fn encoded(
    coding: &str,
    wire: &[u8],
    limit: usize,
    finish: bool,
) -> Result<std::sync::Arc<[u8]>, &'static str> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = url::Url::parse(&format!("http://{}/asset", listener.local_addr().unwrap())).unwrap();
    let mut reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: {coding}\r\nTransfer-Encoding: chunked\r\n\r\n"
    )
    .into_bytes();
    for chunk in wire.chunks(7) {
        reply.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        reply.extend_from_slice(chunk);
        reply.extend_from_slice(b"\r\n");
    }
    if finish {
        reply.extend_from_slice(b"0\r\n\r\n");
    }
    let timeout = Duration::from_secs(3);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(stream.read_u8().await.unwrap());
        }
        let header = String::from_utf8(header).unwrap();
        assert!(header.contains("accept-encoding: gzip, br\r\n"), "{header}");
        stream.write_all(&reply).await.unwrap();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    });
    let response = super::Client::plain()
        .get(&url, &http::HeaderMap::new(), timeout)
        .await
        .unwrap();
    let by = tokio::time::Instant::now() + timeout;
    let result = super::read(response, |_, _| true, by.into(), limit).await;
    tokio::time::timeout(timeout, server)
        .await
        .unwrap()
        .unwrap();
    result.map(|reply| reply.body).map_err(|e| e.stage)
}

#[tokio::test]
async fn negotiated_codings_decode_across_frames_at_the_limit() {
    let plain = b"subscription body\n".repeat(4096);
    for coding in ["identity", "gzip", "x-gzip", "br"] {
        let wire = compress(coding, &plain);
        let body = encoded(&coding.to_uppercase(), &wire, plain.len(), true)
            .await
            .unwrap();
        assert_eq!(&*body, plain, "{coding}");
    }
    let mut headers = http::HeaderMap::new();
    headers.insert(http::header::ACCEPT_ENCODING, "identity".parse().unwrap());
    let request = credential_request(&headers).await;
    assert!(request.contains("accept-encoding: identity\r\n"));
    assert_eq!(request.matches("accept-encoding:").count(), 1);
}

#[tokio::test]
async fn compressed_download_stops_on_either_cap_before_http_eof() {
    for coding in ["gzip", "br"] {
        let bomb = compress(coding, &vec![0; 1024 * 1024]);
        assert!(bomb.len() < 2048);
        assert_eq!(
            encoded(coding, &bomb, 2048, false).await.unwrap_err(),
            "asset_too_large"
        );
        let wire = compress(coding, b"tiny");
        assert!(wire.len() > 4);
        assert_eq!(
            encoded(coding, &wire, 4, false).await.unwrap_err(),
            "asset_too_large"
        );
    }
}

#[tokio::test]
async fn malformed_and_stacked_codings_are_rejected() {
    for coding in ["gzip", "br"] {
        let mut wire = compress(coding, b"not a complete subscription");
        wire.pop();
        assert_eq!(
            encoded(coding, &wire, 256, true).await.unwrap_err(),
            "http_failed"
        );
    }
    for coding in ["zstd", "gzip, br", "gzip\r\nContent-Encoding: br"] {
        assert_eq!(
            encoded(coding, b"invalid", 256, true).await.unwrap_err(),
            "content_encoding_rejected"
        );
    }
}

/// Answers one GET over an in-memory stream with `response`, read with a
/// four-byte cap.
async fn capped(response: &'static [u8]) -> Result<std::sync::Arc<[u8]>, &'static str> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (client, mut server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let Ok(byte) = server.read_u8().await else {
                return;
            };
            head.push(byte);
        }
        let _ = server.write_all(response).await;
    });
    let url = url::Url::parse("http://capped.example/file").unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let prepared = super::Client::new()
        .unwrap()
        .prepare_over(Box::new(client), &url, &http::HeaderMap::new(), deadline)
        .await
        .map_err(|error| error.stage)?;
    let response = super::send(prepared).await.map_err(|error| error.stage)?;
    Ok(super::read(response, |_, _| true, deadline.into(), 4)
        .await
        .map_err(|error| error.stage)?
        .body)
}

/// Declared and chunked bodies alike may fill the cap but not pass it.
#[tokio::test]
async fn a_body_may_fill_the_cap_but_not_pass_it() {
    for (response, expected) in [
        (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n1234".as_slice(), Ok(b"1234".as_slice())),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n12345".as_slice(), Err("asset_too_large")),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n1234\r\n0\r\n\r\n".as_slice(),
            Ok(b"1234".as_slice()),
        ),
        (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n1234\r\n1\r\n5\r\n0\r\n\r\n"
                .as_slice(),
            Err("asset_too_large"),
        ),
    ] {
        let body = capped(response).await;
        let body = body.as_deref().map_err(|stage| *stage);
        assert_eq!(body, expected, "{}", String::from_utf8_lossy(response));
    }
}

#[cfg(feature = "socket-protect")]
#[tokio::test]
async fn network_policy_refuses_download() {
    if crate::test_support::run_exact_in_child(
        "HONK_SOCKET_PROTECT_TEST_CHILD",
        "marked_http::tests::network_policy_refuses_download",
    ) {
        return;
    }
    let calls = crate::test_support::socket_protect::recorder(true);
    let uri = "http://192.0.2.1:80/sub".parse().unwrap();
    let e = super::Client::plain()
        .connect(&uri, std::time::Duration::from_secs(1))
        .await
        .err()
        .unwrap();
    assert!(e.chain().any(|e| {
        e.downcast_ref::<std::io::Error>()
            .is_some_and(honk_outbound::util::socket_protection_refused)
    }));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[cfg(feature = "socket-protect")]
#[tokio::test]
async fn download_network_resolver_is_authoritative_even_for_localhost() {
    if crate::test_support::run_exact_in_child(
        "HONK_SOCKET_PROTECT_TEST_CHILD",
        "marked_http::tests::download_network_resolver_is_authoritative_even_for_localhost",
    ) {
        return;
    }
    use honk_outbound::{bootstrap, util::ProtectPolicy};
    let fallback = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    bootstrap::set_fallback_resolvers(vec![fallback.local_addr().unwrap()]);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let client = super::Client::plain();
    let uri = |host: &str| {
        format!("http://{host}:{port}/subscription")
            .parse::<http::Uri>()
            .unwrap()
    };
    ProtectPolicy::set_engine_resolver(Some(std::sync::Arc::new(|name| match name {
        "file.invalid" => Ok(vec!["127.0.0.1".parse().unwrap()]),
        "localhost" => Ok(vec![]),
        _ => Err(std::io::ErrorKind::PermissionDenied.into()),
    })));
    let deadline = Duration::from_secs(1);
    drop(
        client
            .connect(&uri("file.invalid"), deadline)
            .await
            .unwrap(),
    );
    drop(listener.accept().await.unwrap());
    for name in ["localhost", "geodata.invalid"] {
        let failure = tokio::time::timeout(deadline, client.connect(&uri(name), deadline))
            .await
            .unwrap();
        assert!(failure.is_err(), "host resolution failure was ignored");
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
    assert_eq!(
        fallback.try_recv(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
