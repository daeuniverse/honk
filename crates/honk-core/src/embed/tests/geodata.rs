use super::*;
use tokio::net::TcpListener;

#[tokio::test]
async fn stop_cancels_the_download_but_allows_a_new_standby_update() {
    if crate::test_support::run_exact_in_child(
        "HONK_EMBED_CHILD",
        "embed::tests::geodata::stop_cancels_the_download_but_allows_a_new_standby_update",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let opts = options(dir.path());
    // One GeoIP category `test` containing 198.0.0.0/8.
    let asset = b"\x0a\x10\x0a\x04test\x12\x08\x0a\x04\xc6\0\0\0\x10\x08";
    std::fs::write(dir.path().join("geoip.dat"), asset).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/geoip.dat", listener.local_addr().unwrap());
    let text = std::fs::read_to_string(&opts.initial_config)
        .unwrap()
        .replace(
            "fallback: direct",
            "dip(geoip: test) -> block\n fallback: direct",
        );
    std::fs::write(&opts.initial_config, text).unwrap();
    let engine = EmbeddedEngine::open(opts).await.unwrap();
    let router = engine.api_router();
    ok(
        &router,
        Method::PATCH,
        "/api/v1/runtime/settings",
        Some(json!({"geodata":{"geoip":{"urls":[url]},"verify_checksum":false}})),
    )
    .await;
    let (cfg, _peer) = pair(Protect::new());
    engine.start_tunnel(cfg).await.unwrap();
    tokio::time::timeout(Duration::from_secs(6), async {
        for running in [true, false] {
            let op = ok(&router, Method::POST, "/api/v1/geodata/update", None).await;
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(socket.read_u8().await.unwrap());
            }
            assert!(head.starts_with(b"GET /geoip.dat "));
            socket
                .write_all(
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", asset.len())
                        .as_bytes(),
                )
                .await
                .unwrap();
            socket.write_all(&asset[..1]).await.unwrap();
            engine.stop_tunnel().await.unwrap();
            if running {
                // Unread response bytes can make TCP report a reset instead of EOF.
                match socket.read(&mut [0]).await {
                    Ok(0) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
                    result => panic!("cancelled transport did not close: {result:?}"),
                }
                loop {
                    let status = ok(&router, Method::GET, op["href"].as_str().unwrap(), None).await;
                    if status["status"] != "running" && status["status"] != "queued" {
                        assert_eq!(status["status"], "failed", "{status}");
                        let details = &status["error"]["details"];
                        assert_eq!(details["stage"], "download_cancelled");
                        assert_eq!(details["assets"][0]["written"], false);
                        assert_eq!(details["committed"], false);
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            } else {
                socket.write_all(&asset[1..]).await.unwrap();
                terminal(&router, op).await;
            }
        }
    })
    .await
    .expect("geodata waited for its network deadline");
    engine.shutdown().await.unwrap();
}
