use super::*;
#[tokio::test]
async fn head_fallback_does_not_certify_the_configured_get_latency() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let first = read_request_head(&mut stream).await;
            assert!(first.starts_with(b"HEAD "));
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            let second = read_request_head(&mut stream).await;
            assert!(second.starts_with(b"GET "));
        }
    });
    let nodes = [make_node("stable"), make_node("fallback")];
    let url = format!("http://{addr}/configured");
    let request = health_http_probe_request(&url, "GET").unwrap();
    let mut guard = crate::runtime::NodeRuntime::try_ephemeral_guarded(&nodes[1]).unwrap();
    for _ in 0..4 {
        let mut qualified = None;
        measure_http_probe(
            &guard.runtime(),
            &MockHandler,
            &request,
            addr,
            None,
            Duration::from_secs(1),
            Duration::from_secs(1),
            Some(&mut qualified),
        )
        .await
        .expect("URLTest must preserve its valid HEAD fallback");
        assert_eq!(qualified, None, "HEAD fallback is not a measured GET");
    }
    peer.await.unwrap();
    guard.close().await.unwrap();
}
