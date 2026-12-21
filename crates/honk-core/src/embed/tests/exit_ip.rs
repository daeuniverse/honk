use super::*;
use crate::native_api::exit_ip::{
    PATH,
    tests::{Stall, answer, stalled, tls},
};

fn request(router: Router) -> tokio::task::JoinHandle<(StatusCode, Value)> {
    tokio::spawn(async move {
        send(&router,Method::POST,PATH,Some(json!({"target":{"type":"node","node_id":honk_config::config::DIRECT_NODE_ID},"ip_version":"ipv4"})),None).await
    })
}
#[tokio::test]
async fn embedded_exit_ip_disconnect_stop_restart_and_shutdown_close_peer() {
    if crate::test_support::run_exact_in_child(
        "HONK_EXIT_IP_EMBED_CHILD",
        "embed::tests::exit_ip::embedded_exit_ip_disconnect_stop_restart_and_shutdown_close_peer",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let engine = EmbeddedEngine::open(options(dir.path())).await.unwrap();
    let state = match &engine.inner.life.lock().await.mode {
        Mode::Live(l) => l.state.clone(),
        _ => panic!("expected live"),
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tls(&state, [addr; 2], Duration::from_secs(8));
    let router = engine.api_router();
    let turns = || crate::test_support::AUTONOMOUS_TURNS.load(Ordering::Relaxed);
    assert_eq!(turns(), 0);
    let call = request(router.clone());
    let eof = stalled(&listener, acceptor.clone(), Stall::Tls).await;
    call.abort();
    let _ = call.await;
    tokio::time::timeout(Duration::from_secs(2), eof)
        .await
        .expect("dropping embedded request detached network work")
        .unwrap();
    assert_eq!(turns(), 0);
    let (cfg, peer) = pair(Protect::new());
    engine.start_tunnel(cfg).await.unwrap();
    let call = request(router.clone());
    let eof = stalled(&listener, acceptor.clone(), Stall::Headers).await;
    engine.stop_tunnel().await.unwrap();
    eof.await.unwrap();
    assert_eq!(call.await.unwrap().1["ipv4"]["error"], "cancelled");
    drop(peer);
    let (cfg, _peer) = pair(Protect::new());
    engine.start_tunnel(cfg).await.unwrap();
    let call = request(router.clone());
    answer(&listener, acceptor.clone(), 200, "ip=192.0.2.17", None).await;
    assert_eq!(call.await.unwrap().1["ipv4"]["ip"], "192.0.2.17");
    let call = request(router);
    let eof = stalled(&listener, acceptor, Stall::Body).await;
    engine.shutdown().await.unwrap();
    eof.await.unwrap();
    assert_eq!(call.await.unwrap().1["ipv4"]["error"], "cancelled");
}
