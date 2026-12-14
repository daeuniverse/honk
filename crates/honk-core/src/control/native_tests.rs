//! End-to-end tests that exercise an attached native listener or configuration coordinator.

mod dns;
#[cfg(all(feature = "clash-api", target_os = "linux"))]
mod fatal;
pub(crate) mod source_administration;

#[cfg(all(target_os = "linux", packet_datapath))]
#[tokio::test]
async fn native_direct_udp_accounting_follows_real_receipts_reload_and_close() {
    use crate::control::{
        ControlPlane,
        udp_endpoint::direct::tests::{meter::http::Http, run_exchange},
    };
    use std::{
        net::SocketAddr,
        sync::Arc,
        time::{Instant, SystemTime},
    };
    fn start(
        config: &mut honk_config::Config,
        client: SocketAddr,
    ) -> futures::future::BoxFuture<'_, (ControlPlane, Http)> {
        Box::pin(async move {
            use crate::native_api::{NativeServer, NativeState};
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let api = listener.local_addr().unwrap();
            config.experimental.native_api.enabled = true;
            config.experimental.native_api.listen = api.to_string();
            config.experimental.native_api.allow_anonymous_loopback = true;
            let mut plane = crate::control::tests::support::control_plane(config.clone());
            let state = Arc::new(
                NativeState::new(&mut plane, api, SystemTime::now(), Instant::now())
                    .await
                    .unwrap(),
            );
            state.observation.attach_for_test();
            let server = NativeServer::start(listener, state);
            (
                plane,
                Http {
                    client,
                    api,
                    http: reqwest::Client::builder().no_proxy().build().unwrap(),
                    shutdown: Box::pin(server.shutdown()),
                },
            )
        })
    }
    for (queues, uso, same_turn) in [
        (1, false, false),
        (1, true, false),
        (0, false, false),
        (0, false, true),
    ] {
        run_exchange(queues, uso, None, same_turn, Some(start)).await;
    }
}
