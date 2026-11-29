use super::*;
use crate::connection_tracker::{ConnectionEntry, NO_UID};
use crate::control::ControlPlane;
use crate::native_api::{NativeServer, NativeState};
use serde_json::Value;
use std::time::SystemTime;

pub(super) struct Meter {
    plane: ControlPlane,
    config: honk_config::Config,
    server: NativeServer,
    http: reqwest::Client,
    api: SocketAddr,
    client: SocketAddr,
    id: uuid::Uuid,
    _state: tempfile::TempDir,
}
impl Meter {
    pub(super) async fn start(
        pool: &Arc<UdpEndpointPool>,
        endpoint: &Arc<UdpEndpoint>,
        scope: ScopeId,
        client: SocketAddr,
        dst: SocketAddr,
        generation: u64,
    ) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = listener.local_addr().unwrap();
        let mut config = honk_config::Config::default();
        config.ensure_builtin_nodes();
        config.global.data_dir = temp.path().display().to_string();
        config.global.nfqueue_enable = false;
        config.global.store_subscribe = false;
        config.global.udp_check_dns = Some(vec![]);
        config.global.tcp_check_url.clear();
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
        let rule_gen = plane.diagnostics_handle().read().generation;
        let id = pool
            .register_ready_tracker(
                scope,
                client,
                dst,
                0,
                generation,
                endpoint,
                &plane.connection_tracker(),
                Vec::new(),
                || {
                    let (upload, download) = endpoint.byte_counters();
                    ConnectionEntry {
                        id: uuid::Uuid::new_v4(),
                        owner_uid: NO_UID.into(),
                        source: client,
                        destination: dst,
                        proxy: "direct".into(),
                        routed_outbound: Some("direct".into()),
                        native_flow_id: None,
                        rule_traffic: Some((rule_gen, 0)),
                        rule: "Fallback".into(),
                        rule_payload: String::new(),
                        chains: vec![],
                        upload,
                        download,
                        start_time: Instant::now(),
                        started_at: SystemTime::now(),
                        domain: None,
                        network: "udp",
                        process: None,
                        process_path: None,
                    }
                },
            )
            .unwrap()
            .unwrap();
        Self {
            plane,
            config,
            server,
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            api,
            client,
            id,
            _state: temp,
        }
    }
    async fn get(&self, path: &str) -> Value {
        self.http
            .get(format!("http://{}/api/v1/{path}", self.api))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }
    pub(super) async fn check(&self, live: Option<(u64, u64)>, rule: (u64, u64)) {
        let bytes = |v: &Value| {
            (
                v["upload_bytes"].as_str().unwrap().parse::<u64>().unwrap(),
                v["download_bytes"]
                    .as_str()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap(),
            )
        };
        let rules = self.get("rules").await;
        let rows = rules["rules"].as_array().unwrap();
        assert_eq!(bytes(rows.last().unwrap()), rule);
        let conns = self
            .get(&format!("connections?src={}&detail=full", self.client.ip()))
            .await;
        let rows = conns["udp"].as_array().unwrap();
        let id = self.id.to_string();
        assert_eq!(rows.iter().find(|v| v["id"] == id).map(bytes), live);
    }
    pub(super) async fn reload(&mut self) {
        let before = self.get("rules").await;
        self.config.routing.default_outbound = "block".into();
        assert!(
            self.plane
                .reload_runtime_config(self.config.clone(), Default::default())
                .await
        );
        assert_ne!(
            self.get("rules").await["generation_id"],
            before["generation_id"]
        );
    }
    pub(super) async fn finish(self, removed: Option<uuid::Uuid>, rule: (u64, u64)) {
        assert_eq!(removed, Some(self.id));
        self.plane.connection_tracker().remove(&self.id);
        self.check(None, rule).await;
        self.server.shutdown().await;
    }
}
