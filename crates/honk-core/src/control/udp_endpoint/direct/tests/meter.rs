use super::*;
use crate::connection_tracker::{ConnectionEntry, NO_UID};
use crate::control::ControlPlane;
use std::time::SystemTime;

pub(in crate::control) mod http;
pub(in crate::control) type HttpSetup =
    for<'a> fn(
        &'a mut honk_config::Config,
        SocketAddr,
    ) -> futures::future::BoxFuture<'a, (ControlPlane, http::Http)>;

pub(super) struct Meter {
    http: Option<http::Http>,
    plane: ControlPlane,
    config: honk_config::Config,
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
        http_setup: Option<HttpSetup>,
    ) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let mut config = honk_config::Config::default();
        config.ensure_builtin_nodes();
        config.global.data_dir = temp.path().display().to_string();
        config.global.nfqueue_enable = false;
        config.global.store_subscribe = false;
        config.global.udp_check_dns = Some(vec![]);
        config.global.tcp_check_url.clear();
        let (plane, http) = if let Some(start) = http_setup {
            let (plane, http) = start(&mut config, client).await;
            (plane, Some(http))
        } else {
            let mut plane = crate::control::tests::support::control_plane(config.clone());
            crate::observe::test_support::attach(&mut plane).await;
            plane.connection_tracker().enable_native();
            (plane, None)
        };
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
            http,
            plane,
            config,
            id,
            _state: temp,
        }
    }
    pub(super) async fn check(&self, live: Option<(u64, u64)>, rule: (u64, u64)) {
        if let Some(http) = &self.http {
            http.check(self.id, live, rule).await;
        }
        let tracker = self.plane.connection_tracker();
        let generation = self.plane.diagnostics_handle().read().generation;
        let slots = self.plane.traffic_router().read().await.route_count() + 1;
        let rules = tracker
            .rule_traffic_snapshot(generation, slots, Instant::now() + Duration::from_secs(1))
            .unwrap();
        assert_eq!(rules.last(), Some(&rule));
        let id = self.id.to_string();
        assert_eq!(
            tracker
                .snapshot()
                .into_iter()
                .find(|row| row.id == id)
                .map(|row| (row.upload, row.download)),
            live
        );
    }
    pub(super) async fn reload(&mut self) {
        let api_before = match &self.http {
            Some(http) => Some(http.generation().await),
            None => None,
        };
        let before = self.plane.diagnostics_handle().read().generation;
        self.config.routing.default_outbound = "block".into();
        assert!(
            self.plane
                .reload_runtime_config(self.config.clone(), Default::default())
                .await
        );
        assert_ne!(self.plane.diagnostics_handle().read().generation, before);
        if let (Some(http), Some(before)) = (&self.http, api_before) {
            assert_ne!(http.generation().await, before);
        }
    }
    pub(super) async fn finish(self, removed: Option<uuid::Uuid>, rule: (u64, u64)) {
        assert_eq!(removed, Some(self.id));
        self.plane.connection_tracker().remove(&self.id);
        self.check(None, rule).await;
        self.plane.connection_tracker().disable_native();
        if let Some(http) = self.http {
            http.shutdown.await;
        }
    }
}
