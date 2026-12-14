use super::*;
use serde_json::Value;

pub(in crate::control) struct Http {
    pub(in crate::control) shutdown: futures::future::BoxFuture<'static, ()>,
    pub(in crate::control) http: reqwest::Client,
    pub(in crate::control) api: SocketAddr,
    pub(in crate::control) client: SocketAddr,
}
impl Http {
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
    pub(super) async fn check(&self, id: uuid::Uuid, live: Option<(u64, u64)>, rule: (u64, u64)) {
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
        let id = id.to_string();
        assert_eq!(rows.iter().find(|v| v["id"] == id).map(bytes), live);
    }
    pub(super) async fn generation(&self) -> Value {
        self.get("rules").await["generation_id"].clone()
    }
}
