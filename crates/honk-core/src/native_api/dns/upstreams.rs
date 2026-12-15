use std::collections::BTreeMap;

use axum::{
    Json,
    http::Uri,
    response::{IntoResponse, Response},
};
use honk_config::parser::source_edit::UpstreamDisplay;
use serde_json::json;

use crate::native_api::{ApiError, NativeState, parse_query, types::RequestId};

pub(in crate::native_api) async fn get(
    state: &NativeState,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parse_query(uri, &[], id)?;
    let current = state.published.load();
    let config = &current.config;
    let generation = current.generation;
    let service = &state.observation.configuration;
    let secrets = service.secrets_with(&config);
    let accepted = service.sources.accepted.read();
    let effective: BTreeMap<_, _> = config
        .dns
        .upstream
        .iter()
        .map(|u| (u.name.as_str(), u))
        .collect();
    let rows = effective.into_iter().map(|(name, upstream)| {
        let indexed = accepted.as_ref().and_then(|a| a.index.upstreams.get(name).map(|(loc, display)| (a.declaration(*loc), display)));
        let fallback;
        let (source, display) = if let Some((source, display)) = indexed {
            (Some(source), display)
        } else {
            fallback = UpstreamDisplay::from_upstream(upstream);
            (None, &fallback)
        };
        json!({"name": secrets.mask_borrowed(name), "scheme": display.scheme,
            "host": display.host.as_deref().map(|host| secrets.mask_borrowed(host)), "port": display.port,
            "path_present": display.path_present, "source": source})
    }).collect::<Vec<_>>();
    Ok(Json(
        json!({"generation_id": format!("{}:{generation}", state.instance_id), "upstreams":rows}),
    )
    .into_response())
}
