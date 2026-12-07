use axum::{
    Json,
    extract::Request,
    http::{StatusCode, Uri},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use std::sync::atomic::Ordering;

use super::{ApiError, ErrorCode, NativeState, body, config, error, parse_query, types::RequestId};
use crate::control::{
    ControlClient,
    client::{ControlError, NativeModeRequest},
};
use crate::mode::{DatapathFlagsHandle, ModeState, ModeTarget, Selection};

fn control_error(cause: ControlError, id: &RequestId) -> ApiError {
    let (status, code, message) = match cause {
        ControlError::NotFound => (
            StatusCode::NOT_FOUND,
            ErrorCode::CapabilityNotSupported,
            "Runtime mode has no publication owner",
        ),
        ControlError::Conflict => (
            StatusCode::CONFLICT,
            ErrorCode::StateConflict,
            "Runtime mode conflicts with the engine lifecycle",
        ),
        ControlError::Unsupported => (
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::UnsupportedValue,
            "Unsupported runtime mode or target",
        ),
        ControlError::Unavailable | ControlError::InterruptionFailed => (
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::TemporarilyUnavailable,
            "Runtime mode could not be published",
        ),
    };
    error(status, code, message, id)
}

fn owner<'a>(state: &'a NativeState, id: &RequestId) -> Result<&'a DatapathFlagsHandle, ApiError> {
    state
        .datapath_flags
        .get()
        .ok_or_else(|| control_error(ControlError::NotFound, id))
}

async fn write_ready(state: &NativeState, flags: &DatapathFlagsHandle) -> Result<(), ControlError> {
    state
        .phase
        .borrow()
        .mode_write_status(&state.shutdown, state.healthy.load(Ordering::Acquire))?;
    if state.control_tx.is_closed()
        || state.control_tx.capacity() == 0
        || !flags.initialized().await
    {
        return Err(ControlError::Unavailable);
    }
    Ok(())
}

pub(super) async fn capability(state: &NativeState) -> Value {
    let Some(flags) = state.datapath_flags.get() else {
        return json!({"available":false,"writable":false});
    };
    json!({"available":true,"writable":write_ready(state, flags).await.is_ok()})
}

async fn document(
    state: &NativeState,
    flags: &DatapathFlagsHandle,
    published: Option<ModeState>,
) -> Response {
    let writable = write_ready(state, flags).await.is_ok();
    let generation = state.published.load();
    let config = &generation.config;
    let mode = published.unwrap_or_else(|| flags.snapshot());
    let target = match &mode.selection {
        Selection::Target(Some(target)) => {
            let catalog = generation.catalog.as_ref().expect("attached observation");
            let name = target.current_name(config, &catalog.groups);
            let secrets = state.observation.configuration.secrets_with(config);
            let (kind, id) = match target {
                ModeTarget::Node { id, .. } => ("node", json!(id)),
                ModeTarget::Group { id, .. } => ("group", json!(id)),
            };
            Some(
                json!({"kind":kind,"id":id,"name":secrets.mask_borrowed(name.unwrap_or_else(|| target.name())),"available":name.is_some()}),
            )
        }
        Selection::Name(_) | Selection::Target(None) => None,
    };
    Json(json!({"mode":mode.api_mode(),"source":mode.source,"revision":mode.revision(),"writable":writable,"target":target})).into_response()
}

pub(super) async fn get(
    state: &NativeState,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    let flags = owner(state, id)?;
    parse_query(uri, &[], id)?;
    Ok(document(state, flags, None).await)
}

pub(super) async fn put(
    state: &NativeState,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    let flags = owner(state, id)?;
    parse_query(request.uri(), &[], id)?;
    config::json_type(&request)?;
    let request: NativeModeRequest =
        body::decode(&body::buffered(request.into_body()).await, || {
            error(
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidRequest,
                "Invalid runtime mode request",
                id,
            )
        })?;
    write_ready(state, flags)
        .await
        .map_err(|cause| control_error(cause, id))?;
    let published = ControlClient::new(state.control_tx.clone())
        .mode(request.into())
        .await
        .map_err(|cause| control_error(cause, id))?;
    Ok(document(state, flags, Some(published)).await)
}

#[cfg(all(test, target_os = "linux"))]
#[tokio::test]
async fn packet_endpoints_publish_to_a_preexisting_native_state() {
    use crate::control::{
        netstack::{CAPTURE_MEMORY, capture_scope},
        packet_endpoint::PacketEndpoints,
        tests::support::control_plane,
    };
    use std::time::{Instant, SystemTime};

    let mut config = honk_config::Config::default();
    config.experimental.native_api.enabled = true;
    config.experimental.native_api.secret = "embedded-mode-test".into();
    config.global.tcp_check_url.clear();
    config.global.udp_check_dns = Some(vec!["127.0.0.1:9".into()]);
    config.global.preconnect_node_count = 0;
    config.global.udp_warm_node_count = 0;
    config.ensure_builtin_nodes();
    config.groups.push(honk_config::node::Group {
        name: "Egress".into(),
        nodes: vec![honk_config::config::DIRECT_NODE_ID],
        ..Default::default()
    });
    let mut plane = control_plane(config);
    plane
        .alive_set()
        .set_direct_check_addr("127.0.0.1:9".into());
    let state = NativeState::new(
        &mut plane,
        "127.0.0.1:0".parse().unwrap(),
        SystemTime::now(),
        Instant::now(),
    )
    .await
    .unwrap();
    assert_eq!(
        capability(&state).await,
        json!({"available":false,"writable":false})
    );
    let budget = honk_netstack::MemoryBudget::new(CAPTURE_MEMORY);
    let scope = capture_scope(1280, 1, 16, &budget).unwrap();
    let (endpoints, owner) = PacketEndpoints::new(plane, vec![scope], 1).await.unwrap();
    assert_eq!(
        capability(&state).await,
        json!({"available":true,"writable":true})
    );
    let id = RequestId(uuid::Uuid::new_v4().to_string());
    let request = Request::put("/api/v1/x-honk/runtime/mode")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(r#"{"mode":"global"}"#))
        .unwrap();
    assert_eq!(
        put(&state, request, &id).await.unwrap().status(),
        StatusCode::OK
    );
    let flags = state.datapath_flags.get().unwrap();
    assert!(flags.snapshot().is_global());
    assert!(
        matches!(flags.snapshot().selection, Selection::Target(Some(ModeTarget::Group { name, .. })) if name == "Egress")
    );
    endpoints.close();
    let (plane, stopped) = owner.join_plane().await.unwrap();
    stopped.unwrap();
    assert_eq!(
        plane.datapath_flags_handle().unwrap().snapshot(),
        flags.snapshot()
    );
}

impl crate::control::client::ControlClient {
    pub(crate) async fn mode(
        &self,
        request: crate::control::client::ModeRequest,
    ) -> Result<crate::mode::ModeState, ControlError> {
        self.request(request).await
    }
}

impl crate::mode::ModeState {
    pub(crate) fn api_mode(&self) -> &'static str {
        if self.is_global() {
            "global"
        } else if self.is_direct() {
            "direct"
        } else {
            "rule"
        }
    }
}
