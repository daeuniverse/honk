//! HTTP adapters for source reads, validation and coordinator admission.

use super::*;
use axum::http::{HeaderValue, header};

fn if_match(request: &Request) -> Result<IfMatch, ApiError> {
    IfMatch::from_request(request)?.ok_or_else(|| {
        ApiError::new(
            StatusCode::PRECONDITION_REQUIRED,
            ErrorCode::PreconditionRequired,
            "A strong source revision is required",
            None,
        )
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Replacement {
    content: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IncludeTarget {
    source_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Creation {
    path: String,
    content: String,
    #[serde(default)]
    include_in: Option<IncludeTarget>,
}

pub(in crate::native_api) fn administrative_projection(
    state: &NativeState,
    mut value: Value,
) -> Result<Value, ApiError> {
    let secrets = state.observation.configuration.current_secrets();
    secrets.mask_value(&mut value);
    Ok(value)
}

pub(in crate::native_api) async fn get(
    state: &NativeState,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parse_query(uri, &[], id)?;
    let _backend = state.backend.read().await;
    let store = state.observation.configuration.store_value();
    let mut value = state.observation.configuration.snapshot().ok_or_else(|| {
        error(
            StatusCode::NOT_FOUND,
            ErrorCode::CapabilityNotSupported,
            "Configuration sources are unavailable",
            id,
        )
    })?;
    let accepted = state.observation.configuration.sources.accepted.read();
    let accepted = accepted
        .as_ref()
        .expect("source snapshot pinned by config publication guard");
    let active = state.published.load();
    value["generation_id"] = json!(format!("{}:{}", state.instance_id, active.generation));
    let ids: Vec<_> = accepted
        .update
        .sources
        .iter()
        .map(|source| accepted.ids[&source.path].as_str())
        .collect();
    value["x-honk"] =
        json!({"store": store, "compatibility": accepted.meta.compatibility.project(&ids)});
    let diagnostics = active.diagnostics.static_diagnostics.iter().chain(
        active
            .diagnostics
            .providers
            .iter()
            .flat_map(|(_, rows)| rows),
    );
    value["diagnostics"] = json!(
        diagnostics
            .map(|diagnostic| project_diagnostic(
                diagnostic,
                &accepted.update.sources,
                &accepted.ids,
                None
            ))
            .collect::<Vec<_>>()
    );
    Ok(Json(value).into_response())
}

pub(in crate::native_api) async fn source(
    state: &NativeState,
    source_id: &str,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parse_query(uri, &[], id)?;
    let _backend = state.backend.read().await;
    let accepted = state.observation.configuration.sources.accepted.read();
    let accepted = accepted.as_ref().ok_or_else(unsupported)?;
    let index = accepted
        .update
        .sources
        .iter()
        .position(|source| accepted.ids[&source.path] == source_id)
        .ok_or_else(not_found)?;
    let secrets = state.observation.configuration.secrets(Some(accepted));
    let (mut value, redacted) = state
        .observation
        .configuration
        .source_value(accepted, index, &secrets);
    // These change while the bytes stay the same, so they would break content_sha256 as the tag.
    let object = value.as_object_mut().expect("source value is an object");
    object.remove("writable");
    object.remove("read_only_reason");
    object.remove("loaded_at");
    let mut response = Json(value).into_response();
    // A masked body is not the representation that PUT replaces.
    if !redacted {
        response.headers_mut().insert(
            header::ETAG,
            HeaderValue::from_str(&format!("\"{}\"", accepted.hashes[index])).expect("hex digest"),
        );
    }
    Ok(response)
}

/// `PUT /x-honk/config/sources/{source_id}/sections/{section}`.
pub(in crate::native_api) async fn replace_section(
    state: &NativeState,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    let path = request.uri().path().to_owned();
    let mut segments = path.rsplit('/');
    let name = segments.next().expect("matched section path");
    let source_id = segments.nth(1).expect("matched section path").to_owned();
    let section = EDITABLE_SECTIONS
        .into_iter()
        .find(|section| *section == name)
        .ok_or_else(|| {
            error(
                StatusCode::NOT_FOUND,
                ErrorCode::ResourceNotFound,
                "Configuration section is not editable",
                id,
            )
        })?;
    replace(state, source_id, Some(section), request, id).await
}

pub(in crate::native_api) async fn replace(
    state: &NativeState,
    source_id: String,
    section: Option<&'static str>,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parse_query(request.uri(), &[], id)?;
    if !state.observation.configuration.sources.available() {
        return Err(unsupported());
    }
    if let Some(reason) = state.observation.configuration.write_refusal() {
        return Err(denied().with_reason(reason));
    }
    let expected = if_match(&request)?;
    json_type(&request)?;
    let key = request_header(&request, "idempotency-key")?.map(str::to_owned);
    let path = request.uri().path().to_owned();
    let bytes = body::buffered(request.into_body()).await;
    let replacement: Replacement = body::decode(&bytes, invalid)?;
    if replacement.content.len() > MAX_CONTENT_BYTES {
        return Err(too_large());
    }
    admit(state, "PUT", &path, key.as_deref(), &bytes, |reservation| {
        Work::Replace {
            source_id,
            section,
            content: replacement.content,
            if_match: expected,
            reservation,
        }
    })
    .await
}

pub(in crate::native_api) async fn create(
    state: &NativeState,
    mut request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parse_query(request.uri(), &[], id)?;
    if !state.observation.configuration.sources.available() {
        return Err(unsupported());
    }
    if let Some(reason) = state.observation.configuration.write_refusal() {
        return Err(denied().with_reason(reason));
    }
    // A blocked store advertises `create: false`.
    if !state.observation.configuration.editable() {
        return Err(unsupported());
    }
    json_type(&request)?;
    let key = request_header(&request, "idempotency-key")?.map(str::to_owned);
    let bytes = body::buffered(std::mem::take(request.body_mut())).await;
    let creation: Creation = body::decode(&bytes, invalid)?;
    if creation.content.len() > MAX_CONTENT_BYTES {
        return Err(too_large());
    }
    if !new_source_path(&creation.path) {
        return Err(invalid());
    }
    let has_condition = request_header(&request, "if-match")?.is_some();
    let include_in = match creation.include_in {
        Some(target) => {
            let condition = if_match(&request)?;
            if target.source_id.is_empty() {
                return Err(invalid());
            }
            if !honk_config::parser::source_edit::literal_include_path(&creation.path) {
                return Err(super::super::management::unsupported_value(
                    "An include target requires a literal relative .dae path",
                    json!({"field":"path"}),
                ));
            }
            Some((target.source_id, condition))
        }
        None if has_condition => return Err(invalid()),
        None => None,
    };
    admit(
        state,
        "POST",
        "/api/v1/config/sources",
        key.as_deref(),
        &bytes,
        |reservation| Work::Create {
            path: creation.path,
            content: creation.content,
            include_in,
            reservation,
        },
    )
    .await
}

pub(in crate::native_api) async fn reload(
    state: &NativeState,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parse_query(request.uri(), &[], id)?;
    if !state.observation.configuration.running() {
        return Err(unsupported());
    }
    let key = request_header(&request, "idempotency-key")?.map(str::to_owned);
    let has_body = request.body().size_hint().upper() != Some(0);
    if has_body {
        json_type(&request)?;
    }
    let bytes = body::buffered(request.into_body()).await;
    body::no_inputs(&bytes, invalid)?;
    admit(
        state,
        "POST",
        "/api/v1/operations/reload",
        key.as_deref(),
        &bytes,
        |reservation| Work::Reload { reservation },
    )
    .await
}

pub(in crate::native_api) async fn validate(
    state: &NativeState,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    if !state.observation.configuration.running() {
        return Err(unsupported());
    }
    parse_query(request.uri(), &[], id)?;
    let request = decode_validation(request).await?;
    let (response, result) = oneshot::channel();
    state
        .observation
        .configuration
        .enqueue(Work::Validate { request, response })?;
    Ok(Json(result.await.map_err(|_| unavailable())??).into_response())
}

pub(super) async fn decode_validation(request: Request) -> Result<ValidationRequest, ApiError> {
    json_type(&request)?;
    let bytes = body::buffered(request.into_body()).await;
    let request: ValidationRequest = body::decode(&bytes, invalid)?;
    if request.sources.is_empty() || request.sources.len() > MAX_SOURCES {
        return Err(if request.sources.is_empty() {
            invalid()
        } else {
            too_large()
        });
    }
    if !matches!(request.mode.as_str(), "syntax" | "full") {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::UnsupportedValue,
            "Validation mode is not supported",
            None,
        ));
    }
    if request.include_diff && request.mode != "full" {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::UnsupportedValue,
            "Semantic diff requires full validation",
            None,
        ));
    }
    let mut seen = HashSet::new();
    let mut paths = HashSet::new();
    let mut total = 0usize;
    for (index, source) in request.sources.iter().enumerate() {
        let name = source
            .id
            .clone()
            .unwrap_or_else(|| format!("source-{}", index + 1));
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            || !seen.insert(name)
        {
            return Err(invalid());
        }
        if let Some(path) = &source.path
            && (path.is_empty() || !paths.insert(path))
        {
            return Err(invalid());
        }
        total = total
            .checked_add(source.content.len())
            .ok_or_else(too_large)?;
    }
    if total > MAX_SOURCE_BYTES {
        return Err(too_large());
    }
    Ok(request)
}
