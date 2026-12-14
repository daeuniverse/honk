//! Portable and archive configuration exports, import, and stored revision listing, detail, naming and activation.

use axum::http::{HeaderValue, header};
use honk_config::parser::source_edit::{
    inline_sources, restore_listener_secrets, strip_listener_secrets, visit_listener_secret_values,
};

use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Import {
    replace: bool,
}

enum ExportKind {
    Portable,
    Archive,
}

pub(in crate::native_api) async fn export(
    state: &NativeState,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    let query = parse_query(uri, &["kind"], id)?;
    let kind = match query.get("kind").map(String::as_str) {
        None | Some("portable") => ExportKind::Portable,
        Some("archive") => ExportKind::Archive,
        Some(_) => return Err(super::super::invalid_query(id)),
    };
    let config = state.published.load().config.clone();
    let service = &state.observation.configuration;
    let accepted = service.sources.accepted.read().clone().ok_or_else(|| {
        error(
            StatusCode::NOT_FOUND,
            ErrorCode::CapabilityNotSupported,
            "Configuration sources are unavailable",
            id,
        )
    })?;
    let body = match kind {
        ExportKind::Archive => archive_body(service, &accepted.update.sources)?,
        ExportKind::Portable => portable_body(service, &accepted, &config)?,
    };
    let store = service.store_value();
    let filename = match store["revision"].as_i64() {
        Some(revision) if store["recorded"] == true => format!("honk-r{revision}.dae"),
        _ => "honk.dae".to_owned(),
    };
    let etag = format!("\"{}\"", crate::configuration::digest(body.as_bytes()));
    let mut response = body.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
            .map_err(|_| unavailable())?,
    );
    headers.insert(
        header::ETAG,
        HeaderValue::from_str(&etag).map_err(|_| unavailable())?,
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

fn portable_body(
    service: &ConfigService,
    accepted: &Accepted,
    config: &Config,
) -> Result<String, ApiError> {
    let db_has_secret = matches!(*service.store.read(), Some(SourceStore::Db(_)))
        && (!config.experimental.native_api.secret.is_empty()
            || !config.experimental.clash_api.secret.is_empty());
    let (sources, omitted) = accepted.update.sources.iter().try_fold(
        (
            Vec::with_capacity(accepted.update.sources.len()),
            db_has_secret,
        ),
        |(mut sources, omitted), source| {
            let stripped = strip_listener_secrets(&source.content).map_err(|_| unavailable())?;
            let changed = stripped != source.content.as_ref();
            sources.push(if changed {
                SourceSnapshot {
                    content: Arc::from(stripped),
                    ..source.clone()
                }
            } else {
                source.clone()
            });
            Ok::<_, ApiError>((sources, omitted || changed))
        },
    )?;
    let inlined = inline_sources(&sources).map_err(|_| unavailable())?;
    let (inlined, _) = service
        .secrets(Some(accepted))
        .as_ref()
        .clone()
        .with_config(config)
        .mask(&inlined);
    Ok(if omitted {
        format!("# listener secrets omitted\n{inlined}")
    } else {
        inlined
    })
}

fn archive_body(service: &ConfigService, sources: &[SourceSnapshot]) -> Result<String, ApiError> {
    let stored = match &*service.store.read() {
        Some(SourceStore::Db(db)) => Some(db.listener_secrets()),
        _ => None,
    }
    .filter(|keys| !keys.native_api.is_empty() || !keys.clash_api.is_empty());

    if !service.profile.credentialed(&service.settings) {
        // An anonymous listener can have a Clash key or superseded declarations in file sources.
        let mut contains_secret = stored.is_some() || !service.clash_secret.is_empty();
        for source in sources.iter().filter(|source| source.contains_api_secret) {
            visit_listener_secret_values(source, |value| contains_secret |= !value.is_empty())
                .map_err(|_| unavailable())?;
        }
        if contains_secret {
            return Err(denied());
        }
    }

    let inlined = inline_sources(sources).map_err(|_| unavailable())?;
    match stored {
        Some(keys) => restore_listener_secrets(&inlined, &keys.native_api, &keys.clash_api)
            .map_err(|_| unavailable()),
        None => Ok(inlined),
    }
}

pub(super) fn metadata(
    row: &crate::native_api::store::db::RevisionInfo,
    secrets: &ListenerSecrets,
) -> Value {
    let created_at = SystemTime::UNIX_EPOCH
        + std::time::Duration::from_secs(u64::try_from(row.created_at).unwrap_or(0));
    json!({"revision":row.number, "parent":row.parent, "name":row.name.as_deref().map(|name| secrets.mask_borrowed(name)),
        "created_at":timestamp(created_at), "principal":row.principal, "origin":row.origin,
        "content_sha256":row.content_sha256, "bytes":row.bytes,
        "sources":row.sources.iter().map(|(path,sha256)| json!({"path":secrets.mask_borrowed(path),"sha256":sha256})).collect::<Vec<_>>()})
}

fn storage_error() -> ApiError {
    unavailable().with_details(json!({"stage":"store"}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rename {
    #[serde(deserialize_with = "Option::deserialize")]
    name: Option<String>,
}

impl ConfigService {
    fn revision_store(&self) -> Result<Arc<crate::native_api::store::db::DbStore>, ApiError> {
        match &*self.store.read() {
            Some(SourceStore::Db(store)) => Ok(Arc::clone(store)),
            _ => Err(unsupported()),
        }
    }

    pub(in crate::native_api) async fn revision_detail(
        &self,
        number: &str,
        uri: &Uri,
        id: &RequestId,
    ) -> Result<Response, ApiError> {
        parse_query(uri, &[], id)?;
        let store = self.revision_store()?;
        let number = number.parse::<i64>().map_err(|_| not_found())?;
        let secrets = self.current_secrets();
        tokio::task::spawn_blocking(move || {
            let (row, files) = store
                .revision_detail(number)
                .map_err(|_| storage_error())?
                .ok_or_else(not_found)?;
            let mut value = metadata(&row, &secrets);
            value["files"] = Value::Array(
                files
                    .into_iter()
                    .map(|file| {
                        let content = if secrets.contains(&file.content) {
                            secrets.mask(&file.content).0
                        } else {
                            file.content
                        };
                        json!({
                            "path": secrets.mask_borrowed(&file.name),
                            "parent": file.parent,
                            "sha256": file.sha256,
                            "content": content,
                        })
                    })
                    .collect(),
            );
            Ok::<_, ApiError>(Json(value).into_response())
        })
        .await
        .map_err(|_| storage_error())?
    }

    pub(in crate::native_api) async fn rename_revision(
        &self,
        request: Request,
        id: &RequestId,
    ) -> Result<Response, ApiError> {
        parse_query(request.uri(), &[], id)?;
        let store = self.revision_store()?;
        if let Some(reason) = self.write_refusal() {
            return Err(denied().with_reason(reason));
        }
        json_type(&request)?;
        let number = request
            .uri()
            .path()
            .rsplit('/')
            .next()
            .and_then(|s| s.parse::<i64>().ok())
            .ok_or_else(not_found)?;
        let Rename { name } = body::decode(&body::buffered(request.into_body()).await, invalid)?;
        let secrets = self.current_secrets();
        if let Some(value) = &name {
            if !(1..=128).contains(&value.chars().count()) || value.chars().any(char::is_control) {
                return Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    ErrorCode::UnsupportedValue,
                    "Revision names require 1 to 128 characters without control characters",
                    None,
                ));
            }
            if secrets.contains(value) {
                return Err(denied().with_reason(WriteRefusal::ListenerSecretInContent));
            }
        }
        let row =
            tokio::task::spawn_blocking(move || store.rename_revision(number, name.as_deref()))
                .await
                .map_err(|_| storage_error())?
                .map_err(|_| storage_error())?
                .ok_or_else(not_found)?;
        Ok(Json(metadata(&row, &secrets)).into_response())
    }
}

pub(in crate::native_api) async fn revisions(
    state: &NativeState,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parse_query(uri, &[], id)?;
    let service = &state.observation.configuration;
    let store = service.revision_store()?;
    let in_process = service.profile.in_process();
    let (active, rows) = tokio::task::spawn_blocking(move || {
        if in_process {
            store.revision_rows(true)
        } else {
            store.revisions()
        }
    })
    .await
    .map_err(|_| storage_error())?
    .map_err(|_| storage_error())?;
    let secrets = service.current_secrets();
    let revisions: Vec<_> = rows.iter().map(|row| metadata(row, &secrets)).collect();
    Ok(
        Json(json!({"active":active,"max_revisions":MAX_REVISIONS,"revisions":revisions}))
            .into_response(),
    )
}

pub(in crate::native_api) async fn import(
    state: &NativeState,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parse_query(request.uri(), &[], id)?;
    let service = &state.observation.configuration;
    let store = service.revision_store()?;
    if let Some(reason) = service.write_refusal() {
        return Err(denied().with_reason(reason));
    }
    json_type(&request)?;
    let key = request_header(&request, "idempotency-key")?.map(str::to_owned);
    let key = key.ok_or_else(precondition_required)?;
    let bytes = body::buffered(request.into_body()).await;
    let body: Import = body::decode(&bytes, invalid)?;
    let initialized = store.cached_head().is_some();
    if initialized && !body.replace {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            ErrorCode::StateConflict,
            "The configuration db already holds a revision; send replace to overwrite it",
            None,
        ));
    }
    admit(
        state,
        "POST",
        "/api/v1/x-honk/config/import",
        Some(&key),
        &bytes,
        |reservation| Work::Import { reservation },
    )
    .await
}

pub(in crate::native_api) async fn activate(
    state: &NativeState,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parse_query(request.uri(), &[], id)?;
    let service = &state.observation.configuration;
    let store = service.revision_store()?;
    if let Some(reason) = service.write_refusal() {
        return Err(denied().with_reason(reason));
    }
    let path = request.uri().path().to_owned();
    let number = path
        .strip_suffix("/activate")
        .and_then(|rest| rest.rsplit('/').next())
        .and_then(|number| number.parse::<i64>().ok())
        .ok_or_else(not_found)?;
    let key = request_header(&request, "idempotency-key")?.map(str::to_owned);
    if request.body().size_hint().upper() != Some(0) {
        json_type(&request)?;
    }
    let bytes = body::buffered(request.into_body()).await;
    body::no_inputs(&bytes, invalid)?;
    // A replay answers even after retention pruned the revision.
    let reservation = service.operations.reserve(
        state.principal(),
        "POST",
        &path,
        key.as_deref(),
        &bytes,
        crate::native_api::operations::OperationKind::Reload,
    )?;
    let admission = reservation.admission();
    if reservation.fresh {
        let exists = tokio::task::spawn_blocking(move || store.revision_exists(number))
            .await
            .map_err(|_| unavailable())?;
        let error = match exists {
            Ok(true) => None,
            Ok(false) => Some(not_found()),
            Err(_) => Some(storage_error()),
        };
        match error {
            None => service.enqueue(Work::ActivateRevision {
                number,
                reservation,
            })?,
            Some(error) => {
                service.operations.reject(&reservation.id, error);
            }
        }
    }
    Ok(admission.await?.into_response())
}

fn precondition_required() -> ApiError {
    ApiError::new(
        StatusCode::PRECONDITION_REQUIRED,
        ErrorCode::PreconditionRequired,
        "Idempotency-Key is required",
        None,
    )
}
