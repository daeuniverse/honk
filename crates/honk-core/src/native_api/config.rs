//! Native file permissions, HTTP projections and configuration work admission.

mod compat;
pub(crate) use compat::CompatReport;
mod coordinator;
#[cfg(all(feature = "embedded", packet_datapath))]
pub(crate) use coordinator::ConfigCoordinator;
mod diff;
mod http;
mod revisions;

#[cfg(all(feature = "embedded", packet_datapath))]
pub(crate) async fn recovery_validate(
    store: Arc<super::store::DbStore>,
    data_dir: PathBuf,
    request: Request,
) -> Result<Response, ApiError> {
    let request = http::decode_validation(request).await?;
    tokio::task::spawn_blocking(move || {
        let mut docs=Vec::new();let mut ids=HashMap::new();
        for (i,s) in request.sources.into_iter().enumerate(){let path=match s.path {Some(p)=>store.resolve(&p)?,None if i==0=>store.entry().to_owned(),None=>store.entry().with_file_name(format!("source-{}.dae",i+1))};if ids.insert(path.clone(),s.id.unwrap_or_else(||format!("source-{}",i+1))).is_some(){return Err(invalid());} docs.push((path,Arc::<str>::from(s.content)));}
        let mut notices=Vec::new();
        let mut compatibility = None;
        let loaded=if request.mode=="syntax" {honk_config::parser::parse_dae_sources(&docs,SourceLimits::DEFAULT,&mut notices)} else {
            let profile = super::AdmissionProfile::EmbeddedBareTun;
            honk_config::parser::load_indexed_dae_sources(store.entry(), &docs.iter().cloned().collect(), honk_config::parser::SourceAccess::Memory, SourceLimits::DEFAULT, &mut notices).and_then(|(loaded, index)| {
                check_unused_sources(&docs, &loaded.sources)?;
                let v = super::offline::validate_for_coordinator(profile,loaded,store.entry().parent(),&Config::default(),&data_dir,SourceLimits::DEFAULT,&mut notices,&[],None,&docs)?;
                compatibility = Some(CompatReport::new(&index.compatibility, profile.into()));
                Ok(honk_config::parser::LoadedConfig {config:v.config,sources:v.sources})
            })
        };
        if let Err(e)=&loaded && !notices.contains(&e.diagnostic) {notices.push(*e.diagnostic.clone());}
        let sources=loaded.as_ref().map(|v|v.sources.as_slice()).unwrap_or_default();let valid=loaded.is_ok() && !notices.iter().any(|d|d.severity==Severity::Error);
        let mut response=json!({"valid":valid,"diagnostics":notices.iter().map(|d|project_diagnostic(d,sources,&ids,Some("source-1"))).collect::<Vec<_>>(),"generation_id":null,"validated_at":timestamp(SystemTime::now())});
        compat::validation(&mut response, &request.mode, valid, compatibility.as_ref(), sources, &ids, None);
        if request.include_diff { response["diff"] = Value::Null; }
        Ok(Json(response).into_response())
    }).await.map_err(|_|unavailable())?
}

pub(super) use http::{administrative_projection, create, get, reload, replace, source, validate};
pub(super) use revisions::{activate, export, import, revisions};
#[cfg(all(feature = "embedded", packet_datapath))]
pub(crate) fn recovery_rows(store: &super::store::DbStore) -> anyhow::Result<Value> {
    let (active, rows) = store.revision_rows(true)?;
    let secrets = ListenerSecrets::empty().with_all(&store.listener_secrets());
    Ok(
        json!({"active":active,"max_revisions":MAX_REVISIONS,"revisions":rows.iter().map(|r|revisions::metadata(r,&secrets)).collect::<Vec<_>>()}),
    )
}

use axum::body::HttpBody;
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use axum::{
    Json,
    extract::Request,
    http::{StatusCode, Uri},
    response::{IntoResponse, Response},
};
use honk_config::{
    Config,
    diagnostic::{DetailedDiagnostic, Severity},
    experimental::NativeApiConfig,
    parser::{SourceLimits, SourceSnapshot},
};
use parking_lot::{Mutex, RwLock};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

use super::operations::{OperationStore, Reservation};
use super::store::{SourceStore, db::MAX_REVISIONS};
use super::{
    ApiError, ErrorCode, NativeState, body, error, parse_query,
    secrets::ListenerSecrets,
    timestamp,
    types::{RequestId, WriteRefusal},
};
use crate::configuration::{
    Accepted, AcceptedSources, MAX_SOURCE_BYTES, MAX_SOURCES, SourceUpdate,
};
use honk_config::parser::source_edit::{SectionAnchor, SourceIndex, SourceLocation, SourceSpan};

/// Replacement and creation content bound: the body limit less the creation
/// envelope with a 1024-byte path, even if JSON escapes every path byte.
pub(super) const MAX_CONTENT_BYTES: usize = super::security::MAX_BODY_BYTES - 4096;

#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct DeclarationSource {
    pub(crate) source_id: String,
    pub(crate) content_sha256: String,
    pub(crate) span: SourceSpan,
}

impl Accepted {
    pub(crate) fn declaration(&self, loc: SourceLocation) -> DeclarationSource {
        let path = &self.update.sources[loc.source_index].path;
        DeclarationSource {
            source_id: self.ids[path].clone(),
            content_sha256: self.hashes[loc.source_index].clone(),
            span: loc.span,
        }
    }

    pub(crate) fn subscription_location(
        &self,
        ordinal: usize,
        row: &honk_config::subscription::Subscription,
    ) -> Option<&honk_config::parser::source_edit::SubscriptionLocation> {
        let loc = self.index.subscriptions.get(ordinal)?;
        (self.update.sources[loc.declaration.source_index]
            .source
            .index()
            == row.source.as_ref()?.0.index())
        .then_some(loc)
    }
}

pub(crate) struct LocatedRule {
    pub(super) declaration: DeclarationSource,
    pub(super) file: String,
    pub(super) byte_span: Option<std::ops::Range<usize>>,
    pub(super) segments: Vec<std::ops::Range<usize>>,
    pub(super) expression: String,
}

fn source_path(accepted: &Accepted, index: usize) -> &Path {
    let root = accepted.update.sources[0]
        .path
        .parent()
        .expect("accepted entry has a parent directory");
    accepted.update.sources[index]
        .path
        .strip_prefix(root)
        .expect("accepted sources are confined to the entry directory")
}

pub(crate) struct ConfigService {
    pub(super) profile: super::AdmissionProfile,
    settings: NativeApiConfig,
    /// Restart-required like every listener secret, so the startup value masks every response.
    clash_secret: String,
    instance_id: String,
    operations: Arc<OperationStore>,
    pub(crate) sources: Arc<AcceptedSources>,
    sender: Mutex<Option<mpsc::Sender<Work>>>,
    geodata_cancel: Mutex<tokio::sync::watch::Sender<bool>>,
    last_reload: RwLock<Option<Value>>,
    phase: RwLock<Option<tokio::sync::watch::Receiver<crate::control::EnginePhase>>>,
    /// The secret set for the accepted sources, keyed by the `SourceUpdate` it was built from.
    secrets: Mutex<Option<(Arc<SourceUpdate>, Arc<ListenerSecrets>)>>,
    /// The accepted snapshot `warn_secret_collisions` last reported, by `SourceUpdate` and generation.
    warned: Mutex<Option<(Arc<SourceUpdate>, u64)>>,
    store: RwLock<Option<SourceStore>>,
    recording: RwLock<RecordState>,
    #[cfg(test)]
    before_replace: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

enum RecordState {
    Idle,
    /// The accepted revision before activation, if its source authority still existed.
    Pending(Option<String>),
}

enum Work {
    GeoUpdate {
        plan: Box<super::geodata::GeoUpdatePlan>,
        cancel: tokio::sync::watch::Sender<bool>,
        reservation: Reservation,
    },
    Manage {
        mutation: super::management::Mutation,
        catalog: Arc<crate::observe::catalog::Catalog>,

        alive_set: Arc<honk_outbound::alive::AliveDialerSet>,
        response: oneshot::Sender<Result<super::management::Completion, ApiError>>,
    },
    GroupPatch {
        patch: Box<super::groups::GroupPatch>,
        catalog: Arc<crate::observe::catalog::Catalog>,
        reservation: Reservation,
    },
    Replace {
        source_id: String,
        content: String,
        if_match: IfMatch,
        reservation: Reservation,
    },
    Create {
        path: String,
        content: String,
        include_in: Option<(String, IfMatch)>,
        reservation: Reservation,
    },
    Reload {
        reservation: Reservation,
    },
    Import {
        reservation: Reservation,
    },
    ActivateRevision {
        number: i64,
        condition: Option<IfMatch>,
        reservation: Reservation,
    },
    Validate {
        request: ValidationRequest,
        response: oneshot::Sender<Result<Value, ApiError>>,
    },
    Sighup,
}

impl ConfigService {
    pub(crate) fn new(
        profile: super::AdmissionProfile,
        settings: NativeApiConfig,
        clash_secret: String,
        instance_id: String,
        operations: Arc<OperationStore>,
    ) -> Self {
        Self {
            profile,
            settings,
            clash_secret,
            instance_id,
            operations,
            sources: Arc::new(AcceptedSources::new(profile.into())),
            sender: Mutex::new(None),
            geodata_cancel: Mutex::new(tokio::sync::watch::channel(false).0),
            last_reload: RwLock::new(None),
            phase: RwLock::new(None),
            secrets: Mutex::new(None),
            warned: Mutex::new(None),
            store: RwLock::new(None),
            recording: RwLock::new(RecordState::Idle),
            #[cfg(test)]
            before_replace: Mutex::new(None),
        }
    }

    /// The principal recorded for writes that carry no reservation.
    pub(crate) fn principal(&self) -> &'static str {
        if self.profile.credentialed(&self.settings) {
            "control"
        } else {
            "anonymous"
        }
    }

    pub(crate) fn writable(&self) -> bool {
        self.write_refusal().is_none()
    }

    /// Why no configuration write is admitted now; `None` when writes are.
    pub(crate) fn write_refusal(&self) -> Option<WriteRefusal> {
        if !self.profile.can_write(&self.settings) {
            Some(WriteRefusal::WritesDisabled)
        } else if !self.sources.available()
            || self
                .sender
                .lock()
                .as_ref()
                .is_none_or(mpsc::Sender::is_closed)
        {
            Some(WriteRefusal::ConfigurationUnavailable)
        } else {
            None
        }
    }

    /// True when the running configuration may differ from the recorded `head`.
    pub(crate) fn store_blocked(&self) -> bool {
        self.store.read().as_ref().is_some_and(SourceStore::blocked)
    }

    /// `store` of `GET /config`; reads only cached state.
    pub(crate) fn store_value(&self) -> Value {
        let Some(SourceStore::Db(store)) = self.store.read().clone() else {
            return json!({"kind":"file","revision":null,"parent":null,"recorded":true});
        };
        let recording = self.recording.read();
        let recorded = !store.blocked()
            && match &*recording {
                RecordState::Idle => true,
                RecordState::Pending(previous) => self
                    .sources
                    .accepted
                    .read()
                    .as_ref()
                    .is_some_and(|accepted| previous.as_ref() == Some(&accepted.revision)),
            };
        let head = store.cached_head();
        json!({"kind":"db","revision":head.map(|(number,_)|number),"parent":head.and_then(|(_,parent)|parent),"recorded":recorded})
    }

    /// `writable` as advertised: false while a failed record blocks writes.
    pub(crate) fn editable(&self) -> bool {
        self.writable() && !self.store_blocked()
    }

    pub(crate) fn import_capability(&self) -> Value {
        let database = matches!(*self.store.read(), Some(SourceStore::Db(_)));
        json!({"available":database && self.editable(),"replace_required":true})
    }

    pub(crate) fn revisions_capability(&self) -> Value {
        let database = matches!(*self.store.read(), Some(SourceStore::Db(_)));
        // Activating `head` stays possible while blocked: it is the way back in sync.
        json!({"available":database,"can_activate":database && self.writable(),"max_revisions":MAX_REVISIONS})
    }

    pub(crate) fn can_manage(&self) -> bool {
        self.manage_admission().is_ok()
    }

    /// The refusal managed entry writes get while the main source cannot take them.
    pub(super) fn manage_admission(&self) -> Result<Accepted, ApiError> {
        let accepted = self.sources.accepted.read().clone();
        if let Some(reason) = self.write_refusal() {
            return Err(super::management::unsupported().with_reason(reason));
        }
        let accepted = accepted.ok_or_else(|| {
            super::management::unsupported().with_reason(WriteRefusal::ConfigurationUnavailable)
        })?;
        if let Some(reason) = self.source_refusal(&accepted, 0) {
            return Err(super::management::unsupported().with_reason(reason));
        }
        if self.store_blocked() {
            return Err(super::management::unsupported());
        }
        Ok(accepted)
    }

    pub(super) async fn manage(
        &self,
        mutation: super::management::Mutation,
        catalog: Arc<crate::observe::catalog::Catalog>,

        alive_set: Arc<honk_outbound::alive::AliveDialerSet>,
    ) -> Result<super::management::Completion, ApiError> {
        let (response, wait) = oneshot::channel();
        self.enqueue(Work::Manage {
            mutation,
            catalog,

            alive_set,
            response,
        })?;
        wait.await.map_err(|_| {
            super::management::activation_error("coordinator_stopped", None, None, None, None)
        })?
    }

    pub(super) fn queue_geodata(
        &self,
        plan: super::geodata::GeoUpdatePlan,
        reservation: Reservation,
    ) -> Result<(), ApiError> {
        self.enqueue(Work::GeoUpdate {
            plan: Box::new(plan),
            cancel: self.geodata_cancel.lock().clone(),
            reservation,
        })
    }
    pub(crate) fn running(&self) -> bool {
        self.sources.available() && self.sender.lock().is_some()
    }
    pub(crate) fn attach_phase(
        &self,
        phase: tokio::sync::watch::Receiver<crate::control::EnginePhase>,
    ) {
        *self.phase.write() = Some(phase);
    }
    fn engine_phase(&self) -> Option<crate::control::EnginePhase> {
        self.phase.read().as_ref().map(|phase| *phase.borrow())
    }
    pub(crate) fn last_reload(&self) -> Option<Value> {
        self.last_reload.read().clone()
    }

    /// The secret set for `accepted`, rebuilt only when its sources are a new `SourceUpdate`.
    pub(crate) fn secrets(&self, accepted: Option<&Accepted>) -> Arc<ListenerSecrets> {
        let Some(accepted) = accepted else {
            return Arc::new(
                ListenerSecrets::new(&[], &self.settings.secret).with_secret(&self.clash_secret),
            );
        };
        let mut cached = self.secrets.lock();
        if let Some((update, secrets)) = cached.as_ref()
            && Arc::ptr_eq(update, &accepted.update)
        {
            return Arc::clone(secrets);
        }
        let mut secrets = ListenerSecrets::new(&accepted.update.sources, &self.settings.secret)
            .with_secret(&self.clash_secret);
        // Db sources are stripped, so the stored values are the only record of them.
        if let Some(SourceStore::Db(database)) = &*self.store.read() {
            secrets = secrets.with_all(&database.listener_secrets());
        }
        let secrets = Arc::new(secrets);
        *cached = Some((Arc::clone(&accepted.update), Arc::clone(&secrets)));
        secrets
    }

    /// The secret set for the sources accepted now.
    pub(crate) fn current_secrets(&self) -> Arc<ListenerSecrets> {
        self.secrets(self.sources.accepted.read().as_ref())
    }

    /// Every listener secret a response about `active` must not carry: each accepted declaration
    /// and stored value, and the effective secrets `active` runs with.
    pub(crate) fn secrets_with(&self, active: &Config) -> ListenerSecrets {
        self.current_secrets().as_ref().clone().with_config(active)
    }

    fn source_writable(&self, accepted: &Accepted, index: usize) -> bool {
        self.source_refusal(accepted, index).is_none()
    }

    /// Why the accepted source at `index` takes no write; `None` when it does.
    fn source_refusal(&self, accepted: &Accepted, index: usize) -> Option<WriteRefusal> {
        let secrets = self.secrets(Some(accepted));
        self.source_refusal_with_secrets(accepted, index, &secrets)
    }

    fn source_refusal_with_secrets(
        &self,
        accepted: &Accepted,
        index: usize,
        secrets: &ListenerSecrets,
    ) -> Option<WriteRefusal> {
        let source = &accepted.update.sources[index];
        if !self.profile.can_write(&self.settings) {
            Some(WriteRefusal::WritesDisabled)
        } else if source.contains_api_secret {
            Some(WriteRefusal::ListenerSecretSource)
        } else if secrets.contains(&source.content) {
            Some(WriteRefusal::ListenerSecretInContent)
        } else {
            None
        }
    }

    /// Why the listed source at `index` is read-only in the accepted snapshot; `None` when it is
    /// writable.
    fn read_only_reason(
        &self,
        accepted: &Accepted,
        index: usize,
        secrets: &ListenerSecrets,
    ) -> Option<WriteRefusal> {
        match self.source_refusal_with_secrets(accepted, index, secrets) {
            refusal @ Some(WriteRefusal::WritesDisabled) => refusal,
            _ if self.store_blocked() => Some(WriteRefusal::StoreBlocked),
            refusal => refusal,
        }
    }

    /// Warns once per accepted snapshot about each source that a listener secret value in its text
    /// makes read-only; the fix is a secret no source contains.
    pub(crate) fn warn_secret_collisions(&self) {
        let guard = self.sources.accepted.read();
        let Some(accepted) = guard.as_ref() else {
            return;
        };
        {
            let mut warned = self.warned.lock();
            if warned.as_ref().is_some_and(|(update, generation)| {
                Arc::ptr_eq(update, &accepted.update) && *generation == accepted.generation
            }) {
                return;
            }
            *warned = Some((Arc::clone(&accepted.update), accepted.generation));
        }
        let secrets = self.secrets(Some(accepted));
        for (index, source) in accepted.update.sources.iter().enumerate() {
            if secrets.contains(&source.content) {
                tracing::warn!(
                    source_id = %accepted.ids[&source.path],
                    path = %secrets.mask(&source_path(accepted, index).to_string_lossy()).0,
                    "configuration source is read-only because its text contains a listener secret value"
                );
            }
        }
    }

    pub(crate) fn group_writable(&self, name: &str) -> bool {
        self.editable()
            && self
                .sources
                .accepted
                .read()
                .as_ref()
                .is_some_and(|accepted| {
                    accepted.index.groups.get(name).is_some_and(|location| {
                        self.source_writable(accepted, location.source_index)
                    })
                })
    }

    pub(super) fn enqueue_group_patch(
        &self,
        patch: super::groups::GroupPatch,
        catalog: Arc<crate::observe::catalog::Catalog>,
        reservation: Reservation,
    ) -> Result<(), ApiError> {
        self.enqueue(Work::GroupPatch {
            patch: Box::new(patch),
            catalog,
            reservation,
        })
    }

    pub(crate) fn group_source(&self, name: &str) -> Option<DeclarationSource> {
        let guard = self.sources.accepted.read();
        let accepted = guard.as_ref()?;
        Some(accepted.declaration(*accepted.index.groups.get(name)?))
    }

    pub(crate) fn fallback_anchor(
        &self,
        select: impl FnOnce(&SourceIndex) -> Option<SectionAnchor>,
    ) -> Option<Value> {
        let guard = self.sources.accepted.read();
        let accepted = guard.as_ref()?;
        let anchor = select(&accepted.index)?;
        Some(
            json!({"source_id": accepted.ids[&accepted.update.sources[anchor.source_index].path],
            "content_sha256": accepted.hashes[anchor.source_index], "section_span": anchor.section_span, "insert_at": anchor.insert_at}),
        )
    }

    pub(crate) fn rule_source(&self, index: Option<usize>) -> Option<LocatedRule> {
        self.located_rule(|sources| match index {
            Some(index) => sources.routing.rules.get(index),
            None => sources.routing.fallback.as_ref(),
        })
    }

    pub(super) fn located_rule(
        &self,
        pick: impl FnOnce(
            &honk_config::parser::source_edit::SourceIndex,
        ) -> Option<&honk_config::parser::source_edit::RuleSourceLocation>,
    ) -> Option<LocatedRule> {
        let guard = self.sources.accepted.read();
        let accepted = guard.as_ref()?;
        let location = pick(&accepted.index)?;
        let declaration = accepted.declaration(location.location);
        let secrets = self.secrets(Some(accepted));
        let expression = secrets.mask(&location.expression).0;
        Some(LocatedRule {
            declaration,
            file: secrets
                .mask(&source_path(accepted, location.location.source_index).to_string_lossy())
                .0,
            byte_span: (!location.segments.is_empty()).then(|| location.byte_span.clone()),
            segments: location.segments.clone(),
            expression,
        })
    }

    fn source_value(
        &self,
        accepted: &Accepted,
        index: usize,
        secrets: &ListenerSecrets,
    ) -> (Value, bool) {
        let source = &accepted.update.sources[index];
        let (content, mut redacted) = secrets.mask(&source.content);
        let (path, path_redacted) = secrets.mask(&source_path(accepted, index).to_string_lossy());
        let read_only_reason = self.read_only_reason(accepted, index, secrets);
        let mut value = json!({
            "id":accepted.ids[&source.path], "path":path,
            "kind":if index==0 {"main"} else {"include"},
            "content_sha256":accepted.hashes[index], "bytes":source.content.len(),
            "writable":read_only_reason.is_none(), "loaded_at":timestamp(accepted.accepted_at),
            "line_count":source.content.lines().count(), "content":content,
        });
        if let Some(reason) = read_only_reason {
            value["read_only_reason"] = json!(reason.as_str());
        }
        // Database source paths are labels, not files an operator could open.
        if !matches!(*self.store.read(), Some(SourceStore::Db(_))) {
            let (absolute_path, absolute_redacted) = secrets.mask(&source.path.to_string_lossy());
            value["absolute_path"] = Value::String(absolute_path);
            redacted |= absolute_redacted;
        }
        (value, redacted || path_redacted)
    }

    pub(crate) fn snapshot(&self) -> Option<Value> {
        let guard = self.sources.accepted.read();
        let accepted = guard.as_ref()?;
        let secrets = self.secrets(Some(accepted));
        let mut secrets_redacted = false;
        let snapshots = &accepted.update.sources;
        let sources = snapshots
            .iter()
            .enumerate()
            .map(|(index, source)| {
                let (mut value, redacted) = self.source_value(accepted, index, &secrets);
                value["parent_source_id"] = json!(
                    source
                        .parent
                        .map(|parent| &accepted.ids[&snapshots[parent].path])
                );
                secrets_redacted |= redacted;
                value
            })
            .collect::<Vec<_>>();
        Some(
            json!({"generation_id":format!("{}:{}",self.instance_id,accepted.generation),"revision":accepted.revision,
            "sources":sources,"diagnostics":[],"secrets_redacted":secrets_redacted}),
        )
    }

    /// Validation is also available while publication is stopped.
    fn check_phase(&self, work: &Work) -> Result<(), ApiError> {
        if matches!(work, Work::Validate { .. })
            || self
                .engine_phase()
                .is_some_and(crate::control::EnginePhase::serves_management)
        {
            return Ok(());
        }
        Err(unavailable())
    }

    /// A dropped `Work` drops its reservation, which rejects the operation as unavailable.
    fn enqueue(&self, work: Work) -> Result<(), ApiError> {
        self.check_phase(&work)?;
        self.sender
            .lock()
            .as_ref()
            .ok_or_else(unavailable)?
            .try_send(work)
            .map_err(|_| unavailable())
    }

    pub(crate) fn request_sighup(&self) -> Result<(), ApiError> {
        self.enqueue(Work::Sighup)
    }
}

/// Reserves the operation and queues `work` for a fresh reservation; a replay awaits the original.
async fn admit(
    state: &NativeState,
    method: &str,
    path: &str,
    key: Option<&str>,
    bytes: &[u8],
    work: impl FnOnce(Reservation) -> Work,
) -> Result<Response, ApiError> {
    let service = &state.observation.configuration;
    let reservation = service.operations.reserve(
        state.principal(),
        method,
        path,
        key,
        bytes,
        super::operations::OperationKind::Reload,
    )?;
    let admission = reservation.admission();
    if reservation.fresh {
        service.enqueue(work(reservation))?;
    }
    Ok(admission.await?.into_response())
}

fn same_source_documents(left: &[SourceSnapshot], right: &[SourceSnapshot]) -> bool {
    left.len() == right.len()
        && left.iter().zip(right).all(|(left, right)| {
            left.path == right.path && left.parent == right.parent && left.content == right.content
        })
}

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::TemporarilyUnavailable,
        "Configuration coordinator is unavailable",
        None,
    )
}
pub(super) fn denied() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        ErrorCode::PermissionDenied,
        "Configuration administration is not permitted",
        None,
    )
}
pub(crate) fn not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        ErrorCode::ResourceNotFound,
        "Configuration source was not found",
        None,
    )
}
pub(super) fn too_large() -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        ErrorCode::RequestTooLarge,
        "Configuration source budget exceeded",
        None,
    )
}
fn unsupported() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        ErrorCode::CapabilityNotSupported,
        "Configuration sources are unavailable",
        None,
    )
}
pub(super) fn invalid() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        ErrorCode::InvalidRequest,
        "Invalid configuration request",
        None,
    )
}
fn exists() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        ErrorCode::StateConflict,
        "A configuration source already exists at this path",
        None,
    )
    .with_details(json!({"reason":"already_exists"}))
}
fn changed() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        ErrorCode::StateConflict,
        "Configuration changed during the write",
        None,
    )
}
pub(crate) fn stale() -> ApiError {
    ApiError::new(
        StatusCode::PRECONDITION_FAILED,
        ErrorCode::StaleRevision,
        "The configuration revision changed",
        None,
    )
}

pub(crate) fn request_header<'a>(
    request: &'a Request,
    name: &str,
) -> Result<Option<&'a str>, ApiError> {
    let rejected = |kind| invalid().with_details(json!({"header": name, "kind": kind}));
    let mut values = request.headers().get_all(name).iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(rejected("duplicate"));
    }
    first
        .map(|value| value.to_str().map_err(|_| rejected("not_text")))
        .transpose()
}
/// An `If-Match` condition evaluated as RFC 9110 §13.1.1 defines. Weak tags are dropped on
/// parsing because they never match.
#[derive(Clone, Debug)]
pub(crate) enum IfMatch {
    Any,
    Tags(Vec<String>),
}

impl IfMatch {
    /// Reads every `If-Match` field line as one list; `None` when the header is absent.
    pub(crate) fn from_request(request: &Request) -> Result<Option<Self>, ApiError> {
        let rejected = |kind| invalid().with_details(json!({"header":"if-match","kind":kind}));
        let mut lines = Vec::new();
        for value in request.headers().get_all("if-match") {
            lines.push(value.to_str().map_err(|_| rejected("not_text"))?);
        }
        if lines.is_empty() {
            return Ok(None);
        }
        Self::parse(&lines.join(","))
            .map(Some)
            .ok_or_else(|| rejected("malformed"))
    }

    fn parse(value: &str) -> Option<Self> {
        const OWS: [char; 2] = [' ', '\t'];
        let mut rest = value.trim_matches(OWS);
        if rest == "*" {
            return Some(Self::Any);
        }
        // An empty value, or one made only of empty list elements, is not a list of tags.
        let mut elements = 0;
        let mut tags = Vec::new();
        while !rest.is_empty() {
            if let Some(next) = rest.strip_prefix(',') {
                rest = next.trim_start_matches(OWS);
                continue;
            }
            let weak = rest.starts_with("W/");
            let quoted = rest.strip_prefix("W/").unwrap_or(rest).strip_prefix('"')?;
            let end = quoted.find('"')?;
            let opaque = &quoted[..end];
            if !opaque.bytes().all(|byte| byte.is_ascii_graphic()) {
                return None;
            }
            rest = quoted[end + 1..].trim_start_matches(OWS);
            if !rest.is_empty() && !rest.starts_with(',') {
                return None;
            }
            elements += 1;
            if !weak {
                tags.push(opaque.to_owned());
            }
        }
        (elements > 0).then_some(Self::Tags(tags))
    }

    /// Whether the condition holds for an existing resource whose strong tag is `current`.
    pub(super) fn matches(&self, current: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Tags(tags) => tags.iter().any(|tag| tag == current),
        }
    }

    pub(crate) fn check_head(&self, head: Option<i64>) -> Result<(), ApiError> {
        if head.is_some_and(|h| self.matches(&h.to_string())) {
            Ok(())
        } else {
            Err(stale())
        }
    }
}

pub(crate) fn json_type(request: &Request) -> Result<(), ApiError> {
    if request_header(request, "content-type")?
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
    {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ErrorCode::UnsupportedMediaType,
            "Expected application/json",
            None,
        ))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidationSource {
    id: Option<String>,
    path: Option<String>,
    content: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidationRequest {
    sources: Vec<ValidationSource>,
    mode: String,
    #[serde(default)]
    include_diff: bool,
}

fn check_unused_sources(
    submitted: &[(PathBuf, Arc<str>)],
    loaded: &[SourceSnapshot],
) -> Result<(), honk_config::error::DetailedConfigError> {
    for (path, content) in submitted {
        if !loaded.iter().any(|source| source.path == *path) {
            honk_config::parser::check_dae_source(path, content)?;
        }
    }
    Ok(())
}

fn is_limit(error: &honk_config::error::DetailedConfigError) -> bool {
    matches!(
        error.diagnostic.code,
        "config-source-limit"
            | "config-byte-limit"
            | "dependency-byte-limit"
            | "dependency-source-limit"
    )
}
pub(super) fn diagnostics_error(
    diagnostics: &[DetailedDiagnostic],
    sources: &[SourceSnapshot],
    fallback: Option<&str>,
    accepted_ids: Option<&HashMap<PathBuf, String>>,
) -> ApiError {
    let generated = sources
        .iter()
        .enumerate()
        .map(|(index, source)| (source.path.clone(), format!("source-{}", index + 1)))
        .collect();
    let ids = accepted_ids.unwrap_or(&generated);
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY,ErrorCode::UnsupportedValue,"Configuration validation failed",None)
        .with_details(json!({"diagnostics":diagnostics.iter().map(|diagnostic|project_diagnostic(diagnostic,sources,ids,fallback)).collect::<Vec<_>>()}))
}
pub(super) fn config_error(
    error: honk_config::error::DetailedConfigError,
    diagnostics: &[DetailedDiagnostic],
    sources: &[SourceSnapshot],
    fallback: Option<&str>,
    ids: Option<&HashMap<PathBuf, String>>,
) -> ApiError {
    if is_limit(&error) {
        return too_large();
    }
    let mut all = diagnostics.to_vec();
    if !all.iter().any(|row| row == error.diagnostic.as_ref()) {
        all.push(*error.diagnostic);
    }
    diagnostics_error(&all, sources, fallback, ids)
}
pub(crate) fn revision_error(error: anyhow::Error, diagnostics: &[DetailedDiagnostic]) -> ApiError {
    match error.downcast::<honk_config::error::DetailedConfigError>() {
        Ok(error) => {
            let ids = error
                .diagnostic
                .source
                .sources()
                .metadata()
                .into_iter()
                .enumerate()
                .filter_map(|(i, source)| Some((source.path?, format!("source-{}", i + 1))))
                .collect();
            config_error(error, diagnostics, &[], Some("source-1"), Some(&ids))
        }
        Err(_) => unavailable().with_details(json!({"stage":"store"})),
    }
}

fn diagnostic_span(
    diagnostic: &DetailedDiagnostic,
    source: Option<&SourceSnapshot>,
) -> Option<SourceSpan> {
    let range = diagnostic.span.as_ref()?;
    if range.start > range.end {
        return None;
    }
    if let Some(source) = source {
        source.content.as_bytes().get(range.clone())?;
    }
    let (start, end) = match (
        diagnostic.line.zip(diagnostic.byte_column),
        diagnostic.span_end,
    ) {
        (Some(start), Some(end)) => (start, end),
        _ => {
            let bytes = source?.content.as_bytes();
            let advance = |pos: (usize, usize), slice: &[u8]| {
                slice.iter().fold(pos, |(line, col), &byte| {
                    if byte == b'\n' {
                        (line + 1, 1)
                    } else {
                        (line, col + 1)
                    }
                })
            };
            let start = advance((1, 1), bytes.get(..range.start)?);
            (start, advance(start, bytes.get(range.clone())?))
        }
    };
    Some(SourceSpan {
        start_line: start.0,
        start_column: start.1,
        end_line: end.0,
        end_column: end.1,
    })
}

fn project_diagnostic(
    diagnostic: &DetailedDiagnostic,
    sources: &[SourceSnapshot],
    ids: &HashMap<PathBuf, String>,
    fallback: Option<&str>,
) -> Value {
    let source = sources
        .iter()
        .find(|source| source.source.same_source(&diagnostic.source));
    let mapped = source.and_then(|source| ids.get(&source.path)).or_else(|| {
        fallback?;
        let origin = &diagnostic.source;
        let metadata = origin.sources().metadata();
        ids.get(metadata.get(origin.index())?.path.as_ref()?)
    });
    let source_id = mapped
        .map(String::as_str)
        .or(fallback)
        .or_else(|| {
            sources
                .first()
                .and_then(|source| ids.get(&source.path))
                .map(String::as_str)
        })
        .unwrap_or("source-1");
    let exact = mapped.is_some();
    let span = mapped.and_then(|_| diagnostic_span(diagnostic, source));
    let line = span
        .as_ref()
        .map(|position| position.start_line)
        .or(diagnostic.line.filter(|_| exact));
    let column = span
        .as_ref()
        .map(|position| position.start_column)
        .or(diagnostic.byte_column.filter(|_| exact));
    json!({"level":match diagnostic.severity{Severity::Error=>"error",Severity::Warning=>"warning",Severity::Info=>"info"},
        "source_id":source_id,"line":line,"column":column,
        "span":span,"code":diagnostic.code,"message":diagnostic.message})
}

/// A new source path as clients spell it: relative normal segments naming a `.dae` file.
fn new_source_path(label: &str) -> bool {
    label.len() <= 1024
        && label.ends_with(".dae")
        && !label.chars().any(char::is_control)
        && label
            .split('/')
            .all(|segment| !matches!(segment, "" | "." | ".."))
}

pub(super) fn resolve_source_path(root: &Path, label: &str) -> Result<PathBuf, ApiError> {
    let input = Path::new(label);
    let path = if input.is_absolute() {
        input.strip_prefix(root).map_err(|_| invalid())?
    } else {
        input
    };
    if path
        .components()
        .any(|part| !matches!(part, Component::Normal(_)))
        || path.extension().and_then(|value| value.to_str()) != Some("dae")
    {
        return Err(invalid());
    }
    let joined = root.join(path);
    let resolved = if joined.exists() {
        std::fs::canonicalize(&joined).map_err(|_| unavailable())?
    } else {
        let parent =
            std::fs::canonicalize(joined.parent().ok_or_else(invalid)?).map_err(|_| invalid())?;
        parent.join(joined.file_name().ok_or_else(invalid)?)
    };
    if !resolved.starts_with(root) {
        return Err(invalid());
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests;
