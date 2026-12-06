mod completion;
mod geodata;
mod managed_entries;
mod revisions;
#[cfg(test)]
mod tests;
mod validation;

use super::super::management;
use super::super::{
    config_write::WriteError,
    offline,
    store::{Committed, SourceStore},
};
use super::*;
use crate::configuration::{Activation, ActivationRequest};
use crate::control::{ControlCommand, LogFiles, StartupDowngrades};
use crate::subscription::SubscriptionSupervisorHandle;
use honk_config::parser::LoadedConfig;
use tokio::sync::watch;
use validation::{config_error, not_included};

pub(crate) struct ConfigCoordinator {
    service: Arc<ConfigService>,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

struct Worker {
    service: Arc<ConfigService>,
    store: SourceStore,
    data_dir: PathBuf,
    source_managed: bool,
    active: Arc<tokio::sync::RwLock<Arc<Config>>>,
    log_files: LogFiles,
    startup_downgrades: StartupDowngrades,
    diagnostics: crate::config_diagnostics::SharedDiagnostics,
    subscriptions: SubscriptionSupervisorHandle,
    activation: Activation,
    stopping: watch::Receiver<bool>,
}

impl ConfigService {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn start(
        self: &Arc<Self>,
        store: SourceStore,
        initial: Option<SourceUpdate>,
        data_dir: PathBuf,
        active: Arc<tokio::sync::RwLock<Arc<Config>>>,
        log_files: LogFiles,
        startup_downgrades: StartupDowngrades,
        diagnostics: crate::config_diagnostics::SharedDiagnostics,
        commands: mpsc::Sender<ControlCommand>,
        subscriptions: SubscriptionSupervisorHandle,
    ) -> ConfigCoordinator {
        *self.store.write() = Some(store.clone());
        if let Some(initial) = &initial {
            let config = active.read().await;
            let generation = diagnostics.read().generation;
            self.sources
                .accept(self.sources.prepare_accept(initial), generation);
            self.sources.generation_committed(
                &crate::observe::catalog::config_revision(
                    &config,
                    &honk_outbound::group::GroupManager::effective_groups(&config.groups),
                ),
                generation,
            );
        }
        self.warn_secret_collisions();
        let (sender, mut receiver) = mpsc::channel(16);
        *self.sender.lock() = Some(sender);
        let (stop, mut stopping) = watch::channel(false);
        let service = Arc::clone(self);
        let task = tokio::spawn(async move {
            let mut worker = Worker {
                service,
                store,
                data_dir,
                source_managed: initial.is_some(),
                active,
                log_files,
                startup_downgrades,
                diagnostics,
                activation: Activation::new(commands, subscriptions.clone()),
                subscriptions,
                stopping: stopping.clone(),
            };
            loop {
                let work = tokio::select! { biased; _=stopping.changed()=>break, work=receiver.recv()=>match work{Some(work)=>work,None=>break} };
                worker.perform(work).await;
            }
            receiver.close();
            while let Some(work) = receiver.recv().await {
                match work {
                    Work::Validate { response, .. } => {
                        let _ = response.send(Err(unavailable()));
                    }
                    Work::Manage { response, .. } => {
                        let _ = response.send(Err(unavailable()));
                    }
                    _ => {}
                }
            }
        });
        ConfigCoordinator {
            service: Arc::clone(self),
            stop,
            task,
        }
    }
}

impl ConfigCoordinator {
    pub(crate) async fn shutdown(self) {
        self.service.sender.lock().take();
        let _ = self.stop.send(true);
        if self.task.await.is_err() {
            tracing::error!("native configuration coordinator stopped unexpectedly");
        }
    }
}

impl Worker {
    async fn perform(&mut self, work: Work) {
        if let Err(error) = self.service.check_phase(&work) {
            match work {
                Work::Manage { response, .. } => {
                    let _ = response.send(Err(error));
                }
                Work::Replace { reservation, .. }
                | Work::Create { reservation, .. }
                | Work::GeoUpdate { reservation, .. }
                | Work::GroupPatch { reservation, .. }
                | Work::Reload { reservation }
                | Work::Import { reservation }
                | Work::ActivateRevision { reservation, .. } => {
                    self.service.operations.reject(&reservation.id, error);
                }
                Work::Sighup => tracing::warn!("SIGHUP refused while engine is not running"),
                _ => unreachable!("excluded non-activation work"),
            }
            return;
        }
        match work {
            Work::GeoUpdate { plan, reservation } => {
                self.perform_geodata(*plan, reservation).await;
            }
            Work::Manage {
                mutation,
                catalog,
                group_manager,
                alive_set,
                response,
            } => {
                let result = self
                    .manage(mutation, &catalog, &group_manager, &alive_set)
                    .await;
                let _ = response.send(result);
            }
            Work::GroupPatch {
                patch,
                catalog,
                reservation,
            } => {
                let id = reservation.id.clone();
                let group_id = patch.id.clone();
                let revision = patch.revision.clone();
                match self
                    .prepare_group_patch(*patch, &reservation.principal)
                    .await
                {
                    Ok(Some((name, (candidate, sources, diagnostics, committed)))) => {
                        self.replace_operation(
                            &id,
                            ActivationRequest {
                                candidate,
                                sources: Some(sources),
                                diagnostics,
                                expected_group_revision: Some(revision),
                                deferred_provider: None,
                            },
                            Some((&catalog, &name)),
                            committed,
                        )
                        .await;
                    }
                    Ok(None) => {
                        self.service.operations.accept(&id);
                        self.service.operations.running(&id);
                        self.service.operations.succeed(
                            &id,
                            crate::native_api::operations::OperationResult::GroupUpdate {
                                group_id,
                                config_revision: revision,
                            },
                        );
                    }
                    Err(error) => {
                        self.service.operations.reject(&id, error);
                    }
                }
            }
            Work::Validate { request, response } => {
                let result = self.validate(request).await;
                let _ = response.send(result);
            }
            Work::Replace {
                source_id,
                content,
                if_match,
                reservation,
            } => {
                let id = reservation.id.clone();
                match self
                    .prepare_replace(
                        &source_id,
                        content,
                        Precondition::Source(if_match),
                        None,
                        &reservation.principal,
                    )
                    .await
                {
                    Ok((candidate, sources, diagnostics, committed)) => {
                        self.replace_operation(
                            &id,
                            ActivationRequest {
                                candidate,
                                sources: Some(sources),
                                diagnostics,
                                expected_group_revision: None,
                                deferred_provider: None,
                            },
                            None,
                            committed,
                        )
                        .await;
                    }
                    Err(error) => {
                        self.service.operations.reject(&id, error);
                    }
                }
            }
            Work::Create {
                path,
                content,
                reservation,
            } => {
                let id = reservation.id.clone();
                let prepared = self
                    .prepare_create(path, content, &reservation.principal)
                    .await;
                self.tree_operation(&id, prepared).await;
            }
            Work::Import { reservation } => {
                let id = reservation.id.clone();
                let prepared = self.prepare_import(&reservation.principal).await;
                self.tree_operation(&id, prepared).await;
            }
            Work::ActivateRevision {
                number,
                reservation,
            } => {
                let id = reservation.id.clone();
                let (head, blocked) = match &self.store {
                    SourceStore::Db(database) => (
                        database.cached_head().map(|(head, _)| head),
                        database.blocked(),
                    ),
                    SourceStore::File(_) => (None, false),
                };
                let current = head == Some(number);
                if current && !blocked {
                    self.service.operations.accept(&id);
                    self.service.operations.running(&id);
                    let generation = self.diagnostics.read().generation;
                    self.service.operations.succeed(
                        &id,
                        super::super::operations::OperationResult::Reload {
                            active_generation_id: Some(format!(
                                "{}:{generation}",
                                self.service.instance_id
                            )),
                            datapath_generation_id: None,
                        },
                    );
                } else {
                    let origin =
                        (!current).then_some(crate::native_api::store::db::Origin::Activate);
                    let prepared = self
                        .prepare_revision(number, &reservation.principal, origin)
                        .await;
                    self.tree_operation(&id, prepared).await;
                }
            }
            Work::Reload { reservation } => {
                let id = reservation.id.clone();
                self.service.operations.accept(&id);
                self.service.operations.running(&id);
                match self.load().await {
                    Ok((candidate, sources, diagnostics)) => {
                        self.reload_operation(
                            &id,
                            ActivationRequest {
                                candidate,
                                sources,
                                diagnostics,
                                expected_group_revision: None,
                                deferred_provider: None,
                            },
                        )
                        .await;
                    }
                    Err(error) => {
                        let (code, message, mut details) = error.into_safe();
                        if let Some(details) =
                            details.get_or_insert_with(|| json!({})).as_object_mut()
                        {
                            details.insert("committed".into(), json!(false));
                        }
                        // Every warning of the files rides along; when they overflow the
                        // operation's details, keep the rows that explain the failure.
                        if let Some(rows) = details
                            .as_mut()
                            .filter(|details| {
                                !crate::native_api::operations::error_details_fit(details)
                            })
                            .and_then(|details| details.get_mut("diagnostics"))
                            .and_then(Value::as_array_mut)
                        {
                            rows.retain(|row| row["level"] == "error");
                        }
                        self.failed(&id, code, message, details);
                    }
                }
            }
            Work::Sighup => match self.load().await {
                Ok((candidate, sources, diagnostics)) => {
                    honk_config::diagnostic::report_detailed_diagnostics(&diagnostics);
                    let completion = self
                        .activation
                        .activate(ActivationRequest {
                            candidate,
                            sources,
                            diagnostics,
                            expected_group_revision: None,
                            deferred_provider: None,
                        })
                        .await;
                    completion::log_sighup(completion);
                }
                Err(error) => {
                    let (code, message, details) = error.into_safe();
                    let details = details.map(|details| details.to_string());
                    tracing::warn!(
                        code,
                        message,
                        details = details.as_deref(),
                        "SIGHUP configuration admission rejected"
                    );
                }
            },
        }
    }

    async fn tree_operation(&mut self, id: &str, prepared: Result<Prepared, ApiError>) {
        match prepared {
            Ok((candidate, sources, diagnostics, committed)) => {
                self.replace_operation(
                    id,
                    ActivationRequest {
                        candidate,
                        sources: Some(sources),
                        diagnostics,
                        expected_group_revision: None,
                        deferred_provider: None,
                    },
                    None,
                    committed,
                )
                .await;
            }
            Err(error) => {
                self.service.operations.reject(id, error);
            }
        }
    }

    async fn load(
        &self,
    ) -> Result<(Config, Option<SourceUpdate>, Vec<DetailedDiagnostic>), ApiError> {
        let store = self.store.clone();
        let source_managed = self.source_managed;
        // Diagnostics name the accepted source IDs, as a write to the same file would.
        let accepted = self
            .service
            .sources
            .accepted
            .read()
            .as_ref()
            .map(|accepted| {
                let main = accepted
                    .update
                    .sources
                    .first()
                    .and_then(|main| accepted.ids.get(&main.path))
                    .cloned();
                (
                    accepted.ids.clone(),
                    main,
                    !accepted.update.dependencies.is_empty(),
                )
            });
        let profile = self.service.profile;
        let capture = if accepted.as_ref().is_some_and(|(_, _, captured)| *captured) {
            let active = self.active.read().await.clone();
            let deferred = self
                .subscriptions
                .deferred_subscriptions()
                .await
                .map_err(|_| unavailable())?;
            Some((active, self.data_dir.clone(), deferred))
        } else {
            None
        };
        tokio::task::spawn_blocking(move || {
            let (ids, main) = accepted
                .as_ref()
                .map_or((None, None), |(ids, main, _)| (Some(ids), main.as_deref()));
            let reject = |error, diagnostics: &[DetailedDiagnostic], sources: &[SourceSnapshot]| {
                config_error(error, diagnostics, sources, main, ids)
            };
            let mut diagnostics = Vec::new();
            if !source_managed {
                let mut config = crate::load_operator_config(
                    store.entry().to_str().ok_or_else(invalid)?,
                    &mut diagnostics,
                )
                .map_err(|error| reject(error, &diagnostics, &[]))?;
                config.ensure_builtin_nodes();
                return Ok((config, None, diagnostics));
            }
            let loaded = store
                .load(&HashMap::new(), &mut diagnostics)
                .map_err(|error| reject(error, &diagnostics, &[]))?;
            // Reload admission permits unavailable geo assets; failed fingerprint capture
            // must not tighten that contract or retain a stale dependency baseline.
            let dependencies = capture
                .and_then(|(active, data_dir, deferred)| {
                    offline::capture_for_coordinator(
                        profile,
                        loaded.clone(),
                        store.dependency_root(),
                        &active,
                        &data_dir,
                        SourceLimits::DEFAULT,
                        &mut Vec::new(),
                        &deferred,
                        None,
                    )
                    .ok()
                    .map(|captured| captured.dependencies)
                })
                .unwrap_or_default();
            let mut config = profile
                .admit_operator(
                    loaded.config,
                    loaded.sources[0].source.clone(),
                    &mut diagnostics,
                )
                .map_err(|error| reject(error, &diagnostics, &loaded.sources))?;
            config.ensure_builtin_nodes();
            Ok((
                config,
                Some(SourceUpdate {
                    sources: loaded.sources,
                    dependencies,
                    geo_sources: None,
                }),
                diagnostics,
            ))
        })
        .await
        .map_err(|_| unavailable())?
    }

    async fn prepare_group_patch(
        &self,
        patch: super::super::groups::GroupPatch,
        principal: &str,
    ) -> Result<Option<(String, Prepared)>, ApiError> {
        use super::super::groups;
        use honk_config::parser::source_edit::{GroupRename, edit_group_source};
        let if_match = patch.expected.clone()?;
        patch.validate_shape()?;
        let accepted = self
            .service
            .sources
            .accepted
            .read()
            .clone()
            .ok_or_else(unavailable)?;
        if !if_match.matches(&accepted.revision) {
            return Err(ApiError::new(
                StatusCode::PRECONDITION_FAILED,
                ErrorCode::StaleRevision,
                "Group configuration revision changed",
                None,
            ));
        }
        if accepted.revision != patch.revision {
            return Err(changed());
        }
        let index = accepted.group_source(&patch.name).ok_or_else(not_found)?;
        if let Some(reason) = self.service.source_refusal(&accepted, index) {
            return Err(super::super::groups::read_only().with_reason(reason));
        }
        let check = self.candidate_check().await?;
        let service = Arc::clone(&self.service);
        let principal = principal.to_owned();
        tokio::task::spawn_blocking(move || {
            let changes = patch.changes()?;
            let store = &check.store;
            let moved = || {
                if service
                    .sources
                    .revision()
                    .is_some_and(|r| if_match.matches(&r))
                {
                    changed()
                } else {
                    stale()
                }
            };
            let refused = |e| {
                if e == WriteError::Conflict {
                    moved()
                } else {
                    store_write_error(store, e)
                }
            };
            let original = &accepted.update.sources;
            let baseline = store
                .load(&HashMap::new(), &mut Vec::new())
                .map_err(|_| moved())?;
            if service.sources.revision().as_deref() != Some(&patch.revision)
                || !same_source_documents(original, &baseline.sources)
            {
                return Err(moved());
            }
            let final_name = changes.rename.as_deref().unwrap_or(&patch.name);
            let rename = if let Some(name) = &changes.rename {
                if check.secrets.contains(name) {
                    return Err(groups::rename_error());
                }
                Some(GroupRename::new(&patch.name, name).map_err(|_| groups::rename_error())?)
            } else {
                None
            };
            let mut documents = original.clone();
            let mut overlay = HashMap::new();
            let mut pins = Vec::new();
            let mut edited_bytes = 0;
            for (i, doc) in documents.iter_mut().enumerate() {
                let mut protected_setting = false;
                if let Some(rename) = &rename
                    && let Some(edit) = rename.edit(doc).map_err(|e| {
                        if e.is_size_limit() {
                            too_large()
                        } else {
                            groups::rename_error()
                        }
                    })?
                {
                    protected_setting = edit.native_settings_changed;
                    doc.content = Arc::from(edit.content);
                }
                if i == index && (!changes.fields.is_empty() || changes.members.is_some()) {
                    let filters = changes.members.as_ref().map(|m| m.filters.as_slice());
                    doc.content = Arc::from(
                        edit_group_source(doc, final_name, &changes.fields, filters).map_err(
                            |e| {
                                if e.is_size_limit() {
                                    too_large()
                                } else if filters.is_some() {
                                    groups::member_error()
                                } else {
                                    invalid()
                                }
                            },
                        )?,
                    );
                }
                if doc.content == original[i].content {
                    continue;
                }
                edited_bytes += doc.content.len();
                if edited_bytes > MAX_SOURCE_BYTES {
                    return Err(too_large());
                }
                if i != index
                    && let Some(reason) =
                        service.source_refusal_with_secrets(&accepted, i, &check.secrets)
                {
                    return Err(groups::protected_reference().with_reason(reason));
                }
                if protected_setting {
                    return Err(groups::protected_reference()
                        .with_reason(WriteRefusal::ListenerSettingsChanged));
                }
                if check.secrets.contains(&doc.content) {
                    return Err(if i != index {
                        groups::protected_reference()
                    } else {
                        denied().with_reason(WriteRefusal::ListenerSecretInContent)
                    });
                }
                let pin = store.pin(&doc.path).map_err(refused)?;
                if pin.sha256() != accepted.hashes[i] {
                    return Err(moved());
                }
                overlay.insert(doc.path.clone(), Arc::clone(&doc.content));
                pins.push((i, pin));
            }
            if pins.is_empty() && changes.members.is_none() {
                return Ok(None);
            }
            let mut diagnostics = Vec::new();
            let target = &documents[index];
            let source_id = &accepted.ids[&target.path];
            let loaded = store.load(&overlay, &mut diagnostics).map_err(|e| {
                config_error(
                    e,
                    &diagnostics,
                    original,
                    Some(source_id),
                    Some(&accepted.ids),
                )
            })?;
            if !same_source_documents(&documents, &loaded.sources) {
                return Err(moved());
            }
            if changes.rename.is_some()
                && (loaded
                    .config
                    .experimental
                    .native_api
                    .geodata_download_detour
                    != check.active.experimental.native_api.geodata_download_detour
                    || loaded
                        .config
                        .experimental
                        .clash_api
                        .external_ui_download_detour
                        != check
                            .active
                            .experimental
                            .clash_api
                            .external_ui_download_detour)
            {
                return Err(groups::protected_reference());
            }
            let validated = check.validate(
                loaded,
                &mut diagnostics,
                Some((&accepted, &target.path, &target.content)),
                Some(source_id),
                Some(&accepted.ids),
            )?;
            if changes.rename.is_some()
                && (validated.config.groups.iter().any(|g| g.name == patch.name)
                    || !validated.config.groups.iter().any(|g| g.name == final_name))
            {
                return Err(groups::rename_error());
            }
            if let Some(members) = &changes.members {
                members.check(&validated.config, final_name)?;
            }
            let recheck = || {
                #[cfg(test)]
                {
                    let hook = service.before_replace.lock().take();
                    if let Some(hook) = hook {
                        hook();
                    }
                }
                if service.sources.revision().as_deref() != Some(&patch.revision) {
                    return Err(WriteError::Conflict);
                }
                check.recheck(&overlay, &validated)
            };
            if pins.is_empty() {
                recheck().map_err(refused)?;
                return Ok(None);
            }
            let pins = pins
                .into_iter()
                .map(|(i, pin)| (pin, accepted.hashes[i].as_str(), &documents[i]))
                .collect();
            let committed = store
                .commit_group(pins, &validated.sources, &principal, recheck)
                .map_err(refused)?;
            Ok(Some((
                final_name.to_owned(),
                prepared(validated, diagnostics, committed),
            )))
        })
        .await
        .map_err(|_| unavailable())?
    }

    #[allow(clippy::too_many_arguments)]
    async fn prepare_replace(
        &self,
        source_id: &str,
        content: String,
        condition: Precondition,
        new_provider: Option<String>,
        principal: &str,
    ) -> Result<Prepared, ApiError> {
        if content.len() > MAX_SOURCE_BYTES {
            return Err(too_large());
        }
        let accepted = self
            .service
            .sources
            .accepted
            .read()
            .clone()
            .ok_or_else(not_found)?;
        let index = accepted
            .update
            .sources
            .iter()
            .position(|source| accepted.ids[&source.path] == source_id)
            .ok_or_else(not_found)?;
        if let Some(reason) = self.service.source_refusal(&accepted, index) {
            return Err(denied().with_reason(reason));
        }
        let target = accepted.update.sources[index].path.clone();
        let mut check = self.candidate_check().await?;
        let source_id = source_id.to_owned();
        let principal = principal.to_owned();
        #[cfg(test)]
        let before_replace = self.service.before_replace.lock().take();
        let service = Arc::clone(&self.service);
        tokio::task::spawn_blocking(move || {
            let store = check.store.clone();
            let moved = || condition.refused(&store, &target);
            let refused = |error| match error {
                WriteError::Conflict => moved(),
                error => store_write_error(&store, error),
            };
            let pin = store.pin(&target).map_err(refused)?;
            if !condition.holds(&pin.sha256()) {
                return Err(moved());
            }
            if let Some(revision) = condition.revision() {
                if service.sources.revision().as_deref() != Some(revision) {
                    return Err(moved());
                }
                let mut diagnostics = Vec::new();
                let baseline = store
                    .load(&HashMap::new(), &mut diagnostics)
                    .map_err(|_| moved())?;
                if !same_source_documents(&accepted.update.sources, &baseline.sources) {
                    return Err(moved());
                }
            }
            let mut overlay = HashMap::new();
            overlay.insert(target.clone(), Arc::<str>::from(content.as_str()));
            let mut diagnostics = Vec::new();
            let loaded = store.load(&overlay, &mut diagnostics).map_err(|error| {
                config_error(
                    error,
                    &diagnostics,
                    &accepted.update.sources,
                    Some(&source_id),
                    Some(&accepted.ids),
                )
            })?;
            if let Some(name) = &new_provider {
                let provider = loaded
                    .config
                    .subscriptions
                    .iter()
                    .find(|provider| provider.name == *name)
                    .ok_or_else(|| {
                        management::unsupported_value(
                            "The engine did not admit this provider name",
                            json!({"resource":"/providers","field":"name"}),
                        )
                    })?;
                if check.active.subscriptions.iter().any(|other| {
                    crate::subscription::same_subscription_fetch_identity(other, provider)
                }) {
                    return Err(management::unsupported_value(
                        "A provider with the same URL and user agent already exists",
                        json!({"resource":"/providers","fields":["url","user_agent"]}),
                    ));
                }
                check.deferred.push(provider.clone());
            }
            let validated = check.validate(
                loaded,
                &mut diagnostics,
                Some((&accepted, &target, &content)),
                Some(&source_id),
                Some(&accepted.ids),
            )?;
            let recheck = Box::new(|| {
                #[cfg(test)]
                if let Some(hook) = before_replace {
                    hook();
                }
                if condition
                    .revision()
                    .is_some_and(|revision| service.sources.revision().as_deref() != Some(revision))
                {
                    return Err(WriteError::Conflict);
                }
                check.recheck(&overlay, &validated)
            });
            let committed = pin
                .commit(&content, &validated.sources, &principal, recheck)
                .map_err(refused)?;
            Ok(prepared(validated, diagnostics, committed))
        })
        .await
        .map_err(|_| unavailable())?
    }

    async fn prepare_create(
        &self,
        label: String,
        content: String,
        principal: &str,
    ) -> Result<Prepared, ApiError> {
        if content.len() > MAX_SOURCE_BYTES {
            return Err(too_large());
        }
        let accepted = self
            .service
            .sources
            .accepted
            .read()
            .clone()
            .ok_or_else(unsupported)?;
        let check = self.candidate_check().await?;
        let principal = principal.to_owned();
        #[cfg(test)]
        let before_replace = self.service.before_replace.lock().take();
        tokio::task::spawn_blocking(move || {
            let store = &check.store;
            let accepted = &accepted;
            let target = store.resolve(&label)?;
            if accepted.ids.contains_key(&target)
                || (matches!(store, SourceStore::File(_)) && target.symlink_metadata().is_ok())
            {
                return Err(exists());
            }
            let main = accepted.ids[&accepted.update.sources[0].path].as_str();
            // The new source has no accepted ID until it loads; this one names it in diagnostics.
            let mut ids = accepted.ids.clone();
            ids.insert(target.clone(), uuid::Uuid::new_v4().to_string());
            let overlay = HashMap::from([(target.clone(), Arc::<str>::from(content.as_str()))]);
            let mut diagnostics = Vec::new();
            let loaded = store.load(&overlay, &mut diagnostics).map_err(|error| {
                config_error(
                    error,
                    &diagnostics,
                    &accepted.update.sources,
                    Some(main),
                    Some(&ids),
                )
            })?;
            let validated = check.validate(
                loaded,
                &mut diagnostics,
                Some((accepted, &target, &content)),
                Some(main),
                Some(&ids),
            )?;
            if !validated.sources.iter().any(|source| source.path == target) {
                return Err(not_included(main));
            }
            let recheck = Box::new(|| {
                #[cfg(test)]
                if let Some(hook) = before_replace {
                    hook();
                }
                check.recheck(&overlay, &validated)
            });
            let committed = store
                .create(&target, &content, &validated.sources, &principal, recheck)
                .map_err(|error| match error {
                    WriteError::Conflict => changed(),
                    // The parent became a symlink after resolution: still a path outside the root.
                    WriteError::UnsafePath => invalid().with_reason(WriteRefusal::UnsafePath),
                    WriteError::SecretSource => {
                        invalid().with_reason(WriteRefusal::ListenerSecretSource)
                    }
                    WriteError::SecretContent => {
                        invalid().with_reason(WriteRefusal::ListenerSecretInContent)
                    }
                    error => store_write_error(store, error),
                })?;
            Ok(prepared(validated, diagnostics, committed))
        })
        .await
        .map_err(|_| unavailable())?
    }
}

fn prepared(
    validated: offline::ValidatedConfig,
    diagnostics: Vec<DetailedDiagnostic>,
    committed: Committed,
) -> Prepared {
    let update = SourceUpdate {
        sources: validated.sources,
        dependencies: validated.dependencies,
        geo_sources: None,
    };
    (validated.config, update, diagnostics, committed)
}

type Prepared = (Config, SourceUpdate, Vec<DetailedDiagnostic>, Committed);

/// What a source replacement is conditional on.
enum Precondition {
    /// The client's `If-Match` over the stored content hash of the source.
    Source(IfMatch),
    /// The accepted content hash and revision a management mutation was built from.
    Internal { sha256: String, revision: String },
}

impl Precondition {
    /// Whether the pinned source still has the content this write expects.
    fn holds(&self, sha256: &str) -> bool {
        match self {
            Self::Source(if_match) => if_match.matches(sha256),
            Self::Internal { sha256: pinned, .. } => pinned == sha256,
        }
    }

    fn revision(&self) -> Option<&str> {
        match self {
            Self::Source(_) => None,
            Self::Internal { revision, .. } => Some(revision),
        }
    }

    /// The refusal once the state this write was validated against moved: the client's
    /// condition is evaluated again against the current state, and a change it still matches
    /// is a conflict rather than a failed precondition.
    fn refused(&self, store: &SourceStore, target: &Path) -> ApiError {
        let still = match self {
            Self::Source(if_match) => store
                .pin(target)
                .ok()
                .is_some_and(|pin| if_match.matches(&pin.sha256())),
            // No client condition: any concurrent change is a conflict.
            Self::Internal { .. } => true,
        };
        if still { changed() } else { stale() }
    }
}

fn store_write_error(store: &SourceStore, error: WriteError) -> ApiError {
    match store {
        SourceStore::Db(_) => db_write_error(error),
        SourceStore::File(_) => write_error(error),
    }
}

fn db_write_error(error: WriteError) -> ApiError {
    match error {
        WriteError::Unavailable => unavailable().with_details(json!({"stage":"store"})),
        error => write_error(error),
    }
}

fn refused_write(reason: WriteRefusal) -> ApiError {
    denied()
        .with_details(json!({"stage":"write"}))
        .with_reason(reason)
}

fn write_error(error: WriteError) -> ApiError {
    match error {
        WriteError::Conflict => stale(),
        WriteError::Exists => exists(),
        WriteError::TooLarge => too_large(),
        WriteError::UnsafePath => refused_write(WriteRefusal::UnsafePath),
        WriteError::SecretSource => refused_write(WriteRefusal::ListenerSecretSource),
        WriteError::SecretContent => refused_write(WriteRefusal::ListenerSecretInContent),
        WriteError::InvalidUtf8 => invalid(),
        WriteError::Unavailable => unavailable().with_details(json!({"stage":"write"})),
        WriteError::PartialReplacement => unavailable().with_details(json!({"stage":"partial_replace","written":true,"committed":false})).without_retry_after(),
        WriteError::ChangedButNotDurable => {
            unavailable().with_details(json!({"stage":"durability","written":true,"durability_confirmed":false,"committed":false})).without_retry_after()
        }
    }
}
