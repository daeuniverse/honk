use super::*;
use honk_config::parser::{
    SourceAccess, load_indexed_dae_sources, parse_dae_sources,
    source_edit::{SourceEditError, visit_listener_secret_values},
};

pub(in crate::native_api::config) struct LiveValidation {
    active: Arc<Config>,
    accepted: Option<Accepted>,
    secrets: Option<ListenerSecrets>,
    log_files: LogFiles,
    startup_downgrades: StartupDowngrades,
    generation_id: String,
    deferred: Vec<honk_config::subscription::Subscription>,
}

pub(in crate::native_api::config) fn validate_sources_blocking(
    request: ValidationRequest,
    store: SourceStore,
    profile: crate::native_api::AdmissionProfile,
    data_dir: PathBuf,
    live: Option<LiveValidation>,
) -> Result<Value, ApiError> {
    let entry = store.entry();
    let mut documents = Vec::with_capacity(request.sources.len());
    let mut ids = HashMap::new();
    for (index, source) in request.sources.into_iter().enumerate() {
        let path = source.path.as_deref();
        let fallback_name = || format!("source-{}.dae", index + 1);
        let resolved = match &live {
            Some(live) => {
                if request.mode == "syntax" {
                    PathBuf::from(path.map(str::to_owned).unwrap_or_else(fallback_name))
                } else if index == 0 {
                    if let Some(path) = path
                        && store.resolve(path)? != entry
                    {
                        return Err(invalid());
                    }
                    entry.to_path_buf()
                } else if let Some(path) = path {
                    store.resolve(path)?
                } else if let Some(path) = source.id.as_ref().and_then(|id| {
                    live.accepted
                        .as_ref()?
                        .ids
                        .iter()
                        .find(|(_, v)| *v == id)
                        .map(|(p, _)| p.clone())
                }) {
                    path
                } else {
                    entry.parent().ok_or_else(invalid)?.join(fallback_name())
                }
            }
            None => match path {
                Some(path) => store.resolve(path)?,
                None if index == 0 => entry.to_path_buf(),
                None => entry.with_file_name(fallback_name()),
            },
        };
        let id = source.id.unwrap_or_else(|| format!("source-{}", index + 1));
        if ids.insert(resolved.clone(), id).is_some() {
            return Err(invalid());
        }
        documents.push((resolved, Arc::<str>::from(source.content)));
    }

    let mut diagnostics = Vec::new();
    let mut initial_sources = Vec::new();
    let mut compatibility = None;
    let default_active = Config::default();
    let result = if request.mode == "syntax" {
        parse_dae_sources(&documents, SourceLimits::DEFAULT, &mut diagnostics)
    } else {
        (|| {
            let overlay = documents.iter().cloned().collect();
            let (loaded, index) = if live.is_some() {
                store.load_indexed(&overlay, &mut diagnostics)?
            } else {
                load_indexed_dae_sources(
                    entry,
                    &overlay,
                    SourceAccess::Memory,
                    SourceLimits::DEFAULT,
                    &mut diagnostics,
                )?
            };
            initial_sources = loaded.sources.clone();
            check_unused_sources(&documents, &loaded.sources)?;
            let active = live.as_ref().map_or(&default_active, |l| l.active.as_ref());
            let deferred = live.as_ref().map_or(&[][..], |l| l.deferred.as_slice());
            let root = if live.is_some() {
                store.dependency_root()
            } else {
                entry.parent()
            };
            let validated = offline::validate_for_coordinator(
                profile,
                loaded,
                root,
                active,
                &data_dir,
                SourceLimits::DEFAULT,
                &mut diagnostics,
                deferred,
                None,
                &documents,
            )?;
            if let Some(live) = &live {
                // A save of this candidate would be refused; a dry run only warns.
                diagnostics.extend(restart_diagnostics(
                    active,
                    &validated.config,
                    &live.log_files,
                    &live.startup_downgrades,
                    &validated.sources[0].source,
                    Severity::Warning,
                ));
            }
            compatibility = Some(CompatReport::new(&index.compatibility, profile.into()));
            Ok(LoadedConfig {
                config: validated.config,
                sources: validated.sources,
            })
        })()
    };

    if let Err(error) = &result {
        if live.is_some() && is_limit(error) {
            return Err(too_large());
        }
        if !diagnostics
            .iter()
            .any(|diagnostic| diagnostic == error.diagnostic.as_ref())
        {
            diagnostics.push(error.diagnostic.as_ref().clone());
        }
    }

    let sources = result
        .as_ref()
        .map(|loaded| loaded.sources.as_slice())
        .unwrap_or(&initial_sources);
    // Includes can load files the request did not submit. A failed load keeps no snapshots,
    // so a live tree then names them through its diagnostics.
    let loaded: Vec<PathBuf> = if sources.is_empty() && live.is_some() {
        diagnostics
            .iter()
            .filter_map(|d| diagnostic_path(&d.source))
            .collect()
    } else {
        sources.iter().map(|source| source.path.clone()).collect()
    };
    let accepted = live.as_ref().and_then(|l| l.accepted.as_ref());
    let ids = compat::source_ids(&loaded, ids, accepted);
    let main_id = if live.is_some() {
        ids.get(&documents[0].0).map(String::as_str)
    } else {
        Some("source-1")
    };
    let projected: Vec<_> = diagnostics
        .iter()
        .map(|diagnostic| project_diagnostic(diagnostic, sources, &ids, main_id))
        .collect();
    let valid = result.is_ok()
        && !diagnostics
            .iter()
            .any(|row| row.severity == Severity::Error);
    let mut response = json!({
        "valid": valid,
        "diagnostics": projected,
        "generation_id": live.as_ref().map(|l| l.generation_id.as_str()),
        "validated_at": timestamp(SystemTime::now()),
    });
    compat::validation(
        &mut response,
        &request.mode,
        valid,
        compatibility.as_ref(),
        sources,
        &ids,
    );
    if request.include_diff {
        response["diff"] = match (live, result) {
            (
                Some(LiveValidation {
                    active,
                    accepted,
                    secrets: Some(secrets),
                    startup_downgrades,
                    generation_id,
                    ..
                }),
                Ok(mut loaded),
            ) if valid => {
                startup_downgrades.apply(&mut loaded.config);
                super::super::diff::compare(
                    &active,
                    &loaded.config,
                    &secrets,
                    &loaded.sources,
                    &generation_id,
                    accepted.as_ref().map(|a| a.revision.as_str()),
                )
            }
            _ => Value::Null,
        };
    }
    Ok(response)
}

impl Worker {
    pub(super) async fn validate(&self, request: ValidationRequest) -> Result<Value, ApiError> {
        let current = self.active.load();
        let active = Arc::clone(&current.config);
        let generation_id = format!("{}:{}", self.service.instance_id, current.generation);
        let accepted = self.service.sources.accepted.read().clone();
        let secrets = request.include_diff.then(|| {
            self.service
                .secrets(accepted.as_ref())
                .as_ref()
                .clone()
                .with_config(&active)
        });
        let deferred = if request.mode == "syntax" {
            Vec::new()
        } else {
            self.subscriptions
                .deferred_subscriptions()
                .await
                .map_err(|_| unavailable())?
        };
        let store = self.store.clone();
        let profile = self.service.profile;
        let data_dir = self.data_dir.clone();
        let live = LiveValidation {
            active,
            accepted,
            secrets,
            log_files: self.log_files.clone(),
            startup_downgrades: self.startup_downgrades.clone(),
            generation_id,
            deferred,
        };
        tokio::task::spawn_blocking(move || {
            validate_sources_blocking(request, store, profile, data_dir, Some(live))
        })
        .await
        .map_err(|_| unavailable())?
    }

    pub(super) async fn candidate_check(&self) -> Result<CandidateCheck, ApiError> {
        let active = self.active.load().config.clone();
        Ok(CandidateCheck {
            profile: self.service.profile,
            store: self.store.clone(),
            secrets: self.service.secrets_with(&active),
            active,
            log_files: self.log_files.clone(),
            startup_downgrades: self.startup_downgrades.clone(),
            data_dir: self.data_dir.clone(),
            deferred: self
                .subscriptions
                .deferred_subscriptions()
                .await
                .map_err(|_| unavailable())?,
        })
    }
}

/// What a candidate validates against, captured before blocking work.
pub(super) struct CandidateCheck {
    pub(super) profile: crate::native_api::AdmissionProfile,
    pub(super) store: SourceStore,
    /// The set the source listing's `writable` uses, so a write it offers is not refused here.
    pub(super) secrets: ListenerSecrets,
    pub(super) active: Arc<Config>,
    pub(super) log_files: LogFiles,
    pub(super) startup_downgrades: StartupDowngrades,
    pub(super) data_dir: PathBuf,
    pub(super) deferred: Vec<honk_config::subscription::Subscription>,
}

pub(super) struct SourceWrite<'a> {
    pub(super) accepted: &'a Accepted,
    pub(super) target: (&'a Path, &'a str),
    /// Include creation also requires the candidate entry to remain writable.
    pub(super) include_in: bool,
    /// The sources a block edit of honk itself rewrites; `None` when a caller supplied `target`.
    pub(super) block_edits: Option<&'a HashMap<PathBuf, Arc<str>>>,
}

/// Each listener secret `source` declares, as its API and value in order.
fn declared_secrets(source: &SourceSnapshot) -> Result<Vec<(String, String)>, SourceEditError> {
    let mut declared = Vec::new();
    if source.contains_api_secret {
        visit_listener_secret_values(source, |api, value| {
            declared.push((api.to_owned(), value.to_owned()));
        })?;
    }
    Ok(declared)
}

/// Whether credential-declaring sources changed in membership, order, or (outside `edited`) bytes.
fn credential_sources_changed(
    accepted: &[SourceSnapshot],
    candidate: &[SourceSnapshot],
    edited: Option<&HashMap<PathBuf, Arc<str>>>,
) -> bool {
    fn credentials<'a>(
        sources: &'a [SourceSnapshot],
        edited: Option<&'a HashMap<PathBuf, Arc<str>>>,
    ) -> impl Iterator<Item = (&'a Path, Option<&'a str>)> {
        sources
            .iter()
            .filter(|source| source.contains_api_secret)
            .map(move |source| {
                let kept = edited.is_none_or(|edited| !edited.contains_key(&source.path));
                (
                    source.path.as_path(),
                    kept.then_some(source.content.as_ref()),
                )
            })
    }
    credentials(accepted, edited).ne(credentials(candidate, edited))
}

impl CandidateCheck {
    /// Why a block edit of the `edited` sources is refused: it may neither change a listener
    /// secret declaration nor add an occurrence of a secret value.
    pub(super) fn block_edit_refusal(
        &self,
        accepted: &[SourceSnapshot],
        candidate: &[SourceSnapshot],
        edited: &HashMap<PathBuf, Arc<str>>,
    ) -> Option<WriteRefusal> {
        let pairs = || {
            accepted
                .iter()
                .filter(|before| edited.contains_key(&before.path))
                .filter_map(|before| {
                    candidate
                        .iter()
                        .find(|after| after.path == before.path)
                        .map(|after| (before, after))
                })
        };
        if pairs().any(|(before, after)| {
            before.contains_api_secret != after.contains_api_secret
                || !matches!(
                    (declared_secrets(before), declared_secrets(after)),
                    (Ok(before), Ok(after)) if before == after
                )
        }) {
            return Some(WriteRefusal::ListenerSecretSource);
        }
        if pairs().any(|(before, after)| self.secrets.more_in(&before.content, &after.content)) {
            return Some(WriteRefusal::ListenerSecretInContent);
        }
        let missing_edit = edited.keys().any(|path| {
            !accepted.iter().any(|source| source.path == *path)
                || !candidate.iter().any(|source| source.path == *path)
        });
        (missing_edit || credential_sources_changed(accepted, candidate, Some(edited)))
            .then_some(WriteRefusal::CredentialSourcesChanged)
    }

    /// Validate once over the whole candidate, including every source this write owns.
    pub(super) fn validate(
        &self,
        loaded: LoadedConfig,
        diagnostics: &mut Vec<DetailedDiagnostic>,
        write: Option<SourceWrite<'_>>,
        fallback: Option<&str>,
        ids: Option<&HashMap<PathBuf, String>>,
    ) -> Result<offline::ValidatedConfig, ApiError> {
        let active = &self.active;
        let parsed_sources = loaded.sources.clone();
        let validated = offline::validate_for_coordinator(
            self.profile,
            loaded,
            self.store.dependency_root(),
            active,
            &self.data_dir,
            SourceLimits::DEFAULT,
            diagnostics,
            &self.deferred,
            None,
            &[],
        )
        .map_err(|error| config_error(error, diagnostics, &parsed_sources, fallback, ids))?;
        if diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity == Severity::Error)
        {
            return Err(diagnostics_error(
                diagnostics,
                &validated.sources,
                fallback,
                ids,
            ));
        }
        let mut written = &validated.sources[0];
        let include_creation = write.as_ref().is_some_and(|write| write.include_in);
        let refusal = if let Some(SourceWrite {
            accepted,
            target: (target, content),
            include_in,
            block_edits,
        }) = write
        {
            // The target's own declaration implies a changed credential set, so it goes first.
            let refusal = if let Some(edited) = block_edits {
                self.block_edit_refusal(&accepted.update.sources, &validated.sources, edited)
            } else if validated.sources.iter().any(|source| {
                (source.path == target || (include_in && source.parent.is_none()))
                    && source.contains_api_secret
            }) {
                Some(WriteRefusal::ListenerSecretSource)
            } else if self.secrets.contains(content)
                || (include_in && self.secrets.contains(&validated.sources[0].content))
            {
                Some(WriteRefusal::ListenerSecretInContent)
            } else if credential_sources_changed(&accepted.update.sources, &validated.sources, None)
            {
                Some(WriteRefusal::CredentialSourcesChanged)
            } else {
                None
            };
            if let Some(source) = validated
                .sources
                .iter()
                .find(|source| source.path == target)
            {
                written = source;
            }
            refusal
        } else {
            None
        };
        let refusal = refusal.or_else(|| {
            (!validated
                .config
                .experimental
                .native_api
                .same_startup_settings(&active.experimental.native_api)
                || validated.config.experimental.clash_api.secret
                    != active.experimental.clash_api.secret
                || ((include_creation || matches!(self.store, SourceStore::Db(_)))
                    && validated.config.global.data_dir != active.global.data_dir))
                .then_some(WriteRefusal::ListenerSettingsChanged)
        });
        if let Some(reason) = refusal {
            return Err(denied().with_reason(reason));
        }
        // The reload would reject these, and a rejected reload leaves the written file
        // ahead of the accepted hash; refuse before writing.
        let restart = restart_diagnostics(
            active,
            &validated.config,
            &self.log_files,
            &self.startup_downgrades,
            &written.source,
            Severity::Error,
        );
        if !restart.is_empty() {
            diagnostics.extend(restart);
            return Err(diagnostics_error(
                diagnostics,
                &validated.sources,
                fallback,
                ids,
            ));
        }
        Ok(validated)
    }

    pub(super) fn recheck(
        &self,
        overlay: &HashMap<PathBuf, Arc<str>>,
        validated: &offline::ValidatedConfig,
    ) -> Result<(), WriteError> {
        unchanged(
            &self.store,
            overlay,
            validated,
            &self.active,
            &self.data_dir,
            &self.deferred,
        )
    }
}

/// Fails with `Conflict` unless `store` still yields `validated`: the same documents, loading
/// without errors, over the same dependencies.
pub(super) fn unchanged(
    store: &SourceStore,
    overlay: &HashMap<PathBuf, Arc<str>>,
    validated: &offline::ValidatedConfig,
    active: &Config,
    data_dir: &Path,
    deferred: &[honk_config::subscription::Subscription],
) -> Result<(), WriteError> {
    let mut notices = Vec::new();
    let loaded = store
        .load(overlay, &mut notices)
        .map_err(|_| WriteError::Conflict)?;
    if notices
        .iter()
        .any(|notice| notice.severity == Severity::Error)
        || !same_source_documents(&validated.sources, &loaded.sources)
    {
        return Err(WriteError::Conflict);
    }
    let dependencies = validated
        .recapture_dependencies(active, data_dir, SourceLimits::DEFAULT, deferred)
        .map_err(|_| WriteError::Conflict)?;
    if validated.dependencies != dependencies {
        return Err(WriteError::Conflict);
    }
    Ok(())
}

/// Restart-only settings the candidate changes, as diagnostics on `source`. The reload
/// transaction rejects such a candidate, so a write must not start with one.
pub(super) fn restart_diagnostics(
    active: &Config,
    candidate: &Config,
    log_files: &LogFiles,
    startup_downgrades: &StartupDowngrades,
    source: &honk_config::diagnostic::SourceRef,
    severity: Severity,
) -> Vec<DetailedDiagnostic> {
    use honk_config::diagnostic::{SafeValue, SettingPath, SettingSegment};

    crate::control::reload::restart_required_fields(
        active,
        candidate,
        log_files,
        startup_downgrades,
    )
    .into_iter()
    .map(|field| {
        let mut diagnostic = DetailedDiagnostic::warning(
            "restart-required",
            source.clone(),
            SettingPath(field.path.split('.').map(SettingSegment::Field).collect()),
            SafeValue::Empty,
            field.message,
        );
        diagnostic.severity = severity;
        diagnostic
    })
    .collect()
}

/// A created path that no include pattern of the candidate loads.
pub(super) fn not_included(main: &str) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY,ErrorCode::UnsupportedValue,"Configuration validation failed",None)
        .with_details(json!({"diagnostics":[{"level":"error","source_id":main,"line":null,"column":null,"span":null,
            "code":"source-not-included","message":"No include pattern loads this path."}]}))
}
