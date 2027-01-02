use super::validation::CandidateCheck;
use super::*;

#[test]
fn a_written_but_unconfirmed_replacement_is_not_retryable() {
    let response = write_error(WriteError::ChangedButNotDurable).into_response();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(response.headers().get("retry-after").is_none());
}

#[test]
fn store_refusals_keep_the_write_stage_and_name_the_reason() {
    for (error, reason) in [
        (WriteError::UnsafePath, "unsafe_path"),
        (WriteError::SecretSource, "listener_secret_source"),
        (WriteError::SecretContent, "listener_secret_in_content"),
    ] {
        let error = write_error(error);
        assert_eq!(error.status, StatusCode::FORBIDDEN);
        assert_eq!(
            error.into_details(),
            Some(json!({"stage":"write","reason":reason}))
        );
    }
}

#[test]
fn source_and_management_admission_share_disabled_and_unavailable_priority() {
    for config_write in [false, true] {
        let mut config = Config::default();
        config.experimental.native_api.config_write = config_write;
        config.experimental.native_api.secret = "listener-token".into();
        let owner = crate::native_api::observation::NativeObservation::new(&config);
        let service = &owner.configuration;
        let reason = if config_write {
            WriteRefusal::ConfigurationUnavailable
        } else {
            WriteRefusal::WritesDisabled
        };
        assert_eq!(service.write_refusal(), Some(reason));
        assert_eq!(
            service.manage_admission().err().unwrap().into_details(),
            Some(json!({"reason":reason.as_str()}))
        );
    }
}

fn source_tree() -> (tempfile::TempDir, PathBuf, LoadedConfig) {
    let directory = tempfile::tempdir().unwrap();
    let entry = directory.path().join("main.dae");
    std::fs::write(
        &entry,
        "include { 'auth.dae' }\nglobal { nfqueue_enable: false }\nrouting { fallback: direct }\n",
    )
    .unwrap();
    std::fs::write(directory.path().join("auth.dae"), "experimental { native_api { enabled: true\n config_write: true\n secret: 'listener-token' } }\n").unwrap();
    let loaded = Config::from_dae_file_with_sources(
        &entry,
        &HashMap::new(),
        SourceLimits::DEFAULT,
        &mut Vec::new(),
    )
    .unwrap();
    (directory, entry, loaded)
}

#[test]
fn source_and_management_admission_agree_when_the_receiver_is_closed() {
    let (_directory, _entry, loaded) = source_tree();
    let owner = crate::native_api::observation::NativeObservation::new(&loaded.config);
    let service = &owner.configuration;
    let update = SourceUpdate::new(loaded.sources, Vec::new(), None);
    service
        .sources
        .accept(service.sources.prepare_accept(&update), 0);
    let (sender, receiver) = mpsc::channel(1);
    *service.sender.lock() = Some(sender);
    drop(receiver);
    assert_eq!(
        service.write_refusal(),
        Some(WriteRefusal::ConfigurationUnavailable)
    );
    assert_eq!(
        service.manage_admission().err().unwrap().into_details(),
        Some(json!({"reason":"configuration_unavailable"}))
    );
}

#[test]
fn candidate_secret_refusals_precede_listener_settings_changes() {
    let (directory, entry, loaded) = source_tree();
    let owner = crate::native_api::observation::NativeObservation::new(&loaded.config);
    let update = SourceUpdate::new(loaded.sources.clone(), Vec::new(), None);
    owner
        .configuration
        .sources
        .accept(owner.configuration.sources.prepare_accept(&update), 0);
    let accepted = owner.configuration.sources.accepted.read().clone().unwrap();
    let check = CandidateCheck {
        profile: crate::native_api::AdmissionProfile::Daemon,
        store: SourceStore::File(entry.clone().into()),
        secrets: ListenerSecrets::from_config(&loaded.config),
        active: Arc::new(loaded.config),
        log_files: LogFiles::default(),
        startup_downgrades: Default::default(),
        data_dir: directory.path().to_path_buf(),
        deferred: vec![],
    };
    for (extra, drift, reason) in [
        (
            "experimental { native_api { record_logs: false\n secret: 'listener-token' } }\n",
            false,
            "listener_secret_source",
        ),
        (
            "# listener-token\nexperimental { native_api { record_logs: false } }\n",
            false,
            "listener_secret_in_content",
        ),
        (
            "experimental { native_api { record_logs: false } }\n",
            true,
            "credential_sources_changed",
        ),
        (
            "experimental { native_api { record_logs: false } }\n",
            false,
            "listener_settings_changed",
        ),
        (
            "assets { geodata { route: direct } }\nexperimental { native_api { record_logs: false } }\n",
            false,
            "listener_settings_changed",
        ),
    ] {
        let content = format!("{}{extra}", update.sources[0].content);
        let mut overlay = HashMap::from([(entry.clone(), Arc::<str>::from(content.as_str()))]);
        if drift {
            let auth = &update.sources[1];
            overlay.insert(
                auth.path.clone(),
                Arc::from(format!("{}# disk edit\n", auth.content)),
            );
        }
        let candidate = Config::from_dae_file_with_sources(
            &entry,
            &overlay,
            SourceLimits::DEFAULT,
            &mut Vec::new(),
        )
        .unwrap();
        // A block edit that got this far is refused for the same reasons as a whole-source write.
        let edited = HashMap::from([(entry.clone(), Arc::<str>::from(content.as_str()))]);
        for block_edits in [None, Some(&edited)] {
            let error = check
                .validate(
                    candidate.clone(),
                    &mut Vec::new(),
                    Some(validation::SourceWrite {
                        accepted: &accepted,
                        target: (&entry, &content),
                        include_in: false,
                        block_edits,
                    }),
                    None,
                    None,
                )
                .err()
                .unwrap();
            assert_eq!(error.status, StatusCode::FORBIDDEN);
            assert_eq!(error.into_details(), Some(json!({"reason":reason})));
        }
    }
}

#[test]
fn db_import_secret_copy_keeps_its_status_details_and_reason() {
    let (directory, entry, _) = source_tree();
    let state = directory.path().join("state");
    std::fs::create_dir(&state).unwrap();
    let main = std::fs::read_to_string(&entry).unwrap();
    std::fs::write(
        &entry,
        format!("{main}global {{ data_dir: '{}' }}\n", state.display()),
    )
    .unwrap();
    let mut startup =
        super::super::super::store::DatabaseStartup::open(&entry, &state, &mut Vec::new()).unwrap();
    startup.record().unwrap();
    std::fs::write(
        &entry,
        format!(
            "{}# listener-token\n",
            std::fs::read_to_string(&entry).unwrap()
        ),
    )
    .unwrap();
    let error = revisions::read_import(&startup.store, &mut Vec::new())
        .err()
        .unwrap();
    assert_eq!(error.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error.error.code.as_str(), "unsupported_value");
    assert_eq!(
        error.into_details(),
        Some(
            json!({"resource":"/x-honk/config/import", "check":"secret_copy", "reason":"listener_secret_in_content"})
        )
    );
    assert_eq!(startup.store.head().unwrap(), Some(1));
}

#[test]
fn block_edit_refusal_enforces_declarations_and_deterministic_precedence() {
    let directory = tempfile::tempdir().unwrap();
    let entry = directory.path().join("main.dae");
    let auth_path = directory.path().join("auth.dae");
    let short_path = directory.path().join("short.dae");
    let extra_path = directory.path().join("extra.dae");
    let auth_text = "experimental { native_api {\n enabled: true\n config_write: true\n secret: 'first-listener-token'\n secret: 'listener-token'\n} }\n";
    let short_text = "experimental { clash_api { secret: 'short' } }\n";
    let extra_text = "# extra\n";
    std::fs::write(
        &entry,
        "include { 'auth.dae' 'short.dae' 'extra.dae' }\nglobal { nfqueue_enable: false }\nrouting { fallback: direct }\n",
    )
    .unwrap();
    std::fs::write(&auth_path, auth_text).unwrap();
    std::fs::write(&short_path, short_text).unwrap();
    std::fs::write(&extra_path, extra_text).unwrap();
    let loaded = Config::from_dae_file_with_sources(
        &entry,
        &HashMap::new(),
        SourceLimits::DEFAULT,
        &mut Vec::new(),
    )
    .unwrap();
    let accepted = &loaded.sources;
    let check = CandidateCheck {
        profile: crate::native_api::AdmissionProfile::Daemon,
        store: SourceStore::File(entry.clone().into()),
        secrets: ListenerSecrets::new(accepted, "listener-token"),
        active: Arc::new(loaded.config),
        log_files: LogFiles::default(),
        startup_downgrades: Default::default(),
        data_dir: directory.path().to_path_buf(),
        deferred: vec![],
    };
    let with_doc = |path: &Path, content: &str, contains_secret: bool| {
        let mut docs = accepted.clone();
        let doc = docs.iter_mut().find(|s| s.path == path).unwrap();
        doc.content = Arc::from(content);
        doc.contains_api_secret = contains_secret;
        docs
    };
    for (label, path, content, contains_secret) in [
        (
            "api swap",
            &short_path,
            "experimental { native_api { secret: 'short' } }\n",
            true,
        ),
        (
            "secret value mutation",
            &auth_path,
            "experimental { native_api {\n enabled: true\n config_write: true\n secret: 'changed-listener-token'\n secret: 'listener-token'\n} }\n",
            true,
        ),
        (
            "declaration reorder",
            &auth_path,
            "experimental { native_api {\n enabled: true\n config_write: true\n secret: 'listener-token'\n secret: 'first-listener-token'\n} }\n",
            true,
        ),
        (
            "short secret mutation",
            &short_path,
            "experimental { clash_api { secret: 'other' } }\n",
            true,
        ),
        (
            "unparseable declaration",
            &auth_path,
            "experimental { native_api { secret: 'unfinished\n",
            true,
        ),
        (
            "contains_api_secret nested-block mismatch",
            &extra_path,
            "experimental { clash_api { nested {} } }\n",
            true,
        ),
    ] {
        let candidate = with_doc(path, content, contains_secret);
        let edited = HashMap::from([(path.clone(), Arc::<str>::from(content))]);
        assert_eq!(
            check.block_edit_refusal(accepted, &candidate, &edited),
            Some(WriteRefusal::ListenerSecretSource),
            "{label}"
        );
    }
    // Precedence is deterministic across randomized HashMap iteration orders:
    // ListenerSecretSource > ListenerSecretInContent > CredentialSourcesChanged.
    let missing = directory.path().join("missing.dae");
    for _ in 0..16 {
        let mut candidate = accepted.clone();
        candidate
            .iter_mut()
            .find(|s| s.path == extra_path)
            .unwrap()
            .content = Arc::from("# listener-token\n");
        candidate
            .iter_mut()
            .find(|s| s.path == short_path)
            .unwrap()
            .content = Arc::from("experimental { clash_api { secret: 'other' } }\n");
        candidate
            .iter_mut()
            .find(|s| s.path == auth_path)
            .unwrap()
            .content = Arc::from(format!("{auth_text}# disk drift\n"));
        let edited = HashMap::from([
            (extra_path.clone(), Arc::from("# listener-token\n")),
            (
                short_path.clone(),
                Arc::from("experimental { clash_api { secret: 'other' } }\n"),
            ),
            (missing.clone(), Arc::from("# missing\n")),
        ]);
        assert_eq!(
            check.block_edit_refusal(accepted, &candidate, &edited),
            Some(WriteRefusal::ListenerSecretSource)
        );

        let edited_without_decl = HashMap::from([
            (extra_path.clone(), Arc::from("# listener-token\n")),
            (missing.clone(), Arc::from("# missing\n")),
        ]);
        assert_eq!(
            check.block_edit_refusal(accepted, &candidate, &edited_without_decl),
            Some(WriteRefusal::ListenerSecretInContent)
        );

        let mut drifted = accepted.clone();
        drifted
            .iter_mut()
            .find(|s| s.path == extra_path)
            .unwrap()
            .content = Arc::from("# clean\n");
        drifted
            .iter_mut()
            .find(|s| s.path == auth_path)
            .unwrap()
            .content = Arc::from(format!("{auth_text}# disk drift\n"));
        let clean_edit = HashMap::from([(extra_path.clone(), Arc::from("# clean\n"))]);
        assert_eq!(
            check.block_edit_refusal(accepted, &drifted, &clean_edit),
            Some(WriteRefusal::CredentialSourcesChanged)
        );
        let missing_edit = HashMap::from([
            (extra_path.clone(), Arc::from("# clean\n")),
            (missing.clone(), Arc::from("# missing\n")),
        ]);
        assert_eq!(
            check.block_edit_refusal(accepted, accepted, &missing_edit),
            Some(WriteRefusal::CredentialSourcesChanged)
        );
    }
}
