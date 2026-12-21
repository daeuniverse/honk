use super::*;
use crate::native_api::config::CompatReport;
use honk_config::parser::{
    SourceAccess, load_indexed_dae_sources, source_edit::compat::CompatProfile,
};

#[tokio::test]
async fn full_valid_gate_and_winning_ids_match_accepted_sources() {
    let fixture = Fixture::new_custom(Access::Admin,false,|_, files| {
        files.get_mut("main.dae").unwrap().push_str("global { utls_imitate: firefox }\n");
        files.insert("editable.dae", "global { utls_imitate: 'SECRET-value-sentinel' }\ngroup { SECRET_name { check_url: 'https://name:SECRET-password@example.test/SECRET-path' } }\n".into());
    }).await;
    let before = fixture.get(CONFIG).await;
    let active = &before["x-honk"]["compatibility"];
    assert_eq!(active["total_count"], 2);
    let editable = source(&before, &fixture.originals["editable.dae"]);
    assert_eq!(
        active["by_source"],
        json!([{"source_id":editable["id"],"skipped_count":1,"partially_applied_count":1,"total_count":2}])
    );
    assert!(!active.to_string().contains("SECRET"));
    let request = |mode: &str, content: &str| {
        fixture.request(Method::POST, VALIDATE).json(&json!({"mode":mode,"sources":[{"id":"main","path":"main.dae","content":content},{"id":"orphan","path":"orphan.dae","content":"global { mptcp: true }"}]}))
    };
    for (mode, content, valid) in [
        ("full", fixture.originals["main.dae"].as_str(), true),
        ("syntax", "global { pprof_port: 0 }", true),
        ("full", "global { nfqueue_enable: INVALID }", false),
    ] {
        let value = ok(request(mode, content).send().await.unwrap()).await;
        assert_eq!(value["valid"], valid, "{value}");
        if mode == "full" && valid {
            assert_eq!(value.pointer("/x-honk/compatibility"), Some(active));
        } else {
            assert!(value.get("x-honk").is_none(), "{value}");
        }
    }
    fixture
        .reject_reloads
        .store(ReloadBehavior::Reject as u8, Ordering::SeqCst);
    let operation = accepted(
        fixture
            .replace(editable, "global { mptcp: true }\n")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        fixture.terminal(&operation).await["error"]["code"],
        "reload_rejected"
    );
    assert_eq!(
        fixture.get(CONFIG).await["x-honk"]["compatibility"],
        *active
    );
    fixture.shutdown().await;
}

#[test]
fn restart_flags_follow_the_real_effective_value_classifier() {
    use crate::native_api::AdmissionProfile;

    for profile in [
        AdmissionProfile::Daemon,
        #[cfg(all(feature = "embedded", packet_datapath))]
        AdmissionProfile::EmbeddedBareTun,
    ] {
        let embedded = profile.in_process();
        let entry = Path::new("/tree/main.dae");
        let check = |before: &str,
                     after: &str,
                     setting: &str,
                     override_path: Option<&Path>,
                     changed: Option<&str>,
                     reported: Option<Option<bool>>| {
            let load = |text: &str| {
                let (mut loaded, index) = load_indexed_dae_sources(
                    entry,
                    &HashMap::from([(entry.to_owned(), Arc::from(text))]),
                    SourceAccess::Memory,
                    SourceLimits::DEFAULT,
                    &mut vec![],
                )
                .unwrap();
                profile.configure_listener(&mut loaded.config);
                (loaded.config, index)
            };
            let (old, _) = load(before);
            let (new, index) = load(after);
            let files = crate::control::LogFiles {
                effective: crate::resolved_log_file_path(&old, override_path),
                cli_override: override_path.map(Path::to_path_buf),
            };
            let changes = crate::control::reload::restart_required_fields(
                &old,
                &new,
                &files,
                &Default::default(),
            );
            assert!(
                changes.iter().map(|field| field.path).eq(changed),
                "{profile:?}: {setting}: {changes:?}"
            );
            let report = CompatReport::new(&index.compatibility, profile.into()).project(&["main"]);
            let actual = report["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["setting"] == setting)
                .map(|row| &row["requires_restart_to_change"]);
            assert_eq!(
                actual,
                reported.map(|r| json!(r)).as_ref(),
                "{profile:?}: {setting}"
            );
        };

        for (field, old, new, retained) in [
            ("enabled", "false", "true", false),
            ("config_write", "false", "true", false),
            ("password_auth", "false", "true", false),
            ("ui", "''", "panel", false),
            ("listen", "127.0.0.1:1234", "127.0.0.1:1235", true),
            ("secret", "a", "b", true),
            ("allow_anonymous_loopback", "false", "true", true),
            ("allow_origins", "'http://a.test'", "'http://b.test'", true),
            ("allowed_hosts", "a.test", "b.test", true),
        ] {
            let credential = if matches!(field, "enabled" | "config_write") {
                "secret: fixture\n"
            } else {
                ""
            };
            let config =
                |v| format!("experimental {{ native_api {{\n{credential}{field}: {v}\n}} }}");
            let key = format!("experimental.native_api.{field}");
            check(
                &config(old),
                &config(new),
                &key,
                None,
                (!embedded || retained).then_some("experimental.native_api"),
                embedded.then_some(Some(retained)),
            );
        }
        for (key, old, new, embedded_only, restart_key) in [
            ("pprof_port", "0", "5", false, Some("global.pprof_port")),
            (
                "tproxy_port_protect",
                "true",
                "false",
                false,
                Some("global.tproxy_port_protect"),
            ),
            (
                "auto_config_kernel_parameter",
                "false",
                "true",
                false,
                Some("global.auto_config_kernel_parameter"),
            ),
            ("tproxy_port", "8", "9", true, Some("global.tproxy_port")),
            (
                "so_mark_from_dae",
                "17",
                "18",
                true,
                Some("global.so_mark_from_dae"),
            ),
            ("shutdown_wait_connections", "true", "false", true, None),
            ("mptcp", "true", "false", false, None),
        ] {
            let config = |v| format!("global {{ {key}: {v} }}");
            check(
                &config(old),
                &config(new),
                &format!("global.{key}"),
                None,
                restart_key,
                (!embedded_only || embedded).then_some(Some(restart_key.is_some())),
            );
        }
        for override_path in [None, Some(Path::new("/cli-log"))] {
            check(
                "global { log_file: '' }",
                "global { log_file: '/new-log' }",
                "global.log_file",
                override_path,
                override_path.is_none().then_some("global.log_file"),
                embedded.then_some(None),
            );
        }
        for (target, changed) in [("a.test, c.test", false), ("c.test, b.test", true)] {
            check(
                "global { tcp_check_url: a.test, b.test }",
                &format!("global {{ tcp_check_url: {target} }}"),
                "global.tcp_check_url",
                None,
                changed.then_some("global.tcp_check_url"),
                Some(None),
            );
        }
        for (target, changed) in [("a.test, 192.0.2.2", true), ("z.test, 192.0.2.1", false)] {
            check(
                "global { udp_check_dns: a.test, 192.0.2.1 }",
                &format!("global {{ udp_check_dns: {target} }}"),
                "global.udp_check_dns",
                None,
                changed.then_some("global.udp_check_dns"),
                Some(None),
            );
        }
        check(
            "dns { bind: 'udp://127.0.0.1:53' }",
            "dns { bind: 'tcp://127.0.0.1:53' }",
            "dns.bind",
            None,
            Some("dns.bind"),
            embedded.then_some(Some(true)),
        );
        check(
            "experimental { clash_api { secret: a } }",
            "experimental { clash_api { secret: b } }",
            "experimental.clash_api.secret",
            None,
            Some("experimental.clash_api.secret"),
            embedded.then_some(Some(true)),
        );
    }
}

#[test]
fn wire_counts_and_privacy_survive_truncation() {
    for n in [128, 129] {
        let groups=(0..n).map(|i|format!("private_name_{i} {{ check_url: 'https://private_user:private_pwd@private_host/private_path' }}\n")).collect::<String>();
        let entry = Path::new("/private_directory/private_file.dae");
        let (_, index) = load_indexed_dae_sources(
            entry,
            &HashMap::from([(entry.to_owned(), Arc::from(format!("group {{\n{groups}}}")))]),
            SourceAccess::Memory,
            SourceLimits::DEFAULT,
            &mut vec![],
        )
        .unwrap();
        let report =
            CompatReport::new(&index.compatibility, CompatProfile::Daemon).project(&["id-1"]);
        assert_eq!(report["items"].as_array().unwrap().len(), 128);
        assert_eq!(report["truncated"], n > 128);
        assert_eq!(report["total_count"], n);
        assert_eq!(report["by_source"][0]["total_count"], n);
        assert!(!report.to_string().contains("private_"));
    }
}
