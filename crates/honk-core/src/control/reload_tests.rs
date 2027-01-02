use super::reload::*;
use super::reload::{
    SelectorWarmResources, run_udp_warm_dispatches, selector_warm_candidates, udp_warm_candidates,
    warm_selector_candidate,
};
use super::tests::support::{
    canonical_socks5, changed_routing_config, control_plane, score_reload_config,
    test_dns_forwarder,
};
use super::udp_endpoint::UdpEndpoint;
use super::*;
use honk_outbound::alive::HealthSignal::{
    ForceDown, ProbeFailure, ProbeSuccess, TrafficFailure, TrafficSuccess,
};

use crate::ebpf::mock::MockEbpfBackend;
use crate::ebpf::{DatapathFlagsWriteOrigin, RoutingPushPhase};
use crate::stats::StatsManager;

#[derive(Clone)]
struct RuntimeAdmissionCapture(Arc<parking_lot::Mutex<Vec<u8>>>);

impl std::io::Write for RuntimeAdmissionCapture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

async fn capture_runtime_admission(future: impl Future) -> String {
    let captured = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer({
            let captured = Arc::clone(&captured);
            move || RuntimeAdmissionCapture(Arc::clone(&captured))
        })
        .finish();
    let _subscriber = tracing::subscriber::set_default(subscriber);
    future.await;
    String::from_utf8(captured.lock().clone()).unwrap()
}

fn restart_required_changes(current: &Config, candidate: &Config) -> Vec<&'static str> {
    let current_log_file = crate::resolved_log_file_path(current, None);
    let candidate_log_file = crate::resolved_log_file_path(candidate, None);
    super::reload::restart_required_changes(
        current,
        candidate,
        current_log_file.as_deref(),
        candidate_log_file.as_deref(),
        current.global.effective_udp_check_dns(),
    )
    .into_iter()
    .map(|field| field.path)
    .collect()
}

#[test]
fn subscription_store_toggle_requires_restart() {
    let current = Config::default();
    let mut replacement = current.clone();
    replacement.global.store_subscribe = !current.global.store_subscribe;

    assert_eq!(
        restart_required_changes(&current, &replacement),
        vec!["global.store_subscribe"]
    );
}

#[test]
fn udp_nfqueue_toggle_requires_restart() {
    let current = Config::default();
    let mut replacement = current.clone();
    replacement.global.nfqueue_enable = !current.global.nfqueue_enable;

    assert_eq!(
        restart_required_changes(&current, &replacement),
        vec!["global.nfqueue_enable"]
    );
}

/// Lazy binding only reconciles one fixed list of entries: changing either
/// list is never applied by a reload.
#[test]
fn lan_and_wan_interface_changes_stay_restart_required() {
    let current = Config::default();
    let mut lan = current.clone();
    lan.global.lan_interface = vec!["eth1".to_string()];
    assert_eq!(
        restart_required_changes(&current, &lan),
        vec!["global.lan_interface"]
    );
    let mut wan = current.clone();
    wan.global.wan_interface = vec!["auto".to_string(), "eth2".to_string()];
    assert_eq!(
        restart_required_changes(&current, &wan),
        vec!["global.wan_interface"]
    );
    assert!(restart_required_changes(&lan, &lan.clone()).is_empty());
}

#[test]
fn datapath_restart_identity_uses_effective_setup_not_policy() {
    use honk_config::datapath::{DatapathConfig, XskMode};

    let mut current = Config::default();
    current.global.nfqueue_enable = false;
    let mut candidate = current.clone();
    candidate.datapath = Some(DatapathConfig::Tc(Default::default()));
    assert!(restart_required_changes(&current, &candidate).is_empty());
    assert!(restart_required_changes(&candidate, &current).is_empty());

    let xdp = honk_config::parser::parse_dae_config("datapath { xdp { lan: eth0 }\n }").unwrap();
    assert_eq!(restart_required_changes(&current, &xdp), ["datapath"]);
    assert_eq!(restart_required_changes(&xdp, &current), ["datapath"]);
    candidate = xdp.clone();
    candidate.datapath.as_mut().unwrap().xdp_mut().unwrap().xsk = Some(XskMode::ZeroCopy);
    assert!(restart_required_changes(&xdp, &candidate).is_empty());
    assert!(restart_required_changes(&candidate, &xdp).is_empty());

    candidate.datapath.as_mut().unwrap().xdp_mut().unwrap().xsk = Some(XskMode::Copy);
    assert_eq!(restart_required_changes(&xdp, &candidate), ["datapath"]);
}

fn tun_endpoint_config() -> Config {
    honk_config::parser::parse_dae_config(
        "global { nfqueue_enable: false }\ndatapath {\n tun {\n name: honk0\n address4: 198.18.0.1/32\n address6: fd00:686f:6e6b:100::1/128\n table: 202\n rule_priority: 10000\n capture {\n 0.0.0.0/0\n ::/0\n }\n }\n }",
    ).unwrap()
}

#[test]
fn tun_restart_identity_covers_every_owned_device_value() {
    let current = tun_endpoint_config();
    let tun = current.datapath.as_ref().unwrap().tun().unwrap();
    assert_eq!(tun.mtu, 1500);
    assert_eq!(tun.queues, 1);
    let mut explicit = serde_json::to_value(&current).unwrap();
    explicit["datapath"]["tun"]["mtu"] = serde_json::json!(1500);
    explicit["datapath"]["tun"]["queues"] = serde_json::json!(1);
    explicit["datapath"]["tun"]["host_facts"] = serde_json::json!(false);
    let explicit: Config = serde_json::from_value(explicit).unwrap();
    assert!(restart_required_changes(&current, &explicit).is_empty());
    let mut policy = current.clone();
    policy.routing.default_outbound = "block".into();
    assert!(restart_required_changes(&current, &policy).is_empty());
    for field in [
        "queues",
        "name",
        "mtu",
        "address4",
        "address6",
        "table",
        "rule_priority",
        "capture",
        "host_facts",
    ] {
        let mut candidate = current.clone();
        let tun = candidate.datapath.as_mut().unwrap().tun_mut().unwrap();
        match field {
            "name" => tun.name = "honk1".into(),
            "mtu" => tun.mtu = 1280,
            "queues" => tun.queues = 3,
            "address4" => tun.address4 = Some("198.18.0.2".parse().unwrap()),
            "address6" => tun.address6 = Some("fd00:686f:6e6b:100::2".parse().unwrap()),
            "table" => tun.table = 203,
            "rule_priority" => tun.rule_priority = 10010,
            "capture" => tun.capture = vec!["0.0.0.0/1".parse().unwrap(), "::/1".parse().unwrap()],
            "host_facts" => tun.host_facts = true,
            _ => unreachable!(),
        }
        assert_eq!(
            restart_required_changes(&current, &candidate),
            ["datapath"],
            "{field}"
        );
        assert_eq!(
            restart_required_changes(&candidate, &current),
            ["datapath"],
            "{field}"
        );
    }
    for backend in [
        honk_config::datapath::DatapathConfig::Tc(Default::default()),
        honk_config::datapath::DatapathConfig::Xdp(Default::default()),
    ] {
        let mut candidate = current.clone();
        candidate.datapath = Some(backend);
        assert_eq!(restart_required_changes(&current, &candidate), ["datapath"]);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn tun_reload_rejects_unavailable_packet_facts_before_publication() {
    use honk_config::routing::{RoutingCondition, RoutingOutbound, RoutingRule};

    let cp = test_cp().await;
    let mut accepted = (*cp.published.load().config.clone()).clone();
    accepted.datapath = tun_endpoint_config().datapath;
    accepted.global.nfqueue_enable = false;
    cp.published
        .update_for_test(|g| g.config = Arc::new(accepted));
    let before = cp.published.load().config.clone();
    let generation = cp.published.load().generation;
    let plan = cp.active_routing_plan.read().plan.clone();
    for fact in [
        "default_mark",
        "rule_mark",
        "pname",
        "not_pname",
        "mac",
        "not_mac",
    ] {
        let mut candidate = (*before).clone();
        let mut rule = RoutingRule {
            name: "unsupported-tun-fact".into(),
            condition: RoutingCondition::default(),
            outbound: RoutingOutbound::Simple("direct".into()),
            priority: 0,
            must: false,
            mark: None,
        };
        match fact {
            "default_mark" => candidate.routing.default_mark = Some(1),
            "rule_mark" => rule.mark = Some(1),
            "pname" => rule.condition.process_name = vec!["curl".into()],
            "not_pname" => rule.condition.not.process_name = vec!["curl".into()],
            "mac" => rule.condition.mac = vec!["02:00:00:00:00:01".into()],
            "not_mac" => rule.condition.not.mac = vec!["02:00:00:00:00:01".into()],
            _ => unreachable!(),
        }
        candidate.routing.rules.push(rule);
        assert_eq!(
            cp.apply_runtime_config(candidate, Default::default(), &DrainTracker::new())
                .await,
            ReloadOutcome::Rejected,
            "{fact}"
        );
        assert!(Arc::ptr_eq(&before, &cp.published.load().config));
        assert!(Arc::ptr_eq(&plan, &cp.active_routing_plan.read().plan));
        assert_eq!(cp.published.load().generation, generation);
    }
}

#[cfg(target_os = "linux")]
fn polling_config() -> Config {
    honk_config::parser::parse_dae_config(
        r#"
        global {
            dial_mode: ip
            nfqueue_enable: false
        }
        datapath { xdp {
            xsk: copy
            lan: dut0
            busy_poll {
                pps_enter: 100
                pps_exit: 10
                observation_window_us: 1000000
                enter_windows: 2
                exit_windows: 2
                max_busy_us: 100
                empty_rounds: 3
                budget_window_us: 10000
                budget_us: 1000
            }
        } }
        routing { fallback: direct }
    "#,
    )
    .unwrap()
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn polling_reload_changes_consumer_but_never_grants_new_quota() {
    use honk_config::datapath::PollMode;
    let original = polling_config();
    let publisher = ProcessPollBudget::test_publisher(true);
    let handle = publisher.participant_handle();
    let mut plane = control_plane(original.clone())
        .with_process_polling(PollBudgetBinding::Publisher(publisher))
        .unwrap();
    let (publication, _) = plane.polling_runtime().unwrap();
    let allowance = |state: super::poll_budget::PollBudgetSnapshot| {
        (
            state.net_ns,
            state.capacity_ns,
            state.next_refill_ns,
            state.active_id,
            state.charged_ns,
        )
    };
    let initial = allowance(handle.snapshot());
    let revision = publication.revision();
    let mut changed = original.clone();
    changed
        .datapath
        .as_mut()
        .unwrap()
        .xdp_mut()
        .unwrap()
        .busy_poll
        .as_mut()
        .unwrap()
        .max_busy_us -= 1;
    assert!(restart_required_changes(&original, &changed).is_empty());
    assert!(
        plane
            .reload_runtime_config(changed.clone(), Default::default())
            .await
    );
    assert!(publication.revision() > revision);
    assert_eq!(allowance(handle.snapshot()), initial);
    changed
        .datapath
        .as_mut()
        .unwrap()
        .xdp_mut()
        .unwrap()
        .poll_mode = Some(PollMode::Event);
    assert!(
        plane
            .reload_runtime_config(changed.clone(), Default::default())
            .await
    );
    assert_eq!(publication.snapshot().mode, PollMode::Event);
    assert_eq!(
        allowance(handle.snapshot()),
        initial,
        "Event cannot reset or refill the process schedule"
    );
    let mut consumer = crate::xdp::polling::AdaptivePoll::new(publication, Some(handle.clone()));
    assert!(consumer.begin(true, None).is_none());
    assert_eq!(consumer.reason, "explicit_event");
    changed
        .datapath
        .as_mut()
        .unwrap()
        .xdp_mut()
        .unwrap()
        .poll_mode = Some(PollMode::Adaptive);
    assert!(
        plane
            .reload_runtime_config(changed, Default::default())
            .await
    );
    assert_eq!(
        allowance(handle.snapshot()),
        initial,
        "adaptive reload cannot mint its own initial B"
    );
    plane.shutdown_runtime(None, None).await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn participant_prepare_rejects_known_mismatch_but_lost_commit_race_stays_event() {
    use super::poll_budget::QuotaPolicy;
    let original = polling_config();
    let publisher = ProcessPollBudget::test_publisher(true);
    let handle = publisher.participant_handle();
    let root = Arc::new(PollBudgetBinding::Publisher(publisher));
    let initial_policy = QuotaPolicy::from_config(
        original
            .datapath
            .as_ref()
            .unwrap()
            .xdp()
            .unwrap()
            .busy_poll
            .as_ref()
            .unwrap(),
    )
    .unwrap();
    root.publish_policy(Some(initial_policy)).unwrap();
    let mut plane = control_plane(original.clone())
        .with_process_polling(PollBudgetBinding::Participant(handle.clone()))
        .unwrap();
    let before = handle.snapshot();
    let mut incompatible = original.clone();
    incompatible
        .datapath
        .as_mut()
        .unwrap()
        .xdp_mut()
        .unwrap()
        .busy_poll
        .as_mut()
        .unwrap()
        .budget_us += 1;
    assert!(
        !plane
            .reload_runtime_config(incompatible.clone(), Default::default())
            .await
    );
    assert_eq!(handle.snapshot(), before);
    assert_eq!(
        plane.polling_runtime().unwrap().0.snapshot().busy,
        original.datapath.as_ref().unwrap().xdp().unwrap().busy_poll
    );

    let policy = QuotaPolicy::from_config(
        incompatible
            .datapath
            .as_ref()
            .unwrap()
            .xdp()
            .unwrap()
            .busy_poll
            .as_ref()
            .unwrap(),
    )
    .unwrap();
    let expected = Arc::new(parking_lot::Mutex::new(None));
    let committed = Arc::clone(&expected);
    let publishing = Arc::clone(&root);
    let observed = handle.clone();
    let hook = plane.set_pre_dns_publication_hook(move |_| {
        publishing.publish_policy(Some(policy)).unwrap();
        *committed.lock() = Some(observed.snapshot());
    });
    let mut candidate = original.clone();
    candidate
        .datapath
        .as_mut()
        .unwrap()
        .xdp_mut()
        .unwrap()
        .busy_poll
        .as_mut()
        .unwrap()
        .observation_window_us += 1;
    assert!(
        plane
            .reload_runtime_config(candidate, Default::default())
            .await
    );
    drop(hook);
    assert_eq!(
        handle.snapshot(),
        expected.lock().unwrap(),
        "the participant commit must not mutate the publisher ledger"
    );
    let (publication, participant) = plane.polling_runtime().unwrap();
    assert_eq!(
        publication.snapshot().publication_error,
        Some("process_budget_policy_mismatch")
    );
    let mut consumer = crate::xdp::polling::AdaptivePoll::new(publication, participant);
    assert!(consumer.begin(true, None).is_none());
    assert_eq!(consumer.reason, "process_budget_policy_mismatch");
    assert_eq!(handle.snapshot().desired_policy, Some(policy));
    plane.shutdown_runtime(None, None).await.unwrap();
}

#[test]
fn native_api_settings_require_restart() {
    let current = Config::default();
    for (field, value) in [
        ("enabled", serde_json::json!(true)),
        ("listen", serde_json::json!("127.0.0.1:9528")),
        ("secret", serde_json::json!("replacement")),
        ("allow_anonymous_loopback", serde_json::json!(true)),
        ("allowed_hosts", serde_json::json!(["panel.example"])),
        (
            "allow_origins",
            serde_json::json!(["https://panel.example"]),
        ),
        ("ui", serde_json::json!("/srv/ui")),
        ("record_flows", serde_json::json!(false)),
    ] {
        let mut replacement = current.clone();
        let mut native = serde_json::to_value(&replacement.experimental.native_api).unwrap();
        native[field] = value;
        replacement.experimental.native_api = serde_json::from_value(native).unwrap();
        assert_eq!(
            restart_required_changes(&current, &replacement),
            ["experimental.native_api"],
            "{field}"
        );
    }
    let mut replacement = current.clone();
    let native = &mut replacement.experimental.native_api;
    native.geosite_download_url = "https://mirror.example/geosite.dat".into();
    native.geoip_download_url = "https://mirror.example/geoip.dat".into();
    native.geodata_download_detour = "direct".into();
    assert!(restart_required_changes(&current, &replacement).is_empty());
}

#[test]
fn geodata_schedule_and_checksum_keys_require_restart() {
    let current = Config::default();
    for (field, value) in [
        ("auto_update", serde_json::json!(false)),
        ("cron", serde_json::json!("0 4 * * *")),
        ("checksum", serde_json::json!(false)),
    ] {
        let mut replacement = current.clone();
        replacement.assets.geodata =
            serde_json::from_value(serde_json::json!({ field: value })).unwrap();
        assert_eq!(
            restart_required_changes(&current, &replacement),
            ["assets.geodata"],
            "{field}"
        );
    }
}

#[test]
fn edits_to_removed_cache_file_keys_do_not_require_restart() {
    let current = Config::default();
    let mut replacement = current.clone();
    replacement.experimental.cache_file = serde_json::from_value(serde_json::json!({
        "path": "elsewhere.db",
        "cache_id": "gw",
        "store_fakeip": true,
    }))
    .unwrap();
    assert!(restart_required_changes(&current, &replacement).is_empty());
    replacement.experimental.cache_file.store_dns = true;
    assert_eq!(
        restart_required_changes(&current, &replacement),
        ["experimental.cache_file"]
    );
}

#[test]
fn semantically_equivalent_dns_bind_does_not_require_restart() {
    let mut current = Config::default();
    current.dns.bind = "127.0.0.1:53".into();
    let mut replacement = current.clone();
    replacement.dns.bind = "udp://127.0.0.1:53".into();

    assert!(restart_required_changes(&current, &replacement).is_empty());
}

#[test]
fn dns_bind_transport_change_requires_restart() {
    let mut current = Config::default();
    current.dns.bind = "udp://127.0.0.1:53".into();
    let mut replacement = current.clone();
    replacement.dns.bind = "tcp+udp://127.0.0.1:53".into();

    assert_eq!(
        restart_required_changes(&current, &replacement),
        vec!["dns.bind"]
    );
}

#[test]
fn enabling_dns_bind_requires_restart() {
    let current = Config::default();
    let mut replacement = current.clone();
    replacement.dns.bind = "tcp://127.0.0.1:0".into();

    assert_eq!(
        restart_required_changes(&current, &replacement),
        vec!["dns.bind"]
    );
}

#[test]
fn data_directory_change_requires_restart() {
    let current = Config::default();
    let mut replacement = current.clone();
    replacement.global.data_dir = "/srv/honk".into();

    assert_eq!(
        restart_required_changes(&current, &replacement),
        vec!["global.data_dir"]
    );
}

#[test]
fn external_ui_download_settings_require_restart() {
    let current = Config::default();
    let mut replacement = current.clone();
    replacement.experimental.clash_api.external_ui_download_url =
        "https://example.com/ui.zip".into();
    replacement
        .experimental
        .clash_api
        .external_ui_download_detour = "proxy".into();

    assert_eq!(
        restart_required_changes(&current, &replacement),
        vec![
            "experimental.clash_api.external_ui_download_url",
            "experimental.clash_api.external_ui_download_detour"
        ]
    );
}

#[test]
fn log_file_change_requires_restart() {
    let current = Config::default();
    let mut replacement = current.clone();
    replacement.global.log_file = "/var/log/honk/honk.log".into();

    assert_eq!(
        restart_required_changes(&current, &replacement),
        vec!["global.log_file"]
    );
}

#[test]
fn nfqueue_disabled_at_startup_is_not_a_restart_only_change() {
    let mut current = Config::default();
    current.global.nfqueue_enable = false;
    let mut candidate = current.clone();
    candidate.global.nfqueue_enable = true;
    let log_files = super::LogFiles::default();
    let downgrades = super::StartupDowngrades::default();
    let changed = |current: &Config, candidate: &Config, downgrades| {
        super::restart_required_fields(current, candidate, &log_files, downgrades)
            .into_iter()
            .map(|field| field.path)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        changed(&current, &candidate, &downgrades),
        ["global.nfqueue_enable"]
    );
    assert_eq!(
        changed(&candidate, &current, &downgrades),
        ["global.nfqueue_enable"]
    );

    downgrades.record_nfqueue_unavailable();
    assert!(changed(&current, &candidate, &downgrades).is_empty());
    candidate.global.log_level = "debug".into();
    assert_eq!(
        changed(&current, &candidate, &downgrades),
        ["global.log_level"]
    );
}

#[tokio::test]
async fn reload_after_nfqueue_startup_downgrade_installs_it_disabled() {
    let cp = test_cp().await;
    cp.published
        .update_for_test(|g| Arc::make_mut(&mut g.config).global.nfqueue_enable = false);
    let mut candidate = cp.published().load().config.as_ref().clone();
    candidate.global.nfqueue_enable = true;
    candidate.global.check_tolerance_ms += 1;
    assert!(
        !cp.reload_runtime_config(candidate.clone(), Default::default())
            .await
    );

    cp.startup_downgrades().record_nfqueue_unavailable();
    assert!(
        cp.reload_runtime_config(candidate.clone(), Default::default())
            .await
    );
    let active = cp.published().load().config.clone();
    assert!(!active.global.nfqueue_enable);
    assert_eq!(
        active.global.check_tolerance_ms,
        candidate.global.check_tolerance_ms
    );
}

#[test]
fn restart_fields_resolve_the_candidate_log_file_through_the_cli_override() {
    let mut current = Config::default();
    current.global.log_file = "old.log".into();
    let mut replacement = current.clone();
    replacement.global.log_file = "new.log".into();
    let plain = super::LogFiles {
        cli_override: None,
        effective: crate::resolved_log_file_path(&current, None),
    };
    assert_eq!(
        super::restart_required_fields(&current, &replacement, &plain, &Default::default()),
        vec![super::reload::RestartField {
            path: "global.log_file",
            message: "Changing global.log_file requires restarting honk",
        }]
    );
    let cli_override = std::path::PathBuf::from("cli.log");
    let overridden = super::LogFiles {
        effective: crate::resolved_log_file_path(&current, Some(&cli_override)),
        cli_override: Some(cli_override),
    };
    assert!(
        super::restart_required_fields(&current, &replacement, &overridden, &Default::default())
            .is_empty()
    );
}

#[test]
fn cli_log_override_shadows_configured_log_file_change() {
    let mut current = Config::default();
    current.global.log_file = "old.log".into();
    let mut replacement = current.clone();
    replacement.global.log_file = "new.log".into();
    let cli_override = std::path::Path::new("cli.log");
    let current_log_file = crate::resolved_log_file_path(&current, Some(cli_override));
    let candidate_log_file = crate::resolved_log_file_path(&replacement, Some(cli_override));

    assert!(
        super::reload::restart_required_changes(
            &current,
            &replacement,
            current_log_file.as_deref(),
            candidate_log_file.as_deref(),
            current.global.effective_udp_check_dns(),
        )
        .is_empty()
    );
}

#[test]
fn equivalent_resolved_log_file_path_does_not_require_restart() {
    let mut current = Config::default();
    current.global.log_file = "honk.log".into();
    let mut replacement = current.clone();
    replacement.global.log_file = honk_config::paths::data_dir()
        .join("honk.log")
        .to_string_lossy()
        .into_owned();

    assert!(restart_required_changes(&current, &replacement).is_empty());
}

#[test]
fn single_leaf_tcp_connectivity_stays_open_for_recovery() {
    let node = canonical_socks5("only", "127.0.0.1", 1080, None);
    let config = Config {
        nodes: vec![node.clone()],
        groups: vec![Group {
            name: "single".into(),
            policy: GroupPolicy::Selector,
            nodes: vec![node.id],
            ..Default::default()
        }],
        ..Default::default()
    };
    let alive = Arc::new(crate::outbound::AliveDialerSet::new());
    alive.apply_signal(ForceDown(node.id, ProbeDomain::Tcp, IpVersion::V4));
    alive.apply_signal(ForceDown(node.id, ProbeDomain::DataUdp, IpVersion::V4));
    let manager =
        GroupManager::with_alive_set(&config.groups, &config.nodes, Some(Arc::clone(&alive)));
    let snapshot = group_connectivity_snapshot(&config, &manager, &alive);

    assert!(snapshot.contains(&(OutboundIndex::UserBase as u8, 0, 0, true)));
    assert!(snapshot.contains(&(OutboundIndex::UserBase as u8, 2, 0, false)));
}

#[test]
fn udp_connectivity_requires_a_live_udp_capable_leaf() {
    use honk_config::node::{OutboundConfig, VlessConfig, VmessConfig};

    for outbound in [
        OutboundConfig::Vmess(VmessConfig {
            uuid: Some("11111111-1111-4111-8111-111111111111".into()),
            ..Default::default()
        }),
        OutboundConfig::Vless(VlessConfig {
            uuid: Some("11111111-1111-4111-8111-111111111111".into()),
            network: Some("tcp".into()),
            ..Default::default()
        }),
    ] {
        let mut tcp_only = Node {
            name: "tcp-only".into(),
            address: "127.0.0.1:443".into(),
            host: "127.0.0.1".into(),
            port: 443,
            outbound,
            ..Default::default()
        };
        tcp_only.id = tcp_only.derive_id();
        let capable = canonical_socks5("udp-capable", "127.0.0.1", 1080, None);
        let config = Config {
            nodes: vec![tcp_only.clone(), capable.clone()],
            groups: vec![
                Group {
                    name: "only".into(),
                    nodes: vec![tcp_only.id],
                    ..Default::default()
                },
                Group {
                    name: "mixed".into(),
                    nodes: vec![tcp_only.id, capable.id],
                    default: Some(tcp_only.name.clone()),
                    ..Default::default()
                },
                Group {
                    name: "with-final".into(),
                    nodes: vec![tcp_only.id],
                    final_outbound: Some(capable.name.clone()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let alive = Arc::new(AliveDialerSet::new());
        let manager =
            GroupManager::with_alive_set(&config.groups, &config.nodes, Some(alive.clone()));
        let mut backend = MockEbpfBackend::new();

        for capable_alive in [false, true] {
            for ipver in [IpVersion::V4, IpVersion::V6] {
                for domain in [ProbeDomain::DnsUdp, ProbeDomain::DataUdp] {
                    if capable_alive {
                        alive.apply_signal(TrafficSuccess(capable.id, domain, ipver));
                    } else {
                        alive.apply_signal(ForceDown(capable.id, domain, ipver));
                    }
                }
            }
            publish_group_connectivity(
                &mut backend,
                &group_connectivity_snapshot(&config, &manager, &alive),
            )
            .unwrap();
            for (index, group) in config.groups.iter().enumerate() {
                for domain in 0..3 {
                    for ipver in 0..2 {
                        assert_eq!(
                            backend
                                .get_outbound_alive(
                                    OutboundIndex::UserBase as u8 + index as u8,
                                    domain,
                                    ipver,
                                )
                                .unwrap(),
                            domain == 0 || (index != 0 && capable_alive),
                            "protocol={:?}, group={}, domain={domain}, ipver={ipver}, capable_alive={capable_alive}",
                            tcp_only.protocol(),
                            group.name,
                        );
                    }
                }
            }
        }
    }
}

fn nested_final_config() -> Config {
    let mut config = honk_config::parser::parse_dae_config(
        r#"
node {
    primary: 'anytls://password@127.0.0.1:4433'
    backup: 'hy2://password@127.0.0.1:4434'
    unused: 'anytls://password@127.0.0.1:4435'
}
group {
    root {
        filter: group(automatic)
        policy: select
        default: automatic
    }
    automatic {
        filter: name(primary)
        policy: score
        final: backup-chain
    }
    backup-chain {
        filter: name(missing)
        final: backup
    }
}
routing {
    fallback: root
}
"#,
    )
    .unwrap();
    config.ensure_builtin_nodes();
    config.validate().unwrap();
    config
}

#[test]
fn nested_final_only_leaf_is_health_registered_and_keeps_probe_ownership() {
    let mut config = nested_final_config();
    let primary = config.nodes[0].id;
    let backup = config.nodes[1].id;
    let alive = Arc::new(AliveDialerSet::new());
    sync_health_check_nodes(&alive, &config);
    assert_eq!(
        alive
            .registered_nodes()
            .keys()
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        [primary, backup].into_iter().collect()
    );

    for group in &mut config.groups {
        group.policy = GroupPolicy::URLTest;
    }
    alive.sync_idle_groups(&idle_group_registrations(&config));
    assert!(alive.is_probe_suspended(backup));

    config.groups[0].policy = GroupPolicy::Selector;
    config.groups[2].groups.push("root".into());
    alive.sync_idle_groups(&idle_group_registrations(&config));
    assert!(alive.is_probe_suspended(backup));
    // A node `final` keeps probing while its groups are idle.
    GroupManager::with_alive_set(&config.groups, &config.nodes, Some(Arc::clone(&alive)))
        .publish_selected_probe_nodes();
    assert!(!alive.is_probe_suspended(backup));

    config.groups[2].final_outbound = None;
    sync_health_check_nodes(&alive, &config);
    assert!(!alive.registered_nodes().contains_key(&backup));

    for (name, id) in [
        ("direct", honk_config::config::DIRECT_NODE_ID),
        ("block", honk_config::config::BLOCK_NODE_ID),
    ] {
        config.groups[2].final_outbound = Some(name.into());
        sync_health_check_nodes(&alive, &config);
        assert_eq!(
            alive
                .registered_nodes()
                .keys()
                .copied()
                .collect::<std::collections::BTreeSet<_>>(),
            [primary, id].into_iter().collect()
        );
    }
}

#[test]
fn bulk_health_resync_preserves_retained_and_unregistered_direct_history() {
    use honk_outbound::alive::{GroupProbeContext, HealthMeasurement, HealthObservation};

    let mut config = nested_final_config();
    let primary = config.nodes[0].id;
    let backup = config.nodes[1].id;
    let extra = config.nodes[2].id;
    let direct = honk_config::config::DIRECT_NODE_ID;
    let group = config.groups[0].id;
    config.groups[2].nodes.push(extra);
    let alive = AliveDialerSet::new();
    alive.enable_health_history();
    sync_health_check_nodes(&alive, &config);
    assert!(!alive.registered_nodes().contains_key(&direct));

    let leaves = [(backup, 1), (direct, 2), (extra, 3), (primary, 4)];
    let context = |node| GroupProbeContext {
        group_id: group,
        member_id: node,
    };
    let sample = |ms| {
        HealthObservation::probe(
            ProbeDomain::Tcp,
            HealthMeasurement::HttpHeaders,
            IpVersion::V4,
            Some(Duration::from_millis(ms)),
            std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(ms),
        )
    };
    let domains = [ProbeDomain::Tcp, ProbeDomain::DnsUdp, ProbeDomain::DataUdp];
    let families = [IpVersion::V4, IpVersion::V6];
    for (node, ms) in leaves {
        let ticket = alive.probe_ticket(node);
        assert!(alive.complete_probe(&ticket, None, sample(ms)));
        assert!(alive.complete_probe(&ticket, Some(context(node)), sample(ms)));
        for domain in domains {
            for family in families {
                alive.apply_signal(ProbeSuccess(
                    node,
                    domain,
                    family,
                    Duration::from_millis(ms),
                ));
            }
        }
    }

    config.groups[2].final_outbound = None;
    config.groups[2].nodes.clear();
    sync_health_check_nodes(&alive, &config);

    let rows = alive.group_health_observations(group);
    assert_eq!(
        rows.iter().map(|row| row.node_id).collect::<Vec<_>>(),
        [direct, primary]
    );
    for (node, ms) in leaves {
        let kept = node == direct || node == primary;
        let global = alive.health_observations(node);
        if kept {
            assert_eq!(global, [sample(ms)]);
            assert!(
                rows.iter()
                    .any(|row| row.member_id == node && row.observation == sample(ms))
            );
        } else {
            assert!(global.is_empty());
        }
        for domain in domains {
            for family in families {
                assert_eq!(alive.store().has_probe_sample(node, domain, family), kept);
                let expected = kept.then_some(Duration::from_millis(ms));
                assert_eq!(
                    alive.store().get_last_latency(node, domain, family),
                    expected
                );
            }
        }
    }
    let current = alive.probe_ticket(primary);
    assert!(alive.complete_probe(&current, Some(context(primary)), sample(5)));
    assert_eq!(
        alive.group_health_observations(group)[1].observation,
        sample(5)
    );
}

#[test]
fn nested_final_keeps_datapath_group_alive_without_reviving_dead_members() {
    let mut config = nested_final_config();
    let primary = config.nodes[0].id;
    let backup = config.nodes[1].id;
    let alive = Arc::new(AliveDialerSet::new());
    for ipver in [IpVersion::V4, IpVersion::V6] {
        for domain in [ProbeDomain::Tcp, ProbeDomain::DnsUdp, ProbeDomain::DataUdp] {
            alive.apply_signal(ForceDown(primary, domain, ipver));
        }
    }
    let manager = GroupManager::with_alive_set(&config.groups, &config.nodes, Some(alive.clone()));
    let mut backend = MockEbpfBackend::new();
    publish_group_connectivity(
        &mut backend,
        &group_connectivity_snapshot(&config, &manager, &alive),
    )
    .unwrap();
    for index in 0..config.groups.len() {
        assert!(
            backend
                .get_outbound_alive(OutboundIndex::UserBase as u8 + index as u8, 2, 0)
                .unwrap()
        );
    }
    assert!(
        !alive
            .store()
            .is_alive_for(primary, ProbeDomain::DataUdp, IpVersion::V4)
    );

    alive.apply_signal(ForceDown(backup, ProbeDomain::DataUdp, IpVersion::V4));
    publish_group_connectivity(
        &mut backend,
        &group_connectivity_snapshot(&config, &manager, &alive),
    )
    .unwrap();
    assert!(
        !backend
            .get_outbound_alive(OutboundIndex::UserBase as u8, 2, 0)
            .unwrap()
    );

    for final_name in ["direct", "block"] {
        config.groups[2].final_outbound = Some(final_name.into());
        let manager =
            GroupManager::with_alive_set(&config.groups, &config.nodes, Some(alive.clone()));
        publish_group_connectivity(
            &mut backend,
            &group_connectivity_snapshot(&config, &manager, &alive),
        )
        .unwrap();
        assert!(
            backend
                .get_outbound_alive(OutboundIndex::UserBase as u8, 2, 0)
                .unwrap()
        );
    }
}

/// The only member of a group with the given `final`: a configured chain
/// whose exit sends XUDP, which a chain cannot carry, or Trojan, which it can.
fn chain_group_config(exit_carries_udp: bool, final_outbound: Option<&str>) -> Config {
    use honk_config::node::{OutboundConfig, TrojanConfig, VlessConfig, VlessUdpEncoding};
    let front = canonical_socks5("front", "127.0.0.1", 1080, None);
    let mut exit = Node {
        name: "exit".into(),
        address: "127.0.0.1:443".into(),
        host: "127.0.0.1".into(),
        port: 443,
        outbound: if exit_carries_udp {
            OutboundConfig::Trojan(TrojanConfig {
                password: Some("secret".into()),
                ..Default::default()
            })
        } else {
            OutboundConfig::Vless(VlessConfig {
                uuid: Some("11111111-1111-4111-8111-111111111111".into()),
                udp_encoding: VlessUdpEncoding::Xudp,
                ..Default::default()
            })
        },
        ..Default::default()
    };
    exit.id = exit.derive_id();
    let chain = Node::chain_from_nodes("via", &[&front, &exit]).unwrap();
    Config {
        groups: vec![Group {
            name: "g".into(),
            policy: GroupPolicy::Selector,
            nodes: vec![chain.id],
            final_outbound: final_outbound.map(str::to_owned),
            ..Default::default()
        }],
        nodes: vec![chain, front, exit],
        ..Default::default()
    }
}

fn chain_group_udp_plan(config: &Config) -> ResolvedScorePlan {
    let manager = GroupManager::new(&config.groups, &config.nodes);
    let context = honk_outbound::group::ScoreSelectionContext::aggregate(
        honk_outbound::group::SelectionNetwork::Udp,
        ProbeDomain::DataUdp,
        IpVersion::V4,
    );
    resolve_outbound_plan_for_target(config, &manager, "g", &context, OutboundConstraint::Any)
}

/// The configured `final` takes the group's UDP exactly when the chain's exit
/// cannot carry it; there is no implicit fallback. Without a `final`, the
/// group publishes UDP connectivity exactly when the chain carries it.
#[test]
fn a_chain_group_sends_udp_to_the_final_only_when_the_exit_cannot_carry_it() {
    for (exit_carries_udp, protocol) in [
        (true, honk_config::types::NodeProtocol::Chain),
        (false, honk_config::types::NodeProtocol::Direct),
    ] {
        let plan = chain_group_udp_plan(&chain_group_config(exit_carries_udp, Some("direct")));
        let [row] = plan.candidates.as_slice() else {
            panic!("expected one candidate when exit carries UDP: {exit_carries_udp}");
        };
        assert_eq!(row.target.node.protocol(), protocol);
        assert!(row.target.route().is_none());
        let config = chain_group_config(exit_carries_udp, None);
        let alive = Arc::new(crate::outbound::AliveDialerSet::new());
        let manager =
            GroupManager::with_alive_set(&config.groups, &config.nodes, Some(Arc::clone(&alive)));
        let snapshot = group_connectivity_snapshot(&config, &manager, &alive);
        let outbound = OutboundIndex::UserBase as u8;
        for domain in [1, 2] {
            assert_eq!(
                snapshot.contains(&(outbound, domain, 0, true)),
                exit_carries_udp,
                "exit carries UDP: {exit_carries_udp}, domain {domain}"
            );
        }
        assert!(snapshot.contains(&(outbound, 0, 0, true)));
    }
}

#[tokio::test]
async fn explicit_udp_chain_uses_current_authority_without_a_group() {
    let mut config = chain_group_config(true, None);
    config.groups.clear();
    config.global.nfqueue_enable = false;
    let cp = control_plane(config);
    let config = cp.published.load().config.clone();
    let chain = config
        .nodes
        .iter()
        .find(|node| node.name == "via")
        .unwrap()
        .id;
    let context = honk_outbound::group::ScoreSelectionContext::aggregate(
        honk_outbound::group::SelectionNetwork::Udp,
        ProbeDomain::DataUdp,
        IpVersion::V4,
    );
    let capture = |manager: &GroupManager| {
        let plan = resolve_outbound_plan_for_target(
            &config,
            manager,
            "via",
            &context,
            OutboundConstraint::Any,
        );
        let [row] = plan.candidates.as_slice() else {
            panic!("the explicitly named configured chain must be selectable");
        };
        assert_eq!(row.target.key(), honk_outbound::group::DialKey::Node(chain));
        manager
            .capture_udp_route(
                &row.target,
                &row.selection_chain,
                &row.final_owners,
                plan.route_revision,
                ProbeDomain::DataUdp,
                plan.health_family,
            )
            .expect("the named chain must have a published evidence owner")
    };

    let old = cp.published.load().group_manager.clone();
    let admission = capture(&old);
    assert!(old.udp_route_current(&admission));
    cp.reload_group_manager(
        &cp.published().load().config,
        cp.published().load().config.clone(),
    )
    .await
    .unwrap();
    let current = cp.published.load().group_manager.clone();
    assert!(!old.udp_route_current(&admission));
    assert!(current.udp_route_current(&capture(&current)));
}

#[tokio::test]
async fn udp_recovery_targets_require_full_config_admission() -> anyhow::Result<()> {
    let mut initial = chain_group_config(true, None);
    initial.groups.push(Group {
        name: "unavailable".into(),
        ..Default::default()
    });
    initial.ensure_builtin_nodes();
    initial.global.nfqueue_enable = false;
    initial.routing.default_outbound = "g".into();
    let mut cp = ControlPlane::new_with_dns(
        initial.clone(),
        Box::new(MockEbpfBackend::new()),
        Router::from_config(&initial.routing)?,
        Arc::new(ProxyRegistry::default_resolver()?),
        test_dns_forwarder(),
    )?;
    cp.set_mode_state(Arc::new(parking_lot::RwLock::new(
        crate::mode::ModeState::new("Rule", "g"),
    )));
    cp.start_datapath_flags_coordinator()?;
    cp.initialize_datapath_flags(false, false).await?;
    let kernel_state = async || -> anyhow::Result<(u32, u64)> {
        let backend = cp.ebpf.read().await;
        Ok((
            backend.active_routing_slot()?,
            backend.routing_policy_generation(),
        ))
    };
    let (kernel_slot, kernel_generation) = kernel_state().await?;
    let compiled = cp.active_routing_plan.read().plan.clone();
    let alive = &cp.alive_set;
    let group_manager = cp.published.load().group_manager.clone();
    publish_group_connectivity(
        cp.ebpf.write().await.as_mut(),
        &group_connectivity_snapshot(&initial, &group_manager, alive),
    )?;
    let slots = async || -> anyhow::Result<(bool, bool)> {
        let backend = cp.ebpf.read().await;
        let base = OutboundIndex::UserBase as u8;
        let domain = ProbeDomain::DataUdp as u32;
        let family = IpVersion::V4 as u32;
        Ok((
            backend.get_outbound_alive(base, domain, family)?,
            backend.get_outbound_alive(base + 1, domain, family)?,
        ))
    };
    assert_eq!(slots().await?, (true, false));
    assert!(alive.admitted_udp_check_dns().is_none());

    let mut explicit = initial.clone();
    let legacy_targets = initial.global.effective_udp_check_dns();
    explicit.global.udp_check_dns = Some(legacy_targets.to_vec());
    cp.reload_group_manager(&cp.published().load().config, Arc::new(explicit.clone()))
        .await?;
    assert!(alive.admitted_udp_check_dns().is_none());
    let rebound = cp.published.load().group_manager.clone();

    let mut failed = explicit.clone();
    failed.routing.default_outbound = "block".into();
    cp.ebpf
        .write()
        .await
        .inject_routing_fault(RoutingPushPhase::Root, 1)?;
    assert_eq!(
        cp.apply_runtime_config(failed, Default::default(), &DrainTracker::new())
            .await,
        ReloadOutcome::Rejected
    );
    assert!(alive.admitted_udp_check_dns().is_none());
    assert!(Arc::ptr_eq(
        &cp.published.load().group_manager.clone(),
        &rebound
    ));
    assert!(Arc::ptr_eq(&cp.active_routing_plan.read().plan, &compiled));
    // Staged UDP quiescence fences old marks before the candidate reaches the root.
    let fenced_generation = kernel_generation + 1;
    assert_eq!(kernel_state().await?, (kernel_slot, fenced_generation));
    assert_eq!(slots().await?, (true, false));

    let mut different_host = explicit.clone();
    different_host.global.udp_check_dns = Some(vec!["192.0.2.7:53".into()]);
    cp.published
        .update_for_test(|g| g.config = Arc::new(different_host.clone()));
    assert_eq!(
        cp.apply_runtime_config(
            different_host.clone(),
            Default::default(),
            &DrainTracker::new(),
        )
        .await,
        ReloadOutcome::Rejected,
        "a draft cannot change the startup-bound ordinary DNS probe target"
    );
    assert!(alive.admitted_udp_check_dns().is_none());
    assert_eq!(kernel_state().await?, (kernel_slot, fenced_generation));

    cp.published
        .update_for_test(|g| g.config = Arc::new(explicit.clone()));
    let outcome = cp
        .apply_runtime_config(explicit, Default::default(), &DrainTracker::new())
        .await;
    assert!(
        matches!(outcome, ReloadOutcome::Committed { .. }),
        "{outcome:?}"
    );
    assert_eq!(
        alive.admitted_udp_check_dns().as_deref(),
        Some(legacy_targets)
    );
    assert!(Arc::ptr_eq(&cp.active_routing_plan.read().plan, &compiled));
    assert_eq!(kernel_state().await?, (kernel_slot, fenced_generation + 1));
    assert_eq!(slots().await?, (true, false));
    let accepted = cp.published.load().config.as_ref().clone();
    assert_eq!(
        cp.apply_runtime_config(accepted, Default::default(), &DrainTracker::new())
            .await,
        ReloadOutcome::Noop {
            generation: outcome.generation().unwrap(),
        }
    );
    assert_eq!(kernel_state().await?, (kernel_slot, fenced_generation + 1));

    cp.reload_group_manager(&cp.published().load().config, Arc::new(different_host))
        .await?;
    assert_eq!(
        alive.admitted_udp_check_dns().as_deref(),
        Some(legacy_targets)
    );
    assert_eq!(slots().await?, (true, false));
    Ok(())
}

#[test]
fn parsed_nested_score_udp_plan_uses_healthy_final_chain() {
    let config = nested_final_config();
    let primary = config.nodes[0].id;
    let backup = config.nodes[1].id;
    let alive = Arc::new(AliveDialerSet::new());
    for ipver in [IpVersion::V4, IpVersion::V6] {
        for domain in [ProbeDomain::DnsUdp, ProbeDomain::DataUdp] {
            alive.apply_signal(ForceDown(primary, domain, ipver));
        }
    }
    let manager = GroupManager::with_alive_set(&config.groups, &config.nodes, Some(alive));
    let context = honk_outbound::group::ScoreSelectionContext::aggregate(
        honk_outbound::group::SelectionNetwork::Udp,
        ProbeDomain::DataUdp,
        IpVersion::V4,
    );
    let plan = resolve_outbound_plan_for_target(
        &config,
        &manager,
        "root",
        &context,
        crate::control::reload::OutboundConstraint::Any,
    );
    let [row] = plan.candidates.as_slice() else {
        panic!("expected one backup")
    };
    assert_eq!(row.target.node.id, backup);
    assert_eq!(
        plan.mode,
        honk_outbound::group::SelectionPlanMode::Authoritative
    );
    assert_eq!(
        row.selection_chain,
        ["root", "automatic", "backup-chain", "backup"]
    );
}

#[test]
fn udp_warm_candidates_include_healthy_final_only_leaf() {
    let config = nested_final_config();
    let primary = config.nodes[0].id;
    let backup = config.nodes[1].id;
    let alive = Arc::new(AliveDialerSet::new());
    for ipver in [IpVersion::V4, IpVersion::V6] {
        for domain in [ProbeDomain::DnsUdp, ProbeDomain::DataUdp] {
            alive.apply_signal(ForceDown(primary, domain, ipver));
        }
    }
    let manager = GroupManager::with_alive_set(&config.groups, &config.nodes, Some(alive));
    let runtime = honk_outbound::runtime::OutboundRuntimeRegistry::build(&config.nodes).unwrap();
    assert_eq!(
        udp_warm_candidates(&config, &manager, &runtime, 1),
        [backup]
    );
}

#[tokio::test]
async fn final_only_leaf_health_push_updates_all_ancestor_datapath_slots() {
    let mut config = nested_final_config();
    let primary = config.nodes[0].id;
    let backup = config.nodes[1].id;
    let affected_count = config.groups.len();
    config.groups.push(Group {
        name: "unrelated".into(),
        nodes: vec![config.nodes[2].id],
        ..Default::default()
    });
    let alive = Arc::new(AliveDialerSet::new());
    alive.apply_signal(ForceDown(primary, ProbeDomain::DataUdp, IpVersion::V4));
    alive.apply_signal(ForceDown(backup, ProbeDomain::DataUdp, IpVersion::V4));
    let outbound_ids = build_outbound_id_map(&config);
    alive.set_outbound_resolver(Some(Arc::new(move |id| outbound_ids.get(&id).copied())));
    let (updates, received) = std::sync::mpsc::channel();
    alive.set_ebpf_callback(Box::new(move |node_id, _, domain, ipver, _| {
        updates.send((node_id, domain, ipver)).unwrap();
    }));
    let manager = Arc::new(parking_lot::RwLock::new(Arc::new(
        GroupManager::with_alive_set(&config.groups, &config.nodes, Some(alive.clone())),
    )));
    let backend: Arc<RwLock<Box<dyn crate::ebpf::PolicyBackend>>> =
        Arc::new(RwLock::new(Box::new(MockEbpfBackend::new())));
    let outbound = OutboundIndex::UserBase as u8;
    for index in 0..config.groups.len() {
        backend
            .write()
            .await
            .set_outbound_alive(outbound + index as u8, 2, 0, false)
            .unwrap();
    }
    let router = Router::from_config(&config.routing).unwrap();
    let plan = Arc::new(ControlPlane::compile_routing_plan(&config, &router).unwrap());
    let config = Arc::new(config);
    let plan = routing_matcher::ActiveRoutingPlan::new(plan, &manager.read(), 1);
    let published = PublishedGenerationHandle::fixture(
        config,
        Arc::new(router),
        manager.read().clone(),
        Arc::new(honk_outbound::runtime::OutboundRuntimeRegistry::build(&[]).unwrap()),
    );
    let publisher = Arc::new(super::runtime::OutboundHealthPublisher::new(
        backend.clone(),
        published.downgrade(),
        Arc::new(parking_lot::RwLock::new(plan)),
        alive.clone(),
    ));

    alive.apply_signal(TrafficSuccess(backup, ProbeDomain::DataUdp, IpVersion::V4));
    let (node_id, domain, ipver) = received.try_recv().unwrap();
    publisher
        .clone()
        .publish(Some(node_id), Some((domain, ipver)))
        .await;
    for index in 0..affected_count {
        assert!(
            backend
                .read()
                .await
                .get_outbound_alive(outbound + index as u8, 2, 0)
                .unwrap()
        );
    }
    assert!(
        !backend
            .read()
            .await
            .get_outbound_alive(outbound + affected_count as u8, 2, 0)
            .unwrap()
    );
    for _ in 0..50 {
        alive.apply_signal(TrafficFailure(backup, ProbeDomain::DataUdp, IpVersion::V4));
    }
    let (node_id, domain, ipver) = received.try_recv().unwrap();
    publisher
        .publish(Some(node_id), Some((domain, ipver)))
        .await;
    for index in 0..affected_count {
        assert!(
            !backend
                .read()
                .await
                .get_outbound_alive(outbound + index as u8, 2, 0)
                .unwrap()
        );
    }
}

#[test]
fn group_connectivity_follows_reordered_outbound_ids() {
    let a = canonical_socks5("a", "127.0.0.1", 1080, None);
    let b = canonical_socks5("b", "127.0.0.1", 1081, None);
    let group = |name: &str, node: &Node| Group {
        name: name.into(),
        policy: GroupPolicy::Selector,
        nodes: vec![node.id],
        ..Default::default()
    };
    let mut config = Config {
        nodes: vec![a.clone(), b.clone()],
        groups: vec![group("ga", &a), group("gb", &b)],
        ..Default::default()
    };
    let alive = Arc::new(crate::outbound::AliveDialerSet::new());
    alive.apply_signal(ForceDown(a.id, ProbeDomain::DataUdp, IpVersion::V4));

    let original_manager =
        GroupManager::with_alive_set(&config.groups, &config.nodes, Some(Arc::clone(&alive)));
    let original = group_connectivity_snapshot(&config, &original_manager, &alive);
    assert!(original.contains(&(OutboundIndex::UserBase as u8, 2, 0, false)));
    assert!(original.contains(&(OutboundIndex::UserBase as u8 + 1, 2, 0, true)));

    config.groups.swap(0, 1);
    let reordered_manager =
        GroupManager::with_alive_set(&config.groups, &config.nodes, Some(Arc::clone(&alive)));
    let reordered = group_connectivity_snapshot(&config, &reordered_manager, &alive);
    assert!(reordered.contains(&(OutboundIndex::UserBase as u8, 2, 0, true)));
    assert!(reordered.contains(&(OutboundIndex::UserBase as u8 + 1, 2, 0, false)));

    let mut backend = MockEbpfBackend::new();
    publish_group_connectivity(&mut backend, &original).unwrap();
    open_group_connectivity(&mut backend, 2).unwrap();
    assert!(
        backend
            .get_outbound_alive(OutboundIndex::UserBase as u8 + 1, 2, 0)
            .unwrap()
    );
    publish_group_connectivity(&mut backend, &reordered).unwrap();
    assert!(
        !backend
            .get_outbound_alive(OutboundIndex::UserBase as u8 + 1, 2, 0)
            .unwrap()
    );
}

pub(in crate::control) async fn test_cp() -> ControlPlane {
    test_cp_with_nfq(false).await
}

async fn test_cp_with_nfq(nfqueue: bool) -> ControlPlane {
    test_cp_with_backend(MockEbpfBackend::new(), nfqueue).await
}

async fn test_cp_with_backend(backend: MockEbpfBackend, nfqueue: bool) -> ControlPlane {
    let mut control_plane = ControlPlane::new_with_dns(
        Config::default(),
        Box::new(backend),
        Router::new(&[], "direct").unwrap(),
        std::sync::Arc::new(ProxyRegistry::default_resolver().unwrap()),
        test_dns_forwarder(),
    )
    .unwrap();
    control_plane.set_mode_state(Arc::new(parking_lot::RwLock::new(
        crate::mode::ModeState::new("Rule", "Proxy"),
    )));
    control_plane.start_datapath_flags_coordinator().unwrap();
    control_plane
        .initialize_datapath_flags(nfqueue, nfqueue)
        .await
        .unwrap();
    control_plane
}

pub(in crate::control) fn source_update(content: &str) -> crate::configuration::SourceUpdate {
    let path = std::path::PathBuf::from("/private/config.dae");
    crate::configuration::SourceUpdate::new(
        vec![honk_config::parser::SourceSnapshot {
            source: honk_config::diagnostic::DiagnosticSources::new(Some(path.clone())).root(),
            path,
            content: Arc::from(content),
            parent: None,
            contains_api_secret: false,
            loaded_at: std::time::SystemTime::now(),
        }],
        Vec::new(),
        None,
    )
}

#[tokio::test]
async fn ecs_reload_reuses_subsets_and_fills_only_missing_requested_prefixes() {
    use ipnet::Ipv4Net;
    use std::net::Ipv4Addr;
    let target = |last| Ipv4Addr::new(192, 0, 2, last);
    let net = |last| Ipv4Net::new(Ipv4Addr::new(10, last, 0, 0), 24).unwrap();
    let config = |extra: &[u8]| {
        let mut cfg = changed_routing_config();
        let rules: String = extra
            .iter()
            .map(|i| format!("r{i}: ecs(auto({})) -> default\n", target(*i)))
            .collect();
        cfg.dns.resolver =
            honk_config::parser::parse_dae_config(&format!("dns {{\nresolver {{\n{rules}}}\n}}\n"))
                .unwrap()
                .dns
                .resolver;
        cfg.dns.client_subnet = format!("auto({})", target(1));
        cfg.dns.resolved_client_subnet = Some(net(1));
        cfg
    };
    let cp = test_cp().await;
    let old = Arc::new(
        [
            (target(1), net(1)),
            (target(2), net(2)),
            (target(3), net(3)),
        ]
        .into(),
    );
    assert!(
        cp.apply_resolved_runtime_config_locked(
            &cp.reload_lock.lock().await,
            (config(&[2, 3]), old),
            &DrainTracker::new(),
            crate::config_diagnostics::DiagnosticUpdate::Preserve,
            None,
            None
        )
        .await
        .unwrap()
        .accepted()
    );
    let mut subset = config(&[2]);
    let (serial, reused) = cp
        .resolve_ecs(cp.reload_lock.lock().await, &mut subset, async |_| {
            panic!("subset unexpectedly probed")
        })
        .await
        .unwrap();
    assert_eq!(*reused, [(target(1), net(1)), (target(2), net(2))].into());
    let mut expanded = config(&[2, 4]);
    let (serial, merged) = cp
        .resolve_ecs(serial, &mut expanded, async |dns| {
            assert!(cp.reload_lock.try_lock().is_ok());
            dns.resolved_client_subnet = None;
            Arc::new([(target(2), net(22)), (target(4), net(4))].into())
        })
        .await
        .unwrap();
    assert_eq!(
        *merged,
        [
            (target(1), net(1)),
            (target(2), net(22)),
            (target(4), net(4))
        ]
        .into()
    );
    assert_eq!(expanded.dns.resolved_client_subnet, Some(net(1)));
    drop(serial);
    for mut invalid in [subset, expanded] {
        invalid.dns.client_subnet = "not-a-subnet".into();
        assert!(
            cp.resolve_ecs(cp.reload_lock.lock().await, &mut invalid, async |_| panic!(
                "invalid config probed"
            ))
            .await
            .is_none()
        );
    }
}

#[tokio::test]
async fn network_command_releases_then_rebuilds_the_udp_socket_without_ecs() {
    use crate::dns::fixtures::TestExchange;
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut config = Config::default();
    config.dns.upstream[0].address = peer.local_addr().unwrap().to_string();
    config.dns.upstream[0].protocol = honk_config::types::DnsProtocol::Udp;
    let resources = crate::dns::DnsResources::for_config(&config.dns).unwrap();
    let pool = resources.pool.clone();
    let name = config.dns.upstream[0].name.clone();
    let mut cp = ControlPlane::new_with_dns(
        config,
        Box::new(MockEbpfBackend::new()),
        Router::new(&[], "direct").unwrap(),
        Arc::new(ProxyRegistry::default_resolver().unwrap()),
        resources,
    )
    .unwrap();
    let wire = honk_dns::wire::build_dns_query("reset.test", 1);
    let roundtrip = async || {
        let serve = async {
            let mut data = [0; 512];
            let (n, from) = peer.recv_from(&mut data).await.unwrap();
            data[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
            peer.send_to(&data[..n], from).await.unwrap();
            from
        };
        let (reply, from) = tokio::join!(pool.query(&name, &wire), serve);
        assert!(reply.is_ok());
        from
    };
    let old = roundtrip().await;
    assert!(
        cp.dispatch_control_command(
            ControlCommand::NetworkChanged,
            &DrainTracker::new(),
            &mut crate::subscription::SubscriptionAuthorizations::new(&[]).unwrap()
        )
        .await
    );
    assert_eq!(
        pool.lifecycle_stats().tasks,
        0,
        "network change retained the old socket"
    );
    let _reserved_old_address = tokio::net::UdpSocket::bind(old).await.unwrap();
    assert_ne!(old, roundtrip().await);
    pool.close().await;
}
#[tokio::test]
async fn ecs_probe_unlocks_reload_and_rejects_stale_snapshot() {
    let cp = test_cp().await;
    let mut candidate = changed_routing_config();
    candidate.dns.client_subnet = "auto(192.0.2.1)".into();
    let serial = cp.reload_lock.lock().await;
    let guard = cp
        .resolve_ecs(serial, &mut candidate, async |_| {
            let concurrent = cp
                .reload_lock
                .try_lock()
                .expect("ECS probe held the reload lock");
            drop(concurrent);
            assert!(
                cp.apply_runtime_config(
                    changed_routing_config(),
                    Default::default(),
                    &DrainTracker::new()
                )
                .await
                .accepted()
            );
            Arc::default()
        })
        .await;
    assert!(guard.is_none(), "late ECS result survived a new generation");
}

fn bootstrap_config(peer: &tokio::net::UdpSocket) -> Config {
    let mut config = changed_routing_config();
    config.global.bootstrap_resolver = peer.local_addr().unwrap().to_string();
    config.dns.strategy = honk_config::dns::DnsStrategy::Ipv4Only;
    config.dns.upstream[0].address = "reload.example:53".into();
    config
}

#[tokio::test]
async fn bootstrap_installed_before_generation_is_released() {
    use crate::dns::fixtures::{before_resolution, bootstrap_peer, bootstrap_reply};
    let Some(previous) = bootstrap_peer().await else {
        return;
    };
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let cp = test_cp().await;
    let drain = DrainTracker::new();
    assert!(
        cp.apply_runtime_config(bootstrap_config(&previous), Default::default(), &drain)
            .await
            .accepted()
    );
    let lease = cp.dns_controller.runtime_provider().try_acquire().unwrap();
    let old = &lease.runtime().resources().pool;
    let mut candidate = bootstrap_config(&peer);
    let name = candidate.dns.upstream[0].name.clone();
    let mut lookup = Box::pin(old.bootstrap_peer_addr(&name));
    let mut buf = [0; 512];
    let (n, from) = before_resolution(&mut lookup, previous.recv_from(&mut buf))
        .await
        .unwrap();
    let q = honk_dns::query::QueryContext::parse(&buf[..n]).unwrap();
    let ip = std::net::IpAddr::from([127, 0, 0, 1]);
    let answer = honk_dns::response::make_address_response(&buf[..n], &q, &[ip], 60);
    let expected = peer.local_addr().unwrap();
    previous.writable().await.unwrap();
    let previous = Arc::new(previous);
    let old_peer = previous.clone();
    let hook = cp.set_pre_dns_publication_hook(move |_| {
        assert_eq!(honk_outbound::bootstrap::global_server(), Some(expected));
        previous.try_send_to(&answer, from).unwrap();
    });
    assert!(
        cp.apply_runtime_config(candidate.clone(), Default::default(), &drain)
            .await
            .accepted()
    );
    drop(hook);
    let active = cp.dns_controller.resources();
    let new_ip = std::net::IpAddr::from([127, 0, 0, 2]);
    let (new, ()) = tokio::join!(
        active.pool.bootstrap_peer_addr(&name),
        bootstrap_reply(&peer, std::slice::from_ref(&new_ip))
    );
    assert_eq!(new.unwrap().ip(), new_ip);
    assert_eq!(lookup.await.unwrap().ip(), ip);
    old.invalidate();
    let cold = old.bootstrap_peer_addr(&name);
    let reply = async {
        tokio::select! {
            () = bootstrap_reply(&old_peer, std::slice::from_ref(&ip)) => (),
            () = bootstrap_reply(&peer, std::slice::from_ref(&new_ip)) => panic!("old lease read replacement resolver"),
        }
    };
    let (retired, ()) = tokio::join!(cold, reply);
    assert_eq!(retired.unwrap().ip(), ip);
    candidate.dns.upstream[0].address = "[not-ipv6]:853".into();
    assert!(
        !cp.apply_runtime_config(candidate, Default::default(), &drain)
            .await
            .accepted()
    );
    assert!(Arc::ptr_eq(
        &active.pool,
        &cp.dns_controller.resources().pool
    ));
    assert_eq!(
        active.pool.bootstrap_peer_addr(&name).await.unwrap().ip(),
        new_ip
    );
}

#[tokio::test]
async fn bootstrap_commands_cut_pending_resolution_before_drain() {
    use crate::dns::fixtures::{before_resolution, bootstrap_peer, bootstrap_reply};
    use honk_outbound::proxy::{PacketRejection, packet_rejection};
    for (ecs, conflict) in [(false, false), (true, false), (true, true)] {
        let Some(peer) = bootstrap_peer().await else {
            return;
        };
        let mut config = bootstrap_config(&peer);
        let name = config.dns.upstream[0].name.clone();
        if ecs {
            config.dns.client_subnet = "auto(127.0.0.1)".into();
            config.dns.resolved_client_subnet = Some("192.0.2.0/24".parse().unwrap());
        }
        let mut cp = control_plane(config);
        let resources = cp.dns_controller.resources();
        let pool = &resources.pool;
        let ips = [[127, 0, 0, 1].into()];
        let mut pending = Box::pin(pool.bootstrap_peer_addr(&name));
        before_resolution(&mut pending, bootstrap_reply(&peer, &ips)).await;
        let drain = DrainTracker::new();
        let mut auth = crate::subscription::SubscriptionAuthorizations::new(&[]).unwrap();
        let published = cp.published.clone();
        let mut command = Box::pin(cp.dispatch_control_command(
            ControlCommand::NetworkChanged,
            &drain,
            &mut auth,
        ));
        if conflict {
            assert!(futures::poll!(&mut command).is_pending());
            assert_eq!(
                packet_rejection(&pending.await.unwrap_err()),
                Some(PacketRejection::Cancelled)
            );
            pending = Box::pin(pool.bootstrap_peer_addr(&name));
            before_resolution(&mut pending, bootstrap_reply(&peer, &ips)).await;
            published.publish((*published.load()).clone());
        }
        assert!(
            tokio::time::timeout(Duration::from_secs(4), command)
                .await
                .unwrap()
        );
        assert_eq!(
            packet_rejection(&pending.await.unwrap_err()),
            Some(PacketRejection::Cancelled)
        );
        let active = cp.dns_controller.resources();
        let mut fresh = Box::pin(active.pool.bootstrap_peer_addr(&name));
        before_resolution(&mut fresh, bootstrap_reply(&peer, &ips)).await;
        #[cfg(all(feature = "embedded", packet_datapath))]
        if !ecs {
            // A valid session without a health loop competing for the bootstrap peer.
            cp.embedded = Some(embedded::Session {
                authorizations: None,
                standby_udp: cp.udp_pool.clone(),
                hooks: Default::default(),
            });
            let (tx, ack) = tokio::sync::oneshot::channel();
            let cmd = ControlCommand::Embedded(embedded::Command::Flush(tx));
            assert!(cp.dispatch_control_command(cmd, &drain, &mut auth).await);
            ack.await.unwrap().unwrap();
            assert_eq!(
                packet_rejection(&fresh.await.unwrap_err()),
                Some(PacketRejection::Cancelled)
            );
        }
    }
}

#[tokio::test]
async fn native_generation_is_reloading_until_the_activation_returns() {
    let mut cp = test_cp().await;
    let native = crate::observe::test_support::attach(&mut cp).await;
    let seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (observer, witness) = (Arc::clone(&native), Arc::clone(&seen));
    let _hook_guard = cp.set_pre_dns_publication_hook(move |_| {
        witness.store(observer.reloading(), std::sync::atomic::Ordering::SeqCst);
    });
    assert!(
        cp.apply_runtime_config(
            changed_routing_config(),
            Default::default(),
            &DrainTracker::new()
        )
        .await
        .accepted()
    );
    assert!(seen.load(std::sync::atomic::Ordering::SeqCst));
    assert!(!native.reloading());
    let generation = cp.published.load().generation;
    assert!(native.activated_at(generation).is_some());
}

#[tokio::test]
async fn native_reload_rejects_old_probe_tickets_and_resumes_health_capture() {
    use honk_outbound::alive::{GroupProbeContext, HealthMeasurement, HealthObservation};

    let mut cp = test_cp().await;
    let _native = crate::observe::test_support::attach(&mut cp).await;
    let alive = Arc::clone(&cp.alive_set);
    alive.enable_health_history();
    let node = honk_config::config::DIRECT_NODE_ID;
    let context = GroupProbeContext {
        group_id: uuid::Uuid::from_u128(1),
        member_id: node,
    };
    let sample = HealthObservation::probe(
        ProbeDomain::Tcp,
        HealthMeasurement::HttpHeaders,
        IpVersion::V4,
        Some(Duration::from_millis(1)),
        std::time::SystemTime::UNIX_EPOCH,
    );
    let old = alive.probe_ticket(node);
    assert!(alive.complete_probe(&old, Some(context), sample));

    assert!(
        cp.apply_runtime_config(
            changed_routing_config(),
            Default::default(),
            &DrainTracker::new()
        )
        .await
        .accepted()
    );
    assert!(alive.group_health_observations(context.group_id).is_empty());
    assert!(!alive.complete_probe(&old, Some(context), sample));
    let current = alive.probe_ticket(node);
    assert!(alive.complete_probe(&current, Some(context), sample));
}

fn score_reload_context() -> honk_outbound::group::ScoreSelectionContext {
    honk_outbound::group::ScoreSelectionContext {
        network: honk_outbound::group::SelectionNetwork::Tcp,
        probe_domain: ProbeDomain::Tcp,
        target_family: Some(IpVersion::V4),
        health_family: IpVersion::V4,
        target: Some(honk_outbound::group::ScoreTarget::domain(
            "reload.example",
            443,
        )),
    }
}

fn assert_stale_score_cannot_publish(
    stale: &crate::group::GroupManager,
    current: &crate::group::GroupManager,
) {
    let snapshot = || {
        (
            current.score_state().root_business_starts(),
            current.score_budget_counters("score", honk_outbound::group::SelectionNetwork::Tcp),
            current.score_cache_snapshot(),
        )
    };
    let before = snapshot();
    let plan = stale.selection_plan_for_target("score", &score_reload_context());
    assert!(plan.entries.is_empty());
    assert_eq!(
        snapshot(),
        before,
        "stale attempts must not publish current Score state"
    );
}

#[tokio::test]
async fn reload_persists_selector_choice_before_manager_publication() {
    let temp = tempfile::tempdir().unwrap();
    let db = Arc::new(crate::state::cache::CacheDb::in_dir(temp.path()));
    let mut cp = test_cp().await;
    cp.cache_db = Some(Arc::clone(&db));
    let mut config = changed_routing_config();
    config.nodes = [("a", 9), ("b", 10)]
        .map(|(name, port)| canonical_socks5(name, "127.0.0.1", port, None))
        .to_vec();
    config.groups = vec![Group {
        name: "selector".into(),
        nodes: config.nodes.iter().map(|node| node.id).collect(),
        policy: GroupPolicy::Selector,
        ..Default::default()
    }];
    let db_at_hook = Arc::clone(&db);
    let member = honk_outbound::group::SelectorMember::Node(config.nodes[1].id);
    let expected = member.clone();
    let _hook_guard = cp.set_pre_dns_publication_hook(move |manager| {
        manager
            .set_selector_choice(
                "selector",
                "b",
                honk_outbound::group::SelectorNetworks::Both,
            )
            .unwrap();
        for network in [
            honk_outbound::group::SelectionNetwork::Tcp,
            honk_outbound::group::SelectionNetwork::Udp,
        ] {
            assert_eq!(
                db_at_hook
                    .load_network_selector("selector", network)
                    .unwrap()
                    .unwrap(),
                expected,
                "a selector write before publication must reach the cache database"
            );
        }
    });
    assert!(
        cp.apply_runtime_config(config, Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    assert_eq!(
        cp.published
            .load()
            .group_manager
            .select_node("selector")
            .unwrap()
            .name,
        "b"
    );
    for network in [
        honk_outbound::group::SelectionNetwork::Tcp,
        honk_outbound::group::SelectionNetwork::Udp,
    ] {
        assert_eq!(
            db.load_network_selector("selector", network)
                .unwrap()
                .unwrap(),
            member
        );
    }
    cp.stop_selector_warm_coordinator().await;
    cp.stop_udp_warm_coordinator().await;
}

#[tokio::test]
async fn reload_publishes_score_authority_before_dns_snapshot_is_reachable() {
    let cp = Arc::new(test_cp().await);
    let first_revision = 1;
    assert!(
        cp.apply_runtime_config(
            score_reload_config(first_revision),
            Default::default(),
            &DrainTracker::new(),
        )
        .await
        .accepted()
    );
    let provider = cp.dns_controller.runtime_provider();
    let before_dns = provider.current_generation();
    let old_manager = cp.published.load().group_manager.clone();
    let observed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed_at_hook = Arc::clone(&observed);
    let lock_at_hook = Arc::clone(&cp);
    let _hook_guard = cp.set_pre_dns_publication_hook(move |new_manager| {
        assert!(lock_at_hook.reload_lock.try_lock().is_err());
        let first = new_manager.selection_plan_for_target("score", &score_reload_context());
        let first_id = first.entries[0].node.id;
        let before = new_manager.score_state().root_business_starts();
        let reporter = crate::observe::meter::CoreFlowMeter::admit(
            first.entries[0].feedback.as_ref().unwrap(),
        )
        .unwrap();
        reporter.setup_succeeded();
        reporter.tx(1);
        reporter.rx(1);
        reporter.finish(honk_outbound::group::ScoreOutcome::Success);
        assert_eq!(
            new_manager
                .selection_plan_for_target("score", &score_reload_context())
                .entries[0]
                .node
                .id,
            first_id,
            "the published replacement authority must accept Score writes"
        );
        assert_eq!(new_manager.score_state().root_business_starts(), before + 1);
        assert_stale_score_cannot_publish(&old_manager, new_manager);
        observed_at_hook.store(true, std::sync::atomic::Ordering::Release);
        println!("replacement Score authority accepted writes before DNS publication");
    });

    let result = cp
        .apply_runtime_config(
            score_reload_config(first_revision + 1),
            Default::default(),
            &DrainTracker::new(),
        )
        .await
        .accepted();

    assert!(result);
    assert!(observed.load(std::sync::atomic::Ordering::Acquire));
    assert_ne!(provider.current_generation(), before_dns);
    assert!(
        cp.published
            .load()
            .group_manager
            .selection_plan_for_target("score", &score_reload_context())
            .entries[0]
            .feedback
            .is_some()
    );
}

#[tokio::test]
async fn failed_reload_keeps_old_score_authority() {
    let cp = test_cp().await;
    let first_revision = 1;
    assert!(
        cp.apply_runtime_config(
            score_reload_config(first_revision),
            Default::default(),
            &DrainTracker::new(),
        )
        .await
        .accepted()
    );
    let provider = cp.dns_controller.runtime_provider();
    let before_dns = provider.current_generation();
    let before_manager = cp.published.load().group_manager.clone();
    let mut invalid = score_reload_config(first_revision + 1);
    invalid.dns.upstream[0].address = "://invalid".into();

    assert!(
        !cp.apply_runtime_config(invalid, Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );

    assert_eq!(provider.current_generation(), before_dns);
    assert!(Arc::ptr_eq(
        &cp.published.load().group_manager.clone(),
        &before_manager
    ));
    assert_eq!(
        cp.published.load().config.routing.rules[0].name,
        format!("score-reload-{first_revision}")
    );
    let feedback = before_manager
        .selection_plan_for_target("score", &score_reload_context())
        .entries[0]
        .feedback
        .clone();
    assert!(feedback.is_some());
    println!("rejected reload preserved DNS generation and old Score authority");
    crate::observe::meter::CoreFlowMeter::admit(&(feedback.unwrap()))
        .unwrap()
        .finish(honk_outbound::group::ScoreOutcome::Timeout);
}

#[tokio::test]
async fn post_publication_datapath_failure_is_committed_degraded() {
    let mut cp = test_cp_with_nfq(true).await;
    let native = crate::observe::test_support::attach(&mut cp).await;
    let first_revision = 1;
    assert!(
        cp.apply_runtime_config(
            score_reload_config(first_revision),
            Default::default(),
            &DrainTracker::new(),
        )
        .await
        .accepted()
    );
    let provider = cp.dns_controller.runtime_provider();
    let before_dns = provider.current_generation();
    let before_manager = cp.published.load().group_manager.clone();
    {
        let mut ebpf = cp.ebpf.write().await;
        ebpf.clear_datapath_flags_write_log();
        ebpf.arm_datapath_flags_write_fault(2).unwrap();
    }
    let revision = first_revision + 1;
    let drain = DrainTracker::new();
    let mut authorizations = crate::subscription::SubscriptionAuthorizations::new(&[]).unwrap();
    let sources = source_update("# committed even when admission cannot reopen\n");
    assert_eq!(
        cp.apply_sighup_config(
            score_reload_config(revision),
            Vec::new(),
            &drain,
            &mut authorizations,
            Some(&sources),
            None,
        )
        .await
        .unwrap(),
        ReloadOutcome::CommittedDegraded {
            generation: before_dns.get() + 1,
        }
    );
    assert_ne!(provider.current_generation(), before_dns);
    {
        let accepted = native.sources.accepted.read();
        let snapshot = accepted.as_ref().unwrap();
        assert_eq!(
            snapshot.hashes[0],
            crate::configuration::digest(sources.sources[0].content.as_bytes())
        );
        assert_eq!(snapshot.generation, before_dns.get() + 1);
    }
    assert_eq!(
        cp.published.load().config.routing.rules[0].name,
        format!("score-reload-{revision}")
    );
    assert!(!Arc::ptr_eq(
        &cp.published.load().group_manager.clone(),
        &before_manager
    ));
    assert!(!cp.is_datapath_healthy());
    assert!(drain.should_reject());
    assert!(cp.drain_tracker.should_reject());
    let trace = cp.ebpf.read().await.datapath_flags_write_trace();
    let last_applied = trace.iter().rev().find(|write| !write.failed).unwrap();
    assert_eq!(
        last_applied.flags & honk_ebpf_common::DATAPATH_FLAG_NFQ_READY,
        0
    );
    let current_manager = cp.published.load().group_manager.clone();
    assert_stale_score_cannot_publish(&before_manager, &current_manager);
    assert!(
        cp.published
            .load()
            .group_manager
            .selection_plan_for_target("score", &score_reload_context())
            .entries[0]
            .feedback
            .is_some()
    );
}

#[tokio::test]
async fn mode_reset_failure_still_restarts_warm_and_syncs_probes() {
    let cp = test_cp_with_nfq(true).await;
    *cp.mode_state.as_ref().unwrap().write() = crate::mode::ModeState::native();
    let mut config = score_reload_config(1);
    config.global.udp_warm_node_count = 1;
    assert!(
        cp.apply_runtime_config(config, Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    let before_generation = cp.dns_controller.runtime_provider().current_generation();
    let mut config = score_reload_config(2);
    config.global.udp_warm_node_count = 1;
    config.nodes[0].name = "renamed-probe-node".into();
    let node_id = config.nodes[0].id;
    config.groups[0].policy = GroupPolicy::URLTest;
    config.groups[0].idle_timeout = Some(0);
    config.groups[0].check_url = Some("http://127.0.0.1/probe".into());
    {
        let mut ebpf = cp.ebpf.write().await;
        ebpf.clear_datapath_flags_write_log();
        ebpf.arm_datapath_flags_write_fault(2).unwrap();
    }
    let drain = DrainTracker::new();
    assert_eq!(
        cp.apply_runtime_config(config, Default::default(), &drain)
            .await,
        ReloadOutcome::CommittedDegraded {
            generation: before_generation.get() + 1,
        }
    );
    let trace = cp.ebpf.read().await.datapath_flags_write_trace();
    let committed = cp.published.load();
    assert_eq!(committed.generation, before_generation.get() + 1);
    assert!(
        committed
            .config
            .nodes
            .iter()
            .any(|node| node.id == node_id && node.name == "renamed-probe-node")
    );
    assert_eq!(trace.len(), 2, "failed mode reset must not reopen NFQUEUE");
    assert!(trace[1].failed);
    assert_eq!(trace[1].origin, DatapathFlagsWriteOrigin::Other);
    assert!(!cp.is_datapath_healthy());
    assert!(drain.should_reject());
    assert!(cp.drain_tracker.should_reject());
    assert_eq!(
        cp.alive_set.registered_nodes()[&node_id].name,
        "renamed-probe-node"
    );
    assert!(cp.alive_set.is_probe_suspended(node_id));
    assert_eq!(
        cp.alive_set.group_check_urls(),
        vec![("score".into(), "http://127.0.0.1/probe".into())]
    );
    cp.stop_udp_warm_coordinator().await;
    cp.stop_selector_warm_coordinator().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn cancelling_during_or_after_fence_requires_a_full_recovery() {
    for physical in [false, true] {
        let mut cp = if physical {
            preregistered_packet_plane(polling_config(), false).await
        } else {
            test_cp_with_nfq(true).await
        };
        let gate = Arc::new(tokio::sync::RwLock::new(()));
        cp.before_root = Some(gate.clone());
        let drain = DrainTracker::new();
        for during in [true, false] {
            let active = cp.published.load();
            let mut next = (*active.config).clone();
            next.global.check_tolerance_ms += 1;
            let flags = cp.datapath_flags.get().unwrap();
            let root = gate.read().await;
            let mut reload = Box::pin(cp.apply_runtime_config(next, Default::default(), &drain));
            if during {
                let hold = flags.publication().await;
                assert!(futures::poll!(&mut reload).is_pending());
                assert!(!drain.should_reject());
                drop(reload);
                drop(hold);
            } else {
                tokio::time::timeout(Duration::from_secs(5), async {
                    while gate.try_read().is_ok() {
                        tokio::select! {
                            result = &mut reload => panic!("reload ended before publication: {result:?}"),
                            () = tokio::task::yield_now() => {}
                        }
                    }
                })
                .await
                .unwrap();
                assert!(drain.should_reject());
                drop(reload);
            }
            drop(root);
            assert!(
                !cp.is_datapath_healthy(),
                "cancelled fence escaped: during={during} physical={physical}"
            );
            assert!(drain.should_reject() && cp.drain_tracker.should_reject());
            assert_eq!(cp.published.load().generation, active.generation);
            let generation = active.generation + 1;
            assert_eq!(
                cp.apply_runtime_config((*active.config).clone(), Default::default(), &drain)
                    .await,
                ReloadOutcome::Committed { generation }
            );
            assert!(!drain.should_reject() && !cp.drain_tracker.should_reject());
            assert_eq!(
                cp.apply_runtime_config((*active.config).clone(), Default::default(), &drain)
                    .await,
                ReloadOutcome::Noop { generation }
            );
        }
        cp.stop_udp_warm_coordinator().await;
        cp.stop_selector_warm_coordinator().await;
    }
}

/// A fence failure rejects the reload before anything was torn down, so the
/// datapath must stay healthy and keep admitting: restore old flags, reopen
/// NFQUEUE, and leave both drain trackers alone.
#[tokio::test]
async fn fence_failure_rejects_reload_without_stranding_datapath() {
    let cp = test_cp().await;
    assert!(cp.datapath_flags.get().is_some());
    let first_revision = 1;
    assert!(
        cp.apply_runtime_config(
            score_reload_config(first_revision),
            Default::default(),
            &DrainTracker::new(),
        )
        .await
        .accepted()
    );
    let before_route = cp.published.load().config.routing.rules[0].name.clone();
    {
        let mut ebpf = cp.ebpf.write().await;
        ebpf.clear_datapath_flags_write_log();
        ebpf.arm_datapath_flags_write_fault(1).unwrap();
    }
    let drain = DrainTracker::new();
    assert_eq!(
        cp.apply_runtime_config(
            score_reload_config(first_revision + 1),
            Default::default(),
            &drain,
        )
        .await,
        ReloadOutcome::Rejected,
        "fence failure must reject the reload"
    );
    assert_eq!(
        cp.published.load().config.routing.rules[0].name,
        before_route,
        "rejected reload keeps the old config"
    );
    assert!(cp.is_datapath_healthy());
    assert!(!drain.should_reject());
    assert!(!cp.drain_tracker.should_reject());
    let ebpf = cp.ebpf.read().await;
    let trace = ebpf.datapath_flags_write_trace();
    assert!(trace.first().unwrap().failed);
    assert!(!trace.last().unwrap().failed);
    assert_eq!(
        trace.last().unwrap().origin,
        DatapathFlagsWriteOrigin::ReopenNfqueue
    );
}

#[tokio::test]
async fn quiesce_failure_keeps_reload_fenced_and_unhealthy() {
    let cp = test_cp_with_nfq(true).await;
    let expected_flags = {
        let ebpf = cp.ebpf.read().await;
        *ebpf.datapath_flags_write_log().last().unwrap()
    };
    assert_ne!(
        expected_flags & honk_ebpf_common::DATAPATH_FLAG_NFQ_READY,
        0
    );
    {
        let mut ebpf = cp.ebpf.write().await;
        ebpf.clear_datapath_flags_write_log();
        ebpf.tc_mut().unwrap().arm_quiesce_fault();
    }
    let drain = DrainTracker::new();
    let revision = 1;
    assert_eq!(
        cp.apply_runtime_config(score_reload_config(revision), Default::default(), &drain)
            .await,
        ReloadOutcome::Rejected,
        "quiesce failure must reject the reload"
    );
    assert!(!cp.is_datapath_healthy());
    assert!(drain.should_reject());
    assert!(cp.drain_tracker.should_reject());
    let ebpf = cp.ebpf.read().await;
    let trace = ebpf.datapath_flags_write_trace();
    assert!(!trace.iter().any(|write| write.failed));
    assert_eq!(
        trace[0].flags & honk_ebpf_common::DATAPATH_FLAG_NFQ_READY,
        0,
        "fence publishes READY=false before quiesce runs"
    );
    assert_eq!(
        trace.last().unwrap().flags,
        expected_flags & !honk_ebpf_common::DATAPATH_FLAG_NFQ_READY,
        "a failed quiescence cannot reopen NFQUEUE without a complete fence"
    );
}

#[tokio::test]
async fn empty_subscription_merge_does_not_publish_runtime() {
    let cp = test_cp().await;
    let provider = cp.dns_controller.runtime_provider();
    let before_generation = provider.current_generation();
    let before_retired = provider.retired_count();

    cp.merge_subscription_nodes(uuid::Uuid::new_v4(), Vec::new(), Vec::new())
        .await;

    assert_eq!(provider.current_generation(), before_generation);
    assert_eq!(provider.retired_count(), before_retired);
}

#[tokio::test]
async fn reload_dispatch_assigns_worker_revision_and_accepts_only_that_revision() {
    use tokio::io::AsyncWriteExt as _;

    const BODY: &str = "c29ja3M1Oi8vMTI3LjAuMC4xOjEwODAjYg==";
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
            BODY.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    });

    let mut cp = test_cp().await;
    let mut startup = Config::default();
    let mut supervisor =
        crate::subscription::SubscriptionSupervisor::prepare(&mut startup, None, Vec::new())
            .await
            .unwrap();
    let (command_tx, mut commands) = tokio::sync::mpsc::channel(4);
    supervisor.start(command_tx.clone());
    let supervisor_handle = supervisor.handle();
    let mut activation = crate::configuration::Activation::new(command_tx, supervisor_handle);
    let mut authorizations = crate::subscription::SubscriptionAuthorizations::new(&[]).unwrap();
    let subscription_id = uuid::Uuid::new_v4();
    let subscription = honk_config::subscription::Subscription {
        id: subscription_id,
        name: "committed".into(),
        url: format!("http://{address}"),
        download_detour: "direct".into(),
        update_interval: 0,
        ..Default::default()
    };
    let mut candidate = cp.published().load().config.as_ref().clone();
    candidate.subscriptions = vec![subscription];
    let drain = DrainTracker::new();
    let pending = activation
        .dispatch(crate::configuration::ActivationRequest {
            candidate,
            diagnostics: Vec::new(),
            sources: None,
            expected_group_revision: None,
            deferred_provider: None,
        })
        .await
        .unwrap();

    assert!(
        cp.dispatch_control_command(commands.recv().await.unwrap(), &drain, &mut authorizations,)
            .await
    );
    assert!(matches!(
        activation.complete(pending).await.unwrap(),
        ReloadOutcome::Committed { .. }
    ));
    let revision = authorizations.revision(subscription_id).unwrap();
    assert!(authorizations.authorizes(subscription_id, revision));

    let merge = tokio::time::timeout(Duration::from_secs(2), commands.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        cp.dispatch_control_command(merge, &drain, &mut authorizations)
            .await
    );
    assert!(
        cp.published()
            .load()
            .config
            .nodes
            .iter()
            .any(|node| node.subscription_id == Some(subscription_id))
    );

    assert!(
        cp.dispatch_control_command(
            ControlCommand::MergeSubscription {
                subscription_id,
                revision: revision.wrapping_sub(1),
                nodes: vec![Node {
                    name: "stale".into(),
                    subscription_id: Some(subscription_id),
                    ..Default::default()
                }],
                diagnostics: Vec::new(),
                result: tokio::sync::oneshot::channel().0,
            },
            &drain,
            &mut authorizations,
        )
        .await
    );
    assert!(
        cp.published()
            .load()
            .config
            .nodes
            .iter()
            .all(|node| node.name != "stale")
    );

    server.await.unwrap();
    assert_eq!(supervisor.shutdown().await.unwrap(), 0);
}

#[tokio::test]
async fn applied_reload_with_dropped_supervisor_handoff_stops_dispatch() {
    let mut cp = test_cp().await;
    let mut authorizations = crate::subscription::SubscriptionAuthorizations::new(&[]).unwrap();
    let subscription_id = uuid::Uuid::new_v4();
    let mut candidate = cp.published().load().config.as_ref().clone();
    candidate.subscriptions = vec![honk_config::subscription::Subscription {
        id: subscription_id,
        name: "lost-handoff".into(),
        url: "http://127.0.0.1:9".into(),
        update_interval: 0,
        ..Default::default()
    }];
    let (result, applied) = tokio::sync::oneshot::channel();
    drop(applied);

    assert!(
        !cp.dispatch_control_command(
            ControlCommand::ReloadConfig {
                request_id: 2,
                config: Box::new(candidate),
                diagnostics: Vec::new(),
                sources: None,
                expected_group_revision: None,
                result,
            },
            &DrainTracker::new(),
            &mut authorizations,
        )
        .await
    );
    assert!(authorizations.revision(subscription_id).is_some());
}

#[tokio::test]
async fn runtime_reload_shortcut_rejects_subscription_worker_changes() {
    let cp = test_cp().await;
    let mut candidate = cp.published().load().config.as_ref().clone();
    candidate.subscriptions = vec![honk_config::subscription::Subscription {
        id: uuid::Uuid::new_v4(),
        name: "bypass".into(),
        url: "http://127.0.0.1:9".into(),
        update_interval: 0,
        ..Default::default()
    }];

    assert!(
        !cp.reload_runtime_config(candidate, Default::default())
            .await
    );
    assert!(cp.published().load().config.subscriptions.is_empty());
}

#[test]
fn subscription_revision_is_not_reused_after_remove_and_readd() {
    let subscription = honk_config::subscription::Subscription {
        id: uuid::Uuid::new_v4(),
        name: "aba".into(),
        ..Default::default()
    };
    let mut authorizations =
        crate::subscription::SubscriptionAuthorizations::new(std::slice::from_ref(&subscription))
            .unwrap();
    let first_revision = authorizations.revision(subscription.id).unwrap();

    authorizations.publish(std::slice::from_ref(&subscription), &[]);
    authorizations.publish(&[], std::slice::from_ref(&subscription));

    assert_ne!(
        authorizations.revision(subscription.id).unwrap(),
        first_revision
    );
}

#[tokio::test]
async fn reload_clamps_dials_to_startup_descriptor_reservation() {
    let cp = test_cp().await;
    let ceiling = cp.resource_budget.transient_dials;
    let mut config = cp.published().load().config.as_ref().clone();
    config.global.max_concurrent_dials = usize::MAX;

    assert!(
        cp.apply_runtime_config(config, Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    assert_eq!(cp.published.load().runtime_registry.dial_limit(), ceiling);
}

/// A reload whose build phase fails (invalid upstream address) must abort
/// without touching the live config — the atomicity guarantee of the
/// two-phase apply.
#[tokio::test]
async fn build_failure_leaves_live_config_untouched() {
    let cp = test_cp().await;
    let before = cp.published().load().config.global.check_tolerance_ms;

    // An upstream with an empty address fails DnsEndpoint::parse during
    // build_dns_forwarder — the reload must abort before commit.
    let mut bad = Config::default();
    bad.global.check_tolerance_ms += 1;
    bad.dns.upstream = vec![honk_config::dns::DnsUpstream {
        name: "broken".into(),
        address: String::new(),
        protocol: honk_config::types::DnsProtocol::Udp,
        tls_server_name: None,
        outbound: None,
    }];

    let drain = DrainTracker::new();
    assert_eq!(
        cp.apply_runtime_config(bad, Default::default(), &drain)
            .await,
        ReloadOutcome::Rejected,
    );

    let after = cp.published().load().config.global.check_tolerance_ms;
    assert_eq!(before, after, "failed build must not swap the live config");
}

#[tokio::test]
async fn reload_cancels_initializing_generation_before_swap_and_keeps_ready_endpoint() {
    assert_reload_keeps_ready_endpoint(uuid::Uuid::from_u128(0x1ead9), "ready-node", false).await;
}

#[tokio::test]
async fn routing_change_without_direct_marks_keeps_ready_direct_endpoint() {
    assert_reload_keeps_ready_endpoint(honk_config::config::DIRECT_NODE_ID, "direct", true).await;
}

async fn assert_reload_keeps_ready_endpoint(
    node_id: uuid::Uuid,
    node_name: &str,
    change_routing: bool,
) {
    use honk_outbound::proxy::PacketTransport;
    use std::sync::Mutex;
    use tokio::sync::Notify;

    /// Minimal scripted transport local to this reload test so we can
    /// prove a real driver survives production cancel/reload.
    #[derive(Debug)]
    struct ReloadTestTransport {
        relay: std::net::SocketAddr,
        sent: Mutex<Vec<Vec<u8>>>,
        progress: Notify,
    }

    impl PacketTransport for ReloadTestTransport {
        fn relay_addr(&self) -> std::net::SocketAddr {
            self.relay
        }

        fn start_send<'a>(
            &'a self,
            send: honk_outbound::proxy::PacketSend<'a>,
        ) -> honk_outbound::proxy::SendUdpFuture<'a> {
            if send.current.is_some() {
                return honk_outbound::proxy::SendUdpFuture::Rejected(
                    honk_outbound::proxy::PacketRejection::Policy,
                );
            }
            honk_outbound::proxy::SendUdpFuture::stateful(async move {
                let data = send.data;
                self.sent.lock().unwrap().push(data.to_vec());
                self.progress.notify_waiters();
                Ok(())
            })
        }

        fn receive<'a>(
            &'a self,
            _slots: honk_outbound::proxy::PacketSlots<'a>,
        ) -> honk_outbound::proxy::RecvUdpFuture<'a> {
            honk_outbound::proxy::RecvUdpFuture::new(async move { std::future::pending().await })
        }
    }

    impl ReloadTestTransport {
        async fn wait_for_send_count(&self, count: usize) {
            loop {
                if self.sent.lock().unwrap().len() >= count {
                    return;
                }
                self.progress.notified().await;
            }
        }

        fn sent_packets(&self) -> Vec<Vec<u8>> {
            self.sent.lock().unwrap().clone()
        }
    }

    let cp = test_cp().await;
    let pool = cp.udp_pool.clone();
    let stats = Arc::new(StatsManager::new());
    let ready_client: std::net::SocketAddr = "10.0.0.1:53000".parse().unwrap();
    let initializing_client: std::net::SocketAddr = "10.0.0.2:53000".parse().unwrap();
    let dst: std::net::SocketAddr = "203.0.113.2:443".parse().unwrap();
    let relay: std::net::SocketAddr = "192.0.2.10:1080".parse().unwrap();

    let ready_permit = Arc::new(tokio::sync::Semaphore::new(1))
        .try_acquire_owned()
        .unwrap();
    let mut ready_lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        ready_client,
        dst,
        b"ready-first",
        ready_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("ready fixture must reserve an initializing entry"),
    };
    let transport = Arc::new(ReloadTestTransport {
        relay,
        sent: Mutex::new(Vec::new()),
        progress: Notify::new(),
    });
    let ready_endpoint = Arc::new(UdpEndpoint::new(
        transport.clone() as Arc<dyn PacketTransport>,
        relay,
        node_id,
    ));
    let queue_rx = ready_lease.take_queue_receiver().unwrap();
    let reply_socket = super::udp_endpoint::ReplySocket::loopback(ready_lease.scope()).await;
    let mut driver = pool.spawn_driver(
        honk_datapath::ScopeId::HOST,
        ready_client,
        dst,
        ready_lease.generation(),
        ready_lease.decision_token(),
        Arc::clone(&ready_endpoint),
        queue_rx,
        reply_socket,
        Arc::new(honk_outbound::alive::AliveDialerSet::new()),
        Arc::clone(&stats),
        stats.outbound_tracker(node_name, crate::stats::OutboundKind::Node),
    );
    tokio::time::timeout(std::time::Duration::from_secs(1), driver.wait_ready())
        .await
        .expect("driver must become ready")
        .unwrap();
    assert!(ready_lease.commit_ready(Arc::clone(&ready_endpoint)));
    driver
        .start(ready_lease.take_first().unwrap())
        .expect("driver start");
    tokio::time::timeout(std::time::Duration::from_secs(1), driver.wait_first_ack())
        .await
        .expect("driver must send the first packet")
        .unwrap();
    // Production drops a committed lease after the first-send ack; only
    // the Ready driver, not an initializer guard, survives into reload.
    drop(ready_lease);

    let init_permit = Arc::new(tokio::sync::Semaphore::new(1))
        .try_acquire_owned()
        .unwrap();
    let initializing_lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        initializing_client,
        dst,
        b"initializing",
        init_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("reload fixture must reserve an initializing entry"),
    };
    let mut cancellation = initializing_lease.cancellation();
    let initializer = tokio::spawn(async move {
        cancellation
            .changed()
            .await
            .expect("reload must broadcast initializer cancellation");
        drop(initializing_lease);
    });

    let mut new_config = Config::default();
    new_config.global.check_tolerance_ms += 1;
    if change_routing {
        new_config.routing.default_outbound = "block".into();
    }
    let drain = DrainTracker::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        cp.apply_runtime_config(new_config, Default::default(), &drain),
    )
    .await
    .expect("reload must complete");
    initializer.await.unwrap();
    assert!(
        pool.get(honk_datapath::ScopeId::HOST, initializing_client, dst)
            .is_none()
    );
    assert!(
        Arc::ptr_eq(
            &pool
                .get(honk_datapath::ScopeId::HOST, ready_client, dst)
                .unwrap(),
            &ready_endpoint
        ),
        "a reload without direct marks must not retire Ready endpoint drivers"
    );

    // After production reload cancellation the Ready driver must still
    // accept and deliver a steady packet (or at least enqueue+transport).
    let follower_permit = Arc::new(tokio::sync::Semaphore::new(1))
        .try_acquire_owned()
        .unwrap();
    assert!(matches!(
        pool.reserve_or_enqueue(
            honk_datapath::ScopeId::HOST,
            ready_client,
            dst,
            b"after-reload",
            follower_permit,
            &stats,
        ),
        EndpointReservation::Enqueued
    ));
    tokio::time::timeout(
        std::time::Duration::from_secs(1),
        transport.wait_for_send_count(2),
    )
    .await
    .expect("Ready endpoint driver must survive reload");
    assert_eq!(
        transport.sent_packets(),
        vec![b"ready-first".to_vec(), b"after-reload".to_vec()]
    );

    let replacement_permit = Arc::new(tokio::sync::Semaphore::new(1))
        .try_acquire_owned()
        .unwrap();
    assert!(matches!(
        pool.reserve_or_enqueue(
            honk_datapath::ScopeId::HOST,
            initializing_client,
            dst,
            b"next-generation",
            replacement_permit,
            &stats,
        ),
        EndpointReservation::Initializing(_)
    ));
    assert_eq!(
        cp.published().load().config.global.check_tolerance_ms,
        Config::default().global.check_tolerance_ms + 1
    );
    pool.remove(honk_datapath::ScopeId::HOST, ready_client, dst);
    pool.remove(honk_datapath::ScopeId::HOST, initializing_client, dst);
}

#[tokio::test(start_paused = true)]
async fn reload_timeout_keeps_runtime_and_restores_admission() {
    let cp = Arc::new(test_cp().await);
    let pool = cp.udp_pool.clone();
    let stats = Arc::new(StatsManager::new());
    let client: std::net::SocketAddr = "10.0.0.9:53000".parse().unwrap();
    let dst: std::net::SocketAddr = "203.0.113.9:443".parse().unwrap();
    let slow_permit = Arc::new(tokio::sync::Semaphore::new(1))
        .try_acquire_owned()
        .unwrap();
    let lease = match pool.reserve_or_enqueue(
        honk_datapath::ScopeId::HOST,
        client,
        dst,
        b"held",
        slow_permit,
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("timeout fixture must hold a real initializer lease"),
    };
    let mut cancellation = lease.cancellation();
    let before = cp.published().load().config.global.check_tolerance_ms;
    let mut next = Config::default();
    next.global.check_tolerance_ms += 1;
    let drain = Arc::new(DrainTracker::new());
    let reloading_cp = Arc::clone(&cp);
    let reloading_drain = Arc::clone(&drain);
    let reloader = tokio::spawn(async move {
        reloading_cp
            .apply_runtime_config(next, Default::default(), reloading_drain.as_ref())
            .await;
    });

    cancellation
        .changed()
        .await
        .expect("reload must cancel the held initializer before waiting");
    assert!(
        drain.should_reject(),
        "reload must fail closed while it waits"
    );
    tokio::time::advance(Duration::from_secs(5) + Duration::from_millis(1)).await;
    reloader.await.unwrap();

    assert_eq!(
        cp.published().load().config.global.check_tolerance_ms,
        before,
        "a timed-out initializer must prevent the runtime/config swap"
    );
    assert!(
        !drain.should_reject(),
        "an aborted reload must restore admission after its timeout"
    );
    assert_eq!(
        pool.len(),
        1,
        "the real initializer remains held until its owner drops it"
    );
    drop(lease);
    assert!(pool.is_empty());
}

#[cfg(target_os = "linux")]
pub(crate) async fn preregistered_packet_plane(
    config: Config,
    has_gateway_auxiliary: bool,
) -> ControlPlane {
    use crate::ebpf::userspace::UserspaceBackend;

    let backend = UserspaceBackend::new(
        Default::default(),
        Arc::new(parking_lot::RwLock::new(
            crate::ebpf::PnameSupport::Unavailable,
        )),
    );
    backend
        .set_gateway_auxiliary(has_gateway_auxiliary)
        .unwrap();
    let resolver = DnsResolver::new(&config.dns).unwrap();
    let forwarder = resolver.service().resources();
    let router = Router::from_config(&config.routing).unwrap();
    let mut cp = ControlPlane::new_with_dns(
        config,
        Box::new(backend),
        router,
        Arc::new(ProxyRegistry::default_resolver().unwrap()),
        forwarder,
    )
    .unwrap();
    cp.set_mode_state(Arc::new(parking_lot::RwLock::new(
        crate::mode::ModeState::new("Rule", "Proxy"),
    )));
    cp.start_datapath_flags_coordinator().unwrap();
    cp.initialize_datapath_flags(false, false).await.unwrap();
    cp
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn auxiliary_reload_is_fenced_before_publisher_registration() {
    use crate::ebpf::userspace::GatewayReload;

    // Host's required socket mark cannot share a process with optional marking.
    let cases: &[(&str, bool)] = if cfg!(feature = "packet-ebpf")
        && !crate::test_support::run_exact_in_child(
            "HONK_PREREGISTERED_HOST_CHILD",
            "control::reload_tests::auxiliary_reload_is_fenced_before_publisher_registration",
        ) {
        &[("host: eth0", true)]
    } else {
        &[("lan: dut0, wg0?", true), ("lan: dut0", false)]
    };
    for &(ports, has_gateway_auxiliary) in cases {
        let source = format!(
            "global {{ nfqueue_enable: false\n dial_mode: ip }}\ndatapath {{ xdp {{\n dns_projection: false\n {ports}\n}} }}\nrouting {{ fallback: direct }}"
        );
        let config = honk_config::parser::parse_dae_config(&source).unwrap();
        let cp = preregistered_packet_plane(config, has_gateway_auxiliary).await;
        let drain = DrainTracker::new();
        let mut next = cp.published.load().config.as_ref().clone();
        next.global.check_tolerance_ms += 1;
        assert!(matches!(
            cp.apply_runtime_config(next, Default::default(), &drain)
                .await,
            ReloadOutcome::Committed { .. }
        ));
        let current = cp.published.load();
        cp.ebpf
            .write()
            .await
            .userspace_mut()
            .unwrap()
            .pause_gateway_auxiliary();
        let outcome = cp
            .apply_runtime_config(current.config.as_ref().clone(), Default::default(), &drain)
            .await;
        assert_eq!(
            outcome,
            if has_gateway_auxiliary {
                ReloadOutcome::Rejected
            } else {
                ReloadOutcome::Noop {
                    generation: current.generation,
                }
            }
        );
        assert_eq!(cp.published.load().generation, current.generation);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn canceled_auxiliary_reload_recovers_the_canonical_config_before_and_after_commit() {
    use honk_config::datapath::LanInterface;
    let mut config = polling_config();
    config
        .datapath
        .as_mut()
        .unwrap()
        .xdp_mut()
        .unwrap()
        .lan
        .push(LanInterface {
            name: "wg0".into(),
            optional: true,
        });
    let mut cp = preregistered_packet_plane(config, true).await;
    let before_root = Arc::new(tokio::sync::RwLock::new(()));
    cp.before_root = Some(Arc::clone(&before_root));
    let drain = DrainTracker::new();
    for after_commit in [false, true] {
        let baseline = cp.published.load().generation;
        let mut next = cp.published.load().config.as_ref().clone();
        next.global.check_tolerance_ms += 1;
        let router = before_root.read().await;
        let mut reload = Box::pin(cp.apply_runtime_config(next, Default::default(), &drain));
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while before_root.try_read().is_ok() {
                tokio::select! { result = &mut reload => panic!("reload ended before commit: {result:?}"), () = tokio::task::yield_now() => {} }
            }
            if after_commit {
                let before = cp.ebpf.read().await;
                drop(router);
                while cp.ebpf.try_read().is_ok() {
                    tokio::select! { result = &mut reload => panic!("reload ended before backend commit: {result:?}"), () = tokio::task::yield_now() => {} }
                }
                let mut after = Box::pin(cp.ebpf.read());
                assert!(futures::poll!(&mut after).is_pending());
                drop(before);
                let _hold_final_flags = tokio::select! {
                    result = &mut reload => panic!("reload escaped queued reader: {result:?}"), reader = after => reader,
                };
                assert_eq!(cp.published.load().generation, baseline + 1);
                assert!(futures::poll!(&mut reload).is_pending());
            }
            drop(reload);
        }).await.unwrap();
        let committed = cp.published.load().config.as_ref().clone();
        let generation = cp.published.load().generation;
        assert_eq!(generation, baseline + u64::from(after_commit));
        assert!(!cp.is_datapath_healthy());
        assert!(drain.should_reject() && cp.drain_tracker.should_reject());
        assert_eq!(
            cp.apply_runtime_config(committed.clone(), Default::default(), &drain)
                .await,
            ReloadOutcome::Committed {
                generation: generation + 1
            }
        );
        assert!(cp.is_datapath_healthy());
        assert!(!drain.should_reject() && !cp.drain_tracker.should_reject());
        assert_eq!(
            cp.apply_runtime_config(committed, Default::default(), &drain)
                .await,
            ReloadOutcome::Noop {
                generation: generation + 1
            }
        );
    }
    {
        use crate::ebpf::userspace::GatewayReload;

        let current = cp.published.load().config.as_ref().clone();
        let flags = cp.datapath_flags.get().unwrap();
        *cp.mode_state.as_ref().unwrap().write() = crate::mode::ModeState::native();
        flags
            .set_clash_mode("Direct", &current, &Default::default())
            .await
            .unwrap();
        let before = flags.snapshot();
        let mut ebpf = cp.ebpf.write().await;
        let before_flags = ebpf.mode_flags().unwrap();
        ebpf.userspace_mut().unwrap().pause_gateway_auxiliary();
        drop(ebpf);
        assert_eq!(
            cp.apply_runtime_config(current, Default::default(), &drain)
                .await,
            ReloadOutcome::Rejected
        );
        assert_eq!(
            flags.snapshot(),
            before,
            "rejected source activation changed the native override or revision"
        );
        assert_eq!(cp.ebpf.read().await.mode_flags().unwrap(), before_flags);
    }
}

/// A non-routing reload publishes a fresh DNS generation without rewriting
/// the static routing bank or retaining its generation-owned upstream pool.
#[tokio::test]
async fn stale_partial_rebuild_cannot_overwrite_a_full_reload() {
    let cp = test_cp().await;
    let before = cp.published.load();
    let mut full = (*before.config).clone();
    full.global.check_tolerance_ms += 1;
    let writer = cp.reload_lock.lock().await;
    let mut replace = Box::pin(cp.reload_runtime_config(full, Default::default()));
    let mut rebind = Box::pin(cp.reload_group_manager(&before.config, Arc::clone(&before.config)));
    assert!(futures::poll!(&mut replace).is_pending());
    assert!(futures::poll!(&mut rebind).is_pending());
    drop(writer);
    let (replaced, rebound) = tokio::join!(replace, rebind);
    assert!(replaced && rebound.is_err());
    let committed = cp.published.load();
    assert_eq!(
        committed.config.global.check_tolerance_ms,
        before.config.global.check_tolerance_ms + 1
    );
    assert!(
        cp.reload_runtime_config((*committed.config).clone(), Default::default())
            .await
    );
    assert!(Arc::ptr_eq(&committed, &cp.published.load()));
    let weak = cp.published.downgrade();
    assert!(cp.stop_selector_warm_coordinator().await);
    assert!(cp.stop_udp_warm_coordinator().await);
    drop(cp);
    assert!(
        weak.upgrade().is_none(),
        "retaining both managers must not retain publication authority"
    );
}

#[tokio::test]
async fn valid_reload_commits() {
    let expected_tolerance = Config::default().global.check_tolerance_ms + 1;
    let cp = test_cp().await;
    let before_routing_generation = cp.ebpf.read().await.active_routing_slot().unwrap();
    let before_runtime = cp.dns_controller.runtime_provider().current();
    let cache = before_runtime.cache();
    let before_forwarder = Arc::clone(before_runtime.resources());
    let before_dns_router = before_forwarder.pipeline.clone();
    let before_upstream_pool = Arc::clone(&before_forwarder.pool);
    assert_eq!(before_runtime.routing_projection().generation(), 0);
    drop(before_runtime);

    let mut good = Config::default();
    good.global.check_tolerance_ms = expected_tolerance;
    assert!(
        cp.apply_runtime_config(good, Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );

    assert_eq!(
        cp.published().load().config.global.check_tolerance_ms,
        expected_tolerance,
        "valid reload should swap the live config"
    );
    assert_eq!(
        cp.ebpf.read().await.active_routing_slot().unwrap(),
        before_routing_generation,
    );
    let after_runtime = cp.dns_controller.runtime_provider().current();
    let after_forwarder = Arc::clone(after_runtime.resources());
    assert!(Arc::ptr_eq(&after_runtime.cache(), &cache));
    assert_eq!(after_runtime.routing_projection().generation(), 1);
    assert!(!Arc::ptr_eq(&before_forwarder, &after_forwarder));
    assert!(Arc::ptr_eq(
        &before_dns_router,
        &after_forwarder.pipeline.clone()
    ));
    assert!(!Arc::ptr_eq(&before_upstream_pool, &after_forwarder.pool));
}

#[tokio::test]
async fn identical_effective_reload_retains_runtime_identity_and_writes_nothing() {
    let cp = test_cp().await;
    assert!(
        cp.apply_runtime_config(Config::default(), Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    let config = cp.published().load().config.as_ref().clone();
    let dns_generation = cp
        .dns_controller
        .runtime_provider()
        .current_generation()
        .get();
    let routing_generation = cp.ebpf.read().await.active_routing_slot().unwrap();
    let forwarder = cp.dns_controller.resources();
    let cache = forwarder.cache.clone();
    let group_manager = cp.published.load().group_manager.clone();
    let runtime_registry = cp.published.load().runtime_registry.clone();
    let routing_plan = cp.active_routing_plan.read().plan.clone();
    cp.ebpf.write().await.clear_datapath_flags_write_log();
    let drain = DrainTracker::new();

    assert_eq!(
        cp.apply_runtime_config(config, Default::default(), &drain)
            .await,
        ReloadOutcome::Noop {
            generation: dns_generation
        }
    );

    assert_eq!(
        cp.dns_controller
            .runtime_provider()
            .current_generation()
            .get(),
        dns_generation
    );
    assert_eq!(
        cp.ebpf.read().await.active_routing_slot().unwrap(),
        routing_generation
    );
    assert!(cp.ebpf.read().await.datapath_flags_write_log().is_empty());
    assert!(Arc::ptr_eq(&cp.dns_controller.resources(), &forwarder));
    assert!(Arc::ptr_eq(
        &cp.dns_controller.resources().cache.clone(),
        &cache
    ));
    assert!(Arc::ptr_eq(
        &cp.published.load().group_manager.clone(),
        &group_manager
    ));
    assert!(Arc::ptr_eq(
        &cp.published.load().runtime_registry.clone(),
        &runtime_registry
    ));
    assert!(Arc::ptr_eq(
        &cp.active_routing_plan.read().plan,
        &routing_plan
    ));
    assert!(!drain.should_reject());
}

#[tokio::test]
async fn accepted_noop_activation_clears_automatic_pins_and_keeps_selector_choices() {
    use honk_outbound::group::{SelectionNetwork, SelectorMember, SelectorNetworks};
    let cp = test_cp().await;
    let mut config = cp.published.load().config.as_ref().clone();
    config.ensure_builtin_nodes();
    config.nodes = [("a", 9), ("b", 10)]
        .map(|(name, port)| canonical_socks5(name, "127.0.0.1", port, None))
        .to_vec();
    config.groups = [
        ("auto", GroupPolicy::URLTest),
        ("sel", GroupPolicy::Selector),
    ]
    .map(|(name, policy)| Group {
        name: name.into(),
        nodes: config.nodes.iter().map(|node| node.id).collect(),
        policy,
        ..Default::default()
    })
    .to_vec();
    assert!(
        cp.apply_runtime_config(config, Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    let accepted = cp.published.load().config.as_ref().clone();
    let manager = cp.published.load().group_manager.clone();
    manager
        .publish_override(
            "auto",
            &SelectorMember::Node(accepted.nodes[1].id),
            SelectorNetworks::Both,
        )
        .unwrap()
        .run_callbacks();
    manager
        .set_selector_choice("sel", "b", SelectorNetworks::Both)
        .unwrap();
    assert!(manager.has_override("auto", SelectionNetwork::Tcp));

    let generation = cp
        .dns_controller
        .runtime_provider()
        .current_generation()
        .get();
    assert_eq!(
        cp.apply_runtime_config(accepted, Default::default(), &DrainTracker::new())
            .await,
        ReloadOutcome::Noop { generation }
    );

    assert!(Arc::ptr_eq(
        &cp.published.load().group_manager.clone(),
        &manager
    ));
    for network in [SelectionNetwork::Tcp, SelectionNetwork::Udp] {
        assert!(!manager.has_override("auto", network));
        assert_eq!(
            manager.get_selector_choice("sel", network).as_deref(),
            Some("b")
        );
    }
}

#[tokio::test]
async fn reload_preserves_group_identity_by_name_not_position() {
    let cp = test_cp().await;
    let mut config = cp.published.load().config.as_ref().clone();
    config.ensure_builtin_nodes();
    config.groups = ["alpha", "beta"]
        .into_iter()
        .map(|name| Group {
            name: name.into(),
            nodes: vec![honk_config::config::DIRECT_NODE_ID],
            ..Default::default()
        })
        .collect();
    assert!(
        cp.apply_runtime_config(config, Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    let original = cp.published.load().config.as_ref().clone();
    let captured = crate::connection_tracker::captured_groups(
        &["alpha".into(), "beta".into(), "direct".into()],
        "direct",
        &original,
        None,
    );
    assert_eq!(
        captured,
        original
            .groups
            .iter()
            .map(|group| group.id.to_string())
            .collect::<Vec<_>>()
    );

    for change in 0..4 {
        let before = cp.published.load().config.as_ref().clone();
        let mut candidate = before.clone();
        for group in &mut candidate.groups {
            group.id = uuid::Uuid::new_v4();
            group.created_at += chrono::Duration::seconds(1);
        }
        match change {
            0 => candidate.groups.swap(0, 1),
            1 => candidate.groups.insert(
                0,
                Group {
                    name: "inserted".into(),
                    nodes: vec![honk_config::config::DIRECT_NODE_ID],
                    ..Default::default()
                },
            ),
            2 => candidate.groups.retain(|group| group.name != "beta"),
            3 => {
                let group = candidate
                    .groups
                    .iter_mut()
                    .find(|group| group.name == "alpha")
                    .unwrap();
                group.id = original.groups[0].id;
                group.name = "renamed".into();
            }
            _ => unreachable!(),
        }
        assert!(
            cp.apply_runtime_config(candidate, Default::default(), &DrainTracker::new())
                .await
                .accepted()
        );
        let accepted = cp.published.load().config.as_ref().clone();
        for group in &accepted.groups {
            if let Some(previous) = before
                .groups
                .iter()
                .find(|previous| previous.name == group.name)
            {
                assert_eq!(group.id, previous.id);
                assert_eq!(group.created_at, previous.created_at);
            } else {
                assert!(before.groups.iter().all(|previous| previous.id != group.id));
                assert!(!captured.contains(&group.id.to_string()));
            }
        }
        for name in ["alpha", "beta"] {
            let current = crate::connection_tracker::captured_groups(
                &[name.into(), "direct".into()],
                "direct",
                &accepted,
                None,
            );
            let expected = original
                .groups
                .iter()
                .find(|group| group.name == name)
                .unwrap()
                .id
                .to_string();
            if accepted.groups.iter().any(|group| group.name == name) {
                assert_eq!(current, vec![expected]);
            } else {
                assert!(current.is_empty());
                assert!(
                    accepted
                        .groups
                        .iter()
                        .all(|group| group.id.to_string() != expected)
                );
            }
        }
        let generation = cp
            .dns_controller
            .runtime_provider()
            .current_generation()
            .get();
        let mut reparsed = accepted.clone();
        for group in &mut reparsed.groups {
            group.id = uuid::Uuid::new_v4();
            group.created_at += chrono::Duration::seconds(1);
        }
        assert_eq!(
            cp.apply_runtime_config(reparsed, Default::default(), &DrainTracker::new())
                .await,
            ReloadOutcome::Noop { generation }
        );
        assert_eq!(cp.published.load().config.groups, accepted.groups);
    }
}

#[tokio::test]
async fn reordered_groups_interrupt_only_their_captured_tcp_owner_without_native()
-> anyhow::Result<()> {
    interrupt_captured_group(false).await
}

#[tokio::test]
async fn probes_and_interrupts_keep_the_published_catalog_until_cutover() -> anyhow::Result<()> {
    interrupt_captured_group(true).await
}

async fn interrupt_captured_group(attach: bool) -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut cp = test_cp().await;
        let mut config = cp.published.load().config.as_ref().clone();
        config.ensure_builtin_nodes();
        config.global.dial_mode = "ip".into();
        config.routing.default_outbound = "alpha".into();
        config.groups = ["alpha", "beta"]
            .into_iter()
            .map(|name| Group {
                name: name.into(),
                nodes: vec![
                    honk_config::config::DIRECT_NODE_ID,
                    honk_config::config::BLOCK_NODE_ID,
                ],
                default: Some("direct".into()),
                interrupt_connections: true,
                ..Default::default()
            })
            .collect();
        assert!(
            cp.apply_runtime_config(config.clone(), Default::default(), &DrainTracker::new())
                .await
                .accepted()
        );
        let native = if attach {
            Some(crate::observe::test_support::attach(&mut cp).await)
        } else {
            None
        };
        let captured = cp.published.load();
        cp.reload_group_manager(&captured.config, Arc::clone(&captured.config))
            .await?;
        let rebound = cp.published.load();
        assert_eq!(captured.generation, rebound.generation);
        assert!(!Arc::ptr_eq(
            &captured.group_manager,
            &rebound.group_manager
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let destination = listener.local_addr()?;
        let mut client = TcpStream::connect(destination).await?;
        let (accepted, source) = listener.accept().await?;
        let handle = cp.spawn_handle();
        let retirement = crate::control::tests::support::TestRetirement::start(&handle);
        crate::control::tests::store_active_tcp_flow(&handle, destination, source).await?;
        let worker = handle.clone();
        let task = tokio::spawn(async move { worker.serve_connection(accepted, source).await });
        let (mut upstream, _) = listener.accept().await?;
        client.write_all(b"live").await?;
        let mut bytes = [0; 4];
        upstream.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"live");
        let current = cp.published.load();
        let alpha = current.catalog.as_deref().map_or_else(
            || current.config.groups[0].id.to_string(),
            |c| c.groups["alpha"].clone(),
        );
        assert_eq!(
            handle
                .connection_tracker
                .snapshot_group(&alpha, Some("tcp"))
                .len(),
            1
        );
        // Resume the old callback after its owner check, with a live TCP owner from the replacement.
        interrupt_captured_owners(
            &captured,
            &cp.published.downgrade(),
            &handle.connection_tracker,
            "alpha",
            honk_outbound::group::SelectionNetwork::Tcp,
        );
        client.write_all(b"safe").await?;
        upstream.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"safe");
        config.groups.swap(0, 1);
        assert!(
            cp.apply_runtime_config(config, Default::default(), &DrainTracker::new())
                .await
                .accepted()
        );
        let manager = cp.published.load().group_manager.clone();
        if let Some(native) = native {
            native.catalog.install(&Config::default());
            let probes = cp.alive_set.url_members_for("alpha");
            assert_eq!(probes.len(), 2);
            for member in probes {
                let context = member.native.unwrap();
                assert_eq!(context.group_id.to_string(), alpha);
                assert_eq!(context.member_id, member.leaf);
            }
        }
        manager
            .set_selector_choice(
                "beta",
                "block",
                honk_outbound::group::SelectorNetworks::Both,
            )
            .unwrap();
        client.write_all(b"kept").await?;
        upstream.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"kept");
        manager
            .set_selector_choice(
                "alpha",
                "block",
                honk_outbound::group::SelectorNetworks::Both,
            )
            .unwrap();
        assert_eq!(client.read(&mut bytes).await?, 0);
        assert_eq!(upstream.read(&mut bytes).await?, 0);
        task.await??;
        assert!(handle.connection_tracker.snapshot().is_empty());
        retirement.join(&handle).await?;
        Ok::<_, anyhow::Error>(())
    })
    .await?
}

#[tokio::test(start_paused = true)]
async fn native_dns_selection_keeps_catalog_ownership_across_reload_and_rejection() {
    async fn observed_selection(
        native: &crate::observe::Observation,
        lease: &crate::dns::runtime::RuntimeLease,
        config: &Config,
        manager: &GroupManager,
        active_generation: u64,
    ) -> (u64, String) {
        let flow = Arc::new(
            native
                .flows
                .begin(
                    crate::observe::vocab::Network::Tcp,
                    "127.0.0.1:31000".parse().unwrap(),
                    "192.0.2.17:443".parse().unwrap(),
                )
                .unwrap(),
        );
        let observer = flow
            .observer(active_generation, None, "dial_target")
            .unwrap();
        observer
            .scope(async {
                let service = crate::observe::DnsObserver::default();
                service.attach(&native.dns);
                service
                    .run(
                        Some(lease),
                        std::pin::pin!(async {
                            let observer =
                                honk_outbound::runtime::flow_observation::current().unwrap();
                            let plan = observer.sync_scope(|| {
                                resolve_outbound_plan_for_target(
                                    config,
                                    manager,
                                    "catalog-root",
                                    &score_reload_context(),
                                    OutboundConstraint::Any,
                                )
                            });
                            let selections = crate::observe::flows::dns::selection_evaluated(
                                plan.observation.as_deref(),
                            );
                            assert_eq!(
                                selections[0].member_id.as_deref(),
                                Some(honk_config::config::DIRECT_NODE_ID.to_string().as_str()),
                            );
                            (
                                observer.context().generation,
                                selections[0].group_id.clone(),
                            )
                        }),
                    )
                    .await
            })
            .await
            .unwrap()
    }

    let mut config = Config::default();
    config.ensure_builtin_nodes();
    config.global.nfqueue_enable = false;
    config.experimental.native_api.enabled = true;
    config.experimental.native_api.allow_anonymous_loopback = true;
    config.groups.push(honk_config::group::Group {
        name: "catalog-root".into(),
        nodes: vec![
            honk_config::config::DIRECT_NODE_ID,
            honk_config::config::BLOCK_NODE_ID,
        ],
        ..Default::default()
    });
    let mut cp = control_plane(config.clone());
    let native = crate::observe::test_support::attach(&mut cp).await;
    let native = &*native;
    native.flows.set_recording(true);
    let provider = cp.dns_controller.runtime_provider();
    let old_lease = provider.try_acquire().unwrap();
    let old_manager = cp.published.load().group_manager.clone();
    let old_id = native.catalog.snapshot().groups["catalog-root"].clone();
    assert_eq!(
        observed_selection(native, &old_lease, &config, &old_manager, 0).await,
        (0, old_id.clone()),
    );
    config.global.check_tolerance_ms += 1;
    assert!(
        cp.apply_runtime_config(config.clone(), Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    let unchanged_generation = provider.current_generation().get();
    assert_eq!(
        cp.apply_runtime_config(config.clone(), Default::default(), &DrainTracker::new())
            .await,
        ReloadOutcome::Noop {
            generation: unchanged_generation
        },
    );

    let mut removed = config.clone();
    removed.groups.clear();
    assert!(
        cp.apply_runtime_config(removed.clone(), Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    assert!(
        cp.apply_runtime_config(config.clone(), Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    let active_generation = provider.current_generation().get();
    let current_lease = provider.try_acquire().unwrap();
    let current_manager = cp.published.load().group_manager.clone();
    let current_id = native.catalog.snapshot().groups["catalog-root"].clone();
    assert_ne!(current_id, old_id);
    assert_eq!(
        observed_selection(native, &old_lease, &config, &old_manager, active_generation).await,
        (0, old_id),
    );
    assert_eq!(
        observed_selection(
            native,
            &current_lease,
            &config,
            &current_manager,
            active_generation
        )
        .await,
        (active_generation, current_id.clone()),
    );

    removed.routing = changed_routing_config().routing;
    cp.ebpf
        .write()
        .await
        .inject_routing_fault(RoutingPushPhase::Root, 1)
        .unwrap();
    assert_eq!(
        cp.apply_runtime_config(removed, Default::default(), &DrainTracker::new())
            .await,
        ReloadOutcome::Rejected,
    );
    assert_eq!(
        observed_selection(
            native,
            &current_lease,
            &config,
            &current_manager,
            active_generation
        )
        .await,
        (active_generation, current_id),
    );
    assert_eq!(provider.current_generation().get(), active_generation);
    drop(old_lease);
    drop(current_lease);
    provider.shutdown().await;
}

#[tokio::test]
async fn semantic_domain_reload_replaces_matching_predicates() {
    let cp = test_cp().await;
    let mut config = changed_routing_config();
    config.routing.rules[0].outbound =
        honk_config::routing::RoutingOutbound::Simple("block".into());
    config.routing.rules[0].condition.domain = vec!["first.example".into()];
    assert!(
        cp.apply_runtime_config(config.clone(), Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    let mut connection = crate::routing::ConnectionInfo {
        domain: Some("first.example".into()),
        dst_ip: "192.0.2.1".parse().unwrap(),
        dst_port: 443,
        src_ip: "198.51.100.1".parse().unwrap(),
        src_port: 41000,
        protocol: "tcp",
        process_name: None,
        mac: None,
        dscp: None,
    };
    let first = cp.published.load().router.route(&connection).to_owned();
    assert_eq!(first, "block");
    config.routing.rules[0].condition.domain = vec!["second.example".into()];
    assert!(
        cp.apply_runtime_config(config, Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    let router = cp.published.load().router.clone();
    assert_eq!(router.route(&connection), router.fallback().outbound);
    connection.domain = Some("second.example".into());
    assert_eq!(router.route(&connection), first);
}

#[tokio::test]
async fn normalized_routing_reload_preserves_sniff_only_facts() {
    let cp = test_cp().await;
    let mut config = changed_routing_config();
    config.routing.rules[0].condition.domain = vec!["sniff-only.example".into()];
    config.routing.rules[0].condition.process_name = vec!["abcdefghijklmnop".into()];
    assert!(
        cp.apply_runtime_config(config.clone(), Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    let positive = crate::ebpf::maps::ip_addr_to_lpm_key("192.0.2.31".parse().unwrap());
    let negative = crate::ebpf::maps::ip_addr_to_lpm_key("192.0.2.32".parse().unwrap());
    let bitmap = cp
        .published
        .load()
        .router
        .domain_bitmap("sniff-only.example")
        .unwrap();
    let zero = honk_ebpf_common::DomainRouting::default();
    let expected = vec![
        (crate::ebpf::maps::lpm_key_bytes(&positive), bitmap.bitmap),
        (crate::ebpf::maps::lpm_key_bytes(&negative), zero.bitmap),
    ];
    let facts = |backend: &dyn crate::ebpf::PolicyBackend| {
        backend
            .projection_map_snapshot()
            .into_iter()
            .map(|(key, value)| (key, value.bitmap))
            .collect::<Vec<_>>()
    };
    let active_slot = {
        let mut backend = cp.ebpf.write().await;
        backend.add_domain_ip_bitmap(&positive, &bitmap).unwrap();
        backend.add_domain_ip_bitmap(&negative, &zero).unwrap();
        assert_eq!(facts(backend.as_ref()), expected);
        backend.active_routing_slot().unwrap()
    };

    config.routing.rules[0].condition.process_name = vec!["abcdefghijklmnoX".into()];
    assert!(
        cp.apply_runtime_config(config.clone(), Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    assert_eq!(
        cp.published.load().config.routing.rules[0]
            .condition
            .process_name,
        config.routing.rules[0].condition.process_name
    );
    {
        let backend = cp.ebpf.read().await;
        assert_eq!(backend.active_routing_slot().unwrap(), active_slot);
        assert_eq!(facts(backend.as_ref()), expected);
    }

    config.routing.rules[0].condition.domain = vec!["changed.example".into()];
    assert!(
        cp.apply_runtime_config(config, Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    let backend = cp.ebpf.read().await;
    assert_ne!(backend.active_routing_slot().unwrap(), active_slot);
    assert!(backend.projection_map_snapshot().is_empty());
}

#[tokio::test]
async fn subscription_merge_drops_only_nodes_named_like_a_group() {
    let provider = honk_config::subscription::Subscription {
        name: "provider".into(),
        url: "http://127.0.0.1:1080/sub".into(),
        ..Default::default()
    };
    let mut initial = Config::default();
    initial.global.nfqueue_enable = false;
    initial.groups.push(honk_config::node::Group {
        name: "Proxy".into(),
        ..Default::default()
    });
    initial.subscriptions.push(provider.clone());
    let cp = control_plane(initial);
    let nodes = [
        "socks5://127.0.0.1:1080#Proxy",
        "socks5://127.0.0.1:1081#own",
    ]
    .map(|link| Node::from_share_link(link).unwrap());
    cp.merge_subscription_nodes(provider.id, nodes.into(), Vec::new())
        .await;

    let active = cp.published.load().config.clone();
    let own: Vec<_> = active
        .nodes
        .iter()
        .filter(|node| node.subscription_id == Some(provider.id))
        .collect();
    assert_eq!(
        own.iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        ["own"]
    );
    assert_eq!(active.groups[0].nodes, [own[0].id]);
}

#[tokio::test]
async fn identical_subscription_merge_skips_runtime_generation() {
    let subscription_id = uuid::Uuid::new_v4();
    let mut node = Node {
        name: "subscription-node".into(),
        outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Socks5),
        address: "127.0.0.1:1080".into(),
        host: "127.0.0.1".into(),
        port: 1080,
        subscription_id: Some(subscription_id),
        ..Default::default()
    };
    node.id = node.derive_id();

    let cp = test_cp().await;
    let mut initial = Config::default();
    initial.nodes.push(node.clone());
    assert!(
        cp.apply_runtime_config(initial, Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    let before = cp
        .dns_controller
        .runtime_provider()
        .current_generation()
        .get();

    let mut fetched = node;
    fetched.created_at += chrono::Duration::seconds(1);
    fetched.updated_at += chrono::Duration::seconds(1);
    cp.merge_subscription_nodes(subscription_id, vec![fetched], Vec::new())
        .await;

    assert_eq!(
        cp.dns_controller
            .runtime_provider()
            .current_generation()
            .get(),
        before,
        "identical effective subscription data must not publish a generation"
    );
}

#[tokio::test]
async fn changed_hosts_file_rebuilds_reload_snapshot() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("hosts.rules");
    std::fs::write(&path, "full:reload.invalid 192.0.2.1\n").unwrap();
    let cp = test_cp().await;
    let mut config = Config::default();
    config.dns.hosts = vec![path.to_string_lossy().into_owned()];

    assert!(
        cp.apply_runtime_config(config.clone(), Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    let first_forwarder = cp.dns_controller.resources();
    let first = first_forwarder.hosts_digest;
    let first_policy = first_forwarder.pipeline.policy;
    let cache = first_forwarder.cache.clone();

    std::fs::write(&path, "full:reload.invalid 192.0.2.2\n").unwrap();
    assert!(
        cp.apply_runtime_config(config, Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    let second_forwarder = cp.dns_controller.resources();
    let second = second_forwarder.hosts_digest;

    assert_ne!(first, second);
    assert!(!Arc::ptr_eq(
        &first_forwarder.pipeline,
        &second_forwarder.pipeline
    ));
    assert_ne!(first_policy, second_forwarder.pipeline.policy);
    assert!(Arc::ptr_eq(&cache, &second_forwarder.cache.clone()));
}

#[tokio::test]
async fn client_subnet_reload_injects_upstream_query() {
    let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let cp = test_cp().await;
    let mut replacement = Config::default();
    replacement.dns.client_subnet = "198.51.100.9/24".into();
    replacement.dns.cache.enabled = false;
    replacement.dns.upstream[0].address = upstream.local_addr().unwrap().to_string();

    assert!(
        cp.apply_runtime_config(replacement, Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    let config = cp.published().load().config.clone();
    assert_eq!(
        config.dns.effective_client_subnet().unwrap(),
        Some("198.51.100.0/24".parse().unwrap())
    );
    let expected = crate::dns::DnsResources::for_config(&config.dns).unwrap();
    let runtime = cp.dns_controller.runtime_provider().current();
    assert_eq!(
        runtime.resources().pipeline.policy,
        expected.pipeline.policy
    );
    let forwarder = runtime.resources().clone();
    drop(runtime);

    let query = honk_dns::wire::build_dns_query("example.com", 1);
    let resolve = tokio::spawn(async move {
        crate::dns::fixtures::run(&forwarder, &query)
            .await
            .map(|o| o.rendered)
    });
    let mut wire = [0_u8; 512];
    let (length, peer) =
        tokio::time::timeout(Duration::from_secs(1), upstream.recv_from(&mut wire))
            .await
            .expect("reloaded upstream did not receive query")
            .unwrap();
    assert_eq!(
        &wire[length - 11..length],
        &[0, 8, 0, 7, 0, 1, 24, 0, 198, 51, 100]
    );

    let mut response = wire[..length].to_vec();
    response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    upstream.send_to(&response, peer).await.unwrap();
    let response = resolve.await.unwrap().unwrap();
    assert_eq!(&response[10..12], &[0, 0]);
}

#[tokio::test]
async fn routing_push_failure_keeps_active_policy_and_userspace_generation() {
    let cp = test_cp().await;
    cp.ebpf
        .write()
        .await
        .inject_routing_fault(RoutingPushPhase::Root, 1)
        .unwrap();
    let mut replacement = changed_routing_config();
    replacement.global.check_tolerance_ms += 1;

    assert_eq!(
        cp.apply_runtime_config(replacement, Default::default(), &DrainTracker::new())
            .await,
        ReloadOutcome::Rejected
    );

    assert_eq!(
        cp.published().load().config.global.check_tolerance_ms,
        Config::default().global.check_tolerance_ms,
    );
    assert!(cp.is_datapath_healthy());
    assert!(!cp.drain_tracker.should_reject());
}

#[tokio::test]
async fn domain_route_staging_failure_keeps_the_active_generation() {
    let cp = test_cp().await;
    let before = cp.ebpf.read().await.active_routing_slot().unwrap();
    cp.ebpf
        .write()
        .await
        .inject_routing_fault(RoutingPushPhase::DomainRouting, 1)
        .unwrap();
    let mut replacement = changed_routing_config();
    replacement.global.check_tolerance_ms += 1;

    assert_eq!(
        cp.apply_runtime_config(replacement, Default::default(), &DrainTracker::new())
            .await,
        ReloadOutcome::Rejected
    );
    assert_eq!(cp.ebpf.read().await.active_routing_slot().unwrap(), before);
    assert_eq!(
        cp.published().load().config.global.check_tolerance_ms,
        Config::default().global.check_tolerance_ms,
    );
    assert!(cp.is_datapath_healthy());
    assert!(!cp.drain_tracker.should_reject());
}

#[tokio::test]
async fn repeated_publication_failures_preserve_serving_generation() {
    let cp = test_cp().await;
    let active = cp.ebpf.read().await.active_routing_slot().unwrap();
    cp.ebpf
        .write()
        .await
        .inject_routing_fault(RoutingPushPhase::Root, 2)
        .unwrap();
    let mut replacement = changed_routing_config();
    replacement.global.check_tolerance_ms += 1;
    for _ in 0..2 {
        let drain = DrainTracker::new();
        assert!(
            !cp.apply_runtime_config(replacement.clone(), Default::default(), &drain)
                .await
                .accepted()
        );
        assert!(cp.is_datapath_healthy());
        assert!(!drain.should_reject());
        assert!(!cp.drain_tracker.should_reject());
        assert_eq!(cp.ebpf.read().await.active_routing_slot().unwrap(), active);
        assert_eq!(
            cp.published.load().config.global.check_tolerance_ms,
            Config::default().global.check_tolerance_ms
        );
    }
    assert!(
        cp.apply_runtime_config(
            replacement.clone(),
            Default::default(),
            &DrainTracker::new()
        )
        .await
        .accepted()
    );
    assert_ne!(cp.ebpf.read().await.active_routing_slot().unwrap(), active);
    assert_eq!(
        cp.published.load().config.global.check_tolerance_ms,
        replacement.global.check_tolerance_ms
    );
}

#[tokio::test]
async fn initial_policy_failure_aborts_controller_construction() {
    let mut backend = MockEbpfBackend::new();
    backend.fail_next_routing_phase(RoutingPushPhase::Root);
    let result = ControlPlane::new_with_dns(
        Config::default(),
        Box::new(backend),
        Router::new(&[], "direct").unwrap(),
        Arc::new(ProxyRegistry::default_resolver().unwrap()),
        test_dns_forwarder(),
    );
    assert!(result.is_err());
}

#[tokio::test]
async fn default_udp_warm_is_disabled_without_a_task_or_metrics() {
    let cp = test_cp().await;
    let generation = cp.published.load().runtime_registry.clone();

    cp.start_udp_warm_coordinator(generation).await;

    assert!(
        cp.udp_warm_task.lock().await.is_none(),
        "the default zero count must not spawn udp_warm_task"
    );
    let snapshot = cp.stats.udp_snapshot();
    assert_eq!(
        (
            snapshot.warm_attempts,
            snapshot.warm_successes,
            snapshot.warm_failures
        ),
        (0, 0, 0),
        "the strict no-op must not touch warm metrics"
    );
}

#[test]
fn selector_warm_candidates_follow_configured_leaves_and_deduplicate() {
    let node = |name: &str, protocol, port| {
        let mut node = Node {
            name: name.into(),
            address: format!("127.0.0.1:{port}"),
            host: "127.0.0.1".into(),
            port,
            outbound: honk_config::node::OutboundConfig::from_protocol(protocol),
            ..Default::default()
        };
        node.id = node.derive_id();
        node
    };
    let anytls = node("selector-anytls", NodeProtocol::AnyTLS, 9);
    let socks = node("selector-socks", NodeProtocol::Socks5, 10);
    let direct = Config::builtin_direct_node();
    let groups = vec![
        Group {
            name: "first".into(),
            policy: GroupPolicy::Selector,
            nodes: vec![anytls.id, direct.id],
            ..Default::default()
        },
        Group {
            name: "shared".into(),
            policy: GroupPolicy::Selector,
            nodes: vec![anytls.id],
            ..Default::default()
        },
        Group {
            name: "child".into(),
            policy: GroupPolicy::Selector,
            nodes: vec![socks.id],
            ..Default::default()
        },
        Group {
            name: "parent".into(),
            policy: GroupPolicy::Selector,
            groups: vec!["child".into()],
            ..Default::default()
        },
    ];
    let config = Config {
        nodes: vec![anytls.clone(), socks.clone(), direct],
        groups,
        ..Default::default()
    };
    let manager = GroupManager::new(&config.groups, &config.nodes);
    let generation = honk_outbound::runtime::OutboundRuntimeRegistry::build(&config.nodes).unwrap();

    assert_eq!(
        selector_warm_candidates(&config, &manager, &generation)
            .into_iter()
            .map(|node| node.id)
            .collect::<Vec<_>>(),
        vec![anytls.id, socks.id]
    );
}

#[tokio::test]
async fn selector_choice_switch_replaces_bare_tcp_pin_immediately() {
    let first_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let first_socket = first_listener.local_addr().unwrap();
    let second_socket = second_listener.local_addr().unwrap();
    let first_addr = first_socket.to_string();
    let second_addr = second_socket.to_string();
    let mut first = Node {
        name: "selector-first".into(),
        outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Socks5),
        address: first_addr.clone(),
        host: first_socket.ip().to_string(),
        port: first_socket.port(),
        ..Default::default()
    };
    first.id = first.derive_id();
    let mut second = Node {
        name: "selector-second".into(),
        outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Socks5),
        address: second_addr.clone(),
        host: second_socket.ip().to_string(),
        port: second_socket.port(),
        ..Default::default()
    };
    second.id = second.derive_id();
    let config = Config {
        nodes: vec![first.clone(), second.clone()],
        groups: vec![Group {
            name: "manual".into(),
            policy: GroupPolicy::Selector,
            nodes: vec![first.id, second.id],
            ..Default::default()
        }],
        ..Default::default()
    };
    let manager = Arc::new(GroupManager::new(&config.groups, &config.nodes));
    let generation =
        Arc::new(honk_outbound::runtime::OutboundRuntimeRegistry::build(&config.nodes).unwrap());
    assert_eq!(
        selector_warm_candidates(&config, &manager, &generation)
            .into_iter()
            .map(|node| node.id)
            .collect::<Vec<_>>(),
        vec![first.id]
    );
    let cp = test_cp().await;
    cp.published
        .update_for_test(|g| g.config = Arc::new(config));
    cp.published
        .update_for_test(|g| g.group_manager = Arc::clone(&manager));
    cp.published
        .update_for_test(|g| g.runtime_registry = Arc::clone(&generation));
    install_selector_warm_callback(&manager, &cp.selector_warm_notify, &cp.alive_set);

    cp.start_selector_warm_coordinator(Arc::clone(&generation))
        .await;
    let (first_server, _) = tokio::time::timeout(Duration::from_secs(1), first_listener.accept())
        .await
        .expect("first selector must preconnect")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while !cp.connection_pool.has_live_bare_entry(&first_addr) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    manager
        .set_selector_choice(
            "manual",
            "selector-second",
            honk_outbound::group::SelectorNetworks::Both,
        )
        .unwrap();
    let (second_server, _) = tokio::time::timeout(Duration::from_secs(1), second_listener.accept())
        .await
        .expect("choice change must preconnect immediately")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while cp.connection_pool.has_live_bare_entry(&first_addr)
            || !cp.connection_pool.has_live_bare_entry(&second_addr)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("choice change must replace the old pin");

    drop((first_server, second_server));
    cp.stop_selector_warm_coordinator().await;
    generation.shutdown().await;
}

#[tokio::test]
async fn changed_selector_bare_endpoint_is_purged_before_failed_replacement() {
    let old_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let old_socket = old_listener.local_addr().unwrap();
    let old_addr = old_socket.to_string();
    let mut node = Node {
        name: "selector-moved".into(),
        outbound: honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Socks5),
        address: old_addr.clone(),
        host: old_socket.ip().to_string(),
        port: old_socket.port(),
        ..Default::default()
    };
    node.id = node.derive_id();
    let generation = Arc::new(
        honk_outbound::runtime::OutboundRuntimeRegistry::build(std::slice::from_ref(&node))
            .unwrap(),
    );
    let cp = test_cp().await;
    let resources = SelectorWarmResources {
        generation: Arc::clone(&generation),
        proxy_registry: cp.proxy_registry.clone(),
        connection_pool: cp.connection_pool.clone(),
        stats: cp.stats.clone(),
        selected_ids: cp.selector_warm_ids.clone(),
        bare_warm: cp.selector_bare_warm.clone(),
    };

    warm_selector_candidate(node.clone(), resources.clone(), Duration::from_secs(1)).await;
    let (old_server, _) = tokio::time::timeout(Duration::from_secs(1), old_listener.accept())
        .await
        .expect("initial selector must preconnect")
        .unwrap();
    assert!(cp.connection_pool.has_live_bare_entry(&old_addr));
    assert_eq!(cp.selector_bare_warm.lock().get(&node.id), Some(&old_addr));

    let unavailable = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unavailable_socket = unavailable.local_addr().unwrap();
    drop(unavailable);
    let mut moved = node.clone();
    moved.address = unavailable_socket.to_string();
    moved.host = unavailable_socket.ip().to_string();
    moved.port = unavailable_socket.port();
    warm_selector_candidate(moved, resources, Duration::from_millis(100)).await;

    assert!(!cp.connection_pool.has_live_bare_entry(&old_addr));
    assert!(!cp.selector_bare_warm.lock().contains_key(&node.id));
    assert_eq!(
        cp.stats
            .warm_snapshot(&generation, &cp.connection_pool)
            .selector_nodes,
        0
    );

    drop(old_server);
    generation.shutdown().await;
}

#[test]
fn udp_warm_candidates_only_use_authoritative_group_leaves() {
    let node = |name: &str, protocol, port| {
        let mut node = Node {
            name: name.into(),
            address: format!("127.0.0.1:{port}"),
            host: "127.0.0.1".into(),
            port,
            outbound: honk_config::node::OutboundConfig::from_protocol(protocol),
            ..Default::default()
        };
        if let Some(vmess) = node.vmess_mut() {
            vmess.uuid = Some("11111111-1111-4111-8111-111111111111".into());
        }
        node.id = node.derive_id();
        node
    };
    let anytls = node("anytls", honk_config::types::NodeProtocol::AnyTLS, 9);
    let nested_warmable = node("socks", honk_config::types::NodeProtocol::AnyTLS, 10);
    let cold = node("cold", honk_config::types::NodeProtocol::VMess, 11);
    let standalone = node("standalone", honk_config::types::NodeProtocol::VMess, 12);
    let groups = vec![
        Group {
            name: "first".into(),
            policy: GroupPolicy::Selector,
            nodes: vec![anytls.id],
            ..Default::default()
        },
        Group {
            name: "nested".into(),
            policy: GroupPolicy::Selector,
            nodes: vec![nested_warmable.id],
            ..Default::default()
        },
        Group {
            name: "parent".into(),
            policy: GroupPolicy::Selector,
            groups: vec!["nested".into()],
            ..Default::default()
        },
        Group {
            name: "via-final".into(),
            policy: GroupPolicy::Selector,
            final_outbound: Some("parent".into()),
            ..Default::default()
        },
        Group {
            name: "cold-urltest".into(),
            policy: GroupPolicy::URLTest,
            nodes: vec![cold.id],
            ..Default::default()
        },
        Group {
            name: "direct-final".into(),
            policy: GroupPolicy::Selector,
            final_outbound: Some("direct".into()),
            ..Default::default()
        },
    ];
    let mut config = Config::default();
    config.routing.default_outbound = "direct".into();
    config.nodes = vec![anytls.clone(), nested_warmable.clone(), cold, standalone];
    config.groups = groups;
    let manager = GroupManager::new(&config.groups, &config.nodes);
    let runtime = honk_outbound::runtime::OutboundRuntimeRegistry::build(&config.nodes).unwrap();

    assert_eq!(
        udp_warm_candidates(&config, &manager, &runtime, 8),
        vec![anytls.id, nested_warmable.id],
        "V4/V6 and final/nested paths deduplicate UUIDs; cold/standalone stay out, \
             direct-final contributes nothing"
    );
    assert_eq!(
        udp_warm_candidates(&config, &manager, &runtime, 1),
        vec![anytls.id, nested_warmable.id],
        "the count is a per-group cap; the process-wide cap (4x) does not bind here"
    );
    assert!(udp_warm_candidates(&config, &manager, &runtime, 0).is_empty());
}

#[test]
fn udp_warm_candidates_bound_capacity_and_exclude_explicitly_dead_udp_leaves() {
    let node = |name: &str, port| {
        let mut node = Node {
            name: name.into(),
            outbound: honk_config::node::OutboundConfig::from_protocol(
                honk_config::types::NodeProtocol::AnyTLS,
            ),
            address: format!("127.0.0.1:{port}"),
            host: "127.0.0.1".into(),
            port,
            ..Default::default()
        };
        node.id = node.derive_id();
        node
    };
    let dead = node("dead-udp", 9);
    let selected = node("selected", 10);
    let second = node("second", 11);
    let config = Config {
        nodes: vec![dead.clone(), selected.clone(), second.clone()],
        groups: vec![
            Group {
                name: "first".into(),
                policy: GroupPolicy::Selector,
                nodes: vec![dead.id, selected.id],
                ..Default::default()
            },
            Group {
                name: "second".into(),
                policy: GroupPolicy::Selector,
                nodes: vec![second.id],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let alive = Arc::new(crate::outbound::AliveDialerSet::new());
    for ipver in [IpVersion::V4, IpVersion::V6] {
        alive.apply_signal(ForceDown(dead.id, ProbeDomain::DataUdp, ipver));
        alive.apply_signal(ForceDown(dead.id, ProbeDomain::DnsUdp, ipver));
    }
    let manager =
        GroupManager::with_alive_set(&config.groups, &config.nodes, Some(Arc::clone(&alive)));
    let runtime = honk_outbound::runtime::OutboundRuntimeRegistry::build(&config.nodes).unwrap();

    assert_eq!(
        udp_warm_candidates(&config, &manager, &runtime, usize::MAX),
        vec![selected.id, second.id],
        "an unbounded configured count only returns selectable leaves once across V4/V6"
    );
    assert_eq!(
        udp_warm_candidates(&config, &manager, &runtime, 1),
        vec![selected.id, second.id],
        "a per-group cap of one keeps the best live leaf of every group"
    );
}

#[test]
fn udp_warm_candidates_enforce_a_process_wide_latency_ordered_cap() {
    // Six groups of two leaves: the per-group top-2 alone would retain
    // twelve transports; the process-wide cap (4 x count = 8) keeps only
    // the globally fastest.
    let mut nodes = Vec::new();
    let mut groups = Vec::new();
    for g in 0..6 {
        let mut ids = Vec::new();
        for i in 0..2 {
            let port = 9 + g * 2 + i;
            let mut node = Node {
                name: format!("n{g}-{i}"),
                outbound: honk_config::node::OutboundConfig::from_protocol(
                    honk_config::types::NodeProtocol::AnyTLS,
                ),
                address: format!("127.0.0.1:{port}"),
                host: "127.0.0.1".into(),
                port,
                ..Default::default()
            };
            node.id = node.derive_id();
            ids.push(node.id);
            nodes.push(node);
        }
        groups.push(Group {
            name: format!("g{g}"),
            policy: GroupPolicy::Selector,
            nodes: ids,
            ..Default::default()
        });
    }
    // Global latency order: n0-0 fastest (1ms) ... n5-1 slowest (12ms).
    let alive = Arc::new(crate::outbound::AliveDialerSet::new());
    for (index, node) in nodes.iter().enumerate() {
        alive.apply_signal(ProbeSuccess(
            node.id,
            ProbeDomain::DataUdp,
            IpVersion::V4,
            Duration::from_millis(index as u64 + 1),
        ));
    }
    let config = Config {
        nodes,
        groups,
        ..Default::default()
    };
    let manager =
        GroupManager::with_alive_set(&config.groups, &config.nodes, Some(Arc::clone(&alive)));
    let runtime = honk_outbound::runtime::OutboundRuntimeRegistry::build(&config.nodes).unwrap();

    let candidates = udp_warm_candidates(&config, &manager, &runtime, 2);
    let expected: Vec<_> = config.nodes.iter().take(8).map(|n| n.id).collect();
    assert_eq!(candidates, expected);
}

#[test]
fn udp_warm_candidates_do_not_mutate_group_selection_state() {
    let node = |name: &str, port| {
        let mut node = Node {
            name: name.into(),
            outbound: honk_config::node::OutboundConfig::from_protocol(
                honk_config::types::NodeProtocol::AnyTLS,
            ),
            address: format!("127.0.0.1:{port}"),
            host: "127.0.0.1".into(),
            port,
            ..Default::default()
        };
        node.id = node.derive_id();
        node
    };
    let (lb_a, lb_b, lb_c) = (node("lb-a", 9), node("lb-b", 10), node("lb-c", 11));
    let (fallback_a, fallback_b, cold) = (
        node("fallback-a", 12),
        node("fallback-b", 13),
        node("cold", 14),
    );
    let fallback = Group {
        name: "fallback".into(),
        policy: GroupPolicy::Fallback,
        nodes: vec![fallback_a.id, fallback_b.id],
        interrupt_connections: true,
        ..Default::default()
    };
    let config = Config {
        nodes: vec![
            lb_a.clone(),
            lb_b.clone(),
            lb_c.clone(),
            fallback_a.clone(),
            fallback_b.clone(),
            cold.clone(),
        ],
        groups: vec![
            Group {
                name: "load-balance".into(),
                policy: GroupPolicy::LoadBalance,
                nodes: vec![lb_a.id, lb_b.id, lb_c.id],
                ..Default::default()
            },
            Group {
                name: "cold-urltest".into(),
                policy: GroupPolicy::URLTest,
                nodes: vec![cold.id],
                ..Default::default()
            },
            fallback,
        ],
        ..Default::default()
    };
    let alive = Arc::new(crate::outbound::AliveDialerSet::new());
    alive.register_idle_group(
        "cold-urltest",
        std::slice::from_ref(&cold.id),
        Some(Duration::from_secs(60)),
    );
    let manager =
        GroupManager::with_alive_set(&config.groups, &config.nodes, Some(Arc::clone(&alive)));
    // Advance LB once and set the fallback pin before observing warm-up.
    assert_eq!(
        manager
            .selection_plan_for_domain("load-balance", ProbeDomain::DataUdp, IpVersion::V4)
            .nodes[0]
            .id,
        lb_a.id
    );
    assert_eq!(
        manager
            .selection_plan_for_domain("fallback", ProbeDomain::DataUdp, IpVersion::V4)
            .nodes[0]
            .id,
        fallback_a.id
    );
    let interrupts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let callback_interrupts = Arc::clone(&interrupts);
    manager.set_interrupt_callback(Some(Arc::new(move |_, _| {
        callback_interrupts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    })));
    for ipver in [IpVersion::V4, IpVersion::V6] {
        for domain in [ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
            alive.apply_signal(ForceDown(fallback_a.id, domain, ipver));
        }
    }
    assert!(alive.is_group_idle("cold-urltest"));
    let runtime = honk_outbound::runtime::OutboundRuntimeRegistry::build(&config.nodes).unwrap();

    assert_eq!(
        udp_warm_candidates(&config, &manager, &runtime, 4),
        vec![lb_a.id, lb_b.id, lb_c.id, cold.id, fallback_b.id],
        "per-group top-three plus cold URLTest and the live fallback leaf,              UUID-deduplicated across V4/V6"
    );
    assert!(alive.is_group_idle("cold-urltest"));
    assert_eq!(
        manager
            .get_fallback_selection_for_network("fallback", crate::group::SelectionNetwork::Udp,),
        Some("fallback-a".into())
    );
    assert_eq!(interrupts.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(
        manager
            .selection_plan_for_domain("load-balance", ProbeDomain::DataUdp, IpVersion::V4)
            .nodes[0]
            .id,
        lb_b.id,
        "warm discovery must not consume the next real round-robin pick"
    );
}

#[tokio::test]
async fn udp_warm_coordinator_limits_concurrency_and_keeps_shutdown_errors_neutral() {
    let nodes: Vec<Node> = (0..5)
        .map(|n| {
            let port = 9 + n;
            let mut node = Node {
                name: format!("node-{n}"),
                outbound: honk_config::node::OutboundConfig::from_protocol(
                    honk_config::types::NodeProtocol::Socks5,
                ),
                address: format!("127.0.0.1:{port}"),
                host: "127.0.0.1".into(),
                port,
                ..Default::default()
            };
            node.id = node.derive_id();
            node
        })
        .collect();
    let ids = nodes.iter().map(|node| node.id).collect::<Vec<_>>();
    let generation =
        Arc::new(honk_outbound::runtime::OutboundRuntimeRegistry::build(&nodes).unwrap());
    let stats = Arc::new(StatsManager::new());
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let peak = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dispatch = {
        let active = active.clone();
        let peak = peak.clone();
        Arc::new(move |_generation, _id| {
            let active = active.clone();
            let peak = peak.clone();
            async move {
                let now = active.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                peak.fetch_max(now, std::sync::atomic::Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(20)).await;
                active.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                Ok(honk_outbound::proxy::WarmOutcome::Ready)
            }
        })
    };
    let (_stop, stopping) = tokio::sync::watch::channel(false);
    run_udp_warm_dispatches(
        ids,
        Arc::clone(&generation),
        stats.clone(),
        dispatch,
        stopping.clone(),
    )
    .await;
    assert_eq!(peak.load(std::sync::atomic::Ordering::SeqCst), 4);
    let snapshot = stats.udp_snapshot();
    assert_eq!(
        (
            snapshot.warm_attempts,
            snapshot.warm_successes,
            snapshot.warm_failures
        ),
        (5, 5, 0)
    );

    generation.shutdown().await;
    let neutral_stats = Arc::new(StatsManager::new());
    let neutral_dispatch =
        Arc::new(|_generation, _id| async { Err(anyhow::anyhow!("old generation was shut down")) });
    run_udp_warm_dispatches(
        vec![nodes[0].id],
        generation,
        neutral_stats.clone(),
        neutral_dispatch,
        stopping,
    )
    .await;
    let neutral = neutral_stats.udp_snapshot();
    assert_eq!(
        (
            neutral.warm_attempts,
            neutral.warm_successes,
            neutral.warm_failures
        ),
        (1, 0, 0)
    );
}

#[tokio::test]
async fn udp_warm_dispatch_metrics_distinguish_live_and_terminal_errors_and_panics() {
    #[derive(Clone, Copy)]
    enum Outcome {
        Ready,
        NotApplicable,
        LiveError,
        TerminalError,
        LivePanic,
        TerminalPanic,
    }

    let cases = [
        ("ready", Outcome::Ready, 1, 0),
        ("not-applicable", Outcome::NotApplicable, 0, 0),
        ("live-error", Outcome::LiveError, 0, 1),
        ("terminal-error", Outcome::TerminalError, 0, 0),
        ("live-panic", Outcome::LivePanic, 0, 1),
        ("terminal-panic", Outcome::TerminalPanic, 0, 0),
    ];
    let mut node = Node {
        name: "warm-node".into(),
        outbound: honk_config::node::OutboundConfig::from_protocol(
            honk_config::types::NodeProtocol::Socks5,
        ),
        address: "127.0.0.1:9".into(),
        host: "127.0.0.1".into(),
        port: 9,
        ..Default::default()
    };
    node.id = node.derive_id();

    for (name, outcome, expected_successes, expected_failures) in cases {
        let generation = Arc::new(
            honk_outbound::runtime::OutboundRuntimeRegistry::build(std::slice::from_ref(&node))
                .unwrap(),
        );
        let stats = Arc::new(StatsManager::new());
        let dispatch = Arc::new(
            move |generation: Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
                  _node_id: uuid::Uuid| async move {
                match outcome {
                    Outcome::Ready => Ok(honk_outbound::proxy::WarmOutcome::Ready),
                    Outcome::NotApplicable => Ok(honk_outbound::proxy::WarmOutcome::NotApplicable),
                    Outcome::LiveError => Err(anyhow::anyhow!("live warm error")),
                    Outcome::TerminalError => {
                        generation.shutdown().await;
                        Err(anyhow::anyhow!("terminal warm error"))
                    }
                    Outcome::LivePanic => panic!("live warm panic"),
                    Outcome::TerminalPanic => {
                        generation.shutdown().await;
                        panic!("terminal warm panic")
                    }
                }
            },
        );

        let (_stop, stopping) = tokio::sync::watch::channel(false);
        run_udp_warm_dispatches(
            vec![node.id],
            generation,
            Arc::clone(&stats),
            dispatch,
            stopping,
        )
        .await;
        let snapshot = stats.udp_snapshot();
        assert_eq!(
            (
                snapshot.warm_attempts,
                snapshot.warm_successes,
                snapshot.warm_failures,
            ),
            (1, expected_successes, expected_failures),
            "{name} outcome must update only its fixed aggregate metric"
        );
    }
}

#[tokio::test]
async fn reload_retires_only_the_old_warm_generation_and_starts_the_new_one() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug)]
    struct WarmCancellation(Arc<AtomicUsize>);

    impl Drop for WarmCancellation {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[derive(Debug)]
    struct BlockingWarmHandler {
        started: tokio::sync::mpsc::UnboundedSender<Arc<honk_outbound::runtime::NodeRuntime>>,
        cancelled: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl honk_outbound::proxy::TcpOutbound for BlockingWarmHandler {
        async fn dial(
            &self,
            _node: &Node,
            _target: std::net::SocketAddr,
            _target_domain: Option<&str>,
            _connect_timeout: Duration,
        ) -> anyhow::Result<honk_outbound::proxy::ProxyStream> {
            anyhow::bail!("not used by the warm coordinator")
        }
    }

    #[async_trait::async_trait]
    impl honk_outbound::proxy::WarmableOutbound for BlockingWarmHandler {
        async fn warm(
            &self,
            runtime: Arc<honk_outbound::runtime::NodeRuntime>,
            _connect_timeout: Duration,
            _requirement: honk_outbound::proxy::WarmRequirement,
        ) -> anyhow::Result<()> {
            self.started
                .send(runtime)
                .expect("warm coordinator receiver must stay open");
            let _cancel = WarmCancellation(self.cancelled.clone());
            std::future::pending::<()>().await;
            unreachable!("pending warm dispatch was unexpectedly completed")
        }
    }

    let mut node = Node {
        name: "warm-node".into(),
        outbound: honk_config::node::OutboundConfig::from_protocol(
            honk_config::types::NodeProtocol::AnyTLS,
        ),
        address: "127.0.0.1:9".into(),
        host: "127.0.0.1".into(),
        port: 9,
        ..Default::default()
    };
    node.id = node.derive_id();
    let mut config = Config::default();
    config.global.udp_warm_node_count = 1;
    config.routing.default_outbound = "warm-group".into();
    config.nodes = vec![node.clone()];
    config.groups = vec![Group {
        name: "warm-group".into(),
        policy: GroupPolicy::Selector,
        nodes: vec![node.id],
        ..Default::default()
    }];
    let router = Router::new(&config.routing.rules, &config.routing.default_outbound).unwrap();
    let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
    let cancelled = Arc::new(AtomicUsize::new(0));
    let mut proxy_registry = ProxyRegistry::new();
    let warm_handler = Arc::new(BlockingWarmHandler {
        started: started_tx,
        cancelled: cancelled.clone(),
    });
    proxy_registry.register(
        honk_outbound::proxy::ProtocolEntry::new(
            honk_config::types::NodeProtocol::AnyTLS,
            warm_handler.clone(),
        )
        .with_warmable(warm_handler),
    );
    let mut cp = ControlPlane::new_with_dns(
        config.clone(),
        Box::new(MockEbpfBackend::new()),
        router,
        Arc::new(proxy_registry),
        test_dns_forwarder(),
    )
    .unwrap();
    cp.set_mode_state(Arc::new(parking_lot::RwLock::new(
        crate::mode::ModeState::new("Rule", "Proxy"),
    )));
    cp.start_datapath_flags_coordinator().unwrap();
    cp.initialize_datapath_flags(false, false).await.unwrap();

    let old_generation = cp.published.load().runtime_registry.clone();
    assert_eq!(
        udp_warm_candidates(
            &config,
            &cp.published.load().group_manager.clone(),
            &old_generation,
            config.global.udp_warm_node_count,
        ),
        vec![node.id]
    );
    cp.start_udp_warm_coordinator(Arc::clone(&old_generation))
        .await;
    let old_runtime = tokio::time::timeout(Duration::from_secs(1), started_rx.recv())
        .await
        .expect("old warm must start")
        .expect("old runtime");
    assert!(Arc::ptr_eq(
        &old_runtime,
        &old_generation.get(&node.id).unwrap()
    ));

    // A failed build must not retire the old task or its generation.
    let mut bad = config.clone();
    bad.dns.upstream = vec![honk_config::dns::DnsUpstream {
        name: "invalid".into(),
        address: String::new(),
        protocol: honk_config::types::DnsProtocol::Udp,
        tls_server_name: None,
        outbound: None,
    }];
    assert_eq!(
        cp.apply_runtime_config(bad, Default::default(), &DrainTracker::new())
            .await,
        ReloadOutcome::Rejected,
    );
    assert!(!old_generation.is_shutdown());
    assert_eq!(cancelled.load(Ordering::SeqCst), 0);

    config.dns.cache.ttl += 1;
    assert!(matches!(
        cp.apply_runtime_config(config, Default::default(), &DrainTracker::new())
            .await,
        ReloadOutcome::Committed { .. }
    ));
    let new_runtime = tokio::time::timeout(Duration::from_secs(1), started_rx.recv())
        .await
        .expect("new warm must start after reload")
        .expect("new runtime");
    let new_generation = cp.published.load().runtime_registry.clone();
    assert!(old_generation.is_shutdown());
    assert!(
        cancelled.load(Ordering::SeqCst) >= 1,
        "old warm must exit after its generation becomes terminal"
    );
    assert!(
        Arc::ptr_eq(&old_runtime, &new_runtime),
        "an unchanged node reuses the old generation's NodeRuntime"
    );
    assert!(Arc::ptr_eq(
        &new_runtime,
        &new_generation.get(&node.id).unwrap()
    ));

    cp.stop_udp_warm_coordinator().await;
    new_generation.shutdown().await;
}

#[tokio::test]
async fn stopping_warm_coordinators_does_not_wait_for_retention_cleanup() {
    use honk_outbound::runtime::{NodeRuntime, ProtocolRuntime, QuicRuntimeClient};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Clone, Debug, Default)]
    struct GatedQuicRelease {
        started: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        finished: Arc<tokio::sync::Notify>,
        settled: Arc<AtomicBool>,
    }

    struct ReleaseSettlement<'a>(&'a GatedQuicRelease);

    impl Drop for ReleaseSettlement<'_> {
        fn drop(&mut self) {
            self.0.settled.store(true, Ordering::Release);
            self.0.finished.notify_one();
        }
    }

    #[async_trait::async_trait]
    impl QuicRuntimeClient for GatedQuicRelease {
        fn into_erased(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
            self
        }

        async fn force_close(&self) {
            self.release.notify_one();
        }

        async fn release_warm(&self) {
            let _settlement = ReleaseSettlement(self);
            self.started.notify_one();
            self.release.notified().await;
        }
    }

    #[async_trait::async_trait]
    impl honk_outbound::proxy::TcpOutbound for GatedQuicRelease {
        async fn dial(
            &self,
            _node: &Node,
            _target: std::net::SocketAddr,
            _target_domain: Option<&str>,
            _connect_timeout: Duration,
        ) -> anyhow::Result<honk_outbound::proxy::ProxyStream> {
            anyhow::bail!("warm-only test handler")
        }
    }

    #[async_trait::async_trait]
    impl honk_outbound::proxy::WarmableOutbound for GatedQuicRelease {
        async fn warm(
            &self,
            runtime: Arc<NodeRuntime>,
            _connect_timeout: Duration,
            _requirement: honk_outbound::proxy::WarmRequirement,
        ) -> anyhow::Result<()> {
            let ProtocolRuntime::Quic(quic) = &runtime.runtime else {
                anyhow::bail!("QUIC runtime required");
            };
            quic.client(|| async { Ok(Arc::new(self.clone())) }).await?;
            Ok(())
        }
    }

    for (selector, own_tasks) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut node = canonical_socks5("warm-release", "127.0.0.1:443", 443, None);
        node.outbound = honk_config::node::OutboundConfig::from_protocol(NodeProtocol::Hysteria2);
        node.id = node.derive_id();
        let mut config = Config::default();
        config.global.udp_warm_node_count = 1;
        config.nodes = vec![node.clone()];
        let mut cp = control_plane(config);
        let gate = Arc::new(GatedQuicRelease::default());
        let mut registry = ProxyRegistry::new();
        registry.register(
            honk_outbound::proxy::ProtocolEntry::new(NodeProtocol::Hysteria2, gate.clone())
                .with_warmable(gate.clone()),
        );
        cp.proxy_registry = Arc::new(registry);
        let (generation, _) =
            honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
                std::slice::from_ref(&node),
                1,
                1,
                1,
                own_tasks,
                None,
            )
            .unwrap();
        let generation = Arc::new(generation);
        cp.published
            .update_for_test(|g| g.runtime_registry = Arc::clone(&generation));
        let warmed = if selector {
            cp.proxy_registry
                .warm_session(Arc::clone(&generation), node.id, Duration::from_secs(1))
                .await
        } else {
            cp.proxy_registry
                .warm_udp(Arc::clone(&generation), node.id, Duration::from_secs(1))
                .await
        };
        assert!(matches!(
            warmed.unwrap(),
            honk_outbound::proxy::WarmOutcome::Ready
        ));
        if selector {
            cp.selector_warm_ids.lock().insert(node.id);
            cp.start_selector_warm_coordinator(Arc::clone(&generation))
                .await;
        } else {
            cp.udp_warm_ids.lock().insert(node.id);
            cp.start_udp_warm_coordinator(Arc::clone(&generation)).await;
        }
        let started = tokio::time::timeout(Duration::from_secs(1), gate.started.notified()).await;
        let stopped = tokio::time::timeout(Duration::from_secs(1), async {
            if selector {
                cp.stop_selector_warm_coordinator().await
            } else {
                cp.stop_udp_warm_coordinator().await
            }
        })
        .await;
        let shutdown = generation.shutdown();
        tokio::pin!(shutdown);
        let acknowledged = tokio::time::timeout(Duration::from_millis(50), shutdown.as_mut())
            .await
            .is_ok();
        let settled_at_acknowledgment = gate.settled.load(Ordering::Acquire);
        gate.release.notify_one();
        if !acknowledged {
            shutdown.await;
        }
        let finished = tokio::time::timeout(Duration::from_secs(1), gate.finished.notified()).await;
        cp.stop_udp_warm_coordinator().await;
        cp.stop_selector_warm_coordinator().await;
        let runtime = generation.get(&node.id).unwrap();
        let ProtocolRuntime::Quic(quic) = &runtime.runtime else {
            panic!("QUIC runtime required");
        };
        let reopened = quic
            .client(|| async { Ok(Arc::new(GatedQuicRelease::default())) })
            .await;
        assert!(
            started.is_ok(),
            "selector={selector}, own_tasks={own_tasks}"
        );
        assert!(
            matches!(stopped, Ok(true)),
            "selector={selector}, own_tasks={own_tasks}"
        );
        assert!(
            finished.is_ok(),
            "selector={selector}, own_tasks={own_tasks}"
        );
        assert!(
            !acknowledged || settled_at_acknowledgment,
            "shutdown acknowledged live cleanup: selector={selector}, own_tasks={own_tasks}"
        );
        assert!(
            reopened.is_err(),
            "terminal runtime must reject new clients"
        );
    }
}

async fn ready_pool_reload_fixture() -> (
    ControlPlane,
    Config,
    Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
    crate::pool::ReadyKey,
    tokio::net::TcpStream,
) {
    let cp = test_cp().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let node = Node::from_share_link(&format!("socks5://a:a@{address}#ready-reload")).unwrap();
    let mut config = Config::default();
    config.nodes.push(node.clone());
    assert!(
        cp.apply_runtime_config(config.clone(), Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    let generation = cp.published.load().runtime_registry.clone();
    let target = "192.0.2.1:443".parse().unwrap();
    let key = ConnectionPool::ready_key(generation.generation(), node.id, target, None);
    let client = tokio::net::TcpStream::connect(address).await.unwrap();
    let (peer, _) = listener.accept().await.unwrap();
    cp.connection_pool
        .deposit_ready(
            honk_outbound::util::current_network_epoch(),
            &key,
            crate::proxy::ProxyStream::new(Box::new(client), target, None),
        )
        .await;
    cp.connection_pool.check_invariants();
    assert_eq!(cp.connection_pool.ready_metrics().entries, 1);
    (cp, config, generation, key, peer)
}

#[tokio::test]
async fn node_death_purges_ready_stream_when_config_lock_is_busy() {
    let (cp, config, _generation, key, _peer) = ready_pool_reload_fixture().await;
    let node_id = config.nodes[0].id;
    // Bypass registration grace without replacing the ControlPlane death callback.
    cp.alive_set().remove_node(node_id);
    let _writer = cp.reload_lock.lock().await;

    for _ in 0..3 {
        for ipver in [IpVersion::V4, IpVersion::V6] {
            cp.alive_set()
                .apply_signal(ProbeFailure(node_id, ProbeDomain::Tcp, ipver));
        }
    }

    assert!(
        cp.connection_pool.acquire_ready(&key).await.is_none(),
        "node death must purge ready streams while config is write-locked"
    );
}

#[tokio::test]
async fn ready_pool_reload_recredentials_retire_old_stream() {
    let (cp, mut config, generation, key, _peer) = ready_pool_reload_fixture().await;
    let node = &mut config.nodes[0];
    let socks = node.socks5_mut().unwrap();
    socks.username = Some("b".into());
    socks.password = Some("b".into());
    node.id = node.derive_id();
    assert!(
        cp.apply_runtime_config(config, Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    assert_ne!(
        generation.generation(),
        cp.published.load().runtime_registry.generation()
    );
    cp.connection_pool.check_invariants();
    assert!(cp.connection_pool.acquire_ready(&key).await.is_none());
    cp.connection_pool.check_invariants();
}

#[tokio::test]
async fn ready_pool_reload_protocol_replacement_retires_old_stream() {
    let (cp, mut config, generation, key, _peer) = ready_pool_reload_fixture().await;
    let node = &config.nodes[0];
    config.nodes[0] = Node::from_share_link(&format!(
        "trojan://secret@{}:{}?sni=reload.example#ready-reload",
        node.host(),
        node.port,
    ))
    .unwrap();
    assert!(
        cp.apply_runtime_config(config, Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    assert_ne!(
        generation.generation(),
        cp.published.load().runtime_registry.generation()
    );
    cp.connection_pool.check_invariants();
    assert!(cp.connection_pool.acquire_ready(&key).await.is_none());
    cp.connection_pool.check_invariants();
}

#[tokio::test]
async fn ready_pool_reload_routing_change_retires_unchanged_node_stream() {
    let (cp, mut config, generation, key, _peer) = ready_pool_reload_fixture().await;
    config.routing = changed_routing_config().routing;
    assert!(
        cp.apply_runtime_config(config, Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    assert_ne!(
        generation.generation(),
        cp.published.load().runtime_registry.generation()
    );
    cp.connection_pool.check_invariants();
    assert!(cp.connection_pool.acquire_ready(&key).await.is_none());
    cp.connection_pool.check_invariants();
}

#[tokio::test]
async fn ready_pool_reload_rejection_preserves_stream() {
    let (cp, mut config, generation, key, _peer) = ready_pool_reload_fixture().await;
    config.nodes[0].name = "direct".into();
    assert!(!cp.reload_runtime_config(config, Default::default()).await);
    assert_eq!(
        generation.generation(),
        cp.published.load().runtime_registry.generation()
    );
    cp.connection_pool.check_invariants();
    assert!(cp.connection_pool.acquire_ready(&key).await.is_some());
    cp.connection_pool.check_invariants();
}

#[tokio::test]
async fn subscription_refresh_duplicate_static_node_reports_one_safe_rejection() {
    let subscription = honk_config::subscription::Subscription {
        name: "private-provider".into(),
        url: "http://127.0.0.1:9".into(),
        ..Default::default()
    };
    let body = include_str!("../../tests/fixtures/c20-direct-provider.txt");
    let nodes = crate::subscription::parse_subscription_content(&subscription, body).unwrap();
    let mut current = Config::default();
    current.global.nfqueue_enable = false;
    current.ensure_builtin_nodes();
    let mut static_node = nodes[0].clone();
    static_node.name = "static".into();
    static_node.subscription_id = None;
    current.nodes.push(static_node);
    current.subscriptions.push(subscription.clone());
    let mut cp = control_plane(current.clone());
    let mut authorizations =
        crate::subscription::SubscriptionAuthorizations::new(&current.subscriptions).unwrap();
    let (result, reply) = tokio::sync::oneshot::channel();
    let command = ControlCommand::MergeSubscription {
        subscription_id: subscription.id,
        revision: authorizations.revision(subscription.id).unwrap(),
        nodes,
        diagnostics: Vec::new(),
        result,
    };
    let log = capture_runtime_admission(cp.dispatch_control_command(
        command,
        &DrainTracker::new(),
        &mut authorizations,
    ))
    .await;
    assert_eq!(cp.published().load().config.as_ref(), &current);
    assert_eq!(log.matches("duplicate-node-id").count(), 1, "{log}");
    let reply = reply.await.unwrap();
    assert!(matches!(reply.outcome, ReloadOutcome::Rejected));
    assert_eq!(reply.rejection, Some("duplicate-node-id"));
    assert!(
        !log.contains("127.0.0.1") && !log.contains("private-provider"),
        "{log}"
    );
}

#[tokio::test]
async fn subscription_refresh_stale_id_reports_one_safe_rejection() {
    let subscription = honk_config::subscription::Subscription {
        name: "provider".into(),
        url: "http://127.0.0.1:9".into(),
        ..Default::default()
    };
    let node = canonical_socks5("provider", "192.0.2.10", 1080, Some(subscription.id));
    let mut current = Config::default();
    current.global.nfqueue_enable = false;
    current.nodes.push(node.clone());
    current.subscriptions.push(subscription.clone());
    let cp = control_plane(current.clone());
    let mut stale = node;
    stale.address = "192.0.2.11".into();
    let log = capture_runtime_admission(cp.merge_subscription_nodes(
        subscription.id,
        vec![stale],
        Vec::new(),
    ))
    .await;
    assert_eq!(cp.published().load().config.as_ref(), &current);
    assert_eq!(log.matches("noncanonical-node-id").count(), 1, "{log}");
    assert!(!log.contains("192.0.2.11"), "{log}");
}

#[tokio::test]
async fn reload_tls_preflight_rejection_names_node_and_input() {
    let mut current = Config::default();
    current.global.nfqueue_enable = false;
    let cp = control_plane(current.clone());
    let mut node =
        honk_config::node::Node::from_share_link("trojan://pw@192.0.2.20:443#edge").unwrap();
    node.tls_mut().unwrap().ech_config_path = Some("/missing/PRIVATE.ech".into());
    node.id = node.derive_id();
    let mut candidate = current.clone();
    candidate.nodes.push(node);
    let log =
        capture_runtime_admission(cp.reload_runtime_config(candidate, Default::default())).await;
    assert_eq!(cp.published().load().config.as_ref(), &current);
    assert!(
        log.contains("node 'edge' failed TLS preflight: TLS ECH configuration rejected"),
        "{log}"
    );
    assert!(!log.contains("PRIVATE"), "{log}");
}

#[tokio::test]
async fn pname_routing_is_reported_only_while_an_applied_rule_uses_pname() {
    use crate::ebpf::PnameSupport;
    for (support, expected) in [
        (PnameSupport::Full, None),
        (
            PnameSupport::ThreadName,
            Some(("pname_routing_reduced", "comm_fallback")),
        ),
        (
            PnameSupport::Unavailable,
            Some(("pname_routing_disabled", "cgroup_unavailable")),
        ),
        (
            PnameSupport::HostFull,
            Some(("pname_routing_host_only", "host_only")),
        ),
        (
            PnameSupport::HostThreadName,
            Some(("pname_routing_host_only", "host_only_comm_fallback")),
        ),
    ] {
        let mut backend = MockEbpfBackend::new();
        backend.pname_support = support;
        let cp = test_cp_with_backend(backend, false).await;
        let pname = || {
            cp.degradations
                .get(crate::degradations::Component::PnameRouting)
        };
        let without = changed_routing_config();
        let mut positive = without.clone();
        positive.routing.rules[0].condition.process_name = vec!["curl".into()];
        let mut negative = without.clone();
        negative.routing.rules[0].condition.not.process_name = vec!["curl".into()];
        for (config, uses_pname) in [(&positive, true), (&negative, true), (&without, false)] {
            let outcome = cp
                .apply_resolved_runtime_config_locked(
                    &cp.reload_lock.lock().await,
                    (config.clone(), Arc::default()),
                    &DrainTracker::new(),
                    crate::config_diagnostics::DiagnosticUpdate::Preserve,
                    None,
                    None,
                )
                .await
                .unwrap();
            assert!(outcome.accepted());
            assert_eq!(
                pname().map(|issue| (issue.code, issue.reason)),
                if uses_pname { expected } else { None },
                "{support:?}",
            );
            let before = cp.published.load().config.clone();
            let issue = pname();
            cp.ebpf
                .write()
                .await
                .inject_routing_fault(RoutingPushPhase::Root, 1)
                .unwrap();
            let mut rejected = if uses_pname {
                without.clone()
            } else {
                positive.clone()
            };
            rejected.global.check_tolerance_ms += 1;
            assert_eq!(
                cp.apply_runtime_config(rejected, Default::default(), &DrainTracker::new())
                    .await,
                ReloadOutcome::Rejected,
            );
            assert!(Arc::ptr_eq(&before, &cp.published.load().config));
            assert_eq!(
                pname(),
                issue,
                "rejected reload changed {support:?} diagnostics"
            );
        }
    }
}

#[tokio::test]
async fn quic_probe_is_reported_only_while_an_applied_score_group_needs_it() {
    let mut cp = test_cp().await;
    cp.quic_score_target = Some(Arc::new(probers::QuicScoreProbeTarget::new(
        "http://quic.example/".into(),
        None,
        Arc::clone(&cp.degradations),
        true,
    )));
    let quic = || {
        cp.degradations
            .get(crate::degradations::Component::QuicProbe)
    };
    for (config, degraded) in [
        (changed_routing_config(), false),
        (score_reload_config(1), true),
    ] {
        let outcome = cp
            .apply_resolved_runtime_config_locked(
                &cp.reload_lock.lock().await,
                (config, Arc::default()),
                &DrainTracker::new(),
                crate::config_diagnostics::DiagnosticUpdate::Preserve,
                None,
                None,
            )
            .await
            .unwrap();
        assert!(outcome.accepted());
        assert_eq!(quic().is_some(), degraded);
    }
}

#[tokio::test]
async fn score_group_added_by_reload_hot_activates_quic_probe_without_restart() {
    // Startup without a Score group still binds a dormant QUIC target when tcp_check_url is set.
    let cp = test_cp().await;
    let target = cp
        .quic_score_target
        .as_ref()
        .expect("dormant QUIC target must bind at startup when tcp_check_url is set")
        .clone();
    assert!(!target.is_needed());
    let quic = || {
        cp.degradations
            .get(crate::degradations::Component::QuicProbe)
            .map(|issue| issue.reason)
    };
    assert_eq!(quic(), None);

    // 1. Add first Score group via reload -> hot-activates without restart_required.
    let outcome = cp
        .apply_resolved_runtime_config_locked(
            &cp.reload_lock.lock().await,
            (score_reload_config(1), Arc::default()),
            &DrainTracker::new(),
            crate::config_diagnostics::DiagnosticUpdate::Preserve,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(outcome.accepted());
    assert!(target.is_needed());
    assert_eq!(quic(), None);

    // 2. Rejected reload (changing restart-required tcp_check_url) leaves needed untouched.
    let mut rejected_cfg = changed_routing_config();
    rejected_cfg.global.tcp_check_url = vec!["https://changed.example/".into()];
    let rejected = cp
        .apply_resolved_runtime_config_locked(
            &cp.reload_lock.lock().await,
            (rejected_cfg, Arc::default()),
            &DrainTracker::new(),
            crate::config_diagnostics::DiagnosticUpdate::Preserve,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(!rejected.accepted());
    assert!(target.is_needed());
    assert_eq!(quic(), None);

    // 3. Remove Score group via reload -> deactivates cleanly.
    let outcome = cp
        .apply_resolved_runtime_config_locked(
            &cp.reload_lock.lock().await,
            (changed_routing_config(), Arc::default()),
            &DrainTracker::new(),
            crate::config_diagnostics::DiagnosticUpdate::Preserve,
            None,
            None,
        )
        .await
        .unwrap();
    assert!(outcome.accepted());
    assert!(!target.is_needed());
    assert_eq!(quic(), None);

    // Retire the target while its resolver is suspended, not before starting it.
    let release = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::clone(&release);
    let stale_target = probers::QuicScoreProbeTarget::new(
        "https://unresolvable.invalid/".into(),
        Some(Arc::new(move |_, _| {
            let gate = Arc::clone(&gate);
            Box::pin(async move {
                gate.notified().await;
                Err(anyhow::anyhow!("stale dns failure"))
            })
        })),
        Arc::clone(&cp.degradations),
        true,
    );
    let mut pending = std::pin::pin!(stale_target.resolve());
    assert!(futures::poll!(pending.as_mut()).is_pending());
    stale_target.set_needed(false);
    release.notify_one();
    assert!(pending.await.unwrap().is_none());
    assert_eq!(quic(), None);
}

#[tokio::test]
async fn a_trace_dictionary_over_its_bound_turns_kernel_tracing_off() {
    let native_config = |rules: usize| {
        let mut source = String::from("routing {\n");
        for rule in 0..rules {
            let prefixes: Vec<String> = (0..60)
                .map(|host| format!("10.{rule}.{host}.0/24"))
                .collect();
            source.push_str(&format!("dip({}) -> direct\n", prefixes.join(", ")));
        }
        source.push_str("fallback: direct\n}\n");
        let mut config = honk_config::parser::parse_dae_config(&source).unwrap();
        config.experimental.native_api.enabled = true;
        config.experimental.native_api.record_flows = true;
        config.experimental.native_api.secret = "trace-dictionary-token".into();
        config
    };
    let plane = |config: Config| {
        let router = Router::new(&config.routing.rules, &config.routing.default_outbound).unwrap();
        ControlPlane::new_with_dns(
            config,
            Box::new(MockEbpfBackend::new()),
            router,
            Arc::new(ProxyRegistry::default_resolver().unwrap()),
            test_dns_forwarder(),
        )
        .unwrap()
    };
    let tracing = |cp: &ControlPlane| cp.active_routing_plan.read().plan.trace_enabled();

    assert!(!tracing(&plane(native_config(80))), "startup");
    let mut cp = plane(native_config(1));
    let _native = crate::observe::test_support::attach(&mut cp).await;
    assert!(tracing(&cp));
    cp.set_mode_state(Arc::new(parking_lot::RwLock::new(
        crate::mode::ModeState::new("Rule", "Proxy"),
    )));
    cp.start_datapath_flags_coordinator().unwrap();
    cp.initialize_datapath_flags(false, false).await.unwrap();
    assert!(
        cp.apply_runtime_config(native_config(80), Default::default(), &DrainTracker::new())
            .await
            .accepted()
    );
    assert!(!tracing(&cp), "reload");
}

/// A tunneled UDP candidate and an explicit block each keep the group slot open.
#[test]
fn publication_and_selection_agree_on_udp_capability() {
    use honk_outbound::alive::{IpVersion, ProbeDomain};
    use honk_outbound::group::{ScoreSelectionContext, SelectionNetwork};

    let leaf = canonical_socks5("leaf", "127.0.0.1", 1080, None);
    let other = canonical_socks5("other", "127.0.0.3", 1080, None);
    let exit = canonical_socks5("exit", "127.0.0.2", 1080, None);
    let dead = canonical_socks5("dead", "127.0.0.5", 1080, None);
    let mut tunnel = Node {
        name: "tunnel".into(),
        address: "127.0.0.4:443".into(),
        host: "127.0.0.4".into(),
        port: 443,
        outbound: honk_config::node::OutboundConfig::Trojan(honk_config::node::TrojanConfig {
            password: Some("secret".into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    tunnel.id = tunnel.derive_id();
    let group = |name: &str, nodes: Vec<uuid::Uuid>, groups: &[&str]| Group {
        name: name.into(),
        policy: GroupPolicy::Fallback,
        nodes,
        groups: groups.iter().map(|name| (*name).into()).collect(),
        ..Default::default()
    };
    let exited = |group: Group| Group {
        exit: Some("exit".into()),
        ..group
    };
    let mut config = Config {
        nodes: vec![
            leaf.clone(),
            other.clone(),
            exit.clone(),
            tunnel,
            dead.clone(),
        ],
        groups: vec![
            group("plain", vec![leaf.id], &[]),
            exited(group("exited", vec![leaf.id], &[])),
            group("outer", Vec::new(), &["exited"]),
            group("mixed", vec![other.id], &["exited"]),
            Group {
                final_outbound: Some("block".into()),
                ..exited(group("exited-block", vec![leaf.id], &[]))
            },
            Group {
                final_outbound: Some("plain".into()),
                ..exited(group("exited-final", vec![leaf.id], &[]))
            },
            Group {
                exit: Some("missing".into()),
                ..group("unresolved", vec![leaf.id], &[])
            },
            Group {
                exit: Some("tunnel".into()),
                ..group("tunneled", vec![leaf.id], &[])
            },
            Group {
                final_outbound: Some("block".into()),
                ..group("plain-block", vec![dead.id], &[])
            },
        ],
        ..Default::default()
    };
    config.ensure_builtin_nodes();
    let expected = [true, false, false, true, true, false, false, true, true];
    for selector in [false, true] {
        if selector {
            for group in &mut config.groups[..3] {
                group.policy = GroupPolicy::Selector;
            }
        }
        let alive = Arc::new(crate::outbound::AliveDialerSet::new());
        for domain in [ProbeDomain::Tcp, ProbeDomain::DataUdp, ProbeDomain::DnsUdp] {
            alive.apply_signal(ForceDown(dead.id, domain, IpVersion::V4));
        }
        let manager =
            GroupManager::with_alive_set(&config.groups, &config.nodes, Some(Arc::clone(&alive)));
        let snapshot = group_connectivity_snapshot(&config, &manager, &alive);
        for (index, group) in config.groups.iter().enumerate() {
            let outbound = OutboundIndex::UserBase as u8 + index as u8;
            if index < 3 {
                assert!(
                    snapshot.contains(&(outbound, ProbeDomain::Tcp as u32, 0, true)),
                    "{} keeps TCP",
                    group.name
                );
            }
            for domain in [ProbeDomain::DnsUdp, ProbeDomain::DataUdp] {
                let mut slot = snapshot
                    .iter()
                    .filter(|(id, d, f, _)| (*id, *d, *f) == (outbound, domain as u32, 0));
                let published = slot
                    .next()
                    .expect("an explicit slot for this group and family")
                    .3;
                assert!(
                    slot.next().is_none(),
                    "duplicate slot for {} {domain:?}",
                    group.name
                );
                let plan = manager
                    .dial_plan_for_target(
                        &group.name,
                        &ScoreSelectionContext::aggregate(
                            SelectionNetwork::Udp,
                            domain,
                            IpVersion::V4,
                        ),
                        None,
                    )
                    .0;
                assert_eq!(published, expected[index], "{} {domain:?}", group.name);
                assert_eq!(
                    published,
                    !plan.entries.is_empty(),
                    "{} {domain:?}",
                    group.name
                );
            }
        }
    }
}

#[tokio::test]
async fn manager_only_reload_keeps_the_compiled_groups_numeric_slots() -> anyhow::Result<()> {
    use super::udp_endpoint::{DatagramPayload, RawDnsRoute, queue_now};
    use super::udp_ingress::{UdpLoopState, UdpSlowPathWork};
    use honk_config::routing::{RoutingCondition, RoutingOutbound, RoutingRule};

    const DNS_MARK: u32 = 0x200;

    let leaf = canonical_socks5("leaf", "127.0.0.1", 11081, None);
    let mut config = Config {
        nodes: vec![leaf.clone()],
        groups: vec![
            Group {
                name: "live".into(),
                nodes: vec![leaf.id],
                ..Default::default()
            },
            Group {
                name: "empty".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    config.ensure_builtin_nodes();
    config.global.nfqueue_enable = false;
    config.routing.default_outbound = "live".into();
    config.routing.rules.push(RoutingRule {
        name: "marked DNS".into(),
        condition: RoutingCondition {
            port: vec!["53".into()],
            ..Default::default()
        },
        outbound: RoutingOutbound::Simple("direct".into()),
        priority: 0,
        must: true,
        mark: Some(DNS_MARK),
    });
    let backend = MockEbpfBackend::new();
    #[cfg(feature = "reload-bench-counters")]
    let writes = backend.outbound_alive_write_counter();
    let mut cp = ControlPlane::new_with_dns(
        config.clone(),
        Box::new(backend),
        Router::from_config(&config.routing)?,
        Arc::new(ProxyRegistry::default_resolver()?),
        test_dns_forwarder(),
    )?;
    let published = Arc::clone(&cp.published.load().group_manager);
    cp.set_mode_state(Arc::new(parking_lot::RwLock::new(
        crate::mode::ModeState::new("Rule", "live"),
    )));
    cp.start_datapath_flags_coordinator()?;
    cp.initialize_datapath_flags(false, false).await?;
    let compiled = Arc::clone(&cp.active_routing_plan.read().plan);
    let runtimes = Arc::clone(&cp.published.load().runtime_registry);
    let kernel_state = async || -> anyhow::Result<(u32, u64)> {
        let backend = cp.ebpf.read().await;
        Ok((
            backend.active_routing_slot()?,
            backend.routing_policy_generation(),
        ))
    };
    let (kernel_slot, kernel_generation) = kernel_state().await?;
    let mark_index = compiled.rules[0].action.direct_mark_index.unwrap();
    let old_mark = UdpDnsRoute::direct(mark_index, kernel_generation)
        .unwrap()
        .to_mark();
    let udp = UdpLoopState::new(&cp, true);
    let admit_dns = async |mark: u32| {
        udp.admit_routed_dns_at(
            DatagramPayload::Borrowed(b"marked DNS payload"),
            "10.0.0.2:53000".parse().unwrap(),
            "203.0.113.53:53".parse().unwrap(),
            UdpDnsRoute::from_mark(mark).unwrap(),
            queue_now(),
            None,
        )
        .await
    };
    let base = OutboundIndex::UserBase as u8;
    let slots = async |domain: ProbeDomain| -> anyhow::Result<(bool, bool)> {
        let backend = cp.ebpf.read().await;
        Ok((
            backend.get_outbound_alive(base, domain as u32, 0)?,
            backend.get_outbound_alive(base + 1, domain as u32, 0)?,
        ))
    };
    cp.alive_set
        .apply_signal(ForceDown(leaf.id, ProbeDomain::DataUdp, IpVersion::V4));
    publish_group_connectivity(
        cp.ebpf.write().await.as_mut(),
        &group_connectivity_snapshot(&config, &published, &cp.alive_set),
    )?;
    assert_eq!(slots(ProbeDomain::Tcp).await?, (true, false));
    assert_eq!(slots(ProbeDomain::DataUdp).await?, (false, false));
    assert_eq!(cp.outbound_id_map.read()[&leaf.id], base);
    #[cfg(feature = "reload-bench-counters")]
    let before = writes.load(std::sync::atomic::Ordering::Relaxed);

    let (enqueue, queued) = std::sync::mpsc::channel();
    cp.alive_set
        .set_ebpf_callback(Box::new(move |node, slot, domain, family, alive| {
            enqueue.send((node, slot, domain, family, alive)).unwrap();
        }));
    // Forced death seeds the snapshot, but only a normal transition emits
    // the raw eBPF event this test delays across the manager-only reorder.
    cp.alive_set
        .apply_signal(TrafficSuccess(leaf.id, ProbeDomain::DataUdp, IpVersion::V4));
    let (node, slot, domain, family, alive) = queued.try_recv()?;
    assert_eq!(
        (node, slot, domain, family),
        (
            leaf.id,
            base,
            ProbeDomain::DataUdp as u32,
            IpVersion::V4 as u32
        )
    );
    assert!(alive);
    assert!(
        cp.alive_set
            .store()
            .is_alive_for(leaf.id, ProbeDomain::DataUdp, IpVersion::V4)
    );
    assert!(matches!(
        queued.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Empty)
    ));

    config.groups.swap(0, 1);
    config.groups[1].policy = GroupPolicy::Fallback;
    cp.reload_group_manager(&cp.published().load().config, Arc::new(config))
        .await?;
    let current = Arc::clone(&cp.published.load().group_manager);
    assert!(!Arc::ptr_eq(&published, &current));
    assert!(Arc::ptr_eq(&cp.active_routing_plan.read().plan, &compiled));
    assert!(Arc::ptr_eq(
        &cp.published.load().runtime_registry.clone(),
        &runtimes
    ));
    assert_eq!(kernel_state().await?, (kernel_slot, kernel_generation));
    assert_eq!(
        current.get_group_policy("live"),
        Some(GroupPolicy::Fallback)
    );
    assert_eq!(slots(ProbeDomain::Tcp).await?, (true, false));
    assert_eq!(slots(ProbeDomain::DataUdp).await?, (false, false));
    assert_eq!(cp.outbound_id_map.read()[&leaf.id], base);
    #[cfg(feature = "reload-bench-counters")]
    assert_eq!(writes.load(std::sync::atomic::Ordering::Relaxed), before);

    let publisher = Arc::new(super::runtime::OutboundHealthPublisher::new(
        cp.ebpf.clone(),
        cp.published().downgrade(),
        cp.active_routing_plan.clone(),
        cp.alive_set.clone(),
    ));
    publisher.publish(Some(node), Some((domain, family))).await;
    assert_eq!(slots(ProbeDomain::DataUdp).await?, (true, false));
    assert!(matches!(
        admit_dns(old_mark).await,
        UdpSlowPathWork::Initialize(lease) if lease.raw_dns_route() == Some(RawDnsRoute::Direct(DNS_MARK))
    ));

    // The caller has already written this order into config. Full activation
    // must still compile it, and rejection must preserve the old live slots.
    let candidate = cp.published.load().config.as_ref().clone();
    cp.ebpf
        .write()
        .await
        .inject_routing_fault(RoutingPushPhase::Root, 1)?;
    assert_eq!(
        cp.apply_runtime_config(candidate.clone(), Default::default(), &DrainTracker::new())
            .await,
        ReloadOutcome::Rejected
    );
    assert!(Arc::ptr_eq(&cp.active_routing_plan.read().plan, &compiled));
    assert!(Arc::ptr_eq(
        &cp.published.load().runtime_registry.clone(),
        &runtimes
    ));
    assert_eq!(cp.published.load().router.fallback().outbound, "live");
    // The candidate root failed, but quiescence already fenced old UDP marks
    // by advancing the existing descriptor's generation in place.
    let fenced_generation = kernel_generation + 1;
    assert_eq!(kernel_state().await?, (kernel_slot, fenced_generation));
    assert!(matches!(admit_dns(old_mark).await, UdpSlowPathWork::Done));
    let fresh_mark = UdpDnsRoute::direct(mark_index, fenced_generation)
        .unwrap()
        .to_mark();
    assert!(matches!(
        admit_dns(fresh_mark).await,
        UdpSlowPathWork::Initialize(lease) if lease.raw_dns_route() == Some(RawDnsRoute::Direct(DNS_MARK))
    ));
    assert_eq!(slots(ProbeDomain::Tcp).await?, (true, false));
    assert_eq!(slots(ProbeDomain::DataUdp).await?, (true, false));
    assert_eq!(cp.outbound_id_map.read()[&leaf.id], base);

    let outcome = cp
        .apply_runtime_config(candidate, Default::default(), &DrainTracker::new())
        .await;
    assert!(
        matches!(outcome, ReloadOutcome::Committed { .. }),
        "{outcome:?}"
    );
    assert_eq!(
        kernel_state().await?,
        (kernel_slot ^ 1, fenced_generation + 2)
    );
    assert_eq!(
        cp.active_routing_plan.read().plan.fallback.outbound,
        base + 1
    );
    assert_eq!(slots(ProbeDomain::Tcp).await?, (false, true));
    assert_eq!(slots(ProbeDomain::DataUdp).await?, (false, true));
    assert_eq!(cp.outbound_id_map.read()[&leaf.id], base + 1);
    Ok(())
}

#[tokio::test]
async fn rejected_reload_restores_slots_after_same_order_rebind() -> anyhow::Result<()> {
    let leaf = canonical_socks5("leaf", "127.0.0.1", 11081, None);
    let mut config = Config {
        nodes: vec![leaf.clone()],
        groups: vec![
            Group {
                name: "first".into(),
                nodes: vec![leaf.id],
                ..Default::default()
            },
            Group {
                name: "second".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    config.ensure_builtin_nodes();
    config.global.nfqueue_enable = false;
    let cp = control_plane(config.clone());
    let compiled = cp.active_routing_plan.read().plan.clone();
    let initial = group_connectivity_snapshot(
        &config,
        &cp.published.load().group_manager.clone(),
        &cp.alive_set,
    );
    publish_group_connectivity(cp.ebpf.write().await.as_mut(), &initial)?;
    let base = OutboundIndex::UserBase as u8;
    let installed = async || -> anyhow::Result<[[bool; 6]; 3]> {
        let backend = cp.ebpf.read().await;
        let mut values = [[false; 6]; 3];
        for (offset, group) in values.iter_mut().enumerate() {
            for (slot, alive) in group.iter_mut().enumerate() {
                *alive = backend.get_outbound_alive(
                    base + offset as u8,
                    (slot / 2) as u32,
                    (slot % 2) as u32,
                )?;
            }
        }
        Ok(values)
    };
    let before = [[true; 6], [false; 6], [false; 6]];
    assert_eq!(installed().await?, before);
    let (slot, generation) = {
        let backend = cp.ebpf.read().await;
        (
            backend.active_routing_slot()?,
            backend.routing_policy_generation(),
        )
    };

    config.groups[0].nodes.clear();
    config.groups[1].nodes.push(leaf.id);
    config.groups[1].policy = GroupPolicy::Fallback;
    cp.reload_group_manager(&cp.published().load().config, Arc::new(config.clone()))
        .await?;
    let rebound = cp.published.load().group_manager.clone();
    assert!(compiled.matches_group_slots(&config.groups));
    let desired = group_connectivity_snapshot(&config, &rebound, &cp.alive_set);
    assert!(desired.contains(&(base, ProbeDomain::DataUdp as u32, 0, false)));
    assert!(desired.contains(&(base + 1, ProbeDomain::DataUdp as u32, 0, true)));
    assert_eq!(installed().await?, before);

    config.groups.push(Group {
        name: "third".into(),
        ..Default::default()
    });
    cp.ebpf
        .write()
        .await
        .inject_routing_fault(RoutingPushPhase::Root, 1)?;
    assert_eq!(
        cp.apply_runtime_config(config, Default::default(), &DrainTracker::new())
            .await,
        ReloadOutcome::Rejected,
    );
    assert!(Arc::ptr_eq(
        &cp.published.load().group_manager.clone(),
        &rebound
    ));
    assert!(Arc::ptr_eq(&cp.active_routing_plan.read().plan, &compiled));
    assert_eq!(
        installed().await?,
        before,
        "rollback must restore every slot the transition opened"
    );
    let backend = cp.ebpf.read().await;
    assert_eq!(backend.active_routing_slot()?, slot);
    assert_eq!(backend.routing_policy_generation(), generation + 1);
    Ok(())
}

#[tokio::test]
async fn marked_udp_dns_reserves_only_the_committed_group_name() -> anyhow::Result<()> {
    use super::udp_endpoint::{DatagramPayload, RawDnsRoute, queue_now};
    use super::udp_ingress::{UdpLoopState, UdpSlowPathWork};
    use honk_outbound::group::{ScoreSelectionContext, SelectionNetwork};

    let mut config = Config {
        groups: ["north", "south"]
            .into_iter()
            .map(|name| Group {
                name: name.into(),
                final_outbound: Some("block".into()),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    config.ensure_builtin_nodes();
    config.global.nfqueue_enable = false;
    let cp = control_plane(config.clone());
    let udp = UdpLoopState::new(&cp, true);
    let base = OutboundIndex::UserBase as u8;
    let generation = cp.ebpf.read().await.routing_policy_generation();
    let admit = async |outbound, generation| {
        udp.admit_routed_dns_at(
            DatagramPayload::Borrowed(b"dns reservation"),
            "10.0.0.2:53000".parse().unwrap(),
            "203.0.113.53:53".parse().unwrap(),
            UdpDnsRoute::new(outbound, generation).unwrap(),
            queue_now(),
            None,
        )
        .await
    };
    let assert_north = |work| {
        let UdpSlowPathWork::Initialize(lease) = work else {
            panic!("expected a private UDP reservation");
        };
        assert_eq!(
            lease.raw_dns_route(),
            Some(RawDnsRoute::Group(Arc::from("north")))
        );
    };
    assert_north(admit(base, generation).await);

    config.groups.swap(0, 1);
    config.groups.push(Group {
        name: "draft".into(),
        ..Default::default()
    });
    cp.reload_group_manager(&cp.published().load().config, Arc::new(config.clone()))
        .await?;
    assert_north(admit(base, generation).await);
    assert!(matches!(
        admit(base + 2, generation).await,
        UdpSlowPathWork::Done
    ));

    cp.ebpf
        .write()
        .await
        .inject_routing_fault(RoutingPushPhase::Root, 1)?;
    assert_eq!(
        cp.apply_runtime_config(config.clone(), Default::default(), &DrainTracker::new())
            .await,
        ReloadOutcome::Rejected,
    );
    let fenced = cp.ebpf.read().await.routing_policy_generation();
    assert_eq!(fenced, generation + 1);
    assert!(matches!(
        admit(base, generation).await,
        UdpSlowPathWork::Done
    ));
    assert_north(admit(base, fenced).await);

    let context = ScoreSelectionContext::aggregate(
        SelectionNetwork::Udp,
        ProbeDomain::DataUdp,
        IpVersion::V4,
    );
    let candidates = || {
        resolve_group_outbound_plan_for_target(
            &cp.published.load().group_manager.clone(),
            "north",
            &context,
        )
        .candidates
    };
    assert!(matches!(
        candidates().as_slice(),
        [row] if row.target.node.protocol() == NodeProtocol::Block
    ));

    config.groups.retain(|group| group.name != "north");
    cp.reload_group_manager(&cp.published().load().config, Arc::new(config))
        .await?;
    assert!(matches!(admit(base, fenced).await, UdpSlowPathWork::Done));
    assert!(candidates().is_empty());
    assert!(cp.udp_pool.is_empty());
    Ok(())
}

/// Selection, runtime capability, pre-bind validation and publication evaluate the same bound targets.
#[test]
fn udp_capability_has_one_answer_per_target() {
    use honk_config::node::{OutboundConfig, TrojanConfig};
    use honk_outbound::group::{ScoreSelectionContext, SelectionNetwork};
    use honk_outbound::runtime::OutboundRuntimeRegistry;

    let leaf = canonical_socks5("leaf", "127.0.0.1", 1080, None);
    let stream_only = canonical_socks5("stream-only", "127.0.0.2", 1080, None);
    let trojan = |name: &str, host: &str, network: Option<String>| {
        let mut node = Node {
            name: name.into(),
            address: format!("{host}:443"),
            host: host.into(),
            port: 443,
            outbound: OutboundConfig::Trojan(TrojanConfig {
                password: Some("secret".into()),
                network,
                ..Default::default()
            }),
            ..Default::default()
        };
        node.id = node.derive_id();
        node
    };
    let tunnel = trojan("tunnel", "127.0.0.3", None);
    let tcp_leaf = trojan("tcp-leaf", "127.0.0.4", Some("tcp".into()));
    let chain_udp = Node::chain_from_nodes("chain-udp", &[&leaf, &tunnel]).unwrap();
    let chain_tcp = Node::chain_from_nodes("chain-tcp", &[&leaf, &stream_only]).unwrap();
    let cases = [
        ("plain", leaf.id, None, true, Some(true)),
        ("with-chain-udp", chain_udp.id, None, true, Some(true)),
        ("with-chain-tcp", chain_tcp.id, None, false, Some(false)),
        ("route-udp", leaf.id, Some("tunnel"), true, None),
        ("route-tcp", leaf.id, Some("stream-only"), false, None),
        ("unresolved", leaf.id, Some("missing"), false, None),
        ("flat-tcp-leaf", tcp_leaf.id, None, false, Some(false)),
        ("tcp-leaf-route", tcp_leaf.id, Some("tunnel"), true, None),
    ];
    let mut config = Config {
        nodes: vec![leaf, stream_only, tunnel, tcp_leaf, chain_udp, chain_tcp],
        groups: cases
            .iter()
            .map(|&(name, member, exit, _, _)| Group {
                name: name.into(),
                nodes: vec![member],
                exit: exit.map(str::to_owned),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    config.ensure_builtin_nodes();
    let alive = Arc::new(crate::outbound::AliveDialerSet::new());
    let manager = GroupManager::with_alive_set(&config.groups, &config.nodes, Some(alive.clone()));
    let registry = OutboundRuntimeRegistry::build(&config.nodes).unwrap();
    let snapshot = group_connectivity_snapshot(&config, &manager, &alive);
    let tcp =
        ScoreSelectionContext::aggregate(SelectionNetwork::Tcp, ProbeDomain::Tcp, IpVersion::V4);
    let udp = ScoreSelectionContext::aggregate(
        SelectionNetwork::Udp,
        ProbeDomain::DataUdp,
        IpVersion::V4,
    );

    for (index, &(name, _, _, expected, expected_probe)) in cases.iter().enumerate() {
        let resolve = |context| {
            resolve_outbound_plan_for_target(
                &config,
                &manager,
                name,
                context,
                OutboundConstraint::Any,
            )
        };
        let plan = resolve(&udp);
        assert_eq!(!plan.candidates.is_empty(), expected, "{name}: selection");
        let outbound = OutboundIndex::UserBase as u8 + index as u8;
        assert!(
            snapshot.contains(&(outbound, ProbeDomain::DataUdp as u32, 0, expected)),
            "{name}: publication"
        );

        let tcp = resolve(&tcp);
        if let Some(row) = plan.candidates.first() {
            assert_eq!(plan.health_family, IpVersion::V4, "{name}: selected family");
            assert_eq!(
                Some(row.target.key()),
                tcp.candidates.first().map(|row| row.target.key()),
                "{name}: captured target"
            );
        }
        let tcp_target = tcp.candidates.first().map(|row| &row.target);
        let bindable = tcp_target.is_some_and(|target| {
            manager.target_selectable(target, ProbeDomain::DataUdp, IpVersion::V4)
        });
        assert_eq!(bindable, expected, "{name}: pre-bind validation");
        let (runtime, probe) = match tcp_target {
            Some(target) => match target.route() {
                Some(route) => (registry.route_runtime(route).unwrap().udp_capable(), None),
                None => (
                    registry.get(&target.node.id).unwrap().udp_capable,
                    Some(registry.udp_capable(&target.node)),
                ),
            },
            None => (false, None),
        };
        assert_eq!(runtime, expected, "{name}: runtime");
        assert_eq!(probe, expected_probe, "{name}: configured-node probe");
    }
}

#[tokio::test]
async fn manager_only_reload_rejects_adding_retaining_and_removing_an_exit() {
    use honk_outbound::group::{SelectionNetwork, SelectorNetworks};

    let a = canonical_socks5("a", "127.0.0.1", 11081, None);
    let b = canonical_socks5("b", "127.0.0.1", 11082, None);
    let exit = canonical_socks5("end", "127.0.0.1", 11083, None);
    for (old_exit, new_exit) in [(false, true), (true, false), (true, true)] {
        let mut config = Config {
            nodes: vec![a.clone(), b.clone(), exit.clone()],
            groups: vec![Group {
                name: "root".into(),
                nodes: vec![a.id, b.id],
                exit: old_exit.then(|| exit.name.clone()),
                ..Default::default()
            }],
            ..Default::default()
        };
        config.ensure_builtin_nodes();
        let cp = control_plane(config.clone());
        let published = Arc::clone(&cp.published.load().group_manager);
        let dns = cp.dns_controller.runtime_provider().current();
        published
            .set_selector_choice("root", "b", SelectorNetworks::Both)
            .unwrap();
        config.groups[0].nodes = vec![a.id];
        config.groups[0].exit = new_exit.then(|| exit.name.clone());
        cp.published
            .update_for_test(|g| g.config = Arc::new(config));

        assert!(
            cp.reload_group_manager(
                &cp.published().load().config,
                cp.published().load().config.clone()
            )
            .await
            .is_err()
        );
        let current = cp.published.load().group_manager.clone();
        assert!(Arc::ptr_eq(&current, &published));
        assert!(Arc::ptr_eq(
            &dns,
            &cp.dns_controller.runtime_provider().current()
        ));
        assert_eq!(
            current
                .get_selector_choice("root", SelectionNetwork::Tcp)
                .as_deref(),
            Some("b")
        );
        assert!(cp.alive_set.is_registered(b.id));
    }
}

/// The leaf walk the connectivity tables used before they shared the group
/// graph: name lookups, a path guard by name, the group-depth cap and the
/// first node a `final` names.
fn reference_leaf_ids(
    group: &Group,
    config: &Config,
    depth: usize,
    path: &mut Vec<String>,
    out: &mut std::collections::BTreeSet<uuid::Uuid>,
) {
    if depth >= honk_outbound::group::MAX_GROUP_DEPTH || path.contains(&group.name) {
        return;
    }
    let by_name = |name: &str| config.groups.iter().rev().find(|g| g.name == name);
    path.push(group.name.clone());
    out.extend(group.nodes.iter().copied());
    for tag in &group.groups {
        if let Some(sub) = by_name(tag) {
            reference_leaf_ids(sub, config, depth + 1, path, out);
        }
    }
    match group.final_outbound.as_deref() {
        None => {}
        Some(Config::BUILTIN_DIRECT_NODE) => {
            out.insert(honk_config::config::DIRECT_NODE_ID);
        }
        Some(Config::BUILTIN_BLOCK_NODE) => {
            out.insert(honk_config::config::BLOCK_NODE_ID);
        }
        Some(name) => {
            if let Some(node) = config.nodes.iter().find(|node| node.name == name) {
                out.insert(node.id);
            } else if let Some(sub) = by_name(name) {
                reference_leaf_ids(sub, config, depth + 1, path, out);
            }
        }
    }
    path.pop();
}

/// Assert the outbound id map and health registrations against [`reference_leaf_ids`],
/// and verify each idle-group entry's direct members, policy kind, and non-builtin
/// TCP/UDP recovery leaves.
fn assert_connectivity_matches_reference(config: &Config) {
    let leaves: Vec<std::collections::BTreeSet<uuid::Uuid>> = config
        .groups
        .iter()
        .map(|group| {
            let mut ids = std::collections::BTreeSet::new();
            reference_leaf_ids(group, config, 0, &mut Vec::new(), &mut ids);
            ids
        })
        .collect();
    let mut ids = std::collections::HashMap::new();
    for (index, set) in leaves.iter().enumerate() {
        for id in set {
            ids.entry(*id)
                .or_insert(OutboundIndex::UserBase as u8 + index as u8);
        }
    }
    assert_eq!(build_outbound_id_map(config), ids, "{config:?}");

    let reached: std::collections::BTreeSet<uuid::Uuid> =
        leaves.iter().flatten().copied().collect();
    let checked: std::collections::BTreeSet<uuid::Uuid> = config
        .nodes
        .iter()
        .filter(|node| {
            reached.contains(&node.id)
                || (reached.is_empty()
                    && !config
                        .groups
                        .iter()
                        .any(|group| group.exit.as_deref() == Some(node.name.as_str())))
        })
        .map(|node| node.id)
        .collect();
    let alive = crate::outbound::AliveDialerSet::new();
    sync_health_check_nodes(&alive, config);
    assert_eq!(
        alive
            .registered_nodes()
            .into_keys()
            .collect::<std::collections::BTreeSet<_>>(),
        checked,
        "{config:?}"
    );

    let node_by_id: std::collections::HashMap<uuid::Uuid, &honk_config::node::Node> =
        config.nodes.iter().map(|node| (node.id, node)).collect();
    let idle: Vec<honk_outbound::alive::IdleGroupRegistration> = config
        .groups
        .iter()
        .enumerate()
        .map(|(index, group)| {
            let mut members: std::collections::BTreeSet<uuid::Uuid> =
                group.nodes.iter().copied().collect();
            match group.final_outbound.as_deref() {
                None => {}
                Some(Config::BUILTIN_DIRECT_NODE) => {
                    members.insert(honk_config::config::DIRECT_NODE_ID);
                }
                Some(Config::BUILTIN_BLOCK_NODE) => {
                    members.insert(honk_config::config::BLOCK_NODE_ID);
                }
                Some(name) => {
                    if let Some(node) = config.nodes.iter().find(|node| node.name == name) {
                        members.insert(node.id);
                    }
                }
            }
            let (kind, tcp_recovery_members, udp_recovery_members) =
                if group.policy == GroupPolicy::Selector {
                    (
                        honk_outbound::alive::IdleGroupKind::Selector,
                        Vec::new(),
                        Vec::new(),
                    )
                } else {
                    let tcp: Vec<uuid::Uuid> = leaves[index]
                        .iter()
                        .copied()
                        .filter(|id| {
                            *id != honk_config::config::DIRECT_NODE_ID
                                && *id != honk_config::config::BLOCK_NODE_ID
                        })
                        .collect();
                    let udp: Vec<uuid::Uuid> = tcp
                        .iter()
                        .copied()
                        .filter(|id| {
                            node_by_id.get(id).is_some_and(|node| {
                                honk_outbound::descriptor::node_carries_udp(node, |hop| {
                                    node_by_id.get(hop).copied()
                                })
                            })
                        })
                        .collect();
                    (honk_outbound::alive::IdleGroupKind::Automatic, tcp, udp)
                };
            honk_outbound::alive::IdleGroupRegistration {
                name: group.name.clone(),
                members: members.into_iter().collect(),
                idle_timeout: group.idle_timeout.map(std::time::Duration::from_secs),
                kind,
                tcp_recovery_members,
                udp_recovery_members,
            }
        })
        .collect();
    assert_eq!(idle_group_registrations(config), idle, "{config:?}");
}

/// GroupManager cuts subgroup cycles, but the eBPF outbound ids, health
/// registrations, and automatic-group recovery leaves come from the uncut
/// configuration (while each group's idle membership records direct members
/// and direct-node finals only): with
/// `b` declared before `a` and `a <-> b` as subgroups, `a`'s leaf keeps
/// `b`'s slot, which a cut `b -> a` edge would move to `a`'s.
#[test]
fn connectivity_leaf_sets_are_unchanged_on_a_cyclic_config() {
    let a = canonical_socks5("a", "127.0.0.1", 1080, None);
    let b = canonical_socks5("b", "127.0.0.2", 1080, None);
    let config = Config {
        nodes: vec![a.clone(), b.clone()],
        groups: vec![
            Group {
                name: "b".into(),
                nodes: vec![b.id],
                groups: vec!["a".into()],
                ..Default::default()
            },
            Group {
                name: "a".into(),
                nodes: vec![a.id],
                groups: vec!["b".into()],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let slot = OutboundIndex::UserBase as u8;
    assert_eq!(
        build_outbound_id_map(&config),
        std::collections::HashMap::from([(a.id, slot), (b.id, slot)])
    );
    assert_connectivity_matches_reference(&config);

    // Seeded configurations over cycles, final edges to nodes, namesakes,
    // groups and builtins, missing names, duplicate group names and depth.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % bound as u64) as usize
    };
    let nodes: Vec<_> = (0..5)
        .map(|index| {
            let name = ["n0", "n1", "n2", "n1", "n3"][index];
            canonical_socks5(name, &format!("127.0.1.{index}"), 1080, None)
        })
        .collect();
    let group_names = ["g0", "g1", "g2", "g3", "g4", "g5", "g6", "g7", "g8", "g9"];
    for _ in 0..2000 {
        let count = 1 + next(group_names.len());
        let name = |index: usize| group_names[index].to_string();
        let groups = (0..count)
            .map(|index| Group {
                name: if next(12) == 0 {
                    name(next(count))
                } else {
                    name(index)
                },
                policy: [
                    GroupPolicy::Selector,
                    GroupPolicy::URLTest,
                    GroupPolicy::Fallback,
                ][next(3)],
                nodes: (0..next(3)).map(|_| nodes[next(nodes.len())].id).collect(),
                groups: (0..next(3)).map(|_| name(next(count))).collect(),
                final_outbound: match next(8) {
                    0 => Some("direct".into()),
                    1 => Some("block".into()),
                    2 | 3 => Some(nodes[next(nodes.len())].name.clone()),
                    4 | 5 => Some(name(next(count))),
                    6 => Some("missing".into()),
                    _ => None,
                },
                exit: (next(4) == 0).then(|| nodes[next(nodes.len())].name.clone()),
                ..Default::default()
            })
            .collect();
        assert_connectivity_matches_reference(&Config {
            nodes: nodes.clone(),
            groups,
            ..Default::default()
        });
    }
}

#[tokio::test]
async fn affinity_changes_republish_groups_without_recompiling_routing() {
    let cp = test_cp().await;
    let mut config = cp.published.load().config.as_ref().clone();
    config.nodes = [("a", 9), ("b", 10)]
        .map(|(name, port)| canonical_socks5(name, "127.0.0.1", port, None))
        .to_vec();
    config.groups = ["changed", "stable"]
        .map(|name| Group {
            name: name.into(),
            policy: GroupPolicy::Score,
            nodes: config.nodes.iter().map(|node| node.id).collect(),
            ..Default::default()
        })
        .to_vec();
    let drain = DrainTracker::new();
    assert!(
        cp.apply_runtime_config(config, Default::default(), &drain)
            .await
            .accepted()
    );
    let plan = cp.active_routing_plan.read().plan.clone();
    for value in [Some(false), Some(true), None] {
        let active = cp.published.load().config.clone();
        let mut next = active.as_ref().clone();
        next.groups[0].own.tcp_udp_affinity = value.is_some();
        next.groups[0].tcp_udp_affinity = value.unwrap_or(true);
        assert!(!effective_config_unchanged(&active, &mut next));
        assert!(routing_state_reusable(&active, &next));
        assert!(restart_required_changes(&active, &next).is_empty());
        assert!(
            cp.apply_runtime_config(next, Default::default(), &drain)
                .await
                .accepted()
        );
        assert!(Arc::ptr_eq(&plan, &cp.active_routing_plan.read().plan));
        let active = cp.published.load().config.clone();
        assert_eq!(active.groups[0].tcp_udp_affinity, value.unwrap_or(true));
        assert!(active.groups[1].tcp_udp_affinity);
    }
}

#[tokio::test(start_paused = true)]
async fn network_change_reopens_score_only_for_interface_notifications() {
    use honk_outbound::group::ScoreOutcome;
    let config = score_reload_config(1);
    let id = config.nodes[0].id;
    let mut cp = control_plane(config);
    let manager = cp.published.load().group_manager.clone();
    let route = || {
        manager
            .score_route_for_group("score", id, score_reload_context())
            .unwrap()
    };
    let now = std::time::Instant::now();
    for _ in 0..3 {
        route()
            .admit(now)
            .unwrap()
            .finish(ScoreOutcome::NodeFailure, false, false, now);
    }
    assert!(route().admit(now).is_err());
    let mut auth = crate::subscription::SubscriptionAuthorizations::new(&[]).unwrap();
    let drain = DrainTracker::new();
    let (tx, mut rx) = mpsc::channel(4);
    cp.network_refresh_retry = Some(spawn_network_refresh_retry(tx));
    assert!(
        cp.dispatch_control_command(ControlCommand::NetworkChanged, &drain, &mut auth)
            .await
    );
    let flow = route()
        .admit(std::time::Instant::now())
        .expect("network change must rearm Score");
    flow.finish(
        ScoreOutcome::NodeFailure,
        true,
        false,
        std::time::Instant::now(),
    );
    for _ in 0..3 {
        assert!(
            cp.dispatch_control_command(rx.recv().await.unwrap(), &drain, &mut auth)
                .await
        );
        assert!(
            route().admit(std::time::Instant::now()).is_err(),
            "scheduled refresh reset the circuit"
        );
    }
    assert!(
        cp.dispatch_control_command(ControlCommand::NetworkChanged, &drain, &mut auth)
            .await
    );
    assert!(route().admit(std::time::Instant::now()).is_ok());
}
