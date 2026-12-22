//! Parse the repository-root example `.dae` configuration files to keep them
//! in sync with the `Config` schema and the dae-syntax parser.

use honk_config::{Config, group::GroupPolicy};

fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn load_clean(name: &str) -> Config {
    let path = repo_root().join(name);
    let path = path.to_str().unwrap();
    let mut diagnostics = Vec::new();
    let config = Config::from_file_with_detailed_diagnostics(path, &mut diagnostics)
        .unwrap_or_else(|e| panic!("{name} failed to parse: {e}"));
    assert!(
        diagnostics.is_empty(),
        "{name} emitted diagnostics: {diagnostics:?}"
    );
    config
}

#[test]
fn test_config_dae_parses() {
    let config = load_clean("config.dae");
    config.validate().expect("config.dae invalid");

    assert_eq!(config.global.wan_interface, ["auto"]);
    assert!(config.global.lan_interface.is_empty());
    assert!(config.global.nfqueue_enable);
    assert_eq!(config.global.data_dir, "/var/lib/honk");

    // Static backup node, canonical subscription block, and Score v2 / Selector groups.
    assert_eq!(config.nodes.len(), 1);
    assert_eq!(config.nodes[0].name, "backup");
    assert_eq!(config.subscriptions.len(), 1);
    assert_eq!(config.subscriptions[0].name, "provider");
    assert_eq!(config.subscriptions[0].update_interval, 6 * 3600);
    assert_eq!(config.subscriptions[0].download_detour, "direct");

    assert_eq!(config.groups.len(), 5);
    assert_eq!(config.groups[0].name, "manual");
    assert_eq!(config.groups[0].policy, GroupPolicy::Selector);
    assert_eq!(config.groups[1].name, "auto");
    assert_eq!(config.groups[1].policy, GroupPolicy::Score);
    assert_eq!(config.groups[4].name, "proxy");
    assert_eq!(config.groups[4].policy, GroupPolicy::Selector);
    assert_eq!(config.groups[4].default.as_deref(), Some("auto"));
    assert_eq!(config.groups[4].groups, ["auto", "hk", "us", "manual"]);

    // Routing ends in the proxy group fallback.
    assert!(!config.routing.rules.is_empty());
    assert_eq!(config.routing.default_outbound, "proxy");

    // Tier 2 DNS pipeline: wire-TTL cache, 3 upstreams, 2 resolvers, flat routing.
    assert_eq!(config.dns.upstream.len(), 3);
    assert!(config.dns.cache.policy.is_some());
    assert_eq!(config.dns.cache.max_size, 10000);
    assert_eq!(config.dns.resolver.as_ref().map(|r| r.0.len()), Some(2));
    let flat = config
        .dns
        .routing
        .flat
        .as_ref()
        .expect("config.dae must use Tier 2 flat DNS routing");
    assert_eq!(flat.rules.len(), 4);
    assert!(flat.fallback.is_some());

    // Experimental sections parsed from dae syntax.
    let controller = config
        .experimental
        .clash_api
        .external_controller
        .parse::<std::net::SocketAddr>()
        .expect("config.dae controller must be a numeric socket address");
    assert!(controller.ip().is_loopback());
    assert_eq!(config.experimental.clash_api.external_ui, "zashboard");
    assert_eq!(config.experimental.cache_file.enabled, Some(true));
}

#[test]
fn test_config_min_dae_parses() {
    let config = load_clean("config.min.dae");
    config.validate().expect("config.min.dae invalid");

    assert_eq!(config.global.wan_interface, ["auto"]);
    assert!(config.global.lan_interface.is_empty());
    assert!(!config.global.nfqueue_enable);
    assert_eq!(config.nodes.len(), 1);
    assert_eq!(config.nodes[0].name, "my_proxy");
    assert_eq!(config.groups.len(), 1);
    assert_eq!(config.groups[0].name, "proxy");
    assert_eq!(config.groups[0].policy, GroupPolicy::Selector);
    assert_eq!(config.routing.rules.len(), 1);
    assert_eq!(config.routing.default_outbound, "proxy");
    assert!(config.experimental.cache_file.stores_selections());
    assert!(!config.experimental.cache_file.stores_mode());
}

#[test]
fn test_example_dae_parses() {
    let config = load_clean("example.dae");
    config.validate().expect("example.dae invalid");

    assert_eq!(config.global.wan_interface, ["auto"]);
    assert!(config.global.lan_interface.is_empty());
    assert_eq!(config.global.data_dir, "/var/lib/honk");

    // Four share-link nodes, one modern subscription block, and two groups (manual + auto).
    assert_eq!(config.nodes.len(), 4);
    assert_eq!(config.subscriptions.len(), 1);
    assert_eq!(config.subscriptions[0].name, "mysub");
    assert_eq!(config.groups.len(), 2);
    assert_eq!(config.groups[0].name, "manual");
    assert_eq!(config.groups[0].policy, GroupPolicy::Selector);
    assert_eq!(config.groups[1].name, "auto");
    assert_eq!(config.groups[1].policy, GroupPolicy::Score);

    // Six routing rules, falling back to the Score v2 auto group.
    assert_eq!(config.routing.rules.len(), 6);
    assert_eq!(config.routing.default_outbound, "auto");

    // Tier 2 DNS pipeline; clash API on localhost; cache file enabled in sample.
    assert_eq!(config.dns.upstream.len(), 3);
    assert!(config.dns.cache.policy.is_some());
    assert_eq!(config.dns.resolver.as_ref().map(|r| r.0.len()), Some(2));
    let flat = config
        .dns
        .routing
        .flat
        .as_ref()
        .expect("example.dae must use Tier 2 flat DNS routing");
    assert_eq!(flat.rules.len(), 4);
    assert!(flat.fallback.is_some());
    assert_eq!(
        config.experimental.clash_api.external_controller,
        "127.0.0.1:9090"
    );
    assert_eq!(config.experimental.clash_api.external_ui, "zashboard");
    assert_eq!(config.experimental.cache_file.enabled, Some(true));
    assert_eq!(
        config.experimental.cache_file.legacy_cache_file(),
        (None, None)
    );
}
