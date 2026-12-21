use super::*;
use crate::parser::{SourceAccess, SourceLimits, load_indexed_dae_sources};
use std::{path::Path, sync::Arc};

fn facts(files: &[(&str, &str)]) -> CompatFacts {
    let overlay = files
        .iter()
        .map(|(name, text)| (Path::new("/tree").join(name), Arc::from(*text)))
        .collect();
    load_indexed_dae_sources(
        Path::new("/tree/main.dae"),
        &overlay,
        SourceAccess::Memory,
        SourceLimits::DEFAULT,
        &mut Vec::new(),
    )
    .unwrap()
    .1
    .compatibility
}

#[test]
fn last_winner_owns_the_span_and_omission_is_not_a_declaration() {
    let main =
        "include { a.dae b.dae }\nglobal { pprof_port: 9 }\nglobal { utls_imitate: firefox }";
    let child = "global { pprof_port: 17 }\nglobal { tcp_check_url: first.test, second.test }\ndns { upstream { same: 'tcp+udp://192.0.2.1' } }";
    let last = "global { pprof_port: 0 }\nglobal { utls_imitate: chrome_new }\nglobal { tcp_check_url: 'https://example.test' }\ndns { upstream { same: 'udp://192.0.2.2' } }\ngroup { 猫 { policy: fixed(9) } }";
    let report = facts(&[
        ("main.dae", main),
        ("b.dae", last),
        ("a.dae", child),
        ("orphan.dae", "global { mptcp: true }"),
    ])
    .report(CompatProfile::Daemon);
    assert_eq!(report.counts.total(), 2);
    let first = &report.items[0];
    assert_eq!(
        (
            first.setting,
            first.source_index,
            first.span.start_line,
            first.span.start_column,
            first.span.end_column
        ),
        ("global.pprof_port", 2, 1, 10, 23)
    );
    let second = &report.items[1];
    let line = last.lines().last().unwrap();
    let start = line.find("policy").unwrap() + 1;
    assert_eq!(
        (
            second.setting,
            second.source_index,
            second.span.start_line,
            second.span.start_column,
            second.span.end_column
        ),
        (
            "group.policy",
            2,
            5,
            start,
            start + "policy: fixed(9)".len()
        )
    );
}

#[test]
fn profiles_distinguish_daemon_consumers_from_host_owned_settings() {
    let f = facts(&[(
        "main.dae",
        "global {\n pprof_port: 0\n tproxy_port: 12345\n so_mark_from_dae: 0\n log_file: ''\n shutdown_wait_connections: false\n tls_implementation: tls\n nfqueue_enable: false\n}\ndns { bind: '' }\nexperimental { native_api {\n listen: '127.0.0.1:9099'\n record_flows: false\n record_logs: false\n record_memory: false\n record_dns_log: false\n record_traffic: false\n} clash_api { default_mode: Rule } }\ndatapath {\n tun {\n name: tun0\n mtu: 1500\n address4: 192.0.2.1/32\n table: 100\n rule_priority: 10000\n queues: 1\n host_facts: false\n capture { 0.0.0.0/0 }\n }\n}",
    )]);
    let keys = |p| {
        f.report(p)
            .items
            .into_iter()
            .map(|i| i.setting)
            .collect::<Vec<_>>()
    };
    assert_eq!(keys(CompatProfile::Daemon), ["global.pprof_port"]);
    assert_eq!(
        keys(CompatProfile::EmbeddedBareTun),
        [
            "global.pprof_port",
            "global.tproxy_port",
            "global.so_mark_from_dae",
            "global.log_file",
            "global.shutdown_wait_connections",
            "dns.bind",
            "experimental.native_api.listen",
            "experimental.clash_api.default_mode",
            "datapath.tun.name",
            "datapath.tun.mtu",
            "datapath.tun.address4",
            "datapath.tun.table",
            "datapath.tun.rule_priority",
            "datapath.tun.capture"
        ]
    );
}

#[test]
fn only_selected_probe_and_transport_shapes_are_reported() {
    for (config, expected) in [
        (
            "global { tcp_check_url: 'https://a.test', 'https://b.test' }",
            Some("first-http-target"),
        ),
        (
            "global { tcp_check_url: https://a.test, ftp://other.test }",
            None,
        ),
        (
            "global { udp_check_dns: 'name.test,192.0.2.2' }",
            Some("selected-dns-target"),
        ),
        ("global { udp_check_dns: '192.0.2.2' }", None),
        (
            "global { utls_imitate: Chrome }",
            Some("chrome-fingerprint"),
        ),
        ("global { utls_imitate: '' }", None),
        (
            "dns { upstream { label: 'udp+tcp://192.0.2.1' -> direct } }",
            Some("combined-dns-transport"),
        ),
        ("dns { upstream { label: 'tcp://192.0.2.1' } }", None),
        (
            "group { g { check_url: 'http://a.test' } }",
            Some("selector-check-url"),
        ),
        (
            "group { g {\n check_url: 'http://a.test'\n policy: urltest\n} }",
            None,
        ),
    ] {
        let report = facts(&[("main.dae", config)]).report(CompatProfile::Daemon);
        assert_eq!(
            report.items.iter().map(|i| i.code).collect::<Vec<_>>(),
            expected.into_iter().collect::<Vec<_>>(),
            "{config}"
        );
    }
}

#[test]
fn truncation_counts_every_source_before_limiting_items() {
    let groups = |n| {
        (0..n)
            .map(|i| format!("g{i} {{ policy: score(1) }}\n"))
            .collect::<String>()
    };
    let main = format!("include {{ child.dae }}\ngroup {{\n{} }}", groups(127));
    for (extra, total) in [("", 128), ("global { mptcp: false }", 129)] {
        let child = format!("global {{ pprof_port: 0 }}\n{extra}");
        let report =
            facts(&[("main.dae", &main), ("child.dae", &child)]).report(CompatProfile::Daemon);
        assert_eq!(
            (
                report.items.len(),
                report.counts.total(),
                report.counts.partially_applied_count
            ),
            (128, total, 127)
        );
        assert_eq!(
            (
                report.by_source[&0].total(),
                report.by_source[&1].skipped_count
            ),
            (127, total - 127)
        );
        assert_eq!(report.items[127].setting, "global.pprof_port");
    }
}
