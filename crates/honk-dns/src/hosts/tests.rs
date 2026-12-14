use super::*;
use crate::{
    response::{make_address_response, make_error_response, response_rcode},
    wire::build_dns_query,
};
use std::net::{Ipv4Addr, Ipv6Addr};

fn addresses<'a>(table: &'a HostsTable, domain: &str) -> Option<&'a [IpAddr]> {
    match table.target_for(domain)? {
        HostsTarget::Addresses(ips) => Some(ips),
        _ => None,
    }
}

fn load_sources(sources: &[&str]) -> io::Result<HostsTable> {
    HostsTable::from_texts(sources.iter().map(|s| (true, *s)))
}

fn chain(hops: usize) -> String {
    let mut rules = String::new();
    for hop in 0..hops {
        rules.push_str(&format!("full:n{hop}.test n{}.test\n", hop + 1));
    }
    rules.push_str(&format!("full:n{hops}.test 192.0.2.60\n"));
    rules
}

#[test]
fn parser_normalizes_aliases_and_deduplicates_addresses() {
    let hosts = HostsTable::parse(
        "127.0.0.1 LOCALHOST localhost. alias # inline comment\n\
         ::1 localhost\n\
         invalid ignored\n\
         192.0.2.1 alias alias\n",
    );

    assert_eq!(
        addresses(&hosts, "localhost"),
        Some(
            [
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ]
            .as_slice()
        )
    );
    assert_eq!(
        addresses(&hosts, "alias"),
        Some(
            [
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            ]
            .as_slice()
        )
    );
}

#[test]
fn oxidns_rules_match_with_oxidns_precedence() {
    let hosts = HostsTable::parse_rules(
        "domain:evsm.cc 10.0.0.1\n\
         domain:sub.evsm.cc 10.0.0.2\n\
         full:que.evsm.cc 10.0.0.3\n\
         regexp:^api\\. 10.0.0.4\n\
         keyword:api 10.0.0.5\n\
         keyword:cdn 10.0.0.6\n\
         plain.test 10.0.0.7\n",
    )
    .unwrap();
    let ip = |last| IpAddr::V4(Ipv4Addr::new(10, 0, 0, last));

    assert_eq!(addresses(&hosts, "www.evsm.cc"), Some([ip(1)].as_slice()));
    assert_eq!(addresses(&hosts, "x.sub.evsm.cc"), Some([ip(2)].as_slice()));
    assert_eq!(addresses(&hosts, "que.evsm.cc"), Some([ip(3)].as_slice()));
    assert_eq!(
        addresses(&hosts, "api.other.test"),
        Some([ip(4)].as_slice())
    );
    assert_eq!(
        addresses(&hosts, "static.cdn.test"),
        Some([ip(6)].as_slice())
    );
    assert_eq!(addresses(&hosts, "plain.test"), Some([ip(7)].as_slice()));
    assert_eq!(addresses(&hosts, "not-evsm.cc"), None);
    assert!(HostsTable::parse_rules("regexp:[ 10.0.0.1").is_err());
}

#[test]
fn oxidns_rule_file_supports_matcher_address_and_validation_forms() {
    let hosts = HostsTable::parse_rules(
        "# comment\n\
         full:FULL.TEST. 192.0.2.1 2001:db8::1 192.0.2.1 # trailing comment\n\
         bare.test 192.0.2.2\n\
         domain:SUFFIX.TEST. 192.0.2.3\n\
         regexp:(?i)^api[0-9]+\\.test$ 192.0.2.4\n\
         keyword:CDN 192.0.2.5\n\
         full:replace.test 192.0.2.6\n\
         full:replace.test 192.0.2.7\n",
    )
    .unwrap();
    let v4 = |last| IpAddr::V4(Ipv4Addr::new(192, 0, 2, last));

    assert_eq!(
        addresses(&hosts, "full.test"),
        Some([v4(1), IpAddr::V6("2001:db8::1".parse().unwrap())].as_slice())
    );
    assert_eq!(addresses(&hosts, "bare.test"), Some([v4(2)].as_slice()));
    assert_eq!(addresses(&hosts, "x.suffix.test"), Some([v4(3)].as_slice()));
    assert_eq!(addresses(&hosts, "api12.test"), Some([v4(4)].as_slice()));
    assert_eq!(
        addresses(&hosts, "static.cdn.test"),
        Some([v4(5)].as_slice())
    );
    assert_eq!(addresses(&hosts, "replace.test"), Some([v4(7)].as_slice()));

    let raw_regexp = HostsTable::parse_rules("regexp:^API\\.TEST$ 192.0.2.8\n").unwrap();
    assert_eq!(addresses(&raw_regexp, "api.test"), None);
    for invalid in [
        "full:no-address\n",
        "domain: 192.0.2.1\n",
        "full:bad-address 192.0.2.300\n",
    ] {
        assert!(
            HostsTable::parse_rules(invalid).is_err(),
            "accepted {invalid:?}"
        );
    }
}

#[test]
fn alias_rules_parse_for_every_matcher_kind() {
    let hosts = HostsTable::parse_rules(
        "full:FULL.TEST TARGET.TEST.\n\
         bare.test target.test\n\
         domain:suffix.test target.test\n\
         regexp:^api\\. target.test\n\
         keyword:cdn target.test\n\
         full:literal.test 192.0.2.1\n",
    )
    .unwrap();
    let alias = HostsTarget::Alias("target.test".into());

    for name in [
        "full.test",
        "bare.test",
        "x.suffix.test",
        "api.other",
        "static.cdn.other",
    ] {
        assert_eq!(hosts.target_for(name), Some(&alias), "{name}");
    }
    assert_eq!(
        addresses(&hosts, "literal.test"),
        Some([IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))].as_slice())
    );
    assert!(hosts.has_aliases);
    assert!(
        !HostsTable::parse_rules("full:a.test 192.0.2.1\n")
            .unwrap()
            .has_aliases
    );
}

#[test]
fn invalid_alias_rules_report_their_line() {
    for (rules, reason) in [
        ("full:mixed.test 192.0.2.1 target.test\n", "invalid IP"),
        ("full:mixed.test target.test 192.0.2.1\n", "only target"),
        ("full:two.test one.test other.test\n", "only target"),
        ("full:bad.test bad!name\n", "invalid IP or alias"),
        ("full:typo.test 192.0.2.300\n", "invalid IP or alias"),
        ("full:short.test 10.0.1\n", "invalid IP or alias"),
        ("full:SELF.test. self.test\n", "names itself"),
        ("self.test self.test.\n", "names itself"),
    ] {
        let error = HostsTable::parse_rules(&format!("# comment\nok.test 192.0.2.1\n{rules}"))
            .expect_err(rules)
            .to_string();
        assert!(error.contains("on line 3"), "{rules:?}: {error}");
        assert!(error.contains(reason), "{rules:?}: {error}");
    }
}

#[test]
fn later_definitions_replace_earlier_ones_across_target_kinds() {
    let mut hosts = HostsTable::parse_rules(
        "full:exact.test 192.0.2.1\n\
         full:exact.test target.test\n\
         domain:suffix.test target.test\n\
         domain:suffix.test 192.0.2.2\n",
    )
    .unwrap();
    assert_eq!(
        hosts.target_for("exact.test"),
        Some(&HostsTarget::Alias("target.test".into()))
    );
    assert_eq!(
        addresses(&hosts, "x.suffix.test"),
        Some([IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))].as_slice())
    );

    hosts.merge(HostsTable::parse_rules("full:exact.test 192.0.2.3\n").unwrap());
    assert_eq!(
        addresses(&hosts, "exact.test"),
        Some([IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3))].as_slice())
    );
}

#[test]
fn system_hosts_format_still_ignores_lines_without_a_leading_address() {
    let hosts = HostsTable::parse("alias.test target.test\n192.0.2.1 target.test\n");
    assert_eq!(hosts.target_for("alias.test"), None);
    assert!(!hosts.has_aliases);
}

#[test]
fn alias_loops_and_long_chains_fail_to_load_after_merging() {
    let nine = chain(9);
    let cases: [(&[&str], &str); 6] = [
        (
            &["domain:corp.test host.corp.test\n"],
            "domain:corp.test -> host.corp.test: the chain loops",
        ),
        (
            &["keyword:cdn cdn.example.net\n"],
            "keyword:cdn -> cdn.example.net: the chain loops",
        ),
        (
            &["regexp:^api\\. api.example.net\n"],
            "regexp:^api\\. -> api.example.net: the chain loops",
        ),
        (
            &["full:a.test b.test\nfull:b.test a.test\n"],
            "the chain loops",
        ),
        (
            &["full:a.test b.test\n", "full:b.test a.test\n"],
            "the chain loops",
        ),
        (&[nine.as_str()], "the chain is longer than 8 aliases"),
    ];
    for (sources, expected) in cases {
        let error = load_sources(sources)
            .expect_err("invalid alias chain")
            .to_string();
        assert!(error.contains(expected), "{sources:?}: {error}");
    }

    assert!(load_sources(&[chain(8).as_str()]).is_ok());
    let replaced = load_sources(&[
        "full:a.test b.test\nfull:b.test a.test\n",
        "full:b.test 192.0.2.1\n",
    ])
    .expect("replaced loop");
    assert!(replaced.has_aliases);
}

#[test]
fn has_aliases_follows_the_final_definitions() {
    let has_aliases = |sources: &[&str]| load_sources(sources).unwrap().has_aliases;

    assert!(!has_aliases(&[
        "full:a.test b.test\nfull:a.test 192.0.2.1\n"
    ]));
    assert!(!has_aliases(&[
        "full:a.test b.test\n",
        "full:a.test 192.0.2.1\n"
    ]));
    assert!(!has_aliases(&[
        "domain:a.test b.test\n",
        "domain:a.test 192.0.2.1\n"
    ]));
    assert!(has_aliases(&[
        "full:a.test b.test\n",
        "full:c.test 192.0.2.1\n"
    ]));
}

#[test]
fn alias_target_query_preserves_opt_options_flags_and_question_fields() {
    for qtype in [1, 28] {
        for compressed in [false, true] {
            let mut query = build_dns_query("a.test", qtype);
            query[..4].copy_from_slice(&[0x12, 0x34, 0x01, 0x30]);
            let root = query.len() - 5;
            query[10..12].copy_from_slice(&1u16.to_be_bytes());
            if compressed {
                query.extend_from_slice(&(0xc000 | root as u16).to_be_bytes());
            } else {
                query.push(0);
            }
            let opt = [
                0, 41, 0x05, 0x00, 0, 1, 0x80, 0x01, 0, 7, 0xfd, 0xe9, 0, 3, 1, 2, 3,
            ];
            query.extend_from_slice(&opt);
            assert!(!QueryContext::parse(&query).unwrap().is_cacheable());
            let target = retarget_query(
                &query,
                &QueryContext::parse(&query).unwrap(),
                "longer.example",
            )
            .unwrap();
            assert_eq!(&target[..12], &query[..12]);
            let parsed = QueryContext::parse(&target).unwrap();
            assert_eq!(
                parsed.qname().unwrap().to_domain_name().unwrap(),
                "longer.example"
            );
            assert_eq!(parsed.qtype().unwrap().get(), qtype);
            assert_eq!(parsed.qclass().unwrap().get(), 1);
            let end = parsed.question_offsets().unwrap().end();
            assert_eq!(target[end], 0);
            assert_eq!(&target[end + 1..], &opt);
        }
    }
}

#[test]
fn alias_rejects_unsupported_query_sections_before_io() {
    for (section, owner) in [
        (6, vec![0]),
        (8, vec![0]),
        (10, vec![0]),
        (10, vec![0xc0, 0x0e]),
    ] {
        let mut query = build_dns_query("a.test", 1);
        query[section..section + 2].copy_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&owner);
        query.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        assert!(QueryContext::parse(&query).is_ok());
        let error = retarget_query(
            &query,
            &QueryContext::parse(&query).unwrap(),
            "longer.example",
        )
        .unwrap_err();
        assert!(error.to_string().contains("unsupported hosts alias query"));
    }
}

#[test]
fn composite_response_keeps_target_errors_and_does_not_authenticate_local_aliases() {
    let target = build_dns_query("target.test", 1);
    for version in [None, Some(0), Some(1)] {
        let mut wire = build_dns_query("alias.test", 1);
        if let Some(v) = version {
            wire[11] = 1;
            wire.extend_from_slice(&[0, 0, 41, 4, 208, 0, v, 128, 0, 0, 0]);
        }
        let query = QueryContext::parse(&wire).unwrap();
        for rcode in [16, 23] {
            let mut remote =
                make_error_response(&QueryContext::parse(&target).unwrap(), rcode & 15);
            remote[11] = 1;
            remote.extend_from_slice(&[0, 0, 41, 4, 208, 1, 0, 0, 0, 0, 0]);
            let reply = alias_response(&wire, &query, &["target.test"], &remote).unwrap();
            assert_eq!(
                response_rcode(&reply).unwrap(),
                if version.is_some() {
                    u16::from(rcode)
                } else {
                    2
                }
            );
            assert_eq!(reply[6..10], [0; 4]);
            let parsed = QueryContext::parse(&reply).unwrap();
            assert_eq!(parsed.edns().is_some(), version.is_some());
            if let Some(opt) = parsed.edns() {
                assert_eq!(opt.version(), 0);
                assert_eq!(opt.advertised_size(), 1232);
                assert!(opt.dnssec_ok());
            }
        }
    }
    let alias = build_dns_query("alias.test", 1);
    let query = QueryContext::parse(&alias).unwrap();
    let mut remote = make_address_response(
        &target,
        &QueryContext::parse(&target).unwrap(),
        &[IpAddr::from([192, 0, 2, 80])],
        60,
    );
    remote[2] |= 6;
    remote[3] |= 32;
    let reply = alias_response(&alias, &query, &["target.test"], &remote).unwrap();
    assert_eq!(reply[2] & 6, 2);
    assert_eq!(reply[3] & 32, 0);
    for rdata in [&[][..], &[0xc0], &[0, 0]] {
        let mut broken = remote.clone();
        broken[7] = 2;
        broken.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, rdata.len() as u8]);
        broken.extend_from_slice(rdata);
        assert!(alias_response(&alias, &query, &["target.test"], &broken).is_err());
    }
}
