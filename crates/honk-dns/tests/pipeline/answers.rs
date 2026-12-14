use super::*;

#[tokio::test]
async fn policy_and_answer_classification_preserve_address_and_rcode_boundaries() {
    let mut cfg = config(&["default", "default"]);
    let policy = build(&cfg, Default::default()).policy;
    cfg.upstream[0].address = "192.0.2.123:5353".into();
    assert_ne!(build(&cfg, Default::default()).policy, policy);

    for ip in ["0.0.0.0", "127.0.0.1", "::ffff:127.0.0.1"] {
        let ip: IpAddr = ip.parse().unwrap();
        let ty = if ip.is_ipv4() { 1 } else { 28 };
        let mut f = Fixture::new(&DnsConfig::default());
        f.ex.script("default", ty, Behavior::Ip(ip));
        let o = f
            .run(input(&build_dns_query("address.test", ty)))
            .await
            .unwrap();
        assert_eq!(extract_ips_with_ttl(&o.rendered)[0].0, ip);
        assert_eq!(o.projection, ProjectionPermission::Retain);
    }

    for (ip, mapped_prefix, matched) in [
        ("0.0.0.1", false, true),
        ("::", false, true),
        ("::ffff:10.0.0.1", false, true),
        ("::ffff:8.8.8.8", false, false),
        ("::ffff:10.0.0.1", true, true),
    ] {
        let ip: IpAddr = ip.parse().unwrap();
        let ty = if ip.is_ipv4() { 1 } else { 28 };
        let predicate = if mapped_prefix {
            Predicate::RespIp {
                cidrs: vec!["::ffff:10.0.0.0/104".parse().unwrap()],
                geoip: vec![],
            }
        } else {
            Predicate::RespIp {
                cidrs: vec![],
                geoip: vec!["private".into()],
            }
        };
        let mut cfg = config(&["default"]);
        cfg.routing.flat = Some(table(
            vec![],
            vec![
                forward("default"),
                StageExpr::Response(table(
                    vec![(cond(predicate), vec![StageExpr::Reject(Reject::Nodata)])],
                    vec![StageExpr::Accept],
                )),
            ],
        ));
        let mut f = Fixture::new(&cfg);
        f.ex.script("default", ty, Behavior::Ip(ip));
        assert_eq!(
            f.run(input(&build_dns_query("match.test", ty)))
                .await
                .unwrap()
                .answer
                .status
                == OutcomeStatus::Rejected,
            matched,
            "{ip}"
        );
    }
    let w = build_dns_query("error.test", 1);
    let q = QueryContext::parse(&w).unwrap();
    let mut error = make_address_response(&w, &q, &[IpAddr::from([192, 0, 2, 1])], 17);
    error[3] = (error[3] & 0xf0) | 2;
    assert!(!honk_dns::wire::has_answer(&error, 1));
    let mut cname = make_error_response(&q, 3);
    cname[7] = 1;
    cname.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 4, 2, b'o', b'k', 0]);
    assert!(honk_dns::wire::any_cname(&cname, |name| name == "ok"));
}

#[test]
fn udp_truncation_retains_opt_without_overrun_or_pointer_relocation() {
    let w = build_dns_query("opt.test", 1);
    let q = QueryContext::parse(&w).unwrap();
    let prefix = make_error_response(&q, 0);
    let a = [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 17, 0, 4, 192, 0, 2, 1];
    let opt = [0, 0, 41, 4, 208, 1, 0, 0x80, 0, 0, 0];
    let pointer = |pos: usize| (0xc000 | u16::try_from(pos).unwrap()).to_be_bytes();
    let render = |wire: &[u8], limit: usize| {
        let caller = QueryContext::parse_with_profile(
            &w,
            IngressProfile::Udp {
                advertised_size: limit.try_into().unwrap(),
            },
        )
        .unwrap();
        let out = ResponseTemplate::validate(&q, wire)
            .unwrap()
            .render(&caller)
            .unwrap();
        assert!(out.len() <= limit);
        assert!(honk_dns::response::is_truncated(&out));
        assert_eq!(response_rcode(&out), Ok(16));
        out
    };
    let mut wire = prefix.clone();
    wire[7] = 3;
    wire[11] = 1;
    for _ in 0..3 {
        wire.extend_from_slice(&a);
    }
    wire.extend_from_slice(&opt);
    let limit = prefix.len() + a.len() + opt.len();
    let tail = render(&wire, limit);
    assert_eq!((tail[7], tail[11]), (1, 1));
    assert_eq!(&tail[limit - opt.len()..], opt);

    let mut wire = prefix.clone();
    wire[7] = 1;
    wire[11] = 1;
    wire.extend_from_slice(&a);
    wire.extend_from_slice(&pointer(w.len() - 5));
    wire.extend_from_slice(&opt[1..]);
    let edge = render(&wire, limit);
    assert_eq!(edge.len(), limit);
    assert_eq!(&edge[limit - opt.len()..], opt);

    wire[11] = 4;
    let owner = wire.len();
    wire.extend_from_slice(&[1, b'x', 0]);
    wire.extend_from_slice(&a[2..]);
    wire.extend_from_slice(&pointer(owner));
    wire.extend_from_slice(&a[2..]);
    let limit = wire.len();
    wire.extend_from_slice(&a);
    let kept = render(&wire, limit);
    assert_eq!((kept[7], kept[11]), (1, 3));
    assert_eq!(&kept[prefix.len()..], &wire[prefix.len()..limit]);
}
