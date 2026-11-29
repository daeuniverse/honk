use super::tests::{admit, fixture};
use super::*;

#[test]
fn ech_is_bounded_and_inline_material_wins_without_opening_a_file() {
    let temp = tempfile::tempdir().unwrap();
    let mut loaded = fixture(
        temp.path(),
        "node { tls: 'trojan://credential@127.0.0.1:443#tls' }",
    );
    let ech = temp.path().join("private.ech");
    let tls = loaded.config.nodes[0].tls_mut().unwrap();
    tls.ech_config_path = Some(ech.to_string_lossy().into_owned());
    loaded.config.nodes[0].id = loaded.config.nodes[0].derive_id();
    let active = loaded.config.clone();
    assert_eq!(
        admit(loaded.clone(), &active)
            .err()
            .unwrap()
            .diagnostic
            .code,
        "missing-offline-dependency"
    );
    fs::write(&ech, "not base64!!").unwrap();
    let error = admit(loaded.clone(), &active).err().unwrap();
    assert_eq!(error.diagnostic.code, "invalid-tls-config");
    assert!(!error.to_string().contains("credential"));
    assert!(!error.to_string().contains("private.ech"));
    fs::write(&ech, "AA==\n").unwrap();
    let error = admit(loaded.clone(), &active).err().unwrap();
    assert_eq!(error.diagnostic.code, "invalid-tls-config");
    let valid_ech = crate::test_support::VALID_ECH_CONFIG_B64;
    let valid_ech_file = format!("{valid_ech}\n");
    fs::write(&ech, &valid_ech_file).unwrap();
    let admitted = admit(loaded.clone(), &active).unwrap();
    assert_eq!(admitted.dependencies[0].bytes, valid_ech_file.len());
    assert_eq!(
        admitted.dependencies,
        admitted
            .recapture_dependencies(
                &active,
                Path::new(&active.global.data_dir),
                SourceLimits::default(),
                &[],
            )
            .unwrap()
    );
    fs::remove_file(&ech).unwrap();
    loaded.config.nodes[0].tls_mut().unwrap().ech_config = Some(valid_ech.into());
    loaded.config.nodes[0].id = loaded.config.nodes[0].derive_id();
    let admitted = admit(loaded, &active).unwrap();
    assert!(admitted.dependencies.is_empty());
    assert!(
        admitted
            .recapture_dependencies(
                &active,
                Path::new(&active.global.data_dir),
                SourceLimits::default(),
                &[],
            )
            .unwrap()
            .is_empty()
    );
}

#[test]
fn quic_node_with_tls_false_enforces_ech_path_authorization_and_recapture() {
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let ech = outside.path().join("private.ech");
    let body = format!("{}\n", crate::test_support::VALID_ECH_CONFIG_B64);
    fs::write(&ech, &body).unwrap();

    let mut loaded = fixture(temp.path(), "");
    let mut active = loaded.config.clone();
    let mut quic_node = honk_config::node::Node {
        name: "hy2-flat".into(),
        address: "127.0.0.1:443".into(),
        host: "127.0.0.1".into(),
        port: 443,
        outbound: honk_config::node::OutboundConfig::from_protocol(
            honk_config::types::NodeProtocol::Hysteria2,
        ),
        ..Default::default()
    };
    let hy2 = quic_node.hysteria2_mut().unwrap();
    hy2.auth = Some("secret".into());
    hy2.quic.tls.enabled = false;
    hy2.quic.tls.ech_config_path = Some(ech.to_string_lossy().into_owned());
    quic_node.id = quic_node.derive_id();
    loaded.config.nodes.push(quic_node.clone());

    let error = admit(loaded.clone(), &active).err().unwrap();
    assert_eq!(error.diagnostic.code, "offline-dependency-denied");
    assert!(!error.to_string().contains("private.ech"));

    active.nodes.push(quic_node);
    let admitted = admit(loaded, &active).unwrap();
    assert_eq!(admitted.dependencies.len(), 1);
    assert_eq!(
        admitted.dependencies[0].path,
        fs::canonicalize(&ech).unwrap()
    );
    assert_eq!(admitted.dependencies[0].bytes, body.len());
    assert_eq!(
        admitted.dependencies,
        admitted
            .recapture_dependencies(
                &active,
                Path::new(&active.global.data_dir),
                SourceLimits::default(),
                &[],
            )
            .unwrap()
    );
}

#[test]
fn reality_nodes_skip_unused_ech_path_capture_regardless_of_tls_flag() {
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let ech = outside.path().join("unused.ech");
    fs::write(&ech, "not base64!!").unwrap();

    for tls_enabled in [false, true] {
        let mut loaded = fixture(temp.path(), "");
        let active = loaded.config.clone();
        let mut reality_node = honk_config::node::Node {
            name: format!("reality-{tls_enabled}"),
            address: "127.0.0.1:443".into(),
            host: "127.0.0.1".into(),
            port: 443,
            outbound: honk_config::node::OutboundConfig::from_protocol(
                honk_config::types::NodeProtocol::VLess,
            ),
            ..Default::default()
        };
        let vless = reality_node.vless_mut().unwrap();
        vless.uuid = Some("11111111-1111-4111-8111-111111111111".into());
        vless.tls.enabled = tls_enabled;
        vless.tls.sni = Some("mask.example".into());
        vless.tls.reality_public_key = Some("jHkr1EmJCyQxjU0HXJlNblVdXB4Z7yODHJhgJ5lqmzc".into());
        vless.tls.ech_config_path = Some(ech.to_string_lossy().into_owned());
        reality_node.id = reality_node.derive_id();
        loaded.config.nodes.push(reality_node);

        let admitted = admit(loaded, &active).unwrap();
        assert!(
            admitted.dependencies.is_empty(),
            "tls_enabled={tls_enabled}"
        );
        assert!(
            admitted
                .recapture_dependencies(
                    &active,
                    Path::new(&active.global.data_dir),
                    SourceLimits::default(),
                    &[],
                )
                .unwrap()
                .is_empty(),
            "tls_enabled={tls_enabled}"
        );
    }
}

#[test]
fn unused_active_ech_paths_do_not_authorize_external_reads() {
    let temp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret_ech = outside.path().join("secret.ech");
    let secret_path = secret_ech.to_string_lossy().into_owned();
    fs::write(
        &secret_ech,
        format!("{}\n", crate::test_support::VALID_ECH_CONFIG_B64),
    )
    .unwrap();

    let tls_candidate = || {
        let mut loaded = fixture(
            temp.path(),
            "node { tls: 'trojan://credential@127.0.0.1:443#tls' }",
        );
        loaded.config.nodes[0].tls_mut().unwrap().ech_config_path = Some(secret_path.clone());
        loaded.config.nodes[0].id = loaded.config.nodes[0].derive_id();
        loaded
    };
    let hosts_candidate = || {
        fixture(
            temp.path(),
            &format!("dns {{ use_host: '{}' }}", secret_ech.display()),
        )
    };

    for tls_enabled in [false, true] {
        let mut active = fixture(temp.path(), "").config;
        let mut reality = honk_config::node::Node {
            name: format!("active-reality-{tls_enabled}"),
            address: "127.0.0.1:443".into(),
            host: "127.0.0.1".into(),
            port: 443,
            outbound: honk_config::node::OutboundConfig::from_protocol(
                honk_config::types::NodeProtocol::VLess,
            ),
            ..Default::default()
        };
        let vless = reality.vless_mut().unwrap();
        vless.uuid = Some("11111111-1111-4111-8111-111111111111".into());
        vless.tls.enabled = tls_enabled;
        vless.tls.sni = Some("mask.example".into());
        vless.tls.reality_public_key = Some("jHkr1EmJCyQxjU0HXJlNblVdXB4Z7yODHJhgJ5lqmzc".into());
        vless.tls.ech_config_path = Some(secret_path.clone());
        reality.id = reality.derive_id();
        active.nodes.push(reality);

        assert_eq!(
            admit(tls_candidate(), &active)
                .err()
                .unwrap()
                .diagnostic
                .code,
            "offline-dependency-denied",
            "reality active tls_enabled={tls_enabled} must not authorize TLS ech_config_path"
        );
        assert_eq!(
            admit(hosts_candidate(), &active)
                .err()
                .unwrap()
                .diagnostic
                .code,
            "offline-dependency-denied",
            "reality active tls_enabled={tls_enabled} must not authorize dns.use_host"
        );
    }

    let mut active = tls_candidate().config;
    active.nodes[0].tls_mut().unwrap().ech_config =
        Some(crate::test_support::VALID_ECH_CONFIG_B64.into());
    active.nodes[0].id = active.nodes[0].derive_id();

    assert_eq!(
        admit(tls_candidate(), &active)
            .err()
            .unwrap()
            .diagnostic
            .code,
        "offline-dependency-denied"
    );
    assert_eq!(
        admit(hosts_candidate(), &active)
            .err()
            .unwrap()
            .diagnostic
            .code,
        "offline-dependency-denied"
    );

    active.nodes[0].tls_mut().unwrap().ech_config = None;
    active.nodes[0].id = active.nodes[0].derive_id();
    assert!(admit(tls_candidate(), &active).is_ok());
}
