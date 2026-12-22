use super::*;

impl AdmissionProfile {
    pub(crate) fn configure_listener(self, config: &mut Config) {
        if self.in_process() {
            config.apply_embedded_tun_defaults();
            let listener = &mut config.experimental.native_api;
            listener.enabled = false;
            listener.config_write = false;
            listener.password_auth = false;
            listener.ui.clear();
        }
    }

    pub(crate) fn validate_datapath(
        self,
        config: &Config,
        source: &SourceRef,
    ) -> Result<(), DetailedConfigError> {
        use crate::DatapathProfileError::*;
        if self == Self::Daemon {
            crate::validate_packet_build(config, source)?;
        }
        crate::DatapathProfile::for_capture(self.in_process())
            .validate(config, || source.clone())
            .map_err(|cause| {
                let message = match cause {
                    #[cfg(target_os = "linux")]
                    Xdp(_) | Tun(_) => "datapath policy is unsupported by its execution profile",
                    #[cfg(not(target_os = "linux"))]
                    TunRequiresLinux => "TUN requires Linux",
                    #[cfg(all(feature = "embedded", packet_datapath))]
                    Embedded(error) => return error,
                };
                error(source, "datapath", "invalid-datapath-config", message)
            })
    }

    pub(crate) fn admit_operator(
        self,
        mut config: Config,
        source: SourceRef,
        diagnostics: &mut Vec<DetailedDiagnostic>,
    ) -> Result<Config, DetailedConfigError> {
        self.configure_listener(&mut config);
        match self {
            Self::Daemon => crate::admit_operator_config(config, source, diagnostics),
            #[cfg(all(feature = "embedded", packet_datapath))]
            Self::EmbeddedBareTun => crate::admit_operator_with(
                config,
                source,
                diagnostics,
                crate::tun::admission::validate_embedded_tun_config,
            ),
        }
    }
}

// Never expose matcher text, paths or the raw compiler error. On overflow the
// parser's source ordinal survives deduplication and execution-priority sorting.
fn routing_error(sources: &[SourceSnapshot], cause: anyhow::Error) -> DetailedConfigError {
    let source = &sources[0].source;
    let Some(limit) = cause.downcast_ref::<crate::routing::DomainLimit>() else {
        return error(
            source,
            "routing",
            "invalid-routing-config",
            "routing configuration cannot be compiled",
        );
    };
    let mut error = DetailedConfigError::new(
        ErrorCategory::Validation,
        "invalid-routing-config",
        source.clone(),
        SettingPath::new("routing").field("rules").index(limit.rule),
        if limit.limit == honk_ebpf_common::ROUTING_FACT_CAPACITY {
            "routing rule exceeds the limit of 256 distinct domain predicates"
        } else {
            "routing rule exceeds the limit of 4096 distinct domain predicates"
        },
    );
    let diagnostic = &mut error.diagnostic;
    diagnostic.entry_index = Some(limit.rule);
    if let Ok(index) = honk_config::parser::source_edit::SourceIndex::build(sources)
        && let Some(row) = index.routing.rules.get(limit.rule - 1)
    {
        let location = row.location;
        diagnostic.source = sources[location.source_index].source.clone();
        diagnostic.span = Some(row.byte_span.clone());
        diagnostic.line = Some(location.span.start_line);
        diagnostic.byte_column = Some(location.span.start_column);
        diagnostic.span_end = Some((location.span.end_line, location.span.end_column));
    }
    error
}

impl CapturedConfig {
    /// Drops the captured asset bytes that [`Self::with_geo`] replaces, so a
    /// geodata update does not hold the loaded files beside the downloads.
    pub(crate) fn release_geo(&mut self) {
        self.geo = GeoSourceSet::load(&GeoRequirements::default());
    }

    pub(crate) fn with_geo(mut self, geo: GeoSourceSet) -> Result<Self, DetailedConfigError> {
        let requirements = GeoRequirements::for_traffic(&self.config.routing.rules)
            .union(&GeoRequirements::for_dns(&self.config.dns));
        let source = &self.sources[0].source;
        self.dependencies.retain(|dependency| !dependency.asset);
        self.dependencies.extend(
            geo_dependencies(&geo, &requirements)
                .map_err(|cause| dependency_error(source, "routing", cause))?,
        );
        self.dependencies.sort_unstable();
        self.geo = geo;
        self.retain_geo = true;
        Ok(self)
    }

    pub(crate) fn validate_for(
        self,
        profile: AdmissionProfile,
    ) -> Result<ValidatedConfig, DetailedConfigError> {
        let Self {
            config,
            sources,
            dependencies,
            geo,
            retain_geo,
            hosts,
            ech_paths,
            dependency_root,
        } = self;
        let source = &sources[0].source;
        profile.validate_datapath(&config, source)?;
        let dns_requirements = GeoRequirements::for_dns(&config.dns);
        let requirements =
            GeoRequirements::for_traffic(&config.routing.rules).union(&dns_requirements);
        geo.validate(&requirements)
            .map_err(|cause| dependency_error(source, "routing", cause))?;
        let hosts_digest = hosts.fingerprint();
        let hosts = hosts
            .parse()
            .map_err(|cause| dependency_error(source, "dns", cause))?;
        Router::from_config_sharing(
            &config.routing,
            &geo,
            &mut Default::default(),
            crate::DatapathProfile::for_capture(profile.in_process()),
        )
        .and_then(|router| ControlPlane::compile_routing_plan(&config, &router))
        .map_err(|cause| routing_error(&sources, cause))?;
        honk_dns::compiler::compile(
            &config.dns,
            &geo.assets(&dns_requirements),
            &mut Default::default(),
            hosts,
            &crate::dns::ecs_probe::known_prefixes(&config.dns),
            hosts_digest,
            geo.fingerprint_for(&dns_requirements),
        )
        .map_err(|_| {
            error(
                source,
                "dns",
                "invalid-dns-config",
                "DNS policy configuration is invalid",
            )
        })?;
        Ok(ValidatedConfig {
            config,
            sources,
            dependencies,
            geo_sources: retain_geo.then_some(geo),
            ech_paths,
            dependency_root,
        })
    }
}

impl ValidatedConfig {
    pub(crate) fn recapture_dependencies(
        &self,
        active: &Config,
        data_dir: &Path,
        limits: SourceLimits,
        deferred: &[honk_config::subscription::Subscription],
    ) -> io::Result<Vec<DependencySnapshot>> {
        let mut capture = Capture::new(
            &self.sources,
            self.dependency_root.as_deref(),
            active,
            data_dir,
            limits,
            &[],
        )?;
        if self
            .config
            .subscriptions
            .iter()
            .any(|subscription| subscription.enabled)
        {
            let store = StoredBodies::open(data_dir)?;
            for (index, subscription) in self
                .config
                .subscriptions
                .iter()
                .enumerate()
                .filter(|(_, subscription)| subscription.enabled)
            {
                if deferred.iter().any(|owner| {
                    crate::subscription::supervisor::same_subscription_source_spec(
                        owner,
                        subscription,
                    )
                }) {
                    continue;
                }
                if let Some(body) = store
                    .as_ref()
                    .map(|store| store.find(subscription))
                    .transpose()?
                    .flatten()
                {
                    let (label, length) = (body.label.clone(), body.length);
                    capture.stored(label, length, DependencyReader::Subscription(index), || {
                        body.read()
                    })?;
                }
            }
        }
        let requirements = GeoRequirements::for_traffic(&self.config.routing.rules)
            .union(&GeoRequirements::for_dns(&self.config.dns));
        let mut dependencies = if let Some(geo) = &self.geo_sources {
            geo_dependencies(geo, &requirements)?
        } else {
            GeoSourceSet::capture_for_admission(&requirements, data_dir, |kind, path| {
                capture.path(path, true, DependencyReader::Geo(kind))
            })?;
            Vec::new()
        };
        for (index, path) in self.config.dns.hosts.iter().enumerate() {
            capture.text(path, DependencyReader::Hosts(index, path.clone()))?;
        }
        for (index, path) in self.ech_paths.iter().enumerate() {
            capture.text(path, DependencyReader::Ech(index, path.clone()))?;
        }
        dependencies.extend(capture.files.into_iter().map(|(snapshot, _)| snapshot));
        dependencies.sort_unstable();
        Ok(dependencies)
    }
}

#[cfg(all(test, feature = "embedded", packet_datapath))]
mod tests {
    use super::*;
    use crate::tun::admission::validate_embedded_tun_config as validate;
    use honk_config::{datapath::DatapathConfig, diagnostic::DiagnosticSources};

    fn config() -> Config {
        honk_config::parser::parse_dae_config(
            r#"
        global { nfqueue_enable: false }
        datapath { tun { name: honk0
                address4: 198.18.0.1/32
                table: 202
                rule_priority: 10000
                capture { 0.0.0.0/0 }
            }
        }
        routing { fallback: direct }
    "#,
        )
        .unwrap()
    }

    #[test]
    fn embedded_nfqueue_defaults_respect_both_explicit_spellings() {
        let profile = AdmissionProfile::EmbeddedBareTun;
        let source = DiagnosticSources::new(None).root();
        for (settings, implicit, rejected) in [
            ("", true, false),
            ("global { nfqueue_enable: false }", false, false),
            ("global { nfqueue_enable: true }", false, true),
            (
                "experimental { udp_nfqueue { enabled: true } }",
                false,
                true,
            ),
            (
                "global { nfqueue_enable: false }\nexperimental { udp_nfqueue { enabled: true } }",
                false,
                true,
            ),
            (
                "experimental { udp_nfqueue { enabled: false } }",
                true,
                false,
            ),
        ] {
            let mut notices = Vec::new();
            let config = honk_config::parser::parse_dae_config(&format!(
                "{settings}\nrouting {{ fallback: direct }}"
            ))
            .unwrap();
            if settings.is_empty() {
                assert!(config.global.nfqueue_enable);
            }
            let admission = profile.admit_operator(config, source.clone(), &mut notices);
            if rejected {
                let err = admission.unwrap_err();
                assert_eq!(
                    err.diagnostic.code, "unsupported-embedded-tun-setting",
                    "{settings}"
                );
                assert_eq!(err.diagnostic.setting.to_string(), "global.nfqueue_enable");
            } else {
                let cfg = admission.unwrap();
                assert!(!cfg.global.nfqueue_enable);
                cfg.append_diagnostics(source.clone(), &mut notices);
            }
            let infos: Vec<_> = notices
                .iter()
                .filter(|d| d.code == "datapath-nfqueue-auto-disabled")
                .collect();
            assert_eq!(infos.len(), usize::from(implicit), "{settings}");
            assert!(
                infos
                    .iter()
                    .all(|d| d.severity == honk_config::diagnostic::Severity::Info)
            );
        }
    }

    #[test]
    fn domain_limit_diagnostic_tracks_the_source_rule_not_the_distinct_id() {
        use crate::routing::tests::domain_rules;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("main.dae");
        for (profile, datapath, limit) in [
            (AdmissionProfile::Daemon, "", 256),
            (
                AdmissionProfile::Daemon,
                "datapath { xdp { lan: eth0 } }",
                256,
            ),
            (AdmissionProfile::EmbeddedBareTun, "", 4096),
        ] {
            // The second predicate repeats the first, so overflow is at rule limit+2.
            let rules = domain_rules(if limit == 256 { 300 } else { 4097 }).replacen(
                "routing {",
                "routing {\n domain(full:predicate1.test) -> direct",
                1,
            );
            let text = format!("{datapath}\n{rules}");
            std::fs::write(&path, &text).unwrap();
            let mut diagnostics = Vec::new();
            let loaded = Config::from_dae_file_with_sources(
                &path,
                &Default::default(),
                SourceLimits::DEFAULT,
                &mut diagnostics,
            )
            .unwrap();
            let active = loaded.config.clone();
            let err = validate_for_coordinator(
                profile,
                loaded,
                Some(dir.path()),
                &active,
                dir.path(),
                SourceLimits::DEFAULT,
                &mut diagnostics,
                &[],
                None,
                &[],
            )
            .err()
            .expect("capacity must reject");
            let rule = limit + 2;
            assert_eq!(
                err.diagnostic.setting.to_string(),
                format!("routing.rules[{rule}]"),
                "{err}"
            );
            assert!(err.diagnostic.message.contains(&limit.to_string()));
            assert_eq!(err.diagnostic.line, Some(rule + 2));
            assert!(
                text[err.diagnostic.span.unwrap()]
                    .contains(&format!("predicate{}.test", limit + 1))
            );
        }
    }

    #[test]
    fn embedded_bare_tun_accepts_absent_or_explicit_tun_without_a_mark() {
        let source = DiagnosticSources::new(None).root();
        let mut config = config();
        config.global.so_mark_from_dae = 0xc8000000;
        validate(&config, &source).unwrap();
        #[cfg(target_os = "linux")]
        {
            assert!(crate::tun::validate_config(&config).is_err());
            let mut allowed = config.clone();
            allowed.global.so_mark_from_dae = 0x100;
            crate::tun::validate_config(&allowed).unwrap();
        }
        config.datapath = None;
        config.routing.default_mark = Some(0);
        validate(&config, &source).unwrap();
    }

    #[test]
    fn embedded_bare_tun_refuses_each_unavailable_authority_with_its_setting() {
        let source = DiagnosticSources::new(None).root();
        let rejected = |c: &Config, path: &str| {
            let e = validate(c, &source).unwrap_err();
            assert_eq!(e.category, ErrorCategory::Validation);
            assert_eq!(e.diagnostic.code, "unsupported-embedded-tun-setting");
            assert_eq!(e.diagnostic.setting.to_string(), path);
            assert!(e.diagnostic.source.same_source(&source));
        };
        for backend in [
            DatapathConfig::Tc(Default::default()),
            DatapathConfig::Xdp(Default::default()),
        ] {
            let mut c = config();
            c.datapath = Some(backend);
            rejected(&c, "datapath");
        }
        for queues in [0, 2, 8] {
            let mut c = config();
            c.datapath.as_mut().unwrap().tun_mut().unwrap().queues = queues;
            rejected(&c, "datapath.tun.queues");
        }
        let mut c = config();
        c.datapath.as_mut().unwrap().tun_mut().unwrap().host_facts = true;
        rejected(&c, "datapath.tun.host_facts");
        let mut c = config();
        c.global.nfqueue_enable = true;
        rejected(&c, "global.nfqueue_enable");
        let mut c = config();
        c.global.lan_interface.push("lan0".into());
        rejected(&c, "global.lan_interface");
        let mut c = config();
        c.global.wan_interface.push("wan0".into());
        rejected(&c, "global.wan_interface");
        let mut c = config();
        c.routing.default_mark = Some(1);
        rejected(&c, "routing.default_mark");
        for (pred, path) in [
            ("pname(curl)", "process_name"),
            ("!pname(curl)", "not.process_name"),
            ("mac(02:00:00:00:00:01)", "mac"),
            ("!mac(02:00:00:00:00:01)", "not.mac"),
        ] {
            let mut c = config();
            c.routing = honk_config::parser::parse_dae_config(&format!(
                "routing {{\n {pred} -> direct\n fallback: direct\n }}"
            ))
            .unwrap()
            .routing;
            rejected(&c, &format!("routing.rules[1].{path}"));
            c.routing.rules[0].mark = Some(2);
            rejected(&c, "routing.rules[1].mark");
        }
    }
}
