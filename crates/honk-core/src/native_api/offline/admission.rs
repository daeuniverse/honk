use super::*;

impl AdmissionProfile {
    pub(crate) fn configure_listener(self, config: &mut Config) {
        if self.in_process() {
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
        #[cfg(all(feature = "embedded", packet_datapath))]
        if self == Self::EmbeddedBareTun {
            return crate::tun::admission::validate_embedded_tun_config(config, source);
        }
        crate::validate_packet_build(config, source)?;
        #[cfg(target_os = "linux")]
        crate::xdp::validate_config(config).map_err(|_| {
            error(
                source,
                "datapath",
                "invalid-datapath-config",
                "datapath policy is unsupported by its execution profile",
            )
        })?;
        #[cfg(target_os = "linux")]
        crate::tun::validate_config(config).map_err(|_| {
            error(
                source,
                "datapath",
                "invalid-datapath-config",
                "datapath policy is unsupported by its execution profile",
            )
        })?;
        #[cfg(not(target_os = "linux"))]
        if config
            .datapath
            .as_ref()
            .is_some_and(|datapath| datapath.backend == honk_config::datapath::Backend::Tun)
        {
            return Err(error(
                source,
                "datapath",
                "invalid-datapath-config",
                "TUN requires Linux",
            ));
        }
        Ok(())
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

impl CapturedConfig {
    /// Drops the captured asset bytes that [`Self::with_geo`] replaces, so a
    /// geodata update does not hold the loaded files beside the downloads.
    pub(crate) fn release_geo(&mut self) {
        self.geo = GeoSourceSet::load(&GeoRequirements::default());
    }

    pub(crate) fn with_geo(mut self, geo: GeoSourceSet) -> Result<Self, DetailedConfigError> {
        let requirements = GeoRequirements::for_traffic(&self.config.routing.rules)
            .union(&DnsRouter::geo_requirements(&self.config.dns));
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
        let dns_requirements = DnsRouter::geo_requirements(&config.dns);
        let requirements =
            GeoRequirements::for_traffic(&config.routing.rules).union(&dns_requirements);
        geo.validate(&requirements)
            .map_err(|cause| dependency_error(source, "routing", cause))?;
        let hosts = hosts
            .parse()
            .map_err(|cause| dependency_error(source, "dns", cause))?;
        let router = Router::from_config_with_geo_sources(&config.routing, &geo).map_err(|_| {
            error(
                source,
                "routing",
                "invalid-routing-config",
                "routing configuration cannot be compiled",
            )
        })?;
        ControlPlane::compile_routing_plan(&config, &router).map_err(|_| {
            error(
                source,
                "routing",
                "invalid-routing-config",
                "routing configuration cannot be compiled",
            )
        })?;
        DnsRouter::new_with_geo_sources(&config.dns, &geo).map_err(|_| {
            error(
                source,
                "dns",
                "invalid-dns-config",
                "DNS routing configuration cannot be compiled",
            )
        })?;
        PolicyId::from_config_with_artifacts(
            &config.dns,
            &hosts.fingerprint(),
            &geo.fingerprint_for(&dns_requirements),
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
            .union(&DnsRouter::geo_requirements(&self.config.dns));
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
    use honk_config::{datapath::Backend, diagnostic::DiagnosticSources};

    fn config() -> Config {
        honk_config::parser::parse_dae_config(
            r#"
        global { nfqueue_enable: false }
        datapath { backend: tun
            direct: endpoint
            tun { name: honk0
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
        for backend in [Backend::Tc, Backend::Xdp] {
            let mut c = config();
            c.datapath.as_mut().unwrap().backend = backend;
            rejected(&c, "datapath.backend");
        }
        for queues in [0, 2, 8] {
            let mut c = config();
            c.datapath.as_mut().unwrap().tun.as_mut().unwrap().queues = queues;
            rejected(&c, "datapath.tun.queues");
        }
        let mut c = config();
        c.datapath
            .as_mut()
            .unwrap()
            .tun
            .as_mut()
            .unwrap()
            .host_facts = true;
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
