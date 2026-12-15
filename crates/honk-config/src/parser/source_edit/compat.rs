//! Compatibility of explicitly declared settings, not a dump of the effective configuration.
use super::{Segment, SourceLocation, SourceSpan, Text};
use crate::check::{decode_health_http_target, select_dns_check_target};
use crate::group::GroupPolicy;
use crate::parser::{diagnostics::ParserDiagnostics, groups, scalars};
use std::collections::{BTreeMap, HashMap};

pub const MAX_COMPAT_ITEMS: usize = 128;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CompatProfile {
    #[default]
    Daemon,
    EmbeddedBareTun,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CompatEffect {
    Skipped,
    PartiallyApplied,
}

#[derive(Clone, Copy, Debug)]
pub enum CompatCode {
    NoRuntimeConsumer,
    HostOwned,
    InProcessListener,
    NoClashListener,
    FirstHttpTarget,
    SelectedDnsTarget,
    ChromeFingerprint,
    PolicyArguments,
    SelectorProbe,
    CombinedDnsTransport,
}

impl CompatCode {
    fn description(self) -> (CompatEffect, &'static str, &'static str) {
        use CompatEffect::{PartiallyApplied, Skipped};
        match self {
            Self::NoRuntimeConsumer => (
                Skipped,
                "no-runtime-consumer",
                "Accepted for compatibility; the runtime does not use this setting.",
            ),
            Self::HostOwned => (
                Skipped,
                "embedded-host-owned",
                "The embedded host owns this operation instead of the daemon.",
            ),
            Self::InProcessListener => (
                Skipped,
                "in-process-listener",
                "The in-process API does not use this listener setting for serving or authorization.",
            ),
            Self::NoClashListener => (
                Skipped,
                "no-clash-listener",
                "The embedded engine does not serve the Clash API.",
            ),
            Self::FirstHttpTarget => (
                PartiallyApplied,
                "first-http-target",
                "Ordinary HTTP probes use only the first configured target.",
            ),
            Self::SelectedDnsTarget => (
                PartiallyApplied,
                "selected-dns-target",
                "Ordinary DNS probes use one target: the first literal, otherwise the first domain.",
            ),
            Self::ChromeFingerprint => (
                PartiallyApplied,
                "chrome-fingerprint",
                "Only the Chrome fingerprint is available for browser emulation.",
            ),
            Self::PolicyArguments => (
                PartiallyApplied,
                "policy-arguments",
                "The group policy is selected without its arguments.",
            ),
            Self::SelectorProbe => (
                Skipped,
                "selector-check-url",
                "Selector groups do not register this URL for automatic probes.",
            ),
            Self::CombinedDnsTransport => (
                PartiallyApplied,
                "combined-dns-transport",
                "The combined DNS transport declaration selects UDP.",
            ),
        }
    }
}

#[derive(Clone, Debug)]
pub struct CompatItem {
    pub setting: &'static str,
    pub effect: CompatEffect,
    pub code: &'static str,
    pub message: &'static str,
    pub source_index: usize,
    pub span: SourceSpan,
}

#[derive(Clone, Debug, Default)]
pub struct Counts {
    pub skipped_count: usize,
    pub partially_applied_count: usize,
}
impl Counts {
    pub fn total(&self) -> usize {
        self.skipped_count + self.partially_applied_count
    }
    fn count(&mut self, effect: CompatEffect) {
        match effect {
            CompatEffect::Skipped => self.skipped_count += 1,
            CompatEffect::PartiallyApplied => self.partially_applied_count += 1,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct CompatReport {
    pub counts: Counts,
    pub by_source: BTreeMap<usize, Counts>,
    pub items: Vec<CompatItem>,
}

macro_rules! settings {
    ($($section:literal { $($variant:ident: $name:literal),* $(,)? }),* $(,)?) => {
        #[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
        pub(super) enum Key { $($($variant,)*)* }
        impl Key {
            fn from_field(section: &str, name: &str) -> Option<Self> {
                match (section, name) { $($(($section, $name) => Some(Self::$variant),)*)* _ => None }
            }
            fn path(self) -> &'static str {
                match self { $($(Self::$variant => concat!($section, ".", $name),)*)* }
            }
        }
    };
}
settings! {
    "global" {
        Protect: "tproxy_port_protect", Pprof: "pprof_port", WaitNetwork: "disable_waiting_network",
        AutoKernel: "auto_config_kernel_parameter", AllowInsecure: "allow_insecure", SniffTimeout: "sniffing_timeout",
        Fragment: "tls_fragment", FragmentLength: "tls_fragment_length", FragmentInterval: "tls_fragment_interval",
        Mptcp: "mptcp", FallbackResolver: "fallback_resolver", BandwidthTx: "bandwidth_max_tx", BandwidthRx: "bandwidth_max_rx",
        Tproxy: "tproxy_port", Mark: "so_mark_from_dae", LogFile: "log_file", ShutdownWait: "shutdown_wait_connections",
        HttpTargets: "tcp_check_url", DnsTargets: "udp_check_dns", Fingerprint: "utls_imitate",
        Tls: "tls_implementation", Nfqueue: "nfqueue_enable", Lan: "lan_interface", Wan: "wan_interface",
    },
    "datapath.tun" { Name: "name", Mtu: "mtu", Address4: "address4", Address6: "address6", Table: "table", Priority: "rule_priority", Capture: "capture", Queues: "queues", HostFacts: "host_facts" },
    "dns" { Bind: "bind", Upstream: "upstream" },
    "group" { Policy: "policy", CheckUrl: "check_url" },
    "experimental.native_api" {
        Enabled: "enabled", Listen: "listen", Secret: "secret", Password: "password_auth", Anonymous: "allow_anonymous_loopback", Origins: "allow_origins", Hosts: "allowed_hosts", Ui: "ui", Write: "config_write",
        Flows: "record_flows", Traffic: "record_traffic", Logs: "record_logs", DnsLog: "record_dns_log", Memory: "record_memory",
        Geosite: "geosite_download_url", Geoip: "geoip_download_url", GeoRoute: "geodata_download_detour",
    },
    "experimental.clash_api" { Controller: "external_controller", ClashUi: "external_ui", Download: "external_ui_download_url", Detour: "external_ui_download_detour", ClashSecret: "secret", Mode: "default_mode" },
}

#[derive(Clone, Copy, Debug)]
struct Fact {
    key: Key,
    code: CompatCode,
    location: SourceLocation,
    embedded_only: bool,
}

#[derive(Clone, Debug, Default)]
pub struct CompatFacts(Vec<Fact>);

impl CompatFacts {
    pub fn report(&self, profile: CompatProfile) -> CompatReport {
        let mut report = CompatReport::default();
        for fact in &self.0 {
            if fact.embedded_only && profile != CompatProfile::EmbeddedBareTun {
                continue;
            }
            let (effect, code, message) = fact.code.description();
            let SourceLocation { source_index, span } = fact.location;
            report.counts.count(effect);
            report
                .by_source
                .entry(source_index)
                .or_default()
                .count(effect);
            if report.items.len() < MAX_COMPAT_ITEMS {
                report.items.push(CompatItem {
                    setting: fact.key.path(),
                    effect,
                    code,
                    message,
                    source_index,
                    span,
                });
            }
        }
        report
    }
}

#[derive(Default)]
pub(super) struct Declarations<'d> {
    scalars: HashMap<Key, Fact>,
    groups: HashMap<&'d str, [Option<Fact>; 2]>,
    upstreams: HashMap<String, SourceLocation>,
}

impl<'d> Declarations<'d> {
    pub(super) fn fields(
        &mut self,
        section: &'static str,
        block: &Segment<'d, '_>,
        locate: impl Fn(super::Span) -> SourceLocation,
        diagnostics: &mut ParserDiagnostics<'_>,
    ) {
        for child in block.body().into_iter().flatten() {
            if child.is_ignored() {
                continue;
            }
            if child.is_block() {
                if section == "datapath.tun" && child.header() == "capture" {
                    self.host_field(Key::Capture, locate(child.span()));
                }
                continue;
            }
            let line = Text::segment(&child);
            let Some((key, value)) = line.kv() else {
                continue;
            };
            let Some(key) = Key::from_field(section, key.raw()) else {
                continue;
            };
            use CompatCode::*;
            use Key::*;
            let (code, embedded_only) = match key {
                Protect | Pprof | WaitNetwork | AutoKernel | AllowInsecure | SniffTimeout
                | Fragment | FragmentLength | FragmentInterval | Mptcp | FallbackResolver
                | BandwidthTx | BandwidthRx => (Some(NoRuntimeConsumer), false),
                Tproxy | Mark | LogFile | ShutdownWait | Name | Mtu | Address4 | Address6
                | Table | Priority => (Some(HostOwned), true),
                Enabled | Listen | Secret | Password | Anonymous | Origins | Hosts | Ui | Write => {
                    (Some(InProcessListener), true)
                }
                Controller | ClashUi | Download | Detour | ClashSecret | Mode => {
                    (Some(NoClashListener), true)
                }
                HttpTargets | DnsTargets => {
                    let targets = scalars::list_value(
                        value,
                        scalars::ListOptions::CHECK_TARGETS,
                        diagnostics,
                    );
                    let code = if key == HttpTargets {
                        (targets
                            .iter()
                            .filter(|url| decode_health_http_target(url).is_ok())
                            .nth(1)
                            .is_some())
                        .then_some(FirstHttpTarget)
                    } else {
                        (targets
                            .iter()
                            .filter(|v| !v.trim().is_empty())
                            .nth(1)
                            .is_some()
                            && select_dns_check_target(&targets)
                                .is_ok_and(|target| target.is_some()))
                        .then_some(SelectedDnsTarget)
                    };
                    (code, false)
                }
                Fingerprint => {
                    let requested = value.unquote().raw().trim();
                    (
                        (!requested.is_empty() && !requested.starts_with("chrome"))
                            .then_some(ChromeFingerprint),
                        false,
                    )
                }
                Queues | HostFacts | Nfqueue | Lan | Wan | Tls | Flows | Traffic | Logs
                | DnsLog | Memory | Geosite | Geoip | GeoRoute => continue,
                Bind | Capture | Upstream | Policy | CheckUrl => {
                    unreachable!("handled by declaration owner")
                }
            };
            if let Some(code) = code {
                self.scalars.insert(
                    key,
                    Fact {
                        key,
                        code,
                        embedded_only,
                        location: locate(line.span),
                    },
                );
            } else {
                self.scalars.remove(&key);
            }
        }
    }

    pub(super) fn host_field(&mut self, key: Key, location: SourceLocation) {
        self.scalars.insert(
            key,
            Fact {
                key,
                location,
                code: CompatCode::HostOwned,
                embedded_only: true,
            },
        );
    }

    pub(super) fn group(
        &mut self,
        name: &'d str,
        block: &Segment<'d, '_>,
        locate: impl Fn(super::Span) -> SourceLocation,
    ) {
        let mut selector = true;
        let mut fields = [None; 2];
        for child in block
            .body()
            .into_iter()
            .flatten()
            .filter(|s| !s.is_block() && !s.is_ignored())
        {
            let line = Text::segment(&child);
            let Some((key, value)) = line.kv() else {
                continue;
            };
            let fact = |key, code| Fact {
                key,
                code,
                embedded_only: false,
                location: locate(line.span),
            };
            match key.raw() {
                "policy" => {
                    let (base, arguments) = groups::policy_parts(value.unquote());
                    let policy = groups::recognized_policy(base);
                    selector = policy.is_none_or(|p| p == GroupPolicy::Selector);
                    fields[0] = (arguments && policy.is_some())
                        .then(|| fact(Key::Policy, CompatCode::PolicyArguments));
                }
                "check_url" => fields[1] = Some(fact(Key::CheckUrl, CompatCode::SelectorProbe)),
                _ => (),
            }
        }
        if !selector {
            fields[1] = None;
        }
        self.groups.insert(name, fields);
    }

    pub(super) fn upstream(&mut self, name: &str, folded: bool, location: SourceLocation) {
        if folded {
            self.upstreams.insert(name.to_owned(), location);
        } else {
            self.upstreams.remove(name);
        }
    }

    pub(super) fn finish(self) -> CompatFacts {
        let mut facts: Vec<_> = self
            .scalars
            .into_values()
            .chain(self.groups.into_values().flatten().flatten())
            .chain(self.upstreams.into_values().map(|location| Fact {
                key: Key::Upstream,
                code: CompatCode::CombinedDnsTransport,
                location,
                embedded_only: false,
            }))
            .collect();
        facts.sort_by_key(|f| {
            (
                f.location.source_index,
                f.location.span.start_line,
                f.location.span.start_column,
                f.key.path(),
                f.code.description().1,
            )
        });
        CompatFacts(facts)
    }
}

#[cfg(test)]
mod tests;
