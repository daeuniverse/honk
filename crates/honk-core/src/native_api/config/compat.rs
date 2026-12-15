use super::*;
use honk_config::parser::source_edit::compat::{
    CompatFacts, CompatProfile, CompatReport as Analysis, MAX_COMPAT_ITEMS,
};

impl From<crate::native_api::AdmissionProfile> for CompatProfile {
    fn from(profile: crate::native_api::AdmissionProfile) -> Self {
        use crate::native_api::AdmissionProfile;
        match profile {
            AdmissionProfile::Daemon => Self::Daemon,
            #[cfg(all(feature = "embedded", packet_datapath))]
            AdmissionProfile::EmbeddedBareTun => Self::EmbeddedBareTun,
        }
    }
}

fn restart(setting: &str, profile: CompatProfile) -> Option<bool> {
    match setting {
        "global.log_file" | "global.udp_check_dns" => None,
        "experimental.native_api.enabled"
        | "experimental.native_api.config_write"
        | "experimental.native_api.password_auth"
        | "experimental.native_api.ui" => Some(profile == CompatProfile::Daemon),
        "global.tproxy_port"
        | "global.so_mark_from_dae"
        | "global.pprof_port"
        | "global.tproxy_port_protect"
        | "global.auto_config_kernel_parameter"
        | "dns.bind" => Some(true),
        key if key.starts_with("datapath.tun.")
            || key.starts_with("experimental.native_api.")
            || key.starts_with("experimental.clash_api.") =>
        {
            Some(true)
        }
        "global.tcp_check_url"
        | "global.shutdown_wait_connections"
        | "global.utls_imitate"
        | "global.disable_waiting_network"
        | "global.allow_insecure"
        | "global.sniffing_timeout"
        | "global.tls_fragment"
        | "global.tls_fragment_length"
        | "global.tls_fragment_interval"
        | "global.mptcp"
        | "global.fallback_resolver"
        | "global.bandwidth_max_tx"
        | "global.bandwidth_max_rx"
        | "group.policy"
        | "group.check_url"
        | "dns.upstream" => Some(false),
        _ => None,
    }
}

#[derive(Debug)]
pub(crate) struct CompatReport {
    analysis: Analysis,
    restart: Vec<Option<bool>>,
}

impl CompatReport {
    pub(crate) fn new(facts: &CompatFacts, profile: CompatProfile) -> Self {
        let analysis = facts.report(profile);
        let restart = analysis
            .items
            .iter()
            .map(|row| restart(row.setting, profile))
            .collect();
        Self { analysis, restart }
    }

    pub(super) fn project(&self, ids: &[&str]) -> Value {
        let report = &self.analysis;
        let counts = &report.counts;
        let by_source: Vec<_> = report.by_source.iter().map(|(&i,c)| json!({"source_id":ids[i],"total_count":c.total(),"skipped_count":c.skipped_count,"partially_applied_count":c.partially_applied_count})).collect();
        let items: Vec<_> = report.items.iter().zip(&self.restart).map(|(item,restart)| json!({"setting":item.setting,"effect":item.effect,"code":item.code,"message":item.message,"requires_restart_to_change":restart,"source_id":ids[item.source_index],"line":item.span.start_line,"column":item.span.start_column,"span":item.span})).collect();
        json!({"total_count":counts.total(),"skipped_count":counts.skipped_count,"partially_applied_count":counts.partially_applied_count,"truncated":counts.total()>MAX_COMPAT_ITEMS,"max_items":MAX_COMPAT_ITEMS,"by_source":by_source,"items":items})
    }
}

pub(super) fn validation(
    response: &mut Value,
    mode: &str,
    valid: bool,
    report: Option<&CompatReport>,
    sources: &[SourceSnapshot],
    ids: &HashMap<PathBuf, String>,
    accepted: Option<&Accepted>,
) {
    if mode != "full" || !valid {
        return;
    }
    let report = report.expect("successful full validation indexed its source tree");
    // Submitted IDs take precedence over accepted IDs for implicitly loaded sources.
    let mut used: HashSet<&str> = ids.values().map(String::as_str).collect();
    let mut resolved: Vec<Option<&str>> = sources
        .iter()
        .map(|s| {
            ids.get(&s.path).map(String::as_str).or_else(|| {
                let id = accepted?.ids.get(&s.path)?.as_str();
                used.insert(id).then_some(id)
            })
        })
        .collect();
    let mut serial = 0;
    let generated: Vec<_> = (0..resolved.iter().filter(|s| s.is_none()).count())
        .map(|_| {
            loop {
                serial += 1;
                let candidate = format!("included-{serial}");
                if !used.contains(candidate.as_str()) {
                    break candidate;
                }
            }
        })
        .collect();
    for (missing, id) in resolved.iter_mut().filter(|s| s.is_none()).zip(&generated) {
        *missing = Some(id);
    }
    response["x-honk"] = json!({"compatibility":report.project(&resolved.into_iter().flatten().collect::<Vec<_>>())});
}
