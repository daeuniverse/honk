use crate::control::*;
#[cfg(all(feature = "embedded", packet_datapath))]
use std::net::IpAddr;

pub(in crate::control) struct ConnectionGuard {
    drain: Arc<DrainTracker>,
}

impl ConnectionGuard {
    pub(in crate::control) fn new(drain: Arc<DrainTracker>) -> Self {
        drain.increment();
        Self { drain }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.drain.decrement();
    }
}

#[cfg(all(feature = "embedded", packet_datapath))]
pub(in crate::control) fn is_virtual_dns_ip(ips: &[IpAddr], ip: IpAddr) -> bool {
    !ips.is_empty() && ips.contains(&ip.to_canonical())
}

impl ControlPlaneHandle {
    pub(in crate::control) async fn udp_admission(
        &self,
    ) -> anyhow::Result<tc_kernel::UdpAdmission<'_>> {
        TcKernelController::require(&self.tc_kernel)?
            .udp_admission()
            .await
    }
}

/// Shared context passed to every connection handler. Each field is its own
/// shared handle, so cloning the bundle bumps one reference count per field.
#[derive(Clone)]
pub(in crate::control) struct ControlPlaneHandle {
    pub(in crate::control) published: PublishedGenerationHandle,
    #[cfg(test)]
    pub(in crate::control) routing_pause: Option<Arc<tokio::sync::RwLock<()>>>,
    #[cfg(packet_datapath)]
    pub(in crate::control) buffered_tun_scope: Option<honk_datapath::ScopeId>,
    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(in crate::control) virtual_dns_ips: Arc<[std::net::IpAddr]>,
    pub(in crate::control) native: Option<Arc<crate::observe::Observation>>,
    pub(in crate::control) proxy_registry: Arc<ProxyRegistry>,
    pub(in crate::control) dns_resolver: Arc<DnsResolver>,
    pub(in crate::control) stats: Arc<StatsManager>,
    pub(in crate::control) ebpf: Arc<RwLock<Box<dyn crate::ebpf::PolicyBackend>>>,
    pub(in crate::control) tc_kernel: Option<Arc<TcKernelController>>,
    pub(in crate::control) active_routing_plan: routing_matcher::SharedRoutingPlan,
    pub(in crate::control) udp_pool: Arc<UdpEndpointPool>,
    #[cfg(feature = "legacy-tc")]
    pub(in crate::control) pending_udp_verdicts:
        Option<Arc<crate::control::nfqueue::PendingUdpVerdicts>>,
    pub(in crate::control) tcp_sniff_neg_cache: Arc<crate::control::tcp_sniff::TcpSniffNegCache>,
    pub(in crate::control) sniffer_pool: Arc<crate::control::packet_sniffer::PacketSnifferPool>,
    pub(in crate::control) dns_controller: Arc<crate::control::dns_control::DnsController>,
    pub(in crate::control) alive_set: Arc<AliveDialerSet>,
    pub(in crate::control) connection_pool: Arc<ConnectionPool>,
    pub(in crate::control) connection_tracker: Arc<ConnectionTracker>,
    pub(in crate::control) uid: Option<uid::Admission>,
    pub(in crate::control) tcp_flow_pins: Arc<TcpFlowPins>,
    pub(in crate::control) retirement: Arc<crate::control::retirement_worker::RetirementPort>,
    /// Shared clash mode state (None when the clash API is disabled).
    pub(in crate::control) mode_state: Option<crate::mode::SharedModeState>,
}

/// Projection of an admitted winner; each transport keeps its own retirement owner.
pub(super) struct FlowRegistration<'a> {
    #[cfg(all(feature = "embedded", packet_datapath))]
    pub app: Option<&'a uid::app::Decision>,
    pub endpoints: (SocketAddr, SocketAddr),
    pub src_mac: Option<[u8; 6]>,
    pub network: &'static str,
    pub flow: Option<&'a Arc<crate::observe::flows::FlowGuard>>,
    pub tracker: &'a ConnectionTracker,
}

impl FlowRegistration<'_> {
    #[allow(clippy::too_many_arguments)]
    pub fn entry(
        &self,
        id: uuid::Uuid,
        target: &crate::group::OwnedTarget,
        chain: Vec<String>,
        matched: Option<(String, String)>,
        rule_traffic: Option<(u64, u32)>,
        outbound: &str,
        domain: Option<String>,
        process: Option<String>,
        (upload, download): (
            Arc<std::sync::atomic::AtomicU64>,
            Arc<std::sync::atomic::AtomicU64>,
        ),
    ) -> crate::connection_tracker::ConnectionEntry {
        let (rule, rule_payload) = matched.unwrap_or_else(|| ("Fallback".into(), String::new()));
        let owner_uid = crate::connection_tracker::NO_UID;
        #[cfg(all(feature = "embedded", packet_datapath))]
        let owner_uid = self.app.map_or(owner_uid, uid::app::Decision::uid);
        crate::connection_tracker::ConnectionEntry {
            id,
            owner_uid: owner_uid.into(),
            source: self.endpoints.0,
            src_mac: self.src_mac,
            destination: self.endpoints.1,
            proxy: target.node.name.clone(),
            routed_outbound: self.tracker.native_enabled().then(|| outbound.to_owned()),
            has_flow: self.flow.is_some(),
            rule_traffic,
            rule,
            rule_payload,
            chains: super::routing::connection_chains(
                chain,
                &target.node,
                target.hop_names(),
                target.collapse == crate::group::ExitCollapse::Direct,
            ),
            upload,
            download,
            start_time: std::time::Instant::now(),
            started_at: std::time::SystemTime::now(),
            domain,
            network: self.network,
            process,
            process_path: None,
        }
    }

    pub fn registered(&self, id: Option<uuid::Uuid>, uid: Option<&uid::Admission>, protocol: u8) {
        if id.is_some()
            && let Some(flow) = self.flow
        {
            flow.attach_connection();
        }
        #[cfg(all(feature = "embedded", packet_datapath))]
        if let Some(app) = self.app {
            return app.registered(self.tracker, id, self.flow);
        }
        if let Some(uid) = uid {
            uid.submit(id, self.flow, protocol, self.endpoints.0, self.endpoints.1);
        }
    }
}
