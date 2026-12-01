use crate::control::*;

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
    pub(in crate::control) config: Arc<RwLock<Arc<Config>>>,
    #[cfg(target_os = "linux")]
    pub(in crate::control) buffered_tun_scope: Option<honk_datapath::ScopeId>,
    pub(in crate::control) diagnostics: crate::config_diagnostics::SharedDiagnostics,
    pub(in crate::control) native: Option<Arc<crate::observe::Observation>>,
    pub(in crate::control) router: Arc<RwLock<Router>>,
    pub(in crate::control) proxy_registry: Arc<ProxyRegistry>,
    pub(in crate::control) runtime_registry: honk_outbound::runtime::SharedRuntimeRegistry,
    pub(in crate::control) dns_resolver: Arc<DnsResolver>,
    pub(in crate::control) group_manager: SharedGroupManager,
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
