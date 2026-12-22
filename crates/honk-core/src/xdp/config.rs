use super::*;

pub(crate) fn validate_config(config: &Config) -> anyhow::Result<()> {
    let Some(DatapathConfig::Xdp(datapath)) = &config.datapath else {
        return Ok(());
    };
    datapath.validate()?;
    ensure!(
        datapath.host.is_empty() || cfg!(feature = "packet-ebpf"),
        "XDP Host capture requires the built ebpf feature and actual Host runtime admission"
    );
    ensure!(
        !config.global.nfqueue_enable,
        "{}",
        crate::XDP_NFQUEUE_ERROR
    );
    ensure!(
        config.global.lan_interface.is_empty() && config.global.wan_interface.is_empty(),
        "XDP interfaces and trusted LAN/WAN roles belong only in datapath.xdp"
    );
    ensure!(
        config.routing.default_mark.unwrap_or(0) == 0
            && config
                .routing
                .rules
                .iter()
                .all(|rule| rule.mark.unwrap_or(0) == 0),
        "XDP cannot execute traffic mark effects"
    );
    Ok(())
}

#[cold]
pub(super) fn device_sizing(mtu: u32) -> (PortConfig, usize) {
    queue_sizing(mtu, 0, 0, 0)
}

fn single_frame(mtu: u32) -> bool {
    mtu.checked_add(22).is_some_and(|n| n <= FRAME_SIZE as u32)
}

const PORT_WIDE_BULK: usize = 480;
const _: () = {
    let [max, mid, base] = SCOPE_BULK_TIERS;
    assert!(max > mid && mid > base);
    assert!(max + BATCH == PORT_WIDE_BULK && BATCH >= 32);
};

pub(super) fn scope_bulk_target(
    info: &DeviceInfo,
    members: usize,
    realms_on_device: usize,
) -> usize {
    if members == 1
        && realms_on_device == 1
        && single_frame(info.mtu)
        && info.speed_mbps.is_some_and(|s| s >= 2500)
    {
        SCOPE_BULK_TIERS[0]
    } else {
        device_sizing(info.mtu).1
    }
}

#[cold]
pub(super) fn queue_sizing(
    mtu: u32,
    eligible_queues: usize,
    budget_limit: usize,
    remaining: usize,
) -> (PortConfig, usize) {
    const RX_TIER: usize = 512;
    // Two VLAN tags bound TX extent; RX keeps its independent SG admission.
    // Leave the stack half untouched and screen for UMEM plus per-queue bookkeeping.
    // The real reservations in Port::open_device remain authoritative.
    let (rx_frames, bulk_frames, ring_size, scope_bulk_frames) = if !single_frame(mtu) {
        (256, 224, 256, 128)
    } else if (1..=8).contains(&eligible_queues)
        && remaining.saturating_sub(budget_limit / 2)
            >= eligible_queues * 2 * (RX_TIER + 32 + PORT_WIDE_BULK) * FRAME_SIZE
    {
        (RX_TIER, PORT_WIDE_BULK, 1024, CAPTURE_WIDE_BULK_FRAMES)
    } else {
        (256, PORT_WIDE_BULK, 512, CAPTURE_WIDE_BULK_FRAMES)
    };
    (
        PortConfig {
            rx_frames,
            control_frames: 32,
            bulk_frames,
            ring_size,
        },
        scope_bulk_frames,
    )
}

pub(super) struct MemberPorts {
    mode: BindMode,
    base: PortConfig,
    tx_queue_ids: [Option<u32>; MAX_XDP_WORKERS as usize],
}

impl MemberPorts {
    pub(super) fn queue(&self, id: u32) -> PortConfig {
        if self.tx_queue_ids.contains(&Some(id)) {
            self.base
        } else {
            PortConfig::rx_only(self.base.rx_frames, self.base.ring_size)
        }
    }
}

fn member_mode(
    info: &DeviceInfo,
    base: PortConfig,
    requested: Option<BindMode>,
    metadata_len: usize,
    rx_only: bool,
) -> io::Result<BindMode> {
    let mode = select_xsk_mode(info, requested, base, metadata_len)?;
    if rx_only {
        info.validate_port_config(
            mode,
            PortConfig::rx_only(base.rx_frames, base.ring_size),
            metadata_len,
        )?;
    }
    Ok(mode)
}

pub(super) fn fleet_ports<'a>(
    infos: impl Iterator<Item = &'a DeviceInfo> + Clone,
    workers: u8,
    requested: Option<BindMode>,
    single_gateway: bool,
    budget_limit: usize,
    remaining: usize,
    geometry: &honk_xsk::PortBudget,
) -> io::Result<Vec<MemberPorts>> {
    let mut jumbo = false;
    let mut widened = false;
    let mut plans = infos
        .clone()
        .map(|info| {
            let mut tx_queue_ids = [None; MAX_XDP_WORKERS as usize];
            for &id in &info.queues {
                tx_queue_ids[worker::queue_owner(id, usize::from(workers))].get_or_insert(id);
            }
            let rx_only = info.queues.len() > tx_queue_ids.iter().flatten().count();
            let narrow = device_sizing(info.mtu).0;
            let mode = member_mode(info, narrow, requested, METADATA_LEN, rx_only)?;
            let base = if !single_frame(info.mtu) {
                jumbo = true;
                PortConfig {
                    rx_frames: 512,
                    ring_size: 512,
                    ..narrow
                }
            } else if single_gateway && mode == BindMode::ZeroCopy {
                queue_sizing(info.mtu, info.queues.len(), budget_limit, remaining).0
            } else {
                narrow
            };
            widened |= base.rx_frames != narrow.rx_frames;
            member_mode(info, base, Some(mode), METADATA_LEN, rx_only)?;
            Ok(MemberPorts {
                mode,
                base,
                tx_queue_ids,
            })
        })
        .collect::<io::Result<Vec<_>>>()?;
    let available = if jumbo {
        remaining.saturating_sub(budget_limit / 2)
    } else {
        remaining
    };
    let affordable = |plans: &[MemberPorts]| {
        geometry.fits::<Retained>(
            infos
                .clone()
                .zip(plans)
                .flat_map(|(info, plan)| info.queues.iter().map(move |&id| plan.queue(id))),
            available,
        )
    };
    if affordable(&plans)? {
        return Ok(plans);
    }
    if jumbo || widened {
        for (info, plan) in infos.clone().zip(&mut plans) {
            plan.base = device_sizing(info.mtu).0;
        }
        if affordable(&plans)? {
            return Ok(plans);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::OutOfMemory,
        "AF_XDP fleet exceeds capture or retained UMEM budget",
    ))
}

pub(super) const XDP_CHECKSUM_CAPS: honk_netstack::TxCaps = honk_netstack::TxCaps {
    csum4: true,
    csum6: true,
    udp_csum4: true,
    udp_csum6: true,
    ..honk_netstack::TxCaps::NONE
};

fn port_checksum_reason(
    config: PortConfig,
    advertised: bool,
    zero_copy: bool,
    fits: bool,
    reg: TxRegistration,
) -> &'static str {
    if !config.tx_enabled() {
        "rx_only"
    } else if !advertised {
        "netdev_feature_absent"
    } else if !fits {
        "mtu_headroom"
    } else if !zero_copy {
        "not_zerocopy"
    } else if reg != TxRegistration::Registered {
        "umem_reg_errno"
    } else {
        "enabled"
    }
}

fn realm_checksum_caps<'a>(reasons: impl Iterator<Item = &'a str>) -> honk_netstack::TxCaps {
    let mut reasons = reasons.filter(|&reason| reason != "rx_only");
    if reasons.next() == Some("enabled") && reasons.all(|r| r == "enabled") {
        XDP_CHECKSUM_CAPS
    } else {
        honk_netstack::TxCaps::NONE
    }
}

pub(super) fn member_admission_issues(
    info: &DeviceInfo,
    port_config: PortConfig,
    rx_only: bool,
    requested_mode: Option<BindMode>,
    metadata_len: usize,
    absent: io::Result<bool>,
) -> [Option<(&'static str, String)>; 2] {
    let mode = member_mode(info, port_config, requested_mode, metadata_len, rx_only)
        .err()
        .map(|error| ("xsk_mode", error.to_string()));
    let attachment = match absent {
        Ok(true) => None,
        Ok(false) => Some((
            "foreign_xdp",
            "XDP interface already has a foreign attachment; explicit operator cleanup is required"
                .into(),
        )),
        Err(error) => Some(("xdp_readback", error.to_string())),
    };
    [mode, attachment]
}

pub(super) fn layout_admission_issues(error: &io::Error) -> [(&'static str, String); 2] {
    [
        ("capture_layout", error.to_string()),
        ("NOT_CHECKED", "member mode, foreign XDP, workers, logical MTU, uplink and topology checks depend on capture_layout".into()),
    ]
}

pub(super) fn admission_failure(
    issues: &[(&'static str, String, String)],
    omitted: usize,
) -> String {
    use std::fmt::Write as _;
    let mut message = String::from("XDP startup admission failed");
    for (reason, device, details) in issues {
        let _ = write!(message, "\nreason={reason} device={device}: {details}");
    }
    if omitted != 0 {
        let _ = write!(message, "\nomitted={omitted}");
    }
    message
}

pub(super) fn gateway_time_namespace_issue(
    offset: anyhow::Result<Option<i128>>,
) -> Option<(&'static str, String)> {
    let details = match offset {
        Ok(None | Some(0)) => return None,
        Ok(Some(offset)) => format!("nonzero monotonic namespace offset: {offset} ns"),
        Err(error) => format!("{error:#}"),
    };
    Some(("time_namespace_offset", details))
}

pub(super) fn realm_worker_count(workers: usize, queues: impl Iterator<Item = usize>) -> usize {
    workers.min(queues.min().unwrap_or(0))
}

pub(super) fn direct_relay_eligible(
    workers: u8,
    owners: usize,
    members: usize,
    physical: bool,
) -> bool {
    (1..=MAX_XDP_WORKERS).contains(&workers)
        && owners == usize::from(workers)
        && members == 1
        && physical
}

pub(super) fn physical_owners(
    infos: &[DeviceInfo],
    configured: u8,
    metadata_len: usize,
    budget: &Arc<MemoryBudget>,
    admission: Arc<AtomicBool>,
) -> io::Result<(
    Arc<worker::Shared>,
    Vec<tokio::sync::mpsc::Receiver<worker::Envelope>>,
)> {
    let workers = if infos.is_empty() { 0 } else { configured };
    let extent = infos
        .iter()
        .map(|i| i.mtu as usize + 22 + metadata_len)
        .max()
        .unwrap_or(0);
    worker::Shared::new(
        workers,
        extent,
        infos.iter().map(|i| i.queues.len()).sum(),
        budget,
        admission,
    )
}

pub(super) async fn prepare(
    plane: &ControlPlane,
    config: &Config,
    admission: Arc<AtomicBool>,
) -> anyhow::Result<PreparedRuntime> {
    let datapath = config
        .datapath
        .as_ref()
        .and_then(DatapathConfig::xdp)
        .context("XDP configuration missing")?;
    let mut issues: Vec<(&'static str, String, String)> = Vec::with_capacity(256);
    let mut omitted = 0usize;
    let mut record = |reason: &'static str, device: &str, details: String| {
        if issues.len() < 256 {
            issues.push((reason, device.to_owned(), details));
        } else {
            omitted += 1;
        }
    };
    if let Err(error) = validate_config(config) {
        record("configuration", "capture", format!("{error:#}"));
    }
    let metadata_len = METADATA_LEN;
    let requested_mode = match datapath.effective_xsk() {
        XskMode::Auto => None,
        XskMode::Copy => Some(BindMode::Copy),
        XskMode::ZeroCopy => Some(BindMode::ZeroCopy),
    };
    let specs: Vec<_> = datapath
        .lan
        .iter()
        .map(|l| honk_xsk::topology::LanSpec {
            name: &l.name,
            optional: l.optional,
        })
        .collect();
    let mut auxiliary_interfaces = Vec::new();
    let plan =
        match honk_xsk::topology::partition_capture(&specs, &datapath.wan).and_then(|partition| {
            match partition {
                Ok(layout) => {
                    auxiliary_interfaces = layout.l3_lan;
                    CapturePlan::discover(layout.physical_lan, layout.physical_wan).map(Some)
                }
                Err(issues) => {
                    for issue in issues {
                        record("capture_layout", issue.device, issue.reason.to_string());
                    }
                    record(
                        "NOT_CHECKED",
                        "capture",
                        "member and topology checks depend on capture_layout".into(),
                    );
                    Ok(None)
                }
            }
        }) {
            Ok(plan) => plan,
            Err(e) => {
                for (reason, details) in layout_admission_issues(&e) {
                    record(reason, "capture", details);
                }
                None
            }
        };
    let lan_count = auxiliary_interfaces.len();
    let host_ports = &datapath.host;
    let has_host = !host_ports.is_empty();

    let aux_count = lan_count + host_ports.len();
    let gateway_enabled = has_host || !datapath.lan.is_empty() || !datapath.wan.is_empty();
    if gateway_enabled
        && let Some((reason, details)) =
            gateway_time_namespace_issue(timens::monotonic_namespace_offset())
    {
        record(reason, "namespace", details);
    }
    let budget = plane.capture_budget("xdp");
    let dns_projection = datapath.effective_dns_projection();
    let zones = if gateway_enabled {
        match ZoneAdmission::read(&budget, dns_projection) {
            Ok(zones) => Some(zones),
            Err(error) => {
                record("conntrack_zones", "namespace", error.to_string());
                None
            }
        }
    } else {
        None
    };
    let conntrack = if gateway_enabled && plan.as_ref().is_some_and(|p| !p.members().is_empty()) {
        match honk_xsk::ConntrackKfuncs::read() {
            Ok(conntrack) => Some(Arc::new(conntrack)),
            Err(error) => {
                record("conntrack_btf", "namespace", error.to_string());
                None
            }
        }
    } else {
        None
    };
    let infos: Vec<_> = plan
        .as_ref()
        .map(|plan| {
            plan.members()
                .iter()
                .map(|member| member.info.clone())
                .collect()
        })
        .unwrap_or_default();
    let single_gateway =
        gateway_enabled && infos.len() == 1 && plan.as_ref().is_some_and(|p| p.realms().len() == 1);
    let topology = if let Some(plan) = &plan {
        if gateway_enabled
            && !plan.members().is_empty()
            && let Err(error) = plan.check_gateway_defaults()
        {
            record("gateway_uplink", "namespace", error.to_string());
        }
        if let Err(error) = worker::admit(
            datapath.effective_workers(),
            infos.iter().map(|info| info.queues.len()),
            polling::owner_affinity,
        ) {
            record("workers", "capture", format!("{error:#}"));
        }
        for info in &infos {
            for (reason, details) in member_admission_issues(
                info,
                device_sizing(info.mtu).0,
                info.queues.len() > usize::from(datapath.effective_workers()),
                requested_mode,
                metadata_len,
                honk_xsk::xdp_absent(info.ifindex),
            )
            .into_iter()
            .flatten()
            {
                record(reason, &info.name, details);
            }
        }
        for realm in plan.realms().iter().filter(|realm| realm.mtu < 1280) {
            record(
                "logical_mtu",
                &realm.name,
                "logical MTU must be at least 1280".into(),
            );
        }
        match CaptureTopology::admit(plan, &budget) {
            Ok(topology) => Some(topology),
            Err(error) => {
                record("capture_topology", "capture", error.to_string());
                None
            }
        }
    } else {
        None
    };
    let realm_count = plan.as_ref().map_or(0, |plan| plan.realms().len());
    if plan.is_some() && !(1..=64).contains(&(realm_count + aux_count)) {
        record(
            "realm_capacity",
            "capture",
            "logical capture realm capacity exceeded".into(),
        );
    }
    let plan_memory = if let Some(plan) = &plan {
        match budget.reserve(plan.memory_bytes()) {
            Some(memory) => Some(memory),
            None => {
                record(
                    "capture_budget",
                    "capture",
                    "capture plan memory capacity".into(),
                );
                None
            }
        }
    } else {
        None
    };
    let workers = if plan.is_some() {
        match physical_owners(
            &infos,
            datapath.effective_workers(),
            metadata_len,
            &budget,
            admission.clone(),
        ) {
            Ok(workers) => Some(workers),
            Err(error) => {
                record(
                    "capture_budget",
                    "capture",
                    format!("worker handoff: {error:#}"),
                );
                None
            }
        }
    } else {
        None
    };
    let fib = (|| -> anyhow::Result<_> {
        let namespace = if has_host {
            crate::control::probe_socket_marks(config.global.effective_so_mark())?
        } else {
            let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;
            honk_xsk::rtnl::netns_cookie(socket.as_fd())?
        };
        let mut links = AddressObserver::new(&budget, namespace)?;
        links.synchronize()?;
        Ok((namespace, links))
    })();
    if let Err(error) = &fib {
        record("local_addresses", "namespace", format!("{error:#}"));
    }
    let memory = if plan.is_some() {
        match capture_task_bytes(
            &infos,
            realm_count,
            aux_count,
            workers.as_ref().map_or(0, |(w, _)| w.workers),
        )
        .and_then(|bytes| budget.reserve(bytes))
        {
            Some(memory) => Some(memory),
            None => {
                record(
                    "capture_budget",
                    "capture",
                    "coordinator and metadata memory capacity".into(),
                );
                None
            }
        }
    } else {
        None
    };
    let realm_keys = plan
        .as_ref()
        .map(CapturePlan::realm_keys)
        .unwrap_or_default();
    let capture_names = || {
        datapath
            .lan
            .iter()
            .map(|l| l.name.as_str())
            .chain(datapath.wan.iter().map(String::as_str))
    };
    if let Some(plan) = &plan {
        let physical = plan
            .realms()
            .iter()
            .filter(|realm| realm.vlan_count == 0)
            .count();
        for (invalid, reason) in [
            (physical > 16, "physical roots exceed sixteen"),
            (
                lan_count > honk_config::datapath::MAX_L3_LANS,
                "auxiliary LANs exceed eight",
            ),
            (
                physical == 0 && lan_count != 0,
                "auxiliary LANs require a physical root",
            ),
            (
                physical == 0 && datapath.effective_workers() > 1,
                "multiple workers require a physical root",
            ),
            (
                physical == 0 && !has_host,
                "capture requires a physical root or Host",
            ),
            (
                realm_keys.len() + aux_count
                    > honk_ebpf_common::xdp_gateway::GATEWAY_REALM_CAPACITY as usize,
                "physical and auxiliary capture keys exceed the gateway realm table",
            ),
        ] {
            if invalid {
                record("capture_layout", "capture", reason.into());
            }
        }
        for name in (0..lan_count)
            .map(tcx_aux::PreparedAux::device_name)
            .chain((0..host_ports.len()).map(tcx_aux::PreparedAux::host_device_name))
        {
            if capture_names().any(|n| n == name) || host_ports.contains(&name) {
                record(
                    "interface_collision",
                    &name,
                    "configured interface collides with a private TUN".into(),
                );
            }
        }
    }
    if !issues.is_empty() {
        anyhow::bail!(admission_failure(&issues, omitted));
    }
    let plan = plan.context("capture layout was not checked")?;
    let plan_memory = plan_memory.context("capture plan budget was not checked")?;
    let memory = memory.context("capture metadata budget was not checked")?;
    let (workers, inboxes) = workers.context("capture workers were not checked")?;
    let physical_workers = workers.workers;
    let diag_workers = workers.diag_workers();
    let mut zones = zones.context("gateway zones were not checked")?;
    let mut placements = worker::Placements::new(realm_keys.len(), &budget)?;
    let (namespace, links) = fib?;
    let topology = topology.context("capture topology was not checked")?;
    let tokio_workers = tokio::runtime::Handle::current().metrics().num_workers();
    tracing::debug!(
        used = budget.used(),
        limit = budget.limit(),
        realm_count,
        "XDP prepare: after metadata reservation"
    );
    let cc =
        crate::control::netstack::congestion_control(datapath.effective_tcp_congestion_control());
    let routing_scope = ScopeId::allocate().context("XDP routing domain exhausted")?;
    let mut realms = Vec::with_capacity(realm_count);
    let mut scope_pairs = Vec::with_capacity(realm_count + aux_count);
    let mut auxiliary = Vec::with_capacity(aux_count);
    if aux_count != 0 {
        let tasks = aux_tasks::AuxTasks::reserve(aux_count, &budget, plane.shutdown_intent())?;
        assert!(workers.auxiliary.set(tasks).is_ok());
        for (index, port) in auxiliary_interfaces.iter().enumerate() {
            let id = u32::try_from(plan.realms().len() + index + 1)?;
            let (aux, scope, owner) = tcx_aux::PreparedAux::new(
                port.spec.name,
                port.spec.optional,
                id,
                index,
                cc,
                &budget,
            )?;
            let realm = PacketRealm::singleton(scope)?;
            scope_pairs.push((realm, vec![owner]));
            auxiliary.push(aux);
        }
        let host_captures: Vec<_> = if has_host {
            capture_names().collect()
        } else {
            Vec::new()
        };
        for (index, name) in host_ports.iter().enumerate() {
            let id = u32::try_from(realm_count + lan_count + index + 1)?;
            let (aux, scope, owner) = tcx_aux::PreparedAux::new_host(
                name,
                id,
                index,
                host_captures.iter().copied(),
                host_ports
                    .iter()
                    .filter(|sibling| *sibling != name)
                    .map(String::as_str),
                cc,
                &budget,
            )?;
            scope_pairs.push((PacketRealm::singleton(scope)?, vec![owner]));
            auxiliary.push(aux);
        }
    }
    let config_generation = plane.published().load().generation;
    let policy = GatewayPolicy::prepare(
        &plane.active_routing_plan_handle().read().plan,
        false,
        has_host.then_some(false),
    )?;
    let policy_memory = gateway::reserve_objects(&budget, policy.fact_fds())?;
    let mut local_addresses: Vec<_> = links.local_addresses().map(LocalAddressKey::from).collect();
    local_addresses.sort_unstable_by_key(|key| (key.family, key.address));
    local_addresses.dedup();
    let maps = {
        let maps = if auxiliary.is_empty() {
            honk_xsk::GatewayMaps::new(&realm_keys, &local_addresses)?
        } else {
            let mut lans = [0; honk_config::datapath::MAX_L3_LANS];
            let mut hosts = [0; 4];
            for (id, aux) in lans.iter_mut().zip(&auxiliary[..lan_count]) {
                *id = aux.realm();
            }
            for (id, aux) in hosts.iter_mut().zip(&auxiliary[lan_count..]) {
                *id = aux.realm();
            }
            honk_xsk::GatewayMaps::new_with_host(
                &realm_keys,
                &local_addresses,
                &lans[..lan_count],
                &hosts[..host_ports.len()],
            )?
        };
        Arc::new(maps.account(&budget)?)
    };
    let mut kernel_memory = Vec::new();
    let backend = plane.policy_backend_handle();
    maps.set_mode_flags(backend.read().await.mode_flags()?)?;
    let local_memory = budget
        .reserve(honk_xsk::kernel_memory_bytes(maps.local_map_fd()?.as_fd())?)
        .context("gateway local map memory capacity")?;
    zones.revalidate(&budget)?;
    let dns_bind = if has_host {
        PacketEndpoints::prepare_dns_bind(config)?
    } else {
        None
    };
    #[cfg(feature = "packet-ebpf")]
    let (host_resources, source_support) = if has_host {
        let needs_pname = plane.active_routing_plan_handle().read().plan.features
            & honk_ebpf_common::ROUTING_FEATURE_PROCESS
            != 0;
        let identity = host_identity::HostIdentity::load(&budget, needs_pname)?;
        let support = identity.pname_support();
        let resources =
            gateway::HostResources::prepare(identity, config.global.effective_so_mark(), &budget)?;
        (Some(resources), support)
    } else {
        (None, crate::ebpf::PnameSupport::Unavailable)
    };
    #[cfg(not(feature = "packet-ebpf"))]
    let source_support = crate::ebpf::PnameSupport::Unavailable;
    let mut devices = StartupDevices(Vec::with_capacity(infos.len()));
    for (device_index, info) in infos.into_iter().enumerate() {
        let vlan_offload = prepare_vlan_offload(&info, &budget)?;
        #[cfg(test)]
        let features = FeatureQuery::new(&info, &budget).ok();
        let incarnation = ScopeId::allocate()
            .context("XDP attachment identity exhausted")?
            .as_u64();
        let capture = GeneralCapture {
            authority: CaptureAuthority {
                namespace_cookie: namespace,
                attachment_generation: incarnation,
                scope: routing_scope.as_u64(),
                config_generation,
                ifindex: info.ifindex,
                reserved: 0,
            },
            bypass_mark: config.global.effective_so_mark(),
            vlan_metadata: info.vlan_metadata,
        };
        let queues = info
            .queues
            .last()
            .copied()
            .context("XDP device has no RX queues")?
            .checked_add(1)
            .context("XDP queue identity overflow")?;
        let programs = Programs::load_general_gateway(
            &capture,
            queues,
            topology.ipv4_broadcasts(),
            honk_xsk::GatewayLoad {
                routing: &policy.bytecode.insns,
                maps: &maps,
                conntrack: Some(
                    conntrack
                        .as_ref()
                        .context("missing physical conntrack authority")?,
                ),
                dns: None,
                dns_candidate: false,
                arbitration: None,
            },
        )?;
        let objects = programs.object_fds();
        kernel_memory.push(gateway::reserve_objects(
            &budget,
            objects[..2].iter().copied(),
        )?);
        let program_memory = gateway::reserve_objects(&budget, objects[2..].iter().copied())?;
        let attachment = OwnedXdpLink::create(info.ifindex, programs.discover_fd())?;
        devices.push(ControlDevice {
            info: Arc::new(info),
            capture,
            queue_maps: Arc::clone(programs.queue_maps()),
            programs: Some((programs, program_memory)),
            attachment: Some(attachment),
            vlan_offload,
            queues: Vec::new(),
            #[cfg(test)]
            features,
            role: plan
                .realms()
                .iter()
                .find(|realm| realm.realm_id == plan.members()[device_index].realm_id)
                .context("capture member role missing")?
                .role,
        });
    }
    let mut realm_scopes = std::collections::HashMap::new();
    for logical in plan.realms() {
        let members: Vec<_> = devices
            .iter()
            .enumerate()
            .filter(|(_, device)| {
                realm_keys.iter().any(|(key, id)| {
                    *id == logical.realm_id && key.physical_ifindex == device.info.ifindex
                })
            })
            .map(|(index, _)| index)
            .collect();
        let device_index = *members
            .first()
            .context("logical capture realm has no physical member")?;
        let device = &devices[device_index];
        // Bind the fleet at the original scope price. Optional growth comes only
        // after every Port, including the larger RX tier, has its real charge.
        let (_, scope_bulk_frames) = device_sizing(device.info.mtu);
        let link = LogicalLink {
            mtu: logical.mtu,
            mac: logical.mac,
            path: LinkPath {
                physical_ifindex: device.info.ifindex,
                vlan_tci: logical.vid,
                vlan_proto: logical.tpid,
                vlan_count: u8::try_from(logical.vlan_count)?,
            },
        };
        let worker_count = realm_worker_count(
            usize::from(datapath.effective_workers()),
            members
                .iter()
                .map(|index| devices[*index].info.queues.len()),
        );
        // A local reactor owns exactly one actual queue of a single physical member.
        let local = direct_relay_eligible(
            datapath.effective_workers(),
            device.info.queues.len(),
            members.len(),
            device.info.physical_member,
        );
        let (realm, owners) = capture_realm_for_workers(
            link.mtu,
            realm_count,
            scope_bulk_frames,
            worker_count,
            members.len(),
            local,
            logical.role,
            honk_netstack::TxCaps::NONE,
            cc,
            &budget,
        )?;
        realm.install_admission_fence(Arc::clone(&admission))?;
        realm_scopes.insert(logical.realm_id, realm.scope());
        realms.push((logical.realm_id, device_index, link, realm.scope()));
        for member in members {
            let mut member_link = link;
            member_link.path.physical_ifindex = devices[member].info.ifindex;
            placements.entries.push(worker::Placement {
                realm_id: logical.realm_id,
                realm: realm.clone(),
                device: member,
                link: member_link,
            });
        }
        scope_pairs.push((realm, owners));
    }
    // Reserve auxiliary memory first, but keep physical owners first in the ingress lookup.
    scope_pairs.rotate_left(auxiliary.len());
    let queue_count = devices.iter().map(|d| d.info.queues.len()).sum();
    if !devices.is_empty() {
        let geometry = honk_xsk::PortBudget::read()?;
        let diagnostics_bytes = Diagnostics::memory_bytes(diag_workers, queue_count)?;
        let remaining = (budget.limit() - budget.used())
            .checked_sub(diagnostics_bytes)
            .context("XDP diagnostic memory capacity")?;
        let infos = || plan.members().iter().map(|member| &member.info);
        for info in infos() {
            info.validate_current()?;
        }
        let plans = fleet_ports(
            infos(),
            datapath.effective_workers(),
            requested_mode,
            single_gateway,
            budget.limit(),
            remaining,
            &geometry,
        )?;
        for (device, member) in devices.iter_mut().zip(plans) {
            let info = &device.info;
            let ports = info.open_ports_with::<Retained, _>(
                member.mode,
                |id| member.queue(id),
                metadata_len,
                plan.admits_tx_metadata(info),
                &budget,
            )?;
            ensure!(
                ports
                    .iter()
                    .all(|port| honk_xsk::rtnl::netns_cookie(port.as_fd())
                        .is_ok_and(|observed| observed == namespace)),
                "queue capture namespace changed"
            );
            device.queues.reserve_exact(ports.len());
            for (id, mut port) in info.queues.iter().copied().zip(ports) {
                port.install_kick_gate(
                    workers.kick_gate(worker::queue_owner(id, usize::from(physical_workers))),
                );
                port.refill()?;
                device
                    .programs
                    .as_ref()
                    .expect("startup programs")
                    .0
                    .insert_xsk(id, port.as_fd())?;
                let observed = port.counters();
                let observed_rings = port.rings();
                device.queues.push(Queue {
                    id,
                    io: port,
                    observed,
                    observed_rings,
                });
            }
        }
    }
    for (logical, (realm, _)) in plan.realms().iter().zip(&mut scope_pairs) {
        let ports = || {
            placements
                .entries
                .iter()
                .filter(|entry| entry.realm_id == logical.realm_id)
                .flat_map(|entry| {
                    let device = &devices[entry.device];
                    device.queues.iter().map(move |queue| (device, queue))
                })
        };
        let reason = |device: &ControlDevice, queue: &Queue| {
            let port = &queue.io;
            port_checksum_reason(
                port.config(),
                device.info.tx_checksum,
                port.zerocopy(),
                logical.tx_metadata_fits() && honk_xsk::tx_metadata_fits(device.info.mtu, 22),
                port.tx_registration(),
            )
        };
        let caps = realm_checksum_caps(ports().map(|(d, q)| reason(d, q)));
        realm.set_tx_caps_before_start(caps);
        for (device, queue) in ports() {
            let port = &queue.io;
            let reg = port.tx_registration();
            let own = reason(device, queue);
            let effective = port.config().tx_enabled() && caps.csum4;
            let reason = if !effective && own == "enabled" {
                "mixed_egress"
            } else {
                own
            };
            let errno = if let TxRegistration::Fallback(e) = reg {
                Some(e)
            } else {
                None
            };
            let mode = if port.zerocopy() {
                BindMode::ZeroCopy
            } else {
                BindMode::Copy
            };
            tracing::info!(
                interface = %device.info.name, ifindex = device.info.ifindex, queue = queue.id,
                scope = realm.scope().as_u64(), mode = mode.as_str(), zero_copy = port.zerocopy(),
                vlan_metadata = device.capture.vlan_metadata, requested = "tx_checksum",
                advertised = device.info.tx_checksum, registered_len = reg.metadata_len(),
                effective, reason, errno, "XDP queue bound"
            );
        }
    }
    for aux in &auxiliary {
        realm_scopes.insert(aux.realm(), aux.scope());
    }
    // Every queue owner takes this immutable reference before registering its watches.
    assert!(workers.placements.set(Arc::new(placements)).is_ok());
    let diagnostics = diagnostics(
        queue_count,
        diag_workers,
        &budget,
        devices.iter().flat_map(ControlDevice::queue_configs),
    )?;
    zones.report_notrack(&diagnostics);
    workers
        .diagnostics
        .set(Arc::clone(&diagnostics))
        .expect("one diagnostics owner per capture");
    tracing::debug!(used = budget.used(), "XDP prepare: after diagnostics");
    let gateway = {
        let shadow = gateway::GatewayShadow::new(
            dns_projection,
            plane,
            Arc::clone(&diagnostics),
            Arc::clone(&admission),
            Arc::clone(&workers.coordinator_wake),
        );
        let mut publisher = GatewayPublisher::new(
            (policy, policy_memory),
            Arc::clone(&maps),
            conntrack,
            Arc::clone(&budget),
            shadow,
            plane.active_routing_plan_handle(),
        );
        if lan_count != 0 {
            publisher.prepare_auxiliary(lan_count)?;
        }
        #[cfg(feature = "packet-ebpf")]
        if let Some(resources) = host_resources {
            publisher.prepare_host(resources)?;
        }
        Arc::new(publisher)
    };
    // Reload commands can run before the gateway publisher is installed.
    backend
        .read()
        .await
        .set_gateway_auxiliary(lan_count != 0 || has_host)?;
    Ok(PreparedRuntime {
        devices,
        topology,
        capture_plan: plan,
        plan_memory,
        gateway,
        gateway_maps: maps,
        zones,
        local_addresses,
        local_memory,
        kernel_memory,
        realm_scopes,
        auxiliary,
        dns_bind,
        source_support,
        realms,
        scope_pairs,
        workers,
        inboxes,
        memory,
        links,
        tokio_workers,
        polling_budget: budget,
        diagnostics,
    })
}

#[cfg(test)]
#[test]
fn auto_only_widens_the_budgeted_single_gateway_when_zerocopy_is_selected() {
    let mut info = DeviceInfo {
        name: "test0".into(),
        ifindex: 1,
        upper_ifindices: vec![],
        queues: vec![0, 1],
        mtu: 1500,
        mac: [2; 6],
        xdp_features: 3 | 8,
        zerocopy_max_segments: 1,
        vlan_metadata: false,
        tx_checksum: false,
        physical_member: true,
        speed_mbps: None,
        direct_relay_physical: false,
    };
    let tier = |dev: &DeviceInfo, mode, single, budget| {
        let c = fleet_ports(
            std::iter::once(dev),
            1,
            mode,
            single,
            CAPTURE_MEMORY,
            budget,
            &crate::xdp::tests::port_geometry(),
        )
        .unwrap()[0]
            .base;
        (c.rx_frames, c.ring_size)
    };
    for mode in [None, Some(BindMode::ZeroCopy)] {
        assert_eq!(tier(&info, mode, true, CAPTURE_MEMORY), (512, 1024));
    }
    info.speed_mbps = Some(2500);
    for queues in [1, 2] {
        info.queues = (0..queues).collect();
        let cutoff = CAPTURE_MEMORY / 2 + queues as usize * (8 << 20);
        assert_eq!(scope_bulk_target(&info, 1, 1), 448);
        assert_eq!(tier(&info, None, true, cutoff), (512, 1024));
        assert_eq!(tier(&info, None, true, cutoff - 1), (256, 512));
    }
    assert_eq!(tier(&info, None, false, CAPTURE_MEMORY), (256, 512));
    assert_eq!(tier(&info, None, true, CAPTURE_MEMORY / 2), (256, 512));
    assert_eq!(
        tier(&info, Some(BindMode::Copy), true, CAPTURE_MEMORY),
        (256, 512)
    );
    info.xdp_features = 3;
    assert_eq!(tier(&info, None, true, CAPTURE_MEMORY), (256, 512));
    info.mtu = 4074;
    info.xdp_features = 3 | 8 | 32;
    assert_eq!(
        tier(&info, None, true, CAPTURE_MEMORY),
        (256, 512),
        "metadata requires a second RX segment"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn widened_zerocopy_steps_down_under_real_ring_pressure() {
        let info = crate::xdp::tests::member(1500, (0..8).collect());
        let offset = |desc| libc::xdp_ring_offset {
            producer: 0,
            consumer: 4,
            flags: 8,
            desc,
        };
        let geometry = honk_xsk::PortBudget::from_offsets(libc::xdp_mmap_offsets {
            rx: offset(30 << 20),
            tx: offset(128),
            fr: offset(128),
            cr: offset(128),
        })
        .unwrap();
        let remaining = CAPTURE_MEMORY / 2 + (64 << 20);
        let fits = |tx: PortConfig| {
            geometry
                .fits::<Retained>(
                    std::iter::once(tx).chain(std::iter::repeat_n(
                        PortConfig::rx_only(tx.rx_frames, tx.ring_size),
                        7,
                    )),
                    remaining,
                )
                .unwrap()
        };
        let wide = queue_sizing(info.mtu, 8, CAPTURE_MEMORY, remaining).0;
        assert_eq!(wide.rx_frames, 512);
        assert!(!fits(wide));
        assert!(fits(device_sizing(info.mtu).0));
        let fleet = |bytes| {
            fleet_ports(
                std::iter::once(&info),
                1,
                Some(BindMode::ZeroCopy),
                true,
                CAPTURE_MEMORY,
                bytes,
                &geometry,
            )
        };
        let plans = fleet(remaining).expect("the narrow fleet fits");
        let tx = plans[0].queue(0);
        assert_eq!(
            (
                tx.rx_frames,
                tx.control_frames,
                tx.bulk_frames,
                tx.ring_size
            ),
            (256, 32, 480, 512)
        );
        assert_eq!(plans[0].mode, BindMode::ZeroCopy);
        assert!((1..8).all(|id| !plans[0].queue(id).tx_enabled()));
        assert_eq!(
            fleet(240 << 20).err().unwrap().kind(),
            io::ErrorKind::OutOfMemory
        );
    }

    #[test]
    fn mixed_egress_never_grants_partial_checksums() {
        let tx = device_sizing(1500).0;
        let ok = port_checksum_reason(tx, true, true, true, TxRegistration::Registered);
        assert_eq!(ok, "enabled");
        for reasons in [
            [ok, "netdev_feature_absent"],
            ["not_zerocopy", ok],
            [ok, "mtu_headroom"],
            ["umem_reg_errno", ok],
        ] {
            assert_eq!(
                realm_checksum_caps(reasons.into_iter()),
                honk_netstack::TxCaps::NONE
            );
        }
        assert_eq!(realm_checksum_caps([ok, ok].into_iter()), XDP_CHECKSUM_CAPS);
        assert_eq!(
            port_checksum_reason(tx, false, false, true, TxRegistration::Disabled),
            "netdev_feature_absent"
        );
        assert_eq!(
            port_checksum_reason(tx, true, true, false, TxRegistration::Disabled),
            "mtu_headroom"
        );
        assert_eq!(
            port_checksum_reason(tx, true, true, true, TxRegistration::Fallback(libc::EINVAL)),
            "umem_reg_errno"
        );
    }

    #[test]
    fn only_real_egress_votes_at_its_physical_mtu() {
        for (mtu, caps) in [
            (1500, XDP_CHECKSUM_CAPS),
            (9000, honk_netstack::TxCaps::NONE),
        ] {
            let tx = device_sizing(mtu).0;
            let fits = honk_xsk::tx_metadata_fits(mtu, 22);
            let reason = |c, reg| port_checksum_reason(c, true, true, fits, reg);
            let enabled = reason(tx, TxRegistration::Registered);
            let rx = reason(
                PortConfig::rx_only(tx.rx_frames, tx.ring_size),
                TxRegistration::Disabled,
            );
            assert_eq!(rx, "rx_only");
            assert_eq!(realm_checksum_caps([rx, enabled, rx].into_iter()), caps);
            assert_eq!(
                realm_checksum_caps([rx].into_iter()),
                honk_netstack::TxCaps::NONE
            );
        }
        assert_eq!(
            realm_checksum_caps(std::iter::empty()),
            honk_netstack::TxCaps::NONE
        );
    }
}
