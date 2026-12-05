//! One Linux capture owner for every selected RX queue and one routing domain.
//! Physical links are owned by FDs: exit detaches them and the kernel resumes forwarding; UMEM stays until exit.

mod active;
mod aux_tasks;
mod config;
mod forward;
mod queue_io;
mod retain;
#[cfg(test)]
mod tests;

pub(crate) use config::validate_config;
#[cfg(test)]
use config::{
    admission_failure, gateway_time_namespace_issue, layout_admission_issues,
    member_admission_issues, queue_sizing, realm_worker_count,
};
use config::{device_sizing, direct_relay_eligible, prepare};
use forward::*;
use queue_io::*;
use retain::*;
pub(crate) mod gateway;
#[cfg(feature = "packet-ebpf")]
mod host_identity;
pub(crate) mod polling;
pub(crate) mod routing_input;
mod tcx_aux;
pub(crate) mod timens;
mod topology;
pub(crate) mod worker;
use crate::control::poll_budget::BusyInterval;
use active::{TurnBudget, run_active_epoll_loop};
use polling::runtime::polling_segment_stop;
use polling::{AdaptivePoll, ContextDigest};

#[cfg(test)]
use crate::control::netstack::{capture_realm, capture_scope};
use crate::control::{
    ControlPlane,
    netstack::{
        CAPTURE_MEMORY, CAPTURE_WIDE_BULK_FRAMES, DirectRelayFence, MaterializedOutput,
        OutputLease, OutputOwner, PacketDriver, PacketRealm, PacketScope,
        capture_realm_for_workers,
    },
    packet_endpoint::{PacketEndpointOwner, PacketEndpoints, PacketReceive},
};
use crate::netlink::addresses::{AddressObserver, AddressState};
use crate::stats::xdp::{Diagnostics, Lifecycle, QueueObservation};
use anyhow::{Context as _, ensure};
use gateway::{GatewayPolicy, GatewayPublisher, GatewayReload, HoldCollector, ZoneAdmission};
use honk_config::{
    Config,
    datapath::{Backend, DirectProfile, MAX_XDP_WORKERS, XskMode},
};
use honk_datapath::{ScopeId, buffer::TxClass, l2::LinkPath};
use honk_ebpf_common::xdp::{CaptureAuthority, METADATA_LEN};
use honk_ebpf_common::xdp_gateway::LocalAddressKey;
use honk_netstack::{
    MemoryBudget, MemoryReservation,
    wire::{self, PacketView},
};
use honk_xsk::{
    BindMode, DecodedPacket, FRAME_SIZE, GeneralCapture, OwnedXdpLink, Port, PortConfig,
    PortCounters, Programs, RingSnapshot, TxFrame, TxRegistration,
    device::{DeviceInfo, FeatureQuery, VlanOffload, prepare_vlan_offload, select_xsk_mode},
};
use std::{
    future::poll_fn,
    io,
    net::IpAddr,
    os::fd::{AsFd, AsRawFd},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime},
};
#[cfg(test)]
use tokio::io::unix::AsyncFd;
use topology::{CapturePlan, CaptureTopology, TopologyEvent};
use worker::epoll::{self, WorkerEpoll};

const PEERS: usize = 4096;
const PEER_CONFLICT_HOLD: Duration = Duration::from_secs(60);
const BATCH: usize = 32;
const DETACH_BUDGET: Duration = Duration::from_millis(100);
const LINK_CHECK_INTERVAL: Duration = Duration::from_secs(1);
const STANDBY_LINK_CHECK: &str = "checking idle physical XDP link identity";

fn qualify_packet(count: &mut u64, unavailable: &mut bool) {
    match count.checked_add(1) {
        Some(value) => *count = value,
        None => *unavailable = true,
    }
}

struct Queue {
    id: u32,
    io: QueueIo,
    observed: PortCounters,
    observed_rings: RingSnapshot,
}
struct Device {
    info: Arc<DeviceInfo>,
    capture: GeneralCapture,
    queue_maps: Arc<honk_xsk::ProgramQueueMaps>,
    programs: Option<(Programs, MemoryReservation)>,
    attachment: Option<OwnedXdpLink>,
    vlan_offload: VlanOffload,
    queues: Vec<Queue>,
    active: bool,
    metadata_checked: Instant,
    features: Option<FeatureQuery>,
    port_config: PortConfig,
    role: honk_config::datapath::InterfaceRole,
}

struct StartupDevices(Vec<Device>);

impl std::ops::Deref for StartupDevices {
    type Target = Vec<Device>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for StartupDevices {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for StartupDevices {
    fn drop(&mut self) {
        for device in self.0.iter_mut().rev() {
            if let Some(link) = device.attachment.take()
                && let Err(error) = link.detach()
            {
                tracing::error!(%error, "XDP startup link detach failed");
            }
            if let Err(error) = device.vlan_offload.restore() {
                tracing::error!(%error, "XDP startup VLAN restore failed");
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReturnPath {
    pub(crate) realm: u32,
    pub(crate) device: usize,
    pub(crate) mac: [u8; 6],
    pub(crate) vlan_tci: [u16; 2],
    pub(crate) vlan_proto: [u16; 2],
    pub(crate) vlan_count: u8,
}

#[cfg(test)]
struct Peer {
    scope: ScopeId,
    address: IpAddr,
    path: ReturnPath,
    last_seen: Instant,
    conflict: Option<Instant>,
}

#[cfg(test)]
#[derive(Default)]
struct PeerPolicy {
    retained: bool,
    output: bool,
    evict: Option<usize>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PressureCounters {
    peer_full: u64,
    peer_conflict: u64,
    peer_reclaimed: u64,
    endpoint_capacity: u64,
    tx_credit: u64,
    refused: bool,
    capture_rejected: u64,
}

struct Pressure {
    counters: PressureCounters,
    previous: PressureCounters,
    checked: Instant,
    active: bool,
}

impl Pressure {
    fn new(now: Instant) -> Self {
        Self {
            counters: Default::default(),
            previous: Default::default(),
            checked: now,
            active: false,
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        (self.active || self.counters.refused).then_some(self.checked + Duration::from_secs(1))
    }

    fn sample(&mut self, now: Instant, peers: usize) -> bool {
        if now.saturating_duration_since(self.checked) < Duration::from_secs(1) {
            return false;
        }
        self.checked = now;
        let diagnostics_changed = self.counters != self.previous;
        let active = self.counters.refused;
        if active && !self.active {
            tracing::warn!(counters = ?self.counters, peers, "XDP packet pressure entered");
        } else if !active && self.active {
            tracing::info!("XDP pressure refusals quiet in the latest sampling interval");
        }
        if diagnostics_changed || active || self.active {
            tracing::debug!(counters = ?self.counters, peers, "XDP aggregate packet pressure");
        }
        self.active = active;
        self.previous = self.counters;
        self.counters.refused = false;
        true
    }
}
#[derive(Debug, PartialEq, Eq)]
enum GeneratedAttempt {
    Idle,
    Closed,
    CpuQueuePending,
    Emitted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LogicalLink {
    mtu: u32,
    mac: [u8; 6],
    path: LinkPath,
}

struct Realm {
    realm_id: u32,
    members: Vec<usize>,
    device: usize,
    link: LogicalLink,
    driver: PacketDriver,
    generated: Option<(usize, usize)>,
    reply_header: Option<(ReturnPath, u32, bool, honk_datapath::l2::EthernetHeader)>,
    pending: [Option<(OutputLease, ReturnPath)>; 2],
}

impl Realm {
    fn widen_local_output(&mut self, secondary: &mut [Vec<Realm>], base: usize) -> bool {
        let mut others = secondary.iter_mut().filter_map(|realms| {
            realms
                .iter_mut()
                .find(|r| r.realm_id == self.realm_id && r.driver.is_local())
                .map(|r| &mut r.driver)
        });
        let p = &mut self.driver;
        const _: () = assert!(MAX_XDP_WORKERS == 4);
        match (others.next(), others.next(), others.next()) {
            (Some(a), Some(b), Some(c)) => PacketDriver::widen_local_group(&mut [p, a, b, c], base),
            (Some(a), Some(b), None) => PacketDriver::widen_local_group(&mut [p, a, b], base),
            (Some(a), None, None) => PacketDriver::widen_local_group(&mut [p, a], base),
            _ => false,
        }
    }
}

fn fold_capture_result(failure: &mut Option<anyhow::Error>, result: anyhow::Result<()>) {
    if let Err(error) = result {
        *failure = Some(match failure.take() {
            Some(previous) => previous.context(format!("capture close also failed: {error:#}")),
            None => error,
        });
    }
}

type EndpointJoin = anyhow::Result<(ControlPlane, anyhow::Result<()>)>;

fn joined_plane(joined: EndpointJoin, failure: &mut Option<anyhow::Error>) -> Option<ControlPlane> {
    match joined {
        Ok((plane, result)) => {
            fold_capture_result(failure, result);
            Some(plane)
        }
        Err(error) => {
            fold_capture_result(failure, Err(error));
            None
        }
    }
}

struct Runtime {
    devices: Vec<Device>,
    topology: CaptureIo<CaptureTopology>,
    topology_readable: bool,
    topology_lost: bool,
    link_check_at: Instant,
    capture_plan: Option<CapturePlan>,
    capture_plan_memory: Option<MemoryReservation>,
    gateway: Arc<GatewayPublisher>,
    gateway_maps: Arc<honk_xsk::GatewayMaps>,
    zones: ZoneAdmission,
    links: AddressObserver,
    local_addresses: Vec<LocalAddressKey>,
    local_memory: MemoryReservation,
    _kernel_memory: Vec<MemoryReservation>,
    hold_collector: HoldCollector,
    realm_scopes: std::collections::HashMap<u32, ScopeId>,
    admission: Arc<AtomicBool>,
    pname_support: crate::ebpf::PnameSupportCell,
    realms: Vec<Realm>,
    workers: Arc<worker::Shared>,
    secondaries: Vec<worker::Worker>,
    inbox: tokio::sync::mpsc::Receiver<worker::Envelope>,
    endpoints: PacketEndpoints,
    staging: Vec<u8>,
    closing: bool,
    finished: bool,
    pressure: Pressure,
    diagnostics: Arc<Diagnostics>,
    gateway_maintenance_checked: Instant,
    polling: AdaptivePoll,
    polling_prefix: Result<ContextDigest, &'static str>,
    polling_budget: Arc<MemoryBudget>,
    polling_affinity: Option<[u8; libc::CPU_SETSIZE as usize / 8]>,
    qualified_rx: u64,
    qualification_unavailable: bool,
    rx_device: usize,
    rx_queue: usize,
    tx_realm: usize,
    tx_class: usize,
    round_cut_short: bool,
    policy_recheck: bool,
    context_recheck: bool,
    context_revision: u64,
    _memory: Option<MemoryReservation>,
}

impl Runtime {
    fn prepare_local_workers(&mut self, secondary: &mut [Vec<Realm>]) -> io::Result<()> {
        let eligible = |realm: &Realm| {
            self.endpoints
                .realm(realm.driver.scope())
                .expect("prepared physical realm")
                .tracks_tcp()
        };
        let total_pools = self
            .realms
            .iter()
            .chain(secondary.iter().flatten())
            .filter(|r| eligible(r))
            .count();
        for realm in self
            .realms
            .iter_mut()
            .chain(secondary.iter_mut().flatten())
            .filter(|r| eligible(r))
        {
            realm.driver.make_local(total_pools)?;
            if realm.generated.is_some() {
                realm.driver.enable_generated_udp();
            }
        }
        Ok(())
    }

    fn widen_local_workers(&mut self, secondary: &mut [Vec<Realm>]) {
        for primary in self.realms.iter_mut().filter(|r| r.driver.is_local()) {
            let (_, base) = device_sizing(self.devices[primary.device].info.mtu);
            primary.widen_local_output(secondary, base);
        }
    }

    async fn grant_workers(
        &mut self,
        grants: Vec<tokio::sync::oneshot::Sender<worker::StartupGrant>>,
        secondary: &mut [Vec<Realm>],
    ) -> anyhow::Result<()> {
        let eligible = !grants.is_empty()
            && self.realms.iter().any(|r| {
                r.driver.is_local()
                    && device_sizing(self.devices[r.device].info.mtu).1 == CAPTURE_WIDE_BULK_FRAMES
            });
        worker::StartupGrant::dispatch(
            grants,
            secondary,
            eligible.then_some(|bound: &mut [Vec<Realm>]| {
                self.widen_local_workers(bound);
            }),
        )
        .await?;
        poll_fn(|cx| self.workers.all_ready(cx)).await
    }

    #[cfg(test)]
    fn arm_local_workers(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let now = Instant::now();
        for realm in &mut self.realms {
            realm.driver.poll_local_io(cx, now)?;
        }
        Ok(())
    }

    fn relay_candidates(
        &self,
        direct: Option<DirectProfile>,
    ) -> impl Iterator<Item = (&PacketRealm, usize, &DeviceInfo)> {
        self.realms
            .iter()
            .filter(|realm| !realm.driver.is_local())
            .filter_map(move |realm| {
                let packet = self
                    .endpoints
                    .realm(realm.driver.scope())
                    .expect("prepared physical realm");
                let info = self.devices[realm.device].info.as_ref();
                let members = realm.members.len();
                direct_relay_eligible(
                    direct,
                    self.workers.workers,
                    packet.owners().len(),
                    members,
                    info.direct_relay_physical,
                )
                .then_some((packet, members, info))
            })
    }

    fn activate_capture(
        &self,
        shutdown: &crate::control::ShutdownIntent,
        direct: Option<DirectProfile>,
    ) -> anyhow::Result<()> {
        self.workers.activate(
            shutdown,
            &self.endpoints,
            direct,
            self.relay_candidates(direct)
                .map(|(packet, members, info)| (packet, members, info.supports_direct_relay_now())),
        )
    }

    fn admit_final_topology(&self) -> io::Result<CaptureTopology> {
        CaptureTopology::admit(
            self.capture_plan
                .as_ref()
                .ok_or_else(|| io::Error::other("capture plan already released"))?,
            &self.polling_budget,
        )
    }

    fn refresh_local_addresses(&mut self) -> anyhow::Result<()> {
        self.links.poll_changes()?;
        match self.links.state() {
            AddressState::Desynchronized => {
                anyhow::bail!("XDP local address authority desynchronized")
            }
            AddressState::Synchronizing => self.links.synchronize()?,
            AddressState::Ready => {}
        }
        let maps = &self.gateway_maps;
        let mut addresses: Vec<_> = self
            .links
            .local_addresses()
            .map(LocalAddressKey::from)
            .collect();
        addresses.sort_unstable_by_key(|key| (key.family, key.address));
        addresses.dedup();
        if addresses != self.local_addresses {
            // Both generations have the same 2048-entry honk_gw_local shape. The
            // original charge funds the new map once the publication overlap ends.
            let _overlap = self
                .zones
                .reserve_maintenance(self.local_memory.bytes(), &self.polling_budget)
                .context("gateway local map replacement capacity")?;
            maps.replace_local_addresses(&addresses)?;
            self.local_addresses = addresses;
        }
        Ok(())
    }

    fn revalidate_gateway_zones(&mut self) -> io::Result<()> {
        let result = self.zones.revalidate(&self.polling_budget);
        // A notification can supply evidence before a hard inventory failure.
        if self.zones.notrack_seen() {
            self.gateway.latch_notrack();
        }
        result
    }

    fn maintain_gateway(&mut self, now: Instant) -> anyhow::Result<()> {
        if now.duration_since(self.gateway_maintenance_checked) < Duration::from_secs(1) {
            return Ok(());
        }
        self.revalidate_gateway_zones()?;
        self.refresh_local_addresses()?;
        let mut clock = std::mem::MaybeUninit::<libc::timespec>::uninit();
        // SAFETY: clock_gettime initializes one timespec on success.
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, clock.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: the successful syscall initialized clock.
        let clock = unsafe { clock.assume_init() };
        let now_ns = u64::try_from(clock.tv_sec)?
            .checked_mul(1_000_000_000)
            .and_then(|seconds| seconds.checked_add(clock.tv_nsec as u64))
            .context("MONOTONIC clock overflow")?;
        ensure!(
            self.gateway_maps.lookup_errors()? == 0,
            "conntrack lookup contract failure"
        );
        let scopes = &self.realm_scopes;
        let endpoints = &self.endpoints;
        self.gateway
            .maintain_holds(&mut self.hold_collector, now_ns, &mut |key| {
                let Some(&scope) = scopes.get(&key.realm_id) else {
                    return true;
                };
                let source = IpAddr::V6(key.src.into()).to_canonical();
                #[cfg(feature = "packet-ebpf")]
                if self.gateway_maps.host_realms().contains(&key.realm_id) {
                    return endpoints.retains_host_flow(
                        scope,
                        (source, u16::from_be(key.sport)).into(),
                        (
                            IpAddr::V6(key.dst.into()).to_canonical(),
                            u16::from_be(key.dport),
                        )
                            .into(),
                        key.proto,
                    );
                }
                endpoints.retains_source(scope, source)
            })?;
        self.gateway_maintenance_checked = now;
        Ok(())
    }

    fn sample_queues(&self) {
        let mut pressure = [0u64; 3];
        for owner in &self.realms {
            if let Some(realm) = self.endpoints.realm(owner.driver.scope()) {
                pressure[0] = pressure[0].saturating_add(realm.ownership_dir_full());
                for scope in realm.owners() {
                    if let Some((udp_full, remote_blocked)) = scope.local_counters() {
                        pressure[1] = pressure[1].saturating_add(udp_full);
                        pressure[2] = pressure[2].saturating_add(remote_blocked);
                    }
                }
            }
        }
        self.diagnostics.sample_worker_pressure(pressure);
        sample_queues(&self.devices, &self.diagnostics);
    }

    fn ports_ready_for_backend_teardown(&mut self) -> bool {
        let mut ready = true;
        for queue in self
            .devices
            .iter_mut()
            .flat_map(|device| &mut device.queues)
        {
            ready &= queue.io.get_mut().close().ready_for_backend_teardown();
        }
        ready
    }

    fn complete_physical_tx(&mut self, kick_until: Option<Instant>) -> anyhow::Result<bool> {
        let mut outstanding = false;
        for device in &mut self.devices {
            for queue in &mut device.queues {
                let port = queue.io.get_mut();
                let completed = port.complete(|done| release_completed_on(&mut self.realms, done));
                let (_, pending) = drain_queue_tx(
                    0,
                    &device.info.name,
                    device.info.ifindex,
                    queue.id,
                    completed,
                    port.tx_descriptor_counts(),
                    || {
                        if kick_until.is_some_and(|deadline| Instant::now() < deadline) {
                            port.kick_outstanding_tx()?;
                        }
                        Ok(())
                    },
                )?;
                outstanding |= pending;
            }
        }
        Ok(outstanding)
    }

    async fn withdraw_xsks(
        &mut self,
        backend: &tokio::sync::RwLock<Box<dyn crate::ebpf::PolicyBackend>>,
        unregister_deadline: Instant,
    ) -> anyhow::Result<()> {
        let mut failure: Option<anyhow::Error> = None;
        if !self.topology_lost {
            let unregister = async {
                backend.write().await.install_gateway(None)?;
                loop {
                    match self.gateway.verify_attachments() {
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                        result => break result.map_err(Into::into),
                    }
                }
            };
            let result = tokio::time::timeout_at(unregister_deadline.into(), unregister)
                .await
                .context("gateway publisher busy at physical detach deadline")
                .and_then(|result| result);
            fold_capture_result(&mut failure, result);
        }
        if self.topology_lost {
            fold_capture_result(
                &mut failure,
                Err(anyhow::anyhow!("physical XDP topology lost before drain")),
            );
        }
        for device in &mut self.devices {
            if device.attachment.is_some() {
                let verified = device.owned_link().and_then(|(link, id)| link.verify(id));
                fold_capture_result(&mut failure, verified.map_err(Into::into));
            }
            for id in &device.info.queues {
                fold_capture_result(
                    &mut failure,
                    device.queue_maps.delete_xsk(*id).map_err(Into::into),
                );
            }
            for queue in &mut device.queues {
                queue.io.get_mut().close();
            }
        }
        failure.map_or(Ok(()), Err)
    }

    async fn close_capture(
        &mut self,
        backend: &tokio::sync::RwLock<Box<dyn crate::ebpf::PolicyBackend>>,
    ) -> anyhow::Result<()> {
        if let Some(tasks) = self.workers.auxiliary.get() {
            tasks.stop();
        }
        self.inbox.close();
        self.workers.begin_close();
        self.gateway.stop_dns();
        if self.topology_lost {
            for device in &mut self.devices {
                device.vlan_offload.abandon();
            }
        }
        *self.pname_support.write() = crate::ebpf::PnameSupport::Unavailable;
        self.closing = true;
        self.diagnostics.lifecycle(Lifecycle::Closing);
        self.policy_recheck = false;
        self.context_recheck = false;
        self.polling.leave("closing");
        let window =
            physical_drain_window(async |deadline| self.withdraw_xsks(backend, deadline).await)
                .await;
        let mut failure = match window {
            Ok(window) => {
                let drain_deadline = window.deadline();
                self.workers.quiesce(drain_deadline);
                let workers = Arc::clone(&self.workers);
                let has_worker = !self.secondaries.is_empty();
                let drained = drain_before_detach(
                    drain_deadline,
                    || self.complete_physical_tx(Some(drain_deadline)),
                    poll_fn(|cx| {
                        if has_worker {
                            workers.poll_quiesced(cx)
                        } else {
                            Poll::Ready(Ok(()))
                        }
                    }),
                )
                .await;
                drained
                    .unwrap_or_else(|elapsed| {
                        let primary = self.devices.iter().flat_map(|device| {
                            device.queues.iter().map(move |q| {
                                (
                                    device.info.name.as_str(),
                                    q.id,
                                    q.io.get_ref().tx_descriptor_counts(),
                                )
                            })
                        });
                        Err(window.timeout(elapsed, &workers, primary))
                    })
                    .err()
            }
            Err(error) => Some(error),
        };
        if failure.is_some() {
            self.workers.close();
        }
        fold_capture_result(&mut failure, self.gateway.detach_all().map_err(Into::into));
        for device in self.devices.iter_mut().rev() {
            if let Some(link) = device.attachment.take() {
                fold_capture_result(&mut failure, link.detach().map_err(Into::into));
            }
            device.active = false;
        }
        self.endpoints.close();
        for realm in &mut self.realms {
            realm.pending = [None, None];
        }
        failure.map_or(Ok(()), Err)
    }

    /// Every realm driver, including after close: their finish needs this owner too.
    fn service_scopes(&mut self, cx: &mut Context<'_>, now: Instant) -> bool {
        let mut more = false;
        for realm in &mut self.realms {
            more |= realm.driver.service(cx, now);
        }
        more
    }

    /// Drivers only, before capture is attached: a failed start's supervisor waits for their
    /// cleanup, while the old topology watch may legitimately see our own bind events.
    fn poll_scopes(
        &mut self,
        cx: &mut Context<'_>,
        timer: Pin<&mut Option<tokio::time::Sleep>>,
        secondary: &mut [Vec<Realm>],
    ) -> Poll<()> {
        let now = Instant::now();
        let mut more = self.service_scopes(cx, now);
        for realm in secondary.iter_mut().flatten() {
            more |= realm.driver.service(cx, now);
        }
        let deadline = self
            .scope_deadline()
            .into_iter()
            .chain(
                secondary
                    .iter()
                    .flatten()
                    .filter_map(|realm| realm.driver.deadline()),
            )
            .min();
        poll_deadline(timer, if more { Some(now) } else { deadline }, now, cx)
    }

    fn scope_deadline(&self) -> Option<Instant> {
        self.realms
            .iter()
            .filter_map(|realm| realm.driver.deadline())
            .min()
    }

    fn next_deadline(&self, now: Instant) -> Option<Instant> {
        let mut deadline: Option<Instant> = None;
        let mut include = |due: Instant| {
            deadline = Some(deadline.map_or(due, |previous| previous.min(due)));
        };
        for device in &self.devices {
            for queue in &device.queues {
                let port = queue.io.get_ref();
                let retry = if self.closing {
                    port.counters().submitted != port.counters().completed
                } else {
                    port.needs_service_retry()
                };
                if retry {
                    include(now + Duration::from_millis(1));
                }
            }
            if !self.closing && device.capture.vlan_metadata {
                include(device.metadata_checked + Duration::from_secs(1));
            }
        }
        if !self.closing && !self.devices.is_empty() {
            include(self.link_check_at);
        }
        if !self.closing {
            include(self.gateway_maintenance_checked + Duration::from_secs(1));
        }
        for realm in &self.realms {
            if let Some(due) = realm.driver.deadline() {
                include(due);
            }
        }
        if self.closing {
            return deadline;
        }
        if let Some(due) = self.pressure.next_deadline() {
            include(due);
        }
        deadline
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let unwind = std::thread::panicking();
        let mut custody;
        let (devices, realms) = if unwind {
            custody = std::mem::ManuallyDrop::new((
                std::mem::take(&mut self.devices),
                std::mem::take(&mut self.realms),
                std::mem::take(&mut self.secondaries),
                self._memory.take(),
                self.endpoints.clone(),
                Arc::clone(&self.workers),
            ));
            let (devices, realms, ..) = &mut *custody;
            (devices, realms)
        } else {
            (&mut self.devices, &mut self.realms)
        };
        if let Some(tasks) = self.workers.auxiliary.get() {
            failure_step(unwind, "stop auxiliary", || tasks.stop());
        }
        self.admission.store(false, Ordering::Release);
        failure_step(unwind, "close workers", || self.workers.close());
        failure_step(unwind, "withdraw process-name support", || {
            *self.pname_support.write() = crate::ebpf::PnameSupport::Unavailable;
        });
        failure_step(unwind, "publish failed lifecycle", || {
            self.diagnostics.lifecycle(Lifecycle::FailedRetained)
        });
        failure_step(unwind, "detach gateway", || {
            let _ = self.gateway.detach_all();
        });
        for device in devices {
            failure_step(unwind, "abandon VLAN offload", || {
                device.vlan_offload.abandon()
            });
            failure_step(unwind, "drop device attachment", || {
                device.attachment.take();
            });
        }
        fail_local_applications(realms, unwind);
        failure_step(unwind, "close endpoints", || self.endpoints.close());
    }
}

impl Device {
    fn unpublished_programs(&self) -> io::Result<&Programs> {
        self.programs
            .as_ref()
            .map(|(programs, _)| programs)
            .ok_or_else(|| io::Error::other("XDP device transferred its program generation"))
    }

    fn publish_programs(
        &mut self,
        publisher: &GatewayPublisher,
        ipv4_broadcasts: &[std::net::Ipv4Addr],
    ) -> anyhow::Result<u32> {
        let programs = self.unpublished_programs()?;
        let id = programs.data_prog_id();
        self.attachment
            .as_ref()
            .context("XDP link already detached")?
            .replace(programs.discover_fd(), programs.data_fd())?;
        self.active = true;
        let queues = self
            .info
            .queues
            .last()
            .copied()
            .context("XDP queues vanished")?
            .checked_add(1)
            .context("XDP queue overflow")?;
        publisher.register(
            self.info.ifindex,
            self.attachment
                .take()
                .context("XDP link already detached")?,
            self.programs
                .take()
                .context("XDP program generation already transferred")?,
            GatewayReload {
                capture: self.capture.clone(),
                queues,
                ipv4_broadcasts: ipv4_broadcasts.to_vec(),
            },
        )?;
        Ok(id)
    }

    fn owned_link(&self) -> io::Result<(&OwnedXdpLink, u32)> {
        let link = self
            .attachment
            .as_ref()
            .ok_or_else(|| io::Error::other("XDP link already detached"))?;
        let programs = self.unpublished_programs()?;
        let program = if self.active {
            programs.data_prog_id()
        } else {
            programs.discover_prog_id()
        };
        Ok((link, program))
    }
}

fn current_topology(
    topology: &mut CaptureIo<CaptureTopology>,
    gateway: &GatewayPublisher,
    lost: &mut bool,
) -> io::Result<TopologyEvent> {
    let result = gateway.validate_programs(|programs| {
        for &(ifindex, program) in programs {
            topology.get_mut().expect_program(ifindex, program);
        }
        topology.get_mut().check()
    });
    if result.is_err() {
        *lost = true;
    }
    result
}

async fn wait_capture_startup(
    workers: &worker::Shared,
    queues_only: bool,
    shutdown: &crate::control::ShutdownIntent,
    mut endpoint: impl FnMut(&mut Context<'_>) -> Poll<anyhow::Result<()>>,
    mut service: impl FnMut(&mut Context<'_>) -> Poll<()>,
) -> anyhow::Result<()> {
    let mut endpoint_ready = false;
    loop {
        tokio::select! {
            ready = poll_fn(|cx| {
                let queues = workers.poll_ready(cx, queues_only)?;
                if !endpoint_ready {
                    std::task::ready!(endpoint(cx))?;
                    endpoint_ready = true;
                }
                queues.map(Ok)
            }) => return ready,
            () = shutdown.wait() => anyhow::bail!("shutdown requested during XDP startup"),
            () = poll_fn(&mut service) => tokio::task::yield_now().await,
        }
    }
}

#[derive(Debug)]
struct PhysicalDrainWindow {
    withdraw_started: Instant,
    drain_started: Instant,
}

impl PhysicalDrainWindow {
    fn deadline(&self) -> Instant {
        self.drain_started + DETACH_BUDGET
    }

    #[cold]
    fn timeout<'a>(
        &self,
        elapsed: tokio::time::error::Elapsed,
        workers: &worker::Shared,
        primary: impl IntoIterator<Item = (&'a str, u32, (u64, u64))>,
    ) -> anyhow::Error {
        use std::fmt::Write as _;
        let now = tokio::time::Instant::now().into_std();
        let mut message = format!(
            "physical XDP transmit/worker quiescence timed out before detach: withdraw_ms={} drain_ms={} unquiesced_workers={:?} primary_queues=[",
            (self.drain_started - self.withdraw_started).as_millis(),
            (now - self.drain_started).as_millis(),
            workers.unquiesced_workers()
        );
        for (i, (device, queue, (submitted, completed))) in primary.into_iter().enumerate() {
            if i != 0 {
                message.push_str(", ");
            }
            write!(
                message,
                "{device}/q{queue}(submitted={submitted},completed={completed},debt={})",
                i128::from(submitted) - i128::from(completed)
            )
            .expect("write to String");
        }
        message.push(']');
        anyhow::Error::new(elapsed).context(message)
    }
}

async fn physical_drain_window(
    withdraw: impl AsyncFnOnce(Instant) -> anyhow::Result<()>,
) -> anyhow::Result<PhysicalDrainWindow> {
    let withdraw_started = tokio::time::Instant::now().into_std();
    withdraw(withdraw_started + DETACH_BUDGET).await?;
    Ok(PhysicalDrainWindow {
        withdraw_started,
        drain_started: tokio::time::Instant::now().into_std(),
    })
}

async fn drain_before_detach(
    deadline: Instant,
    mut outstanding: impl FnMut() -> anyhow::Result<bool>,
    worker: impl Future<Output = anyhow::Result<()>>,
) -> Result<anyhow::Result<()>, tokio::time::error::Elapsed> {
    let local = async {
        while outstanding()? {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        Ok(())
    };
    // The deadline bounds retries, not an in-flight syscall. A timeout is never a CQ or an ACK.
    tokio::time::timeout_at(deadline.into(), async {
        tokio::try_join!(local, worker)?;
        Ok(())
    })
    .await
}

async fn drain_transmit(
    mut complete: impl FnMut() -> anyhow::Result<bool>,
    started: Instant,
    warned: &mut bool,
) -> anyhow::Result<()> {
    while complete()? {
        if started.elapsed() > Duration::from_secs(10) && !*warned {
            tracing::warn!(
                "XDP terminal completion is delayed; retaining owners and UMEM until actual return"
            );
            *warned = true;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    Ok(())
}

pub(crate) async fn join_endpoints(
    owner: &mut PacketEndpointOwner,
    mut poll_io: impl FnMut(&mut Context<'_>) -> Poll<anyhow::Result<()>>,
    started: Instant,
    warned: &mut bool,
) -> anyhow::Result<EndpointJoin> {
    loop {
        tokio::select! {
            result = poll_fn(|cx| owner.poll_join_plane(cx)) => return Ok(result),
            result = poll_fn(&mut poll_io) => if let Err(error) = result {
                owner.fail_control().await?;
                return Err(error);
            },
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(started + Duration::from_secs(10))), if !*warned => {}
        }
        if started.elapsed() >= Duration::from_secs(10) && !*warned {
            tracing::warn!(
                "XDP terminal completion is delayed; retaining owners and UMEM until actual return"
            );
            *warned = true;
        }
        tokio::task::yield_now().await;
    }
}

#[cfg(test)]
async fn owner_step(
    runtime: &mut Runtime,
    owner: &mut PacketEndpointOwner,
    shutdown: &crate::control::ShutdownIntent,
    mut timer: Pin<&mut Option<tokio::time::Sleep>>,
    mut notification: Pin<&mut tokio::sync::futures::OwnedNotified>,
) -> anyhow::Result<Option<EndpointJoin>> {
    runtime.sample_owner_pressure(Instant::now());
    tokio::select! {
        joined = poll_fn(|cx| owner.poll_join_plane(cx)) => return Ok(Some(joined)),
        result = poll_fn(|cx| runtime.poll_service(cx, shutdown, timer.as_mut(), notification.as_mut())) => result?,
        _ = shutdown.wait() => {},
    }
    runtime.policy_recheck = false;
    tokio::task::yield_now().await;
    Ok(None)
}

fn poll_deadline(
    mut timer: Pin<&mut Option<tokio::time::Sleep>>,
    deadline: Option<Instant>,
    now: Instant,
    cx: &mut Context<'_>,
) -> Poll<()> {
    let Some(deadline) = deadline else {
        timer.set(None);
        return Poll::Pending;
    };
    if deadline <= now {
        timer.set(None);
        return Poll::Ready(());
    }
    let deadline = tokio::time::Instant::from_std(deadline);
    if let Some(mut sleep) = timer.as_mut().as_pin_mut() {
        sleep.as_mut().reset(deadline);
    } else {
        timer.set(Some(tokio::time::sleep_until(deadline)));
    }
    timer.as_pin_mut().unwrap().poll(cx)
}

pub(crate) async fn run(
    plane: ControlPlane,
    admission: Arc<AtomicBool>,
    pname_support: crate::ebpf::PnameSupportCell,
) -> (Option<ControlPlane>, anyhow::Result<()>) {
    worker::run_coordinator(plane, admission, pname_support).await
}

async fn run_capture(
    plane: ControlPlane,
    admission: Arc<AtomicBool>,
    pname_support: crate::ebpf::PnameSupportCell,
    shared_runtime: tokio::runtime::Handle,
    capture: &mut Option<(Arc<worker::Shared>, PacketEndpoints)>,
    primary_relay: &mut Option<tokio::runtime::Runtime>,
) -> (Option<ControlPlane>, anyhow::Result<()>) {
    *pname_support.write() = crate::ebpf::PnameSupport::Unavailable;
    let config = plane.config_handle().read().await.as_ref().clone();
    let shutdown = plane.shutdown_intent();
    let backend = plane.policy_backend_handle();
    let active_routing_plan = plane.active_routing_plan_handle();
    let diagnostics_generation = plane.diagnostics_handle();
    let (polling_publication, process_polling) = plane
        .polling_runtime()
        .expect("validated XDP polling consumer");
    let notification = polling_publication.notification();
    tokio::pin!(notification);
    let prepared = match prepare(&plane, &config, Arc::clone(&admission), CapturePoll::Epoll).await
    {
        Ok(prepared) => prepared,
        Err(error) => return (Some(plane), Err(error)),
    };
    let PreparedRuntime {
        devices,
        topology,
        capture_plan,
        plan_memory,
        gateway,
        gateway_maps,
        zones,
        local_addresses,
        local_memory,
        kernel_memory,
        realm_scopes,
        auxiliary,
        dns_bind,
        standalone_dns_scope,
        source_support,
        realms,
        scope_pairs,
        workers,
        inboxes,
        memory,
        staging,
        links,
        polling_prefix,
        polling_budget,
        diagnostics,
        ..
    } = prepared;
    let mut devices = StartupDevices(devices);
    plane.stats_handle().install_xdp(Arc::clone(&diagnostics));
    let udp_capacity = plane.xdp_udp_capacity();
    let (mut plane, started) = match shared_runtime
        .spawn(PacketEndpoints::start_driven_reclaim(
            plane,
            scope_pairs,
            udp_capacity,
            dns_bind,
            standalone_dns_scope,
        ))
        .await
    {
        Ok(result) => result,
        Err(error) => {
            diagnostics.lifecycle(Lifecycle::FailedRetained);
            return (None, Err(error.into()));
        }
    };
    let (endpoints, mut owner, mut drivers) = match started {
        Ok(started) => started,
        Err(error) => {
            diagnostics.lifecycle(Lifecycle::FailedRetained);
            return (plane, Err(error));
        }
    };
    // The outer coordinator retains every relay registration and the endpoint close authority
    // even if the rest of capture unwinds or must retain its actual NIC owners.
    *capture = Some((Arc::clone(&workers), endpoints.clone()));
    let mut realm_sets: Vec<Vec<Realm>> = (0..workers.workers)
        .map(|_| Vec::with_capacity(realms.len()))
        .collect();
    for (device, link, scope) in realms {
        for (worker_index, owned) in realm_sets.iter_mut().enumerate() {
            let Some(index) = drivers
                .iter()
                .position(|driver| driver.scope() == scope && driver.worker() == worker_index)
            else {
                continue;
            };
            let members: Vec<usize> = workers
                .placements()
                .iter()
                .filter(|placement| placement.realm.scope() == scope)
                .map(|placement| placement.device)
                .collect();
            let generated = (members.len() == 1)
                .then(|| {
                    generated_layout(
                        link,
                        devices[device].queues.iter().any(|q| {
                            q.io.get_ref().tx_registration() == TxRegistration::Registered
                        }),
                    )
                })
                .flatten();
            let realm = Realm {
                realm_id: *realm_scopes
                    .iter()
                    .find(|(_, value)| **value == scope)
                    .expect("prepared capture scope retains its realm")
                    .0,
                members,
                device,
                link,
                generated,
                reply_header: None,
                driver: drivers.swap_remove(index),
                pending: [None, None],
            };
            owned.push(realm);
        }
    }
    let (primary, remote_realms) = realm_sets.split_first_mut().expect("capture coordinator");
    let realms = std::mem::take(primary);
    let mut inboxes = inboxes.into_iter();
    let inbox = inboxes.next().expect("coordinator mailbox");
    let mut runtime = Runtime {
        devices: std::mem::take(&mut devices.0),
        topology,
        topology_readable: true,
        topology_lost: false,
        capture_plan: Some(capture_plan),
        capture_plan_memory: Some(plan_memory),
        gateway,
        gateway_maps,
        zones,
        links,
        local_addresses,
        local_memory,
        _kernel_memory: kernel_memory,
        realm_scopes,
        hold_collector: HoldCollector,
        admission,
        pname_support,
        realms,
        workers: Arc::clone(&workers),
        secondaries: Vec::with_capacity(remote_realms.len()),
        inbox,
        endpoints,
        staging,
        closing: false,
        finished: false,
        pressure: Pressure::new(Instant::now()),
        diagnostics,
        gateway_maintenance_checked: Instant::now(),
        link_check_at: Instant::now() + LINK_CHECK_INTERVAL,
        polling: AdaptivePoll::new(polling_publication, process_polling),
        polling_prefix,
        polling_budget,
        polling_affinity: None,
        qualified_rx: 0,
        qualification_unavailable: false,
        rx_device: 0,
        rx_queue: 0,
        tx_realm: 0,
        tx_class: 0,
        round_cut_short: false,
        policy_recheck: false,
        context_recheck: false,
        context_revision: 0,
        _memory: Some(memory),
    };
    let direct = config
        .datapath
        .as_ref()
        .and_then(|datapath| datapath.direct);
    if let Err(error) = runtime.prepare_local_workers(remote_realms) {
        workers.reject_startup(error.into());
    }
    let relay_candidate = runtime.relay_candidates(direct).next().is_some();
    let aux_startup = runtime.start_auxiliary(auxiliary, &mut drivers, &shared_runtime);
    assert!(
        drivers.is_empty(),
        "every prepared scope has its exact service owner"
    );
    let mut grants = match runtime.start_workers(inboxes, &shutdown) {
        Ok(grants) => grants,
        Err(error) => {
            workers.reject_startup(error.into());
            Vec::new()
        }
    };
    workers.ready(0);
    let timer = None;
    tokio::pin!(timer);
    // The drivers already exist: a failed start's supervisor cleanup waits on their service.
    let startup_failure = wait_capture_startup(
        &workers,
        true,
        &shutdown,
        |cx| owner.poll_ready_with(cx, |reclaimed| plane = Some(reclaimed)),
        |cx| runtime.poll_scopes(cx, timer.as_mut(), remote_realms),
    )
    .await
    .err();
    let activate = if startup_failure.is_some() {
        drop(aux_startup);
        Ok(None)
    } else {
        async {
            runtime.revalidate_gateway_zones()?;
            let topology = runtime.admit_final_topology()?;
            ensure!(
                topology.ipv4_broadcasts() == runtime.topology.get_ref().ipv4_broadcasts(),
                "XDP broadcast classification changed before publication"
            );
            runtime.topology = CaptureIo::Epoll(topology);
            let epoll = runtime.register_worker_epoll()?;
            for device in &mut runtime.devices {
                let id = device.publish_programs(
                    &runtime.gateway,
                    runtime.topology.get_ref().ipv4_broadcasts(),
                )?;
                runtime
                    .topology
                    .get_mut()
                    .expect_program(device.info.ifindex, id);
            }
            {
                let publisher = &runtime.gateway;
                let mut backend = backend.write().await;
                let plan = active_routing_plan.read().plan.clone();
                publisher.prepare_start(&plan)?;
                backend.install_gateway(Some(Arc::clone(publisher)))?;
                publisher.commit();
            }
            current_topology(
                &mut runtime.topology,
                &runtime.gateway,
                &mut runtime.topology_lost,
            )?;
            runtime.rebuild_polling_context();
            *runtime.pname_support.write() = source_support;
            if relay_candidate {
                *primary_relay = workers.prepare_relays(&runtime.polling_budget)?;
            }
            runtime
                .grant_workers(std::mem::take(&mut grants), remote_realms)
                .await?;
            // Mandatory startup reservations must fit before either output window grows.
            if workers.workers == 2 && !runtime.endpoints.is_closing() {
                for realm in runtime.realms.iter().filter(|r| !r.driver.is_local()) {
                    let (_, base_bulk_frames) =
                        device_sizing(runtime.devices[realm.device].info.mtu);
                    runtime
                        .endpoints
                        .realm(realm.driver.scope())
                        .expect("prepared driver retains its packet realm")
                        .widen_startup_output(base_bulk_frames);
                }
            }
            {
                let mut backend = backend.write().await;
                runtime.activate_capture(&shutdown, direct)?;
                backend.activate_gateway_start(
                    &runtime.gateway,
                    active_routing_plan.read().plan.fingerprint,
                    diagnostics_generation.read().generation,
                )?;
            }
            runtime.activate_auxiliary(aux_startup, &shutdown).await?;
            Ok(Some(epoll))
        }
        .await
    };
    drop(grants);
    // Startup may have failed before handoff. Return these unused driver rights to their
    // joined endpoint owners before closing capture and waiting for those owners.
    drop(realm_sets);
    let (epoll, mut failure) = match activate {
        Ok(poll) => (poll, startup_failure),
        Err(error) => (None, Some(error)),
    };
    if failure.is_some() {
        let joined = worker::Worker::stop_and_join(
            &workers,
            &mut runtime.secondaries,
            &mut runtime.devices,
            true,
        )
        .await;
        fold_capture_result(&mut failure, joined);
    }
    runtime.capture_plan.take();
    runtime.capture_plan_memory.take();
    if failure.is_none() {
        runtime.diagnostics.lifecycle(Lifecycle::Active);
        tracing::info!(interfaces = runtime.devices.len(), "XDP datapath ready");
        runtime.sample_queues();
        if let Err(error) =
            libsystemd::daemon::notify(false, &[libsystemd::daemon::NotifyState::Ready])
        {
            tracing::warn!(%error, "sd_notify readiness failed");
        }
    }
    let mut warned = false;
    let joined = if owner.is_joined() {
        Some(plane)
    } else if let Some(epoll) = &epoll {
        // Polling async channels from a synchronous loop must not inherit an exhaustible Tokio task budget.
        let outcome = tokio::task::unconstrained(async {
            run_active_epoll_loop(
                &mut runtime,
                &mut owner,
                &shutdown,
                epoll,
                notification.as_mut(),
            )
        })
        .await;
        match outcome {
            Ok(joined) => joined.map(|result| joined_plane(result, &mut failure)),
            Err(error) => {
                tracing::error!(%error, "XDP owner failed closed");
                fold_capture_result(&mut failure, Err(error));
                None
            }
        }
    } else {
        None
    };
    let close_started = Instant::now();
    if let Err(error) = runtime.close_capture(&backend).await {
        tracing::error!(%error, "XDP capture close failed; retaining runtime and supervisor until process exit");
        fail_local_applications(&mut runtime.realms, false);
        fold_capture_result(&mut failure, Err(error));
        fold_capture_result(&mut failure, owner.fail_control().await);
        runtime.diagnostics.lifecycle(Lifecycle::FailedRetained);
        std::mem::forget((runtime, owner, joined));
        return (None, Err(failure.unwrap()));
    }
    let plane = match joined {
        Some(plane) => plane,
        None => match join_endpoints(
            &mut owner,
            |cx| runtime.poll_service(cx, &shutdown, timer.as_mut(), notification.as_mut()),
            close_started,
            &mut warned,
        )
        .await
        {
            Ok(joined) => joined_plane(joined, &mut failure),
            Err(error) => {
                tracing::error!(%error, "XDP terminal I/O failed; retaining runtime and supervisor until process exit");
                fail_local_applications(&mut runtime.realms, false);
                fold_capture_result(&mut failure, Err(error));
                runtime.diagnostics.lifecycle(Lifecycle::FailedRetained);
                std::mem::forget((runtime, owner));
                return (None, Err(failure.unwrap()));
            }
        },
    };
    if let Some(tasks) = workers.auxiliary.get() {
        fold_capture_result(&mut failure, tasks.join().await);
    }
    // Joining endpoints does not return descriptor ownership; only real CQ completions do.
    if let Err(error) = drain_transmit(
        || runtime.complete_physical_tx(None),
        close_started,
        &mut warned,
    )
    .await
    {
        tracing::error!(%error, "XDP terminal drain failed; retaining owners and UMEM until process exit");
        fail_local_applications(&mut runtime.realms, false);
        fold_capture_result(&mut failure, Err(error));
        runtime.diagnostics.lifecycle(Lifecycle::FailedRetained);
        fold_capture_result(&mut failure, owner.fail_control().await);
        std::mem::forget((runtime, plane));
        return (None, Err(failure.unwrap()));
    }
    if let Err(error) = worker::Worker::stop_and_join(
        &workers,
        &mut runtime.secondaries,
        &mut runtime.devices,
        false,
    )
    .await
    {
        fail_local_applications(&mut runtime.realms, false);
        fold_capture_result(&mut failure, Err(error));
        runtime.diagnostics.lifecycle(Lifecycle::FailedRetained);
        std::mem::forget((runtime, plane));
        return (None, Err(failure.unwrap()));
    }
    while runtime.inbox.recv().await.is_some() {}
    runtime.sample_queues();
    let ports_ready = runtime.ports_ready_for_backend_teardown();
    if !ports_ready {
        fail_local_applications(&mut runtime.realms, false);
        fold_capture_result(
            &mut failure,
            Err(anyhow::anyhow!(
                "XDP ledger did not reach terminal ownership"
            )),
        );
        runtime.diagnostics.lifecycle(Lifecycle::FailedRetained);
        std::mem::forget((runtime, plane));
        return (None, Err(failure.unwrap()));
    }
    for device in &mut runtime.devices {
        for queue in device.queues.drain(..) {
            let mut port = queue.io.into_inner();
            debug_assert!(port.close().ready_for_backend_teardown());
            port.close_socket();
        }
        if let Err(error) = device.vlan_offload.restore() {
            failure.get_or_insert(error.into());
        }
    }
    runtime.diagnostics.lifecycle(Lifecycle::Closed);
    if let Err(error) = backend.write().await.cleanup().await {
        failure.get_or_insert(error);
    }
    tracing::info!("XDP admission closed; UMEM retained until process exit");
    runtime.finished = true;
    (plane, failure.map_or(Ok(()), Err))
}

/// A realm before validated endpoint start hands it the driver of this exact scope.
type RealmPlan = (usize, LogicalLink, ScopeId);

struct PreparedRuntime {
    devices: Vec<Device>,
    topology: CaptureIo<CaptureTopology>,
    capture_plan: CapturePlan,
    plan_memory: MemoryReservation,
    gateway: Arc<GatewayPublisher>,
    gateway_maps: Arc<honk_xsk::GatewayMaps>,
    zones: ZoneAdmission,
    local_addresses: Vec<LocalAddressKey>,
    local_memory: MemoryReservation,
    kernel_memory: Vec<MemoryReservation>,
    realm_scopes: std::collections::HashMap<u32, ScopeId>,
    auxiliary: Vec<tcx_aux::PreparedAux>,
    dns_bind: Option<crate::control::dns_listener::PreparedDnsBind>,
    standalone_dns_scope: ScopeId,
    source_support: crate::ebpf::PnameSupport,
    realms: Vec<RealmPlan>,
    workers: Arc<worker::Shared>,
    inboxes: Vec<tokio::sync::mpsc::Receiver<worker::Envelope>>,
    scope_pairs: Vec<(PacketRealm, Vec<crate::control::netstack::PacketOwner>)>,
    memory: MemoryReservation,
    staging: Vec<u8>,
    links: AddressObserver,
    polling_prefix: Result<ContextDigest, &'static str>,
    polling_budget: Arc<MemoryBudget>,
    diagnostics: Arc<Diagnostics>,
}
