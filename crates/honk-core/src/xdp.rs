//! One Linux capture owner for every selected RX queue and one routing domain.
//! Physical links are owned by FDs: exit detaches them and the kernel resumes forwarding; UMEM stays until exit.

mod coordinator;
use coordinator::capture_task_bytes;
pub(crate) use coordinator::run;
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
    admission_failure, device_sizing, gateway_time_namespace_issue, layout_admission_issues,
    member_admission_issues, queue_sizing, realm_worker_count,
};
use config::{direct_relay_eligible, prepare};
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
use polling::polling_segment_stop;
use polling::{AdaptivePoll, ContextDigest};
use worker::epoll::TurnBudget;

#[cfg(test)]
use crate::control::netstack::{CAPTURE_MEMORY, capture_realm, capture_scope};
use crate::control::{
    ControlPlane,
    netstack::{
        CAPTURE_WIDE_BULK_FRAMES, DirectRelayFence, MaterializedOutput, OutputLease, OutputOwner,
        PacketDriver, PacketRealm, PacketScope, PhysicalPacket, SCOPE_BULK_TIERS,
        capture_realm_for_workers,
    },
    packet_endpoint::{PacketEndpointOwner, PacketEndpoints, PacketReceive},
};
use crate::netlink::addresses::{AddressObserver, AddressState};
use crate::stats::xdp::{
    Diagnostics, Handoff, IngressEdges, Lifecycle, PortSample, ProtocolCounts, QueueObservation,
    TxEdges, WorkerEdges,
};
use anyhow::{Context as _, ensure};
use gateway::{GatewayPolicy, GatewayPublisher, GatewayReload, HoldCollector, ZoneAdmission};
use honk_config::{
    Config,
    datapath::{DatapathConfig, MAX_XDP_WORKERS, XskMode},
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
    os::fd::{AsFd, AsRawFd, OwnedFd},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime},
};
use tokio::io::unix::AsyncFd;
pub(crate) use topology::InterfaceRole;
use topology::{CapturePlan, CaptureTopology};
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
    io: Port<Retained>,
    observed: PortCounters,
    observed_rings: RingSnapshot,
}
struct ControlDevice {
    info: Arc<DeviceInfo>,
    capture: GeneralCapture,
    queue_maps: Arc<honk_xsk::ProgramQueueMaps>,
    programs: Option<(Programs, MemoryReservation)>,
    attachment: Option<OwnedXdpLink>,
    vlan_offload: VlanOffload,
    queues: Vec<Queue>,
    #[cfg(test)]
    features: Option<FeatureQuery>,
    role: InterfaceRole,
}

struct StartupDevices(Vec<ControlDevice>);

impl std::ops::Deref for StartupDevices {
    type Target = Vec<ControlDevice>;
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

    fn sample(&mut self, now: Instant, worker: usize, peers: impl FnOnce() -> usize) -> bool {
        if now.saturating_duration_since(self.checked) < Duration::from_secs(1) {
            return false;
        }
        self.checked = now;
        let diagnostics_changed = self.counters != self.previous;
        let active = self.counters.refused;
        let peers = peers();
        if active && !self.active {
            tracing::warn!(worker, counters = ?self.counters, peers, "XDP packet pressure entered");
        } else if !active && self.active {
            tracing::info!(
                worker,
                "XDP pressure refusals quiet in the latest sampling interval"
            );
        }
        if diagnostics_changed || active || self.active {
            tracing::debug!(worker, counters = ?self.counters, peers, "XDP aggregate packet pressure");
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

fn widen_local_group_across(groups: &mut [Vec<Realm>], realm_id: u32, target: usize) -> bool {
    let mut owners = groups.iter_mut().filter_map(|group| {
        group
            .iter_mut()
            .find(|r| r.realm_id == realm_id && r.driver.is_local())
            .map(|r| &mut r.driver)
    });
    const _: () = assert!(MAX_XDP_WORKERS == 4);
    match (owners.next(), owners.next(), owners.next(), owners.next()) {
        (Some(a), Some(b), Some(c), Some(d)) => {
            PacketDriver::widen_local_group(&mut [a, b, c, d], target)
        }
        (Some(a), Some(b), Some(c), None) => {
            PacketDriver::widen_local_group(&mut [a, b, c], target)
        }
        (Some(a), Some(b), None, None) => PacketDriver::widen_local_group(&mut [a, b], target),
        (Some(a), None, None, None) => PacketDriver::widen_local_group(&mut [a], target),
        _ => false,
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

fn retains_gateway_key(
    endpoints: &PacketEndpoints,
    scope: ScopeId,
    key: &honk_ebpf_common::xdp_gateway::GatewayKey,
) -> bool {
    let socket = |address: [u8; 16], port| {
        (
            IpAddr::V6(address.into()).to_canonical(),
            u16::from_be(port),
        )
            .into()
    };
    endpoints.retains_gateway_flow(
        scope,
        socket(key.src, key.sport),
        socket(key.dst, key.dport),
        key.proto,
    )
}

struct PhysicalRealmMeta {
    realm_id: u32,
    scope: ScopeId,
    device: usize,
    members: usize,
    target: usize,
    bulk_frames: usize,
    local: bool,
    widened: bool,
}

type Backend = tokio::sync::RwLock<Box<dyn crate::ebpf::PolicyBackend>>;
type CoordinatorOutput = (Option<ControlPlane>, anyhow::Result<()>);
type MaintenanceOutput = (GatewayMaintenance, Result<bool, MaintenanceError>);

struct GatewayMaintenance {
    pending_address_dirty: bool,
    topology: CaptureTopology,
    gateway: Arc<GatewayPublisher>,
    gateway_maps: Arc<honk_xsk::GatewayMaps>,
    workers: Arc<worker::Shared>,
    zones: ZoneAdmission,
    links: AddressObserver,
    local_addresses: Vec<LocalAddressKey>,
    local_memory: MemoryReservation,
    realm_scopes: std::collections::HashMap<u32, ScopeId>,
    hold_collector: HoldCollector,
    endpoints: PacketEndpoints,
    polling_budget: Arc<MemoryBudget>,
    diagnostics: Arc<Diagnostics>,
    device_checks: Vec<(Arc<DeviceInfo>, Arc<honk_xsk::ProgramQueueMaps>, Instant)>,
    link_check_at: Instant,
    gateway_maintenance_checked: Instant,
}

enum MaintenanceError {
    TopologyLost(anyhow::Error),
    AddressRefresh(anyhow::Error),
    Fatal(anyhow::Error),
}

struct Coordinator {
    devices: Vec<ControlDevice>,
    topology_watch: Option<AsyncFd<OwnedFd>>,
    topology_dirty: bool,
    topology_lost: bool,
    maintenance: Option<GatewayMaintenance>,
    maintenance_inflight: Option<tokio::task::JoinHandle<MaintenanceOutput>>,
    capture_plan: Option<CapturePlan>,
    capture_plan_memory: Option<MemoryReservation>,
    _kernel_memory: Vec<MemoryReservation>,
    gateway: Arc<GatewayPublisher>,
    admission: Arc<AtomicBool>,
    pname_support: crate::ebpf::PnameSupportCell,
    source_support: crate::ebpf::PnameSupport,
    realm_sets: Vec<Vec<Realm>>,
    grants: Vec<tokio::sync::oneshot::Sender<worker::StartupGrant>>,
    aux_startup: Vec<aux_tasks::AuxStartup>,
    physical_realms: Vec<PhysicalRealmMeta>,
    workers: Arc<worker::Shared>,
    worker_threads: Vec<worker::Worker>,
    rollback_queues: Vec<Vec<worker::WorkerDevice>>,
    endpoints: PacketEndpoints,
    shutdown: Arc<crate::control::ShutdownIntent>,
    publication: Arc<polling::PollingPublication>,
    last_revision: u64,
    closing: Option<(Instant, bool)>,
    finished: bool,
    diagnostics: Arc<Diagnostics>,
    _memory: Option<MemoryReservation>,
    #[cfg(test)]
    gateway_maps: Arc<honk_xsk::GatewayMaps>,
    #[cfg(all(test, feature = "packet-ebpf"))]
    polling_budget: Arc<MemoryBudget>,
}

impl ControlDevice {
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
        let queues = self
            .info
            .queues
            .last()
            .copied()
            .context("XDP queues vanished")?
            .checked_add(1)
            .context("XDP queue overflow")?;
        let programs = self.unpublished_programs()?;
        let id = programs.data_prog_id();
        self.attachment
            .as_ref()
            .context("XDP link already detached")?
            .replace(programs.discover_fd(), programs.data_fd())?;
        publisher.register(
            self.info.ifindex,
            self.role,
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
        live: impl Iterator<Item = usize>,
        rollback: impl IntoIterator<Item = (&'a str, u32, (u64, u64))>,
    ) -> anyhow::Error {
        use std::fmt::Write as _;
        let now = tokio::time::Instant::now().into_std();
        let mut message = format!(
            "physical XDP transmit/worker quiescence timed out before detach: withdraw_ms={} drain_ms={} unquiesced_workers={:?} rollback_queues=[",
            (self.drain_started - self.withdraw_started).as_millis(),
            (now - self.drain_started).as_millis(),
            workers.unquiesced_workers(live)
        );
        for (i, (device, queue, (submitted, completed))) in rollback.into_iter().enumerate() {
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
async fn warn_delayed<T>(work: impl Future<Output = T>, started: Instant, warned: &mut bool) -> T {
    tokio::pin!(work);
    if !*warned {
        tokio::select! {
            result = &mut work => return result,
            () = tokio::time::sleep_until((started + Duration::from_secs(10)).into()) => {
                tracing::warn!("XDP terminal completion is delayed; retaining owners and UMEM until actual return");
                *warned = true;
            }
        }
    }
    work.await
}

pub(crate) async fn join_endpoints(
    owner: &mut PacketEndpointOwner,
    mut failure: impl FnMut(&mut Context<'_>) -> Poll<anyhow::Error>,
    started: Instant,
    warned: &mut bool,
) -> anyhow::Result<EndpointJoin> {
    warn_delayed(
        async {
            tokio::select! {
                biased;
                error = poll_fn(&mut failure) => { owner.fail_control().await?; Err(error) },
                result = poll_fn(|cx| owner.poll_join_plane(cx)) => Ok(result),
            }
        },
        started,
        warned,
    )
    .await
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

/// A realm before validated endpoint start hands it the driver of this exact scope.
type RealmPlan = (u32, usize, LogicalLink, ScopeId);

struct PreparedRuntime {
    devices: StartupDevices,
    topology: CaptureTopology,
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
    source_support: crate::ebpf::PnameSupport,
    realms: Vec<RealmPlan>,
    workers: Arc<worker::Shared>,
    inboxes: Vec<tokio::sync::mpsc::Receiver<worker::Envelope>>,
    scope_pairs: Vec<(PacketRealm, Vec<crate::control::netstack::PacketOwner>)>,
    memory: MemoryReservation,
    links: AddressObserver,
    tokio_workers: usize,
    polling_budget: Arc<MemoryBudget>,
    diagnostics: Arc<Diagnostics>,
}
