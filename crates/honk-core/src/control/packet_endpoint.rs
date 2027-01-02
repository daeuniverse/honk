//! Explicit L3 Endpoint integration, not packet capture or native continuation authority.
//!
//! The caller runs and joins `PacketEndpointOwner::run`, and retains each scope's
//! output lease through actual backend I/O. No kernel listener or hook is started.

use super::connection::{ConnectionGuard, ControlPlaneHandle};
use super::dns_listener::{BoundDnsListener, PreparedDnsBind};
use super::netstack::{
    AuxiliaryWork, FlowIo, HostIngress, PacketDriver, PacketOwner, PacketRealm, PacketRealmPlan,
    PacketScope, SourceWork, TcpClaim,
};
use super::task_registry::TaskRegistry;
use super::udp_endpoint::{
    DatagramPayload, EndpointReservation, FundedDatagram, RawDnsRoute, ReplyIdle, ReplySocketFd,
    UdpEndpointPool, UdpInitLease, UdpReplySocketFactory,
};
use super::{ControlPlane, TcpAdmissionGuard};
#[cfg(all(feature = "embedded", packet_datapath))]
pub use crate::tun::admission::validate_embedded_tun_config;
use futures::FutureExt;
use honk_datapath::ScopeId;
use honk_ebpf_common::host::HostSourceFacts;
use honk_netstack::{Rx, RxMeta, SourceContext, ValidatedSource};
use honk_quota::{MemoryBudget, MemoryReservation};
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::sync::atomic::AtomicBool;
use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};
use std::time::Instant;
use tokio::sync::{Notify, OwnedSemaphorePermit, mpsc};

const INGRESS_CAPACITY: usize = 64;
const MAX_SCOPES: usize = 64;
const MAX_OWNERS: usize = 128;
const STARTING: u8 = 0;
const READY: u8 = 1;
const CLOSING: u8 = 2;

fn clear_saturation(saturated: &AtomicBool) {
    if saturated.load(Ordering::Relaxed) {
        saturated.store(false, Ordering::Release);
    }
}

fn enqueue_bound_datagram<'a>(
    bound: super::udp_endpoint::BoundPacket<'_>,
    payload: DatagramPayload<'a>,
    raw_route: Option<RawDnsRoute<&str>>,
    initializing_epoch: Option<u64>,
    now: u32,
    stats: &crate::stats::StatsManager,
    auxiliary: Option<&AuxiliaryWork>,
) -> Result<(EndpointReservation, bool), DatagramPayload<'a>> {
    let result = bound.enqueue(
        payload,
        raw_route,
        now,
        stats,
        initializing_epoch,
        auxiliary,
    );
    match &result {
        Ok((EndpointReservation::Enqueued | EndpointReservation::QueueFull, _)) => {
            stats.record_udp_endpoint_hit()
        }
        Err(_) => stats.record_udp_endpoint_miss(),
        Ok(_) => (),
    }
    result
}

pub(crate) fn report_tcp_completion(result: Result<(), tokio::task::JoinError>) {
    if let Err(error) = result
        && !error.is_cancelled()
    {
        tracing::error!(parent: &tracing::error_span!("packet_tcp", %error),
            reason = "tcp_task_panic", message = "Packet endpoint worker failed");
    }
}

#[cfg(packet_datapath)]
pub(super) type DirectCompletion = futures::future::BoxFuture<'static, ()>;

#[cfg(packet_datapath)]
async fn run_direct_completions(mut receiver: mpsc::UnboundedReceiver<DirectCompletion>) {
    use futures::{StreamExt, stream::FuturesUnordered};

    let mut active = FuturesUnordered::new();
    loop {
        tokio::select! {
            job = receiver.recv() => match job {
                Some(job) => active.push(std::panic::AssertUnwindSafe(job).catch_unwind()),
                None => break,
            },
            Some(result) = active.next() => {
                if result.is_err() {
                    tracing::error!(reason = "direct_completion_panic", message = "Packet endpoint worker failed");
                }
            }
        }
    }
    while let Some(result) = active.next().await {
        if result.is_err() {
            tracing::error!(
                reason = "direct_completion_panic",
                message = "Packet endpoint worker failed"
            );
        }
    }
}

pub(super) async fn run_until_auxiliary_pause<F: Future>(
    auxiliary: Option<&AuxiliaryWork>,
    operation: F,
) -> Option<F::Output> {
    match auxiliary {
        Some(binding) => tokio::select! {
            biased;
            _ = binding.cancelled() => None,
            result = operation => binding.is_active().then_some(result),
        },
        None => Some(operation.await),
    }
}

#[derive(Debug)]
struct Replies(Arc<[PacketRealm]>);

impl UdpReplySocketFactory for Replies {
    fn create(
        &self,
        scope: ScopeId,
        source: SocketAddr,
        packet_source: Option<&SourceWork>,
    ) -> io::Result<ReplySocketFd> {
        let owned = self
            .0
            .iter()
            .find(|item| item.scope() == scope)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "packet reply scope is not owned")
            })?;
        match packet_source {
            Some(source_work) => {
                let exact = source_work.owner();
                if !owned.owners().iter().any(|item| item.same_owner(exact)) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "reply source belongs to another packet owner",
                    ));
                }
                if source_work
                    .plain_client()
                    .is_some_and(|client| owned.worker_for_udp(client) != exact.worker())
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "UDP source does not own its fixed realm worker",
                    ));
                }
                exact
                    .datagram_sender_for(source, source_work.clone())
                    .map(ReplySocketFd::Packet)
            }
            None if !owned.owners()[0].is_host() => {
                Ok(ReplySocketFd::Packet(owned.datagram_sender(source)))
            }
            None => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Host reply requires source facts",
            )),
        }
    }

    fn uses_fd(&self) -> bool {
        false
    }
}

struct Datagram {
    scope: ScopeId,
    source: SocketAddr,
    destination: SocketAddr,
    dscp: u8,
    bytes: FundedDatagram,
    routing: Option<EndpointAdmission>,
    source_work: SourceWork,
    #[cfg(target_os = "linux")]
    query: Option<super::netstack::GatewayDnsQuery>,
    auxiliary: Option<AuxiliaryWork>,
}

struct QueuedInitializer {
    lease: UdpInitLease,
    auxiliary: Option<AuxiliaryWork>,
}

#[derive(Debug, thiserror::Error)]
#[error("packet endpoint admission is closed")]
struct DatagramAdmissionClosed;

enum PacketSource<'a> {
    Captured {
        context: SourceContext,
        facts: &'a HostSourceFacts,
    },
    Completed(&'a mut Option<SourceWork>),
}

impl<'a> PacketSource<'a> {
    fn completed(work: &'a mut Option<SourceWork>) -> Option<Self> {
        work.is_some().then_some(Self::Completed(work))
    }

    fn lineage(&self) -> Option<NonZeroU64> {
        match self {
            Self::Captured { context, .. } => Some(context.lineage),
            Self::Completed(work) => work
                .as_ref()?
                .optional_context()
                .map(|context| context.lineage),
        }
    }

    fn hold(self, scope: &PacketScope) -> io::Result<SourceWork> {
        match self {
            Self::Captured { facts, .. } => scope.hold_host_source(facts),
            Self::Completed(work) => Ok(work.take().expect("completed source")),
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum Work {
    Tcp(FlowIo, OwnedSemaphorePermit, Option<AuxiliaryWork>),
    Udp(Datagram),
}

struct Shared {
    scopes: Arc<[PacketScope]>,
    realms: Arc<[PacketRealm]>,
    budget: Arc<MemoryBudget>,
    udp_pool: Arc<UdpEndpointPool>,
    #[cfg(target_os = "linux")]
    sniffer_pool: Arc<super::packet_sniffer::PacketSnifferPool>,
    tcp_slots: Arc<tokio::sync::Semaphore>,
    udp_slots: Arc<tokio::sync::Semaphore>,
    stats: Arc<crate::stats::StatsManager>,
    bare: bool,
    admission: AtomicU8,
    shutdown: Arc<super::ShutdownIntent>,
    reversible: bool,
    #[cfg(all(feature = "embedded", packet_datapath))]
    virtual_dns_ips: Arc<[std::net::IpAddr]>,
    capture_ready: AtomicBool,
    changed: Notify,
    closed: Arc<crate::connection_tracker::CloseSignal>,
    commands_closed: Arc<crate::connection_tracker::CloseSignal>,
    fatal_control: AtomicBool,
    supervisor_memory: std::sync::OnceLock<MemoryReservation>,
    _memory: MemoryReservation,
}

impl Shared {
    fn is_virtual_dns_ip(&self, ip: std::net::IpAddr) -> bool {
        #[cfg(all(feature = "embedded", packet_datapath))]
        {
            super::connection::is_virtual_dns_ip(&self.virtual_dns_ips, ip)
        }
        #[cfg(not(all(feature = "embedded", packet_datapath)))]
        {
            let _ = ip;
            false
        }
    }

    fn reversible(&self) -> bool {
        self.reversible
    }
    fn is_closing(&self) -> bool {
        self.admission.load(Ordering::Acquire) == CLOSING
    }

    fn admission_open(&self) -> bool {
        self.admission.load(Ordering::Acquire) == READY && !self.shutdown.requested()
    }

    fn close(&self) {
        self.admission.store(CLOSING, Ordering::Release);
        self.udp_pool.close_packet_admission();
        self.shutdown.request();
        for scope in self.scopes.iter() {
            scope.shutdown(true);
        }
        self.changed.notify_one();
    }
}

/// An owning canonical route/config/runtime/mode decision, captured before ingress.
pub(in crate::control) struct EndpointAdmission {
    snapshot: Box<super::connection::routing::PacketRoutingSnapshot>,
}

impl std::fmt::Debug for EndpointAdmission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EndpointAdmission").finish_non_exhaustive()
    }
}

impl EndpointAdmission {
    pub(in crate::control) fn source_context(&self) -> Option<SourceContext> {
        self.snapshot.source
    }

    pub(in crate::control) fn new(
        mut snapshot: super::connection::routing::PacketRoutingSnapshot,
        budget: &Arc<MemoryBudget>,
    ) -> io::Result<Self> {
        let bytes = size_of::<super::connection::routing::PacketRoutingSnapshot>()
            + 2 * size_of::<usize>()
            + snapshot.mode.name.capacity()
            + snapshot.mode_state.as_ref().map_or(0, |state| {
                state.mode.capacity() + state.global_selection().len()
            });
        let bytes = bytes + snapshot.mode.group_id.as_ref().map_or(0, String::capacity);
        snapshot
            .decision
            .fund_packet(Some(budget), &mut snapshot.memory, bytes)?;
        Ok(Self {
            snapshot: Box::new(snapshot),
        })
    }

    pub(in crate::control) fn into_snapshot(
        self,
    ) -> Box<super::connection::routing::PacketRoutingSnapshot> {
        self.snapshot
    }
}

/// Source validity, ownership transfer and polling qualification are independent facts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacketReceive {
    pub source: Option<ValidatedSource>,
    pub source_context: Option<SourceContext>,
    pub qualified_rx: bool,
    pub taken_over: bool,
}

/// A bounded ingress handle. Copies share admission, scopes and one core UDP pool.
#[derive(Clone)]
pub struct PacketEndpoints {
    shared: Arc<Shared>,
    sender: mpsc::Sender<Work>,
    initializers: mpsc::Sender<QueuedInitializer>,
}

/// Join handle for the supervisor. Dropping it requests cleanup, never aborts cleanup.
pub struct PacketEndpointOwner {
    shared: Arc<Shared>,
    task: Option<tokio::task::JoinHandle<(ControlPlane, anyhow::Result<()>)>>,
    ready: Option<tokio::sync::oneshot::Receiver<()>>,
}

struct EndpointRuntime {
    shared: Arc<Shared>,
    plane: ControlPlane,
    receiver: mpsc::Receiver<Work>,
    initializers: mpsc::Receiver<QueuedInitializer>,
    owners: Vec<PacketOwner>,
    // Driven scopes park their original owners until the device returns or abandons them.
    driven: bool,
    prepared_dns_addresses: Option<PreparedDnsBind>,
    standalone_dns_scope: ScopeId,
    scope_tasks: TaskRegistry,
    tcp_tasks: TaskRegistry,
    #[cfg(packet_datapath)]
    // Each job retains its future and bookkeeping charge even after returning a TCP permit.
    direct_completions: mpsc::UnboundedSender<DirectCompletion>,
    startup: Option<tokio::sync::oneshot::Sender<()>>,
}

type OwnerPanics = [Option<Box<dyn std::any::Any + Send>>; MAX_OWNERS];

async fn join_unadmitted(
    owners: impl Iterator<Item = PacketOwner>,
    driven: Option<(&Arc<Shared>, &mpsc::UnboundedSender<anyhow::Error>)>,
    panics: &mut OwnerPanics,
    failure: &mut Option<anyhow::Error>,
) {
    for (index, owner) in owners.enumerate() {
        let cleanup = async {
            if let Some((shared, fatal)) = driven {
                run_driven_scope(owner, Arc::clone(shared), fatal.clone()).await;
            } else {
                owner.run().await;
            }
        };
        if let Err(panic) = std::panic::AssertUnwindSafe(cleanup).catch_unwind().await {
            panics[index] = Some(panic);
            failure
                .get_or_insert_with(|| anyhow::anyhow!("unadmitted packet scope cleanup panicked"));
        }
    }
}

async fn run_driven_scope(
    owner: PacketOwner,
    shared: Arc<Shared>,
    failed: mpsc::UnboundedSender<anyhow::Error>,
) {
    if !owner.reclaim().await {
        let _ = failed.send(anyhow::anyhow!(
            "packet scope driver abandoned its scope before finish"
        ));
        shared.close();
    }
    drop((failed, shared));
    owner.run().await;
}

#[cfg(all(test, feature = "embedded", packet_datapath))]
pub(crate) static PANIC_SUPERVISOR_TEARDOWN: AtomicBool = AtomicBool::new(false);

#[cfg(all(feature = "embedded", packet_datapath))]
type BareUdpConfig<'a> = (
    ReplyIdle,
    Arc<[std::net::IpAddr]>,
    &'a mut Option<honk_outbound::util::ProtectLease>,
);
#[cfg(not(all(feature = "embedded", packet_datapath)))]
type BareUdpConfig<'a> = (ReplyIdle, std::marker::PhantomData<&'a ()>);

impl PacketEndpoints {
    /// Claim-retirement ownership, including source-wide controller DNS work.
    /// Use `retained_transport` when deciding whether a packet already owns execution.
    pub fn retains(
        &self,
        scope: ScopeId,
        source: SocketAddr,
        destination: SocketAddr,
        protocol: u8,
    ) -> bool {
        self.retained_transport(scope, source, destination, protocol)
            || (protocol == 17
                && destination.port() == 53
                && self
                    .shared
                    .scopes
                    .iter()
                    .any(|owned| owned.scope() == scope && owned.retains_source(source.ip())))
    }

    /// Exact tuple/protocol ownership; unrelated source work never bypasses admission.
    pub(crate) fn retained_transport(
        &self,
        scope: ScopeId,
        source: SocketAddr,
        destination: SocketAddr,
        protocol: u8,
    ) -> bool {
        self.retains_with_lineage(scope, source, destination, protocol, None)
    }

    pub(crate) fn retains_with_lineage(
        &self,
        scope: ScopeId,
        source: SocketAddr,
        destination: SocketAddr,
        protocol: u8,
        packet_lineage: Option<NonZeroU64>,
    ) -> bool {
        let Some(realm) = self.realm(scope) else {
            return false;
        };
        match protocol {
            6 if realm.tracks_tcp() => {
                packet_lineage.is_none()
                    && realm
                        .tcp_directory_owner(source, destination, true)
                        .is_some()
            }
            6 => realm.owners().iter().any(|owned| match packet_lineage {
                None => owned.retains_tcp(source, destination),
                Some(_) => owned.retains_tcp_with_lineage(source, destination, packet_lineage),
            }),
            17 => self
                .shared
                .udp_pool
                .contains(scope, source, destination, packet_lineage),
            _ => false,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn retains_gateway_flow(
        &self,
        scope: ScopeId,
        client: SocketAddr,
        destination: SocketAddr,
        protocol: u8,
    ) -> bool {
        let Some(realm) = self.realm(scope) else {
            return true;
        };
        if protocol == honk_netstack::wire::PROTO_UDP
            && destination.port() == 53
            && realm
                .owners()
                .iter()
                .any(|owner| owner.retains_gateway_dns(client, destination))
        {
            return true;
        }
        // A live application may hand its last obligation to Stack or an exported frame.
        (protocol == honk_netstack::wire::PROTO_UDP
            && self
                .shared
                .udp_pool
                .retains_udp_flow(scope, client, destination))
            || realm
                .owners()
                .iter()
                .any(|owner| owner.retains_gateway_work(client, destination, protocol))
    }

    /// Includes protocol, initializer/retirement, queued work and actual output owners.
    /// Call outside the receive callback, which already holds the scope mutex.
    #[cfg(test)]
    pub(crate) fn retains_source(&self, scope: ScopeId, address: std::net::IpAddr) -> bool {
        self.realm(scope).is_some_and(|realm| {
            realm.tcp_directory_retains_source(address)
                || realm
                    .owners()
                    .iter()
                    .any(|owner| owner.retains_source(address))
        }) || self.shared.udp_pool.retains_source(scope, address)
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn prepare_dns_bind(
        config: &honk_config::Config,
    ) -> io::Result<Option<PreparedDnsBind>> {
        config
            .dns
            .bind_endpoint()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?
            .map(PreparedDnsBind::new)
            .transpose()
    }

    /// Consume an unstarted control plane; no second host ingress is started beside it.
    /// `udp_capacity` is shared by every supplied scope, not multiplied per scope.
    pub async fn new(
        plane: ControlPlane,
        scopes: Vec<(PacketScope, PacketOwner)>,
        udp_capacity: usize,
    ) -> anyhow::Result<(Self, PacketEndpointOwner)> {
        let (endpoints, mut owner, _) = Self::start(
            &mut Some(plane),
            scopes,
            (udp_capacity, None),
            false,
            None,
            ScopeId::HOST,
        )
        .await?;
        std::future::poll_fn(|cx| owner.poll_ready(cx)).await?;
        Ok((endpoints, owner))
    }

    #[cfg(test)]
    /// `new` for a capture owner that drives these scopes itself: the same validation,
    /// with one exclusive driver per scope in `scopes` order before readiness. Service
    /// them while polling `PacketEndpointOwner::poll_ready`; failed-start cleanup needs it.
    pub(crate) async fn start_driven<P: Into<PacketRealmPlan>>(
        plane: ControlPlane,
        scopes: Vec<P>,
        udp_capacity: usize,
        prepared_dns_addresses: Option<PreparedDnsBind>,
        standalone_dns_scope: ScopeId,
    ) -> anyhow::Result<(Self, PacketEndpointOwner, Vec<PacketDriver>)> {
        Self::start_driven_reclaim(
            plane,
            scopes,
            udp_capacity,
            prepared_dns_addresses,
            standalone_dns_scope,
        )
        .await
        .1
    }

    #[cfg(any(test, target_os = "linux"))]
    pub(crate) async fn start_driven_reclaim<P: Into<PacketRealmPlan>>(
        plane: ControlPlane,
        scopes: Vec<P>,
        udp_capacity: usize,
        prepared_dns_addresses: Option<PreparedDnsBind>,
        standalone_dns_scope: ScopeId,
    ) -> (
        Option<ControlPlane>,
        anyhow::Result<(Self, PacketEndpointOwner, Vec<PacketDriver>)>,
    ) {
        let mut plane = Some(plane);
        let started = Self::start(
            &mut plane,
            scopes,
            (udp_capacity, None),
            true,
            prepared_dns_addresses,
            standalone_dns_scope,
        )
        .await;
        (plane, started)
    }

    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(crate) async fn start_bare(
        plane: &mut Option<ControlPlane>,
        protect: &mut Option<honk_outbound::util::ProtectLease>,
        scope: (PacketScope, PacketOwner),
        (capacity, idle): (usize, ReplyIdle),
        virtual_dns_ips: Arc<[std::net::IpAddr]>,
    ) -> anyhow::Result<(Self, PacketEndpointOwner, Vec<PacketDriver>)> {
        let id = scope.0.scope();
        Self::start(
            plane,
            vec![scope],
            (capacity, Some((idle, virtual_dns_ips, protect))),
            true,
            None,
            id,
        )
        .await
    }

    async fn start<P: Into<PacketRealmPlan>>(
        plane: &mut Option<ControlPlane>,
        plans: Vec<P>,
        udp: (usize, Option<BareUdpConfig<'_>>),
        driven: bool,
        prepared_dns_addresses: Option<PreparedDnsBind>,
        standalone_dns_scope: ScopeId,
    ) -> anyhow::Result<(Self, PacketEndpointOwner, Vec<PacketDriver>)> {
        let mut scopes = Vec::new();
        let mut realms = Vec::new();
        let mut invalid_plan = None;
        for plan in plans {
            let plan = plan.into();
            match plan.realm {
                Ok(realm) => {
                    if plan.owners.len() != realm.owners().len()
                        || plan
                            .owners
                            .iter()
                            .zip(realm.owners())
                            .any(|(owner, scope)| !owner.owns(scope))
                    {
                        invalid_plan = Some(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "packet realm owner mismatch",
                        ));
                    }
                    for owner in plan.owners {
                        scopes.push((owner.packet_scope().clone(), owner));
                    }
                    realms.push(realm);
                }
                Err(error) => {
                    invalid_plan = Some(error);
                    for owner in plan.owners {
                        scopes.push((owner.packet_scope().clone(), owner));
                    }
                }
            }
        }
        if let Some(error) = invalid_plan {
            for (scope, _) in &scopes {
                scope.shutdown(true);
            }
            for (_, owner) in scopes {
                owner.shutdown().await;
            }
            return Err(error.into());
        }
        let result = Self::prepare_start(
            plane,
            &mut scopes,
            realms,
            udp,
            driven,
            prepared_dns_addresses,
            standalone_dns_scope,
        );
        if result.is_err() {
            for (scope, _) in &scopes {
                scope.shutdown(true);
            }
            for (_, owner) in scopes {
                owner.shutdown().await;
            }
        }
        result
    }

    fn prepare_start(
        owner_plane: &mut Option<ControlPlane>,
        pending_scopes: &mut Vec<(PacketScope, PacketOwner)>,
        realms: Vec<PacketRealm>,
        (udp_capacity, bare): (usize, Option<BareUdpConfig<'_>>),
        driven: bool,
        prepared_dns_addresses: Option<PreparedDnsBind>,
        standalone_dns_scope: ScopeId,
    ) -> anyhow::Result<(Self, PacketEndpointOwner, Vec<PacketDriver>)> {
        #[cfg(all(feature = "embedded", packet_datapath))]
        let (bare_idle, virtual_dns_ips, bare_protect) = match bare {
            Some((idle, ips, protect)) => (Some(idle), ips, Some(protect)),
            None => (None, Arc::from([]), None),
        };
        #[cfg(not(all(feature = "embedded", packet_datapath)))]
        let bare_idle = bare.map(|(idle, _)| idle);
        let plane = owner_plane.as_ref().expect("packet control plane");
        let scopes = &*pending_scopes;
        anyhow::ensure!(
            plane.command_rx.is_some() && plane.health_task.is_none(),
            "packet endpoints require an unstarted control plane"
        );
        anyhow::ensure!(
            !realms.is_empty() && realms.len() <= MAX_SCOPES && scopes.len() <= MAX_OWNERS,
            "invalid packet realm/owner count"
        );
        anyhow::ensure!(
            udp_capacity != 0 && udp_capacity <= plane.resource_budget.udp_endpoints,
            "requested {udp_capacity} UDP endpoints; FD/resource budget permits 1..={}",
            plane.resource_budget.udp_endpoints
        );
        let budget = scopes[0].0.budget();
        for (index, realm) in realms.iter().enumerate() {
            anyhow::ensure!(
                !realms[..index]
                    .iter()
                    .any(|earlier| earlier.scope() == realm.scope()),
                "duplicate packet realm"
            );
            anyhow::ensure!(
                realm
                    .owners()
                    .iter()
                    .enumerate()
                    .all(|(worker, owner)| owner.scope() == realm.scope()
                        && owner.worker() == worker),
                "invalid packet realm owner partition"
            );
        }
        for (index, (scope, owner)) in scopes.iter().enumerate() {
            anyhow::ensure!(
                scope.scope() != ScopeId::HOST && owner.owns(scope),
                "packet scope owner mismatch"
            );
            anyhow::ensure!(
                Arc::ptr_eq(&budget, &scope.budget()),
                "packet scopes must share one memory ceiling"
            );
            anyhow::ensure!(
                !scopes[..index]
                    .iter()
                    .any(|(earlier, _)| earlier.same_owner(scope)),
                "duplicate packet owner"
            );
        }
        let mut tcp_capacity = 0usize;
        for (scope, _) in scopes {
            tcp_capacity = tcp_capacity
                .checked_add(scope.prepare_endpoint(bare_idle.map(|_| Arc::clone(&plane.stats)))?)
                .ok_or_else(|| anyhow::anyhow!("packet flow capacity overflow"))?;
        }
        tracing::debug!(
            used = budget.used(),
            limit = budget.limit(),
            scopes = scopes.len(),
            tcp_capacity,
            udp_capacity,
            "packet endpoints start: budget before registries"
        );
        let scope_tasks = TaskRegistry::accounted(scopes.len(), &budget).map_err(|error| {
            anyhow::anyhow!(
                "packet scope task registry ({} scopes): {error}",
                scopes.len()
            )
        })?;
        #[cfg(all(feature = "embedded", packet_datapath))]
        if bare_idle.is_some() {
            tcp_capacity = tcp_capacity.min(scopes[0].0.live_tcp_limit());
        }
        let tcp_task_slots = tcp_capacity.min(plane.resource_budget.elastic_tcp_flows(0, 0));
        let tcp_tasks = TaskRegistry::accounted(tcp_task_slots, &budget).map_err(|error| {
            anyhow::anyhow!(
                "packet TCP task registry ({tcp_task_slots} slots, budget {}/{}): {error}",
                budget.used(),
                budget.limit()
            )
        })?;
        let bytes = (INGRESS_CAPACITY + 32)
            .checked_mul(4 * (size_of::<Work>() + size_of::<QueuedInitializer>()))
            .and_then(|n| {
                n.checked_add(
                    MAX_OWNERS
                        * (size_of::<PacketScope>()
                            + size_of::<PacketOwner>()
                            + size_of::<PacketDriver>()),
                )
            })
            .and_then(|n| n.checked_add(size_of::<Shared>() + maintenance::COMMAND_MEMORY))
            .ok_or_else(|| anyhow::anyhow!("packet ingress capacity overflows"))?;
        #[cfg(packet_datapath)]
        let bytes = bytes + INGRESS_CAPACITY * size_of::<DirectCompletion>();
        let memory = budget
            .reserve(bytes)
            .ok_or_else(|| anyhow::anyhow!("packet ingress memory capacity"))?;
        let scopes: Arc<[PacketScope]> = scopes.iter().map(|(scope, _)| scope.clone()).collect();
        let realms: Arc<[PacketRealm]> = realms.into();
        // Bare TUN requests an exact size. PoolMemory debits its full price or fails.
        let udp_capacity = if bare_idle.is_some() {
            udp_capacity
        } else {
            udp_capacity
                .min(plane.packet_udp_capacity(budget.limit(), budget.limit() - budget.used()))
        };
        let udp_pool = UdpEndpointPool::with_packet_reply_factory(
            (udp_capacity, bare_idle),
            Arc::new(Replies(Arc::clone(&realms))),
            Arc::clone(&budget),
        )
        .map_err(|error| {
            anyhow::anyhow!(
                "packet UDP endpoint pool ({udp_capacity} endpoints, budget {}/{}): {error}",
                budget.used(),
                budget.limit()
            )
        })?;
        let udp_pool = Arc::new(udp_pool);
        let reversible = plane.reversible_capture();
        let shared = Arc::new(Shared {
            scopes,
            realms,
            budget,
            udp_pool: Arc::clone(&udp_pool),
            #[cfg(target_os = "linux")]
            sniffer_pool: Arc::clone(&plane.sniffer_pool),
            tcp_slots: Arc::clone(&plane.concurrency_limit),
            udp_slots: Arc::clone(&plane.udp_concurrency_limit),
            stats: Arc::clone(&plane.stats),
            bare: bare_idle.is_some(),
            admission: AtomicU8::new(STARTING),
            shutdown: if reversible {
                Arc::default()
            } else {
                plane.shutdown_intent()
            },
            reversible,
            #[cfg(all(feature = "embedded", packet_datapath))]
            virtual_dns_ips,
            capture_ready: AtomicBool::new(false),
            changed: Notify::new(),
            closed: crate::connection_tracker::CloseSignal::new(),
            commands_closed: crate::connection_tracker::CloseSignal::new(),
            fatal_control: AtomicBool::new(false),
            supervisor_memory: std::sync::OnceLock::new(),
            _memory: memory,
        });
        let (sender, receiver) = mpsc::channel(INGRESS_CAPACITY);
        let (initializers, initializer_rx) = mpsc::channel(INGRESS_CAPACITY);
        #[cfg(packet_datapath)]
        let (direct_completions, direct_rx) = mpsc::unbounded_channel();
        let (started, ready) = tokio::sync::oneshot::channel();
        let mut drivers = Vec::new();
        // As with scope-task factories, fund the concrete future before taking any owner.
        fn spawn_supervisor<F>(
            shared: &Arc<Shared>,
            create: impl FnOnce() -> anyhow::Result<F>,
        ) -> anyhow::Result<tokio::task::JoinHandle<F::Output>>
        where
            F: Future<Output = (ControlPlane, anyhow::Result<()>)> + Send + 'static,
        {
            let bytes = size_of::<F>()
                .checked_add(super::task_registry::TASK_BOOKKEEPING)
                .ok_or_else(|| anyhow::anyhow!("packet supervisor capacity overflow"))?;
            let memory = shared
                .budget
                .reserve(bytes)
                .ok_or_else(|| anyhow::anyhow!("packet supervisor memory capacity"))?;
            assert!(shared.supervisor_memory.set(memory).is_ok());
            Ok(tokio::spawn(create()?))
        }
        let task = spawn_supervisor(&shared, || {
            let mut plane = owner_plane.take().unwrap();
            plane.udp_pool = udp_pool;
            plane.install_node_death_callback();
            let mut runtime = EndpointRuntime {
                shared: Arc::clone(&shared),
                plane,
                receiver,
                initializers: initializer_rx,
                owners: Vec::new(),
                driven,
                prepared_dns_addresses,
                standalone_dns_scope,
                scope_tasks,
                tcp_tasks,
                #[cfg(packet_datapath)]
                direct_completions,
                startup: Some(started),
            };

            runtime.owners = std::mem::take(pending_scopes)
                .into_iter()
                .map(|(_, owner)| owner)
                .collect();
            if driven {
                drivers = runtime.owners.iter().map(PacketOwner::hand_off).collect();
                #[cfg(packet_datapath)]
                for driver in &mut drivers {
                    driver.udp_live_cap = shared.udp_pool.live_cap.clone();
                }
            }
            #[cfg(all(feature = "embedded", packet_datapath))]
            let protect_lease = bare_protect.and_then(Option::take);
            let completed = Arc::clone(&shared.closed);
            let commands_closed = Arc::clone(&shared.commands_closed);
            Ok(async move {
                let _completion =
                    crate::connection_tracker::CloseCompletion(Arc::clone(&completed));
                let _commands = crate::connection_tracker::CloseCompletion(commands_closed);
                // Declared strictly after `_completion` so unwind withdraws socket
                // protection before `CloseCompletion::drop` wakes `wait_closed_blocking()`.
                #[cfg(all(feature = "embedded", packet_datapath))]
                let protect = protect_lease;
                #[cfg(packet_datapath)]
                let ((plane, result), ()) =
                    tokio::join!(runtime.run(), run_direct_completions(direct_rx));
                #[cfg(not(packet_datapath))]
                let (plane, result) = runtime.run().await;
                #[cfg(all(feature = "embedded", packet_datapath))]
                drop(protect);
                completed.finish(result.is_ok());
                (plane, result)
            })
        })?;
        let owner = PacketEndpointOwner {
            shared: Arc::clone(&shared),
            task: Some(task),
            ready: Some(ready),
        };
        Ok((
            Self {
                shared,
                sender,
                initializers,
            },
            owner,
            drivers,
        ))
    }

    /// Receive one verified IP packet. A receive batch supplies one `now` value.
    /// Queue pressure drops only that UDP datagram; established TCP still progresses.
    pub fn receive(&self, scope: ScopeId, packet: &[u8], now: Instant) -> io::Result<()> {
        self.receive_inner::<false>(
            scope,
            (packet, RxMeta::VERIFY),
            now,
            now,
            None,
            None,
            false,
            |_, _, _, _| true,
        )
        .map(|_| ())
    }

    /// Report/gate only the current validated TCP/UDP packet, including a completed
    /// reassembly. Source validity is not transport admission or kernel child proof.
    /// The callback installs reverse delivery facts before any scope output can run.
    /// `check_output` requests an atomic older-output query for a reverse-path QoS change.
    pub fn receive_with_source(
        &self,
        scope: ScopeId,
        packet: &[u8],
        now: Instant,
        check_output: bool,
        on_source: impl FnMut(ValidatedSource, bool) -> bool,
    ) -> io::Result<PacketReceive> {
        self.receive_with_meta_source(scope, packet, RxMeta::VERIFY, now, check_output, on_source)
    }

    /// Uses driver checksum/offload metadata without changing source gating or UDP funding.
    pub fn receive_with_meta_source(
        &self,
        scope: ScopeId,
        packet: &[u8],
        meta: RxMeta,
        now: Instant,
        check_output: bool,
        mut on_source: impl FnMut(ValidatedSource, bool) -> bool,
    ) -> io::Result<PacketReceive> {
        self.receive_inner::<true>(
            scope,
            (packet, meta),
            now,
            now,
            None,
            None,
            check_output,
            |source, _, _, pending| on_source(source, pending),
        )
    }

    #[cfg(test)]
    fn receive_admitted_with_source(
        &self,
        scope: ScopeId,
        packet: &[u8],
        now: Instant,
        admission: EndpointAdmission,
        check_output: bool,
        mut on_source: impl FnMut(ValidatedSource, bool) -> bool,
    ) -> io::Result<PacketReceive> {
        self.receive_inner::<true>(
            scope,
            (packet, RxMeta::VERIFY),
            now,
            now,
            Some(admission),
            None,
            check_output,
            |source, _, _, pending| on_source(source, pending),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn receive_host_with_source(
        &self,
        scope: ScopeId,
        packet: &[u8],
        meta: RxMeta,
        packet_now: Instant,
        ingress: &HostIngress,
        check_output: bool,
        mut on_source: impl FnMut(ValidatedSource, SourceContext, &HostSourceFacts, bool) -> bool,
    ) -> io::Result<PacketReceive> {
        self.receive_inner::<true>(
            scope,
            (packet, meta),
            packet_now,
            packet_now,
            None,
            Some(ingress),
            check_output,
            |source, context, facts, pending| {
                on_source(
                    source,
                    context.expect("Host source context"),
                    facts.expect("Host source facts"),
                    pending,
                )
            },
        )
    }

    #[cfg(packet_datapath)]
    pub(crate) fn receive_local_tun_on(
        &self,
        driver: &mut PacketDriver,
        packet: &[u8],
        meta: honk_netstack::RxMeta,
        ingress: Instant,
    ) -> io::Result<PacketReceive> {
        self.shared.udp_pool.reap_tasks();
        let (rx, received, mut completion) =
            driver.receive_tun_local(packet, meta, ingress, ingress)?;
        let result = self.dispatch_received::<true>(
            driver.owner_scope(),
            packet,
            rx,
            received,
            &mut completion,
            None,
            None,
            None,
        );
        self.accept_local_ready(driver)?;
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn receive_inner<const REPORT: bool>(
        &self,
        scope: ScopeId,
        (packet, meta): (&[u8], RxMeta),
        now: Instant,
        service_at: Instant,
        admission: Option<EndpointAdmission>,
        host: Option<&HostIngress>,
        check_output: bool,
        on_source: impl FnMut(
            ValidatedSource,
            Option<SourceContext>,
            Option<&HostSourceFacts>,
            bool,
        ) -> bool,
    ) -> io::Result<PacketReceive> {
        if host.is_none()
            && self
                .realm(scope)
                .is_some_and(|realm| realm.owners().len() > 1)
            && matches!(
                honk_netstack::wire::parse_ip(packet),
                Err(honk_netstack::wire::ParseError::Fragment)
            )
        {
            let owner = &self.realm(scope).expect("owned realm").owners()[0];
            return match owner.reassemble_for_dispatch(packet, now, service_at) {
                Ok(Some(complete)) => self.receive_inner::<REPORT>(
                    scope,
                    (&complete, RxMeta::VERIFY),
                    complete.completion_ingress(),
                    service_at,
                    admission,
                    None,
                    check_output,
                    on_source,
                ),
                Ok(None) | Err(_) => Ok(PacketReceive::default()),
            };
        }
        let (scope, _claim) =
            self.execution_owner(scope, honk_netstack::wire::PacketView::from_slice(packet))?;
        self.receive_selected::<REPORT>(
            scope,
            (packet, meta),
            now,
            service_at,
            admission,
            host,
            check_output,
            on_source,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn receive_selected<const REPORT: bool>(
        &self,
        scope: &PacketScope,
        (packet, meta): (&[u8], RxMeta),
        now: Instant,
        service_at: Instant,
        mut admission: Option<EndpointAdmission>,
        host: Option<&HostIngress>,
        check_output: bool,
        mut on_source: impl FnMut(
            ValidatedSource,
            Option<SourceContext>,
            Option<&HostSourceFacts>,
            bool,
        ) -> bool,
    ) -> io::Result<PacketReceive> {
        #[cfg(all(target_os = "linux", feature = "packet-ebpf"))]
        if admission.is_some() && scope.is_gateway_host() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "gateway Host requires its own flow admission",
            ));
        }
        let auxiliary = scope.auxiliary_work()?;
        if auxiliary.is_some() && !self.shared.admission_open() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                DatagramAdmissionClosed,
            ));
        }
        self.shared.udp_pool.reap_tasks();
        let (rx, received, mut completion) = if let Some(ingress) = host {
            scope.receive_host_deferred_with_source(
                (packet, meta),
                now,
                ingress,
                &mut admission,
                check_output,
                |source, context, facts, pending| {
                    on_source(source, Some(context), Some(facts), pending)
                },
            )?
        } else if admission.is_some() || scope.is_sharded() {
            let (rx, received) = scope.receive_timed_with_meta_source(
                (packet, meta),
                now,
                service_at,
                &mut admission,
                check_output,
                |source, pending| on_source(source, None, None, pending),
            );
            (rx, received, None)
        } else if REPORT {
            let (rx, received) = scope.receive_with_meta_source(
                packet,
                meta,
                now,
                check_output,
                |source, pending| on_source(source, None, None, pending),
            );
            (rx, received, None)
        } else {
            (scope.receive(packet, now), PacketReceive::default(), None)
        };
        scope.after_receive();
        self.dispatch_received::<REPORT>(
            scope,
            packet,
            rx,
            received,
            &mut completion,
            admission,
            host,
            auxiliary.as_ref(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_received<const REPORT: bool>(
        &self,
        scope: &PacketScope,
        packet: &[u8],
        rx: Rx,
        mut received: PacketReceive,
        completion: &mut Option<SourceWork>,
        mut admission: Option<EndpointAdmission>,
        host: Option<&HostIngress>,
        auxiliary: Option<&AuxiliaryWork>,
    ) -> io::Result<PacketReceive> {
        if host.is_some()
            && received.source_context.is_none()
            && matches!(
                &rx,
                Rx::Transparent { .. } | Rx::TransparentOwned { .. } | Rx::TransparentSplit { .. }
            )
        {
            return Err(io::Error::other(
                "Host UDP completion lost its source context",
            ));
        }
        let mut borrowed = |src, dst, dscp, bytes: &[u8], work: &mut Option<SourceWork>| {
            let source = host
                .zip(received.source_context)
                .map(|(ingress, context)| PacketSource::Captured {
                    context,
                    facts: &ingress.facts,
                })
                .or_else(|| PacketSource::completed(work));
            self.queue_datagram(
                scope,
                src,
                dst,
                dscp,
                admission.take(),
                source,
                auxiliary,
                |_, _| Some(DatagramPayload::Borrowed(bytes)),
            )
        };
        let result = match rx {
            Rx::Transparent {
                src,
                dst,
                dscp,
                payload,
            } => {
                // A reassembly or split run has no unique original header per datagram.
                #[cfg(all(feature = "embedded", packet_datapath))]
                if self.shared.bare && dst.port() != 53 {
                    let source = host
                        .zip(received.source_context)
                        .map(|(ingress, context)| PacketSource::Captured {
                            context,
                            facts: &ingress.facts,
                        })
                        .or_else(|| PacketSource::completed(completion));
                    self.queue_datagram(
                        scope,
                        src,
                        dst,
                        dscp,
                        admission.take(),
                        source,
                        auxiliary,
                        |budget, needs_bare| {
                            if needs_bare {
                                FundedDatagram::copy_bare(
                                    &self.shared.shutdown,
                                    scope,
                                    packet,
                                    payload.clone(),
                                    budget,
                                )
                                .map(DatagramPayload::Funded)
                            } else {
                                Some(DatagramPayload::Borrowed(&packet[payload.clone()]))
                            }
                        },
                    )
                } else {
                    borrowed(src, dst, dscp, &packet[payload], completion)
                }
                #[cfg(not(all(feature = "embedded", packet_datapath)))]
                borrowed(src, dst, dscp, &packet[payload], completion)
            }
            Rx::TransparentOwned {
                src,
                dst,
                dscp,
                packet,
                payload,
            } => {
                if host.is_some() && completion.is_none() {
                    return Err(io::Error::other(
                        "Host reassembly completion lost its source owner",
                    ));
                }
                let mut owned = Some((packet, payload));
                self.queue_datagram(
                    scope,
                    src,
                    dst,
                    dscp,
                    admission.take(),
                    PacketSource::completed(completion),
                    auxiliary,
                    move |budget, _| {
                        let (packet, payload) = owned.take()?;
                        FundedDatagram::from_packet(packet, payload, budget)
                            .map(DatagramPayload::Funded)
                    },
                )
            }
            Rx::TransparentSplit {
                src,
                dst,
                dscp,
                payload,
                size,
            } => {
                let mut failure = None;
                let mut qualified = true;
                let mut taken_over = false;
                for payload in packet[payload].chunks(usize::from(size)) {
                    // Each split datagram may independently transfer its source.
                    match borrowed(src, dst, dscp, payload, &mut completion.clone()) {
                        Ok((enqueued, owned)) => {
                            qualified &= enqueued;
                            taken_over |= owned;
                        }
                        Err(error) => {
                            failure.get_or_insert(error);
                        }
                    }
                }
                failure.map_or(Ok((qualified, taken_over)), Err)
            }
            _ => Ok((received.qualified_rx, received.taken_over)),
        };
        self.accept_ready(scope, auxiliary);
        result.map(|(qualified_rx, taken_over)| {
            received.qualified_rx = REPORT && qualified_rx;
            received.taken_over = taken_over;
            received
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn queue_datagram<'a>(
        &self,
        scope: &PacketScope,
        source: SocketAddr,
        destination: SocketAddr,
        dscp: u8,
        routing: Option<EndpointAdmission>,
        packet_source: Option<PacketSource<'_>>,
        auxiliary: Option<&AuxiliaryWork>,
        mut make: impl FnMut(&Arc<MemoryBudget>, bool) -> Option<DatagramPayload<'a>>,
    ) -> io::Result<(bool, bool)> {
        if self.shared.is_closing() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                DatagramAdmissionClosed,
            ));
        }
        if auxiliary.is_some_and(|binding| !binding.is_active()) {
            return Ok((false, false));
        }
        let reserve_work = || {
            self.sender.try_reserve().map_err(|_| {
                io::Error::new(io::ErrorKind::WouldBlock, "packet ingress queue is full")
            })
        };
        let capacity =
            || io::Error::new(io::ErrorKind::WouldBlock, "packet ingress memory capacity");
        let budget = &self.shared.budget;
        let fund = |data: Option<DatagramPayload<'_>>| {
            data.and_then(|data| data.fund(budget)).ok_or_else(capacity)
        };
        let packet_lineage = packet_source.as_ref().and_then(PacketSource::lineage);
        let hold_source = || match packet_source {
            Some(work) => work.hold(scope),
            None => scope.hold_udp_source(source),
        };
        if destination.port() != 53 && !self.shared.is_virtual_dns_ip(destination.ip()) {
            let pool = &self.shared.udp_pool;
            let bound = pool.bound_packet(scope.scope(), source, destination, packet_lineage);
            #[cfg(all(feature = "embedded", packet_datapath))]
            let needs_bare =
                !self.shared.bare || bound.needs_initialization() || bound.is_bare_direct();
            #[cfg(not(all(feature = "embedded", packet_datapath)))]
            let needs_bare = true;
            // Only a miss or an Initializing follower can continue to slow admission.
            let (_cold_work, bytes) = if bound.needs_initialization() {
                (
                    Some(reserve_work()?),
                    DatagramPayload::Funded(fund(make(budget, true))?),
                )
            } else {
                (None, make(budget, needs_bare).ok_or_else(capacity)?)
            };
            let now = super::udp_endpoint::queue_now();
            let payload = match enqueue_bound_datagram(
                bound,
                bytes,
                None,
                None,
                now,
                &self.shared.stats,
                auxiliary,
            ) {
                Ok((EndpointReservation::CapacityRejected, _)) => return Err(capacity()),
                Ok((reservation, _)) => {
                    let enqueued = matches!(reservation, EndpointReservation::Enqueued);
                    return Ok((enqueued, enqueued));
                }
                Err(payload) => {
                    if needs_bare || !matches!(payload, DatagramPayload::Borrowed(_)) {
                        payload
                    } else {
                        // Ready-to-Retiring race: materialize BarePacket from the still-borrowed
                        // ingress slice before falling through to cold initialization / refusal.
                        drop(payload);
                        DatagramPayload::Funded(fund(make(budget, true))?)
                    }
                }
            };
            let initializer = self.initializers.try_reserve().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "packet initializer queue is full",
                )
            })?;
            let Some(slow) = super::udp_ingress::try_admit_udp_slow_path(
                &self.shared.stats,
                &self.shared.udp_slots,
            ) else {
                return Ok((false, false));
            };
            let epoch = pool.initialization_epoch();
            let payload = match pool
                .bound_packet(scope.scope(), source, destination, packet_lineage)
                .enqueue(
                    payload,
                    None,
                    now,
                    &self.shared.stats,
                    Some(epoch),
                    auxiliary,
                ) {
                Ok((reservation, ready)) => {
                    let enqueued = matches!(reservation, EndpointReservation::Enqueued);
                    return Ok((ready && enqueued, enqueued));
                }
                Err(payload) => payload,
            };
            let packet_source = Some(hold_source()?);
            let reservation = pool.reserve_payload_or_enqueue_at(
                scope.scope(),
                source,
                destination,
                payload,
                None,
                crate::ebpf::UdpFlowOwner::packet(),
                epoch,
                slow,
                now,
                &self.shared.stats,
                packet_source,
            );
            return match reservation {
                EndpointReservation::Initializing(mut lease) => {
                    lease.packet_routing = routing.map(EndpointAdmission::into_snapshot);
                    lease.packet_dscp = Some(dscp);
                    initializer.send(QueuedInitializer {
                        lease,
                        auxiliary: auxiliary.cloned(),
                    });
                    Ok((false, true))
                }
                EndpointReservation::Enqueued => Ok((false, true)),
                _ => Ok((false, false)),
            };
        }
        let permit = reserve_work()?;
        let bytes = fund(make(budget, true))?;
        let source_work = hold_source()?;
        #[cfg(all(target_os = "linux", feature = "packet-ebpf"))]
        let source_work = {
            let mut work = source_work;
            work.admit_udp_process(source, destination)?;
            work
        };
        if routing
            .as_ref()
            .is_some_and(|admission| admission.source_context() != source_work.optional_context())
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "packet routing source changed before DNS admission",
            ));
        }
        let datagram = Datagram {
            scope: scope.scope(),
            source,
            destination,
            dscp,
            routing,
            bytes,
            source_work,
            #[cfg(target_os = "linux")]
            query: scope.hold_gateway_dns(source, destination)?,
            auxiliary: auxiliary.cloned(),
        };
        permit.send(Work::Udp(datagram));
        Ok((false, true))
    }

    fn accept_permits(
        &self,
        saturated: &AtomicBool,
        pending: impl FnOnce() -> bool,
        auxiliary: Option<&AuxiliaryWork>,
    ) -> Option<(OwnedSemaphorePermit, mpsc::Permit<'_, Work>)> {
        let sender = self.sender.try_reserve().ok()?;
        let slot = match Arc::clone(&self.shared.tcp_slots).try_acquire_owned() {
            Ok(slot) => slot,
            Err(tokio::sync::TryAcquireError::NoPermits)
                if !self.shared.is_closing()
                    && !self.shared.shutdown.requested()
                    && auxiliary.is_none_or(AuxiliaryWork::is_active) =>
            {
                if pending() {
                    if !saturated.load(Ordering::Relaxed) && !saturated.swap(true, Ordering::AcqRel)
                    {
                        self.shared.stats.record_tcp_capacity_rejection();
                    }
                } else {
                    clear_saturation(saturated);
                }
                return None;
            }
            Err(_) => return None,
        };
        clear_saturation(saturated);
        Some((slot, sender))
    }

    fn accept_ready(&self, scope: &PacketScope, auxiliary: Option<&AuxiliaryWork>) {
        #[cfg(packet_datapath)]
        if scope.is_local() {
            return;
        }
        if self.shared.is_closing() || auxiliary.is_some_and(|binding| !binding.is_active()) {
            return;
        }
        let saturated = scope.tcp_capacity_saturated();
        if !scope.has_pending_accept() {
            if !self.shared.bare || self.shared.tcp_slots.available_permits() != 0 {
                clear_saturation(saturated);
            }
            return;
        }
        for _ in 0..INGRESS_CAPACITY {
            let Some((slot, permit)) =
                self.accept_permits(saturated, || scope.has_pending_accept(), auxiliary)
            else {
                if self.shared.bare
                    && let Some((_, mut flow)) = scope.poll_accept()
                {
                    flow.drop_syn(
                        self.shared.admission_open()
                            && !self.sender.is_closed()
                            && !self.shared.tcp_slots.is_closed(),
                    );
                    if scope.has_pending_accept() {
                        continue;
                    }
                }
                break;
            };
            let Some((_, mut flow)) = scope.poll_accept() else {
                break;
            };
            if self.shared.bare && flow.fund_bare(&self.shared.shutdown).is_none() {
                flow.drop_syn(self.shared.admission_open());
                continue;
            }
            permit.send(Work::Tcp(flow, slot, auxiliary.cloned()));
        }
    }

    #[cfg(packet_datapath)]
    pub(crate) fn accept_local_ready(&self, driver: &mut PacketDriver) -> io::Result<()> {
        if self.shared.is_closing() {
            return Ok(());
        }
        let Some(saturated) = driver.local_accept_saturation() else {
            return Ok(());
        };
        if !driver.has_pending_accept_local() {
            if !self.shared.bare || self.shared.tcp_slots.available_permits() != 0 {
                clear_saturation(saturated);
            }
            return Ok(());
        }
        for _ in 0..INGRESS_CAPACITY {
            let Some((slot, permit)) = self.accept_permits(
                driver.local_accept_saturation().unwrap(),
                || driver.has_pending_accept_local(),
                None,
            ) else {
                if self.shared.bare
                    && let Some((_, mut flow)) = driver.poll_accept_local()?
                {
                    flow.drop_syn(
                        self.shared.admission_open()
                            && !self.sender.is_closed()
                            && !self.shared.tcp_slots.is_closed(),
                    );
                    if driver.has_pending_accept_local() {
                        continue;
                    }
                }
                break;
            };
            let Some((_, mut flow)) = driver.poll_accept_local()? else {
                break;
            };
            if self.shared.bare && flow.fund_bare(&self.shared.shutdown).is_none() {
                flow.drop_syn(self.shared.admission_open());
                continue;
            }
            permit.send(Work::Tcp(flow, slot, None));
        }
        Ok(())
    }

    /// Called by a capture owner only after every device has activated its real gate.
    /// Supervisor/UDP readiness alone is not a daemon capture-ready observation.
    pub fn capture_ready(&self) -> io::Result<()> {
        if self.shared.admission.load(Ordering::Acquire) != READY {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "packet endpoint admission is not ready",
            ));
        }
        self.shared.capture_ready.store(true, Ordering::Release);
        self.shared.changed.notify_one();
        Ok(())
    }

    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(crate) fn wait_closed_blocking(&self) {
        // The existing terminal watch is sticky. It needs no Tokio runtime or second publication.
        futures::executor::block_on(self.shared.closed.completed());
    }
    pub(crate) fn is_closing(&self) -> bool {
        self.shared.is_closing()
    }

    /// Close admission and abort protocol state before waiting for joined teardown.
    /// Exported output leases must still be released by their actual I/O consumers.
    pub fn close(&self) {
        self.shared.close();
    }

    /// Cancellation of this waiter does not detach admitted cleanup.
    pub async fn shutdown(&self) -> anyhow::Result<()> {
        self.close();
        let outcome =
            crate::connection_tracker::CloseRequest::Pending(Arc::clone(&self.shared.closed))
                .wait()
                .await;
        anyhow::ensure!(
            outcome == crate::connection_tracker::CloseOutcome::Closed,
            "packet endpoint cleanup failed"
        );
        Ok(())
    }
}

#[cfg(all(feature = "embedded", packet_datapath))]
impl ControlPlane {
    pub(crate) async fn finish_embedded(&mut self) -> anyhow::Result<()> {
        maintenance::shutdown(self, None, None).await
    }
}

impl PacketEndpointOwner {
    pub async fn run(self) -> anyhow::Result<()> {
        self.join_plane().await?.1
    }

    pub(crate) async fn join_plane(mut self) -> anyhow::Result<(ControlPlane, anyhow::Result<()>)> {
        std::future::poll_fn(|cx| self.poll_join_plane(cx)).await
    }

    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(crate) async fn bare_ready(&mut self) -> anyhow::Result<()> {
        self.ready
            .take()
            .expect("one readiness owner")
            .await
            .map_err(|_| anyhow::anyhow!("packet startup failed"))
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn is_joined(&self) -> bool {
        self.task.is_none()
    }

    pub(crate) fn poll_join_plane(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<anyhow::Result<(ControlPlane, anyhow::Result<()>)>> {
        let result = std::task::ready!(
            std::pin::Pin::new(self.task.as_mut().expect("one supervisor join")).poll(cx)
        );
        self.task.take();
        std::task::Poll::Ready(result.map_err(Into::into))
    }

    /// Poll until Ready once. A failed start joins the supervisor's actual cleanup and
    /// returns its error; a driven caller keeps servicing its drivers meanwhile.
    pub(crate) fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<anyhow::Result<()>> {
        self.poll_ready_with(cx, drop)
    }

    pub(crate) fn poll_ready_with(
        &mut self,
        cx: &mut std::task::Context<'_>,
        reclaim: impl FnOnce(ControlPlane),
    ) -> std::task::Poll<anyhow::Result<()>> {
        if let Some(ready) = &mut self.ready {
            let started = std::task::ready!(std::pin::Pin::new(ready).poll(cx)).is_ok();
            self.ready = None;
            if started {
                return std::task::Poll::Ready(Ok(()));
            }
        }
        std::task::Poll::Ready(Err(match std::task::ready!(self.poll_join_plane(cx)) {
            Err(error) => error,
            Ok((plane, result)) => {
                reclaim(plane);
                result
                    .err()
                    .unwrap_or_else(|| anyhow::anyhow!("packet supervisor failed before admission"))
            }
        }))
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) async fn fail_control(&self) -> anyhow::Result<()> {
        self.shared.fatal_control.store(true, Ordering::Release);
        self.shared.close();
        let outcome = crate::connection_tracker::CloseRequest::Pending(Arc::clone(
            &self.shared.commands_closed,
        ))
        .wait()
        .await;
        anyhow::ensure!(
            outcome == crate::connection_tracker::CloseOutcome::Closed,
            "packet command owner stopped before command quiescence"
        );
        Ok(())
    }
}

impl Drop for PacketEndpointOwner {
    fn drop(&mut self) {
        if self.task.is_some() {
            self.shared.close();
        }
    }
}

impl EndpointRuntime {
    async fn handle_command(
        &mut self,
        mut command: super::ControlCommand,
        authorizations: Option<&mut crate::subscription::SubscriptionAuthorizations>,
        commands: &mut Option<mpsc::Receiver<super::ControlCommand>>,
    ) -> maintenance::CommandAction {
        let mut reply = maintenance::separate_reply(&mut command);
        let mutates_runtime = matches!(
            &command,
            super::ControlCommand::ReloadConfig { .. }
                | super::ControlCommand::MergeSubscription { .. }
                | super::ControlCommand::NetworkChanged
        );
        let drain = Arc::clone(&self.plane.drain_tracker);
        let shared = Arc::clone(&self.shared);
        let plane = &mut self.plane;
        let operation = async move {
            match authorizations {
                Some(authorizations) => {
                    plane
                        .dispatch_control_command(command, &drain, authorizations)
                        .await
                }
                None => {
                    maintenance::handle_command(plane, command).await
                        == maintenance::CommandAction::Continue
                }
            }
        };
        tokio::pin!(operation);
        let continued = loop {
            if shared.is_closing()
                && !shared.reversible()
                && let Some(commands) = commands.as_mut()
            {
                commands.close();
                if shared.fatal_control.load(Ordering::Acquire) {
                    while commands.try_recv().is_ok() {}
                }
            }
            if shared.fatal_control.load(Ordering::Acquire) {
                // Publication may already have committed: only the true result or an
                // indeterminate channel close is safe, never a fabricated rejection.
                reply.take();
            }
            tokio::select! {
                biased;
                continued = &mut operation => break continued,
                _ = shared.changed.notified() => {},
                command = async { commands.as_mut().unwrap().recv().await },
                    if shared.fatal_control.load(Ordering::Acquire) && commands.is_some() => {
                    if command.is_none() {
                        commands.take();
                        shared.commands_closed.finish(true);
                    }
                },
                Some(lease) = self.initializers.recv(), if mutates_runtime => {
                    // Reload waits for these guards, including reservations after its epoch fence.
                    drop(lease);
                    self.shared.stats.record_udp_slow_permit_closed();
                }
            }
        };
        if shared.fatal_control.load(Ordering::Acquire) {
            reply.take();
        }
        let acknowledged = reply.is_none_or(maintenance::CommandReply::forward);
        if mutates_runtime {
            while let Ok(lease) = self.initializers.try_recv() {
                drop(lease);
                self.shared.stats.record_udp_slow_permit_closed();
            }
        }
        if continued && acknowledged {
            maintenance::CommandAction::Continue
        } else {
            maintenance::CommandAction::Shutdown
        }
    }

    async fn run(mut self) -> (ControlPlane, anyhow::Result<()>) {
        let mut failure = None;
        // Before scope tasks: their wrappers report abandonment here before closing.
        let (fatal, mut failures) = mpsc::unbounded_channel();
        while !self.owners.is_empty() {
            let owners = &mut self.owners;
            let spawned = if self.driven {
                let shared = &self.shared;
                self.scope_tasks.spawn_with(
                    || {
                        run_driven_scope(
                            owners.pop().expect("unadmitted scope owner"),
                            Arc::clone(shared),
                            fatal.clone(),
                        )
                    },
                    0,
                )
            } else {
                self.scope_tasks
                    .spawn_with(|| owners.pop().expect("unadmitted scope owner").run(), 0)
            };
            if let Err(error) = spawned {
                failure = Some(error.into());
                break;
            }
        }
        let fallback_fatal = (!self.owners.is_empty()).then(|| fatal.clone());
        #[cfg(packet_datapath)]
        let mut buffered_tun_scope = None;
        let (configured_packet, egress_mark, mut authorizations, endpoint) =
            if failure.is_none() && !self.shared.is_closing() {
                let config = self.plane.published.load().config.clone();
                use honk_config::datapath::DatapathConfig;
                let configured_packet = matches!(
                    config.datapath,
                    Some(DatapathConfig::Xdp(_) | DatapathConfig::Tun(_))
                );
                if !self.shared.reversible()
                    && let Some(DatapathConfig::Tun(tun_config)) = &config.datapath
                {
                    let host_facts = tun_config.host_facts;
                    let expected_queues = usize::from(tun_config.queues);
                    let realms = &self.shared.realms;
                    let scopes = &self.shared.scopes;
                    let host_realms = realms
                        .iter()
                        .filter(|realm| realm.owners()[0].is_host())
                        .count();
                    let host_owners = scopes.iter().filter(|owner| owner.is_host()).count();
                    let plain_realms = realms.len() - host_realms;
                    let plain_owners = scopes.len() - host_owners;
                    let dns_realm_valid = realms.iter().any(|realm| {
                        realm.scope() == self.standalone_dns_scope
                            && realm.owners().len() == expected_queues
                            && realm.owners().iter().all(|owner| !owner.is_host())
                    });
                    if expected_queues == 0
                        || (host_facts && expected_queues != 1)
                        || plain_realms != 1
                        || plain_owners != expected_queues
                        || host_realms != usize::from(host_facts)
                        || host_owners != usize::from(host_facts)
                        || !dns_realm_valid
                    {
                        failure = Some(anyhow::anyhow!(
                            "TUN requires its plain scope and configured Host scope"
                        ));
                    }
                }
                #[cfg(packet_datapath)]
                if failure.is_none() && self.driven && self.shared.bare {
                    buffered_tun_scope = Some(self.standalone_dns_scope);
                }
                let egress_mark = config.required_socket_mark();
                let initial =
                    || crate::subscription::SubscriptionAuthorizations::new(&config.subscriptions);
                #[cfg(all(feature = "embedded", packet_datapath))]
                let owned = if let Some(session) = self.plane.embedded.as_mut() {
                    Ok(session
                        .authorizations
                        .take()
                        .expect("exclusive embedded publisher"))
                } else {
                    initial()
                };
                #[cfg(not(all(feature = "embedded", packet_datapath)))]
                let owned = initial();
                let authorizations = match owned {
                    Ok(authorizations) => Some(authorizations),
                    Err(error) => {
                        failure = Some(error);
                        None
                    }
                };
                let endpoint = if configured_packet {
                    config.dns.bind_endpoint().map_err(anyhow::Error::from)
                } else {
                    Ok(None)
                };
                (
                    configured_packet || self.shared.reversible(),
                    egress_mark,
                    authorizations,
                    endpoint,
                )
            } else {
                (false, None, None, Ok(None))
            };
        if failure.is_none() && !self.shared.is_closing() {
            failure = match self.plane.ensure_datapath_flags_coordinator() {
                Ok(flags) => flags.ensure_initialized(false, false).await.err(),
                Err(error) => Some(error),
            };
        }
        let mut dns_listener = None;
        if configured_packet
            && !self.shared.reversible()
            && failure.is_none()
            && !self.shared.is_closing()
        {
            let bound = endpoint.and_then(|endpoint| {
                let Some(endpoint) = endpoint else {
                    return Ok(None);
                };
                if let Some(mark) = egress_mark {
                    let prepared = self.prepared_dns_addresses.take().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "marked dns.bind requires addresses prepared before capture",
                        )
                    })?;
                    anyhow::ensure!(
                        prepared.endpoint == endpoint,
                        "prepared dns.bind endpoint changed"
                    );
                    BoundDnsListener::bind_prepared(&prepared, Some(mark))
                } else {
                    BoundDnsListener::bind(&endpoint, None)
                }
                .map(Some)
                .map_err(anyhow::Error::from)
            });
            match bound {
                Ok(Some(bound)) => match bound.spawn(
                    Arc::clone(&self.plane.dns_controller),
                    Arc::clone(&self.plane.concurrency_limit),
                    Arc::clone(&self.plane.stats),
                    Arc::clone(&self.plane.drain_tracker),
                    self.plane.native.clone(),
                    self.plane.published(),
                ) {
                    Ok(listener) => dns_listener = Some(listener),
                    Err(error) => failure = Some(error.into()),
                },
                Ok(None) => {}
                Err(error) => failure = Some(error),
            }
        }
        let mut maintenance =
            if failure.is_none() && !self.shared.is_closing() && !self.shared.reversible() {
                maintenance::start(&mut self.plane).await
            } else {
                Default::default()
            };
        #[cfg(test)]
        for scope in self.shared.scopes.iter() {
            scope.startup_checkpoint().await;
        }
        let mut commands = Some(
            self.plane
                .command_rx
                .take()
                .expect("unstarted packet control receiver"),
        );
        let mut handle = self.plane.spawn_handle();
        #[cfg(packet_datapath)]
        {
            handle.buffered_tun_scope = buffered_tun_scope;
        }
        #[cfg(all(feature = "embedded", packet_datapath))]
        {
            handle.virtual_dns_ips = Arc::clone(&self.shared.virtual_dns_ips);
        }
        let removals = super::retirement_worker::spawn_packet_retirement_worker(
            Arc::clone(&self.plane.udp_pool),
            Arc::clone(&self.plane.connection_tracker),
            fatal,
        );
        if failure.is_none() && !self.shared.is_closing() {
            for scope in self.shared.scopes.iter() {
                if let Err(error) = scope.open_admission_if(|| !self.shared.is_closing()) {
                    if !self.shared.is_closing() {
                        failure = Some(error.into());
                    }
                    break;
                }
            }
        }
        let mut running_published = false;
        // This CAS commits readiness; a later close overlaps an already-started runtime.
        if failure.is_none()
            && self
                .shared
                .admission
                .compare_exchange(STARTING, READY, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            if !configured_packet && !self.shared.reversible() {
                self.plane.publish_phase(super::EnginePhase::Running);
                running_published = true;
            }
            let _ = self.startup.take().unwrap().send(());
        } else {
            self.startup.take();
        }
        loop {
            if failure.is_some() || self.shared.is_closing() {
                break;
            }
            if !running_published && self.shared.capture_ready.load(Ordering::Acquire) {
                if self.shared.reversible() {
                    self.plane.autonomous_plane = true;
                    self.plane.alive_set.set_auto_probe_enabled(true).await;
                    self.plane.notify_network_change_consumers(true);
                    if let Some(subscriptions) = &self.plane.subscriptions
                        && let Err(error) = subscriptions.set_active(true).await
                    {
                        failure = Some(error);
                        break;
                    }
                    maintenance = self.plane.start_userspace_maintenance().await;
                }
                let router = self.plane.published.load().router.clone();
                let backend = self.plane.ebpf.read().await;
                crate::ebpf::record_pname_routing(&router, &**backend, &self.plane.degradations);
                drop((backend, router));
                self.plane.publish_phase(super::EnginePhase::Running);
                running_published = true;
            }
            tokio::select! {
                _ = self.shared.changed.notified() => {},
                command = commands.as_mut().expect("open command receiver").recv() => match command {
                    Some(command) => {
                        if self.shared.is_closing() && !self.shared.reversible() {
                            if !self.shared.fatal_control.load(Ordering::Acquire) {
                                let _ = maintenance::handle_command(&mut self.plane, command).await;
                            }
                            break;
                        }
                        #[cfg(all(feature = "embedded", packet_datapath))]
                        let refresh_uid = matches!(command, super::ControlCommand::Embedded(super::embedded::Command::SetUid(..)));
                        if self.handle_command(command, authorizations.as_mut(), &mut commands).await == maintenance::CommandAction::Shutdown { break; }
                        #[cfg(all(feature = "embedded", packet_datapath))]
                        if refresh_uid { handle.uid = self.plane.uid_worker.as_ref().and_then(|w|w.admission.clone()); }
                    }
                    None => break,
                },
                result = self.scope_tasks.join_next(), if !self.scope_tasks.is_empty() => {
                    if !self.shared.is_closing() || !matches!(result, Some(Ok(()))) {
                        tracing::error!(reason = "scope_owner_exit", message = "Packet endpoint worker failed");
                        failure = Some(anyhow::anyhow!("packet scope owner exited before shutdown: {result:?}"));
                    }
                    break;
                }
                error = failures.recv() => {
                    tracing::error!(reason = "retirement_worker_failed", message = "Packet endpoint worker failed");
                    failure = Some(error.unwrap_or_else(|| anyhow::anyhow!("packet retirement worker stopped")));
                    break;
                }
                Some(result) = self.tcp_tasks.join_next(), if !self.tcp_tasks.is_empty() => {
                    report_tcp_completion(result);
                }
                Some(initializer) = self.initializers.recv() => Self::dispatch_lease(&self.shared, &self.plane.drain_tracker, &handle, initializer),
                work = self.receiver.recv() => match work {
                    Some(Work::Tcp(flow, permit, auxiliary)) => {
                        if auxiliary.as_ref().is_some_and(|binding| !binding.is_active()) {
                            drop((flow, permit, auxiliary));
                            continue;
                        }
                        while let Some(result) = self.tcp_tasks.try_join_next() {
                            report_tcp_completion(result);
                        }
                        self.plane.udp_pool.reap_tasks();
                        #[cfg(packet_datapath)]
                        if flow.is_local() {
                            self.dispatch_worker_connection(&handle, flow, permit);
                            continue;
                        }
                        let mut auxiliary = auxiliary;
                        let bare = flow.bare.is_some();
                        let owner = flow.direct_relay_runtime()
                            .filter(|_| !bare && auxiliary.is_none())
                            .and_then(|owner| owner.with_completion_credit(&self.shared.budget));
                        let mut connection = Some((flow, permit));
                        let mut admit = || {
                            let (flow, permit) = connection.take().unwrap();
                            (handle.clone(), TcpAdmissionGuard::new(permit, &self.plane), flow)
                        };
                        let buffers = if bare { 0 } else { crate::relay::COPY_BUFFER_MEMORY + crate::sniffing::SNIFF_MEMORY };
                        let scoped = owner.map(|owner_handle| {
                            self.tcp_tasks.spawn_scoped_with(
                                |registration| {
                                    let (handle, admission, flow) = admit();
                                    async move {
                                        let _admission = admission;
                                        if let Err(error) = handle
                                            .serve_owned_packet_connection(flow, owner_handle, registration)
                                            .await
                                        {
                                            tracing::debug!(%error, "packet TCP endpoint ended");
                                        }
                                    }
                                },
                                buffers,
                            )
                        });
                        let admitted = match scoped {
                            Some(Ok(())) => Ok(()),
                            Some(Err(error)) if error.kind() != io::ErrorKind::OutOfMemory => {
                                Err(error)
                            }
                            _ if auxiliary.is_some() => {
                                self.tcp_tasks
                                    .spawn_scoped_with(
                                        |registration| {
                                            let (handle, admission, flow) = admit();
                                            let auxiliary = auxiliary.take().unwrap();
                                            async move {
                                                let _admission = admission;
                                                if let Err(error) = handle
                                                    .serve_packet_connection(flow, Some((&auxiliary, registration)), None)
                                                    .await
                                                {
                                                    tracing::debug!(%error, "packet TCP endpoint ended");
                                                }
                                            }
                                        },
                                        buffers,
                                    )
                            }
                            _ => {
                                self.tcp_tasks
                                    .spawn_with(
                                        || {
                                            let (handle, mut admission, mut flow) = admit();
                                            async move {
                                                let bare_buffers = if bare {
                                                    let Some(pair) = flow.prepare_bare(&mut admission) else { return };
                                                    Some((pair.0, pair.1.expect("shared sniff credit")))
                                                } else { None };
                                                if let Err(error) = handle.serve_packet_connection(flow, None, bare_buffers).await {
                                                    tracing::debug!(%error, "packet TCP endpoint ended");
                                                }
                                            }
                                        },
                                        buffers,
                                    )
                                    .map(drop)
                            }
                        };
                        if let Err(error) = admitted {
                            let (flow, _) = connection.as_mut().unwrap();
                            if error.kind() == io::ErrorKind::OutOfMemory && !self.shared.is_closing() && auxiliary.as_ref().is_none_or(AuxiliaryWork::is_active) {
                                self.shared.stats.record_tcp_capacity_rejection();
                            }
                            if bare {
                                flow.drop_syn(error.kind() == io::ErrorKind::OutOfMemory && self.shared.admission_open());
                            } else {
                                flow.abort();
                            }
                            tracing::debug!(%error, "packet TCP task admission refused");
                        }
                    }
                    Some(Work::Udp(datagram)) => self.dispatch_datagram(&handle, datagram).await,
                    None => break,
                }
            }
        }
        self.shared.close();
        self.plane.drain_tracker.start_rejecting();
        if let Some(listener) = &dns_listener {
            listener.stop_accepting();
        }
        self.plane.publish_phase(if failure.is_some() {
            super::EnginePhase::Failed
        } else {
            super::EnginePhase::Draining
        });
        if self.shared.reversible() {
            self.plane.autonomous_plane = false;
            self.plane.alive_set.set_auto_probe_enabled(false).await;
            if let Some(subscriptions) = &self.plane.subscriptions
                && let Err(error) = subscriptions.set_active(false).await
            {
                failure.get_or_insert(error);
            }
            let udp = self.plane.stop_udp_warm_coordinator().await;
            let selector = self.plane.stop_selector_warm_coordinator().await;
            if !udp || !selector {
                failure.get_or_insert_with(|| anyhow::anyhow!("packet warmer cleanup failed"));
            }
            let registry = self.plane.published.load().runtime_registry.clone();
            registry.stop_background_dials().await;
            self.plane.command_rx = commands.take();
        } else if let Some(mut commands) = commands.take() {
            commands.close();
            // Pre-close permits must relinquish their acknowledgements too.
            while let Some(command) = commands.recv().await {
                if !self.shared.fatal_control.load(Ordering::Acquire) {
                    let _ = maintenance::handle_command(&mut self.plane, command).await;
                }
            }
        }
        self.shared.commands_closed.finish(true);
        self.receiver.close();
        self.initializers.close();
        // Pre-close permits can still publish FlowIo; drain them before joining scopes.
        while self.receiver.recv().await.is_some() {}
        while self.initializers.recv().await.is_some() {}
        self.tcp_tasks.abort_all();
        while let Some(result) = self.tcp_tasks.join_next().await {
            report_tcp_completion(result);
        }
        let shutdown = self.plane.udp_pool.shutdown().await;
        if !shutdown.joined {
            failure.get_or_insert_with(|| anyhow::anyhow!("packet UDP tasks did not join"));
        }
        self.plane.retirement.sink.lock().take();
        if let Err(error) = removals.await {
            failure.get_or_insert(error.into());
        }
        // The supervisor is already funded; admission failure cannot drop these owners.
        // Retain opaque panic payloads until every other original owner has joined too.
        let mut panics: OwnerPanics = std::array::from_fn(|_| None);
        let driven = self
            .driven
            .then_some(&self.shared)
            .zip(fallback_fatal.as_ref());
        join_unadmitted(self.owners.drain(..), driven, &mut panics, &mut failure).await;
        while let Some(result) = self.scope_tasks.join_next().await {
            if let Err(error) = result {
                failure.get_or_insert(error.into());
            }
        }
        // An abandonment recorded behind a winning close is still a failed outcome.
        while let Ok(error) = failures.try_recv() {
            failure.get_or_insert(error);
        }
        if let Some(listener) = &mut dns_listener
            && let Err(error) = listener.abort_and_join().await
        {
            failure.get_or_insert(error);
        }
        if let Err(error) = maintenance.abort_and_join().await {
            failure.get_or_insert(error);
        }
        #[cfg(all(test, feature = "embedded", packet_datapath))]
        if PANIC_SUPERVISOR_TEARDOWN.swap(false, Ordering::AcqRel) {
            panic!("injected packet supervisor teardown panic");
        }
        #[cfg(all(feature = "embedded", packet_datapath))]
        if let Some(session) = self.plane.embedded.as_mut() {
            if authorizations.is_some() {
                session.authorizations = authorizations;
            }
            self.plane.udp_pool = Arc::clone(&session.standby_udp);
            self.plane.install_node_death_callback();
            self.plane.drain_tracker.stop_rejecting();
            if !shutdown.graceful {
                failure.get_or_insert_with(|| anyhow::anyhow!("packet UDP cleanup failed"));
            }
            return (self.plane, failure.map_or(Ok(()), Err));
        }
        let result = maintenance::shutdown(&mut self.plane, failure, Some(shutdown)).await;
        drop(panics);
        (self.plane, result)
    }

    #[cfg(packet_datapath)]
    fn dispatch_worker_connection(
        &mut self,
        handle: &ControlPlaneHandle,
        flow: FlowIo,
        permit: OwnedSemaphorePermit,
    ) {
        let mut pending = Some((flow, permit));
        let result = (|| {
            let stream = &pending.as_ref().unwrap().0;
            let credits = if stream.bare.is_some() {
                None
            } else {
                let completion = stream.worker_completion_credit().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::OutOfMemory, "packet TCP completion capacity")
                })?;
                // Reserve the ordinary copy path before transferring the dialed socket.
                let copy =
                    stream.reserve_memory(crate::control::netstack::remote::LOOKAHEAD_MEMORY)?;
                #[cfg(all(test, target_os = "linux"))]
                worker_copy_tests::observe(&copy);
                Some((completion, copy))
            };
            self.tcp_tasks.spawn_scoped_with(
                |registration| {
                    let (mut flow, permit) = pending.take().unwrap();
                    let completions = self.direct_completions.clone();
                    let mut admission = TcpAdmissionGuard::new(permit, &self.plane);
                    let handle = handle.clone();
                    async move {
                        let credits = match credits {
                            Some((completion, copy)) => (Some(completion), copy),
                            None => {
                                let Some((copy, None)) = flow.prepare_bare(&mut admission) else {
                                    return;
                                };
                                (None, copy)
                            }
                        };
                        if let Err(error) = handle
                            .serve_worker_packet_connection(
                                flow,
                                credits,
                                registration,
                                completions,
                                admission,
                            )
                            .await
                        {
                            tracing::debug!(%error, "packet TCP endpoint ended");
                        }
                    }
                },
                0,
            )
        })();
        if let Err(error) = result {
            if error.kind() == io::ErrorKind::OutOfMemory && !self.shared.is_closing() {
                self.shared.stats.record_tcp_capacity_rejection();
            }
            let flow = &mut pending.as_mut().unwrap().0;
            if flow.bare.is_some() {
                flow.drop_syn(
                    error.kind() == io::ErrorKind::OutOfMemory && self.shared.admission_open(),
                );
            } else {
                flow.abort();
            }
            tracing::debug!(%error,"packet TCP task admission refused");
        }
    }

    async fn dispatch_datagram(&self, handle: &ControlPlaneHandle, datagram: Datagram) {
        // UID latency must not serialize the supervisor's TCP, UDP and command queues.
        #[cfg(all(feature = "embedded", packet_datapath))]
        if self.shared.bare {
            let shared = self.shared.clone();
            let drain = self.plane.drain_tracker.clone();
            let handle = handle.clone();
            self.shared.udp_pool.spawn_slow_path(async move {
                Self::route_datagram(&shared, &drain, &handle, datagram).await;
            });
            return;
        }
        Self::route_datagram(&self.shared, &self.plane.drain_tracker, handle, datagram).await;
    }

    async fn route_datagram(
        shared: &Shared,
        drain: &Arc<super::DrainTracker>,
        handle: &ControlPlaneHandle,
        datagram: Datagram,
    ) {
        if datagram
            .auxiliary
            .as_ref()
            .is_some_and(|binding| !binding.is_active())
        {
            return;
        }
        let Datagram {
            auxiliary,
            scope,
            source,
            destination,
            dscp,
            bytes,
            routing,
            source_work,
            #[cfg(target_os = "linux")]
            query,
        } = datagram;
        let pool = &handle.udp_pool;
        let packet_source = Some(&source_work);
        let input = super::udp_ingress::IngressDatagram {
            source,
            destination,
            payload: &bytes,
            packet_source,
        };
        let epoch = pool.initialization_epoch();
        let mut captured = routing.map(EndpointAdmission::into_snapshot);
        let mut prepared = None;
        let lineage = packet_source
            .and_then(SourceWork::optional_context)
            .map(|source| source.lineage);
        let intercept = destination.port() == 53;
        // Port 53 still checks each HonkPolicy payload and its route. Only a cold
        // tuple needs a new owner; no shard guard may cross the DNS await.
        #[cfg(all(feature = "embedded", packet_datapath))]
        let (decision, app_owner) = if !shared.bare {
            (None, None)
        } else if let Some(existing) = pool
            .bound_packet(scope, source, destination, lineage)
            .app()
            .cloned()
        {
            (Some(existing), None)
        } else {
            let Some(credit) = shared.budget.reserve(super::uid::app::FLOW_BYTES) else {
                return;
            };
            let routes = &handle.connection_tracker.app_routes;
            let app = tokio::select! {biased;
                () = shared.shutdown.wait() => return,
                app = routes.admit(handle.uid.as_ref(), (17, source, destination)) => app,
            };
            (Some(app.decision.clone()), Some((app, credit)))
        };
        #[cfg(all(feature = "embedded", packet_datapath))]
        if let Some(app_decision) = decision.as_ref().filter(|a| a.direct())
            && shared.is_virtual_dns_ip(destination.ip())
        {
            if destination.port() != 53 {
                if let Some((orig_scope, binding, network, original)) = bytes.bare_original() {
                    source_work.owner().udp_refuse(
                        orig_scope,
                        binding,
                        network,
                        original,
                        honk_netstack::UdpRefuse::PortUnreachable,
                        &shared.shutdown,
                    );
                }
                return;
            }
            if input.validate_dns().is_none() {
                return;
            }
            let Some(udp_permit) = handle.dns_controller.try_acquire_udp_permit() else {
                handle.stats.record_udp_slow_permit_rejected();
                return;
            };
            let Some(response_memory) = shared.budget.reserve(65_536) else {
                return;
            };
            let sender = match source_work
                .owner()
                .datagram_sender_for(destination, source_work.clone())
            {
                Ok(sender) => sender,
                Err(error) => {
                    tracing::debug!(%error, "AppDirect virtual DNS reply source refused");
                    return;
                }
            };
            handle.stats.record_udp_slow_permit_accepted();
            let guard = ConnectionGuard::new(Arc::clone(drain));
            let app_decision = app_decision.clone();
            pool.spawn_slow_path(async move {
                let (_app_owner, _guard, _udp_permit, _response_memory, _source) =
                    (app_owner, guard, udp_permit, response_memory, source_work);
                let _ = app_decision
                    .run(async {
                        let reply = super::dns_control::forward_app_direct_dns(&bytes, false).await;
                        let _ = sender.send_to(&reply, source).await;
                    })
                    .await;
            });
            return;
        }
        #[cfg(all(feature = "embedded", packet_datapath))]
        let intercept = intercept && !decision.as_ref().is_some_and(|a| a.direct());
        let (raw_route, mut evidence) = if intercept {
            let mut observation = input.observe(handle, Some(&shared.budget));
            #[cfg(all(feature = "embedded", packet_datapath))]
            if let Some(decision) = &decision {
                decision.attribute(observation.flow());
            }
            if let Some((process, mark)) = input.packet_source.and_then(SourceWork::packet_input) {
                observation.packet_facts(process, dscp, mark);
            }
            observation.routing_started();
            let snapshot = match captured.as_deref_mut() {
                Some(snapshot) => snapshot,
                None => {
                    let prepare = handle.prepare_packet_routing_snapshot(
                        Some(source_work.owner()),
                        source,
                        destination,
                        "udp",
                        dscp,
                        packet_source,
                        None,
                        (observation.is_recording(), Some(&shared.budget)),
                    );
                    match run_until_auxiliary_pause(auxiliary.as_ref(), prepare).await {
                        Some(Ok(snapshot)) => prepared.insert(snapshot),
                        Some(Err(error)) => {
                            tracing::debug!(%error, "packet DNS policy admission failed");
                            return;
                        }
                        None => {
                            finish_packet_dns(observation.flow(), None);
                            return;
                        }
                    }
                }
            };
            if auxiliary
                .as_ref()
                .is_some_and(|binding| !binding.is_active())
            {
                finish_packet_dns(observation.flow(), None);
                return;
            }
            if snapshot.mode.builtin_outbound() == Some(honk_ebpf_common::OutboundIndex::Block) {
                super::connection::log_udp_blocked(
                    source,
                    destination,
                    &snapshot.mode.name,
                    Some(dscp),
                    "not_required",
                );
                observation.routed(&mut snapshot.decision);
                observation.finish(
                    crate::observe::vocab::ConnectionState::Blocked,
                    "packet_policy_block",
                );
                return;
            }
            if !snapshot.decision.must
                && let Some(validated) = input.validate_dns()
            {
                let flow = observation.into_routed_flow(&mut snapshot.decision);
                // The route is consumed. Its capture credit must not displace the reply or its task.
                drop((captured, prepared));
                let sender = match source_work
                    .owner()
                    .datagram_sender_for(destination, source_work.clone())
                {
                    Ok(sender) => sender,
                    Err(error) => {
                        tracing::debug!(%error, "packet DNS reply source refused");
                        return;
                    }
                };
                let dns = Arc::clone(&handle.dns_controller);
                let Some(response_memory) = shared.budget.reserve(65_536) else {
                    if let Some(flow) = &flow {
                        flow.finish(
                            crate::observe::vocab::ConnectionState::Failed,
                            "packet_memory_capacity",
                        );
                    }
                    return;
                };
                let admission = dns.admit_query_in(true, source_work.owner().project_dns());
                if auxiliary
                    .as_ref()
                    .is_some_and(|binding| !binding.is_active())
                {
                    finish_packet_dns(flow.as_ref(), None);
                    return;
                }
                let observer = flow.as_ref().and_then(|f| {
                    f.observer(handle.published.load().generation, None, "client_dns")
                });
                let audit = dns.dns_audit().begin(&bytes, validated.ingress(), source);
                let admission = match admission {
                    Ok(query) => Ok(query),
                    Err(error) => match error.udp_reply {
                        Some(reply) => Err(reply),
                        None => {
                            if let Some(audit) = audit {
                                audit.discard();
                            }
                            handle.stats.record_udp_slow_permit_rejected();
                            if let Some(flow) = &flow {
                                flow.finish(
                                    crate::observe::vocab::ConnectionState::Failed,
                                    "dns_admission_refused",
                                );
                            }
                            return;
                        }
                    },
                };
                handle.stats.record_udp_slow_permit_accepted();
                let guard = ConnectionGuard::new(Arc::clone(drain));
                pool.spawn_slow_path(async move {
                    #[cfg(all(feature = "embedded", packet_datapath))]
                    let _app_owner = app_owner;
                    let binding = auxiliary.as_ref();
                    let operation = async move {
                        let (_guard, _response, _source) = (guard, response_memory, source_work);
                        #[cfg(target_os = "linux")]
                        let _query = query;
                        match admission {
                            Ok(admission) => {
                                let retired = || binding.is_some_and(|work| !work.is_active());
                                let reply = dns.handle_udp_dns_admitted(
                                    &admission,
                                    &bytes,
                                    (source, destination),
                                    (validated, audit),
                                    async |wire, client, _| sender.send_to(wire, client).await,
                                    &retired,
                                );
                                match observer {
                                    Some(o) => o.scope(reply).await,
                                    None => reply.await,
                                };
                                "dns_query_completed"
                            }
                            Err((runtime, _permit)) => {
                                let started = Instant::now();
                                let response = honk_dns::response::build_dns_refused(&bytes);
                                if let Some(audit) = audit {
                                    audit.finish(&response, None);
                                }
                                let reply = async {
                                    crate::observe::flows::dns::decision(
                                        "rejected",
                                        Some("admission_refused"),
                                    );
                                    if binding.is_some_and(|w| !w.is_active()) {
                                        crate::observe::flows::dns::delivery(
                                            "cancelled",
                                            Some("intentional_retirement"),
                                        );
                                        return;
                                    }
                                    let delivery =
                                        runtime.run_reply(sender.send_to(&response, source)).await;
                                    if binding.is_some_and(|binding| !binding.is_active()) {
                                        crate::observe::flows::dns::delivery(
                                            "cancelled",
                                            Some("intentional_retirement"),
                                        );
                                    } else {
                                        crate::observe::flows::dns::reply_delivery(
                                            &delivery,
                                            response.len(),
                                            "client_send_failed",
                                        );
                                    }
                                };
                                {
                                    let telemetry = crate::observe::DnsTelemetry::new(
                                        &bytes,
                                        validated.ingress(),
                                        observer.is_some()
                                            || dns.dns_service().observer.recording(),
                                    );
                                    let reply = std::pin::pin!(reply);
                                    let reply = crate::observe::flows::dns::client_scope(
                                        &telemetry,
                                        honk_dns::query::DnsRequestMeta::new(
                                            Some(source.ip()),
                                            Some(destination),
                                        )
                                        .with_origin(
                                            honk_dns::query::DnsRequestOrigin::Transparent,
                                        ),
                                        reply,
                                    );
                                    match observer {
                                        Some(observer) => observer.scope(reply).await,
                                        None => reply.await,
                                    }
                                    if binding.is_none_or(AuxiliaryWork::is_active) {
                                        dns.dns_service().observer.observe_client(
                                            &telemetry,
                                            Some(source),
                                            (None, Default::default()),
                                            &response,
                                            started.elapsed(),
                                        );
                                    }
                                }

                                "dns_query_refused"
                            }
                        }
                    };
                    let operation = std::pin::pin!(operation);
                    let reply = std::pin::pin!(run_until_auxiliary_pause(binding, operation));
                    #[cfg(all(feature = "embedded", packet_datapath))]
                    if let Some(decision) = decision {
                        finish_packet_dns(flow.as_ref(), decision.run(reply).await.flatten());
                        return;
                    }
                    finish_packet_dns(flow.as_ref(), reply.await);
                });
                return;
            }
            let raw_route = if snapshot.mode.builtin_outbound()
                == Some(honk_ebpf_common::OutboundIndex::Direct)
            {
                let mark = snapshot.decision.mark.unwrap_or(0);
                if snapshot.decision.must {
                    RawDnsRoute::Direct(mark)
                } else {
                    RawDnsRoute::FallbackDirect(mark)
                }
            } else if snapshot.decision.must {
                RawDnsRoute::Group(snapshot.mode.name.clone())
            } else {
                RawDnsRoute::FallbackGroup(snapshot.mode.name.clone())
            };
            (Some(raw_route), Some((observation, snapshot)))
        } else {
            (None, None)
        };
        let raw_route = raw_route.as_ref().map(RawDnsRoute::as_ref);
        let bound = pool.bound_packet(scope, source, destination, lineage);
        #[cfg(all(feature = "embedded", packet_datapath))]
        if let (Some(old), None) = (&decision, &app_owner)
            && !bound.app().is_some_and(|current| Arc::ptr_eq(old, current))
        {
            return; // A delayed packet cannot create or join a replacement incarnation.
        }
        let payload = match enqueue_bound_datagram(
            bound,
            DatagramPayload::Funded(bytes),
            raw_route,
            shared.bare.then_some(epoch),
            super::udp_endpoint::queue_now(),
            &handle.stats,
            auxiliary.as_ref(),
        ) {
            Ok(_) => {
                if let Some((mut observation, snapshot)) = evidence {
                    observation.routed(&mut snapshot.decision);
                    if let Some(flow) = observation.flow() {
                        flow.mark_gap(
                            honk_outbound::runtime::flow_observation::GapReason::NotInstrumented,
                        );
                    }
                    let active = auxiliary.as_ref().is_none_or(AuxiliaryWork::is_active);
                    finish_packet_dns(
                        observation.flow(),
                        active.then_some("existing_udp_endpoint"),
                    );
                }
                return;
            }
            Err(payload) => payload,
        };
        let Some(permit) =
            super::udp_ingress::try_admit_udp_slow_path(&handle.stats, &shared.udp_slots)
        else {
            return;
        };
        if let EndpointReservation::Initializing(mut lease) = pool.reserve_payload_or_enqueue_at(
            scope,
            source,
            destination,
            payload,
            raw_route,
            crate::ebpf::UdpFlowOwner::packet(),
            epoch,
            permit,
            super::udp_endpoint::queue_now(),
            &handle.stats,
            Some(source_work),
        ) {
            let observation = evidence.take().map(|(o, _)| o);
            lease.packet_routing = match prepared {
                Some(snapshot) => match EndpointAdmission::new(snapshot, &shared.budget) {
                    Ok(admission) => Some(admission.into_snapshot()),
                    Err(error) => {
                        tracing::debug!(%error, "packet UDP routing snapshot admission refused");
                        return;
                    }
                },
                None => captured,
            };
            lease.packet_dscp = Some(dscp);
            lease.packet_observation = observation;
            #[cfg(all(feature = "embedded", packet_datapath))]
            if let Some((app, _credit)) = app_owner
                && !lease.bind_app(app)
            {
                return;
            }
            Self::dispatch_lease(
                shared,
                drain,
                handle,
                QueuedInitializer { lease, auxiliary },
            );
        } else if auxiliary.as_ref().is_some_and(|b| !b.is_active())
            && let Some((observation, _)) = evidence
        {
            finish_packet_dns(observation.flow(), None);
        }
    }

    fn dispatch_lease(
        shared: &Shared,
        drain: &Arc<super::DrainTracker>,
        handle: &ControlPlaneHandle,
        initializer: QueuedInitializer,
    ) {
        if initializer
            .auxiliary
            .as_ref()
            .is_some_and(|binding| !binding.is_active())
        {
            if let Some(observation) = &initializer.lease.packet_observation {
                finish_packet_dns(observation.flow(), None);
            }
            return;
        }
        let QueuedInitializer { auxiliary, lease } = initializer;
        let handle = handle.clone();
        let guard = ConnectionGuard::new(Arc::clone(drain));
        #[cfg(all(feature = "embedded", packet_datapath))]
        let bare = shared.bare;
        shared.udp_pool.spawn_slow_path(async move {
            let _binding = auxiliary;
            let _guard = guard;
            #[cfg(all(feature = "embedded", packet_datapath))]
            if bare {
                if lease.app().is_none() {
                    let tuple = (17, lease.client_addr(), lease.original_dst());
                    let app = tokio::select! {biased;
                        () = lease.wait_cancellation() => return,
                        app = handle.connection_tracker.app_routes.admit(handle.uid.as_ref(), tuple) => app,
                    };
                    if !lease.bind_app(app) {
                        return;
                    }
                }
                if lease.app().is_some_and(|a| a.direct())
                    && super::connection::is_virtual_dns_ip(&handle.virtual_dns_ips, lease.original_dst().ip())
                {
                    return;
                }
            }
            if let Err(error) = handle.serve_udp_connection(lease).await {
                tracing::debug!(%error, "packet UDP endpoint ended");
            }
        });
    }
}

fn finish_packet_dns(
    flow: Option<&Arc<crate::observe::flows::FlowGuard>>,
    completed: Option<&'static str>,
) {
    if let Some(flow) = flow {
        flow.finish(
            crate::observe::vocab::ConnectionState::Closed,
            completed.unwrap_or("intentional_retirement"),
        );
    }
}

mod maintenance;
mod realm;

#[cfg(all(test, target_os = "linux"))]
#[path = "packet_endpoint/tests/worker_copy.rs"]
pub(super) mod worker_copy_tests;

#[cfg(test)]
pub(in crate::control) mod tests;
