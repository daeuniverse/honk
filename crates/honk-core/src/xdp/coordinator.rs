use super::*;
use crate::control::{ShutdownIntent, TASK_BOOKKEEPING};
use futures::FutureExt as _;
use honk_io::epoll::{FD_BYTES, WATCH_BYTES};
use honk_xsk::{TopologyDrain, rtnl::drain_sync};
use std::{mem::ManuallyDrop, panic::AssertUnwindSafe};
use tokio::task::JoinHandle;

pub(super) fn register_readable(fd: OwnedFd) -> io::Result<tokio::io::unix::AsyncFd<OwnedFd>> {
    // SAFETY: the owned duplicate has a stable fd until this registration ends.
    unsafe { tokio::io::unix::AsyncFd::register_with_interest(fd, tokio::io::Interest::READABLE) }
        .map_err(|error| error.into_parts().1)
}

const _: fn() = || {
    fn assert_send_static<T: Send + 'static>() {}
    assert_send_static::<GatewayMaintenance>();
};

pub(super) struct CaptureInput {
    pub(super) plane: ControlPlane,
    pub(super) prepared: PreparedRuntime,
    pub(super) admission: Arc<AtomicBool>,
    pub(super) pname_support: crate::ebpf::PnameSupportCell,
}

pub(super) fn capture_task_bytes(
    infos: &[DeviceInfo],
    realms: usize,
    aux: usize,
    workers: u8,
) -> Option<usize> {
    fn future_bytes<F: Future>(_: fn(CaptureInput) -> F) -> usize {
        size_of::<F>()
    }
    let w = usize::from(workers);
    let base = future_bytes(drive_capture)
        + 2 * TASK_BOOKKEEPING
        + size_of::<JoinHandle<CoordinatorOutput>>()
        + size_of::<JoinHandle<MaintenanceOutput>>()
        + size_of::<AsyncFd<OwnedFd>>()
        + size_of::<GatewayMaintenance>()
        + WATCH_BYTES
        + FD_BYTES;
    let bytes = [
        (
            aux,
            size_of::<tcx_aux::PreparedAux>()
                + size_of::<(PacketRealm, Vec<crate::control::netstack::PacketOwner>)>(),
        ),
        (
            realms,
            size_of::<PhysicalRealmMeta>()
                + size_of::<RealmPlan>()
                + w * (size_of::<Realm>()
                    + size_of::<PacketDriver>()
                    + size_of::<(PacketScope, crate::control::netstack::PacketOwner)>()),
        ),
        (
            infos.len(),
            size_of::<ControlDevice>()
                + size_of::<(Arc<DeviceInfo>, Arc<honk_xsk::ProgramQueueMaps>, Instant)>()
                + w * size_of::<worker::WorkerDevice>(),
        ),
        (
            w,
            size_of::<Vec<worker::WorkerDevice>>() + size_of::<Vec<Realm>>() + 4 * TASK_BOOKKEEPING,
        ),
    ]
    .into_iter()
    .try_fold(base, |sum, (n, size)| sum.checked_add(n.checked_mul(size)?))?;
    infos.iter().try_fold(bytes, |sum, info| {
        sum.checked_add(
            2usize
                .checked_mul(info.queues.len())?
                .checked_mul(size_of::<Queue>())?,
        )?
        .checked_add(info.name.capacity())?
        .checked_add(
            info.queues
                .capacity()
                .checked_add(info.upper_ifindices.capacity())?
                .checked_mul(size_of::<u32>())?,
        )?
        .checked_add(realms.checked_mul(w)?.checked_mul(size_of::<usize>())?)
    })
}

impl GatewayMaintenance {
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

    fn revalidate_gateway_zones(&mut self) -> anyhow::Result<()> {
        let result = self.zones.revalidate(&self.polling_budget);
        gateway_zone_revalidation(result, self.zones.notrack_seen(), &self.diagnostics)
    }
    fn maintain_gateway(&mut self, now: Instant) -> Result<(), MaintenanceError> {
        if now.duration_since(self.gateway_maintenance_checked) < Duration::from_secs(1) {
            return Ok(());
        }
        self.revalidate_gateway_zones()?;
        self.refresh_local_addresses()
            .map_err(MaintenanceError::AddressRefresh)?;
        self.collect_holds()?;
        self.gateway_maintenance_checked = now;
        Ok(())
    }

    fn collect_holds(&mut self) -> anyhow::Result<()> {
        let now_ns = polling::clock::monotonic_ns()?;
        ensure!(
            self.gateway_maps.lookup_errors()? == 0,
            "conntrack lookup contract failure"
        );
        let scopes = &self.realm_scopes;
        let endpoints = &self.endpoints;
        self.gateway.maintain_holds(
            &mut self.hold_collector,
            now_ns,
            &self.workers,
            &mut |key| {
                let Some(&scope) = scopes.get(&key.realm_id) else {
                    return true;
                };
                retains_gateway_key(endpoints, scope, key)
            },
        )?;
        Ok(())
    }

    fn next_due(&self) -> Instant {
        let interval = LINK_CHECK_INTERVAL;
        self.device_checks
            .iter()
            .filter(|(info, _, _)| info.vlan_metadata)
            .map(|(_, _, last)| *last + interval)
            .chain((!self.device_checks.is_empty()).then_some(self.link_check_at))
            .fold(self.gateway_maintenance_checked + interval, Instant::min)
    }

    fn current_topology(&mut self) -> io::Result<TopologyDrain> {
        self.gateway.validate_programs(|programs| {
            for &(index, id) in programs {
                self.topology.expect_program(index, id);
            }
            self.topology.check()
        })
    }

    fn step(&mut self) -> Result<bool, MaintenanceError> {
        use nix::{
            errno::Errno,
            sys::socket::{MsgFlags, recv},
        };
        // A timer and RTNL readiness may arrive in either order. Peek on the actual subscription:
        // only a queued notification needs the full generation-locked topology check.
        let dirty = loop {
            match recv(
                self.topology.as_raw_fd(),
                &mut [0],
                MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_PEEK,
            ) {
                Err(Errno::EINTR) => continue,
                Err(Errno::EAGAIN) => break false,
                Err(error) => {
                    return Err(MaintenanceError::TopologyLost(
                        io::Error::from(error).into(),
                    ));
                }
                Ok(_) => break true,
            }
        };
        let now = Instant::now();
        let mut more = false;
        if dirty {
            self.pending_address_dirty |= match self
                .current_topology()
                .map_err(|e| MaintenanceError::TopologyLost(e.into()))?
            {
                TopologyDrain::Drained(d) => d,
                TopologyDrain::More(d) => {
                    more = true;
                    d
                }
            };
            self.link_check_at = Instant::now() + LINK_CHECK_INTERVAL;
        } else if !self.device_checks.is_empty() && now >= self.link_check_at {
            standby_identity(self.gateway.verify_link_fds())?;
            self.link_check_at = Instant::now() + LINK_CHECK_INTERVAL;
        }
        for (info, maps, checked) in &mut self.device_checks {
            if info.vlan_metadata {
                check_metadata(checked, now, &info.name, || maps.metadata_failures())?;
            }
        }
        if !more && std::mem::take(&mut self.pending_address_dirty) {
            self.refresh_local_addresses()
                .map_err(MaintenanceError::AddressRefresh)?;
        }
        self.maintain_gateway(now)?;
        Ok(more)
    }
}

impl From<anyhow::Error> for MaintenanceError {
    fn from(error: anyhow::Error) -> Self {
        Self::Fatal(error)
    }
}

pub(super) const GATEWAY_ZONE_REVALIDATION: &str = "XDP gateway conntrack-zone revalidation";

pub(super) fn gateway_zone_revalidation(
    result: io::Result<()>,
    notrack_seen: bool,
    diagnostics: &Diagnostics,
) -> anyhow::Result<()> {
    // A notification can supply evidence before a hard inventory failure.
    if notrack_seen {
        diagnostics.set_notrack_observed();
    }
    result.context(GATEWAY_ZONE_REVALIDATION)
}

pub(super) fn standby_identity(result: io::Result<()>) -> Result<(), MaintenanceError> {
    result
        .context(STANDBY_LINK_CHECK)
        .map_err(MaintenanceError::TopologyLost)
}

impl MaintenanceError {
    pub(super) fn apply(self, lost: &mut bool, abandon: impl FnOnce()) -> anyhow::Error {
        match self {
            Self::TopologyLost(error) => {
                *lost = true;
                abandon();
                error
            }
            Self::AddressRefresh(error) => {
                abandon();
                error
            }
            Self::Fatal(error) => error,
        }
    }
}

fn check_metadata(
    checked: &mut Instant,
    now: Instant,
    name: &str,
    read: impl FnOnce() -> io::Result<u64>,
) -> anyhow::Result<()> {
    if now.saturating_duration_since(*checked) < Duration::from_secs(1) {
        return Ok(());
    }
    *checked = now;
    let failures = read().with_context(|| format!("XDP device {name} capture metadata counter"))?;
    ensure!(
        failures == 0,
        "XDP device {name} cannot carry capture metadata (bpf_xdp_adjust_meta unsupported); capture failed closed"
    );
    Ok(())
}

impl Coordinator {
    fn record_error(&mut self, error: MaintenanceError) -> anyhow::Error {
        error.apply(&mut self.topology_lost, || {
            self.devices
                .iter_mut()
                .for_each(|d| d.vlan_offload.abandon())
        })
    }

    fn reclaim(
        &mut self,
        result: Result<MaintenanceOutput, tokio::task::JoinError>,
    ) -> anyhow::Result<()> {
        let (maintenance, result) =
            result.context("XDP maintenance job lost; actual ownership retained")?;
        self.maintenance = Some(maintenance);
        self.topology_dirty |= result.map_err(|error| self.record_error(error))?;
        Ok(())
    }

    pub(super) fn poll_active_failure(&mut self, cx: &mut Context<'_>) -> Poll<anyhow::Error> {
        if let Poll::Ready(error) = self.workers.poll_worker_failure(cx) {
            return Poll::Ready(error);
        }
        if self.workers.was_activated()
            && self.closing.is_none()
            && !self.admission.load(Ordering::SeqCst)
        {
            return Poll::Ready(
                self.gateway
                    .capture_error()
                    .map(anyhow::Error::from)
                    .unwrap_or_else(|| anyhow::anyhow!("XDP publication admission closed")),
            );
        }
        Poll::Pending
    }

    pub(super) async fn run_active(
        &mut self,
        owner: &mut PacketEndpointOwner,
        shutdown: &ShutdownIntent,
    ) -> anyhow::Result<Option<EndpointJoin>> {
        let mut changed = std::pin::pin!(self.publication.notification());
        let mut timer = std::pin::pin!(None);
        loop {
            tokio::select! {
                biased;
                () = shutdown.wait() => return Ok(None),
                joined = poll_fn(|cx| owner.poll_join_plane(cx)) => return Ok(Some(joined)),
                result = poll_fn(|cx| self.poll_maintenance(cx,changed.as_mut(),timer.as_mut())) => result?,
            }
        }
    }

    pub(super) fn poll_maintenance(
        &mut self,
        cx: &mut Context<'_>,
        mut changed: Pin<&mut tokio::sync::futures::OwnedNotified>,
        mut timer: Pin<&mut Option<tokio::time::Sleep>>,
    ) -> Poll<anyhow::Result<()>> {
        if let Poll::Ready(error) = self.poll_active_failure(cx) {
            return Poll::Ready(Err(error));
        }
        let revision = self.publication.poll_revision(changed.as_mut(), cx);
        if revision != self.last_revision {
            self.last_revision = revision;
            self.workers.wake_all();
        }
        if !self.topology_dirty
            && let Poll::Ready(ready) = self
                .topology_watch
                .as_ref()
                .expect("final topology registration")
                .poll_read_ready(cx)
        {
            match ready {
                Ok(mut guard) => guard.clear_ready(),
                Err(error) => {
                    return Poll::Ready(Err(
                        self.record_error(MaintenanceError::TopologyLost(error.into()))
                    ));
                }
            }
            self.topology_dirty = true;
        }
        if let Some(job) = &mut self.maintenance_inflight {
            let out = std::task::ready!(Pin::new(job).poll(cx));
            self.maintenance_inflight.take();
            self.reclaim(out)?;
        }
        let m = self.maintenance.as_ref().expect("one maintenance owner");
        let now = Instant::now();
        if !self.topology_dirty
            && poll_deadline(timer.as_mut(), Some(m.next_due()), now, cx).is_pending()
        {
            return Poll::Pending;
        }
        if now >= m.gateway_maintenance_checked + LINK_CHECK_INTERVAL {
            self.sample_worker_pressure();
        }
        self.topology_dirty = false;
        let mut m = ManuallyDrop::new(self.maintenance.take().unwrap());
        self.maintenance_inflight = Some(tokio::task::spawn_blocking(move || {
            let outcome = m.step();
            (ManuallyDrop::into_inner(m), outcome)
        }));
        Poll::Ready(anyhow::Ok(()))
    }

    fn relay_candidates(&self) -> impl Iterator<Item = (&PacketRealm, usize, &DeviceInfo)> {
        self.physical_realms
            .iter()
            .filter(|meta| !meta.local)
            .filter_map(|meta| {
                let realm = self
                    .endpoints
                    .realm(meta.scope)
                    .expect("prepared physical realm");
                let info = &*self.devices[meta.device].info;
                direct_relay_eligible(
                    self.workers.workers,
                    realm.owners().len(),
                    meta.members,
                    info.direct_relay_physical,
                )
                .then_some((realm, meta.members, info))
            })
    }
    pub(super) fn activate_capture(
        &self,
        shutdown: &crate::control::ShutdownIntent,
    ) -> anyhow::Result<()> {
        self.workers.activate(
            shutdown,
            &self.endpoints,
            self.relay_candidates()
                .map(|(packet, members, info)| (packet, members, info.supports_direct_relay_now())),
        )
    }
    fn sample_worker_pressure(&self) {
        let mut pressure = [0u64; 3];
        for owner in &self.physical_realms {
            if let Some(realm) = self.endpoints.realm(owner.scope) {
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
    }
    async fn withdraw_xsks(
        &mut self,
        backend: &Backend,
        unregister_deadline: Instant,
    ) -> anyhow::Result<()> {
        let mut failure = if self.topology_lost {
            Some(anyhow::anyhow!("physical XDP topology lost before drain"))
        } else {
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
            tokio::time::timeout_at(unregister_deadline.into(), unregister)
                .await
                .context("gateway publisher busy at physical detach deadline")
                .and_then(|result| result)
                .err()
        };
        for device in &mut self.devices {
            if let Some(link) = &device.attachment {
                let verified = device
                    .unpublished_programs()
                    .and_then(|programs| link.verify(programs.discover_prog_id()));
                fold_capture_result(&mut failure, verified.map_err(Into::into));
            }
            for id in &device.info.queues {
                fold_capture_result(
                    &mut failure,
                    device.queue_maps.delete_xsk(*id).map_err(Into::into),
                );
            }
        }
        failure.map_or(Ok(()), Err)
    }

    pub(super) async fn close_capture(&mut self, backend: &Backend) -> anyhow::Result<()> {
        let started = Instant::now();
        self.closing = Some((started, false));
        let shutdown = self.maintenance_inflight.as_mut();
        let result =
            fence_and_reclaim(self.workers.as_ref(), || self.gateway.stop_dns(), shutdown).await;
        self.maintenance_inflight.take();
        let mut failure = result.and_then(|result| self.reclaim(result).err());
        if self.maintenance.is_none() && failure.is_none() {
            failure = Some(anyhow::anyhow!(
                "lost XDP maintenance owner cannot be reclaimed"
            ));
        }
        self.grants.clear();
        self.realm_sets.clear();
        self.aux_startup.clear();
        *self.pname_support.write() = crate::ebpf::PnameSupport::Unavailable;
        self.diagnostics.lifecycle(Lifecycle::Closing);
        if !self.workers.was_activated() {
            fold_capture_result(
                &mut failure,
                worker::Worker::stop_and_join(
                    &self.workers,
                    &mut self.worker_threads,
                    &mut self.rollback_queues,
                    true,
                    started,
                    &mut self.closing.as_mut().unwrap().1,
                )
                .await,
            );
        }
        let window =
            physical_drain_window(async |deadline| self.withdraw_xsks(backend, deadline).await)
                .await;
        let result = match window {
            Ok(window) => {
                let deadline = window.deadline();
                let ids = self.worker_threads.iter().map(|worker| worker.owner_id);
                let w = self.workers.workers;
                drain_live_and_rollback(
                    &self.workers,
                    ids.clone(),
                    deadline,
                    (!self.rollback_queues.is_empty()).then_some(|| {
                        close_and_drain_rollback_ports(&mut self.rollback_queues, w, deadline)
                    }),
                )
                .await
                .unwrap_or_else(|elapsed| {
                    let queues = self.rollback_queues.iter().flatten().flat_map(|d| {
                        d.queues
                            .iter()
                            .map(move |q| (d.info.name.as_str(), q.id, q.io.tx_descriptor_counts()))
                    });
                    Err(window.timeout(elapsed, &self.workers, ids, queues))
                })
            }
            Err(error) => Err(error),
        };
        fold_capture_result(&mut failure, result);
        if failure.is_some() {
            self.workers.close();
        }
        fold_capture_result(&mut failure, self.gateway.detach_all().map_err(Into::into));
        for device in self.devices.iter_mut().rev() {
            if let Some(link) = device.attachment.take() {
                fold_capture_result(&mut failure, link.detach().map_err(Into::into));
            }
        }
        self.endpoints.close();
        failure.map_or(Ok(()), Err)
    }

    pub(super) async fn join_endpoints(
        &mut self,
        owner: &mut PacketEndpointOwner,
    ) -> anyhow::Result<EndpointJoin> {
        let (started, warned) = self.closing.as_mut().expect("capture fenced");
        join_endpoints(
            owner,
            |cx| self.workers.poll_worker_failure(cx),
            *started,
            warned,
        )
        .await
    }

    pub(super) async fn finish(&mut self, backend: &Backend) -> anyhow::Result<()> {
        let (started, warned) = self.closing.as_mut().expect("capture fenced");
        let mut result = None;
        if let Some(aux) = self.workers.auxiliary.get() {
            fold_capture_result(&mut result, aux.join().await);
        }
        worker::Worker::stop_and_join(
            &self.workers,
            &mut self.worker_threads,
            &mut self.rollback_queues,
            false,
            *started,
            warned,
        )
        .await?;
        ensure!(
            self.rollback_queues.is_empty(),
            "physical XDP owners did not return terminal sockets"
        );
        for device in &mut self.devices {
            fold_capture_result(
                &mut result,
                device.vlan_offload.restore().map_err(Into::into),
            );
        }
        self.sample_worker_pressure();
        self.diagnostics.lifecycle(Lifecycle::Closed);
        fold_capture_result(&mut result, backend.write().await.cleanup().await);
        tracing::info!("XDP admission closed; UMEM retained until process exit");
        self.finished = true;
        result.map_or(Ok(()), Err)
    }
}

pub(super) async fn fence_and_reclaim<F: Future + Unpin>(
    workers: &worker::Shared,
    stop_dns: impl FnOnce(),
    maintenance: Option<&mut F>,
) -> Option<F::Output> {
    if let Some(aux) = workers.auxiliary.get() {
        aux.stop();
    }
    workers.begin_close();
    stop_dns();
    match maintenance {
        Some(job) => Some(job.await),
        None => None,
    }
}

pub(super) async fn drain_live_and_rollback(
    workers: &worker::Shared,
    live: impl Iterator<Item = usize> + Clone,
    deadline: Instant,
    mut rollback: Option<impl FnMut() -> anyhow::Result<bool>>,
) -> Result<anyhow::Result<()>, tokio::time::error::Elapsed> {
    workers.quiesce(live.clone(), deadline);
    drain_before_detach(
        deadline,
        || rollback.as_mut().map_or(Ok(false), |drain| drain()),
        poll_fn(|cx| workers.poll_quiesced(cx, live.clone())),
    )
    .await
}

pub(super) fn close_and_drain_rollback_ports(
    groups: &mut Vec<Vec<worker::WorkerDevice>>,
    workers: u8,
    deadline: Instant,
) -> anyhow::Result<bool> {
    let mut pending = false;
    for device in groups.iter_mut().flatten() {
        for q in &mut device.queues {
            let port = &mut q.io;
            port.close();
            let completed = port.complete(|done| release_completed_on(&mut [], done));
            let (_, debt) = drain_queue_tx(
                worker::queue_owner(q.id, usize::from(workers)),
                &device.info.name,
                device.info.ifindex,
                q.id,
                completed,
                port.tx_descriptor_counts(),
                || {
                    if Instant::now() < deadline {
                        port.kick_outstanding_tx()
                    } else {
                        Ok(())
                    }
                },
            )?;
            pending |= debt;
            ensure!(
                debt || port.drain_state().ready_for_backend_teardown(),
                "rollback Port still has non-TX ownership"
            );
        }
    }
    if !pending {
        for d in groups.iter_mut().flatten() {
            for q in &mut d.queues {
                q.io.close_socket();
            }
        }
        groups.clear();
    }
    Ok(pending)
}

impl CaptureInput {
    pub(super) async fn start(
        self,
        capture: &mut Option<(Arc<worker::Shared>, PacketEndpoints)>,
    ) -> (
        Option<ControlPlane>,
        anyhow::Result<(Coordinator, PacketEndpointOwner)>,
    ) {
        let Self {
            plane,
            mut prepared,
            admission,
            pname_support,
        } = self;
        let (publication, process) = plane
            .polling_runtime()
            .expect("validated XDP polling consumer");
        let shutdown = plane.shutdown_intent();
        plane
            .stats_handle()
            .install_xdp(prepared.diagnostics.clone());
        let total_local = prepared
            .scope_pairs
            .iter()
            .filter(|(realm, _)| realm.local_eligible())
            .map(|(_, owners)| owners.len())
            .sum();
        let budget = &prepared.polling_budget;
        let capacity = plane.packet_udp_capacity(budget.limit(), budget.limit() - budget.used());
        let (plane, result) = PacketEndpoints::start_driven_reclaim(
            plane,
            std::mem::take(&mut prepared.scope_pairs),
            capacity,
            prepared.dns_bind.take(),
            ScopeId::HOST,
        )
        .await;
        let (endpoints, owner, mut drivers) = match result {
            Ok(started) => started,
            Err(error) => {
                prepared.diagnostics.lifecycle(Lifecycle::FailedRetained);
                return (plane, Err(error));
            }
        };
        let workers = &prepared.workers;
        let devices = &mut prepared.devices;
        *capture = Some((workers.clone(), endpoints.clone()));
        let mut realm_sets: Vec<Vec<Realm>> = (0..workers.workers)
            .map(|_| Vec::with_capacity(prepared.realms.len()))
            .collect();
        let mut physical_realms = Vec::with_capacity(prepared.realms.len());
        for (realm_id, device, link, scope) in prepared.realms {
            // One placement per logical realm and physical member, not per queue.
            let placements = workers.placements();
            let realms_on_device = placements.iter().filter(|p| p.device == device).count();
            let members: Vec<_> = placements
                .iter()
                .filter(|p| p.realm.scope() == scope)
                .map(|p| p.device)
                .collect();
            let realm = endpoints.realm(scope).expect("prepared realm");
            let local = realm.local_eligible();
            let generated = (members.len() == 1)
                .then(|| {
                    generated_layout(
                        link,
                        devices[device]
                            .queues
                            .iter()
                            .any(|q| q.io.tx_registration() == TxRegistration::Registered),
                    )
                })
                .flatten();
            physical_realms.push(PhysicalRealmMeta {
                realm_id,
                scope,
                device,
                members: members.len(),
                target: config::scope_bulk_target(
                    &devices[device].info,
                    members.len(),
                    realms_on_device,
                ),
                bulk_frames: realm.startup_bulk_frames(),
                widened: false,
                local,
            });
            for (id, group) in realm_sets.iter_mut().enumerate() {
                if let Some(i) = drivers
                    .iter()
                    .position(|d| d.scope() == scope && d.worker() == id)
                {
                    group.push(Realm {
                        realm_id,
                        members: members.clone(),
                        device,
                        link,
                        driver: drivers.swap_remove(i),
                        generated,
                        reply_header: None,
                        pending: [None, None],
                    });
                }
            }
        }
        let now = Instant::now();
        let host = !prepared.gateway_maps.host_realms().is_empty();
        let rollback_queues = worker::WorkerDevice::split(devices, usize::from(workers.workers));
        let mut coordinator = Coordinator {
            maintenance: Some(GatewayMaintenance {
                topology: prepared.topology,
                pending_address_dirty: false,
                zones: prepared.zones,
                links: prepared.links,
                local_addresses: prepared.local_addresses,
                local_memory: prepared.local_memory,
                realm_scopes: prepared.realm_scopes,
                gateway: prepared.gateway.clone(),
                gateway_maps: prepared.gateway_maps.clone(),
                endpoints: endpoints.clone(),
                workers: workers.clone(),
                polling_budget: prepared.polling_budget.clone(),
                diagnostics: prepared.diagnostics.clone(),
                hold_collector: Default::default(),
                device_checks: devices
                    .iter()
                    .map(|d| (d.info.clone(), d.queue_maps.clone(), now))
                    .collect(),
                link_check_at: now + LINK_CHECK_INTERVAL,
                gateway_maintenance_checked: now,
            }),
            maintenance_inflight: None,
            topology_watch: None,
            topology_dirty: false,
            topology_lost: false,
            devices: std::mem::take(&mut devices.0),
            capture_plan: Some(prepared.capture_plan),
            capture_plan_memory: Some(prepared.plan_memory),
            _kernel_memory: prepared.kernel_memory,
            gateway: prepared.gateway,
            admission,
            pname_support,
            source_support: prepared.source_support,
            realm_sets,
            physical_realms,
            workers: workers.clone(),
            worker_threads: Vec::with_capacity(prepared.inboxes.len()),
            rollback_queues,
            grants: Vec::with_capacity(prepared.inboxes.len()),
            aux_startup: vec![],
            endpoints,
            shutdown,
            last_revision: publication.revision(),
            publication,
            closing: None,
            finished: false,
            diagnostics: prepared.diagnostics,
            _memory: Some(prepared.memory),
            #[cfg(test)]
            gateway_maps: prepared.gateway_maps,
            #[cfg(all(test, feature = "packet-ebpf"))]
            polling_budget: prepared.polling_budget.clone(),
        };
        for realm in coordinator.realm_sets.iter_mut().flatten() {
            if coordinator
                .endpoints
                .realm(realm.driver.scope())
                .unwrap()
                .local_eligible()
            {
                if let Err(error) = realm.driver.make_local(total_local) {
                    workers.reject_startup(error.into());
                    break;
                }
                if realm.generated.is_some() {
                    realm.driver.enable_generated_udp();
                }
            }
        }
        coordinator.aux_startup = coordinator.start_auxiliary(
            prepared.auxiliary,
            &mut drivers,
            &tokio::runtime::Handle::current(),
        );
        assert!(
            drivers.is_empty(),
            "each prepared scope has one service owner"
        );
        if let Err(error) = coordinator.start_workers(
            prepared.inboxes,
            &prepared.polling_budget,
            prepared.tokio_workers,
            host,
            process,
        ) {
            workers.reject_startup(error.into());
        }
        (plane, Ok((coordinator, owner)))
    }
}

impl Coordinator {
    pub(super) async fn startup(
        &mut self,
        owner: &mut PacketEndpointOwner,
        reclaimed: &mut Option<ControlPlane>,
        backend: &Backend,
        plan: &crate::control::routing_matcher::SharedRoutingPlan,
        generation: &crate::control::PublishedGenerationHandle,
        defer_gateway: bool,
    ) -> anyhow::Result<()> {
        let mut timer = std::pin::pin!(None);
        wait_capture_startup(
            &self.workers,
            true,
            &self.shutdown,
            |cx| owner.poll_ready_with(cx, |plane| *reclaimed = Some(plane)),
            |cx| poll_scopes(&mut self.realm_sets, cx, timer.as_mut()),
        )
        .await?;
        let m = self.maintenance.as_mut().expect("unpublished maintenance");
        m.revalidate_gateway_zones()?;
        let topology =
            CaptureTopology::admit(self.capture_plan.as_ref().unwrap(), &m.polling_budget)?;
        ensure!(
            m.topology.ipv4_broadcasts() == topology.ipv4_broadcasts(),
            "XDP broadcast classification changed before publication"
        );
        self.topology_watch = Some(register_readable(topology.as_fd().try_clone_to_owned()?)?);
        m.topology = topology;
        for device in &mut self.devices {
            let id = device.publish_programs(&self.gateway, m.topology.ipv4_broadcasts())?;
            m.topology.expect_program(device.info.ifindex, id);
        }
        if !defer_gateway {
            let mut backend = backend.write().await;
            self.gateway.prepare_start(&plan.read().plan)?;
            backend.install_gateway(Some(self.gateway.clone()))?;
            self.gateway.commit();
        }
        match drain_sync(
            || m.current_topology(),
            |dirty, d| {
                *dirty |= d;
                false
            },
        ) {
            Ok(dirty) => {
                m.pending_address_dirty |= dirty;
                self.topology_dirty |= m.pending_address_dirty;
            }
            Err(error) => {
                return Err(self.record_error(MaintenanceError::TopologyLost(error.into())));
            }
        }
        *self.pname_support.write() = self.source_support;
        if self.relay_candidates().next().is_some() {
            self.workers
                .prepare_relays(&self.maintenance.as_ref().unwrap().polling_budget)?;
        }
        let wide = self
            .physical_realms
            .iter()
            .any(|r| r.local && r.target >= CAPTURE_WIDE_BULK_FRAMES && r.target > r.bulk_frames);
        worker::StartupGrant::dispatch(
            std::mem::take(&mut self.grants),
            &mut self.realm_sets,
            wide.then_some(|bound: &mut [Vec<Realm>]| {
                for r in self.physical_realms.iter_mut().filter(|r| r.local) {
                    if widen_local_group_across(bound, r.realm_id, r.target) {
                        let first = bound[0]
                            .iter()
                            .find(|owner| owner.realm_id == r.realm_id)
                            .unwrap();
                        r.bulk_frames = first.driver.local_output_window().1;
                        r.widened = true;
                    }
                }
            }),
        )
        .await?;
        poll_fn(|cx| self.workers.all_ready(cx)).await?;
        self.realm_sets.clear();
        self.capture_plan.take();
        self.capture_plan_memory.take();
        for r in &mut self.physical_realms {
            let realm = self.endpoints.realm(r.scope).unwrap();
            let owners = realm.owners().len();
            if !r.local && !self.endpoints.is_closing() && realm.widen_startup_output(r.target) {
                r.bulk_frames = realm.startup_bulk_frames();
                r.widened = true;
            }
            let info = &self.devices[r.device].info;
            tracing::info!(
                realm = r.realm_id, interface = %info.name, owners,
                scope_bulk_frames = r.bulk_frames, widened = r.widened,
                speed_mbps = ?info.speed_mbps, "XDP scope output window"
            );
        }
        if !defer_gateway {
            let shutdown = self.shutdown.clone();
            {
                let mut backend = backend.write().await;
                self.activate_capture(&shutdown)?;
                backend.activate_gateway_start(
                    &self.gateway,
                    plan.read().plan.fingerprint,
                    generation.load().generation,
                )?;
            }
            let aux = std::mem::take(&mut self.aux_startup);
            self.activate_auxiliary(aux, &shutdown).await?;
            self.diagnostics.lifecycle(Lifecycle::Active);
            self.sample_worker_pressure();
        }
        Ok(())
    }
}

fn poll_scopes(
    sets: &mut [Vec<Realm>],
    cx: &mut Context<'_>,
    timer: Pin<&mut Option<tokio::time::Sleep>>,
) -> Poll<()> {
    let now = Instant::now();
    let mut more = false;
    let mut deadline = None;
    for r in sets.iter_mut().flatten() {
        more |= r.driver.service(cx, now);
        if let Some(at) = r.driver.deadline() {
            deadline = Some(deadline.map_or(at, |prev: Instant| prev.min(at)));
        }
    }
    poll_deadline(timer, if more { Some(now) } else { deadline }, now, cx)
}

impl Drop for Coordinator {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let unwind = std::thread::panicking();
        // Runtime cancellation may abandon a live issuer even without a Rust unwind.
        let retain = unwind
            || !self.worker_threads.is_empty()
            || self.maintenance.is_none()
            || self
                .rollback_queues
                .iter_mut()
                .flatten()
                .flat_map(|d| &mut d.queues)
                .any(|q| !q.io.close().ready_for_backend_teardown());
        let mut custody;
        let (devices, realm_sets) = if retain {
            custody = ManuallyDrop::new((
                std::mem::take(&mut self.devices),
                std::mem::take(&mut self.realm_sets),
                std::mem::take(&mut self.grants),
                std::mem::take(&mut self.worker_threads),
                std::mem::take(&mut self.rollback_queues),
                self.maintenance.take(),
                self.maintenance_inflight.take(),
                self._memory.take(),
                std::mem::take(&mut self._kernel_memory),
                self.capture_plan_memory.take(),
                self.endpoints.clone(),
                self.workers.clone(),
            ));
            let (devices, realms, ..) = &mut *custody;
            (devices, realms)
        } else {
            (&mut self.devices, &mut self.realm_sets)
        };
        if let Some(aux) = self.workers.auxiliary.get() {
            failure_step(unwind, "stop auxiliary", || aux.stop());
        }
        self.admission.store(false, Ordering::SeqCst);
        failure_step(unwind, "close workers", || self.workers.close());
        failure_step(unwind, "withdraw process-name support", || {
            *self.pname_support.write() = crate::ebpf::PnameSupport::Unavailable
        });
        failure_step(unwind, "publish failed lifecycle", || {
            self.diagnostics.lifecycle(Lifecycle::FailedRetained)
        });
        failure_step(unwind, "detach gateway", || {
            let _ = self.gateway.detach_all();
        });
        for dev in devices {
            failure_step(unwind, "abandon VLAN offload", || {
                dev.vlan_offload.abandon()
            });
            failure_step(unwind, "drop device attachment", || {
                dev.attachment.take();
            });
        }
        for realms in realm_sets {
            fail_local_applications(realms, unwind);
        }
        failure_step(unwind, "close endpoints", || self.endpoints.close());
    }
}

struct CoordinatorJoin {
    task: Option<JoinHandle<CoordinatorOutput>>,
    shutdown: Arc<ShutdownIntent>,
    workers: Arc<worker::Shared>,
    admission: Arc<AtomicBool>,
}
impl Drop for CoordinatorJoin {
    fn drop(&mut self) {
        if self.task.is_some() {
            self.shutdown.request();
            self.admission.store(false, Ordering::SeqCst);
            self.workers.wake_coordinator();
        }
    }
}

async fn drive_capture(input: CaptureInput) -> CoordinatorOutput {
    let mut capture = None;
    let outcome = AssertUnwindSafe(run_capture(input, &mut capture))
        .catch_unwind()
        .await;
    worker::finish_coordinator(outcome, capture.as_ref()).await
}

async fn run_capture(
    input: CaptureInput,
    capture: &mut Option<(Arc<worker::Shared>, PacketEndpoints)>,
) -> CoordinatorOutput {
    let backend = input.plane.policy_backend_handle();
    let plan = input.plane.active_routing_plan_handle();
    let generation = input.plane.published();
    let shutdown = input.plane.shutdown_intent();
    let (mut plane, result) = input.start(capture).await;
    let (mut coordinator, mut owner) = match result {
        Ok(started) => started,
        Err(error) => return (plane, Err(error)),
    };
    let mut failure = coordinator
        .startup(&mut owner, &mut plane, &backend, &plan, &generation, false)
        .await
        .err();
    let mut joined = if owner.is_joined() {
        Some(plane)
    } else if failure.is_none() {
        tracing::info!(interfaces = coordinator.devices.len(), "XDP datapath ready");
        if let Err(error) =
            libsystemd::daemon::notify(false, &[libsystemd::daemon::NotifyState::Ready])
        {
            tracing::warn!(%error,"sd_notify readiness failed");
        }
        match coordinator.run_active(&mut owner, &shutdown).await {
            Ok(joined) => joined.map(|j| joined_plane(j, &mut failure)),
            Err(error) => {
                failure = Some(error);
                None
            }
        }
    } else {
        None
    };
    let closing = async {
        coordinator.close_capture(&backend).await?;
        if joined.is_none() {
            joined = Some(joined_plane(
                coordinator.join_endpoints(&mut owner).await?,
                &mut failure,
            ));
        }
        coordinator.finish(&backend).await
    }
    .await;
    match closing {
        Err(error) if !coordinator.finished => {
            tracing::error!(%error,"XDP terminal close failed; retaining actual owners until process exit");
            fold_capture_result(&mut failure, Err(error));
            fold_capture_result(&mut failure, owner.fail_control().await);
            coordinator.diagnostics.lifecycle(Lifecycle::FailedRetained);
            std::mem::forget((coordinator, owner, joined));
            (None, Err(failure.unwrap()))
        }
        result => {
            fold_capture_result(&mut failure, result);
            (joined.flatten(), failure.map_or(Ok(()), Err))
        }
    }
}

pub(crate) async fn run(
    plane: ControlPlane,
    admission: Arc<AtomicBool>,
    pname_support: crate::ebpf::PnameSupportCell,
) -> CoordinatorOutput {
    *pname_support.write() = crate::ebpf::PnameSupport::Unavailable;
    let config = plane.published().load().config.clone();
    let prepared = match prepare(&plane, &config, admission.clone()).await {
        Ok(p) => p,
        Err(e) => return (Some(plane), Err(e)),
    };
    let mut join = CoordinatorJoin {
        workers: prepared.workers.clone(),
        admission: admission.clone(),
        shutdown: plane.shutdown_intent(),
        task: Some(
            tokio::runtime::Handle::current().spawn(drive_capture(CaptureInput {
                plane,
                prepared,
                admission,
                pname_support,
            })),
        ),
    };
    let result = join.task.as_mut().unwrap().await;
    join.task.take();
    result.unwrap_or_else(|e| (None, Err(e.into())))
}
