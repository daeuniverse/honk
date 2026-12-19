use super::*;

const JANITOR_INTERVAL: Duration = Duration::from_secs(5);

const ENDPOINT_RELEASED: u8 = 1;
const DRIVER_RELEASED: u8 = 2;

pub(super) struct RetirementIo {
    released: watch::Sender<u8>,
    failed: AtomicBool,
    pub(super) close: Arc<crate::connection_tracker::CloseSignal>,
}

impl RetirementIo {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            released: watch::channel(DRIVER_RELEASED).0,
            failed: AtomicBool::new(false),
            close: crate::connection_tracker::CloseSignal::new(),
        })
    }

    fn release(&self, bit: u8) {
        self.released.send_modify(|released| *released |= bit);
    }

    pub(super) fn start_driver(self: &Arc<Self>) -> DriverIoGuard {
        self.released
            .send_modify(|released| *released &= !DRIVER_RELEASED);
        DriverIoGuard {
            io: Arc::clone(self),
            completed: false,
        }
    }

    async fn wait(&self) -> bool {
        let mut receiver = self.released.subscribe();
        tokio::time::timeout(
            DRIVER_SHUTDOWN_TIMEOUT,
            receiver.wait_for(|released| *released == (ENDPOINT_RELEASED | DRIVER_RELEASED)),
        )
        .await
        .is_ok_and(|result| result.is_ok())
            && !self.failed.load(Ordering::Acquire)
    }
}

// Last endpoint field: its transport and source reply view have already dropped.
pub(super) struct EndpointIoGuard(pub(super) Arc<RetirementIo>);

impl Drop for EndpointIoGuard {
    fn drop(&mut self) {
        self.0.release(ENDPOINT_RELEASED);
    }
}

pub(super) struct DriverIoGuard {
    io: Arc<RetirementIo>,
    pub(super) completed: bool,
}

impl Drop for DriverIoGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.io.failed.store(true, Ordering::Release);
        }
        self.io.release(DRIVER_RELEASED);
    }
}

/// Why a UDP pool entry went away.  The removal worker retires the flow's
/// conntrack entries only when userspace owned the datapath.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum RemovalReason {
    /// A userspace endpoint (or its uncommitted reservation) is gone; the
    /// flow's conntrack entries are retired with it.
    UserspaceEndpointRetired,
    /// Stateless token-zero UDP in either port-53 direction, regardless of payload.
    /// This reason exempts conn-state lifetime, not transport routing or DNS parsing.
    RawDnsEndpointRetired,
    #[cfg(any(feature = "legacy-tc", test))]
    /// The flow was handed to the kernel; its terminal conn_state must remain.
    KernelHandoff,
}

/// Message sent to the endpoint-removal sink.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct EndpointRemoval {
    pub(crate) scope: ScopeId,
    pub(crate) packet_lineage: Option<NonZeroU64>,
    pub(crate) client: SocketAddr,
    pub(crate) dst: SocketAddr,
    pub(in crate::control) owner: UdpFlowOwner,
    pub(crate) generation: u64,
    pub(crate) conn_id: Option<uuid::Uuid>,
    pub(crate) reason: RemovalReason,
}

impl EndpointRemoval {
    fn matches(&self, entry: &EndpointEntry) -> bool {
        matches!(entry, EndpointEntry::Retiring { generation, owner, .. }
            if *generation == self.generation && *owner == self.owner)
    }
}

impl EndpointEntry {
    // Publication holds the shard through enqueue. Each datagram keeps its flow permit
    // through send settlement; the delivery gate covers asynchronous reply receipts.
    fn idle_stamp(&self, idle: ReplyIdle, now: i64, claim: Option<i64>) -> Option<i64> {
        let Self::Ready(ready) = self else {
            return None;
        };
        let ep = &ready.endpoint;
        let mut delivery = ep.send_gate.try_lock()?;
        if *delivery != DeliveryState::Idle
            || !ready.alive.load(Ordering::Acquire)
            || ep.dead.load(Ordering::Acquire)
            || !ep.has_sent_datagram.load(Ordering::Acquire)
            || ready.flow_slots.available_permits() != FLOW_QUEUE_CAPACITY
        {
            return None;
        }
        let stamp = ep.expires_at.load(Ordering::Relaxed) - nanos_from_dur(DEFAULT_NAT_TIMEOUT);
        let protect = if ep.has_reply() {
            idle.replied.min(Duration::from_secs(5))
        } else {
            idle.unreplied.min(Duration::from_millis(1_500))
        };
        if claim.is_some_and(|expected| stamp != expected)
            || now.saturating_sub(stamp) < nanos_from_dur(protect)
        {
            return None;
        }
        if claim.is_some() {
            *delivery = DeliveryState::Evicting;
            ep.dead.store(true, Ordering::Release);
        }
        Some(stamp)
    }
}

impl UdpEndpointPool {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::control) fn register_ready_tracker(
        self: &Arc<Self>,
        scope: ScopeId,
        client: SocketAddr,
        dst: SocketAddr,
        token: u32,
        generation: u64,
        endpoint: &Arc<UdpEndpoint>,
        tracker: &crate::connection_tracker::ConnectionTracker,
        groups: Vec<String>,
        make_entry: impl FnOnce() -> crate::connection_tracker::ConnectionEntry,
    ) -> Result<Option<uuid::Uuid>, ()> {
        let entry = self
            .endpoints
            .get(&EndpointKey::new(
                scope,
                client,
                dst,
                endpoint
                    .packet_source()
                    .and_then(SourceWork::optional_context)
                    .map(|source| source.lineage),
            ))
            .ok_or(())?;
        if !matches!(entry.value(), EndpointEntry::Ready(ready)
            if ready.generation == generation && ready.owner.token == token
                && Arc::ptr_eq(&ready.endpoint, endpoint) && ready.alive.load(Ordering::Acquire))
        {
            return Err(());
        }
        if !tracker.is_enabled() {
            return Ok(None);
        }
        let tracked = make_entry();
        let id = tracked.id;
        endpoint.set_tracker(id);
        tracker.register_owned(
            tracked,
            crate::connection_tracker::ConnectionOwner {
                signal: Arc::clone(&endpoint.retirement.0.close),
                action: crate::connection_tracker::CloseAction::Udp {
                    pool: Arc::downgrade(self),
                    scope,
                    packet_lineage: endpoint
                        .packet_source()
                        .and_then(SourceWork::optional_context)
                        .map(|source| source.lineage),
                    client,
                    destination: dst,
                    token,
                    generation,
                },
                groups,
            },
        );
        Ok(Some(id))
    }
    pub(crate) fn close_exact(
        &self,
        scope: ScopeId,
        client: SocketAddr,
        dst: SocketAddr,
        token: u32,
        generation: u64,
        packet_lineage: Option<NonZeroU64>,
    ) -> bool {
        let key = EndpointKey::new(scope, client, dst, packet_lineage);
        self.close_if_same(key, token, generation, None)
            || self.endpoints.get(&key).is_some_and(|entry| {
                matches!(entry.value(), EndpointEntry::Retiring { generation: found, owner, .. }
                    if *found == generation && owner.token == token)
            })
    }

    pub(in crate::control) async fn wait_removal_io(&self, removal: &EndpointRemoval) -> bool {
        let io = self
            .endpoints
            .get(&EndpointKey::new(
                removal.scope,
                removal.client,
                removal.dst,
                removal.packet_lineage,
            ))
            .and_then(|entry| match entry.value() {
                EndpointEntry::Retiring { io, .. } if removal.matches(entry.value()) => io.clone(),
                _ => None,
            });
        match io {
            Some(io) => io.wait().await,
            None => true,
        }
    }

    pub(in crate::control) fn finish_removal(&self, removal: &EndpointRemoval, success: bool) {
        let io = self
            .endpoints
            .get(&EndpointKey::new(
                removal.scope,
                removal.client,
                removal.dst,
                removal.packet_lineage,
            ))
            .and_then(|entry| match entry.value() {
                EndpointEntry::Retiring {
                    io,
                    native_terminal,
                    ..
                } if removal.matches(entry.value()) => {
                    if !success && let Some(terminal) = native_terminal.get() {
                        terminal.cleaned(false);
                    }
                    io.clone()
                }
                _ => None,
            });
        let acknowledged = success
            && self.complete_removal(
                removal.scope,
                removal.client,
                removal.dst,
                removal.owner,
                removal.generation,
                removal.packet_lineage,
            );
        if let Some(io) = io {
            io.close.finish(acknowledged);
        }
    }
    pub(crate) fn set_remove_sink(&self, tx: tokio::sync::mpsc::Sender<EndpointRemoval>) {
        *self.remove_sink.lock() = Some(tx);
        self.flush_removal_dirty();
    }

    pub(in crate::control) fn flush_removal_dirty(&self) {
        let Some(tx) = self.remove_sink.lock().clone() else {
            return;
        };
        let mut dirty = self.removal_dirty.lock();
        dirty.retain(|removal| match tx.try_send(removal.clone()) {
            Ok(()) => false,
            Err(mpsc::error::TrySendError::Full(_)) | Err(mpsc::error::TrySendError::Closed(_)) => {
                true
            }
        });
    }

    async fn drain_removal_dirty(&self) {
        let Some(tx) = self.remove_sink.lock().clone() else {
            return;
        };
        let pending = std::mem::take(&mut *self.removal_dirty.lock());
        for removal in pending {
            if tx.send(removal).await.is_err() {
                break;
            }
        }
    }

    pub(super) fn notify_removed(&self, removal: EndpointRemoval) {
        #[cfg(test)]
        if self.remove_sink.lock().is_none() {
            self.complete_removal(
                removal.scope,
                removal.client,
                removal.dst,
                removal.owner,
                removal.generation,
                removal.packet_lineage,
            );
            return;
        }
        let pending = match self.remove_sink.lock().as_ref() {
            Some(tx) => tx.try_send(removal).err().map(|error| error.into_inner()),
            None => Some(removal),
        };
        if let Some(removal) = pending {
            self.removal_dirty.lock().insert(removal);
        }
        self.flush_removal_dirty();
    }

    #[cfg(any(packet_datapath, test))]
    /// The caller has closed this binding. Existing tombstones keep their source
    /// work until the removal worker acknowledges the exact incarnation.
    pub(in crate::control) fn retire_auxiliary_scope(&self, scope: ScopeId) {
        self.retire_scope_sources(scope);
        let entries: Vec<_> = self
            .endpoints
            .iter()
            .filter(|entry| {
                entry.key().scope == scope
                    && !matches!(entry.value(), EndpointEntry::Retiring { .. })
            })
            .map(|entry| (*entry.key(), entry.owner().token, entry.generation()))
            .collect();
        for (key, token, generation) in entries {
            self.close_if_same(key, token, generation, None);
        }
        self.foreign_replies.clear_scope(scope);
    }

    /// Begin exact retirement of the currently observed incarnation.
    pub fn remove(&self, scope: ScopeId, client: SocketAddr, dst: SocketAddr) {
        let key = EndpointKey::new(scope, client, dst, None);
        let identity = self.endpoints.get(&key).and_then(|entry| {
            (!matches!(entry.value(), EndpointEntry::Retiring { .. }))
                .then(|| (entry.value().owner().token, entry.value().generation()))
        });
        if let Some((token, generation)) = identity {
            self.close_if_same(key, token, generation, None);
        }
    }

    /// Retire the endpoint that owns kernel flow incarnation `incarnation`
    /// after backend retirement deleted its conn. An endpoint of another
    /// incarnation, or of none, is left alone.
    pub(in crate::control) fn retire_reclaimed(
        &self,
        flow: &honk_ebpf_common::TuplesKey,
        incarnation: u64,
    ) -> bool {
        if flow.l4proto != libc::IPPROTO_UDP as u8 {
            return false;
        }
        let key = EndpointKey {
            scope: ScopeId::HOST,
            packet_lineage: None,
            client_ip: unsafe { flow.src_ip.u6_addr8 },
            client_port: flow.src_port,
            dst_ip: unsafe { flow.dst_ip.u6_addr8 },
            dst_port: flow.dst_port,
        };
        let identity = self.endpoints.get(&key).and_then(|entry| {
            let owner = entry.value().owner();
            (owner.incarnation() == Some(incarnation)
                && !matches!(entry.value(), EndpointEntry::Retiring { .. }))
            .then(|| (owner.token, entry.value().generation()))
        });
        identity.is_some_and(|(token, generation)| self.retire_if_same(key, token, generation))
    }

    #[cfg(any(feature = "legacy-tc", test))]
    pub(in crate::control) fn retire_staged_identity(
        &self,
        scope: ScopeId,
        client: SocketAddr,
        dst: SocketAddr,
        decision_token: u32,
        generation: u64,
    ) -> bool {
        decision_token != 0
            && self.retire_if_same(
                EndpointKey::new(scope, client, dst, None),
                decision_token,
                generation,
            )
    }

    fn needs_eviction(&self, bytes: usize) -> (bool, bool) {
        if self.active_retirements.load(Ordering::Acquire) != 0 {
            return (false, false);
        }
        let slots_full = self.endpoint_slots.available_permits() == 0
            || self
                .metadata_slots
                .as_ref()
                .is_some_and(|slots| slots.available_permits() == 0);
        let mem_short = [&self.memory_budget, &self.live_cap]
            .into_iter()
            .flatten()
            .any(|b| b.limit().saturating_sub(b.used()) < bytes);
        (slots_full || mem_short, mem_short)
    }

    pub(super) fn evict_idle(&self, epoch: u64, name_bytes: usize) {
        let Some(idle) = self.bare_idle else { return };
        let Some(_scan) = self.eviction.try_lock() else {
            return;
        };
        let Some(bytes) = self.entry_bytes(name_bytes) else {
            return;
        };
        let (needed, mem_short) = self.needs_eviction(bytes);
        if !needed || !self.initialization_epoch_is(epoch) {
            return;
        }
        let now = monotonic_nanos();
        let candidate = self
            .endpoints
            .iter()
            .filter_map(|entry| {
                let stamp = entry.idle_stamp(idle, now, None)?;
                let EndpointEntry::Ready(ready) = entry.value() else {
                    return None;
                };
                let ep = &ready.endpoint;
                Some((
                    ep.has_reply(),
                    ep.receive_slots(),
                    ep.flow_transport().is_some(),
                    stamp,
                    entry.generation(),
                    *entry.key(),
                    entry.owner().token,
                ))
            })
            .min_by_key(
                |&(has_reply, receive_slots, private_flow, stamp, generation, ..)| {
                    if mem_short {
                        (
                            has_reply,
                            std::cmp::Reverse(receive_slots),
                            std::cmp::Reverse(private_flow),
                            stamp,
                            generation,
                        )
                    } else {
                        (
                            has_reply,
                            std::cmp::Reverse(0),
                            std::cmp::Reverse(false),
                            stamp,
                            generation,
                        )
                    }
                },
            );
        if let Some((_, _, _, stamp, generation, key, token)) = candidate {
            self.close_if_same(key, token, generation, Some((stamp, epoch, bytes)));
        }
    }

    /// Replace only the exact live incarnation with its removal tombstone.
    pub(super) fn retire_if_same(&self, key: EndpointKey, token: u32, generation: u64) -> bool {
        self.retire_exact(key, token, generation, false, None)
    }

    /// Like `retire_if_same`, but a shared source then drops the closed
    /// destination's late replies instead of delivering them as foreign.
    fn close_if_same(
        &self,
        key: EndpointKey,
        token: u32,
        generation: u64,
        eviction: Option<(i64, u64, usize)>,
    ) -> bool {
        self.retire_exact(key, token, generation, true, eviction)
    }

    fn retire_exact(
        &self,
        key: EndpointKey,
        token: u32,
        generation: u64,
        fence_peer: bool,
        eviction: Option<(i64, u64, usize)>,
    ) -> bool {
        let entry = match self.endpoints.entry(key) {
            dashmap::mapref::entry::Entry::Occupied(mut occupied)
                if occupied.get().matches_identity(generation, token) =>
            {
                if let Some((stamp, epoch, bytes)) = eviction
                    && (!self.needs_eviction(bytes).0
                        || !self.initialization_epoch_is(epoch)
                        || occupied
                            .get()
                            .idle_stamp(self.bare_idle.unwrap(), monotonic_nanos(), Some(stamp))
                            .is_none())
                {
                    return false;
                }
                let owner = occupied.get().owner();
                let (io, native_terminal, memory, packet_source) = match occupied.get() {
                    EndpointEntry::Initializing(init) => {
                        if let Some(terminal) = init
                            .native_terminal
                            .get_if(|| !packet_binding_active(init.packet_source.as_ref()))
                        {
                            terminal.outcome(UdpTerminal::IntentionalRetirement);
                        }
                        init.cancel();
                        (
                            None,
                            init.native_terminal.get(),
                            &init.memory,
                            init.packet_source.as_ref(),
                        )
                    }
                    EndpointEntry::Ready(ready) => (
                        Some(Arc::clone(&ready.endpoint.retirement.0)),
                        ready.endpoint.native.terminal(),
                        &ready.memory,
                        ready.endpoint.packet_source(),
                    ),
                    EndpointEntry::Retiring { .. } => return false,
                };
                self.active_retirements.fetch_add(1, Ordering::AcqRel);
                occupied.insert(EndpointEntry::Retiring {
                    generation,
                    owner,
                    io,
                    _packet_source: packet_source.cloned(),
                    _memory: memory.clone(),
                    native_terminal: observation::TerminalSlot::new(native_terminal.cloned()),
                })
            }
            _ => return false,
        };
        let owner = entry.owner();
        let stateless = owner.is_stateless(key.client_port, key.dst_port);
        let conn_id = entry.retire(fence_peer);
        drop(entry);
        self.notify_removed(EndpointRemoval {
            scope: key.scope,
            packet_lineage: key.packet_lineage,
            client: SocketAddr::new(key.client_ip(), key.client_port),
            dst: SocketAddr::new(key.dst_ip(), key.dst_port),
            conn_id,
            reason: if stateless {
                RemovalReason::RawDnsEndpointRetired
            } else {
                RemovalReason::UserspaceEndpointRetired
            },
            owner,
            generation,
        });
        true
    }

    /// Acknowledge backend/tracker cleanup and delete only its exact tombstone.
    pub(crate) fn complete_removal(
        &self,
        scope: ScopeId,
        client: SocketAddr,
        dst: SocketAddr,
        owner: UdpFlowOwner,
        generation: u64,
        packet_lineage: Option<NonZeroU64>,
    ) -> bool {
        let key = EndpointKey::new(scope, client, dst, packet_lineage);
        let removed = match self.endpoints.entry(key) {
            dashmap::mapref::entry::Entry::Occupied(occupied)
                if matches!(
                    occupied.get(),
                    EndpointEntry::Retiring { generation: found, owner: current, .. }
                        if *found == generation && *current == owner
                ) =>
            {
                if let EndpointEntry::Retiring {
                    native_terminal, ..
                } = occupied.get()
                    && let Some(terminal) = native_terminal.get()
                {
                    terminal.cleaned(true);
                }
                // A late close must observe completion before the tombstone disappears.
                if let EndpointEntry::Retiring { io: Some(io), .. } = occupied.get() {
                    io.close.finish(true);
                }
                Some(occupied.remove())
            }
            _ => None,
        };
        let removed = removed.is_some();
        if removed && self.active_retirements.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.retirements_empty.notify_waiters();
        }
        removed
    }

    /// Retire Ready and bound-Initializing mappings for a dead node.
    /// Only Initializing entries whose finalized winner is `node_id` are
    /// removed; an unbound reservation is still awaiting a winner. Removal is
    /// generation-safe.
    pub fn remove_by_node(&self, node_id: uuid::Uuid) {
        let _binding_gate = self.node_binding_gate.lock();
        let stale: Vec<(EndpointKey, u32, u64)> = self
            .endpoints
            .iter()
            .filter_map(|entry| match entry.value() {
                EndpointEntry::Ready(ready) if ready.endpoint.node_id == node_id => {
                    Some((*entry.key(), ready.owner.token, ready.generation))
                }
                EndpointEntry::Initializing(initializing)
                    if initializing.selected_node_is(node_id) =>
                {
                    Some((
                        *entry.key(),
                        initializing.owner.token,
                        initializing.generation,
                    ))
                }
                _ => None,
            })
            .collect();
        let removed = stale
            .into_iter()
            .filter(|(key, token, generation)| self.close_if_same(*key, *token, *generation, None))
            .count();
        if removed != 0 {
            debug!(
                "Removed {} UDP endpoints bound to dead node {}",
                removed, node_id
            );
        }
    }

    pub(in crate::control) fn remove_by_routed_hop(
        &self,
        node: uuid::Uuid,
        domain: honk_outbound::alive::ProbeDomain,
        family: honk_outbound::alive::IpVersion,
        role: honk_outbound::alive::UdpHopRole,
    ) {
        let matches =
            |evidence: &UdpTrafficEvidence| evidence.depends_on(node, domain, family, role);
        let _binding_gate = self.node_binding_gate.lock();
        let stale: Vec<_> = self
            .endpoints
            .iter()
            .filter_map(|entry| {
                let (owner, generation) = match entry.value() {
                    EndpointEntry::Ready(ready)
                        if ready.endpoint.evidence.as_deref().is_some_and(matches) =>
                    {
                        (ready.owner, ready.generation)
                    }
                    EndpointEntry::Initializing(init)
                        if init.evidence().as_deref().is_some_and(matches) =>
                    {
                        (init.owner, init.generation)
                    }
                    _ => return None,
                };
                Some((*entry.key(), owner.token, generation))
            })
            .collect();
        for (key, token, generation) in stale {
            self.close_if_same(key, token, generation, None);
        }
        drop(_binding_gate);
        self.retire_sources_matching(matches);
    }

    /// The driver owns liveness and removes its mapping on reply timeout or
    /// I/O failure. Keep this janitor as a conservative backstop for entries
    /// whose reply task has already released its reference.
    pub fn janitor_cycle(&self) -> usize {
        self.reap_registered_tasks();
        let stale: Vec<(EndpointKey, u32, u64)> = self
            .endpoints
            .iter()
            .filter_map(|entry| match entry.value() {
                EndpointEntry::Ready(ready)
                    if ready.endpoint.ref_count() <= 0 && ready.endpoint.is_expired() =>
                {
                    Some((*entry.key(), ready.owner.token, ready.generation))
                }
                _ => None,
            })
            .collect();
        let removed = stale
            .iter()
            .filter(|(key, token, generation)| self.retire_if_same(*key, *token, *generation))
            .count();
        if removed > 0 {
            debug!("UDP endpoint janitor removed {} expired endpoints", removed);
        }
        let closed = self.foreign_replies.prune(DEFAULT_NAT_TIMEOUT);
        if closed > 0 {
            debug!(
                "UDP endpoint janitor closed {} idle foreign reply sockets",
                closed
            );
        }
        removed
    }

    pub fn spawn_janitor(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let pool = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                crate::pool::wait_for_pool_work(&pool.foreign_replies.janitor_work, || {
                    !pool.endpoints.is_empty()
                        || !pool.foreign_replies.is_empty()
                        || [&pool.slow_tasks, &pool.drivers, &pool.source_tasks]
                            .iter()
                            .any(|tasks| !tasks.lock().is_empty())
                })
                .await;
                tokio::time::sleep(JANITOR_INTERVAL).await;
                pool.janitor_cycle();
            }
        })
    }

    pub(in crate::control) async fn wait_for_retirements(&self) -> bool {
        let wait = async {
            loop {
                if self.active_retirements.load(Ordering::Acquire) == 0 {
                    return;
                }
                let notified = self.retirements_empty.notified();
                if self.active_retirements.load(Ordering::Acquire) == 0 {
                    return;
                }
                notified.await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), wait)
            .await
            .is_ok()
    }

    /// Terminally close UDP admission, retire every mapping, and wait for all
    /// generation-owned slow-path tasks and endpoint drivers. The removal sink
    /// is closed only after task cleanup has completed so its consumer can
    /// drain before the control plane tears down generic background tasks.
    pub(in crate::control) async fn shutdown(&self) -> UdpShutdown {
        self.advance_initialization_epoch(true);
        let slow_tasks = {
            let mut tasks = self.slow_tasks.lock();
            tasks.closed = true;
            std::mem::replace(&mut *tasks, TaskRegistry::closed())
        };
        {
            let mut drivers = self.drivers.lock();
            drivers.closed = true;
        }
        self.source_tasks.lock().closed = true;

        let initializers_graceful = self.wait_for_initializers().await;
        let slow_tasks = join_registered_tasks(
            slow_tasks,
            "slow-path",
            DRIVER_ABORT_TIMEOUT,
            !initializers_graceful,
        )
        .await;
        let initializers_clean =
            slow_tasks.joined && self.active_initializers.load(Ordering::Acquire) == 0;

        let stale: Vec<(EndpointKey, u32, u64)> = self
            .endpoints
            .iter()
            .filter_map(|entry| match entry.value() {
                EndpointEntry::Initializing(initializing) => Some((
                    *entry.key(),
                    initializing.owner.token,
                    initializing.generation,
                )),
                EndpointEntry::Ready(ready) => {
                    Some((*entry.key(), ready.owner.token, ready.generation))
                }
                EndpointEntry::Retiring { .. } => None,
            })
            .collect();
        for (key, token, generation) in stale {
            self.retire_if_same(key, token, generation);
        }

        let driver_tasks = {
            let mut drivers = self.drivers.lock();
            std::mem::replace(&mut *drivers, TaskRegistry::closed())
        };
        let drivers = join_registered_tasks(
            driver_tasks,
            "endpoint driver",
            DRIVER_SHUTDOWN_TIMEOUT,
            false,
        )
        .await;

        let source_tasks = {
            let mut tasks = self.source_tasks.lock();
            std::mem::replace(&mut *tasks, TaskRegistry::closed())
        };
        let sources = join_registered_tasks(
            source_tasks,
            "source receiver",
            DRIVER_SHUTDOWN_TIMEOUT,
            false,
        )
        .await;

        self.drain_removal_dirty().await;
        let retirements_clean = self.wait_for_retirements().await;
        self.remove_sink.lock().take();
        self.foreign_replies.clear();
        let joined = initializers_clean && drivers.joined && sources.joined && retirements_clean;
        UdpShutdown {
            joined,
            graceful: joined
                && initializers_graceful
                && slow_tasks.graceful
                && drivers.graceful
                && sources.graceful,
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn bare_udp_eviction_rechecks_original_stamp_and_identity_under_write_lock() {
    use honk_outbound::proxy::UdpSocketTransport;
    let client = "192.0.2.2:40001".parse().unwrap();
    let dst = "198.51.100.1:1234".parse().unwrap();
    let idle = ReplyIdle {
        unreplied: Duration::from_secs(10),
        replied: Duration::from_secs(30),
    };
    let root = honk_netstack::MemoryBudget::new(24 << 20);
    for bare in [None, Some(idle)] {
        let pool = Arc::new(
            UdpEndpointPool::with_packet_reply_factory(
                (1, bare),
                Arc::new(SystemUdpReplySocketFactory),
                root.clone(),
            )
            .unwrap(),
        );
        let stats = StatsManager::new();
        let mut lease =
            super::tests::reserve_lease(&pool, &stats, ScopeId::HOST, client, dst, b"first");
        let key = lease.key;
        let generation = lease.generation();
        let token = lease.decision_token();
        let epoch = pool.initialization_epoch();
        let endpoint = Arc::new(UdpEndpoint::new(
            Arc::new(UdpSocketTransport::new(
                Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()),
                dst,
            )),
            dst,
            uuid::Uuid::new_v4(),
        ));
        let miss = || {
            let slow = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
            assert!(matches!(
                pool.reserve_or_enqueue(
                    ScopeId::HOST,
                    client,
                    "198.51.100.2:1234".parse().unwrap(),
                    b"next",
                    slow,
                    &stats
                ),
                EndpointReservation::CapacityRejected
            ));
        };
        miss();
        assert!(lease.still_initializing());
        assert!(lease.commit_ready(endpoint.clone()));
        endpoint.has_sent_datagram.store(true, Ordering::Release);
        endpoint.expire_for_test();
        miss();
        assert!(!endpoint.retired(), "first packet still holds flow credit");
        drop(lease);
        if bare.is_some() {
            let stamp = pool
                .endpoints
                .get(&key)
                .unwrap()
                .idle_stamp(idle, monotonic_nanos(), None)
                .unwrap();
            let attempt = |generation, stamp| {
                pool.close_if_same(
                    key,
                    token,
                    generation,
                    Some((stamp, epoch, pool.entry_bytes(0).unwrap())),
                )
            };
            assert!(!attempt(generation + 1, stamp));
            // A newer success still old enough to qualify must defeat the stale scan.
            endpoint.refresh_at(stamp + 2);
            endpoint.refresh_at(stamp + 1);
            assert!(!attempt(generation, stamp), "stale LRU snapshot won");
            let receipt = endpoint.begin_delivery().unwrap();
            assert!(!attempt(generation, stamp + 2));
            drop(receipt);
            assert!(attempt(generation, stamp + 2));
        } else {
            miss();
            assert!(!endpoint.retired(), "ordinary pools must never evict");
        }
        drop(endpoint);
        assert!(pool.shutdown().await.graceful);
        drop(pool);
        assert_eq!(root.used(), 0);
    }
}
