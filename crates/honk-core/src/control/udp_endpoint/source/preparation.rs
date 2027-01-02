#[cfg(packet_datapath)]
use super::super::driver::proxy_source::{LocalIo, LocalProxySource};
use super::*;
use honk_outbound::proxy::PacketRejection;

pub(in crate::control) enum SourceCarrier<T> {
    Tokio(T),
    #[cfg(packet_datapath)]
    Native(Box<honk_outbound::proxy::NativeUdpSource>),
}

#[allow(
    clippy::large_enum_variant,
    reason = "keep admitted source ownership inline without another allocation"
)]
pub(in crate::control) enum SourcePreparation {
    Reused(SourceAttachment),
    Fresh {
        scope: SourceScope,
        prepared: SourceCarrier<PreparedUdpTransport<dyn MultiTargetTransport>>,
        source_permit: OwnedSemaphorePermit,
        packet_source: Option<SourceWork>,
        runtime: Arc<NodeRuntime>,
        alive_set: Arc<honk_outbound::alive::AliveDialerSet>,
        stats: Arc<StatsManager>,
        node_id: uuid::Uuid,
        health_family: honk_outbound::alive::IpVersion,
        evidence: Option<Arc<UdpTrafficEvidence>>,
    },
}

impl SourcePreparation {
    pub(in crate::control) fn with_evidence(
        mut self,
        creator_evidence: Option<Arc<UdpTrafficEvidence>>,
    ) -> Self {
        if let Self::Fresh { evidence, .. } = &mut self {
            *evidence = creator_evidence;
        }
        self
    }

    #[cfg(all(test, feature = "rprx"))]
    pub(in crate::control::udp_endpoint) fn attached_owner(&self) -> Option<Arc<SourceOwner>> {
        match self {
            Self::Reused(attachment) => Some(attachment.owner()),
            Self::Fresh { .. } => None,
        }
    }

    pub(in crate::control) async fn commit(
        self,
        pool: &Arc<UdpEndpointPool>,
    ) -> anyhow::Result<SourceAttachment> {
        match self {
            Self::Reused(attachment) => {
                if attachment.owner.is_ready()
                    && packet_binding_active(attachment.owner.packet_source.as_ref())
                {
                    attachment.owner.observe_reuse();
                    Ok(attachment)
                } else {
                    Err(PacketRejection::Cancelled.into())
                }
            }
            Self::Fresh {
                scope,
                prepared,
                source_permit,
                packet_source,
                runtime,
                alive_set,
                stats,
                node_id,
                health_family,
                evidence,
            } => {
                let mut prepared = Some(prepared);
                let mut transport = None;
                let reuse = |owner: Arc<SourceOwner>| -> io::Result<_> {
                    if owner.packet_source.as_ref().map(SourceWork::identity)
                        != packet_source.as_ref().map(SourceWork::identity)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "shared UDP source execution owner mismatch",
                        ));
                    }
                    Ok(owner.attach().inspect(|_| owner.observe_reuse()))
                };
                loop {
                    if pool.terminal.load(Ordering::Acquire)
                        || !packet_binding_active(packet_source.as_ref())
                    {
                        return Err(PacketRejection::Cancelled.into());
                    }
                    let changed = pool.source_changed.notified();
                    if let Some(owner) = pool
                        .sources
                        .get(&scope)
                        .map(|entry| Arc::clone(entry.value()))
                    {
                        if let Some(attachment) = reuse(owner)? {
                            return Ok(attachment);
                        }
                        changed.await;
                        continue;
                    }

                    if let Some(prepared) = prepared.take() {
                        transport = Some(match prepared {
                            SourceCarrier::Tokio(t) => SourceCarrier::Tokio(t.commit().await?),
                            #[cfg(packet_datapath)]
                            SourceCarrier::Native(n) => SourceCarrier::Native(n),
                        });
                    }

                    {
                        let mut tasks = pool.source_tasks.lock();
                        while let Some(result) = tasks.try_join_next() {
                            if let Err(error) = result {
                                debug!("UDP source receiver join failed: {}", error);
                            }
                        }
                        if tasks.closed || pool.terminal.load(Ordering::Acquire) {
                            return Err(PacketRejection::Cancelled.into());
                        }
                        let entry = pool.sources.entry(scope.clone());
                        if !packet_binding_active(packet_source.as_ref()) {
                            return Err(PacketRejection::Cancelled.into());
                        }
                        match entry {
                            dashmap::mapref::entry::Entry::Occupied(entry) => {
                                let owner = Arc::clone(entry.get());
                                drop(entry);
                                drop(tasks);
                                if let Some(attachment) = reuse(owner)? {
                                    return Ok(attachment);
                                }
                            }
                            dashmap::mapref::entry::Entry::Vacant(entry) => {
                                #[cfg(packet_datapath)]
                                let mut local = None;
                                #[cfg(packet_datapath)]
                                let queue = packet_source
                                    .as_ref()
                                    .and_then(|p| p.tun_udp_queue(scope.client));
                                let carrier = match transport.unwrap() {
                                    SourceCarrier::Tokio(t) => {
                                        #[cfg(packet_datapath)]
                                        if let Some(q) = queue
                                            && pool.foreign_replies.packet_only()
                                            && t.atomic_datagrams().is_some()
                                            && t.quic_path().is_some()
                                            && let Some(root) = &pool.memory_budget
                                            && let Some((watch, lease)) = q.register_local(pool)
                                            && let Some(port) = t.clone().local_port(
                                                watch.waker(),
                                                (root.clone(), pool.live_cap.clone()),
                                            )
                                        {
                                            let Some(start) = watch.start(lease, &mut tasks) else {
                                                port.abandon();
                                                return Err(PacketRejection::Capacity.into());
                                            };
                                            pool.foreign_replies.janitor_work.notify_one();
                                            let peer = t.carrier_addr().unwrap();
                                            let inbox = Inbox::new(watch.waker(), peer);
                                            let clock = port.clock.clone();
                                            local = Some((LocalIo::Bridge(port), watch, start));
                                            SourceTransport::Bridge(inbox, t, clock)
                                        } else {
                                            SourceTransport::Tokio(t)
                                        }
                                        #[cfg(not(packet_datapath))]
                                        SourceTransport::Tokio(t)
                                    }
                                    #[cfg(packet_datapath)]
                                    SourceCarrier::Native(n) => {
                                        n.check_handoff()?;
                                        let peer = n.socket().peer_addr()?;
                                        if let Some((watch, start)) = queue
                                            .and_then(|q| q.register_source(&n, pool, &mut tasks))
                                        {
                                            let inbox = Inbox::new(watch.waker(), peer);
                                            local = Some((LocalIo::Native(n), watch, start));
                                            SourceTransport::Native(inbox)
                                        } else {
                                            SourceTransport::Tokio(n.into_transport()?)
                                        }
                                    }
                                };
                                let owner = SourceOwner::new(
                                    pool.next_source_owner.fetch_add(1, Ordering::Relaxed),
                                    scope.clone(),
                                    carrier,
                                    runtime,
                                    pool,
                                    alive_set,
                                    node_id,
                                    health_family,
                                    stats,
                                    source_permit,
                                    packet_source,
                                    evidence,
                                )
                                .map_err(anyhow::Error::from);
                                #[cfg(packet_datapath)]
                                let owner = owner.and_then(|owner| {
                                    LocalProxySource::launch(&mut local, pool, &owner)?;
                                    if owner.native_peer() {
                                        pool.native_peers.fetch_add(1, Ordering::Release);
                                    }
                                    Ok(owner)
                                });
                                #[cfg(packet_datapath)]
                                if let Some((LocalIo::Bridge(port), ..)) = local {
                                    port.abandon();
                                }
                                let owner = owner?;
                                if owner.transport.runs_tokio() {
                                    let receiver = run_source_receiver(pool.clone(), owner.clone());
                                    let _task = tasks
                                        .spawn(receiver, super::super::budget::SLOT_BYTES)
                                        .map_err(|_| PacketRejection::Capacity)?;
                                }
                                entry.insert(Arc::clone(&owner));
                                drop(tasks);
                                pool.foreign_replies.janitor_work.notify_one();
                                return Ok(SourceAttachment {
                                    owner,
                                    committed: false,
                                });
                            }
                        }
                    }
                    changed.await;
                }
            }
        }
    }
}
