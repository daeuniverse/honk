//! Transparent UDP provenance, bounded admission, and receive-loop dispatch.

use super::connection::observation::{ConnectionObservation, PacketRouteSlot};
use super::udp_endpoint::{DatagramPayload, RawDnsRoute};
use super::*;
use crate::ebpf::UdpFlowOwner;
use crate::observe::flows::kernel::KernelRouteGap;
use futures::FutureExt;

/// A synchronous view of the accepted bytes; the queue or lease keeps their ownership.
#[derive(Clone, Copy)]
pub(super) struct IngressDatagram<'a> {
    pub(super) source: SocketAddr,
    pub(super) destination: SocketAddr,
    pub(super) payload: &'a [u8],
    pub(super) packet_source: Option<&'a super::netstack::SourceWork>,
}

impl<'a> IngressDatagram<'a> {
    pub(super) fn new(source: SocketAddr, destination: SocketAddr, payload: &'a [u8]) -> Self {
        Self {
            source,
            destination,
            payload,
            packet_source: None,
        }
    }

    pub(super) fn validate_dns(&self) -> Option<ValidatedDnsQuery> {
        (self.destination.port() == 53)
            .then(|| validate_exact_dns_query(self.payload))
            .flatten()
    }

    pub(super) fn observe(
        &self,
        handle: &ControlPlaneHandle,
        budget: Option<&Arc<honk_netstack::MemoryBudget>>,
    ) -> ConnectionObservation {
        let observation = ConnectionObservation::begin_in(
            handle.native.as_deref(),
            crate::observe::vocab::Network::Udp,
            self.source,
            self.destination,
            budget,
        );
        observation.packet_mac(self.packet_source.and_then(|source| source.source_mac()));
        observation
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct UdpOriginalDst {
    pub(super) address: SocketAddr,
    pub(super) validated_dns: Option<ValidatedDnsQuery>,
}

/// ORIGDST is authoritative; only an exact DNS query may recover port 53
/// from PKTINFO. A wildcard bind never supplies a missing destination.
pub(super) fn udp_original_dst(meta: &UdpRecvMeta, data: &[u8]) -> Option<UdpOriginalDst> {
    if let Some(original_dst) = meta.original_dst_cmsg {
        return (!original_dst.ip().is_unspecified()).then_some(UdpOriginalDst {
            address: original_dst,
            validated_dns: None,
        });
    }
    let validated_dns = validate_exact_dns_query(data);
    if let Some(validated_dns) = validated_dns
        && let Some(packet_dst_ip) = meta.packet_dst_ip
        && !packet_dst_ip.is_unspecified()
    {
        return Some(UdpOriginalDst {
            address: SocketAddr::new(packet_dst_ip, 53),
            validated_dns: Some(validated_dns),
        });
    }
    (!meta.local_addr.ip().is_unspecified()).then_some(UdpOriginalDst {
        address: meta.local_addr,
        validated_dns,
    })
}

/// REFUSED echoes the query except its flags. A borrowed packet needs no second copy unless a recorder actually consumes it.
pub(super) struct RefusedQuery {
    original: Option<Bytes>,
    flags: [u8; 2],
}

impl RefusedQuery {
    fn new(data: DatagramPayload<'_>) -> Self {
        let flags = [data.as_slice()[2], data.as_slice()[3]];
        let original = match data {
            DatagramPayload::Borrowed(_) => None,
            owned => Some(owned.into_bytes()),
        };
        Self { original, flags }
    }

    fn wire(&mut self, response: &[u8]) -> &[u8] {
        self.original.get_or_insert_with(|| {
            let mut query = response.to_vec();
            query[2..4].copy_from_slice(&self.flags);
            query.into()
        })
    }
}

/// Owns admitted work after routing publication guards have been released.
pub(super) enum UdpSlowPathWork {
    Initialize(UdpInitLease),
    #[cfg(feature = "legacy-tc")]
    QueuedDatagram {
        data: Bytes,
        raw_dns_route: Option<RawDnsRoute>,
        expected_epoch: u64,
        enqueued_at: u32,
        permit: tokio::sync::OwnedSemaphorePermit,
        packet_route: PacketRouteSlot,
    },
    Dns {
        admission: crate::control::dns_control::AdmittedDnsQuery,
        data: Bytes,
        validated: ValidatedDnsQuery,
        audit: Option<crate::audit::DnsAuditQuery>,
        packet_route: PacketRouteSlot,
    },
    DnsRefused {
        runtime: crate::dns::runtime::RuntimeLease,
        udp_permit: tokio::sync::OwnedSemaphorePermit,
        response: Vec<u8>,
        audit: Option<crate::audit::DnsAuditQuery>,
        query: RefusedQuery,
        ingress: honk_dns::query::IngressProfile,
        packet_route: PacketRouteSlot,
    },
    Done,
}

const _: () =
    assert!(size_of::<UdpSlowPathWork>() <= size_of::<UdpInitLease>() + align_of::<UdpInitLease>());

impl UdpSlowPathWork {
    fn with_packet_route(mut self, capture: impl FnOnce() -> PacketRouteSlot) -> Self {
        match &mut self {
            Self::Initialize(lease) => lease.set_packet_route(capture()),
            #[cfg(feature = "legacy-tc")]
            Self::QueuedDatagram { packet_route, .. } => *packet_route = capture(),
            Self::Dns { packet_route, .. } | Self::DnsRefused { packet_route, .. } => {
                *packet_route = capture();
            }
            Self::Done => {}
        }
        self
    }
}

#[cfg(test)]
pub(super) fn begin_udp_slow_path(
    pool: &Arc<UdpEndpointPool>,
    stats: &StatsManager,
    concurrency_limit: &Arc<tokio::sync::Semaphore>,
    dns: Option<(
        &crate::control::dns_control::DnsController,
        ValidatedDnsQuery,
    )>,
    src_addr: SocketAddr,
    original_dst: SocketAddr,
    data: &[u8],
) -> UdpSlowPathWork {
    begin_udp_slow_path_at(
        pool,
        stats,
        concurrency_limit,
        dns,
        IngressDatagram::new(src_addr, original_dst, data),
        None,
        UdpFlowOwner::new(0, None).expect("model UDP owner"),
        pool.initialization_epoch(),
        udp_endpoint::queue_now(),
    )
}

/// Query and endpoint admission both precede payload retention.
#[allow(clippy::too_many_arguments)]
pub(super) fn begin_udp_slow_path_at(
    pool: &Arc<UdpEndpointPool>,
    stats: &StatsManager,
    concurrency_limit: &Arc<tokio::sync::Semaphore>,
    dns: Option<(
        &crate::control::dns_control::DnsController,
        ValidatedDnsQuery,
    )>,
    input: IngressDatagram<'_>,
    raw_dns_route: Option<RawDnsRoute<&str>>,
    owner: UdpFlowOwner,
    expected_epoch: u64,
    enqueued_at: u32,
) -> UdpSlowPathWork {
    let IngressDatagram {
        source: src_addr,
        destination: original_dst,
        payload: data,
        ..
    } = input;
    if original_dst.port() == 53
        && let Some((dns_controller, validated)) = dns
    {
        return begin_udp_dns_query(
            dns_controller,
            stats,
            DatagramPayload::Borrowed(data),
            validated,
            src_addr,
        );
    }
    let Some(permit) = try_admit_udp_slow_path(stats, concurrency_limit) else {
        return UdpSlowPathWork::Done;
    };
    match pool.reserve_or_enqueue_at(
        honk_datapath::ScopeId::HOST,
        src_addr,
        original_dst,
        data,
        raw_dns_route,
        owner,
        expected_epoch,
        permit,
        enqueued_at,
        stats,
    ) {
        EndpointReservation::Initializing(lease) => UdpSlowPathWork::Initialize(lease),
        EndpointReservation::Enqueued
        | EndpointReservation::CapacityRejected
        | EndpointReservation::QueueFull
        | EndpointReservation::IdentityMismatch
        | EndpointReservation::QueueClosed => UdpSlowPathWork::Done,
    }
}

fn begin_udp_dns_query(
    dns_controller: &crate::control::dns_control::DnsController,
    stats: &StatsManager,
    data: DatagramPayload<'_>,
    validated: ValidatedDnsQuery,
    src_addr: SocketAddr,
) -> UdpSlowPathWork {
    let audit = dns_controller
        .dns_audit()
        .begin(data.as_slice(), validated.ingress(), src_addr);
    let admission = match dns_controller.try_admit_query(true) {
        Ok(admission) => {
            stats.record_udp_slow_permit_accepted();
            admission
        }
        Err(error) => {
            if let Some((runtime, udp_permit)) = error.udp_reply {
                stats.record_udp_slow_permit_accepted();
                return UdpSlowPathWork::DnsRefused {
                    runtime,
                    udp_permit,
                    response: honk_dns::response::build_dns_refused(data.as_slice()),
                    audit,
                    query: RefusedQuery::new(data),
                    ingress: validated.ingress(),
                    packet_route: PacketRouteSlot::ABSENT,
                };
            }
            stats.record_udp_slow_permit_rejected();
            if let Some(audit) = audit {
                audit.discard();
            }
            return UdpSlowPathWork::Done;
        }
    };
    UdpSlowPathWork::Dns {
        admission,
        data: data.into_bytes(),
        validated,
        audit,
        packet_route: PacketRouteSlot::ABSENT,
    }
}

#[derive(Clone)]
pub(super) struct UdpLoopState {
    pub(super) udp_pool: Arc<UdpEndpointPool>,
    pub(super) stats: Arc<StatsManager>,
    pub(super) udp_concurrency_limit: Arc<tokio::sync::Semaphore>,
    pub(super) dns_controller: Arc<crate::control::dns_control::DnsController>,
    pub(super) drain: Arc<DrainTracker>,
    pub(super) requires_dns_route_mark: bool,
    pub(super) handle: ControlPlaneHandle,
}

impl UdpLoopState {
    pub(super) fn new(plane: &ControlPlane, requires_dns_route_mark: bool) -> Self {
        Self {
            udp_pool: Arc::clone(&plane.udp_pool),
            stats: Arc::clone(&plane.stats),
            udp_concurrency_limit: Arc::clone(&plane.udp_concurrency_limit),
            dns_controller: Arc::clone(&plane.dns_controller),
            drain: Arc::clone(&plane.drain_tracker),
            requires_dns_route_mark,
            handle: plane.spawn_handle(),
        }
    }

    pub(super) async fn dispatch_datagram_at(
        &self,
        data: &[u8],
        src_addr: SocketAddr,
        recv_meta: &UdpRecvMeta,
        enqueued_at: u32,
    ) {
        let destination = if self.requires_dns_route_mark {
            recv_meta
                .original_dst_cmsg
                .filter(|address| !address.ip().is_unspecified())
                .map(|address| UdpOriginalDst {
                    address,
                    validated_dns: None,
                })
        } else {
            udp_original_dst(recv_meta, data)
        };
        let Some(destination) = destination else {
            debug!(%src_addr, "Dropping UDP without original-destination provenance");
            return;
        };
        let original_dst = destination.address;
        let input = IngressDatagram::new(src_addr, original_dst, data);
        let mut work = if self.requires_dns_route_mark && original_dst.port() == 53 {
            let Some(route) = recv_meta.packet_mark.and_then(UdpDnsRoute::from_mark) else {
                debug!(%src_addr, %original_dst, "Dropping UDP/53 without a valid route mark");
                return;
            };
            self.admit_routed_dns_at(
                DatagramPayload::Borrowed(data),
                src_addr,
                original_dst,
                route,
                enqueued_at,
                recv_meta.packet_priority,
            )
            .await
        } else {
            let validated_dns = destination.validated_dns.or_else(|| input.validate_dns());
            self.admit_datagram_at(input, validated_dns, enqueued_at)
                .await
        };
        if let UdpSlowPathWork::Initialize(lease) = &mut work {
            lease.set_packet_trace_id(
                (recv_meta.packet_mark == Some(honk_ebpf_common::TPROXY_MARK))
                    .then_some(recv_meta.packet_priority)
                    .flatten(),
            );
        }
        self.spawn_work(src_addr, original_dst, work);
    }

    pub(super) async fn admit_routed_dns_at(
        &self,
        data: DatagramPayload<'_>,
        src_addr: SocketAddr,
        original_dst: SocketAddr,
        route: UdpDnsRoute,
        enqueued_at: u32,
        packet_priority: Option<u32>,
    ) -> UdpSlowPathWork {
        if original_dst.port() != 53 {
            return UdpSlowPathWork::Done;
        }
        let expected_epoch = self.udp_pool.initialization_epoch();
        let backend = match self.handle.udp_admission().await {
            Ok(guard) => guard,
            Err(error) => {
                debug!(%src_addr, %original_dst, %error, "Dropping routed UDP/53 without TC authority");
                return UdpSlowPathWork::Done;
            }
        };
        if backend.generation() != u64::from(route.generation()) {
            debug!(%src_addr, %original_dst, packet_generation = route.generation(),
                "Dropping UDP/53 from a stale routing generation");
            return UdpSlowPathWork::Done;
        }
        let current = self.handle.published.load();
        let config = &current.config;
        let raw_dns_route = if let Some(index) = route.direct_mark_index() {
            let Some(mark) = current.router.direct_mark(index) else {
                debug!(%src_addr, %original_dst, index, "Dropping UDP/53 with no direct mark owner");
                return UdpSlowPathWork::Done;
            };
            Some(RawDnsRoute::Direct(mark))
        } else if route.outbound() == OutboundIndex::ControlPlaneRouting as u8 {
            None
        } else {
            let Some(group) = self
                .handle
                .committed_udp_group(&current.group_manager, route.outbound())
            else {
                debug!(%src_addr, %original_dst, outbound = route.outbound(),
                    "Dropping UDP/53 with no current route owner");
                return UdpSlowPathWork::Done;
            };
            Some(RawDnsRoute::Group(group.name.as_str()))
        };
        if self.drain.should_reject() || !self.udp_pool.initialization_epoch_is(expected_epoch) {
            self.stats.record_udp_slow_permit_closed();
            return UdpSlowPathWork::Done;
        }
        if udp_ingress_excluded(src_addr, original_dst) {
            return UdpSlowPathWork::Done;
        }
        let captured_route = self
            .handle
            .native
            .as_ref()
            .filter(|native| {
                config.experimental.native_api.record_flows && native.flows.recording()
            })
            .map(|_| match packet_priority {
                Some(trace_id) => backend.capture_route(
                    &crate::control::connection::build_tuples_key(
                        original_dst.ip(),
                        original_dst.port(),
                        src_addr.ip(),
                        src_addr.port(),
                        17,
                    ),
                    crate::observe::flows::kernel::KernelRouteReference {
                        trace_id,
                        decision_token: 0,
                        routing_generation: u64::from(route.generation()),
                        effective_outbound: route.outbound(),
                        mark: None,
                        must: None,
                    },
                ),
                None => Err(KernelRouteGap::ReceiveMetadataUnavailable),
            });
        let packet_route =
            move || captured_route.map_or(PacketRouteSlot::ABSENT, PacketRouteSlot::from_capture);
        drop(backend);
        let validated_dns = raw_dns_route
            .is_none()
            .then(|| validate_exact_dns_query(data.as_slice()))
            .flatten();
        // Keep the group owner guarded through synchronous reservation. Marked
        // UDP/53 is stateless, so there is no further conn-state read to await.
        if let Some(validated) = validated_dns {
            let work =
                begin_udp_dns_query(&self.dns_controller, &self.stats, data, validated, src_addr);
            let work = work.with_packet_route(packet_route);
            return work;
        }
        let work = match data {
            data @ (DatagramPayload::Borrowed(_) | DatagramPayload::Funded(_)) => {
                if self.drain.should_reject()
                    || !self.udp_pool.initialization_epoch_is(expected_epoch)
                {
                    self.stats.record_udp_slow_permit_closed();
                    return UdpSlowPathWork::Done;
                }
                let input = IngressDatagram::new(src_addr, original_dst, data.as_slice());
                if udp_fast_path_at(
                    &self.udp_pool,
                    &self.stats,
                    input,
                    None,
                    raw_dns_route,
                    enqueued_at,
                ) {
                    return UdpSlowPathWork::Done;
                }
                begin_udp_slow_path_at(
                    &self.udp_pool,
                    &self.stats,
                    &self.udp_concurrency_limit,
                    None,
                    input,
                    raw_dns_route,
                    UdpFlowOwner::new(0, None).expect("stateless UDP owner"),
                    expected_epoch,
                    enqueued_at,
                )
            }
            #[cfg(feature = "legacy-tc")]
            DatagramPayload::Owned(data) => {
                let Some(permit) =
                    try_admit_udp_slow_path(&self.stats, &self.udp_concurrency_limit)
                else {
                    return UdpSlowPathWork::Done;
                };
                // Ready endpoints can send immediately: retain privately until NF_DROP succeeds.
                UdpSlowPathWork::QueuedDatagram {
                    data,
                    raw_dns_route: raw_dns_route.map(RawDnsRoute::into_owned),
                    expected_epoch,
                    enqueued_at,
                    permit,
                    packet_route: PacketRouteSlot::ABSENT,
                }
            }
            #[cfg(all(test, not(feature = "legacy-tc")))]
            DatagramPayload::Owned(_) => unreachable!("queued DNS requires NFQUEUE"),
        };

        work.with_packet_route(packet_route)
    }

    async fn admit_datagram_at(
        &self,
        input: IngressDatagram<'_>,
        validated_dns: Option<ValidatedDnsQuery>,
        enqueued_at: u32,
    ) -> UdpSlowPathWork {
        let IngressDatagram {
            source: src_addr,
            destination: original_dst,
            ..
        } = input;
        if self.drain.should_reject() {
            self.stats.record_udp_slow_permit_closed();
            return UdpSlowPathWork::Done;
        }
        if udp_fast_path_at(
            &self.udp_pool,
            &self.stats,
            input,
            validated_dns,
            None,
            enqueued_at,
        ) {
            return UdpSlowPathWork::Done;
        }
        let expected_epoch = self.udp_pool.initialization_epoch();
        let backend = if honk_ebpf_common::conn::is_stateless_udp_ports(
            src_addr.port(),
            original_dst.port(),
        ) {
            None
        } else {
            match self.handle.udp_admission().await {
                Ok(guard) => Some(guard),
                Err(error) => {
                    debug!(%src_addr, %original_dst, %error, "Dropping UDP without kernel flow ownership");
                    return UdpSlowPathWork::Done;
                }
            }
        };
        if self.drain.should_reject() || !self.udp_pool.initialization_epoch_is(expected_epoch) {
            self.stats.record_udp_slow_permit_closed();
            return UdpSlowPathWork::Done;
        }
        let owner = if let Some(backend) = backend.as_ref() {
            let key = crate::control::connection::build_tuples_key(
                original_dst.ip(),
                original_dst.port(),
                src_addr.ip(),
                src_addr.port(),
                17,
            );
            match backend.owner(&key) {
                Ok(owner) => owner,
                Err(error) => {
                    debug!(%src_addr, %original_dst, %error, "Dropping UDP without kernel flow ownership");
                    return UdpSlowPathWork::Done;
                }
            }
        } else {
            UdpFlowOwner::new(0, None).expect("stateless UDP owner")
        };
        begin_udp_slow_path_at(
            &self.udp_pool,
            &self.stats,
            &self.udp_concurrency_limit,
            validated_dns.map(|validated| (self.dns_controller.as_ref(), validated)),
            input,
            None,
            owner,
            expected_epoch,
            enqueued_at,
        )
    }

    pub(super) fn spawn_work(
        &self,
        src_addr: SocketAddr,
        original_dst: SocketAddr,
        work: UdpSlowPathWork,
    ) {
        let dns_observation = |packet_route| {
            let mut observation = ConnectionObservation::begin_in(
                self.handle.native.as_deref(),
                crate::observe::vocab::Network::Udp,
                src_addr,
                original_dst,
                None,
            );
            observation.packet_route(packet_route);
            let observer =
                observation.observer(|| self.handle.published.load().generation, "client_dns");
            (observation, observer)
        };
        match work {
            UdpSlowPathWork::Done => {}
            #[cfg(feature = "legacy-tc")]
            UdpSlowPathWork::QueuedDatagram {
                data,
                raw_dns_route,
                expected_epoch,
                enqueued_at,
                permit,
                packet_route,
            } => {
                if self.drain.should_reject()
                    || !self.udp_pool.initialization_epoch_is(expected_epoch)
                {
                    self.stats.record_udp_slow_permit_closed();
                    return;
                }
                if let EndpointReservation::Initializing(mut lease) =
                    self.udp_pool.reserve_payload_or_enqueue_at(
                        honk_datapath::ScopeId::HOST,
                        src_addr,
                        original_dst,
                        DatagramPayload::Owned(data),
                        raw_dns_route.as_ref().map(RawDnsRoute::as_ref),
                        UdpFlowOwner::new(0, None).expect("stateless UDP owner"),
                        expected_epoch,
                        permit,
                        enqueued_at,
                        &self.stats,
                        None,
                    )
                {
                    lease.set_packet_route(packet_route);
                    self.spawn_work(src_addr, original_dst, UdpSlowPathWork::Initialize(lease));
                }
            }
            UdpSlowPathWork::Initialize(lease) => {
                let handle = self.handle.clone();
                let guard = ConnectionGuard::new(Arc::clone(&self.drain));
                self.udp_pool.spawn_slow_path(async move {
                    let _guard = guard;
                    if let Err(error) = handle.serve_udp_connection(lease).await {
                        debug!(%src_addr, %original_dst, %error, "Error handling UDP");
                    }
                });
            }
            UdpSlowPathWork::Dns {
                admission,
                data,
                validated,
                audit,
                packet_route,
            } => {
                let guard = ConnectionGuard::new(Arc::clone(&self.drain));
                let dns_controller = Arc::clone(&self.dns_controller);
                let (observation, observer) = dns_observation(packet_route);
                let operation = async move {
                    dns_controller
                        .handle_udp_dns_admitted(
                            &admission,
                            &data,
                            (src_addr, original_dst),
                            (validated, audit),
                            send_udp_reply_from_orig_dst,
                            &|| false,
                        )
                        .await;
                };
                let finish = move |()| {
                    observation.finish(
                        crate::observe::vocab::ConnectionState::Closed,
                        "dns_query_completed",
                    );
                    drop(guard);
                };
                if let Some(observer) = observer {
                    self.udp_pool
                        .spawn_slow_path(observer.scope(operation).map(finish));
                } else {
                    self.udp_pool.spawn_slow_path(operation.map(finish));
                }
            }
            UdpSlowPathWork::DnsRefused {
                runtime,
                udp_permit,
                response,
                audit,
                mut query,
                ingress,
                packet_route,
            } => {
                let guard = ConnectionGuard::new(Arc::clone(&self.drain));
                let dns_controller = Arc::clone(&self.dns_controller);
                let (observation, observer) = dns_observation(packet_route);
                if let Some(audit) = audit {
                    audit.finish(&response, None);
                }
                use std::time::Instant;
                let reply = async move |response: &[u8]| {
                    crate::observe::flows::dns::decision("rejected", Some("admission_refused"));
                    let result = runtime
                        .run_reply(send_udp_reply_from_orig_dst(
                            response,
                            src_addr,
                            original_dst,
                        ))
                        .await;
                    crate::observe::flows::dns::reply_delivery(
                        &result,
                        response.len(),
                        "client_send_failed",
                    );
                };
                let finish =
                    move |query: &mut RefusedQuery, response: &[u8], started: Instant, shared| {
                        observation.finish(
                            crate::observe::vocab::ConnectionState::Closed,
                            "dns_refusal_completed",
                        );
                        let history = dns_controller.dns_service();
                        if history.observer.recording() {
                            history.observer.observe_client(
                                &crate::observe::DnsTelemetry {
                                    wire: query.wire(response),
                                    ingress,
                                    shared,
                                },
                                Some(src_addr),
                                (None, Default::default()),
                                response,
                                started.elapsed(),
                            );
                        }
                        drop((udp_permit, guard));
                    };
                // Keep the lookup scope out of the unrecorded Tokio task's allocation.
                if let Some(observer) = observer {
                    self.udp_pool.spawn_slow_path(async move {
                        let started = Instant::now();
                        let operation = std::pin::pin!(reply(&response));
                        let telemetry =
                            crate::observe::DnsTelemetry::new(query.wire(&response), ingress, true);
                        observer
                            .scope(crate::observe::flows::dns::client_scope(
                                &telemetry,
                                honk_dns::query::DnsRequestMeta::new(
                                    Some(src_addr.ip()),
                                    Some(original_dst),
                                )
                                .with_origin(honk_dns::query::DnsRequestOrigin::Transparent),
                                operation,
                            ))
                            .await;
                        let shared = telemetry.shared;
                        finish(&mut query, &response, started, shared);
                    });
                } else {
                    self.udp_pool.spawn_slow_path(async move {
                        let started = Instant::now();
                        reply(&response).await;
                        finish(&mut query, &response, started, None);
                    });
                }
            }
        }
    }
}

pub(super) async fn udp_listener_loop(
    state: UdpLoopState,
    socket: Arc<UdpSocket>,
    family: &'static str,
    mut batch: UdpRecvBatch,
) {
    let local_addr = match socket.local_addr() {
        Ok(address) => address,
        Err(error) => {
            error!(family, %error, "UDP listener address unavailable");
            return;
        }
    };
    // A persistent receive error repeats every iteration; warn once per episode.
    let mut receive_failing = false;
    loop {
        if let Err(error) = recv_batch_from_with_orig_dst(&socket, local_addr, &mut batch).await {
            crate::logging::warn_on_entry!(
                !std::mem::replace(&mut receive_failing, true),
                family,
                %error,
                "UDP receive failed"
            );
            continue;
        }
        if std::mem::replace(&mut receive_failing, false) {
            info!(family, "UDP receive recovered");
        }
        let enqueued_at = udp_endpoint::queue_now();
        for index in 0..batch.len() {
            let (data, src_addr, metadata) = match batch.packet(index) {
                Ok(packet) => packet,
                Err(error) => {
                    debug!(family, %error, "Invalid UDP receive metadata");
                    continue;
                }
            };
            state
                .dispatch_datagram_at(data, src_addr, &metadata, enqueued_at)
                .await;
        }
    }
}

#[cfg(test)]
pub(super) fn dispatch_udp_slow_path(
    state: &UdpLoopState,
    src_addr: SocketAddr,
    original_dst: SocketAddr,
    data: &[u8],
    validated_dns: Option<ValidatedDnsQuery>,
) {
    let work = begin_udp_slow_path(
        &state.udp_pool,
        &state.stats,
        &state.udp_concurrency_limit,
        validated_dns.map(|validated| (state.dns_controller.as_ref(), validated)),
        src_addr,
        original_dst,
        data,
    );
    state.spawn_work(src_addr, original_dst, work);
}

#[cfg(test)]
pub(super) fn reserve_udp_slow_path(
    pool: &Arc<UdpEndpointPool>,
    stats: &StatsManager,
    concurrency_limit: &Arc<tokio::sync::Semaphore>,
    src_addr: SocketAddr,
    original_dst: SocketAddr,
    data: &[u8],
) -> Option<UdpInitLease> {
    match begin_udp_slow_path(
        pool,
        stats,
        concurrency_limit,
        None,
        src_addr,
        original_dst,
        data,
    ) {
        UdpSlowPathWork::Initialize(lease) => Some(lease),
        #[cfg(feature = "legacy-tc")]
        UdpSlowPathWork::QueuedDatagram { .. } => {
            unreachable!("socket admission cannot produce queued-only work")
        }
        UdpSlowPathWork::Dns { .. }
        | UdpSlowPathWork::DnsRefused { .. }
        | UdpSlowPathWork::Done => None,
    }
}

pub(super) fn try_admit_udp_slow_path(
    stats: &StatsManager,
    concurrency_limit: &Arc<tokio::sync::Semaphore>,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    match concurrency_limit.clone().try_acquire_owned() {
        Ok(permit) => {
            stats.record_udp_slow_permit_accepted();
            Some(permit)
        }
        Err(_) => {
            stats.record_udp_slow_permit_rejected();
            None
        }
    }
}

#[cfg(test)]
pub(super) fn udp_fast_path(
    udp_pool: &UdpEndpointPool,
    stats: &StatsManager,
    data: &[u8],
    client_addr: SocketAddr,
    original_dst: SocketAddr,
    validated_dns: Option<ValidatedDnsQuery>,
) -> bool {
    udp_fast_path_at(
        udp_pool,
        stats,
        IngressDatagram::new(client_addr, original_dst, data),
        validated_dns,
        None,
        udp_endpoint::queue_now(),
    )
}

fn udp_ingress_excluded(client_addr: SocketAddr, original_dst: SocketAddr) -> bool {
    if is_honk_internal_addr(&original_dst.ip()) || is_honk_internal_addr(&client_addr.ip()) {
        trace!(%client_addr, %original_dst, "Skipping honk-internal UDP");
        return true;
    }
    if is_broadcast_or_multicast(&original_dst.ip()) {
        trace!(%client_addr, %original_dst, "Skipping broadcast/multicast UDP");
        return true;
    }
    false
}

/// Ready hits only enqueue under existing byte/packet permits; transport I/O
/// stays with the endpoint driver and valid DNS keeps its separate query budget.
#[allow(clippy::too_many_arguments)]
fn udp_fast_path_at(
    udp_pool: &UdpEndpointPool,
    stats: &StatsManager,
    input: IngressDatagram<'_>,
    validated_dns: Option<ValidatedDnsQuery>,
    raw_dns_route: Option<RawDnsRoute<&str>>,
    enqueued_at: u32,
) -> bool {
    let IngressDatagram {
        source: client_addr,
        destination: original_dst,
        payload: data,
        ..
    } = input;
    if udp_ingress_excluded(client_addr, original_dst) {
        return true;
    }
    if original_dst.port() == 53 && validated_dns.is_some() {
        return false;
    }
    let Some(result) = udp_pool.fast_path_enqueue_at(
        honk_datapath::ScopeId::HOST,
        client_addr,
        original_dst,
        data,
        raw_dns_route,
        enqueued_at,
        stats,
    ) else {
        stats.record_udp_endpoint_miss();
        return false;
    };
    if matches!(
        result,
        EndpointReservation::QueueClosed | EndpointReservation::IdentityMismatch
    ) {
        return true;
    }
    stats.record_udp_endpoint_hit();
    debug!(%client_addr, %original_dst, "UDP endpoint enqueue");
    debug_assert!(matches!(
        result,
        EndpointReservation::Enqueued | EndpointReservation::QueueFull
    ));
    true
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod refusal_tests {
    use super::*;
    #[tokio::test]
    async fn admission_rechecks_drain_and_epoch_before_claiming_an_owner() {
        let plane = crate::control::tests::support::control_plane(Config::default());
        let state = UdpLoopState::new(&plane, false);
        let data = IngressDatagram::new(
            "192.0.2.4:41000".parse().unwrap(),
            "198.51.100.1:443".parse().unwrap(),
            b"payload",
        );
        for cause in ["drain", "epoch", "open"] {
            let before = state.stats.udp_snapshot().slow_permit_closed;
            let writer = plane.ebpf.write().await;
            let mut work =
                std::pin::pin!(state.admit_datagram_at(data, None, udp_endpoint::queue_now()));
            assert!(futures::poll!(&mut work).is_pending());
            match cause {
                "drain" => state.drain.start_rejecting(),
                "epoch" => assert!(state.udp_pool.cancel_initializers_and_wait().await),
                _ => (),
            }
            drop(writer);
            match work.await {
                UdpSlowPathWork::Done if cause != "open" => {
                    assert_eq!(state.stats.udp_snapshot().slow_permit_closed, before + 1);
                    assert!(state.udp_pool.is_empty());
                }
                UdpSlowPathWork::Initialize(_) if cause == "open" => (),
                _ => panic!("unexpected cold admission after {cause}"),
            }
            state.drain.stop_rejecting();
        }
    }

    #[tokio::test]
    async fn borrowed_dns_refusal_retains_only_the_reply_until_a_recorder_reads_it() {
        const TEST: &str = "control::udp_ingress::refusal_tests::borrowed_dns_refusal_retains_only_the_reply_until_a_recorder_reads_it";
        if crate::test_support::run_exact_in_child("HONK_DNS_REFUSAL_ALLOCATION_CHILD", TEST) {
            return;
        }
        let plane = crate::control::tests::support::control_plane(honk_config::Config::default());
        let controller = &plane.dns_controller;
        let runtime = controller.runtime_provider().current();
        let _occupied: Vec<_> = std::iter::from_fn(|| runtime.try_acquire_query().ok()).collect();
        let wire = honk_dns::wire::build_dns_query("refused.test", 28);
        let validated = validate_exact_dns_query(&wire).unwrap();
        let source = "127.0.0.1:53001".parse().unwrap();
        let refuse = || {
            begin_udp_dns_query(
                controller,
                &plane.stats,
                DatagramPayload::Borrowed(&wire),
                validated,
                source,
            )
        };
        let region = || stats_alloc::Region::new(&stats_alloc::INSTRUMENTED_SYSTEM);
        let admission = region();
        let UdpSlowPathWork::DnsRefused {
            response,
            mut query,
            ..
        } = refuse()
        else {
            panic!("saturated runtime must still admit a refusal reply")
        };
        let allocated = admission.change();
        assert_eq!(
            (allocated.allocations, allocated.reallocations),
            (1, 0),
            "only the returned wire buffer"
        );
        assert_eq!(response, honk_dns::response::build_dns_refused(&wire));
        assert_eq!(query.wire(&response), wire.as_slice());

        let state = UdpLoopState::new(&plane, false);
        let destination = "127.0.0.1:53".parse().unwrap();
        let plain = || assert!(state.udp_pool.spawn_slow_path(std::future::ready(())));
        plain();
        let enrollment = region();
        plain();
        let expected = enrollment.change();
        let work = refuse();
        let dispatch = region();
        state.spawn_work(source, destination, work);
        let actual = dispatch.change();
        assert_eq!(
            (actual.allocations, actual.reallocations),
            (expected.allocations, expected.reallocations),
            "an unrecorded refusal must allocate no more than an ordinary tracked task"
        );
    }
}
