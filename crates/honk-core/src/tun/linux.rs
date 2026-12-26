//! Daemon-owned Linux TUN capture and topology supervision.
use super::setup::{TunDevice, TunSetup};
#[cfg(feature = "packet-ebpf")]
use super::source;
use super::{
    multiqueue,
    pump::{self, *},
};
use crate::control::{
    ControlPlane,
    netstack::{OutputLease, PacketDriver, capture_scope_with_output, congestion_control},
    packet_endpoint::{PacketEndpointOwner, PacketEndpoints},
};
use anyhow::{Context as _, ensure};
use honk_config::{Config, datapath::DatapathConfig};
use honk_datapath::ScopeId;
use honk_netstack::{MemoryBudget, TxCaps};
use honk_xsk::{TopologyDrain, topology::Topology};
use std::{
    future::poll_fn,
    io,
    os::fd::AsRawFd,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Instant,
};
use tokio::io::unix::AsyncFd;

pub(super) const HOST_FACTS_TX_CAPS: TxCaps = TxCaps {
    csum4: true,
    csum6: true,
    ..TX_CAPS
};
pub(super) const STANDALONE_TX_CAPS: TxCaps = TxCaps {
    udp_csum4: true,
    udp_csum6: true,
    ..HOST_FACTS_TX_CAPS
};
pub(crate) fn validate_config(config: &Config) -> anyhow::Result<()> {
    let Some(DatapathConfig::Tun(tun)) = &config.datapath else {
        return Ok(());
    };
    ensure!(
        !tun.host_facts || tun.queues <= 1,
        "TUN host_facts requires a single queue"
    );
    tun.validate()?;
    ensure!(
        !config.global.nfqueue_enable,
        "{}",
        crate::TUN_NFQUEUE_ERROR
    );
    ensure!(
        config.global.lan_interface.is_empty() && config.global.wan_interface.is_empty(),
        "TUN does not accept global LAN/WAN capture interfaces"
    );
    ensure!(
        config.routing.default_mark.unwrap_or(0) == 0
            && config
                .routing
                .rules
                .iter()
                .all(|rule| rule.mark.unwrap_or(0) == 0),
        "TUN Endpoint cannot preserve traffic rule marks"
    );
    let mark = config.global.effective_so_mark();
    ensure!(
        mark != 0 && mark & 0xc800_0000 == 0,
        "TUN requires an exact nonreserved bypass mark"
    );
    let host_facts = tun.host_facts;
    ensure!(
        !host_facts || cfg!(feature = "packet-ebpf"),
        "TUN host_facts requires the built ebpf feature and actual source admission"
    );
    for rule in &config.routing.rules {
        let condition = &rule.condition;
        ensure!(
            (host_facts
                || (condition.process_name.is_empty() && condition.not.process_name.is_empty()))
                && condition.mac.is_empty()
                && condition.not.mac.is_empty(),
            "TUN process predicates require host_facts; MAC predicates are unavailable"
        );
    }
    Ok(())
}

pub(crate) fn validate_runtime(config: &Config, mock: bool) -> anyhow::Result<()> {
    validate_config(config)?;
    ensure!(
        !mock || !matches!(config.datapath, Some(DatapathConfig::Tun(_))),
        "TUN is a real device backend and rejects --mock-ebpf"
    );
    Ok(())
}

struct Runtime {
    pump: TunPump<true, TunDevice, Vec<PacketDriver>>,
    topology: AsyncFd<Topology>,
    setup: Option<TunSetup>,
    host_scope: Option<ScopeId>,
    #[cfg(feature = "packet-ebpf")]
    source: Option<source::Source>,
    pname_support: crate::ebpf::PnameSupportCell,
    owner: PacketEndpointOwner,
    closing: bool,
    expired_sources: u64,
    host_capacity_refusals: u64,
}

#[allow(
    clippy::large_enum_variant,
    reason = "Keep the joined ControlPlane on the owner stack without an extra teardown allocation"
)]
enum Turn {
    Joined(anyhow::Result<(ControlPlane, anyhow::Result<()>)>),
    Serviced(anyhow::Result<()>),
}

impl Runtime {
    fn close_capture(&mut self) -> anyhow::Result<()> {
        *self.pname_support.write() = crate::ebpf::PnameSupport::Unavailable;
        #[cfg(feature = "packet-ebpf")]
        let source_close = self.source.as_mut().map(source::Source::close).transpose();
        self.pump.admission.store(false, Ordering::Release);
        if let Some(fence) = &self.pump.direct_fence {
            fence.close();
        }
        let result = self
            .setup
            .as_mut()
            .expect("live TUN setup")
            .close_capture(self.pump.io.as_ref().expect("live TUN FD").get_ref());
        self.closing = true;
        for d in &mut self.pump.drivers {
            d.close_tun_direct();
        }
        self.pump.endpoints.close();
        #[cfg(feature = "packet-ebpf")]
        if let Err(error) = source_close {
            return match result {
                Ok(()) => Err(error),
                Err(cleanup) => Err(error.context(cleanup)),
            };
        }
        result
    }

    fn poll_startup(
        &mut self,
        cx: &mut Context<'_>,
        timer: Pin<&mut Option<tokio::time::Sleep>>,
        plane: &mut Option<ControlPlane>,
    ) -> Poll<anyhow::Result<()>> {
        if let Poll::Ready(result) = self.owner.poll_ready_with(cx, |p| *plane = Some(p)) {
            return Poll::Ready(result);
        }
        // Failed supervisor startup still needs its drivers until the join returns the plane.
        self.closing |= self.pump.endpoints.is_closing();
        match self.poll_service(cx, timer, false) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_turn(
        &mut self,
        cx: &mut Context<'_>,
        timer: Pin<&mut Option<tokio::time::Sleep>>,
    ) -> Poll<Turn> {
        if let Poll::Ready(result) = self.owner.poll_join_plane(cx) {
            return Poll::Ready(Turn::Joined(result));
        }
        self.poll_service(cx, timer, true).map(Turn::Serviced)
    }

    fn poll_service(
        &mut self,
        cx: &mut Context<'_>,
        mut timer: Pin<&mut Option<tokio::time::Sleep>>,
        active: bool,
    ) -> Poll<anyhow::Result<()>> {
        let mut topology_more = false;
        if active && !self.closing {
            if self.pump.endpoints.is_closing() || !self.pump.admission.load(Ordering::Acquire) {
                return Poll::Ready(Ok(()));
            }
            match poll_topology(&mut self.topology, cx, Topology::check_tun_changed)? {
                Poll::Ready(true) => {
                    return Poll::Ready(Err(anyhow::anyhow!(
                        "TUN routing topology changed; capture closed and restart required"
                    )));
                }
                Poll::Ready(false) => topology_more = true,
                Poll::Pending => {}
            }
        }
        let expired = std::cell::Cell::from_mut(&mut self.expired_sources);
        self.pump.poll_with(
            cx,
            timer.as_mut(),
            active && !self.closing,
            topology_more,
            |fd, rx| {
                #[cfg(feature = "packet-ebpf")]
                if let Some(source) = &mut self.source {
                    return match source.read(fd, rx) {
                        Ok(read) => Ok(Some((read.len, read.host))),
                        Err(e) if source::is_expired(&e) => {
                            expired.set(expired.get().saturating_add(1));
                            Ok(None)
                        }
                        Err(e) => Err(e),
                    };
                }
                read_packet(fd, rx).map(|n| Some((n, None)))
            },
            |endpoints,
             admission,
             plain_scope,
             host: Option<crate::control::netstack::HostIngress>,
             packet,
             meta,
             ingress| {
                if let Some(host) = host {
                    let scope = self
                        .host_scope
                        .context("Host read without prepared Host scope")?;
                    let result = endpoints.receive_host_with_source(
                        scope,
                        packet,
                        meta,
                        ingress,
                        &host,
                        false,
                        |_, _, _, _| admission.load(Ordering::Acquire) && !endpoints.is_closing(),
                    );
                    match result {
                        Ok(_) => {}
                        Err(error)
                            if error.kind() == io::ErrorKind::TimedOut
                                && Instant::now() >= host.source_horizon =>
                        {
                            expired.set(expired.get().saturating_add(1))
                        }
                        Err(_) if endpoints.is_closing() => {}
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory
                            ) =>
                        {
                            self.host_capacity_refusals =
                                self.host_capacity_refusals.saturating_add(1)
                        }
                        Err(error) => return Err(error).context("TUN Host Endpoint admission"),
                    }
                    Ok(())
                } else {
                    pump::admit_plain(endpoints, admission, plain_scope, packet, meta, ingress)
                }
            },
        )
    }
}
impl Drop for Runtime {
    fn drop(&mut self) {
        self.pump.admission.store(false, Ordering::Release);
        *self.pname_support.write() = crate::ebpf::PnameSupport::Unavailable;
        #[cfg(feature = "packet-ebpf")]
        if let Some(source) = &mut self.source {
            let _ = source.close();
        }
        self.pump.endpoints.close();
        self.pump.drivers.clear();
        drop(self.pump.io.take());
    }
}
pub(crate) fn poll_topology<T: AsRawFd, E: Default + PartialEq>(
    io: &mut AsyncFd<T>,
    cx: &mut Context<'_>,
    mut changed: impl FnMut(&mut T) -> io::Result<TopologyDrain<E>>,
) -> io::Result<Poll<E>> {
    for _ in 0..2 {
        let mut ready = match io.poll_read_ready_mut(cx) {
            Poll::Ready(result) => result?,
            Poll::Pending => return Ok(Poll::Pending),
        };
        match changed(ready.get_inner_mut())? {
            TopologyDrain::More(event) => {
                ready.retain_ready();
                return Ok(Poll::Ready(event));
            }
            TopologyDrain::Drained(event) => {
                ready.clear_ready();
                if event != E::default() {
                    return Ok(Poll::Ready(event));
                }
            }
        }
    }
    Ok(Poll::Ready(E::default()))
}
pub(crate) fn poll_flush<T: AsRawFd>(
    io: &AsyncFd<T>,
    cx: &mut Context<'_>,
    pending: &mut [Option<OutputLease>; BATCH],
    attempts: &mut usize,
    bytes: &mut usize,
    started: Instant,
    open: impl Fn() -> bool,
) -> io::Result<bool> {
    if !open() {
        return Ok(true);
    }
    let mut ready = match io.poll_write_ready(cx) {
        Poll::Ready(result) => result?,
        Poll::Pending => return Ok(false),
    };
    let accepted_before = *bytes;
    let (blocked, runnable) =
        flush_pending(pending, attempts, bytes, started, |header, packet| {
            if !open() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            ready
                .try_io(|inner| write_packet(inner.get_ref().as_raw_fd(), header, packet))
                .unwrap_or_else(|_| Err(io::ErrorKind::WouldBlock.into()))
        })?;
    if !open() {
        return Ok(true);
    }
    let writable = if blocked {
        // Clear only EAGAIN readiness, then register and recheck the next edge before sleeping.
        match io.poll_write_ready(cx) {
            Poll::Ready(result) => {
                drop(result?);
                true
            }
            Poll::Pending => false,
        }
    } else {
        false
    };
    Ok(runnable || writable || *bytes != accepted_before)
}

pub(super) fn flush_pending(
    pending: &mut [Option<OutputLease>; BATCH],
    attempts: &mut usize,
    bytes: &mut usize,
    started: Instant,
    mut write: impl FnMut(&[u8; VNET_BYTES], &[u8]) -> io::Result<usize>,
) -> io::Result<(bool, bool)> {
    let mut dropped = false;
    for output in pending {
        let Some(lease) = output.as_ref() else {
            continue;
        };
        let header = vnet_header(lease.packet(), lease.transmit())?;
        loop {
            if turn_limit(*attempts, *bytes, started, BATCH * 2) {
                return Ok((false, true));
            }
            *attempts += 1;
            let length = VNET_BYTES + lease.packet().len();
            let result = write(&header, lease.packet())
                .and_then(|count| require_complete_write(count, length));
            match consume_write(result) {
                Ok(written) => {
                    if written {
                        *bytes += length;
                    } else {
                        dropped = true;
                    }
                    drop(output.take());
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    return Ok((true, false));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }
    // Even a batch consisting entirely of drops freed credit for another pull.
    Ok((false, dropped))
}
pub(crate) async fn run(
    plane: ControlPlane,
    pin_root: &std::path::Path,
    admission: Arc<AtomicBool>,
    pname_support: crate::ebpf::PnameSupportCell,
) -> (Option<ControlPlane>, anyhow::Result<()>) {
    let backend = plane.policy_backend_handle();
    let budget = plane.capture_budget("tun");
    let (plane, result) = run_owned(
        plane,
        pin_root,
        admission,
        pname_support,
        Arc::clone(&budget),
    )
    .await;
    tracing::debug!(used_bytes = budget.used(), "TUN capture owners joined");
    let result = match (result, backend.write().await.cleanup().await) {
        (Ok(()), cleanup) => cleanup,
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(cleanup)) => Err(error.context(cleanup)),
    };
    if result.is_ok() {
        tracing::info!("TUN datapath stopped");
    }
    (plane, result)
}

pub(super) fn finish_failed_setup(setup: TunSetup, error: anyhow::Error) -> anyhow::Error {
    match setup.finish(false) {
        Ok(()) => error,
        Err(cleanup) => error.context(cleanup),
    }
}

fn finish_startup(
    setup: Option<TunSetup>,
    #[cfg(feature = "packet-ebpf")] source: Option<source::Source>,
    mut error: anyhow::Error,
) -> anyhow::Error {
    #[cfg(feature = "packet-ebpf")]
    if let Some(mut source) = source {
        if let Err(close) = source.close() {
            error = error.context(close);
        }
        if let Err(finish) = source.finish() {
            error = error.context(finish);
        }
    }
    if let Some(setup) = setup {
        error = finish_failed_setup(setup, error);
    }
    error
}

async fn run_owned(
    plane: ControlPlane,
    _pin_root: &std::path::Path,
    admission: Arc<AtomicBool>,
    pname_support: crate::ebpf::PnameSupportCell,
    budget: Arc<MemoryBudget>,
) -> (Option<ControlPlane>, anyhow::Result<()>) {
    let config = plane.published().load().config.as_ref().clone();
    let shutdown = plane.shutdown_intent();
    let prepared = (|| -> anyhow::Result<_> {
        validate_config(&config)?;
        let dns = PacketEndpoints::prepare_dns_bind(&config)?;
        let capacity = plane.packet_udp_capacity(budget.limit(), budget.limit() - budget.used());
        ensure!(capacity != 0, "TUN requires a funded UDP endpoint capacity");
        Ok((dns, capacity))
    })();
    let (dns, capacity) = match prepared {
        Ok(prepared) => prepared,
        Err(error) => return (Some(plane), Err(error)),
    };
    let tun = config
        .datapath
        .as_ref()
        .and_then(|value| value.tun())
        .unwrap();
    if tun.queues > 1 {
        return multiqueue::run(plane, &config, budget, admission, dns, capacity).await;
    }
    let Some(memory) = budget.reserve(
        size_of::<Runtime>()
            + RX_BYTES
            + 4 * size_of::<(
                crate::control::netstack::PacketScope,
                crate::control::netstack::PacketOwner,
            )>(),
    ) else {
        return (
            Some(plane),
            Err(anyhow::anyhow!("TUN receive and runtime metadata capacity")),
        );
    };
    #[cfg(feature = "packet-ebpf")]
    let mut source = if tun.host_facts {
        match source::Source::prepare(&config, &budget, _pin_root) {
            Ok(source) => Some(source),
            Err(error) => return (Some(plane), Err(error)),
        }
    } else {
        None
    };
    let (setup, devices, topology) = match TunSetup::prepare(
        &config,
        1,
        #[cfg(feature = "packet-ebpf")]
        source.as_mut(),
    ) {
        Ok(prepared) => prepared,
        Err(error) => {
            return (
                Some(plane),
                Err(finish_startup(
                    None,
                    #[cfg(feature = "packet-ebpf")]
                    source,
                    error,
                )),
            );
        }
    };
    let [device]: [TunDevice; 1] = devices
        .try_into()
        .unwrap_or_else(|_| unreachable!("single-queue TUN setup returned another count"));
    // SAFETY: these concrete owners never replace their descriptors while registered.
    let io = match unsafe { AsyncFd::register(device) } {
        Ok(io) => io,
        Err(error) => {
            let (device, error) = error.into_parts();
            drop(device);
            return (
                Some(plane),
                Err(finish_startup(
                    Some(setup),
                    #[cfg(feature = "packet-ebpf")]
                    source,
                    error.into(),
                )),
            );
        }
    };
    // SAFETY: the subscribed watcher retains its descriptor unchanged while registered.
    let topology = match unsafe { AsyncFd::register(topology) } {
        Ok(topology) => topology,
        Err(error) => {
            let (topology, error) = error.into_parts();
            drop(topology);
            drop(io);
            return (
                Some(plane),
                Err(finish_startup(
                    Some(setup),
                    #[cfg(feature = "packet-ebpf")]
                    source,
                    error.into(),
                )),
            );
        }
    };
    let uso = setup.uso();
    let mut pairs = Vec::with_capacity(1 + usize::from(tun.host_facts));
    let prepared_scopes = (|| -> anyhow::Result<_> {
        let realms = 1 + usize::from(tun.host_facts);
        let cc = congestion_control(tun.tcp_congestion_control);
        let pair = capture_scope_with_output(
            u32::from(tun.mtu),
            realms,
            128,
            u16::MAX as usize,
            if tun.host_facts {
                HOST_FACTS_TX_CAPS
            } else {
                TxCaps {
                    uso4: uso,
                    uso6: uso,
                    ..STANDALONE_TX_CAPS
                }
            },
            cc,
            &budget,
        )?;
        let plain_scope = pair.0.scope();
        pairs.push(pair);
        let host_scope = if tun.host_facts {
            let pair = capture_scope_with_output(
                u32::from(tun.mtu),
                realms,
                128,
                u16::MAX as usize,
                HOST_FACTS_TX_CAPS,
                cc,
                &budget,
            )?;
            let scope = pair.0.scope();
            pairs.push(pair);
            pairs.last().unwrap().0.prepare_host()?;
            Some(scope)
        } else {
            None
        };
        Ok((plain_scope, host_scope))
    })();
    let (plain_scope, host_scope) = match prepared_scopes {
        Ok(scopes) => scopes,
        Err(error) => {
            for (scope, _) in &pairs {
                scope.shutdown(true);
            }
            for (_, owner) in pairs {
                owner.run().await;
            }
            drop(io);
            return (
                Some(plane),
                Err(finish_startup(
                    Some(setup),
                    #[cfg(feature = "packet-ebpf")]
                    source,
                    error,
                )),
            );
        }
    };
    let (mut plane, started) =
        PacketEndpoints::start_driven_reclaim(plane, pairs, capacity, dns, plain_scope).await;
    let (endpoints, owner, drivers) = match started {
        Ok(started) => started,
        Err(error) => {
            drop(io);
            return (
                plane,
                Err(finish_startup(
                    Some(setup),
                    #[cfg(feature = "packet-ebpf")]
                    source,
                    error,
                )),
            );
        }
    };
    let mut runtime = Runtime {
        pump: TunPump {
            io: Some(io),
            drivers,
            direct_fence: None,
            plain_scope,
            endpoints,
            admission,
            rx: ReceiveBuffer::new(RX_BYTES, uso),
            active_rx: false,
            first_group: 0,
            pressure_retry: None,
            _memory: memory,
        },
        topology,
        setup: Some(setup),
        host_scope,
        #[cfg(feature = "packet-ebpf")]
        source,
        pname_support,
        owner,
        closing: false,
        expired_sources: 0,
        host_capacity_refusals: 0,
    };
    let timer = None;
    tokio::pin!(timer);
    let started = async {
        for driver in &mut runtime.pump.drivers {
            driver.prepare_tun_output()?;
        }
        if !tun.host_facts {
            runtime.pump.active_rx = true;
            runtime.pump.direct_fence =
                PacketDriver::prepare_tun_direct(&mut runtime.pump.drivers, &budget)?;
            if let Some(driver) = runtime.pump.drivers.first_mut() {
                driver.enable_tun_direct_active_poll();
                poll_fn(|cx| Poll::Ready(driver.register_tun_direct(cx))).await?;
            }
        }
        poll_fn(|cx| runtime.poll_startup(cx, timer.as_mut(), &mut plane)).await
    }
    .await;
    if let Err(mut error) = started {
        if let Err(close) = runtime.close_capture() {
            error = error.context(close);
        }
        while !runtime.owner.is_joined() {
            match poll_fn(|cx| runtime.poll_turn(cx, timer.as_mut())).await {
                Turn::Joined(Ok((reclaimed, result))) => {
                    plane = Some(reclaimed);
                    if let Err(cleanup) = result {
                        error = error.context(cleanup);
                    }
                }
                Turn::Joined(Err(cleanup)) | Turn::Serviced(Err(cleanup)) => {
                    error = error.context(cleanup);
                }
                Turn::Serviced(Ok(())) => {}
            }
            tokio::task::yield_now().await;
        }
        runtime.pump.drivers.clear();
        drop(runtime.pump.io.take());
        return (
            plane,
            Err(finish_startup(
                runtime.setup.take(),
                #[cfg(feature = "packet-ebpf")]
                runtime.source.take(),
                error,
            )),
        );
    }
    let activated = (|| -> anyhow::Result<()> {
        let topology = runtime
            .setup
            .as_mut()
            .unwrap()
            .activate(std::iter::once(runtime.pump.io.as_ref().unwrap().get_ref()))?;
        // SAFETY: the final watcher retains its subscribed descriptor unchanged.
        runtime.topology = unsafe { AsyncFd::register(topology) }.map_err(io::Error::from)?;
        ensure!(
            !runtime.topology.get_mut().check_changed()?,
            "TUN topology changed before publication"
        );
        ensure!(
            !runtime.pump.endpoints.is_closing() && !shutdown.requested(),
            "TUN closed before capture publication"
        );
        #[cfg(feature = "packet-ebpf")]
        if let Some(source) = &mut runtime.source {
            source.activate()?;
            *runtime.pname_support.write() = source.pname_support();
        }
        runtime.pump.admission.store(true, Ordering::Release);
        runtime.pump.endpoints.capture_ready()?;
        Ok(())
    })();
    let mut failure = activated.err();
    if failure.is_none() {
        tracing::info!("TUN datapath ready");
        if let Err(error) =
            libsystemd::daemon::notify(false, &[libsystemd::daemon::NotifyState::Ready])
        {
            tracing::warn!(%error, "sd_notify readiness failed");
        }
    }
    let joined = loop {
        if !runtime.closing
            && (failure.is_some() || shutdown.requested() || runtime.pump.endpoints.is_closing())
            && let Err(error) = runtime.close_capture()
        {
            failure.get_or_insert(error);
        }
        let turn = tokio::select! {
            turn = poll_fn(|cx| poll_turns(cx, |cx| {
                if !runtime.closing && (shutdown.requested() || runtime.pump.endpoints.is_closing()) {
                    return Poll::Ready(Some(None));
                }
                runtime.poll_turn(cx,timer.as_mut()).map(|turn| match turn {
                    Turn::Serviced(Ok(()))=>None,
                    other=>Some(Some(other)),
                })
            })) => turn,
            _ = shutdown.wait(), if !runtime.closing => None,
        };
        match turn {
            Some(Turn::Joined(result)) => break result,
            Some(Turn::Serviced(Err(error))) => {
                if failure.is_none() {
                    tracing::error!(cause = %error, message = "TUN owner failed closed");
                }
                failure.get_or_insert(error);
            }
            Some(Turn::Serviced(Ok(()))) | None => {}
        }
    };
    if !runtime.closing
        && let Err(error) = runtime.close_capture()
    {
        failure.get_or_insert(error);
    }
    let plane = match joined {
        Ok((plane, result)) => {
            if let Err(error) = result {
                failure.get_or_insert(error);
            }
            Some(plane)
        }
        Err(error) => {
            failure.get_or_insert(error);
            None
        }
    };
    if let Some(fence) = &runtime.pump.direct_fence {
        fence.close_and_join().await;
    }
    runtime.pump.drivers.clear();
    drop(runtime.pump.io.take());
    #[cfg(feature = "packet-ebpf")]
    if let Some(source) = runtime.source.take()
        && let Err(error) = source.finish()
    {
        failure.get_or_insert(error);
    }
    if let Err(error) = runtime.setup.take().unwrap().finish(failure.is_none()) {
        failure.get_or_insert(error);
    }
    (plane, failure.map_or(Ok(()), Err))
}
