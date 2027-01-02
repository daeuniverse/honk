//! Daemon-owned Linux TUN capture and topology supervision.
use super::pump::*;
use super::setup::{TunDevice, TunSetup};
#[cfg(feature = "packet-ebpf")]
use super::source;
use super::worker::TunWorkers;
use crate::control::{
    ControlPlane,
    netstack::{
        OutputLease, PacketDriver, PacketRealmPlan, capture_scope_with_output, capture_tun_realm,
        congestion_control,
    },
    packet_endpoint::PacketEndpoints,
};
use anyhow::{Context as _, ensure};
use honk_config::{Config, datapath::DatapathConfig};
use honk_datapath::ScopeId;
use honk_netstack::TxCaps;
use honk_quota::MemoryBudget;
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

/// One authenticated vnet reader services the plain and HostFacts scopes.
struct HostPump {
    io: AsyncFd<Arc<TunDevice>>,
    drivers: Vec<PacketDriver>,
    endpoints: PacketEndpoints,
    admission: Arc<AtomicBool>,
    plain_scope: ScopeId,
    rx: ReceiveBuffer,
    first_group: usize,
    pressure_retry: Option<Instant>,
    pressure_streak: u8,
    _memory: honk_quota::MemoryReservation,
    host_scope: ScopeId,
}

impl HostPump {
    fn poll_service(
        &mut self,
        cx: &mut Context<'_>,
        timer: Pin<&mut Option<tokio::time::Sleep>>,
        active: bool,
        #[cfg(feature = "packet-ebpf")] source: &mut Option<source::Source>,
    ) -> Poll<anyhow::Result<()>> {
        let endpoints = &self.endpoints;
        let open = || self.admission.load(Ordering::Acquire) && !endpoints.is_closing();
        if active && !open() {
            return Poll::Ready(Ok(()));
        }
        let now = Instant::now();
        let mut latest = now;
        let drivers = &mut self.drivers;
        drivers.iter_mut().for_each(|d| d.begin_turn(now));
        let result = (|| -> anyhow::Result<bool> {
            if !active {
                self.pressure_retry = None;
                self.pressure_streak = 0;
                return Ok(false);
            }
            let io = &self.io;
            let (read_more, read_any) = if let Poll::Ready(ready) = io.poll_read_ready(cx) {
                let mut ready = ready.context(PumpError::Read)?;
                let plain_scope = self.plain_scope;
                let host_scope = self.host_scope;
                let read = |buf: &mut [u8]| {
                    ready
                        .try_io(|inner| {
                            let fd = inner.get_ref().as_raw_fd();
                            #[cfg(feature = "packet-ebpf")]
                            if let Some(source) = &mut *source {
                                return match source.read(fd, buf) {
                                    Ok(read) => Ok(Some((read.len, read.host))),
                                    Err(e) if source::is_expired(&e) => Ok(None),
                                    Err(e) => Err(e),
                                };
                            }
                            read_packet(fd, buf).map(|n| Some((n, None)))
                        })
                        .unwrap_or_else(|_| Err(io::ErrorKind::WouldBlock.into()))
                };
                let admit = |host: Option<crate::control::netstack::HostIngress>,
                             packet: &[u8],
                             meta| {
                    let Some(host) = host else {
                        return admit_packet(endpoints, plain_scope, packet, meta, now, |_, _| {
                            open()
                        });
                    };
                    let result = endpoints.receive_host_with_source(
                        host_scope,
                        packet,
                        meta,
                        now,
                        &host,
                        false,
                        |_, _, _, _| open(),
                    );
                    if result
                        .as_ref()
                        .is_err_and(|e| e.kind() == io::ErrorKind::TimedOut)
                        && Instant::now() >= host.source_horizon
                    {
                        return Ok(());
                    }
                    admit_result(result, endpoints).context("TUN Host Endpoint admission")
                };
                self.rx.receive::<true, _>(
                    now,
                    open,
                    read,
                    || ready_again(io.poll_read_ready(cx)),
                    admit,
                )?
            } else {
                (false, false)
            };
            if read_any {
                latest = Instant::now().max(latest);
            }
            let write_more = if self.pressure_retry.is_some_and(|until| latest < until) {
                false
            } else {
                self.pressure_retry = None;
                poll_outputs(
                    &self.io,
                    drivers,
                    &mut self.first_group,
                    Some((&mut self.pressure_retry, &mut self.pressure_streak)),
                    cx,
                    latest,
                    open,
                )
                .context(PumpError::Write)?
            };
            if write_more {
                latest = Instant::now().max(latest);
            }
            Ok(read_more || write_more)
        })();
        let serviced =
            finish_turn_drivers(drivers, cx, latest, result, self.pressure_retry.is_some())?;
        let deadline = drivers
            .iter()
            .filter_map(PacketDriver::deadline)
            .chain(self.pressure_retry)
            .min();
        if serviced {
            if self.pressure_retry.is_some() {
                let _ = poll_deadline(timer, deadline, latest, cx);
            }
            return Poll::Ready(Ok(()));
        }
        poll_deadline(timer, deadline, latest, cx).map(Ok)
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
    // Re-register even if this turn is runnable after partial progress.
    let writable = blocked && ready_again(io.poll_write_ready(cx))?;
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

fn record(outcome: &mut anyhow::Result<()>, next: anyhow::Result<()>) {
    if let Err(error) = next {
        *outcome = Err(match std::mem::replace(outcome, Ok(())) {
            Ok(()) => error,
            Err(original) => original.context(error),
        });
    }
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
    let count = usize::from(tun.queues);
    let stats = plane.stats_handle();
    let mut plane = Some(plane);
    #[cfg(feature = "packet-ebpf")]
    let mut source = None;
    let mut setup = None;
    let mut outcome = async {
        #[cfg(feature = "packet-ebpf")]
        if tun.host_facts {
            source = Some(source::Source::prepare(&config, &budget, _pin_root)?);
        }
        let (prepared, devices, guarded) = TunSetup::prepare(&config, tun.queues,
            #[cfg(feature = "packet-ebpf")]
            source.as_mut(),
        )?;
        let setup = setup.insert(prepared);
        ensure!(devices.len() == count, "incomplete TUN device set");
        let devices: Vec<_> = devices.into_iter().map(Arc::new).collect();
        let device = devices[0].clone();
        let mut worker = if tun.host_facts { None } else {
            Some(TunWorkers::new(devices, admission.clone(), &budget)?)
        };
        let uso = setup.uso();
        let mtu = u32::from(tun.mtu);
        let cc = congestion_control(tun.tcp_congestion_control);
        let mut host_scope = None;
        let (plans, plain_scope) = if tun.host_facts {
            let pair = || capture_scope_with_output(mtu, 2, 128, u16::MAX as usize, HOST_FACTS_TX_CAPS, cc, &budget);
            let plain = pair()?;
            let host = match pair() {
                Ok(host) => host,
                Err(error) => { plain.1.shutdown().await; return Err(error); }
            };
            if let Err(error) = host.0.prepare_host() {
                plain.1.shutdown().await;
                host.1.shutdown().await;
                return Err(error.into());
            }
            host_scope = Some(host.0.scope());
            let id = plain.0.scope();
            (vec![PacketRealmPlan::from(plain), host.into()], id)
        } else {
            let caps = TxCaps { uso4: uso, uso6: uso, ..STANDALONE_TX_CAPS };
            let (realm, owners) = capture_tun_realm(mtu, count, caps, cc, &budget)?;
            let id = realm.scope();
            let realm = realm.install_admission_fence(admission.clone()).map(|()| realm);
            (vec![PacketRealmPlan { realm, owners }], id)
        };
        let (reclaimed, started) = PacketEndpoints::start_driven_reclaim(plane.take().unwrap(), plans, capacity, dns, plain_scope).await;
        plane = reclaimed;
        let (endpoints, mut owner, mut drivers) = started?;
        let mut host = None;
        let timer = None;
        tokio::pin!(timer);
        let mut joined = None;
        let mut published = false;
        let mut result = async {
            if let Some(native) = &mut worker {
                tokio::select! {
                    biased;
                    _ = shutdown.wait() => anyhow::bail!("TUN shutdown before capture publication"),
                    ready = native.start(std::mem::take(&mut drivers), &endpoints, uso) => ready?,
                }
            } else {
                let memory = budget.reserve(size_of::<HostPump>() + RX_BYTES + 2 * size_of::<PacketDriver>()).context("TUN Host pump memory")?;
                // SAFETY: the Arc holds the same owned descriptor through deregistration.
                let io = unsafe { AsyncFd::register(device.clone()) }.map_err(io::Error::from)?;
                let host = host.insert(HostPump {
                    io, drivers: std::mem::take(&mut drivers),
                    plain_scope, endpoints: endpoints.clone(), admission: admission.clone(),
                    rx: ReceiveBuffer::new(RX_BYTES, false), first_group: 0, pressure_retry: None, pressure_streak: 0, _memory: memory,
                    host_scope: host_scope.context("Host read without prepared Host scope")?,
                });
                for driver in &mut host.drivers { driver.prepare_tun_output()?; }
            }
            poll_fn(|cx| {
                if let Poll::Ready(result) = owner.poll_ready_with(cx, |p| plane = Some(p)) { return Poll::Ready(result); }
                if let Some(h) = &mut host && h.poll_service(cx, timer.as_mut(), false, #[cfg(feature="packet-ebpf")] &mut source)?.is_ready() {
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            }).await?;
            ensure!(!endpoints.is_closing() && !shutdown.requested(), "TUN closed before capture publication");
            ensure!(worker.as_ref().is_none_or(TunWorkers::starting), "TUN worker stopped before capture publication");
            let files = worker.as_ref().map_or(std::slice::from_ref(&device), |w| &w.devices);
            let topology = setup.activate(files.iter().map(AsRef::as_ref))?;
            // SAFETY: Topology owns its subscribed file until deregistration.
            let mut topology = unsafe { AsyncFd::register(topology) }.map_err(io::Error::from)?;
            ensure!(!topology.get_mut().check_changed()?, "TUN topology changed before publication");
            ensure!(!endpoints.is_closing() && !shutdown.requested(), "TUN closed during capture publication");
            #[cfg(feature = "packet-ebpf")]
            if let Some(source) = &mut source {
                source.activate()?;
                *pname_support.write() = source.pname_support();
            }
            admission.store(true, Ordering::Release);
            endpoints.capture_ready()?;
            published = true;
            if let Some(native) = &worker { native.activate(&stats)?; }
            drop(guarded);
            tracing::info!(queues = count, "TUN datapath ready");
            if let Err(error) = libsystemd::daemon::notify(false, &[libsystemd::daemon::NotifyState::Ready]) {
                tracing::warn!(%error, "sd_notify readiness failed");
            }
            tokio::select! {
                value = poll_fn(|cx| owner.poll_join_plane(cx)) => joined = Some(value),
                _ = shutdown.wait() => {},
                value = poll_fn(|cx| poll_turns(cx, |cx| {
                    // More(false) retained readiness: keep draining within the cooperative budget.
                    match poll_topology(&mut topology, cx, Topology::check_tun_changed)? {
                        Poll::Ready(true) => Poll::Ready(Some(Err(anyhow::anyhow!("TUN topology changed; restart required")))),
                        Poll::Ready(false) => Poll::Ready(None),
                        Poll::Pending => Poll::Pending,
                    }
                })) => return value,
                value = async {
                    if let Some(native) = &worker { native.stopped().await; return Ok(()); }
                    let pump = host.as_mut().unwrap();
                    poll_fn(|cx| poll_turns(cx, |cx| {
                        if endpoints.is_closing() || !admission.load(Ordering::Acquire) { return Poll::Ready(Some(Ok(()))); }
                        pump.poll_service(cx, timer.as_mut(), true, #[cfg(feature="packet-ebpf")] &mut source)?.map(|()| None)
                    })).await
                } => return value,
            }
            Ok(())
        }.await;
        admission.store(false, Ordering::Release);
        *pname_support.write() = crate::ebpf::PnameSupport::Unavailable;
        #[cfg(feature = "packet-ebpf")]
        if let Some(source) = &mut source { record(&mut result, source.close()); }
        record(&mut result, setup.close_capture(&device));
        if let Some(native) = &worker { native.drain(); }
        endpoints.close();
        drop(drivers);
        if !owner.is_joined() {
            joined = Some(poll_fn(|cx| {
                if let Poll::Ready(join) = owner.poll_join_plane(cx) { return Poll::Ready(join); }
                if let Some(h) = &mut host
                    && let Poll::Ready(turn) = h.poll_service(cx, timer.as_mut(), false, #[cfg(feature="packet-ebpf")] &mut source)
                {
                    match turn {
                        Ok(()) => cx.waker().wake_by_ref(),
                        Err(error) => {
                            record(&mut result, Err(error));
                            host = None;
                        }
                    }
                }
                Poll::Pending
            }).await);
        }
        if let Some(join) = joined {
            record(&mut result, join.and_then(|(p, outcome)| { plane = Some(p); outcome }));
        }
        if let Some(native) = worker { record(&mut result, native.join().await); }
        // Queue failures arrive only through the join. Setup failures are reported by the caller.
        if published && let Err(error) = &result {
            tracing::error!(cause = %error, message = "TUN owner failed closed");
        }
        result
    }.await;
    #[cfg(feature = "packet-ebpf")]
    if let Some(mut source) = source {
        record(&mut outcome, source.close());
        record(&mut outcome, source.finish());
    }
    if let Some(setup) = setup {
        let finish = setup.finish(outcome.is_ok());
        record(&mut outcome, finish);
    }
    (plane, outcome)
}
