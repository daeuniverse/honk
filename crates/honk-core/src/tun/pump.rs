//! Framing and bounded packet turns; device setup and capture authority remain with the owner.
use crate::control::{
    netstack::{DirectRelayFence, PacketDriver, TunOutput},
    packet_endpoint::PacketEndpoints,
};
use anyhow::{Context as _, ensure};
use honk_datapath::{ScopeId, buffer::TxClass};
use honk_netstack::{
    Csum, GsoKind, GsoRx, MemoryBudget, MemoryReservation, RxMeta, Transmit, TxCsum, wire,
};
use std::{
    future::poll_fn,
    io,
    os::fd::{AsRawFd, OwnedFd, RawFd},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::io::unix::AsyncFd;
pub(crate) const BATCH: usize = 32;
pub(super) const VNET_BYTES: usize = 10;
const TUN_IOVECS: usize = 20;
pub(super) const GSO_UDP_L4: u8 = 5;
pub(crate) const MAX_IP_BYTES: usize = 40 + u16::MAX as usize;
pub(crate) const TX_CAPS: honk_netstack::TxCaps = honk_netstack::TxCaps {
    tso4: true,
    tso6: true,
    ..honk_netstack::TxCaps::NONE
};
pub(crate) const RX_BYTES: usize = VNET_BYTES + MAX_IP_BYTES + 1;
pub(super) const TURN_BYTES: usize = 1 << 20;
pub(super) const TURN_TIME: Duration = Duration::from_millis(1);
const ENOBUFS_STREAK_LIMIT: u8 = 4;
const PRESSURE_RETRY_DELAY: Duration = Duration::from_millis(1);

fn pump_now<const VNET: bool>() -> Instant {
    // Bare socketpair tests advance protocol time without sleeping through TIME_WAIT.
    #[cfg(test)]
    if !VNET {
        return tokio::time::Instant::now().into_std();
    }
    Instant::now()
}

const fn record_bytes<const VNET: bool>(len: usize) -> usize {
    if VNET { VNET_BYTES + len } else { len }
}

/// Typed context preserves the original io::Error for callers of poll_turn.
#[derive(Debug, thiserror::Error)]
pub(crate) enum PumpError {
    #[error("TUN packet read")]
    Read,
    #[error("TUN packet write")]
    Write,
    #[error("TUN packet reader reached EOF")]
    Eof,
    #[error("TUN record exceeds {0} IP representation")]
    Oversized(&'static str),
}

pub(super) struct ReceiveBuffer {
    bytes: Box<[u8]>,
    uso: bool,
    malformed: u64,
}
impl ReceiveBuffer {
    pub(super) fn new(size: usize, uso: bool) -> Self {
        Self {
            bytes: vec![0; size].into_boxed_slice(),
            uso,
            malformed: 0,
        }
    }
    fn decode<const VNET: bool>(&self, length: usize) -> anyhow::Result<Option<(&[u8], RxMeta)>> {
        ensure!(length != 0, PumpError::Eof);
        ensure!(
            length < self.bytes.len(),
            PumpError::Oversized(if VNET { "vnet and ordinary" } else { "bare" })
        );
        let record = &self.bytes[..length];
        Ok(if VNET {
            decode_record_with_uso(record, self.uso)
        } else {
            exact_record(record).then_some((record, RxMeta::VERIFY))
        })
    }
    #[expect(clippy::too_many_arguments)]
    fn read_batch<const VNET: bool, T: AsRawFd, M>(
        &mut self,
        io: &AsyncFd<T>,
        cx: &mut Context<'_>,
        started: Instant,
        active_rx: bool,
        open: impl Fn() -> bool,
        mut read: impl FnMut(RawFd, &mut [u8]) -> io::Result<Option<(usize, M)>>,
        mut deliver: impl FnMut(M, &[u8], RxMeta) -> anyhow::Result<()>,
    ) -> anyhow::Result<(bool, bool)> {
        let mut poll_ready = || match io.poll_read_ready(cx) {
            Poll::Ready(result) => result.map(Some).context(PumpError::Read),
            Poll::Pending => Ok(None),
        };
        let mut ready = None;
        if !active_rx {
            ready = poll_ready()?;
            if ready.is_none() {
                return Ok((false, false));
            }
        }
        let mut service_at = started;
        let mut bytes = 0;
        for attempt in 0..BATCH {
            if !open() {
                return Ok((false, bytes > 0));
            }
            if turn_limit_at(
                attempt,
                bytes,
                started,
                BATCH,
                &mut service_at,
                pump_now::<VNET>,
            ) {
                return Ok((true, bytes > 0));
            }
            let mut read_one = || read(io.as_raw_fd(), &mut self.bytes);
            let result = match &mut ready {
                Some(guard) => match guard.try_io(|_| read_one()) {
                    Ok(result) => result,
                    Err(_) => return Ok((poll_ready()?.is_some(), bytes > 0)),
                },
                None => read_one(),
            };
            let (len, meta) = match result {
                Ok(Some(record)) => record,
                Ok(None) => continue,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    // The edge may be newer than the failed read. Only a guarded
                    // retry may clear it, and that retry costs a batch slot.
                    ready = poll_ready()?;
                    if ready.is_none() {
                        return Ok((false, bytes > 0));
                    }
                    continue;
                }
                Err(error) => return Err(error).context(PumpError::Read),
            };
            bytes += len;
            match self.decode::<VNET>(len)? {
                Some((packet, rx)) => deliver(meta, packet, rx)?,
                None => self.malformed = self.malformed.saturating_add(1),
            }
        }
        Ok((true, bytes > 0))
    }
}

/// An exclusively driven TUN queue. The bare specialization owns an external raw-IP FD.
pub struct TunPump<
    const VNET: bool,
    T: AsRawFd = OwnedFd,
    D: AsMut<[PacketDriver]> + AsRef<[PacketDriver]> = [PacketDriver; 1],
> {
    pub(super) io: Option<AsyncFd<T>>,
    pub(super) drivers: D,
    pub(super) direct_fence: Option<Arc<DirectRelayFence>>,
    pub(super) endpoints: PacketEndpoints,
    pub(super) admission: Arc<AtomicBool>,
    pub(super) plain_scope: ScopeId,
    pub(super) rx: ReceiveBuffer,
    pub(super) active_rx: bool,
    pub(super) first_group: usize,
    pub(super) pressure_retry: Option<Instant>,
    pub(super) _memory: MemoryReservation,
}
impl<const VNET: bool, T: AsRawFd, D: AsMut<[PacketDriver]> + AsRef<[PacketDriver]>>
    TunPump<VNET, T, D>
{
    pub(super) fn poll_with<M>(
        &mut self,
        cx: &mut Context<'_>,
        timer: Pin<&mut Option<tokio::time::Sleep>>,
        active: bool,
        external_ready: bool,
        read: impl FnMut(RawFd, &mut [u8]) -> io::Result<Option<(usize, M)>>,
        mut admit: impl FnMut(
            &PacketEndpoints,
            &AtomicBool,
            ScopeId,
            M,
            &[u8],
            RxMeta,
            Instant,
        ) -> anyhow::Result<()>,
    ) -> Poll<anyhow::Result<()>> {
        let now = pump_now::<VNET>();
        let mut latest = now;
        let drivers = self.drivers.as_mut();
        drivers.iter_mut().for_each(|d| d.begin_turn(now));
        let result = (|| -> anyhow::Result<bool> {
            if !active {
                self.pressure_retry = None;
                return Ok(false);
            }
            let io = self.io.as_ref().expect("live TUN FD");
            let open = || self.admission.load(Ordering::Acquire) && !self.endpoints.is_closing();
            let (read_more, read_any) = self.rx.read_batch::<VNET, _, _>(
                io,
                cx,
                now,
                self.active_rx,
                open,
                read,
                |tag, packet, rx| {
                    admit(
                        &self.endpoints,
                        &self.admission,
                        self.plain_scope,
                        tag,
                        packet,
                        rx,
                        now,
                    )
                },
            )?;
            if read_any {
                latest = pump_now::<VNET>().max(latest);
            }
            let mut direct_more = false;
            for driver in drivers.iter_mut() {
                direct_more |= driver.service_tun_direct(cx, latest)?;
            }
            if direct_more {
                latest = pump_now::<VNET>().max(latest);
            }
            let write_more = if self.pressure_retry.is_some_and(|until| latest < until) {
                false
            } else {
                self.pressure_retry = None;
                poll_outputs::<VNET, _>(
                    io,
                    drivers,
                    &mut self.first_group,
                    Some(&mut self.pressure_retry),
                    cx,
                    latest,
                    open,
                )
                .context(PumpError::Write)?
            };
            if write_more {
                latest = pump_now::<VNET>().max(latest);
            }
            Ok(read_more || direct_more || write_more)
        })();
        let serviced =
            finish_turn_drivers(drivers, cx, latest, result, self.pressure_retry.is_some())?;
        // The last turn may have returned the driver, leaving no timer or waker
        // for the bare owner to learn that its endpoint has closed.
        let mut resume = serviced || external_ready || (!VNET && self.endpoints.is_closing());
        if !resume && active {
            for driver in drivers.iter_mut() {
                resume |= driver.arm_tun_direct_sleep(cx)?;
            }
        }
        let deadline = drivers
            .iter()
            .filter_map(PacketDriver::deadline)
            .chain(self.pressure_retry)
            .min();
        if resume {
            if self.pressure_retry.is_some() {
                let _ = poll_deadline(timer, deadline, latest, cx);
            }
            return Poll::Ready(Ok(()));
        }
        if poll_deadline(timer, deadline, latest, cx).is_ready() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
    fn close_io(&mut self) {
        self.admission.store(false, Ordering::Release);
        if let Some(fence) = &self.direct_fence {
            fence.close()
        }
        for d in self.drivers.as_mut() {
            d.close_tun_direct()
        }
        self.endpoints.close();
        drop(self.io.take());
    }
}
impl<const VNET: bool, T: AsRawFd, D: AsMut<[PacketDriver]> + AsRef<[PacketDriver]>> Drop
    for TunPump<VNET, T, D>
{
    fn drop(&mut self) {
        if !VNET {
            self.close_io();
        }
    }
}
impl TunPump<false> {
    /// Take one nonpersistent FD and one driven scope; no device setup, routes or thread is created.
    pub fn from_fd(
        fd: OwnedFd,
        mtu: u16,
        driver: PacketDriver,
        endpoints: PacketEndpoints,
        scope: ScopeId,
        admission: Arc<AtomicBool>,
        budget: &Arc<MemoryBudget>,
    ) -> anyhow::Result<Self> {
        Self::from_drivers(fd, mtu, [driver], endpoints, scope, admission, budget)
    }
}

impl<D: AsMut<[PacketDriver]> + AsRef<[PacketDriver]>> TunPump<false, OwnedFd, D> {
    pub(crate) fn from_drivers(
        fd: OwnedFd,
        mtu: u16,
        drivers: D,
        endpoints: PacketEndpoints,
        scope: ScopeId,
        admission: Arc<AtomicBool>,
        budget: &Arc<MemoryBudget>,
    ) -> anyhow::Result<Self> {
        use nix::fcntl::{FcntlArg, OFlag, fcntl};
        let size = usize::from(mtu.max(1500)) + 1;
        let setup = (|| -> anyhow::Result<_> {
            ensure!(
                matches!(drivers.as_ref(), [driver] if driver.scope() == scope && driver.bare_tun_budget(budget)),
                "bare TUN driver scope, capabilities or budget mismatch"
            );
            let memory = budget
                .reserve(size_of::<Self>() + size)
                .ok_or_else(|| io::Error::from(io::ErrorKind::OutOfMemory))?;
            let flags = OFlag::from_bits_retain(fcntl(&fd, FcntlArg::F_GETFL)?);
            if !flags.contains(OFlag::O_NONBLOCK) {
                fcntl(&fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
            }
            // SAFETY: the queue exclusively owns this FD until deregistration.
            let io = unsafe { AsyncFd::register(fd) }.map_err(io::Error::from)?;
            Ok((memory, io))
        })();
        let (memory, io) = match setup {
            Ok(pair) => pair,
            Err(e) => {
                admission.store(false, Ordering::Release);
                endpoints.close();
                return Err(e);
            }
        };
        let mut pump = Self {
            io: Some(io),
            drivers,
            direct_fence: None,
            endpoints,
            admission,
            plain_scope: scope,
            rx: ReceiveBuffer::new(size, false),
            active_rx: false,
            first_group: 0,
            pressure_retry: None,
            _memory: memory,
        };
        pump.drivers.as_mut()[0].prepare_tun_output()?;
        pump.direct_fence = Some(
            PacketDriver::prepare_bare_tun_direct(pump.drivers.as_mut(), budget)?
                .ok_or_else(|| io::Error::from(io::ErrorKind::OutOfMemory))?,
        );
        if !pump.drivers.as_ref()[0].tun_direct_udp_ready() {
            return Err(io::Error::from(io::ErrorKind::OutOfMemory).into());
        }
        pump.drivers.as_mut()[0]
            .register_tun_direct(&mut Context::from_waker(std::task::Waker::noop()))?;
        Ok(pump)
    }

    /// Drive one bounded turn and register the supplied waker for subsequent input, output and timers.
    pub fn poll_turn(
        &mut self,
        cx: &mut Context<'_>,
        timer: Pin<&mut Option<tokio::time::Sleep>>,
    ) -> Poll<anyhow::Result<()>> {
        let active = self.admission.load(Ordering::Acquire) && !self.endpoints.is_closing();
        self.poll_with(
            cx,
            timer,
            active,
            false,
            |fd, buf| read_packet(fd, buf).map(|n| Some((n, ()))),
            |ep, gate, scope, (), packet, rx, at| admit_plain(ep, gate, scope, packet, rx, at),
        )
    }

    /// Withdraw admission, return the driver after protocol retirement and join endpoint cleanup.
    pub async fn shutdown(mut self) -> anyhow::Result<()> {
        self.close_io();
        let joined = self.endpoints.shutdown();
        tokio::pin!(joined);
        let result = poll_fn(|cx| {
            if service_turn(self.drivers.as_mut(), cx, Instant::now(), |_, _| Ok(false))? {
                cx.waker().wake_by_ref();
            }
            joined.as_mut().poll(cx)
        })
        .await;
        if let Some(fence) = &self.direct_fence {
            fence.join_closed().await;
        }
        result
    }
}

pub(super) fn admit_plain(
    endpoints: &PacketEndpoints,
    gate: &AtomicBool,
    scope: ScopeId,
    packet: &[u8],
    rx: RxMeta,
    at: Instant,
) -> anyhow::Result<()> {
    admit_packet(endpoints, scope, packet, rx, at, |_, _| {
        gate.load(Ordering::Acquire) && !endpoints.is_closing()
    })
}
pub(crate) fn admit_packet(
    endpoints: &PacketEndpoints,
    scope: honk_datapath::ScopeId,
    packet: &[u8],
    meta: RxMeta,
    ingress: Instant,
    on_source: impl FnMut(honk_netstack::ValidatedSource, bool) -> bool,
) -> anyhow::Result<()> {
    match endpoints.receive_with_meta_source(scope, packet, meta, ingress, false, on_source) {
        Ok(_) => Ok(()),
        Err(error)
            if endpoints.is_closing()
                || matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory
                ) =>
        {
            Ok(())
        }
        Err(error) => Err(error).context("TUN Endpoint admission"),
    }
}
pub(crate) fn turn_limit(attempts: usize, bytes: usize, started: Instant, maximum: usize) -> bool {
    let mut sample = started;
    turn_limit_at(attempts, bytes, started, maximum, &mut sample, Instant::now)
}

fn turn_limit_at(
    attempts: usize,
    bytes: usize,
    started: Instant,
    maximum: usize,
    service_at: &mut Instant,
    now: impl Fn() -> Instant,
) -> bool {
    if attempts >= maximum || bytes >= TURN_BYTES {
        return true;
    }
    if attempts != 0 && attempts.is_multiple_of(8) {
        *service_at = now().max(*service_at);
        return service_at.duration_since(started) >= TURN_TIME;
    }
    false
}

fn finish_turn_drivers(
    drivers: &mut [PacketDriver],
    cx: &mut Context<'_>,
    now: Instant,
    result: anyhow::Result<bool>,
    outputs_deferred: bool,
) -> anyhow::Result<bool> {
    // No materialization after the output pass: overdue work retains its next-turn deadline.
    let mut rescan = false;
    for driver in drivers {
        if let Ok(more) = result {
            rescan |= driver.finish_tun_turn(cx, now, more || rescan, outputs_deferred);
        } else {
            driver.finish_turn(cx, Instant::now());
        }
    }
    result.map(|more| more || rescan)
}

pub(crate) fn service_turn(
    drivers: &mut [PacketDriver],
    cx: &mut Context<'_>,
    now: Instant,
    io: impl FnOnce(&mut [PacketDriver], &mut Context<'_>) -> anyhow::Result<bool>,
) -> anyhow::Result<bool> {
    drivers.iter_mut().for_each(|d| d.begin_turn(now));
    let result = io(drivers, cx);
    finish_turn_drivers(drivers, cx, now, result, false)
}

/// A ready None means another bounded turn. Pending already has a wake
/// source; at budget exhaustion Tokio registers the continuation itself.
pub(crate) fn poll_turns<T>(
    cx: &mut Context<'_>,
    mut turn: impl FnMut(&mut Context<'_>) -> Poll<Option<T>>,
) -> Poll<T> {
    loop {
        if let Some(done) = std::task::ready!(turn(cx)) {
            return Poll::Ready(done);
        }
        std::task::ready!(tokio::task::coop::poll_proceed(cx)).made_progress();
    }
}

pub(super) fn poll_outputs<const VNET: bool, T: AsRawFd>(
    io: &AsyncFd<T>,
    drivers: &mut [PacketDriver],
    first_group: &mut usize,
    pressure_retry: Option<&mut Option<Instant>>,
    cx: &mut Context<'_>,
    now: Instant,
    open: impl Fn() -> bool,
) -> io::Result<bool> {
    let mut ready = None;
    let result = write_output_turn::<VNET>(
        drivers,
        first_group,
        pressure_retry,
        now,
        &open,
        |header, parts, tx| {
            if ready.is_none() {
                // Probe writability only when the scope actually has output.
                ready = match io.poll_write_ready(cx) {
                    Poll::Ready(result) => Some(result?),
                    Poll::Pending => return Err(io::ErrorKind::WouldBlock.into()),
                };
            }
            ready
                .as_mut()
                .expect("polled TUN write readiness")
                .try_io(|inner| {
                    write_packet_iov::<VNET>(inner.get_ref().as_raw_fd(), header, parts, tx)
                })
                .unwrap_or_else(|_| Err(io::ErrorKind::WouldBlock.into()))
        },
    );
    match result {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            if !open() {
                return Ok(true);
            }
            if ready.is_none() {
                // The probe already registered this task with the reactor.
                return Ok(false);
            }
            // try_io cleared the stale edge on EAGAIN. Register and recheck before parking.
            match io.poll_write_ready(cx) {
                Poll::Ready(result) => {
                    drop(result?);
                    Ok(true)
                }
                Poll::Pending => Ok(false),
            }
        }
        result => result,
    }
}

/// A device write either accepted the record (true) or consumed it as a local
/// drop (false). Only classify the write itself, never a failed reservation.
pub(super) fn consume_write(result: io::Result<()>) -> io::Result<bool> {
    match result {
        Ok(()) => Ok(true),
        Err(error) if matches!(error.raw_os_error(), Some(libc::ENOBUFS | libc::ENOMEM)) => {
            crate::stats::record_tun_write_pressure_drop();
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn write_output_turn<const VNET: bool>(
    drivers: &mut [PacketDriver],
    first_group: &mut usize,
    mut pressure_retry: Option<&mut Option<Instant>>,
    now: Instant,
    open: impl Fn() -> bool,
    mut write: impl FnMut(&[u8], &[&[u8]], Transmit) -> io::Result<()>,
) -> io::Result<bool> {
    let mut service_at = now;
    let mut attempts = 0;
    let mut bytes = 0;
    let mut more = false;
    let mut pressure_streak = 0u8;
    let groups = drivers.len() * 2;
    let first = *first_group;
    *first_group = (first + 1) % groups;
    'groups: for offset in 0..groups {
        let group = (first + offset) % groups;
        let mut driver = drivers[group / 2].tun_writer();
        let class = [TxClass::Control, TxClass::Bulk][group % 2];
        for _ in 0..BATCH {
            if !open()
                || turn_limit_at(
                    attempts,
                    bytes,
                    now,
                    BATCH * 2,
                    &mut service_at,
                    pump_now::<VNET>,
                )
            {
                return Ok(true);
            }
            // Bound failed syscalls and maintenance even on turns with no accepted bytes.
            attempts += 1;
            match driver.write_tun(service_at, class, |header, parts, tx| {
                if !open() {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                // Consume inside the callback: both the queued head and a borrowed
                // scatter transmit must advance and return their credit exactly once.
                consume_write(write(header, parts, tx))
            }) {
                Ok(TunOutput::Packet(len)) => {
                    pressure_streak = 0;
                    bytes += record_bytes::<VNET>(len);
                    // Every eighth attempt already refreshes at the budget check.
                    if attempts % 8 == 4 {
                        service_at = pump_now::<VNET>().max(service_at);
                    }
                }
                Ok(TunOutput::Dropped) => {
                    pressure_streak = pressure_streak.saturating_add(1);
                    if pressure_streak >= ENOBUFS_STREAK_LIMIT {
                        if let Some(retry) = pressure_retry.as_deref_mut() {
                            *retry =
                                Some(pump_now::<VNET>().max(service_at) + PRESSURE_RETRY_DELAY);
                            return Ok(false);
                        }
                        return Ok(true);
                    }
                }
                Ok(TunOutput::Progress) => service_at = pump_now::<VNET>().max(service_at),
                Ok(TunOutput::Idle) => continue 'groups,
                Ok(TunOutput::Closed) if !open() => return Ok(true),
                Ok(TunOutput::Closed) => {
                    return Err(io::Error::other(
                        "TUN packet scope ended before endpoint close",
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        more = true;
    }
    Ok(more)
}

pub(super) fn exact_record(packet: &[u8]) -> bool {
    exact_record_len(packet, packet.len())
}

fn exact_record_len(packet: &[u8], len: usize) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => {
            usize::from(u16::from_be_bytes([packet[2], packet[3]])) == len
        }
        Some(6) if packet.len() >= 40 => {
            usize::from(u16::from_be_bytes([packet[4], packet[5]])) + 40 == len
        }
        _ => false,
    }
}

pub(crate) fn decode_record(record: &[u8]) -> Option<(&[u8], RxMeta)> {
    decode_record_with_uso(record, false)
}

pub(super) fn decode_record_with_uso(record: &[u8], uso: bool) -> Option<(&[u8], RxMeta)> {
    if record.len() >= RX_BYTES {
        return None;
    }
    let (header, packet) = record.split_at_checked(VNET_BYTES)?;
    if (!uso && header[1] == GSO_UDP_L4) || !exact_record(packet) {
        return None;
    }
    Some((packet, vnet_meta(header.try_into().ok()?, packet)?))
}

pub(super) fn vnet_meta(header: &[u8; VNET_BYTES], packet: &[u8]) -> Option<RxMeta> {
    let field = |offset| u16::from_le_bytes([header[offset], header[offset + 1]]);
    let hdr_len = usize::from(field(2));
    let size = field(4);
    let start = field(6);
    let offset = field(8);
    let csum = match header[0] {
        0 => Csum::Verify,
        1 => Csum::Partial { start, offset },
        2 => Csum::Valid,
        _ => return None,
    };
    if header[0] != 1 && (start != 0 || offset != 0) {
        return None;
    }
    let gso = match header[1] {
        0 if size == 0 && hdr_len == 0 => None,
        1 if packet.first()? >> 4 == 4 && size != 0 && size != u16::MAX => Some(GsoRx {
            kind: GsoKind::Tcp,
            size,
        }),
        4 if packet.first()? >> 4 == 6 && size != 0 && size != u16::MAX => Some(GsoRx {
            kind: GsoKind::Tcp,
            size,
        }),
        GSO_UDP_L4 if size != 0 && size != u16::MAX => Some(GsoRx {
            kind: GsoKind::UdpL4,
            size,
        }),
        _ => return None,
    };
    if header[0] == 1 || gso.is_some() {
        let ip = wire::parse_ip(packet).ok()?;
        let l4 = packet.get(ip.payload.clone())?;
        let (header_end, checksum_offset) = match ip.proto {
            wire::PROTO_TCP if header[1] != GSO_UDP_L4 => {
                (ip.payload.start + wire::tcp::parse(l4).ok()?.1, 16)
            }
            wire::PROTO_UDP if gso.is_none() || header[1] == GSO_UDP_L4 => {
                let (_, _, payload) = wire::udp::parse(l4).ok()?;
                if gso.is_some() && payload.end != l4.len() {
                    return None;
                }
                (ip.payload.start + 8, 6)
            }
            _ => return None,
        };
        if header[0] == 1
            && (usize::from(start) != ip.payload.start
                || offset != checksum_offset
                || usize::from(start) + usize::from(offset) + 2 > header_end)
        {
            return None;
        }
        // Linux reports skb_headlen, which can include linear payload after the headers.
        if gso.is_some() && (hdr_len < header_end || hdr_len > packet.len()) {
            return None;
        }
    }
    Some(RxMeta { csum, gso })
}

pub(super) fn vnet_header(packet: &[u8], transmit: Transmit) -> io::Result<[u8; VNET_BYTES]> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid TUN transmit metadata");
    if transmit.len != packet.len() {
        return Err(invalid());
    }
    if transmit.gso.is_some_and(|gso| gso.kind == GsoKind::UdpL4) {
        return vnet_header_iov(packet, packet.len(), transmit);
    }
    let mut header = [0; VNET_BYTES];
    if let TxCsum::Partial { start, offset } = transmit.csum {
        header[0] = 1;
        header[6..8].copy_from_slice(&start.to_le_bytes());
        header[8..10].copy_from_slice(&offset.to_le_bytes());
    }
    if let Some(gso) = transmit.gso {
        if gso.kind != GsoKind::Tcp || transmit.csum == TxCsum::Full {
            return Err(invalid());
        }
        header[1] = match packet.first().map(|byte| byte >> 4) {
            Some(4) => 1,
            Some(6) => 4,
            _ => return Err(invalid()),
        };
        header[2..4].copy_from_slice(&gso.hdr_len.to_le_bytes());
        header[4..6].copy_from_slice(&gso.size.to_le_bytes());
    }
    vnet_meta(&header, packet).ok_or_else(invalid)?;
    Ok(header)
}

fn invalid_transmit() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid TUN transmit metadata")
}

pub(super) fn vnet_header_iov(
    hdr: &[u8],
    total_len: usize,
    transmit: Transmit,
) -> io::Result<[u8; VNET_BYTES]> {
    if transmit.len != total_len || hdr.len() > total_len || !exact_record_len(hdr, total_len) {
        return Err(invalid_transmit());
    }
    let mut header = [0; VNET_BYTES];
    let ipv6 = hdr[0] >> 4 == 6;
    let ip = if ipv6 {
        wire::ipv6::parse_prefix(hdr, total_len)
    } else {
        wire::ipv4::parse_prefix(hdr, total_len)
    };
    let ip = match ip {
        Ok(ip) => ip,
        Err(wire::ParseError::Fragment)
            if transmit.csum == TxCsum::Full
                && transmit.gso.is_none()
                && valid_fragment(hdr, total_len, ipv6) =>
        {
            return Ok(header);
        }
        Err(_) => return Err(invalid_transmit()),
    };
    let start = ip.payload.start;
    let l4 = hdr.get(start..).ok_or_else(invalid_transmit)?;
    let (l4_header_len, checksum_offset) = match ip.proto {
        wire::PROTO_TCP => {
            let len = usize::from(*l4.get(12).ok_or_else(invalid_transmit)? >> 4) * 4;
            if !(20..=l4.len()).contains(&len) {
                return Err(invalid_transmit());
            }
            (len, 16)
        }
        wire::PROTO_UDP => {
            let (_, _, payload) =
                wire::udp::parse_prefix(l4, ip.payload.len()).map_err(|_| invalid_transmit())?;
            if payload.end != ip.payload.len() {
                return Err(invalid_transmit());
            }
            (payload.start, 6)
        }
        wire::PROTO_ICMP | wire::PROTO_ICMPV6
            if (ip.proto == wire::PROTO_ICMPV6) == ipv6
                && l4.len() >= 8
                && transmit.csum == TxCsum::Full
                && transmit.gso.is_none() =>
        {
            return Ok(header);
        }
        _ => return Err(invalid_transmit()),
    };
    if let TxCsum::Partial {
        start: csum_start,
        offset,
    } = transmit.csum
    {
        if usize::from(csum_start) != start || offset != checksum_offset {
            return Err(invalid_transmit());
        }
        header[0] = 1;
        header[6..8].copy_from_slice(&csum_start.to_le_bytes());
        header[8..10].copy_from_slice(&offset.to_le_bytes());
    }
    if let Some(gso) = transmit.gso {
        let header_end = start + l4_header_len;
        if transmit.csum == TxCsum::Full
            || usize::from(gso.hdr_len) != header_end
            || gso.size == 0
            || usize::from(gso.size) >= total_len - header_end
        {
            return Err(invalid_transmit());
        }
        header[1] = match (ip.proto, gso.kind) {
            (wire::PROTO_TCP, GsoKind::Tcp) => {
                if ipv6 {
                    4
                } else {
                    1
                }
            }
            (wire::PROTO_UDP, GsoKind::UdpL4)
                if total_len <= usize::from(u16::MAX)
                    && (total_len - header_end).div_ceil(usize::from(gso.size))
                        <= honk_netstack::MAX_USO_TX =>
            {
                GSO_UDP_L4
            }
            _ => return Err(invalid_transmit()),
        };
        header[2..4].copy_from_slice(&gso.hdr_len.to_le_bytes());
        header[4..6].copy_from_slice(&gso.size.to_le_bytes());
    }
    Ok(header)
}

// The prefix parser verified the network/extension headers up to fragmentation.
fn valid_fragment(hdr: &[u8], total_len: usize, ipv6: bool) -> bool {
    let (head, offset, more, max_len) = if ipv6 {
        let mut next = hdr[6];
        let mut at = wire::ipv6::HEADER_LEN;
        while next != 44 {
            next = hdr[at];
            at += (usize::from(hdr[at + 1]) + 1) * 8;
        }
        let Some(fragment) = hdr.get(at..at + 8) else {
            return false;
        };
        let bits = u16::from_be_bytes([fragment[2], fragment[3]]);
        if fragment[1] != 0 || bits & 6 != 0 {
            return false;
        }
        (
            at + 8,
            usize::from(bits & 0xfff8),
            bits & 1 != 0,
            usize::from(u16::MAX) - (at - wire::ipv6::HEADER_LEN),
        )
    } else {
        let ihl = usize::from(hdr[0] & 0x0f) * 4;
        let bits = u16::from_be_bytes([hdr[6], hdr[7]]);
        if bits & 0xc000 != 0 {
            return false;
        }
        (
            ihl,
            usize::from(bits & 0x1fff) * 8,
            bits & 0x2000 != 0,
            usize::from(u16::MAX) - ihl,
        )
    };
    let data_len = total_len - head;
    data_len != 0 && (!more || data_len.is_multiple_of(8)) && offset + data_len <= max_len
}

pub(crate) fn read_packet(fd: RawFd, buffer: &mut [u8]) -> io::Result<usize> {
    // SAFETY: buffer is a unique writable slice and fd remains owned across this call.
    let count = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
    if count < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(count as usize)
    }
}

pub(super) fn write_packet(
    fd: RawFd,
    header: &[u8; VNET_BYTES],
    packet: &[u8],
) -> io::Result<usize> {
    // SAFETY: both vectors borrow readable slices through this call.
    unsafe { write_vectors(fd, &[io_vector(header), io_vector(packet)]) }
}

#[cfg(test)]
thread_local! { static TCP_SCATTER_HEADERS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

fn scatter_vnet_header(hdr: &[u8], len: usize, tx: Transmit) -> io::Result<[u8; VNET_BYTES]> {
    let reference = || vnet_header_iov(hdr, len, tx);
    // Queued records arrive whole; a TCP ring loan has a flow owner and separate payload.
    if tx.flow.is_none() || hdr.len() >= len {
        return reference();
    }
    let (start, tso_type) = match hdr.first().map(|b| b >> 4) {
        Some(4) if hdr.get(9) == Some(&wire::PROTO_TCP) && hdr[6] & !0x40 == 0 && hdr[7] == 0 => {
            let ihl = usize::from(hdr[0] & 15) * 4;
            if ihl < wire::ipv4::HEADER_LEN
                || hdr
                    .get(..ihl)
                    .is_none_or(|ip| wire::checksum::checksum(ip) != 0)
            {
                return Err(invalid_transmit());
            }
            (ihl, 1)
        }
        Some(6) if hdr.get(6) == Some(&wire::PROTO_TCP) => (wire::ipv6::HEADER_LEN, 4),
        _ => return reference(),
    };
    if len != tx.len || !exact_record_len(hdr, len) {
        return Err(invalid_transmit());
    }
    let tcp_len = usize::from(*hdr.get(start + 12).ok_or_else(invalid_transmit)? >> 4) * 4;
    if tcp_len < 20 || start + tcp_len > hdr.len() {
        return Err(invalid_transmit());
    }
    if start + tcp_len != hdr.len() {
        return reference();
    }

    let mut vnet = [0; VNET_BYTES];
    if let TxCsum::Partial { start: at, offset } = tx.csum {
        if usize::from(at) != start || offset != 16 {
            return Err(invalid_transmit());
        }
        vnet[0] = 1;
        vnet[6..8].copy_from_slice(&at.to_le_bytes());
        vnet[8..10].copy_from_slice(&offset.to_le_bytes());
    }
    if let Some(gso) = tx.gso {
        if gso.kind != GsoKind::Tcp
            || tx.csum == TxCsum::Full
            || usize::from(gso.hdr_len) != hdr.len()
            || gso.size == 0
            || usize::from(gso.size) >= len - hdr.len()
        {
            return Err(invalid_transmit());
        }
        vnet[1] = tso_type;
        vnet[2..4].copy_from_slice(&gso.hdr_len.to_le_bytes());
        vnet[4..6].copy_from_slice(&gso.size.to_le_bytes());
    }
    debug_assert_eq!(vnet, reference().expect("validated TCP scatter header"));
    #[cfg(test)]
    TCP_SCATTER_HEADERS.set(TCP_SCATTER_HEADERS.get() + 1);
    Ok(vnet)
}

pub(super) fn write_packet_iov<const VNET: bool>(
    fd: RawFd,
    header: &[u8],
    parts: &[&[u8]],
    transmit: Transmit,
) -> io::Result<()> {
    let prefix = usize::from(VNET);
    if parts.len() > TUN_IOVECS - 1 - prefix {
        return Err(invalid_transmit());
    }
    let mut buffers = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; TUN_IOVECS];
    buffers[prefix] = io_vector(header);
    let mut used = 1 + prefix;
    let mut len = header.len();
    for &part in parts.iter().filter(|part| !part.is_empty()) {
        len = len.checked_add(part.len()).ok_or_else(invalid_transmit)?;
        buffers[used] = io_vector(part);
        used += 1;
    }
    let vnet;
    if VNET {
        vnet = scatter_vnet_header(header, len, transmit)?;
        buffers[0] = io_vector(&vnet);
    } else if transmit.csum != TxCsum::Full
        || transmit.gso.is_some()
        || transmit.len != len
        || !exact_record_len(header, len)
    {
        return Err(invalid_transmit());
    }
    // SAFETY: each populated vector borrows a slice still live across this one call.
    let count = unsafe { write_vectors(fd, &buffers[..used]) }?;
    require_complete_write(count, record_bytes::<VNET>(len))
}

fn io_vector(bytes: &[u8]) -> libc::iovec {
    libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    }
}

// The vectors must point to readable bytes valid until the syscall returns.
unsafe fn write_vectors(fd: RawFd, buffers: &[libc::iovec]) -> io::Result<usize> {
    // SAFETY: the caller guarantees the borrowed byte extents.
    let count = unsafe { libc::writev(fd, buffers.as_ptr(), buffers.len() as libc::c_int) };
    if count < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(count as usize)
    }
}

pub(super) fn require_complete_write(count: usize, length: usize) -> io::Result<()> {
    if count == length {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::WriteZero,
        format!("TUN packet boundary violation: accepted {count} of {length} bytes; no replay"),
    ))
}

#[cfg(test)]
thread_local! {
    static RESETS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) fn poll_deadline(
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
        return Poll::Ready(());
    }
    let deadline = tokio::time::Instant::from_std(deadline);
    if let Some(mut sleep) = timer.as_mut().as_pin_mut() {
        // A superseded short timer must not wake the owner. Even when the
        // target is unchanged, poll below to register the current task.
        if sleep.deadline() != deadline {
            #[cfg(test)]
            RESETS.update(|n| n + 1);
            sleep.as_mut().reset(deadline);
        }
    } else {
        timer.set(Some(tokio::time::sleep_until(deadline)));
    }
    timer.as_pin_mut().unwrap().poll(cx)
}

#[cfg(test)]
mod tests;
