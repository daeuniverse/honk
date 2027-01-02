use super::*;
use crate::control::netstack::stream_error;
use crate::relay::RelayError;
use honk_netstack::StreamError;
use std::io::{IoSliceMut, Read, Write};
use std::net::Shutdown;

const DIRECTION_BYTES: usize = 256 << 10;
const SMALL_READ: usize = 4 << 10;
const CALLS: usize = 8;

#[cfg(test)]
thread_local! {
    pub(super) static READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Default)]
pub(super) struct WriteProgress {
    pub(super) rearm: bool,
    pub(super) tail_flushed: bool,
}

use honk_outbound::tls::TlsStep as Step;
const READ_WANTS_WRITE: u8 = 1;
const WRITE_WANTS_READ: u8 = 2;
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum UploadState {
    Open,
    Closing,
    Done,
}
use UploadState::*;
pub(super) struct Pump {
    pub(super) id: FlowId,
    pub(super) socket: Option<TcpStream>,
    pub(super) used_scratch: bool,
    tls_want: u8,
    pub(super) progress: observation::Progress,
    started: Instant,
    pub(super) report: bool,
    sock_read: bool,
    sock_read_tail: bool,
    sock_write: bool,
    sock_error: bool,
    upload: UploadState,
    remote_eof: bool,
    download_bulk: bool,
    download_blocked: bool,
    download_done: bool,
}

fn client(error: StreamError) -> anyhow::Error {
    RelayError::new(stream_error(error), true).into_anyhow()
}

fn consume_client(error: honk_netstack::TcpConsumeError) -> anyhow::Error {
    anyhow::Error::new(error).context(crate::relay::ClientIoError)
}

impl Pump {
    pub(super) fn new(
        id: FlowId,
        attach: DirectAttach,
        now: Instant,
    ) -> (Self, Option<std::task::Waker>) {
        let (socket, mut progress, wake) = attach.accepted();
        (
            Self {
                id,
                socket,
                used_scratch: progress.proxy.as_mut().is_some_and(|p| p.ss().is_some()),
                tls_want: 0,
                progress,
                started: now,
                report: false,
                sock_read: false,
                sock_read_tail: false,
                sock_write: true,
                sock_error: false,
                upload: Open,
                remote_eof: false,
                download_bulk: false,
                download_blocked: false,
                download_done: false,
            },
            wake,
        )
    }

    pub(super) fn socket(&self) -> &TcpStream {
        self.socket
            .as_ref()
            .unwrap_or_else(|| self.progress.proxy.as_ref().unwrap().socket())
    }
    fn read_wants_write(&self) -> bool {
        self.tls_want & READ_WANTS_WRITE != 0
    }
    fn write_wants_read(&self) -> bool {
        self.tls_want & WRITE_WANTS_READ != 0
    }
    fn wait_upload(&mut self, want: Step) {
        if want == Step::WantRead {
            self.sock_read = false;
            self.tls_want |= WRITE_WANTS_READ;
        } else {
            self.sock_write = false;
        }
    }
    fn wait_download(&mut self, want: Step) {
        if want == Step::WantWrite {
            self.sock_write = false;
            self.tls_want |= READ_WANTS_WRITE;
        } else {
            self.sock_read = false;
        }
    }
    pub(super) fn socket_ready(&mut self, flags: u32) {
        let both = libc::EPOLLERR | libc::EPOLLHUP;
        let tail = flags & (libc::EPOLLRDHUP | libc::EPOLLPRI | both) as u32 != 0;
        self.sock_read |= tail || flags & libc::EPOLLIN as u32 != 0;
        self.sock_read_tail |= tail;
        self.sock_write |= flags & (libc::EPOLLOUT | both) as u32 != 0;
        self.sock_error |= flags & libc::EPOLLERR as u32 != 0;
    }

    pub(super) fn wants_write_epoll(&self) -> bool {
        !self.sock_write
            && (self.upload != Done || (!self.download_done && self.read_wants_write()))
    }

    pub(super) fn needs_edge_epoll(&self) -> bool {
        self.download_blocked || self.sock_read_tail || self.download_done
    }

    pub(super) fn needs_epoll(&self) -> bool {
        (!self.sock_read
            && (!self.download_done || (self.upload != Done && self.write_wants_read())))
            || self.waiting_for_write_or_error()
    }

    pub(super) fn waiting_for_write_or_error(&self) -> bool {
        self.wants_write_epoll() || (self.download_done && !self.sock_error)
    }

    pub(super) fn done(&self) -> bool {
        self.upload == Done && self.download_done
    }

    pub(super) fn is_bulk_download(&self) -> bool {
        self.download_bulk && !self.download_done
    }

    pub(super) fn draining(&self) -> bool {
        self.upload != Open || self.download_done
    }

    pub(super) fn stats(&self, now: Instant) -> RelayStats {
        let snapshot = &self.progress.snapshot;
        RelayStats {
            client_to_proxy: snapshot.upload,
            proxy_to_client: snapshot.download,
            total_bytes: snapshot.upload + snapshot.download,
            duration_ms: now.saturating_duration_since(self.started).as_millis() as u64,
        }
    }

    pub(super) fn finish_drain(
        &mut self,
        stack: &mut Stack,
        now: Instant,
    ) -> anyhow::Result<RelayStats> {
        stack.tcp_shutdown(self.id).map_err(client)?;
        if let Some(proxy) = &mut self.progress.proxy {
            proxy.check_error()?;
        }
        // A full Stack TX ring can prevent readv from surfacing a pending reset.
        if let Some(error) = self.socket().take_error()? {
            return Err(error.into());
        }
        Ok(self.stats(now))
    }

    // Quotas self-schedule. Socket readiness and Stack credit are separate resume edges.
    pub(super) fn drive(
        &mut self,
        stack: &mut Stack,
        now: Instant,
        edge_read: bool,
        service: DirectService,
        mut scratch: Option<&mut WorkerScratch>,
        writes: &mut WriteProgress,
    ) -> anyhow::Result<bool> {
        let upload = self.upload(stack, now, scratch.as_deref_mut(), writes);
        // A later carrier write failure cannot supersede a known bad protocol record.
        if let Err(error) = &upload
            && let Some(proxy) = &mut self.progress.proxy
            && !error.is::<crate::relay::ClientIoError>()
            && honk_outbound::fault::local_refusal(error.as_ref()).is_none()
        {
            proxy.check_error()?;
        }
        let upload = upload?;
        // RX returns unread bytes before a reset. Probe TX after upload so a
        // coalesced EPOLLOUT cannot strand the reset behind a newly blocked write.
        if self.upload != Done
            && (!self.sock_write || self.write_wants_read())
            && let Err(e) = stack.tcp_reserve_tx_chunk(self.id, 0, |_| Ok(0))
            && !matches!(e, StreamError::WouldBlock | StreamError::Closed)
        {
            return Err(client(e));
        }
        let download = self.download(stack, now, edge_read, service, scratch)?;
        if let Some(proxy) = self.progress.proxy.take() {
            let (proxy, raw) = proxy.downgrade();
            self.progress.proxy = Some(proxy);
            if raw {
                self.tls_want = 0;
            }
        }
        // A Stack error can arrive after upload's FIN while download waits on the socket.
        if self.upload == Done
            && !self.download_done
            && (!self.sock_read || (self.read_wants_write() && !self.sock_write))
            && let Err(error) = stack.tcp_peek_rx(self.id, 1)
            && error != StreamError::WouldBlock
        {
            return Err(client(error));
        }
        // After forwarding the upstream FIN there is no further read to surface its reset.
        if self.download_done
            && std::mem::take(&mut self.sock_error)
            && let Some(error) = self.socket().take_error()?
        {
            return Err(error.into());
        }
        Ok(upload || download)
    }

    fn upload(
        &mut self,
        stack: &mut Stack,
        now: Instant,
        mut scratch: Option<&mut WorkerScratch>,
        writes: &mut WriteProgress,
    ) -> anyhow::Result<bool> {
        if self.upload == Done {
            return Ok(false);
        }
        if self.write_wants_read() {
            if !self.sock_read {
                // The zero-byte TX loan in drive checks RST even behind unread RX.
                return Ok(false);
            }
            self.tls_want &= !WRITE_WANTS_READ;
        }
        let mut left = DIRECTION_BYTES;
        for _ in 0..CALLS {
            if self.upload == Closing {
                if !self.sock_write {
                    return Ok(false);
                }
                let step = match &mut self.progress.proxy {
                    Some(p) => p.try_shutdown_step(&mut writes.tail_flushed)?,
                    None => Step::Eof,
                };
                match step {
                    Step::Eof => {
                        if let Err(e) = self.socket().shutdown(Shutdown::Write)
                            && e.kind() != io::ErrorKind::NotConnected
                        {
                            return Err(e.into());
                        }
                    }
                    Step::Bytes(_) => (),
                    want => {
                        self.wait_upload(want);
                        return Ok(false);
                    }
                }
                self.upload = Done;
                return Ok(false);
            }
            // VMess has a deferred request even when the client has sent nothing.
            if let Some(p) = &mut self.progress.proxy
                && p.has_pending_write()
            {
                if !self.sock_write {
                    return Ok(false);
                }
                #[cfg(test)]
                super::tests::FLUSHES.update(|n| n + 1);
                let result = if let Some((fd, ss)) = p.ss() {
                    ss.flush_tail(fd).and_then(|n| {
                        if n == 0 {
                            Err(io::ErrorKind::WriteZero.into())
                        } else {
                            Ok(None)
                        }
                    })
                } else {
                    p.try_write_step(&[], &mut writes.tail_flushed)
                        .map(|(_, want)| want)
                };
                match result {
                    Ok(None) => {
                        writes.tail_flushed = true;
                        if !p.has_pending_write() {
                            continue;
                        }
                        writes.rearm = true;
                        self.sock_write = false;
                    }
                    Ok(Some(want)) => self.wait_upload(want),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => self.sock_write = false,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                }
                return Ok(false);
            }
            let limit = if !self.sock_write {
                1
            } else if self.used_scratch {
                left.min(WorkerScratch::RX)
            } else {
                left
            };
            let (slices, count, eof) = match stack.tcp_peek_rx(self.id, limit) {
                Ok(data) => data,
                Err(StreamError::WouldBlock) => return Ok(false),
                Err(error) => return Err(client(error)),
            };
            if count == 0 {
                if !eof {
                    return Ok(false);
                }
                self.upload = Closing;
                continue;
            }
            if !self.sock_write {
                return Ok(false);
            }
            let parts = &slices[..count];
            let result = if let Some(p) = &mut self.progress.proxy {
                if let Some((fd, ss)) = p.ss() {
                    let b = scratch.as_mut().unwrap();
                    let (n, short) = ss.send(fd, parts, &mut b.rx, &mut b.tx)?;
                    writes.rearm = short;
                    Ok((n, ss.tail().then_some(Step::WantWrite)))
                } else {
                    p.try_write_step(parts, &mut writes.tail_flushed)
                }
            } else {
                self.socket().write_vectored(parts).map(|n| (n, None))
            };
            match result {
                Ok((0, Some(want))) => {
                    self.wait_upload(want);
                    return Ok(false);
                }
                Ok((0, None)) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
                Ok((n, blocked)) => {
                    let now = if self.progress.proxy.is_some() && self.progress.snapshot.upload == 0
                    {
                        now.max(Instant::now())
                    } else {
                        now
                    };
                    stack.tcp_consume_rx(self.id, n).map_err(consume_client)?;
                    self.report |= self.progress.add(true, n, now, None);
                    if let Some(want) = blocked {
                        self.wait_upload(want);
                        return Ok(false);
                    }
                    left -= n;
                    if left == 0 {
                        break;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.sock_write = false;
                    return Ok(false);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(true)
    }

    fn download(
        &mut self,
        stack: &mut Stack,
        now: Instant,
        edge_read: bool,
        service: DirectService,
        mut scratch: Option<&mut WorkerScratch>,
    ) -> anyhow::Result<bool> {
        self.download_blocked = false;
        if self.download_done
            || self
                .progress
                .proxy
                .as_ref()
                .is_some_and(|p| p.header_pending())
        {
            return Ok(false);
        }
        if self.read_wants_write() {
            if !self.sock_write {
                return Ok(false);
            }
            self.tls_want &= !READ_WANTS_WRITE;
        } else if let Some(p) = &self.progress.proxy {
            self.sock_read |= p.has_runnable_input();
        }
        if !self.sock_read {
            return Ok(false);
        }
        if self.remote_eof {
            return self.shutdown_download(stack);
        }
        // Linux epoll(7): a short stream read exhausts ordinary input. An
        // urgent mark, FIN or error may instead leave a suffix or EOF to read.
        let level_read = self.progress.proxy.is_none() && !edge_read && !self.sock_read_tail;
        let tso_direct = service.caps.tso4 || service.caps.tso6;
        let mut left = DIRECTION_BYTES;
        let mut first_loan = true;
        for _ in 0..CALLS {
            let (mut ss, mut io) = match &mut self.progress.proxy {
                Some(p) if self.used_scratch => (p.ss(), None),
                other => (None, other.as_deref_mut()),
            };
            let rx = scratch.as_mut().map_or(&mut [][..], |b| &mut b.rx[..]);
            if let Some((fd, c)) = ss.as_mut()
                && c.pending() == 0
            {
                match c.receive(fd, rx) {
                    Ok(0) => return self.eof(stack, now),
                    Ok(n) if c.pending() == 0 => {
                        c.park(rx, 0)?;
                        if n >= SMALL_READ {
                            return Ok(true);
                        }
                        continue;
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        self.sock_read = false;
                        stack.tcp_shrink_idle_sent(self.id, now);
                        return Ok(false);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            let arrival = ss.as_mut().map(|(_, c)| {
                self.download_bulk |= c.pending() >= SMALL_READ;
                c.arrival(now, self.progress.snapshot.upload != 0)
            });
            let mut offered = 0;
            let mut want = Step::WantRead;
            let fill = |spare: &mut [IoSliceMut<'_>]| {
                if let Some((_, c)) = &ss {
                    return c.scatter(rx, spare);
                }
                if level_read {
                    offered = spare.iter().map(|part| part.len()).sum();
                }
                #[cfg(test)]
                READS.update(|n| n + 1);
                if let Some(p) = io.as_mut() {
                    return match p.try_read_step(spare)? {
                        Step::Bytes(n) => Ok(n),
                        Step::Eof => Ok(0),
                        step => {
                            want = step;
                            Err(io::ErrorKind::WouldBlock.into())
                        }
                    };
                }
                self.socket.as_ref().unwrap().read_vectored(spare)
            };
            // Each successful read commits its own prefix before another syscall can see EOF
            // or an error. Small responses only need a single chunk loan.
            let loan = if self.download_bulk && first_loan && tso_direct {
                #[cfg(test)]
                super::tests::TSO_LOANS.update(|n| n + 1);
                match stack.tcp_reserve_tx_direct(
                    self.id,
                    &mut left,
                    now,
                    service.caps,
                    service.target_total,
                    service.competing,
                    fill,
                ) {
                    Ok(Some(result)) => Ok(result),
                    Ok(None) => {
                        if let Some((_, c)) = ss {
                            c.park(rx, 0)?;
                        }
                        return Ok(true);
                    }
                    Err(error) => Err(error),
                }
            } else if self.download_bulk {
                stack.tcp_reserve_tx(self.id, left, fill)
            } else {
                stack.tcp_reserve_tx_chunk(self.id, left.min(SMALL_READ), fill)
            };
            first_loan = false;
            // The Stack owns a successful loan even if parking the suffix fails.
            let retained = match ss {
                Some((_, c)) => c.park(
                    rx,
                    match loan {
                        Ok(Ok(n)) => n,
                        _ => 0,
                    },
                ),
                None => Ok(()),
            };
            match loan {
                Ok(Ok(0)) => return self.eof(stack, now),
                Ok(Ok(n)) => {
                    // A loan never survives the read. Record the actual body read, not
                    // the turn start (which may precede upload and framing work).
                    let now = if self.progress.proxy.is_some() {
                        now.max(Instant::now())
                    } else {
                        now
                    };
                    self.report |= self.progress.add(false, n, now, arrival);
                    retained?;
                    self.download_bulk |= n >= SMALL_READ;
                    if level_read && n < offered {
                        self.sock_read = false;
                        return Ok(false);
                    }
                    left -= n;
                    if left == 0 {
                        break;
                    }
                }
                Ok(Err(error)) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.wait_download(want);
                    stack.tcp_shrink_idle_sent(self.id, now);
                    return Ok(false);
                }
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => (),
                Ok(Err(error)) => return Err(error.into()),
                Err(StreamError::WouldBlock) => {
                    retained?;
                    self.download_blocked = true;
                    return Ok(false);
                }
                Err(error) => return Err(client(error)),
            }
        }
        Ok(true)
    }

    fn eof(&mut self, stack: &mut Stack, now: Instant) -> anyhow::Result<bool> {
        // With zero payload the only download event is EOF. Latch before shutdown retries.
        let snapshot = &mut self.progress.snapshot;
        if self.upload == Open && snapshot.upload > 0 && snapshot.download == 0 {
            snapshot.last_download = Some(now);
        }
        stack.tcp_shrink_idle_sent(self.id, now);
        self.shutdown_download(stack)
    }

    fn shutdown_download(&mut self, stack: &mut Stack) -> anyhow::Result<bool> {
        match stack.tcp_shutdown(self.id) {
            Ok(()) => self.download_done = true,
            Err(StreamError::WouldBlock) => {
                self.remote_eof = true;
                self.download_blocked = true;
            }
            Err(error) => return Err(client(error)),
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(target_os = "linux", feature = "rprx"))]
    #[tokio::test]
    async fn t2br_vmess_partial_tail_progress() -> anyhow::Result<()> {
        use super::super::tests::*;
        use honk_config::types::NodeProtocol::VMess;
        let (p, _, peer) = stock::dial(VMess, false, false).await?;
        let mut peer = peer.unwrap().into_std()?;
        peer.set_nonblocking(false)?;
        peer.set_read_timeout(Some(Duration::from_secs(2)))?;
        let (_, _, mut st, id, now) = connected();
        let (b, mut r) = stock::queue();
        let (a, _o) = stock::prepare(&b, p, VMess);
        socket2::SockRef::from(&*a.socket).set_send_buffer_size(1024)?;
        let fd = attachment_fd(&a);
        let h = attach_flow(&mut r, id, a, now);
        r.service(&mut st, now)?;
        peer.read_exact(&mut [0; 1])?;
        peer.shutdown(Shutdown::Write)?;
        let pump = r.slots[h.index].pump.as_mut().unwrap();
        pump.eof(&mut st, now)?;
        let mut prefix = 0;
        let mut socket = pump.socket();
        for ms in [0, 60] {
            std::thread::sleep(Duration::from_millis(ms));
            while let Ok(n) = socket.write(&[0; 16384]) {
                prefix += n;
            }
        }
        let c = pump.progress.proxy.as_mut().unwrap();
        let (_, want) = c.try_write_step(&[io::IoSlice::new(&[0; 16366])], &mut false)?;
        assert_eq!(want, Some(Step::WantWrite));
        let now = now + Duration::from_secs(1);
        r.mark_ready(h);
        r.service(&mut st, now)?;
        let later = now + DRAIN_DEADLINE / 2;
        for (calls, last) in [(0, now), (1, later)] {
            if calls == 0 {
                let pump = r.slots[h.index].pump.as_mut().unwrap();
                pump.socket_ready(libc::EPOLLOUT as u32);
                r.mark_ready(h);
            } else {
                peer.read_exact(&mut vec![0; prefix])?;
                wait_for_fd(fd, libc::POLLOUT);
                dispatch(&mut r);
            }
            PRESSURE_CALLS.set(0);
            REARMS.set(0);
            r.service(&mut st, later)?;
            let slot = &r.slots[h.index];
            assert!(slot.pump.as_ref().unwrap().wants_write_epoll());
            let due = Some(last + DRAIN_DEADLINE);
            assert_eq!(slot.timers[DRAIN].deadline, due, "VMess tail deadline");
            assert_eq!((PRESSURE_CALLS.get(), REARMS.get()), (calls, 0));
        }
        r.abort(h);
        Ok(())
    }
    #[test]
    fn t2br_tls_bidirectional_want() {
        use super::super::tests::{attach_with_live_observation, connected};
        let (_, _, _, id, now) = connected();
        let (a, _o, _peer, _) =
            attach_with_live_observation(&honk_quota::MemoryBudget::new(8192), false);
        let (mut p, _) = Pump::new(id, a, now);
        assert_eq!(size_of::<Pump>(), 136);
        p.upload = Done;
        p.sock_read = true;
        p.wait_download(Step::WantWrite);
        assert!(
            p.sock_read && p.wants_write_epoll() && p.needs_epoll(),
            "download must arm OUT after FIN"
        );
        p.socket_ready(libc::EPOLLOUT as u32);
        assert!(!p.needs_epoll());
        p.download_done = true;
        p.sock_error = true;
        p.upload = Closing;
        p.tls_want = 0;
        p.wait_upload(Step::WantRead);
        assert!(
            p.sock_write && !p.sock_read && !p.wants_write_epoll() && p.needs_epoll(),
            "upload must arm IN only"
        );
        p.socket_ready(libc::EPOLLIN as u32);
        assert!(!p.needs_epoll());
    }
    #[test]
    fn direct_half_close_accepts_a_disconnected_write_half() {
        use super::super::tests::{attach_with_live_observation, connected, transfer};
        let (mut client, client_id, mut stack, id, now) = connected();
        client.tcp_shutdown(client_id).unwrap();
        transfer(&mut client, &mut stack, now);
        let (attach, _observer, _peer, _) =
            attach_with_live_observation(&honk_quota::MemoryBudget::new(1 << 20), false);
        let (mut pump, _) = Pump::new(id, attach, now);
        pump.socket = Some(
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
                .unwrap()
                .into(),
        );
        assert_eq!(
            pump.socket().shutdown(Shutdown::Write).unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        pump.upload(&mut stack, now, None, &mut WriteProgress::default())
            .unwrap();
        assert!(pump.upload == Done);
    }

    #[test]
    fn consume_failure_retains_local_provenance() {
        use honk_netstack::TcpConsumeError::{OutOfRange, Stale};
        for cause in [Stale, OutOfRange] {
            let error = consume_client(cause);
            assert!(error.is::<crate::relay::ClientIoError>());
            assert_eq!(error.downcast_ref(), Some(&cause));
        }
    }

    #[test]
    fn live_direct_qualifies_eof_at_read_not_after_drain() {
        use super::super::tests::{attach_with_live_observation, connected, wait_for_fd};
        for (sent, closed, expect) in [
            (true, false, true),
            (true, true, false),
            (false, false, false),
        ] {
            let (_client, _, mut stack, id, now) = connected();
            let (attach, _observer, peer, _) =
                attach_with_live_observation(&honk_quota::MemoryBudget::new(1 << 20), true);
            let (mut pump, _) = Pump::new(id, attach, now);
            if sent {
                pump.progress.add(true, 1, now, None);
            }
            pump.upload = if closed { Done } else { Open };
            peer.shutdown(Shutdown::Write).unwrap();
            wait_for_fd(pump.socket().as_raw_fd(), libc::POLLIN);
            pump.sock_read = true;
            pump.download(
                &mut stack,
                now,
                true,
                DirectService {
                    caps: honk_netstack::TxCaps::NONE,
                    target_total: 0,
                    competing: 1,
                },
                None,
            )
            .unwrap();
            pump.upload = Done;
            assert_eq!(pump.progress.snapshot.last_download.is_some(), expect);
            assert_eq!(pump.stats(now).proxy_to_client, 0);
        }
    }
}
