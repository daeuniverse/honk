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

pub(super) struct Pump {
    pub(super) id: FlowId,
    pub(super) socket: TcpStream,
    pub(super) progress: observation::Progress,
    started: Instant,
    pub(super) report: bool,
    sock_read: bool,
    sock_read_tail: bool,
    sock_write: bool,
    sock_error: bool,
    upload_done: bool,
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
        let (socket, progress, wake) = attach.accepted();
        (
            Self {
                id,
                socket,
                progress,
                started: now,
                report: false,
                sock_read: false,
                sock_read_tail: false,
                sock_write: true,
                sock_error: false,
                upload_done: false,
                remote_eof: false,
                download_bulk: false,
                download_blocked: false,
                download_done: false,
            },
            wake,
        )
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
        !self.sock_write && !self.upload_done
    }

    pub(super) fn needs_edge_epoll(&self) -> bool {
        self.download_blocked || self.sock_read_tail || self.download_done
    }

    pub(super) fn needs_epoll(&self) -> bool {
        (!self.download_done && !self.sock_read) || self.waiting_for_write_or_error()
    }

    pub(super) fn waiting_for_write_or_error(&self) -> bool {
        self.wants_write_epoll() || (self.download_done && !self.sock_error)
    }

    pub(super) fn done(&self) -> bool {
        self.upload_done && self.download_done
    }

    pub(super) fn is_bulk_download(&self) -> bool {
        self.download_bulk && !self.download_done
    }

    pub(super) fn draining(&self) -> bool {
        self.upload_done || self.download_done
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
        if let Some(ss) = self.progress.proxy.as_mut().and_then(|p| p.ss()) {
            ss.check_error()?;
        }
        // A full Stack TX ring can prevent readv from surfacing a pending reset.
        if let Some(error) = self.socket.take_error()? {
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
        // A later carrier write failure cannot supersede a known bad SS record.
        if let Err(error) = &upload
            && let Some(ss) = self.progress.proxy.as_mut().and_then(|p| p.ss())
            && !error.is::<crate::relay::ClientIoError>()
            && honk_outbound::fault::local_refusal(error.as_ref()).is_none()
        {
            ss.check_error()?;
        }
        let upload = upload?;
        // EPOLLOUT can coalesce with a client reset. Check after any write that
        // parks a tail: unlike RX, a zero-byte TX loan reports faults before data.
        if !self.sock_write
            && let Some(ss) = self.progress.proxy.as_mut().and_then(|p| p.ss())
            && ss.tail()
            && let Err(e) = stack.tcp_reserve_tx_chunk(self.id, 0, |_| Ok(0))
            && !matches!(e, StreamError::WouldBlock | StreamError::Closed)
        {
            return Err(client(e));
        }
        let download = self.download(stack, now, edge_read, service, scratch)?;
        // A Stack error can arrive after upload's FIN while download waits on the socket.
        if self.upload_done
            && !self.download_done
            && !self.sock_read
            && let Err(error) = stack.tcp_peek_rx(self.id, 1)
            && error != StreamError::WouldBlock
        {
            return Err(client(error));
        }
        // After forwarding the upstream FIN there is no further read to surface its reset.
        if self.download_done
            && std::mem::take(&mut self.sock_error)
            && let Some(error) = self.socket.take_error()?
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
        if self.upload_done {
            return Ok(false);
        }
        let mut left = DIRECTION_BYTES;
        for _ in 0..CALLS {
            let mut ss = self.progress.proxy.as_mut().and_then(|p| p.ss());
            if let Some(ss) = ss.as_mut()
                && ss.tail()
            {
                if !self.sock_write {
                    return Ok(false);
                }
                #[cfg(test)]
                super::tests::FLUSHES.update(|n| n + 1);
                match ss.flush_tail(&self.socket) {
                    Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
                    Ok(_) => {
                        writes.tail_flushed = true;
                        if !ss.tail() {
                            continue;
                        }
                        writes.rearm = true;
                        self.sock_write = false;
                        return Ok(false);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        self.sock_write = false;
                        return Ok(false);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            let limit = if !self.sock_write {
                1
            } else if ss.is_some() {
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
                if eof {
                    if let Err(error) = self.socket.shutdown(Shutdown::Write)
                        && error.kind() != io::ErrorKind::NotConnected
                    {
                        return Err(error.into());
                    }
                    self.upload_done = true;
                }
                return Ok(false);
            }
            if !self.sock_write {
                return Ok(false);
            }
            let parts = &slices[..count];
            let result = if let Some(ss) = ss {
                let b = scratch.as_mut().unwrap();
                let (n, short) = ss.send(&self.socket, parts, &mut b.rx, &mut b.tx)?;
                writes.rearm = short;
                Ok((n, ss.tail()))
            } else {
                self.socket.write_vectored(parts).map(|n| (n, false))
            };
            match result {
                Ok((0, _)) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
                Ok((n, blocked)) => {
                    let now = if self.progress.proxy.is_some() && self.progress.snapshot.upload == 0
                    {
                        now.max(Instant::now())
                    } else {
                        now
                    };
                    stack.tcp_consume_rx(self.id, n).map_err(consume_client)?;
                    self.report |= self.progress.add(true, n, now, None);
                    if blocked {
                        self.sock_write = false;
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
        if let Some(ss) = self.progress.proxy.as_mut().and_then(|p| p.ss()) {
            self.sock_read |= ss.has_runnable_input();
        }
        if self.download_done || !self.sock_read {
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
            #[cfg(feature = "rprx")]
            if let Some(proxy) = &mut self.progress.proxy
                && let Some(result) = proxy.strip(&self.socket)
            {
                match result {
                    Ok(0) => return self.eof(stack, now),
                    Ok(_) => continue,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        self.sock_read = false;
                        return Ok(false);
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            let mut ss = self.progress.proxy.as_mut().and_then(|p| p.ss());
            let rx = scratch.as_mut().map_or(&mut [][..], |b| &mut b.rx[..]);
            if let Some(c) = ss.as_mut()
                && c.pending() == 0
            {
                match c.receive(&self.socket, rx) {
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
            let arrival = ss.as_mut().map(|c| {
                self.download_bulk |= c.pending() >= SMALL_READ;
                c.arrival(now, self.progress.snapshot.upload != 0)
            });
            let mut offered = 0;
            let fill = |spare: &mut [IoSliceMut<'_>]| {
                if let Some(c) = &ss {
                    return c.scatter(rx, spare);
                }
                if level_read {
                    offered = spare.iter().map(|part| part.len()).sum();
                }
                #[cfg(test)]
                READS.update(|n| n + 1);
                (&self.socket).read_vectored(spare)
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
                        if let Some(c) = ss {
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
                Some(c) => c.park(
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
                    self.sock_read = false;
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
        if !self.upload_done && snapshot.upload > 0 && snapshot.download == 0 {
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

    #[test]
    fn direct_half_close_accepts_a_disconnected_write_half() {
        use super::super::tests::{attach_with_live_observation, connected, transfer};
        let (mut client, client_id, mut stack, id, now) = connected();
        client.tcp_shutdown(client_id).unwrap();
        transfer(&mut client, &mut stack, now);
        let (attach, _observer, _peer, _) =
            attach_with_live_observation(&honk_quota::MemoryBudget::new(1 << 20), false);
        let (mut pump, _) = Pump::new(id, attach, now);
        pump.socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
            .unwrap()
            .into();
        assert_eq!(
            pump.socket.shutdown(Shutdown::Write).unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        pump.upload(&mut stack, now, None, &mut WriteProgress::default())
            .unwrap();
        assert!(pump.upload_done);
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
            pump.upload_done = closed;
            peer.shutdown(Shutdown::Write).unwrap();
            wait_for_fd(pump.socket.as_raw_fd(), libc::POLLIN);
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
            pump.upload_done = true;
            assert_eq!(pump.progress.snapshot.last_download.is_some(), expect);
            assert_eq!(pump.stats(now).proxy_to_client, 0);
        }
    }
}
