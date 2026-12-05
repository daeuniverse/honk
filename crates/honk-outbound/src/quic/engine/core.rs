use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::Arc,
    task::{Poll, Waker},
    time::Instant,
};

use bytes::{Buf, Bytes};
use tokio::sync::Notify;

use super::{
    buf::BytesBufFactory,
    config::QuicClientConfig,
    error::{ConnectionError, QuicHandshakeData, SendDatagramError, StreamError},
    receipts::{ReceiptNotifications, SendReceipts},
    tls::TicketUpdate,
};

pub(crate) struct QuicConnCore {
    pub(super) conn: quiche::Connection<BytesBufFactory>,
    pub(super) config: Arc<QuicClientConfig>,
    pub h3: Option<quiche::h3::Connection>,
    pub(super) requests: super::h3::Requests,
    pub(super) gso_enabled: bool,
    pub(super) next_local: [u64; 2],
    next_peer: [u64; 2],
    peer_limit: [u64; 2],
    pub receipts: SendReceipts,
    pub waiters: Waiters,
    pub(super) offered_ticket: Option<Bytes>,
    terminal: Option<ConnectionError>,
    pub udp: UdpIoStats,
    pmtu_drops: u64,
    last_pmtu: Option<(SocketAddr, SocketAddr, usize)>,
}

pub(super) type WaitSignal = Option<Arc<Notify>>;

#[derive(Default)]
pub(crate) struct Waiters {
    pub read: HashMap<u64, Waker>,
    pub write: HashMap<u64, Waker>,
    // Reporting STOP can collect the stream before its owner next writes.
    pub(super) send_errors: HashMap<u64, Option<StreamError>>,
    #[cfg(any(test, feature = "quic-test-support"))]
    pub(super) stop_observers: HashMap<u64, usize>,
    pub(super) open_bidi: WaitSignal,
    pub(super) open_uni: WaitSignal,
    pub(super) accept_bidi: WaitSignal,
    pub(super) accept_uni: WaitSignal,
    pub(super) dgram_read: WaitSignal,
    pub(super) dgram_write: WaitSignal,
    pub(super) handshake: WaitSignal,
    pub(super) close: WaitSignal,
}

impl Waiters {
    pub(super) fn writer_error(&self, id: u64) -> Option<&StreamError> {
        self.send_errors.get(&id).and_then(Option::as_ref)
    }
    pub(super) fn record_write_error(&mut self, id: u64, error: quiche::Error) -> StreamError {
        let error = StreamError::from_quiche(error);
        if matches!(error, StreamError::Stopped(_) | StreamError::Reset(_))
            && let Some(slot) = self.send_errors.get_mut(&id)
        {
            *slot = Some(error.clone());
        }
        error
    }

    pub(super) fn release_error_slot(&mut self, id: u64) {
        #[cfg(any(test, feature = "quic-test-support"))]
        if let Some(owners) = self.stop_observers.get_mut(&id) {
            *owners -= 1;
            if *owners != 0 {
                return;
            }
            self.stop_observers.remove(&id);
        }
        self.send_errors.remove(&id);
    }
}

#[must_use = "apply ticket changes, deliver receipts and wake waiters after unlocking"]
#[derive(Default)]
pub(crate) struct CoreEvents {
    ticket: Option<TicketUpdate>,
    wakes: Vec<Waker>,
    signals: Vec<Arc<Notify>>,
    pub(super) more_writable: bool,
    receipts: ReceiptNotifications,
    h3: super::h3::Deliveries,
}

impl CoreEvents {
    pub(crate) fn notify(self) {
        if let Some(update) = self.ticket {
            update.apply();
        }
        self.receipts.notify();
        self.h3.notify();
        for signal in self.signals {
            signal.notify_waiters();
        }
        for waker in self.wakes {
            waker.wake();
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct IoCount {
    pub bytes: u64,
    pub datagrams: u64,
    pub ios: u64,
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct UdpIoStats {
    pub rx: IoCount,
    pub tx: IoCount,
}

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct QuicConnStats {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub acknowledged: u64,
    pub lost: u64,
    pub pmtu_drops: u64,
    pub handshake_confirmed: bool,
    pub sent: u64,
    pub sent_ack_eliciting: u64,
    pub ack_frames: u64,
    pub sent_pmtud_probes: u64,
    pub lost_pmtud_probes: u64,
    pub congestion_events: u64,
    pub rtt: std::time::Duration,
    pub cwnd: u64,
    pub mtu: u64,
    pub lost_bytes: u64,
    pub receive_window: u64,
    pub receive_available: u64,
    pub stream_window: u64,
    pub send_window: u64,
    pub send_available: u64,
    pub data_blocked: u64,
    pub stream_blocked: u64,
    pub dgram_sent: u64,
    pub dgram_recv: u64,
    pub udp: UdpIoStats,
}

type Accepted = (usize, Option<std::ops::Range<u64>>);

pub struct Written {
    pub bytes: usize,
    pub receipt: Option<super::receipts::SendReceipt>,
}

impl QuicConnCore {
    pub(super) fn new(
        conn: quiche::Connection<BytesBufFactory>,
        config: Arc<QuicClientConfig>,
        offered_ticket: Option<Bytes>,
    ) -> Self {
        let local = u64::from(conn.is_server());
        let peer = 1 - local;
        Self {
            conn,
            gso_enabled: config.gso_enabled,
            next_local: [local, local + 2],
            next_peer: [peer, peer + 2],
            peer_limit: [peer, peer + 2],
            config,
            offered_ticket,
            h3: None,
            requests: Default::default(),
            receipts: Default::default(),
            waiters: Default::default(),
            terminal: None,
            udp: Default::default(),
            pmtu_drops: 0,
            last_pmtu: None,
        }
    }

    pub(crate) fn handshake_data(&self) -> Option<QuicHandshakeData> {
        if !self.conn.is_established() {
            return None;
        }
        Some(QuicHandshakeData {
            cipher_suite: self.conn.tls_cipher_suite()?,
            session_reused: self.conn.is_resumed(),
            early_data_accepted: self.conn.early_data_reason()
                == boring_sys::ssl_early_data_reason_t::ssl_early_data_accepted.0,
        })
    }

    pub(crate) fn stats(&mut self) -> QuicConnStats {
        let flow = self.conn.flow_control_stats();
        let path = self.conn.path_stats().find(|p| p.active);
        if let Some(p) = &path {
            if self.last_pmtu.is_some_and(|(local, peer, mtu)| {
                local == p.local_addr && peer == p.peer_addr && mtu > p.pmtu
            }) {
                self.pmtu_drops += 1;
            }
            self.last_pmtu = Some((p.local_addr, p.peer_addr, p.pmtu));
        }
        let transport = self.conn.stats();
        QuicConnStats {
            tx_bytes: flow.tx_data,
            rx_bytes: flow.rx_consumed,
            acknowledged: path.as_ref().map_or(0, |p| p.acked_ack_eliciting),
            lost: path.as_ref().map_or(0, |p| p.lost as u64),
            handshake_confirmed: self.conn.is_handshake_confirmed(),
            pmtu_drops: self.pmtu_drops,
            sent: path.as_ref().map_or(0, |p| p.sent as u64),
            sent_ack_eliciting: path.as_ref().map_or(0, |p| p.sent_ack_eliciting),
            ack_frames: path.as_ref().map_or(0, |p| p.ack_frames_rx),
            sent_pmtud_probes: path.as_ref().map_or(0, |p| p.sent_pmtud_probes),
            lost_pmtud_probes: path.as_ref().map_or(0, |p| p.lost_pmtud_probes),
            congestion_events: path.as_ref().map_or(0, |p| p.congestion_events),
            rtt: path.as_ref().map_or(std::time::Duration::ZERO, |p| p.rtt),
            cwnd: path.as_ref().map_or(0, |p| p.cwnd as u64),
            mtu: path.as_ref().map_or(0, |p| p.pmtu as u64),
            lost_bytes: path.as_ref().map_or(0, |p| p.lost_bytes),
            receive_window: flow.rx_window,
            receive_available: flow.rx_max_data.saturating_sub(flow.rx_data),
            stream_window: flow.max_stream_rx_window,
            send_window: flow.tx_max_data,
            send_available: flow.tx_max_data.saturating_sub(flow.tx_data),
            data_blocked: transport.data_blocked_recv_count,
            stream_blocked: transport.stream_data_blocked_recv_count,
            dgram_sent: transport.dgram_sent as u64,
            dgram_recv: transport.dgram_recv as u64,
            udp: self.udp,
        }
    }

    pub(crate) fn close_reason(&self) -> Option<&ConnectionError> {
        self.terminal.as_ref()
    }

    pub(crate) fn allocate_stream_id(&mut self, bidi: bool) -> u64 {
        let next = &mut self.next_local[usize::from(!bidi)];
        let id = *next;
        *next += 4;
        id
    }

    pub(crate) fn open_stream(&mut self, bidi: bool) -> quiche::Result<Option<u64>> {
        let left = if bidi {
            self.conn.peer_streams_left_bidi()
        } else {
            self.conn.peer_streams_left_uni()
        };
        if left == 0 {
            return Ok(None);
        }
        let id = self.next_local[usize::from(!bidi)];
        self.conn.stream_send(id, &[], false)?;
        Ok(Some(self.allocate_stream_id(bidi)))
    }

    fn discover_peer_streams(&mut self) {
        for id in self
            .conn
            .readable()
            .filter(|id| id & 1 == self.next_peer[0] & 1)
        {
            let limit = &mut self.peer_limit[((id >> 1) & 1) as usize];
            *limit = (*limit).max(id + 4);
        }
    }

    pub(crate) fn accept_peer_stream(&mut self, bidi: bool) -> Option<u64> {
        let dir = usize::from(!bidi);
        if self.next_peer[dir] == self.peer_limit[dir] {
            self.discover_peer_streams();
        }
        let id = self.next_peer[dir];
        if id >= self.peer_limit[dir] {
            return None;
        }
        self.next_peer[dir] += 4;
        Some(id)
    }

    pub(crate) fn finish_stream(&mut self, id: u64) -> quiche::Result<()> {
        self.conn.stream_send(id, &[], true).map(|_| ())
    }

    pub(crate) fn reset_stream(&mut self, id: u64, code: u64) -> quiche::Result<()> {
        self.conn.stream_shutdown(id, quiche::Shutdown::Write, code)
    }

    pub(crate) fn stop_sending(&mut self, id: u64, code: u64) -> quiche::Result<()> {
        self.conn.stream_shutdown(id, quiche::Shutdown::Read, code)
    }

    pub(crate) fn ensure_recv_window_lower_bound(&mut self, conn_floor: u64, stream_floor: u64) {
        self.conn
            .ensure_recv_window_lower_bound(conn_floor, stream_floor);
    }

    pub(crate) fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> quiche::Result<()> {
        self.conn.export_keying_material(out, label, context)
    }

    pub(crate) fn send_ack_eliciting(&mut self) -> quiche::Result<()> {
        self.conn.send_ack_eliciting()
    }

    pub(crate) fn timeout(&self) -> Option<Instant> {
        self.conn.timeout_instant()
    }

    pub(super) fn write_stream(&mut self, id: u64, buf: &[u8]) -> Poll<Result<usize, StreamError>> {
        if let Some(e) = &self.terminal {
            return Poll::Ready(Err(e.clone().into()));
        }
        if let Some(e) = self.waiters.writer_error(id) {
            return Poll::Ready(Err(e.clone()));
        }
        match self.conn.stream_send(id, buf, false) {
            Err(quiche::Error::Done) => Poll::Pending,
            r => Poll::Ready(r.map_err(|e| self.waiters.record_write_error(id, e))),
        }
    }

    #[cfg(test)]
    pub(crate) fn write_stream_chunks(
        &mut self,
        id: u64,
        chunks: &mut [Bytes],
        prefix: usize,
        track: bool,
    ) -> Poll<Result<Written, StreamError>> {
        self.accept_chunks(id, chunks, prefix, track)
            .map_ok(|(bytes, range)| Written {
                bytes,
                receipt: range.map(|range| self.receipts.register(id, range)),
            })
    }

    pub(super) fn accept_chunks(
        &mut self,
        id: u64,
        chunks: &mut [Bytes],
        unobserved_prefix: usize,
        register_receipt: bool,
    ) -> Poll<Result<Accepted, StreamError>> {
        if let Some(e) = &self.terminal {
            return Poll::Ready(Err(e.clone().into()));
        }
        if let Some(e) = self.waiters.writer_error(id) {
            return Poll::Ready(Err(e.clone()));
        }
        if chunks.iter().all(Bytes::is_empty) {
            return Poll::Ready(Ok((0, None)));
        }
        match self.conn.stream_send(id, &[], false) {
            Ok(_) => (),
            Err(quiche::Error::StreamLimit) => return Poll::Pending,
            Err(err) => return Poll::Ready(Err(self.waiters.record_write_error(id, err))),
        }
        let mut cap = self
            .conn
            .stream_capacity(id)
            .map_err(|e| self.waiters.record_write_error(id, e))?;
        if cap == 0 {
            return Poll::Pending;
        }
        let start = if register_receipt {
            self.conn
                .stream_send_offset(id)
                .map_err(StreamError::from_quiche)?
        } else {
            0
        };
        let mut bytes = 0;
        for slot in chunks.iter_mut().filter(|s| !s.is_empty()) {
            let take = slot.len().min(cap);
            match self.conn.stream_send_zc(id, slot.slice(..take), false) {
                Ok((n, _)) => {
                    slot.advance(n);
                    bytes += n;
                    cap -= n;
                    if n < take || cap == 0 {
                        if bytes == 0 {
                            return Poll::Pending;
                        }
                        break;
                    }
                }
                Err(quiche::Error::Done) => {
                    if bytes == 0 {
                        return Poll::Pending;
                    }
                    break;
                }
                Err(e) => {
                    let error = self.waiters.record_write_error(id, e);
                    if bytes == 0 {
                        return Poll::Ready(Err(error));
                    }
                    break;
                }
            }
        }
        let range = (register_receipt && bytes > unobserved_prefix)
            .then(|| start + unobserved_prefix as u64..start + bytes as u64);
        Poll::Ready(Ok((bytes, range)))
    }

    pub(crate) fn read_stream(
        &mut self,
        id: u64,
        buf: &mut [u8],
    ) -> Poll<Result<(usize, bool), StreamError>> {
        match self.conn.stream_recv(id, buf) {
            Ok(read) => Poll::Ready(Ok(read)),
            Err(quiche::Error::StreamReset(code)) => Poll::Ready(Err(StreamError::Reset(code))),
            Err(_) if self.terminal.is_some() => {
                Poll::Ready(Err(self.terminal.clone().unwrap().into()))
            }
            Err(quiche::Error::Done) => Poll::Pending,
            // A higher-numbered peer stream implicitly opens the intervening IDs.
            Err(quiche::Error::InvalidStreamState(_))
                if id & 1 == self.next_peer[0] & 1 && !self.conn.stream_closed(id) =>
            {
                Poll::Pending
            }
            Err(err) => Poll::Ready(Err(StreamError::from_quiche(err))),
        }
    }

    pub(crate) fn send_datagram(
        &mut self,
        frame: &mut Bytes,
    ) -> Poll<Result<(), SendDatagramError>> {
        if let Some(e) = &self.terminal {
            return Poll::Ready(Err(e.clone().into()));
        }
        if !self.config.datagrams {
            return Poll::Ready(Err(SendDatagramError::Disabled));
        }
        let Some(max) = self.conn.dgram_max_writable_len() else {
            return if self.conn.is_established() {
                Poll::Ready(Err(SendDatagramError::UnsupportedByPeer))
            } else {
                Poll::Pending
            };
        };
        if frame.len() > max {
            return Poll::Ready(Err(SendDatagramError::TooLarge));
        }
        if self.conn.is_dgram_send_queue_full() {
            return Poll::Pending;
        }
        // Under exclusive ownership, the negotiated size and queue credit cannot change here.
        Poll::Ready(
            self.conn
                .dgram_send_buf(std::mem::take(frame))
                .map_err(|e| match e {
                    quiche::Error::BufferTooShort => SendDatagramError::TooLarge,
                    quiche::Error::InvalidState => SendDatagramError::UnsupportedByPeer,
                    _ => unreachable!(
                        "DATAGRAM preflight admitted a full queue or missing active path: {e}"
                    ),
                }),
        )
    }

    pub(crate) fn recv_datagram(&mut self) -> Poll<Result<Bytes, ConnectionError>> {
        match self.conn.dgram_recv_buf() {
            Ok(buf) => Poll::Ready(Ok(buf)),
            Err(_) => self
                .terminal
                .clone()
                .map_or(Poll::Pending, |e| Poll::Ready(Err(e))),
        }
    }

    pub(crate) fn recv_datagrams(
        &mut self,
        out: &mut Vec<Bytes>,
        limit: usize,
    ) -> Poll<Result<usize, ConnectionError>> {
        if limit == 0 {
            return Poll::Ready(Ok(0));
        }
        out.push(std::task::ready!(self.recv_datagram())?);
        let mut count = 1;
        while count < limit {
            let Ok(frame) = self.conn.dgram_recv_buf() else {
                break;
            };
            out.push(frame);
            count += 1;
        }
        Poll::Ready(Ok(count))
    }

    pub(crate) fn on_recv_batch<'a>(
        &mut self,
        now: Instant,
        packets: impl IntoIterator<Item = (&'a mut [u8], quiche::RecvInfo)>,
    ) -> quiche::Result<()> {
        for (packet, info) in packets {
            match self.conn.recv_at(packet, info, now) {
                Ok(_) | Err(quiche::Error::Done) => (),
                Err(quiche::Error::BufferTooShort | quiche::Error::InvalidPacket)
                    if self.conn.local_error().is_none()
                        && self.conn.peer_error().is_none()
                        && !self.conn.is_closed() => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub(crate) fn on_timeout_at(&mut self, now: Instant) -> CoreEvents {
        self.conn.on_timeout_at(now);
        self.collect_events()
    }

    pub(crate) fn carrier_lost(&mut self, error: io::Error) -> CoreEvents {
        self.terminal
            .get_or_insert_with(|| ConnectionError::CarrierLost(Arc::new(error)));
        self.collect_events()
    }

    pub(crate) fn close(&mut self, code: u64, reason: &[u8]) -> CoreEvents {
        if self.terminal.is_none() && self.conn.close(true, code, reason).is_ok() {
            self.terminal = Some(ConnectionError::LocallyClosed);
        }
        self.collect_events()
    }

    // Also called after packet construction: dequeuing DATAGRAMs can free a writer without RX.
    pub(crate) fn collect_events(&mut self) -> CoreEvents {
        if self.terminal.is_none() {
            self.terminal = self
                .conn
                .peer_error()
                .or_else(|| self.conn.local_error())
                .map(ConnectionError::from)
                .or_else(|| {
                    if self.conn.is_timed_out() {
                        Some(ConnectionError::TimedOut)
                    } else if self.conn.is_closed() {
                        Some(ConnectionError::LocallyClosed)
                    } else {
                        None
                    }
                });
        }
        let done = self.terminal.is_some();
        let established = self.conn.is_established();
        let mut events = CoreEvents::default();
        if let Some(key) = &self.config.session.ticket_key {
            if established {
                self.offered_ticket = None;
                if let Some(der) = self.conn.take_tls_session_der() {
                    events.ticket = Some(TicketUpdate::Insert(key.clone(), der.into()));
                }
            } else if done && let Some(old) = self.offered_ticket.take() {
                events.ticket = Some(TicketUpdate::Evict(key.clone(), old));
            }
        }
        if self.waiters.accept_bidi.is_some() || self.waiters.accept_uni.is_some() {
            self.discover_peer_streams();
        }
        if !done {
            events.receipts = self.receipts.fail_matching_streams(|id| {
                match self.conn.stream_capacity(id) {
                    Err(e @ (quiche::Error::StreamStopped(_) | quiche::Error::StreamReset(_))) => {
                        if let Some(slot) = self.waiters.send_errors.get_mut(&id) {
                            *slot = Some(StreamError::from_quiche(e));
                        }
                        true
                    }
                    // A known final offset alone does not prove that pending bytes were lost.
                    Err(quiche::Error::InvalidStreamState(_)) => self.conn.stream_closed(id),
                    _ => false,
                }
            });
            // STOP re-arms writability even after FIN. Consume the fork's queued edges,
            // not a lifetime-long list of already released send handles.
            for i in 0..8 {
                let Some(id) = self.conn.stream_writable_next() else {
                    break;
                };
                let dir = ((id >> 1) & 1) as usize;
                let issued = if id & 1 == self.next_local[0] & 1 {
                    self.next_local[dir]
                } else {
                    self.next_peer[dir]
                };
                if id < issued
                    && (self.h3.is_none() || id.is_multiple_of(4) && !self.requests.is_active(id))
                    && let Err(quiche::Error::StreamStopped(code)) = self.conn.stream_capacity(id)
                    && let Some(slot) = self.waiters.send_errors.get_mut(&id)
                {
                    *slot = Some(StreamError::Stopped(code));
                }
                events.more_writable = i == 7;
            }
        }
        let w = &mut self.waiters;
        events.wakes.extend(
            w.read
                .extract_if(|id, _| done || self.conn.stream_readable(*id))
                .map(|(_, w)| w),
        );
        events.wakes.extend(
            w.write
                .extract_if(|id, _| {
                    done || w.send_errors.get(id).is_some_and(Option::is_some)
                        || match self.conn.stream_capacity(*id) {
                            Ok(cap) => cap > 0,
                            Err(
                                err @ (quiche::Error::StreamStopped(_)
                                | quiche::Error::StreamReset(_)
                                | quiche::Error::FinalSize),
                            ) => {
                                if let Some(slot) = w.send_errors.get_mut(id) {
                                    *slot = Some(StreamError::from_quiche(err));
                                }
                                true
                            }
                            Err(_) => self.conn.stream_closed(*id),
                        }
                })
                .map(|(_, w)| w),
        );
        for (ready, list) in [
            (established || done, &mut w.handshake),
            (done, &mut w.close),
            (
                done || self.next_peer[0] < self.peer_limit[0],
                &mut w.accept_bidi,
            ),
            (
                done || self.next_peer[1] < self.peer_limit[1],
                &mut w.accept_uni,
            ),
            (
                done || self.conn.peer_streams_left_bidi() > 0,
                &mut w.open_bidi,
            ),
            (
                done || self.conn.peer_streams_left_uni() > 0,
                &mut w.open_uni,
            ),
            (
                done || self.conn.dgram_recv_front_len().is_some(),
                &mut w.dgram_read,
            ),
            (
                done || established && !self.conn.is_dgram_send_queue_full(),
                &mut w.dgram_write,
            ),
        ] {
            if ready && let Some(signal) = list.take() {
                events.signals.push(signal);
            }
        }
        if let Some(reason) = &self.terminal {
            events.h3 = self.requests.closed(reason);
            events.receipts = self.receipts.fail_all_receipts();
        }
        events
    }
}
