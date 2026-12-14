use bytes::Bytes;
use quiche::h3::{self, Event, Header, NameValue};
use std::{collections::HashMap, pin::pin, sync::Arc};
use tokio::sync::oneshot;

use super::{
    buf::BytesBufFactory,
    core::QuicConnCore,
    error::{ConnectionError, H3Error},
    handle::QuicConnection,
};

const CANCEL: u64 = 0x10c;

#[derive(Debug, Default)]
pub struct H3Response {
    pub status: u16,
    pub headers: Vec<Header>,
    /// Only successful responses retain a body.
    pub body: Vec<u8>,
}
type Reply = Result<H3Response, H3Error>;
struct Slot {
    response: H3Response,
    max: usize,
    send_finished: bool,
    reply: oneshot::Sender<Reply>,
}

#[derive(Default)]
pub(super) struct Requests {
    slots: HashMap<u64, Slot>,
    goaway: bool,
    started: bool,
}
#[derive(Default)]
pub(super) struct Deliveries(Vec<(oneshot::Sender<Reply>, Reply)>);
impl Deliveries {
    pub(super) fn notify(self) {
        for (tx, value) in self.0 {
            let _ = tx.send(value);
        }
    }
}
impl Requests {
    pub(super) fn is_active(&self, id: u64) -> bool {
        self.slots.contains_key(&id)
    }
    fn fail(&mut self, error: H3Error) -> Deliveries {
        Deliveries(
            self.slots
                .drain()
                .map(|(_, slot)| (slot.reply, Err(error.clone())))
                .collect(),
        )
    }
    pub(super) fn closed(&mut self, error: &ConnectionError) -> Deliveries {
        self.fail(error.clone().into())
    }
}
fn protocol(err: impl std::fmt::Display) -> H3Error {
    H3Error::Protocol(err.to_string())
}

fn check_content_length(headers: &[Header], max: usize) -> Result<(), H3Error> {
    let mut length = None;
    for header in headers.iter().filter(|h| h.name() == b"content-length") {
        let n = std::str::from_utf8(header.value())
            .ok()
            .map(|v| v.trim_matches([' ', '\t']))
            .filter(|v| v.as_bytes().first().is_some_and(u8::is_ascii_digit))
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| protocol("invalid HTTP/3 Content-Length"))?;
        if length.replace(n).is_some_and(|previous| previous != n) {
            return Err(protocol("conflicting HTTP/3 Content-Length"));
        }
    }
    if let Some(length) = length
        && length > max as u64
    {
        return Err(H3Error::BodyLimit(
            usize::try_from(length).unwrap_or(usize::MAX),
        ));
    }
    Ok(())
}

fn retire_send(conn: &mut quiche::Connection<BytesBufFactory>, id: u64, reset: bool) {
    // Report a peer STOP_SENDING for stream credit; QUIC already queues its reset.
    if conn.stream_capacity(id).is_ok() && reset {
        let _ = conn.stream_shutdown(id, quiche::Shutdown::Write, CANCEL);
    }
}

fn cancel_request(
    h3: &mut h3::Connection,
    conn: &mut quiche::Connection<BytesBufFactory>,
    id: u64,
) {
    // Let H3 consume buffered DATA before QUIC discards any remaining receive bytes.
    let mut discard = [0; 1024];
    while h3.recv_body(conn, id, &mut discard).is_ok() {}
    let _ = conn.stream_shutdown(id, quiche::Shutdown::Read, CANCEL);
    retire_send(conn, id, true);
}

impl QuicConnCore {
    pub(super) fn pump_h3(&mut self) -> Deliveries {
        let mut out = Deliveries::default();
        let Some(h3) = &mut self.h3 else {
            return out;
        };
        let slots = &mut self.requests.slots;
        'events: loop {
            let (id, event) = match h3.poll(&mut self.conn) {
                Ok(ev) => ev,
                Err(h3::Error::Done) => break,
                Err(e) => {
                    out.0.extend(self.requests.fail(protocol(e)).0);
                    break;
                }
            };
            if matches!(event, Event::GoAway) {
                self.requests.goaway = true;
                for (rejected, slot) in slots.extract_if(|key, _| *key >= id) {
                    cancel_request(h3, &mut self.conn, rejected);
                    out.0.push((slot.reply, Err(H3Error::GoAway)));
                }
                continue;
            }
            if matches!(event, Event::PriorityUpdate) {
                let _ = h3.take_last_priority_update(id);
                continue;
            }
            let Some(slot) = slots.get_mut(&id) else {
                if id & 2 == 0 {
                    cancel_request(h3, &mut self.conn, id);
                }
                continue;
            };
            let response = &mut slot.response;
            let finished = matches!(event, Event::Finished);
            let result = match event {
                Event::Headers { list, .. } => {
                    if response.status != 0 {
                        continue;
                    } // Trailers do not replace response headers.
                    let mut status = list
                        .iter()
                        .filter(|h| h.name() == b":status")
                        .map(NameValue::value);
                    let code = status
                        .next()
                        .filter(|s| s.len() == 3 && s.iter().all(u8::is_ascii_digit))
                        .and_then(|s| std::str::from_utf8(s).ok()?.parse::<u16>().ok());
                    match (code, status.next()) {
                        (Some(100..=199), None) => continue,
                        (Some(code @ 200..=599), None) => {
                            response.status = code;
                            response.headers = list;
                            if !(200..300).contains(&code) {
                                Ok(())
                            } else {
                                match check_content_length(&response.headers, slot.max) {
                                    Ok(()) => continue,
                                    Err(e) => Err(e),
                                }
                            }
                        }
                        _ => Err(protocol("invalid HTTP/3 response status")),
                    }
                }
                Event::Data | Event::Finished if response.status == 0 => {
                    Err(protocol("missing HTTP/3 response headers"))
                }
                Event::Data => {
                    let mut buf = [0; 8192];
                    loop {
                        match h3.recv_body(&mut self.conn, id, &mut buf) {
                            Ok(n) if n <= slot.max - response.body.len() => {
                                response.body.extend_from_slice(&buf[..n])
                            }
                            Ok(n) => {
                                break Err(H3Error::BodyLimit(
                                    response.body.len().saturating_add(n),
                                ));
                            }
                            Err(h3::Error::Done) => continue 'events,
                            Err(e) => break Err(protocol(e)),
                        }
                    }
                }
                Event::Finished => Ok(()),
                Event::Reset(code) => Err(H3Error::StreamReset(code)),
                Event::PriorityUpdate | Event::GoAway => unreachable!(),
            };
            if !finished || result.is_err() {
                cancel_request(h3, &mut self.conn, id);
            } else {
                retire_send(&mut self.conn, id, !slot.send_finished);
            }
            let slot = slots.remove(&id).unwrap();
            out.0.push((slot.reply, result.map(|()| slot.response)));
        }
        out
    }
}

struct Session(QuicConnection);
impl Drop for Session {
    fn drop(&mut self) {
        // The last H3Client detaches H3 polling so a surviving QUIC handle can use raw streams.
        self.0.shared().core.lock().h3.take();
    }
}
#[derive(Clone)]
pub struct H3Client(Arc<Session>);
struct Doh3RequestGuard<'a> {
    conn: &'a QuicConnection,
    id: u64,
}
impl Drop for Doh3RequestGuard<'_> {
    fn drop(&mut self) {
        let shared = self.conn.shared();
        let submit = shared.submit.lock();
        let mut lock = shared.core.lock();
        let c = &mut *lock;
        if let Some(slot) = c.requests.slots.remove(&self.id) {
            cancel_request(c.h3.as_mut().unwrap(), &mut c.conn, self.id);
            drop(lock);
            drop(submit);
            drop(slot);
            shared.tx_wake.notify_one();
        }
    }
}
impl H3Client {
    pub fn new(conn: QuicConnection) -> Result<Self, H3Error> {
        let shared = conn.shared();
        let submit = shared.submit.lock();
        let mut c = shared.core.lock();
        if let Some(e) = c.close_reason() {
            return Err(e.clone().into());
        }
        if c.requests.started || c.next_local != [0, 2] {
            return Err(protocol("HTTP/3 requires unused QUIC stream IDs"));
        }
        let cfg = h3::Config::new().map_err(protocol)?;
        c.h3 = Some(h3::Connection::with_transport(&mut c.conn, &cfg).map_err(protocol)?);
        c.requests.started = true;
        while c.conn.stream_send_offset(c.next_local[1]).is_ok() {
            c.allocate_stream_id(false);
        }
        let events = c.pump_h3();
        drop(c);
        drop(submit);
        events.notify();
        shared.tx_wake.notify_one();
        Ok(Self(Arc::new(Session(conn))))
    }

    pub fn is_draining(&self) -> bool {
        self.0.0.shared().core.lock().requests.goaway
    }

    pub async fn send_request(
        &self,
        headers: &[Header],
        body: Bytes,
        max_response_bytes: usize,
    ) -> Reply {
        self.send_request_observed(headers, body, max_response_bytes, || {})
            .await
    }

    pub async fn send_request_observed(
        &self,
        headers: &[Header],
        mut body: Bytes,
        max_response_bytes: usize,
        sent: impl FnOnce(),
    ) -> Reply {
        let conn = &self.0.0;
        let shared = conn.shared();
        let (id, mut reply) = loop {
            let mut progress = pin!(shared.protocol_progress.notified());
            progress.as_mut().enable();
            {
                let mut lock = shared.core.lock();
                let c = &mut *lock;
                if let Some(e) = c.close_reason() {
                    return Err(e.clone().into());
                }
                if c.requests.goaway {
                    return Err(H3Error::GoAway);
                }
                match c
                    .h3
                    .as_mut()
                    .unwrap()
                    .send_request(&mut c.conn, headers, body.is_empty())
                {
                    Ok(id) => {
                        let (tx, rx) = oneshot::channel();
                        c.requests.slots.insert(
                            id,
                            Slot {
                                response: Default::default(),
                                max: max_response_bytes,
                                send_finished: body.is_empty(),
                                reply: tx,
                            },
                        );
                        c.next_local[0] = id + 4;
                        break (id, rx);
                    }
                    Err(
                        h3::Error::StreamBlocked
                        | h3::Error::TransportError(quiche::Error::StreamLimit),
                    ) => (),
                    Err(e) => return Err(protocol(e)),
                }
            }
            shared.tx_wake.notify_one();
            progress.await;
        };
        let _guard = Doh3RequestGuard { conn, id };
        shared.tx_wake.notify_one();
        while !body.is_empty() {
            let mut progress = pin!(shared.protocol_progress.notified());
            progress.as_mut().enable();
            {
                let mut lock = shared.core.lock();
                let c = &mut *lock;
                let Some(slot) = c.requests.slots.get_mut(&id) else {
                    break;
                };
                let remaining = body.len();
                match c
                    .h3
                    .as_mut()
                    .unwrap()
                    .send_body_zc(&mut c.conn, id, &mut body, true)
                {
                    Ok(n) if n == remaining => {
                        slot.send_finished = true;
                        body.clear();
                    }
                    Ok(_) | Err(h3::Error::Done | h3::Error::StreamBlocked) => (),
                    Err(h3::Error::TransportError(quiche::Error::StreamStopped(_))) => break,
                    Err(e) => return Err(protocol(e)),
                }
            }
            shared.tx_wake.notify_one();
            if !body.is_empty() {
                tokio::select! { r = &mut reply => return r.map_err(protocol)?, _ = progress => () }
            }
        }
        if body.is_empty() {
            sent();
        }
        drop(body);
        reply.await.map_err(protocol)?
    }
}

#[cfg(test)]
#[path = "tests/response_close.rs"]
mod response_close;
