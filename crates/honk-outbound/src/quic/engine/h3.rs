use bytes::Bytes;
use quiche::h3::{self, Event, Header, NameValue};
use std::{collections::HashMap, pin::pin, sync::Arc};
use tokio::sync::oneshot;

use super::{
    core::QuicConnCore,
    error::{ConnectionError, H3Error},
    handle::QuicConnection,
};

const CANCEL: u64 = 0x10c;

#[derive(Debug, Default)]
pub struct H3Response {
    pub status: u16,
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
}
type Reply = Result<H3Response, H3Error>;
struct Slot {
    response: H3Response,
    max: usize,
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

impl QuicConnCore {
    pub(super) fn pump_h3(&mut self) -> Deliveries {
        let mut out = Deliveries::default();
        let Some(h3) = &mut self.h3 else {
            return out;
        };
        let slots = &mut self.requests.slots;
        loop {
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
                    let _ = self
                        .conn
                        .stream_shutdown(rejected, quiche::Shutdown::Read, CANCEL);
                    let _ = self
                        .conn
                        .stream_shutdown(rejected, quiche::Shutdown::Write, CANCEL);
                    out.0.push((slot.reply, Err(H3Error::GoAway)));
                }
                continue;
            }
            if matches!(event, Event::PriorityUpdate) {
                let _ = h3.take_last_priority_update(id);
                continue;
            }
            let Some(slot) = slots.get_mut(&id) else {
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
                            continue;
                        }
                        _ => Err(protocol("invalid HTTP/3 response status")),
                    }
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
                            Err(h3::Error::Done) => break Ok(()),
                            Err(e) => break Err(protocol(e)),
                        }
                    }
                }
                Event::Finished if response.status != 0 => Ok(()),
                Event::Finished => Err(protocol("missing HTTP/3 response headers")),
                Event::Reset(code) => Err(H3Error::StreamReset(code)),
                Event::PriorityUpdate | Event::GoAway => unreachable!(),
            };
            if !finished && result.is_ok() {
                continue;
            }
            if result.is_err() {
                let _ = self
                    .conn
                    .stream_shutdown(id, quiche::Shutdown::Read, CANCEL);
                let _ = self
                    .conn
                    .stream_shutdown(id, quiche::Shutdown::Write, CANCEL);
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
        // Hy2 authenticates via HTTP/3, then uses raw QUIC streams. Never parse their bytes as H3.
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
        let mut c = shared.core.lock();
        if let Some(slot) = c.requests.slots.remove(&self.id) {
            let _ = c.stop_sending(self.id, CANCEL);
            let _ = c.reset_stream(self.id, CANCEL);
            drop(c);
            drop(slot);
            shared.tx_wake.notify_one();
        }
    }
}
impl H3Client {
    pub fn new(conn: QuicConnection) -> Result<Self, H3Error> {
        let shared = conn.shared();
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
            let mut progress = pin!(shared.h3_progress.notified());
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
            let mut progress = pin!(shared.h3_progress.notified());
            progress.as_mut().enable();
            {
                let mut lock = shared.core.lock();
                let c = &mut *lock;
                if !c.requests.slots.contains_key(&id) {
                    break;
                }
                let remaining = body.len();
                match c
                    .h3
                    .as_mut()
                    .unwrap()
                    .send_body_zc(&mut c.conn, id, &mut body, true)
                {
                    Ok(n) if n == remaining => body.clear(),
                    Ok(_) | Err(h3::Error::Done | h3::Error::StreamBlocked) => (),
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
        reply.await.map_err(protocol)?
    }
}
