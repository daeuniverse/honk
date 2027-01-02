//! UDP associations: one stack socket per prepared source, addressing any allowed destination.

use crate::proxy::{PacketSend, PacketSlots, RecvUdpFuture, SendUdpFuture};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;

use honk_netstack::{BindError, FlowId};

use super::tunnel::{Gone, RuntimeClosed, Slot, State, Tunnel, UdpQueue};
use crate::proxy::{MultiTargetTransport, PacketRejection, PacketTransport};
use crate::runtime::flow_observation::{FlowObserver, Milestone};

pub(crate) struct WgUdpTransport {
    tunnel: Tunnel,
    id: FlowId,
    target: SocketAddr,
    backlog: AtomicBool,
    request_observer: Option<FlowObserver>,
}

impl fmt::Debug for WgUdpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WgUdpTransport")
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl Drop for WgUdpTransport {
    fn drop(&mut self) {
        let id = self.id;
        self.tunnel.0.with(|inner| {
            inner.stack.udp_close(id);
            inner.flows.remove(&id);
            self.tunnel.0.retire_if_unused(inner);
        });
        self.tunnel.0.wake_owner();
    }
}

impl Tunnel {
    pub(crate) fn bind_udp(
        &self,
        scope: u64,
        target: SocketAddr,
        request_observer: Option<FlowObserver>,
    ) -> Result<anyhow::Result<WgUdpTransport>, Gone> {
        let bound = self.0.with(|inner| {
            if inner.dead() {
                return None;
            }
            let bound = inner.stack.udp_bind(None);
            if let Ok(id) = bound {
                inner.flows.insert(id, Slot::new(scope, true));
            }
            Some(bound)
        });
        let Some(bound) = bound else {
            return Err(self.gone());
        };
        Ok(match bound {
            Ok(id) => Ok(WgUdpTransport {
                tunnel: self.clone(),
                id,
                target: SocketAddr::new(target.ip().to_canonical(), target.port()),
                backlog: AtomicBool::new(false),
                request_observer,
            }),
            Err(BindError::NoLocalAddress) => Err(PacketRejection::Policy.into()),
            Err(BindError::AddrInUse | BindError::FlowLimit) => {
                Err(PacketRejection::Capacity.into())
            }
        })
    }
}

impl WgUdpTransport {
    async fn drain_queue<T>(
        &self,
        mut drain: impl FnMut(&mut UdpQueue) -> Option<T>,
    ) -> io::Result<T> {
        std::future::poll_fn(|cx| {
            self.tunnel.0.with(|inner| {
                if let Some(error) = inner.forced(self.id) {
                    self.backlog.store(false, Ordering::Release);
                    return Poll::Ready(Err(error));
                }
                let Some(slot) = inner.flows.get_mut(&self.id) else {
                    self.backlog.store(false, Ordering::Release);
                    return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
                };
                let queue = slot
                    .udp
                    .as_mut()
                    .expect("UDP binding owns a datagram queue");
                let result = drain(queue);
                self.backlog.store(!queue.is_empty(), Ordering::Release);
                if let Some(received) = result {
                    return Poll::Ready(Ok(received));
                }
                slot.rx = Some(cx.waker().clone());
                Poll::Pending
            })
        })
        .await
    }

    async fn send_confirmed(
        &self,
        target: SocketAddr,
        data: &[u8],
        admitted: Option<&AtomicBool>,
    ) -> io::Result<()> {
        if !self.tunnel.0.allowed.contains(target.ip()) {
            return Err(PacketRejection::Policy.into());
        }
        let dst = SocketAddr::new(target.ip().to_canonical(), target.port());
        let id = self.id;
        let seq = loop {
            let attempt = self.tunnel.0.with(|inner| {
                if let Some(error) = inner.forced(id) {
                    return Err(error);
                }
                if inner.dead() {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "WireGuard tunnel closed",
                    ));
                }
                if !inner.fresh_session() {
                    inner.mark_session_connecting(&self.tunnel.0);
                    return Ok(None);
                }
                match inner.udp_send(id, dst, data)? {
                    Some(seq) => Ok(Some(seq)),
                    None => Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "WireGuard session renewing",
                    )),
                }
            })?;
            if let Some(seq) = attempt {
                break seq;
            }
            self.tunnel.0.wake_owner();
            let mut state = self.tunnel.0.state.subscribe();
            let settled = tokio::select! {
                biased;
                error = self.tunnel.wait_forced(id) => return Err(error),
                settled = async {
                    state
                        .wait_for(|s| !matches!(s, State::Connecting))
                        .await
                        .map(|s| s.clone())
                } => settled,
            };
            if let Some(error) = self.tunnel.0.with(|inner| inner.forced(id)) {
                return Err(error);
            }
            match settled {
                Ok(State::Established | State::Connecting) => continue,
                Ok(State::Closed) => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        RuntimeClosed,
                    ));
                }
                Ok(State::Idle) => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "WireGuard tunnel retired",
                    ));
                }
                Ok(State::Failed(error)) => return Err(io::Error::other(error)),
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "WireGuard tunnel closed",
                    ));
                }
            }
        };
        self.tunnel.0.wake_owner();
        let flushed = tokio::select! {
            biased;
            error = self.tunnel.wait_forced(id) => return Err(error),
            flushed = self.tunnel.flushed(seq) => flushed,
        };
        if let Some(error) = self.tunnel.0.with(|inner| inner.forced(id)) {
            return Err(error);
        }
        flushed?;
        if let Some(admitted) = admitted {
            admitted.store(true, Ordering::Release);
        }
        if let Some(observer) = &self.request_observer {
            observer.milestone_once(Milestone::TargetRequestSent);
        }
        Ok(())
    }
}

impl crate::proxy::AtomicDatagrams for WgUdpTransport {
    fn poll_send_batch(
        &self,
        _: &mut std::task::Context<'_>,
        target: SocketAddr,
        _: Option<&str>,
        payloads: &[&[u8]],
    ) -> Poll<Result<usize, crate::proxy::BatchSendError>> {
        if !self.tunnel.0.allowed.contains(target.ip()) {
            return Poll::Ready(Err(io::Error::from(PacketRejection::Policy).into()));
        }
        let dst = SocketAddr::new(target.ip().to_canonical(), target.port());
        let submitted = self.tunnel.0.with(|inner| {
            crate::proxy::packet::submit_prefix(payloads, |data| {
                Poll::Ready(inner.udp_send(self.id, dst, data).map(|_| ()))
            })
        });
        if matches!(submitted, Poll::Ready(Ok(_))) {
            self.tunnel.0.wake_owner();
            if let Some(observer) = &self.request_observer {
                observer.milestone_once(Milestone::TargetRequestSent);
            }
        }
        submitted.map_err(Into::into)
    }
}

impl PacketTransport for WgUdpTransport {
    fn multi_target(&self) -> Option<&dyn crate::proxy::MultiTargetTransport> {
        Some(self)
    }
    fn max_payload_size(&self) -> u16 {
        self.tunnel
            .0
            .with(|inner| inner.mtu as u16 - if self.target.is_ipv4() { 28 } else { 48 })
    }

    fn relay_addr(&self) -> SocketAddr {
        self.target
    }

    /// Cancelling a send wait cannot damage the association: before renewal it has not sealed,
    /// and afterward the datagram is already queued in the outer batch.
    fn send_timeout_is_congestion(&self) -> bool {
        true
    }

    fn start_send<'a>(&'a self, send: PacketSend<'a>) -> SendUdpFuture<'a> {
        if send.current.is_some() {
            return SendUdpFuture::Rejected(crate::proxy::PacketRejection::Policy);
        }
        let target = send.destination.map_or(self.target, |(target, _)| target);
        if !send.confirmed {
            return SendUdpFuture::Atomic(self, target, None, send);
        }
        SendUdpFuture::stateful(self.send_confirmed(target, send.data, send.admitted))
    }

    fn receive<'a>(&'a self, mut slots: PacketSlots<'a>) -> RecvUdpFuture<'a> {
        RecvUdpFuture::new(async move {
            slots.first()?;
            self.drain_queue(|queue| {
                let first = queue.pop(slots.first().ok()?)?;
                Some(slots.tail(first, |out| Ok(queue.pop(out))))
            })
            .await
        })
    }

    fn receive_backlog(&self) -> bool {
        self.backlog.load(Ordering::Acquire)
    }
}

impl MultiTargetTransport for WgUdpTransport {
    fn enable_dialed_domain_reply_ports(&self) {
        // WireGuard receives IP packets, never domain-addressed frames.
    }

    fn atomic_datagrams(&self) -> Option<&dyn crate::proxy::AtomicDatagrams> {
        Some(self)
    }

    fn carrier_addr(&self) -> Option<SocketAddr> {
        Some(self.tunnel.endpoint())
    }
}
