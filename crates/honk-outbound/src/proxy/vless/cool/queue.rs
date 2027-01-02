//! One receiver and one recycler per XUDP child. No slices of the carrier
//! read window survive a frame, even when a consumer stops draining.
use super::{Dispatch, Mutex, SocketAddr, UDP_QUEUE_CAPACITY, UdpDestination, io};
use crate::proxy::PacketSlots;
use std::collections::VecDeque;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Waker};
use tokio::sync::Semaphore;

const SPARE_POOL_CAP: usize = 64;

#[derive(Default)]
struct State {
    packets: VecDeque<(Vec<u8>, SocketAddr)>,
    spare: Vec<Vec<u8>>,
    bytes: usize,
    reader: Option<Waker>,
    closed: bool,
}

impl State {
    fn take(&mut self, out: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
        let Some((data, _)) = self.packets.front() else {
            return Ok(None);
        };
        let n = data.len();
        let Some(out) = out.get_mut(..n) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XUDP datagram exceeds receive buffer",
            ));
        };
        out.copy_from_slice(data);
        let (data, peer) = self.packets.pop_front().unwrap();
        self.bytes -= n;
        if !self.closed
            && data.capacity() <= 2048
            && self.spare.len() < SPARE_POOL_CAP
            && self.spare.try_reserve(1).is_ok()
        {
            self.spare.push(data);
        }
        Ok(Some((n, peer)))
    }
}

pub(super) struct UdpQueue {
    // The first admitted NEW is the only destination publication. OnceLock's
    // acquire/release state is its epoch; later KEEP sends never change it.
    pub(super) destination: OnceLock<UdpDestination>,
    budget: Arc<Semaphore>,
    udp_budget: Arc<Semaphore>,
    state: Mutex<State>,
}

impl UdpQueue {
    pub(super) fn new(budget: Arc<Semaphore>, udp_budget: Arc<Semaphore>) -> Arc<Self> {
        Arc::new(Self {
            destination: OnceLock::new(),
            budget,
            udp_budget,
            state: Mutex::default(),
        })
    }

    pub(super) fn buffer(&self, len: usize) -> Vec<u8> {
        if len <= 2048
            && let Some(mut data) = self.state.lock().spare.pop()
        {
            if data.capacity() < len {
                data.reserve_exact(len - data.len());
            }
            data.resize(len, 0);
            return data;
        }
        vec![0; len]
    }

    pub(super) fn push(&self, id: u16, data: Vec<u8>, peer: SocketAddr) -> Dispatch {
        let len = data.len();
        let mut state = self.state.lock();
        if state.closed || state.packets.len() == UDP_QUEUE_CAPACITY {
            return Dispatch::Ordinary;
        }
        let Ok(udp) = self.udp_budget.try_acquire_many(len as u32) else {
            return Dispatch::Ordinary;
        };
        let Ok(permit) = self.budget.try_acquire_many(len as u32) else {
            return Dispatch::Ordinary;
        };
        state.packets.push_back((data, peer));
        state.bytes += len;
        permit.forget();
        udp.forget();
        let full = state.packets.len() == UDP_QUEUE_CAPACITY;
        let wake = state.reader.take();
        drop(state);
        if let Some(w) = wake {
            w.wake();
        }
        if full {
            Dispatch::QueueFilled
        } else {
            Dispatch::Xudp { id, len }
        }
    }

    pub(super) fn pending(&self) -> bool {
        !self.state.lock().packets.is_empty()
    }

    pub(super) fn poll(
        &self,
        cx: &mut Context<'_>,
        slots: &mut PacketSlots<'_>,
    ) -> Poll<io::Result<Option<crate::proxy::packet::ReceivedBatch>>> {
        let mut state = self.state.lock();
        if state.packets.is_empty() {
            if state.closed {
                return Poll::Ready(Ok(None));
            }
            if !state
                .reader
                .as_ref()
                .is_some_and(|w| w.will_wake(cx.waker()))
            {
                state.reader = Some(cx.waker().clone());
            }
            return Poll::Pending;
        }
        let before = state.bytes;
        let first = state.take(slots.first()?)?.unwrap();
        let batch = slots.tail(first, |out| state.take(out));
        let refund = before - state.bytes;
        drop(state);
        self.refund(refund);
        Poll::Ready(Ok(Some(batch)))
    }

    fn refund(&self, bytes: usize) {
        if bytes != 0 {
            self.budget.add_permits(bytes);
            self.udp_budget.add_permits(bytes);
        }
    }

    // Drain complete packets before END or failure, but discard them on teardown.
    pub(super) fn close(&self, drain: bool) {
        let mut state = self.state.lock();
        state.closed = true;
        state.spare = Vec::new();
        let refund = if drain {
            0
        } else {
            state.packets = VecDeque::new();
            std::mem::take(&mut state.bytes)
        };
        let wake = state.reader.take();
        drop(state);
        self.refund(refund);
        if let Some(w) = wake {
            w.wake();
        }
    }
}

impl Drop for UdpQueue {
    fn drop(&mut self) {
        let bytes = self.state.get_mut().bytes;
        self.refund(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::DatagramSlot;
    use crate::proxy::vless::cool::{RECEIVE_BYTE_BUDGET, UDP_RECEIVE_BYTE_BUDGET};

    #[test]
    fn xudp_short_tail_stays_charged_until_drain_after_end() {
        let budget = Arc::new(Semaphore::new(RECEIVE_BYTE_BUDGET));
        let udp = Arc::new(Semaphore::new(UDP_RECEIVE_BYTE_BUDGET));
        let queue = UdpQueue::new(budget.clone(), udp.clone());
        let peer = "192.0.2.1:53".parse().unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let mut slots = [DatagramSlot::new(1200), DatagramSlot::new(100)];
        queue.push(1, vec![1; 100], peer);
        queue.push(1, vec![2; 1200], peer);
        assert!(matches!(
            queue.poll(&mut cx, &mut PacketSlots::Batch(&mut slots)),
            Poll::Ready(Ok(Some((2, _))))
        ));
        assert_eq!(slots[0].take_packet().unwrap().unwrap().0, &[1; 100]);
        assert_eq!(
            slots[1].take_packet().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(budget.available_permits(), RECEIVE_BYTE_BUDGET - 1200);
        assert!(queue.pending());
        assert_eq!(queue.state.lock().spare[0].len(), 100);
        let grown = queue.buffer(1200);
        assert_eq!(grown.len(), 1200);
        assert!(queue.state.lock().spare.is_empty());
        queue.push(1, Vec::new(), peer);
        queue.close(true);
        assert!(matches!(
            queue.poll(&mut cx, &mut PacketSlots::Batch(&mut slots)),
            Poll::Ready(Ok(Some((2, _))))
        ));
        assert_eq!(slots[0].take_packet().unwrap().unwrap().0, &[2; 1200]);
        assert_eq!(slots[1].take_packet().unwrap(), Some((&[][..], peer)));
        assert_eq!(budget.available_permits(), RECEIVE_BYTE_BUDGET);
        assert!(!queue.pending());
        assert!(queue.state.lock().spare.is_empty());
    }

    #[test]
    fn xudp_recycles_small_batches_and_refunds_every_exit() {
        let budget = Arc::new(Semaphore::new(RECEIVE_BYTE_BUDGET));
        let udp = Arc::new(Semaphore::new(UDP_RECEIVE_BYTE_BUDGET));
        let queue = UdpQueue::new(budget.clone(), udp.clone());
        let peer = "192.0.2.1:53".parse().unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let mut slots = [DatagramSlot::new(4096), DatagramSlot::new(4096)];
        let drain = |cx: &mut Context<'_>, slots: &mut [DatagramSlot]| {
            queue.poll(cx, &mut PacketSlots::Batch(slots))
        };
        assert!(drain(&mut cx, &mut slots).is_pending());
        let data = queue.buffer(1200);
        let ptr = data.as_ptr();
        queue.push(1, data, peer);
        queue.push(1, queue.buffer(4096), peer);
        assert_eq!(budget.available_permits(), RECEIVE_BYTE_BUDGET - 5296);
        assert!(matches!(
            queue.poll(&mut cx, &mut PacketSlots::One(&mut [0; 4])),
            Poll::Ready(Err(_))
        ));
        assert_eq!(budget.available_permits(), RECEIVE_BYTE_BUDGET - 5296);
        assert!(matches!(
            drain(&mut cx, &mut slots),
            Poll::Ready(Ok(Some((2, Some((1200, _))))))
        ));
        assert!(!queue.pending());
        assert_eq!(queue.state.lock().spare.len(), 1);
        let recycled = queue.buffer(1200);
        assert_eq!(recycled.as_ptr(), ptr);
        assert_eq!(budget.available_permits(), RECEIVE_BYTE_BUDGET);
        let held = budget.try_acquire_many(RECEIVE_BYTE_BUDGET as u32).unwrap();
        queue.push(1, vec![1], peer);
        assert!(!queue.pending());
        assert_eq!(udp.available_permits(), UDP_RECEIVE_BYTE_BUDGET);
        drop(held);
        for _ in 0..=UDP_QUEUE_CAPACITY {
            queue.push(1, vec![0; 1200], peer);
        }
        assert_eq!(queue.state.lock().packets.len(), 256);
        assert_eq!(budget.available_permits(), RECEIVE_BYTE_BUDGET - 256 * 1200);
        assert!(matches!(
            drain(&mut cx, &mut slots),
            Poll::Ready(Ok(Some((2, Some((1200, _))))))
        ));
        assert_eq!(budget.available_permits(), RECEIVE_BYTE_BUDGET - 254 * 1200);
        for _ in 0..SPARE_POOL_CAP / 2 {
            assert!(matches!(
                drain(&mut cx, &mut slots),
                Poll::Ready(Ok(Some((2, _))))
            ));
        }
        assert_eq!(queue.state.lock().spare.len(), SPARE_POOL_CAP);
        queue.close(false);
        assert!(queue.state.lock().spare.is_empty());
        assert!(matches!(drain(&mut cx, &mut slots), Poll::Ready(Ok(None))));
        assert_eq!(budget.available_permits(), RECEIVE_BYTE_BUDGET);
        let last = UdpQueue::new(budget.clone(), udp.clone());
        last.push(2, vec![1; 1000], peer);
        last.close(true);
        assert!(last.pending());
        drop(last);
        assert_eq!(udp.available_permits(), UDP_RECEIVE_BYTE_BUDGET);
        assert_eq!(budget.available_permits(), RECEIVE_BYTE_BUDGET);
    }
}
