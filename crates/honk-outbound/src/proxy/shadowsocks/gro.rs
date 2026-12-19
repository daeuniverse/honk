//! Only batch consumers opt in. Once enabled, even a scalar read must honor GRO metadata.
use super::*;
use crate::util::receive_limits::{MEM_TOTAL_KIB, read, rmem_max};
use honk_io::udp::{BackendKind, Buffer, MAX_RECEIVE};
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Once, OnceLock};
use std::task::Poll;
use tokio::net::UdpSocket;

#[derive(Default)]
pub(super) struct Receiver {
    queue: OnceLock<Option<Mutex<Queue>>>,
    full: AtomicBool,
    tuned: Once,
}

// Linux doubles SO_RCVBUF requests. Bound the effective target to 1/1024
// of RAM and 4 MiB. An unknown limit is not a reason to shrink a socket.
fn tune(socket: &UdpSocket) -> Option<()> {
    let kib = (*MEM_TOTAL_KIB)?;
    let request = (kib / 2).min(2 << 20).min(rmem_max(read)?) as usize;
    let sock = socket2::SockRef::from(socket);
    if 2 * request > sock.recv_buffer_size().ok()? {
        sock.set_recv_buffer_size(request).ok()?;
    }
    Some(())
}

#[derive(Default)]
struct Queue {
    slabs: Vec<Buffer>,
    ready: std::ops::Range<usize>,
    credits: [Option<Arc<honk_io::udp::BufferCharge>>; 2],
}

impl Receiver {
    pub(super) fn promote(&self, socket: &UdpSocket) {
        self.tuned.call_once(|| {
            let _ = tune(socket);
        });
    }

    pub(super) fn take_full(&self) -> bool {
        self.full.swap(false, Ordering::Relaxed)
    }

    pub(super) fn record_batch(&self, full: bool) {
        self.full.store(full, Ordering::Relaxed);
    }

    pub(super) fn enable(&self, socket: &UdpSocket) -> bool {
        self.queue
            .get_or_init(|| {
                BackendKind::Epoll
                    .enable_gro(socket)
                    .ok()
                    .map(|()| Mutex::default())
            })
            .is_some()
    }

    pub(super) fn retain(&self, funded: usize, credit: &Arc<honk_io::udp::BufferCharge>) {
        let queue = self.queue.get().unwrap().as_ref().unwrap();
        queue.lock().credits[usize::from(funded == MAX_RECEIVE)] = Some(Arc::clone(credit));
    }

    pub(super) fn release(&self) -> bool {
        let Some(Some(queue)) = self.queue.get() else {
            return true;
        };
        let mut q = queue.lock();
        if !q.ready.is_empty() {
            return false;
        }
        q.slabs.clear();
        q.slabs.shrink_to_fit();
        q.credits = [None, None];
        true
    }

    pub(super) fn active(&self) -> bool {
        matches!(self.queue.get(), Some(Some(_)))
    }

    pub(super) fn pending(&self) -> bool {
        self.queue
            .get()
            .and_then(Option::as_ref)
            .is_some_and(|q| !q.lock().ready.is_empty())
    }

    pub(super) fn receive<'a>(
        &'a self,
        transport: &'a SsUdpTransport,
        mut slots: PacketSlots<'a>,
    ) -> RecvUdpFuture<'a> {
        let queue = self.queue.get().unwrap().as_ref().unwrap();
        RecvUdpFuture::new(std::future::poll_fn(move |cx| {
            let width = slots.len().min(MAX_RECEIVE);
            if width == 0 {
                return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
            }
            loop {
                let mut q = queue.lock();
                let mut full = false;
                if q.ready.is_empty() {
                    let records = width.min(MAX_RECEIVE / 2 - 1);
                    let n = std::task::ready!(wire::poll_readable(
                        &transport.socket,
                        cx,
                        &|_| Ok(()),
                        || {
                            // At the largest tier, leave a slab's worth of headroom for
                            // the compact reply burst. A GRO record may fill many slots.
                            if q.slabs.len() < records {
                                q.slabs
                                    .resize_with(records, || Buffer::new(UDP_PACKET_BUFFER_SIZE));
                            }
                            BackendKind::Epoll.receive(&transport.socket, &mut q.slabs[..records])
                        }
                    ))?;
                    full = n == records;
                    q.ready = 0..n;
                }
                let mut decode = transport.decoder();
                let mut filled = 0;
                while !q.ready.is_empty() {
                    let i = q.ready.start;
                    let slab = &mut q.slabs[i];
                    let packet = slab.segments_mut().next().and_then(|wire| {
                        // Match the scalar wire truncation boundary before spending a replay ID.
                        if matches!(&slots, PacketSlots::Batch(batch) if wire.len() > batch[filled].wire.len()) {
                            return None;
                        }
                        let (range, peer) = decode(wire)?;
                        let out = match &mut slots {
                            PacketSlots::One(out) => &mut **out,
                            PacketSlots::Batch(slots) => &mut slots[filled].wire[..],
                        };
                        out.get_mut(..range.len())?
                            .copy_from_slice(&wire[range.clone()]);
                        Some((range.len(), peer))
                    });
                    if slab.advance() {
                        q.ready.start += 1;
                    }
                    match &mut slots {
                        PacketSlots::One(_) => {
                            if packet.is_some() {
                                return Poll::Ready(Ok((1, packet)));
                            }
                        }
                        PacketSlots::Batch(slots) => {
                            slots[filled].packet = Ok(packet.map(|(n, peer)| (0..n, peer)));
                            filled += 1;
                            if filled == width {
                                break;
                            }
                        }
                    }
                }
                if filled != 0 {
                    self.record_batch(full || filled == width);
                    return Poll::Ready(Ok((filled, None)));
                }
            }
        }))
    }
}
