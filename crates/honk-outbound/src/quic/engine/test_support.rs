use super::config::DGRAM_SEND_QUEUE_LEN;
use bytes::Bytes;
use std::task::Poll;

#[derive(Debug)]
pub struct DatagramQueue {
    pub frames: usize,
    pub free_before: usize,
    pub session_waiters: usize,
    pub frame_waiter: bool,
    pub max_frame: usize,
}

impl crate::quic::QuicPathRef<'_> {
    /// Only filler is removed. The current-thread caller can grant credit between polls
    /// without letting the connection driver transmit the staged application frames.
    pub fn datagram_credit(self, free: Option<usize>) -> DatagramQueue {
        let shared = self.1.shared();
        let mut core = shared.core.lock();
        const FILL: &[u8] = b"reserved test DATAGRAM credit";
        let free_before = DGRAM_SEND_QUEUE_LEN - core.conn.dgram_send_queue_len();
        core.conn.dgram_purge_outgoing(|frame| frame == FILL);
        let snapshot = DatagramQueue {
            frames: core.conn.dgram_send_queue_len(),
            free_before,
            session_waiters: core.waiters.datagram_sessions.len(),
            frame_waiter: core.waiters.waiting(super::core::WaitSignal::DgramWrite),
            max_frame: core.conn.dgram_max_writable_len().unwrap(),
        };
        // The native owner is independent of the fixture's current-thread executor.
        if free.is_some() && !core.waiters.credit_held {
            core.waiters.credit_held = true;
            let conn = self.1.clone();
            tokio::spawn(async move {
                conn.shared().core.lock().waiters.credit_held = false;
                conn.shared().wake_tx();
            });
        }
        if let Some(free) = free {
            let used = DGRAM_SEND_QUEUE_LEN - free;
            assert!(snapshot.frames <= used);
            for _ in snapshot.frames..used {
                assert!(matches!(
                    core.send_datagram(&mut Bytes::from_static(FILL)),
                    Poll::Ready(Ok(()))
                ));
            }
            assert_eq!(core.conn.dgram_send_queue_len(), used);
        }
        let events = core.collect_events();
        drop(core);
        shared.notify(events);
        shared.wake_tx();
        snapshot
    }
}
