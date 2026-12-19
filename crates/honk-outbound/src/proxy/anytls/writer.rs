use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tracing::debug;

use super::padding::write_padded;
use super::{
    AnyTlsSession, BoxedWriter, CMD_PSH, CMD_SETTINGS, CMD_SYN, DataPermit, FRAME_HEADER_LEN,
    WriterQueue,
};

/// One ordered writer command. Data commands hold their frame and byte
/// permits until the writer has flushed the batch they rode in (bounded →
/// backpressure); control commands ride the reserved headroom so SYN/FIN
/// can never be starved by payload.
pub(super) enum FrameCommand {
    /// A PSH frame, header included, serialized by [`data_frame`].
    Data {
        sid: u32,
        frame: DataFrame,
        _permit: DataPermit,
        completion: Option<tokio::sync::oneshot::Sender<bool>>,
    },
    Control {
        cmd: u8,
        sid: u32,
        payload: bytes::Bytes,
    },
}

// A maximum PSH is four records plus six bytes. Carry the short tail
// into the next frame's prefix instead of copying almost a whole record.
const PREFIX: usize = 64;
pub(super) struct DataFrame {
    pub(super) storage: bytes::BytesMut,
    start: usize,
}

impl From<bytes::Bytes> for DataFrame {
    fn from(frame: bytes::Bytes) -> Self {
        Self {
            storage: frame.into(),
            start: 0,
        }
    }
}

impl std::ops::Deref for DataFrame {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.storage[self.start..]
    }
}

impl Drop for DataFrame {
    fn drop(&mut self) {
        super::recycle_frame(std::mem::take(&mut self.storage));
    }
}

pub(super) fn data_frame(sid: u32, payload: &[u8]) -> DataFrame {
    let start = if payload.len() >= TLS_RECORD {
        PREFIX
    } else {
        0
    };
    let mut storage = super::frame_buffer(start + FRAME_HEADER_LEN + payload.len());
    storage.resize(start, 0);
    storage.extend_from_slice(&header(CMD_PSH, sid, payload.len()));
    storage.extend_from_slice(payload);
    DataFrame { storage, start }
}

/// Write the PSH header into the `FRAME_HEADER_LEN` bytes reserved at the
/// front of `frame`; the rest is the payload.
pub(super) fn seal_data_frame(sid: u32, mut frame: bytes::BytesMut) -> bytes::Bytes {
    let len = frame.len() - FRAME_HEADER_LEN;
    frame[..FRAME_HEADER_LEN].copy_from_slice(&header(CMD_PSH, sid, len));
    frame.freeze()
}

fn header(cmd: u8, sid: u32, len: usize) -> [u8; FRAME_HEADER_LEN] {
    let len = u16::try_from(len).expect("AnyTLS frame payload fits u16");
    let mut header = [0; FRAME_HEADER_LEN];
    header[0] = cmd;
    header[1..5].copy_from_slice(&sid.to_be_bytes());
    header[5..].copy_from_slice(&len.to_be_bytes());
    header
}

impl FrameCommand {
    fn is_settings(&self) -> bool {
        matches!(
            self,
            Self::Control {
                cmd: CMD_SETTINGS,
                ..
            }
        )
    }

    fn wire_len(&self) -> usize {
        match self {
            FrameCommand::Data { frame, .. } => frame.len(),
            FrameCommand::Control { payload, .. } => FRAME_HEADER_LEN + payload.len(),
        }
    }

    pub(super) fn encode_into(&self, buf: &mut bytes::BytesMut) {
        match self {
            FrameCommand::Data { frame, .. } => buf.extend_from_slice(frame),
            FrameCommand::Control { cmd, sid, payload } => {
                buf.extend_from_slice(&header(*cmd, *sid, payload.len()));
                buf.extend_from_slice(payload);
            }
        }
    }
}

/// TLS plaintext per record. Every `write_all` starts a new record.
const TLS_RECORD: usize = 16 * 1024;

/// Write `batch` in order with the TLS records one contiguous write would
/// produce. Unpadded, whole records of a data frame go out from the frame's
/// own buffer; `buf` only gathers control frames and the bytes of data
/// frames that do not fill a record of their own.
pub(super) async fn write_batch<W: AsyncWrite + Unpin + ?Sized>(
    write: &mut W,
    batch: &mut [FrameCommand],
    buf: &mut bytes::BytesMut,
) -> std::io::Result<()> {
    buf.clear();
    let count = batch.len();
    for (idx, cmd) in batch.iter_mut().enumerate() {
        let FrameCommand::Data { frame, .. } = cmd else {
            cmd.encode_into(buf);
            continue;
        };
        if buf.len() <= frame.start {
            let start = frame.start - buf.len();
            frame.storage[start..frame.start].copy_from_slice(buf);
            buf.clear();
            let wire = &frame.storage[start..];
            let direct = if idx + 1 == count {
                wire.len()
            } else {
                wire.len() / TLS_RECORD * TLS_RECORD
            };
            write.write_all(&wire[..direct]).await?;
            buf.extend_from_slice(&wire[direct..]);
            continue;
        }
        let head = (TLS_RECORD - buf.len() % TLS_RECORD) % TLS_RECORD;
        let direct = frame.len().saturating_sub(head) / TLS_RECORD * TLS_RECORD;
        if direct == 0 {
            buf.extend_from_slice(frame);
            continue;
        }
        buf.extend_from_slice(&frame[..head]);
        write.write_all(buf).await?;
        buf.clear();
        write.write_all(&frame[head..head + direct]).await?;
        buf.extend_from_slice(&frame[head + direct..]);
    }
    if !buf.is_empty() {
        write.write_all(buf).await?;
    }
    Ok(())
}

/// Total writer-queue depth (data + control headroom).
pub(super) const WRITER_QUEUE_CAP: usize = 1024;
/// Slots reserved for control frames (SYN/FIN/HEART) — data can never
/// fill the queue past `WRITER_QUEUE_CAP - WRITER_CONTROL_RESERVED`.
pub(super) const WRITER_CONTROL_RESERVED: usize = 128;
/// Payload bytes queued ahead of the TLS writer, per session. The frame cap
/// alone allowed 896 × 65,535 bytes (56 MiB) of in-flight payload. Every
/// later frame, a new stream's SYN included, drains behind this backlog:
/// 8 MiB is ~0.7 s at 100 Mbit/s, 1 MiB ~84 ms.
pub(super) const WRITER_DATA_BYTES_CAP: usize = 1024 * 1024;
/// sing-anytls bounds control writes at five seconds. A stuck shared writer
/// must become terminal instead of remaining selectable by the session pool.
/// Data batches stay unbounded like upstream: under uplink congestion the
/// queue cap backpressures streams instead of killing the session and every
/// sibling flow with it.
pub(super) const WRITER_IO_TIMEOUT: Duration = Duration::from_secs(5);

impl WriterQueue {
    pub(super) fn new() -> Self {
        Self {
            queue: parking_lot::Mutex::new(std::collections::VecDeque::new()),
            notify: tokio::sync::Notify::new(),
            data_permits: Arc::new(tokio::sync::Semaphore::new(
                WRITER_QUEUE_CAP - WRITER_CONTROL_RESERVED,
            )),
            data_bytes: Arc::new(tokio::sync::Semaphore::new(WRITER_DATA_BYTES_CAP)),
            closed: AtomicBool::new(false),
        }
    }

    /// Push commands atomically as one batch (the SYN+PSH opening pair is
    /// never interleaved with another stream's frame).
    pub(super) fn push_batch<const N: usize>(
        &self,
        cmds: [FrameCommand; N],
    ) -> Result<(), [FrameCommand; N]> {
        let mut queue = self.queue.lock();
        if self.closed.load(Ordering::Acquire) || queue.len().saturating_add(N) > WRITER_QUEUE_CAP {
            return Err(cmds);
        }
        // Only the single writer waits, and only on an empty queue.
        let wake = queue.is_empty();
        queue.extend(cmds);
        drop(queue);
        if wake {
            self.notify.notify_one();
        }
        Ok(())
    }

    // Once padding stops, pop and gather under one lock. While padding is
    // active the writer must snapshot its scheme *after* waiting for data.
    pub(super) async fn pop_batch(
        &self,
        out: &mut Vec<FrameCommand>,
        unpadded: bool,
    ) -> Option<()> {
        loop {
            {
                let mut queue = self.queue.lock();
                if let Some(first) = queue.pop_front() {
                    let initial = first.is_settings();
                    out.push(first);
                    if initial || unpadded {
                        let extra = if initial {
                            2
                        } else {
                            WRITER_BATCH_MAX_FRAMES - 1
                        };
                        Self::drain_available(&mut queue, out, extra, WRITER_BATCH_MAX_BYTES);
                    }
                    return Some(());
                }
            }
            if self.closed.load(Ordering::Acquire) {
                return None;
            }
            self.notify.notified().await;
        }
    }

    // Never wait for a batch to fill.
    pub(super) fn drain_available(
        queue: &mut std::collections::VecDeque<FrameCommand>,
        out: &mut Vec<FrameCommand>,
        max_frames: usize,
        max_bytes: usize,
    ) {
        let mut bytes = 0usize;
        let mut taken = 0usize;
        while taken < max_frames {
            let Some(front) = queue.front() else { break };
            let next = bytes + front.wire_len();
            if next > max_bytes {
                break;
            }
            bytes = next;
            out.push(queue.pop_front().expect("front checked"));
            taken += 1;
        }
    }

    pub(super) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(super) fn close(&self) {
        let mut queue = self.queue.lock();
        self.closed.store(true, Ordering::Release);
        queue.clear();
        self.data_permits.close();
        self.data_bytes.close();
        drop(queue);
        self.notify.notify_one();
    }
}

/// Batch caps for the writer's opportunistic gather: after the blocking
/// pop, at most this many extra queued frames (or this many serialized
/// bytes) ride the same single `flush`. Only what is already
/// queued is taken — batching never waits, so it adds no latency.
pub(super) const WRITER_BATCH_MAX_FRAMES: usize = 64;
pub(super) const WRITER_BATCH_MAX_BYTES: usize = 256 * 1024;

/// The single writer task for a session: drains the queue in order and
/// gather-writes whole batches per flush instead of a header/payload write
/// pair plus flush per frame (profiling showed flush-per-frame dominating
/// CPU at line rate). Order is preserved; framing is byte-level so batches
/// are transparent to the peer. A physical write failure kills the session
/// (sing `writeControlFrame` parity) — frames already queued are lost
/// with it.
pub(super) async fn session_writer(
    session: Arc<AnyTlsSession>,
    mut write: BoxedWriter,
    queue: Arc<WriterQueue>,
) {
    // Both grow to the first real batch: a pooled idle session (health probes
    // keep dozens warm) otherwise pins about 70 KiB each for nothing.
    let mut batch: Vec<FrameCommand> = Vec::new();
    let mut buf = bytes::BytesMut::new();
    let mut packet = 0u32;
    let mut send_padding = true;
    while queue.pop_batch(&mut batch, !send_padding).await.is_some() {
        let next_packet = packet.wrapping_add(1);
        let padding = send_padding
            .then(|| session.padding_state.snapshot())
            .filter(|padding| next_packet < padding.stop);
        if send_padding && padding.is_none() {
            send_padding = false;
            // SETTINGS already gathered its opening pair, even at stop=1.
            if !batch[0].is_settings() {
                WriterQueue::drain_available(
                    &mut queue.queue.lock(),
                    &mut batch,
                    WRITER_BATCH_MAX_FRAMES - 1,
                    WRITER_BATCH_MAX_BYTES,
                );
            }
        }
        packet = next_packet;
        // The activity marker for any SYN in this batch must be sampled
        // before the write: frames arriving while a blocked flush is still
        // in flight belong to the window and must count as session activity.
        let pre_write_activity = session.rx_frame_seq.load(Ordering::Relaxed);
        let control_only = !batch
            .iter()
            .any(|cmd| matches!(cmd, FrameCommand::Data { .. }));
        let write_op = async {
            if let Some(padding) = &padding {
                buf.clear();
                buf.reserve(batch.iter().map(FrameCommand::wire_len).sum());
                for cmd in &batch {
                    cmd.encode_into(&mut buf);
                }
                write_padded(&mut write, &buf, padding, packet).await?;
            } else {
                write_batch(&mut write, &mut batch, &mut buf).await?;
            }
            write.flush().await
        };
        let write_result = if control_only {
            tokio::time::timeout(WRITER_IO_TIMEOUT, write_op).await
        } else {
            Ok(write_op.await)
        };
        let write_error = match write_result {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(anyhow::Error::new(error)),
            Err(error) => Some(
                anyhow::Error::new(error)
                    .context(format!("write timed out after {WRITER_IO_TIMEOUT:?}")),
            ),
        };
        let succeeded = write_error.is_none();
        if let Some(reason) = write_error {
            debug!(
                "AnyTLS session {} writer failed, closing: {}",
                session.seq, reason
            );
            let _ = session.terminal_error.set(crate::SharedError::fanout(
                crate::proxy::NodeFailure(reason.context("writer task write failed")).into(),
            ));
        }
        for command in &mut batch {
            match command {
                FrameCommand::Control {
                    cmd: CMD_SYN, sid, ..
                } if succeeded => {
                    session.start_synack_deadline(*sid, pre_write_activity);
                }
                FrameCommand::Control {
                    cmd: CMD_PSH, sid, ..
                } if succeeded => {
                    session.observe_request(*sid, false);
                }
                FrameCommand::Data {
                    sid, completion, ..
                } => {
                    if succeeded {
                        session.observe_request(*sid, true);
                    }
                    if let Some(completion) = completion.take() {
                        let _ = completion.send(succeeded);
                    }
                }
                _ => {}
            }
        }

        batch.clear();
        if buf.capacity() > TLS_RECORD {
            buf = bytes::BytesMut::new();
        }
        if !succeeded {
            session.close();
            break;
        }
        if session.is_closed() {
            break;
        }
    }
}
