//! Consecutive Shadowsocks hops share a UDP association to the first server.
use super::*;
use crate::proxy::packet::ReceivedBatch;
use crate::proxy::{HopIoFailure, PacketPrefix, PacketRejection, SourceSendReadiness};
use crate::runtime::NodeRuntime;
use honk_config::node::MAX_CHAIN_HOPS;

struct Layer {
    crypto: SsUdpCrypto,
    peer: SocketAddr,
    name: Option<Box<str>>,
    target: SocketAddr,
    domain: Option<Box<str>>,
    socks: Vec<u8>,
    ports: addr::ReplyPorts,
}

impl Layer {
    fn overhead(&self) -> usize {
        self.crypto.overhead() + self.socks.len()
    }

    fn open(
        &self,
        from: SocketAddr,
        wire: &mut [u8],
    ) -> Option<(std::ops::Range<usize>, SocketAddr)> {
        // For a name resolved by the entry, only the server port is known locally.
        if from.port() != self.peer.port()
            || (self.name.is_none() && from.ip().to_canonical() != self.peer.ip())
        {
            return None;
        }
        self.crypto
            .decoder(self.target, self.domain.as_deref(), &self.ports)(wire)
    }
}

pub(in crate::proxy) struct SsExit {
    // Wire order, starting at the server reached by the carrier.
    layers: Box<[Layer]>,
}

impl SsExit {
    pub(in crate::proxy) fn new(
        hops: &[Arc<NodeRuntime>],
        target: SocketAddr,
        domain: Option<&str>,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            (2..=MAX_CHAIN_HOPS).contains(&hops.len()),
            "invalid SS exit hop count"
        );
        let mut layers = Vec::with_capacity(hops.len() - 1);
        let (mut next, mut next_name) = (target, domain);
        for pair in hops.windows(2).rev() {
            let node = &pair[1].node;
            let (peer, name) = PacketPrefix::peer(node.host(), node.port, pair[0].node.protocol())?;
            layers.push(Layer {
                crypto: SsUdpCrypto::new(node)?,
                peer,
                name: name.map(Into::into),
                target: next,
                domain: next_name.map(Into::into),
                socks: addr::encode_address(next, next_name)?,
                ports: Default::default(),
            });
            (next, next_name) = (peer, name);
        }
        layers.reverse();
        Ok(Self {
            layers: layers.into_boxed_slice(),
        })
    }

    pub(in crate::proxy) fn server(&self) -> (SocketAddr, Option<&str>) {
        let first = &self.layers[0];
        (first.peer, first.name.as_deref())
    }

    fn terminal(&self) -> &Layer {
        self.layers.last().expect("SS exit has a terminal server")
    }

    pub(in crate::proxy) fn attach(
        self,
        carrier: Arc<dyn PacketTransport>,
        index: usize,
        native_udp: bool,
    ) -> Arc<dyn MultiTargetTransport> {
        Arc::new(Chained {
            exit: self,
            carrier,
            index,
            native_udp,
            scratch: Default::default(),
        })
    }

    // None keeps an oversized packet in the inline rejection path, without boxing an I/O error.
    fn seal(&self, send: PacketSend<'_>, limit: usize) -> io::Result<Option<Vec<u8>>> {
        let (last, relays) = self.layers.split_last().unwrap();
        let (target, domain) = send.target(last.target, last.domain.as_deref());
        let domain = addr::dialed_name(last.domain.as_deref(), domain);
        let mut address = [0; MAX_SOCKS_ADDR_LEN];
        let socks = if target == last.target && domain == last.domain.as_deref() {
            &last.socks[..]
        } else {
            let len = encode_socks_addr(target, domain, &mut address)?;
            &address[..len]
        };
        let layers = std::iter::once((last, socks, target.port())).chain(
            relays
                .iter()
                .rev()
                .map(|r| (r, r.socks.as_slice(), r.target.port())),
        );
        // Outer DNS padding can exhaust the budget. Sample it once before any
        // layer allocates a frame or spends a packet ID.
        let mut plan = [(0, 0); MAX_CHAIN_HOPS - 1];
        let mut size = send.data.len();
        for ((layer, socks, port), step) in layers.clone().zip(&mut plan) {
            let padding = match layer.crypto {
                SsUdpCrypto::Legacy(_) => 0,
                SsUdpCrypto::V2022(_) => Ss2022UdpSession::padding_len(port, size),
            };
            size += layer.crypto.overhead() + socks.len() + padding;
            *step = (size, padding);
        }
        if size > limit {
            return Ok(None);
        }
        let mut data = send.data;
        let mut wire = Vec::new();
        for ((layer, socks, _), (size, padding)) in layers.zip(plan) {
            let mut frame = Vec::with_capacity(size);
            match &layer.crypto {
                SsUdpCrypto::Legacy(c) => c.seal(&mut frame, socks, data)?,
                SsUdpCrypto::V2022(s) => s.tx_batch()(&mut frame, socks, padding, data)?,
            }
            wire = frame;
            data = &wire;
        }
        Ok(Some(wire))
    }

    fn open(
        &self,
        mut from: SocketAddr,
        wire: &mut [u8],
        mut body: std::ops::Range<usize>,
    ) -> Option<(std::ops::Range<usize>, SocketAddr)> {
        for layer in &self.layers {
            let (range, peer) = layer.open(from, wire.get_mut(body.clone())?)?;
            body = body.start + range.start..body.start + range.end;
            from = peer;
        }
        Some((body, from))
    }
}

struct Chained {
    exit: SsExit,
    carrier: Arc<dyn PacketTransport>,
    index: usize,
    native_udp: bool,
    scratch: tokio::sync::Mutex<Vec<u8>>,
}

impl fmt::Debug for Chained {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainedSsUdp")
            .field("target", &self.exit.terminal().target)
            .finish()
    }
}

impl Chained {
    fn entry(&self) -> Option<&dyn MultiTargetTransport> {
        self.carrier.multi_target()
    }

    async fn read(&self, mut slots: PacketSlots<'_>) -> io::Result<ReceivedBatch> {
        // Only the stock connected sockets keep all receive state across Pending
        // in the socket or GRO queue. Stream decoders need one pinned operation.
        if self.native_udp {
            std::future::poll_fn(|cx| {
                let slots = match &mut slots {
                    PacketSlots::One(out) => PacketSlots::One(out),
                    PacketSlots::Batch(batch) => PacketSlots::Batch(batch),
                };
                std::pin::pin!(self.carrier.receive(slots)).poll(cx)
            })
            .await
        } else {
            Box::pin(self.carrier.receive(slots)).await
        }
        .map_err(|e| HopIoFailure::io(self.index, e, true))
    }
}

impl PacketTransport for Chained {
    fn multi_target(&self) -> Option<&dyn MultiTargetTransport> {
        Some(self)
    }
    fn relay_addr(&self) -> SocketAddr {
        self.exit.terminal().target
    }
    fn allows_full_cone_replies(&self) -> bool {
        true
    }
    fn frame_stream_torn(&self) -> bool {
        self.carrier.frame_stream_torn()
    }
    fn max_payload_size(&self) -> u16 {
        let overhead = self.exit.layers.iter().map(Layer::overhead).sum();
        (self.carrier.max_payload_size() as usize).saturating_sub(overhead) as u16
    }
    fn size_rejection_is_packet_local(&self) -> bool {
        true
    }
    fn send_timeout_is_congestion(&self) -> bool {
        self.carrier.send_timeout_is_congestion()
    }
    fn receive_backlog(&self) -> bool {
        self.carrier.receive_backlog()
    }

    fn start_send<'a>(&'a self, send: PacketSend<'a>) -> SendUdpFuture<'a> {
        if let Some(reason) = send.refusal(true) {
            return SendUdpFuture::Rejected(reason);
        }
        let wire = match self
            .exit
            .seal(send, self.carrier.max_payload_size() as usize)
        {
            Ok(Some(wire)) => wire,
            Ok(None) => return SendUdpFuture::Rejected(PacketRejection::InvalidSize),
            Err(error) => return SendUdpFuture::stateful(std::future::ready(Err(error))),
        };
        SendUdpFuture::stateful(async move {
            let (target, domain) = self.exit.server();
            let send = PacketSend {
                destination: self.entry().map(|_| (target, domain)),
                data: &wire,
                ..send
            };
            // Only SS and SOCKS5 use the same atomic path for checked and confirmed
            // sends. Other carriers can require writer custody or QUIC fragmentation.
            if self.native_udp
                && let Some(io) = self.entry().and_then(|e| e.atomic_datagrams())
            {
                std::future::poll_fn(|cx| send.poll_atomic(cx, io, target, domain)).await
            } else {
                // A pending frame owns its writer command until completion or cancellation.
                Box::pin(self.carrier.start_send(send)).await
            }
            .map_err(|e| HopIoFailure::io(self.index, e, true))
        })
    }

    fn quic_path(&self) -> Option<crate::quic::QuicPathRef<'_>> {
        self.carrier.quic_path()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn receive_batch_width(
        &self,
        funded: usize,
        credit: &Arc<honk_io::udp::BufferCharge>,
    ) -> usize {
        self.carrier.receive_batch_width(funded, credit)
    }
    fn release_receive_batch(&self) -> bool {
        self.carrier.release_receive_batch()
    }
    fn continue_receive_burst(&self) -> bool {
        self.carrier.continue_receive_burst()
    }
    fn receive<'a>(&'a self, slots: PacketSlots<'a>) -> RecvUdpFuture<'a> {
        RecvUdpFuture::new(async move {
            let out = match slots {
                PacketSlots::Batch(batch) => {
                    let (n, _) = self.read(PacketSlots::Batch(batch)).await?;
                    for slot in &mut batch[..n] {
                        slot.packet = std::mem::replace(&mut slot.packet, Ok(None))
                            .map(|packet| {
                                packet.and_then(|(range, from)| {
                                    self.exit.open(from, &mut slot.wire, range)
                                })
                            })
                            .map_err(|e| HopIoFailure::io(self.index, e, true));
                    }
                    return Ok((n, None));
                }
                PacketSlots::One(out) => out,
            };
            let mut scratch = if out.len() < UDP_PACKET_BUFFER_SIZE {
                Some(self.scratch.lock().await)
            } else {
                None
            };
            let (wire, mut short) = match &mut scratch {
                Some(buf) => {
                    buf.resize(UDP_PACKET_BUFFER_SIZE, 0);
                    (buf.as_mut_slice(), Some(out))
                }
                None => (out, None),
            };
            loop {
                tokio::task::consume_budget().await;
                let (_, packet) = self.read(PacketSlots::One(wire)).await?;
                let (n, from) = packet.expect("scalar receive reports its peer");
                if let Some((range, peer)) = self.exit.open(from, wire, 0..n) {
                    let n = range.len();
                    match &mut short {
                        Some(out) if n > out.len() => continue,
                        Some(out) => out[..n].copy_from_slice(&wire[range]),
                        None => wire.copy_within(range, 0),
                    }
                    return Ok((1, Some((n, peer))));
                }
            }
        })
    }
}

impl MultiTargetTransport for Chained {
    fn enable_dialed_domain_reply_ports(&self) {
        self.exit.terminal().ports.enable();
    }
    fn is_interruption(&self, error: &io::Error) -> bool {
        self.entry().map_or_else(
            || crate::proxy::is_frame_interrupted(error),
            |io| io.is_interruption(error),
        )
    }
    fn reuse_attachment(&self) -> Option<Option<SocketAddr>> {
        if self.index > 0 {
            return Some(None);
        }
        self.entry().map_or(Some(None), |io| io.reuse_attachment())
    }
    fn budget_exhausted(&self) -> bool {
        self.entry().is_some_and(|io| io.budget_exhausted())
    }
    fn send_usable(&self) -> SourceSendReadiness<'_> {
        self.entry().map_or_else(
            || futures_util::future::Either::Left(std::future::ready(!self.frame_stream_torn())),
            |io| io.send_usable(),
        )
    }
}
