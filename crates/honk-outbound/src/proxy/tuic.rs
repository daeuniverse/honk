//! TUIC v5 proxy handler (QUIC)

use crate::proxy::{
    AtomicDatagrams, BatchSendError, PacketSend, PacketSlots, RecvUdpFuture, SendUdpFuture,
};
use std::borrow::Cow;
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Context as _, anyhow};
use async_trait::async_trait;
use bytes::{Buf, Bytes};
use futures_util::{StreamExt, stream::FuturesUnordered};
use honk_config::node::Node;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt as _},
    sync::mpsc,
    time::Instant,
};
use tracing::debug;

use crate::quic::defrag::{
    DATAGRAM_BATCH_SIZE, Defragmenter, DispatchOutcome, ReceiveMutex, SessionDispatch,
    UDP_SESSION_QUEUE_CAP, compact_payload,
};
use crate::quic::{DatagramFrames, QuicClient, QuicConnState, now_secs};
use crate::transport_quality::TransportQuality;

use super::addr::{self, SocksAddr};
use super::{
    PacketOutbound, PacketTransport, ProbeableOutbound, ProxyStream, TcpOutbound, WarmableOutbound,
};

const TUIC_VERSION: u8 = 0x05;

const CMD_CONNECT: u8 = 0x01;
const CMD_PACKET: u8 = 0x02;
const CMD_DISSOCIATE: u8 = 0x03;
const CMD_HEARTBEAT: u8 = 0x04;

const ATYP_NONE: u8 = 0xff;
const UNI_PAYLOAD_INIT_CAP: usize = 4096;
const MAX_INFLIGHT_UNI_STREAMS: usize = 128;
const UNI_STREAM_READ_TIMEOUT: Duration = Duration::from_secs(5);
const UNI_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// sing-quic default heartbeat interval (`client.go:55-57`).
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
/// Close the shared QUIC connection after this long without any open stream.
const CONN_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Grace period after sending AUTHENTICATE for the server to reject bad
/// credentials by closing the connection. Zero: a bad password fails the
/// first stream open an RTT later with the same clarity — every cold dial
/// otherwise pays a fixed 150ms (measured: 160ms cold TUIC connect vs
/// dae's 85ms).
const AUTH_GRACE: Duration = Duration::ZERO;

/// TUIC address: the shared SOCKS5-style address encoded under sing's
/// socksaddr ATYP numbering ([`addr::ATYP_SING`]), plus TUIC's own
/// ATYP_NONE (0xff) marker used on continuation fragments.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TuicAddr {
    None,
    Addr(SocksAddr),
}

impl TuicAddr {
    fn new(target: SocketAddr, target_domain: Option<&str>) -> io::Result<Self> {
        Ok(TuicAddr::Addr(SocksAddr::new(target, target_domain)?))
    }

    fn encoded_len(&self) -> usize {
        match self {
            TuicAddr::None => 1,
            TuicAddr::Addr(a) => a.encoded_len(),
        }
    }

    fn packet_header(&self) -> usize {
        10 + self.encoded_len()
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            TuicAddr::None => out.push(ATYP_NONE),
            TuicAddr::Addr(a) => a.encode_with(out, addr::ATYP_SING),
        }
    }

    /// Decode from a byte slice, advancing the cursor past the address.
    fn decode(cursor: &mut &[u8]) -> io::Result<TuicAddr> {
        if cursor.first() == Some(&ATYP_NONE) {
            *cursor = &cursor[1..];
            return Ok(TuicAddr::None);
        }
        SocksAddr::decode_with(cursor, addr::ATYP_SING).map(TuicAddr::Addr)
    }

    /// Read an address from a QUIC stream (used for inbound UDP-over-stream
    /// packets).
    async fn read_from_stream(recv: &mut (impl AsyncReadExt + Unpin)) -> io::Result<TuicAddr> {
        let mut atyp = [0u8; 1];
        recv.read_exact(&mut atyp).await?;
        if atyp[0] == ATYP_NONE {
            return Ok(TuicAddr::None);
        }
        SocksAddr::read_body(atyp[0], recv, addr::ATYP_SING)
            .await
            .map(TuicAddr::Addr)
    }
}

type UdpInbound = crate::quic::defrag::Inbound<u16, TuicAddr>;

/// Decode a PACKET frame body (everything after `[version, command]`).
fn decode_udp_message(data: Bytes) -> io::Result<UdpInbound> {
    if data.len() < 8 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "short UDP message",
        ));
    }
    let session_id = u16::from_be_bytes(data[0..2].try_into().expect("len checked"));
    let packet_id = u16::from_be_bytes(data[2..4].try_into().expect("len checked"));
    let frag_total = data[4];
    let frag_id = data[5];
    let size = u16::from_be_bytes(data[6..8].try_into().expect("len checked")) as usize;
    let mut cursor = &data[8..];
    let addr = TuicAddr::decode(&mut cursor)?;
    if cursor.len() != size {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "UDP message length mismatch",
        ));
    }
    let payload_start = data.len() - size;
    Ok(UdpInbound {
        session_id,
        packet_id,
        frag_total,
        frag_id,
        addr,
        data: compact_payload(data, payload_start),
    })
}

/// Read a full PACKET frame (after `[version, command]`) from a uni stream.
async fn read_udp_message_stream(recv: &mut (impl AsyncReadExt + Unpin)) -> io::Result<UdpInbound> {
    let mut fixed = [0u8; 8];
    recv.read_exact(&mut fixed).await?;
    let session_id = u16::from_be_bytes(fixed[0..2].try_into().expect("array length"));
    let packet_id = u16::from_be_bytes(fixed[2..4].try_into().expect("array length"));
    let frag_total = fixed[4];
    let frag_id = fixed[5];
    let size = u16::from_be_bytes(fixed[6..8].try_into().expect("array length")) as usize;
    let addr = TuicAddr::read_from_stream(recv).await?;
    let data = if size == 0 {
        Bytes::new()
    } else {
        let mut data = Vec::with_capacity(size.min(UNI_PAYLOAD_INIT_CAP));
        recv.take(size as u64).read_to_end(&mut data).await?;
        if data.len() != size {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        data.into()
    };
    Ok(UdpInbound {
        session_id,
        packet_id,
        frag_total,
        frag_id,
        addr,
        data,
    })
}

async fn read_uni_packet(mut recv: impl AsyncReadExt + Unpin) -> Option<UdpInbound> {
    let mut head = [0; 2];
    recv.read_exact(&mut head).await.ok()?;
    if head != [TUIC_VERSION, CMD_PACKET] {
        return None;
    }
    read_udp_message_stream(&mut recv).await.ok()
}

/// Encode one PACKET frame (including the `[version, command]` head).
fn encode_udp_packet(
    session_id: u16,
    packet_id: u16,
    frag_total: u8,
    frag_id: u8,
    addr: &TuicAddr,
    data: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(addr.packet_header() + data.len());
    out.push(TUIC_VERSION);
    out.push(CMD_PACKET);
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(frag_total);
    out.push(frag_id);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    addr.encode(&mut out);
    out.extend_from_slice(data);
    out
}

/// Build the datagram sequence for one UDP payload, fragmenting like sing's
/// `fragUDPMessage` when it exceeds the datagram MTU: the first fragment
/// carries the address, continuation fragments use ATYP 0xff.
fn fragment_udp_packets(
    session_id: u16,
    packet_id: u16,
    addr: &TuicAddr,
    data: &[u8],
    max_datagram: usize,
) -> anyhow::Result<DatagramFrames> {
    let first_header = addr.packet_header();
    if first_header + data.len() <= max_datagram {
        let frame = encode_udp_packet(session_id, packet_id, 1, 0, addr, data);
        return Ok(DatagramFrames::One(frame.into()));
    }
    let cont_header = TuicAddr::None.packet_header();
    let first_cap = max_datagram.saturating_sub(first_header);
    let cont_cap = max_datagram.saturating_sub(cont_header);
    if first_cap == 0 || cont_cap == 0 {
        anyhow::bail!("datagram MTU {max_datagram} too small for the packet header");
    }
    let frag_total = 1 + (data.len() - first_cap).div_ceil(cont_cap);
    if frag_total > u8::MAX as usize {
        anyhow::bail!("UDP payload {} bytes needs too many fragments", data.len());
    }
    let mut out = Vec::with_capacity(frag_total);
    let mut offset = 0;
    for frag_id in 0..frag_total {
        let cap = if frag_id == 0 { first_cap } else { cont_cap };
        let end = (offset + cap).min(data.len());
        let frag_addr = if frag_id == 0 { addr } else { &TuicAddr::None };
        let frame = encode_udp_packet(
            session_id,
            packet_id,
            frag_total as u8,
            frag_id as u8,
            frag_addr,
            &data[offset..end],
        );
        out.push(frame.into());
        offset = end;
    }
    Ok(DatagramFrames::Many(out))
}

type SessionMap = Arc<parking_lot::Mutex<HashMap<u16, mpsc::Sender<UdpInbound>>>>;

/// Per-QUIC-connection protocol state (demux maps, counters, task set).
struct TuicConnState {
    conn: crate::quic::QuicConnection,
    /// UDP-over-stream fallback: the peer did not negotiate QUIC datagrams.
    udp_over_stream: bool,
    sessions: SessionMap,
    next_session: AtomicU32,
    /// Number of open TCP streams + UDP bridges on this connection.
    open: Arc<AtomicUsize>,
    /// Last activity (unix seconds) for the idle-connection reaper.
    last_activity: Arc<AtomicU64>,
    path_health: Arc<crate::quic::QuicPathHealth>,
    task_scope: crate::runtime::TaskScope,
}

impl QuicConnState for TuicConnState {
    fn touch(&self) {
        self.last_activity.store(now_secs(), Ordering::Relaxed);
    }

    fn open_counter(&self) -> &Arc<AtomicUsize> {
        &self.open
    }
    fn enable_telemetry(&self) {
        self.path_health.enable_telemetry();
    }
    fn path_health(&self) -> &Arc<crate::quic::QuicPathHealth> {
        &self.path_health
    }
}

impl TuicConnState {
    fn new(conn: crate::quic::QuicConnection) -> Self {
        let sessions: SessionMap = Arc::new(parking_lot::Mutex::new(HashMap::new()));
        let path_health = crate::quic::QuicPathHealth::new(&conn);
        let state = Self {
            udp_over_stream: conn.max_datagram_size().is_none(),
            conn: conn.clone(),
            sessions: Arc::clone(&sessions),
            next_session: AtomicU32::new(0),
            open: Arc::new(AtomicUsize::new(0)),
            last_activity: Arc::new(AtomicU64::new(now_secs())),
            path_health: Arc::clone(&path_health),
            task_scope: crate::runtime::TaskScope::capture(),
        };
        let _ = crate::runtime::spawn_owned(Self::datagram_loop(
            conn.clone(),
            Arc::clone(&sessions),
            Arc::clone(&path_health),
        ));
        let _ = crate::runtime::spawn_owned(Self::uni_stream_loop(
            conn.clone(),
            Arc::clone(&sessions),
            Arc::clone(&path_health),
        ));
        crate::quic::spawn_quic_path_watchdog(conn.clone(), Arc::clone(&path_health));
        let open = Arc::downgrade(&state.open);
        let last_activity = Arc::downgrade(&state.last_activity);
        crate::quic::spawn_conn_reaper(
            conn,
            open,
            last_activity,
            HEARTBEAT_INTERVAL,
            CONN_IDLE_TIMEOUT,
            if state.udp_over_stream {
                None
            } else {
                Some(Box::new(|conn: &crate::quic::QuicConnection| {
                    conn.try_heartbeat(bytes::Bytes::from_static(&[TUIC_VERSION, CMD_HEARTBEAT]))
                }))
            },
        );
        state
    }

    fn alloc_session(&self) -> Option<u16> {
        self.next_session
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                (next <= u16::MAX as u32).then_some(next + 1)
            })
            .ok()
            .map(|session| session as u16)
    }

    /// Inbound QUIC datagrams: PACKET frames are demultiplexed by session id
    /// (sing `loopMessages`, `client_packet.go:12-50`).
    async fn datagram_loop(
        conn: crate::quic::QuicConnection,
        sessions: SessionMap,
        path_health: Arc<crate::quic::QuicPathHealth>,
    ) {
        let mut batch = Vec::with_capacity(DATAGRAM_BATCH_SIZE);
        let mut dispatch = SessionDispatch::default();
        while conn
            .read_datagrams(&mut batch, DATAGRAM_BATCH_SIZE)
            .await
            .is_ok()
        {
            for mut data in batch.drain(..) {
                if data.len() < 2 || data[0] != TUIC_VERSION {
                    continue;
                }
                match data[1] {
                    CMD_PACKET => {
                        data.advance(2);
                        if let Ok(msg) = decode_udp_message(data)
                            && dispatch.dispatch(&sessions, msg.session_id, msg)
                                == DispatchOutcome::DroppedFull
                        {
                            path_health.record_session_rx_drop();
                        }
                    }
                    CMD_HEARTBEAT => {}
                    other => debug!("TUIC: ignoring unknown datagram command {other:#x}"),
                }
            }
        }
        // Connection died: drop all session senders so bridges terminate.
        dispatch.clear();
        sessions.lock().clear();
    }

    /// Inbound uni streams carry one PACKET frame each in UDP-over-stream
    /// mode (sing `loopUniStreams`, `client_packet.go:52-93`).
    async fn uni_stream_loop(
        conn: crate::quic::QuicConnection,
        sessions: SessionMap,
        path_health: Arc<crate::quic::QuicPathHealth>,
    ) {
        Self::uni_stream_loop_with_timeout(conn, sessions, path_health, UNI_STREAM_READ_TIMEOUT)
            .await;
    }

    async fn uni_stream_loop_with_timeout(
        conn: crate::quic::QuicConnection,
        sessions: SessionMap,
        path_health: Arc<crate::quic::QuicPathHealth>,
        read_timeout: Duration,
    ) {
        let mut dispatch = SessionDispatch::default();
        let mut in_flight = FuturesUnordered::new();
        let mut next_full_log = Instant::now();
        let mut next_timeout_log = next_full_log;
        let mut timeouts = 0u64;
        loop {
            tokio::select! {
                biased;
                _ = conn.closed() => break,
                Some(outcome) = in_flight.next(), if !in_flight.is_empty() => match outcome {
                    Ok(Some(msg)) => {
                        let msg: UdpInbound = msg;
                        if dispatch.dispatch(&sessions, msg.session_id, msg) == DispatchOutcome::DroppedFull {
                            path_health.record_session_rx_drop();
                        }
                    }
                    Ok(None) => (),
                    Err(_) => {
                        timeouts += 1;
                        let now = Instant::now();
                        if now >= next_timeout_log {
                            let expired = std::mem::take(&mut timeouts);
                            debug!(expired, "TUIC inbound uni stream read timed out");
                            next_timeout_log = now + UNI_LOG_INTERVAL;
                        }
                    }
                },
                accept = conn.accept_uni(), if in_flight.len() < MAX_INFLIGHT_UNI_STREAMS => {
                    let Ok(recv) = accept else { break };
                    in_flight.push(tokio::time::timeout(read_timeout, read_uni_packet(recv)));
                    if in_flight.len() == MAX_INFLIGHT_UNI_STREAMS && Instant::now() >= next_full_log {
                        tracing::warn!(limit = MAX_INFLIGHT_UNI_STREAMS, "TUIC inbound uni stream limit reached");
                        next_full_log = Instant::now() + UNI_LOG_INTERVAL;
                    }
                }
            }
        }
        drop(in_flight);
        dispatch.clear();
    }
}

struct TuicClient {
    quic: QuicClient<TuicConnState>,
    uuid: [u8; 16],
    password: String,
}

#[async_trait]
impl crate::runtime::QuicRuntimeClient for TuicClient {
    fn into_erased(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
        self
    }

    async fn enable_metrics(&self, quality: Arc<TransportQuality>) {
        self.quic.enable_metrics(quality).await;
    }

    async fn force_close(&self) {
        self.quic.force_close().await;
    }

    async fn release_warm(&self) {
        self.quic.release_cached().await;
    }
}

impl TuicClient {
    async fn connection(
        &self,
        connect_timeout: Duration,
    ) -> anyhow::Result<(
        crate::quic::QuicConnection,
        Arc<crate::quic::TrackedState<TuicConnState>>,
    )> {
        let uuid = self.uuid;
        let password = &self.password;
        self.quic
            .connection_with_metrics(connect_timeout, move |conn| async move {
                crate::quic::exporter_auth(&conn, &uuid, password, TUIC_VERSION, true, AUTH_GRACE)
                    .await?;
                Ok(TuicConnState::new(conn))
            })
            .await
    }
}

/// TUIC proxy handler. Stateless: the per-server client (and its shared
/// QUIC connection) lives in the node's generation runtime.
#[derive(Debug, Default, Clone)]
pub struct TuicHandler;

impl TuicHandler {
    pub fn new() -> Self {
        Self
    }

    async fn build_client(
        &self,
        node: &Node,
        slot: Option<&crate::runtime::QuicRuntime>,
    ) -> anyhow::Result<Arc<TuicClient>> {
        let tuic = node.tuic().unwrap();
        let uuid_str = tuic
            .uuid
            .as_deref()
            .ok_or_else(|| anyhow!("TUIC node '{}': missing tuic_uuid", node.name))?;
        let uuid = uuid::Uuid::parse_str(uuid_str)
            .with_context(|| format!("TUIC node '{}': invalid uuid", node.name))?;
        let password = tuic.password.as_deref().unwrap_or("").to_string();
        // ALPN override from the share link (`alpn=h3`, comma-separated);
        // servers configured without `tuic` in their ALPN list reject the
        // handshake at the TLS layer otherwise.
        let mut alpn: Vec<&[u8]> = tuic
            .alpn
            .as_deref()
            .into_iter()
            .flat_map(|value| value.split(','))
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::as_bytes)
            .collect();
        if alpn.is_empty() {
            alpn.push(b"tuic");
        }
        let options = crate::quic::QuicClientOptions {
            congestion: crate::quic::QuicCongestion::named(tuic.congestion.as_deref()),
            // Keep both protocol and QUIC PING liveness in fallback mode.
            keep_alive: Some(HEARTBEAT_INTERVAL),
            stream_window: tuic.init_stream_recv_window.unwrap_or(8 << 20),
            conn_window: tuic.init_conn_recv_window.unwrap_or(8 << 20),
            max_udp_payload_size: tuic.quic.mtu,
            disable_pmtud: tuic.quic.disable_mtu_discovery,
            ..Default::default()
        };
        let config = crate::quic::client_config(node, &alpn, options).await?;
        Ok(Arc::new(TuicClient {
            quic: QuicClient::for_runtime(node.host(), node.port, config, slot),
            uuid: *uuid.as_bytes(),
            password,
        }))
    }

    async fn client_for_runtime(
        &self,
        runtime: &crate::runtime::NodeRuntime,
    ) -> anyhow::Result<Arc<TuicClient>> {
        let slot = runtime.quic()?;
        runtime
            .quic_client(|| self.build_client(runtime.node.as_ref(), Some(slot)))
            .await
    }

    async fn dial_via_client(
        &self,
        client: Arc<TuicClient>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let addr = TuicAddr::new(target, target_domain)?;
        let stream = crate::quic::dial_quic_stream(
            &client.quic,
            |timeout| {
                let client = Arc::clone(&client);
                async move { client.connection(timeout).await }
            },
            connect_timeout,
            move |conn| {
                let addr = addr.clone();
                async move {
                    let (mut send, recv) = conn.open_bi().await.context("TUIC: open stream")?;
                    let mut header = Vec::with_capacity(2 + addr.encoded_len());
                    header.push(TUIC_VERSION);
                    header.push(CMD_CONNECT);
                    addr.encode(&mut header);
                    super::transport::write_request(&mut send, &header)
                        .await
                        .context("TUIC: send CONNECT")?;
                    Ok((send, recv))
                }
            },
            |_| true,
            "TUIC",
        )
        .await?;
        Ok(ProxyStream::new(Box::new(stream), target, target_domain))
    }

    async fn udp_transport_via_client(
        &self,
        client: Arc<TuicClient>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        observe_request: bool,
    ) -> anyhow::Result<Arc<TuicUdpTransport>> {
        let target_addr = TuicAddr::new(target, target_domain)?;
        loop {
            let (conn, state) = client.connection(connect_timeout).await?;
            let observation = crate::session::ObservedSessionOpen::start();
            let Some(session_id) = state.alloc_session() else {
                observation.finish(crate::runtime::flow_observation::SessionEvent::OpenCapacity);
                client.quic.invalidate(&conn).await;
                continue;
            };
            state.touch();
            let (tx, rx) = mpsc::channel::<UdpInbound>(UDP_SESSION_QUEUE_CAP);
            state.sessions.lock().insert(session_id, tx);
            state.open.fetch_add(1, Ordering::Relaxed);
            observation.finish(crate::runtime::flow_observation::SessionEvent::OpenSucceeded);
            return Ok(Arc::new(TuicUdpTransport {
                state,
                session_id,
                packet_id: AtomicU16::new(0),
                rx: ReceiveMutex::new((rx, Defragmenter::new(u16::MAX as usize))),
                backlog: AtomicBool::new(false),
                target_addr,
                reply_ports: Default::default(),
                target,
                request_observer: observe_request
                    .then(crate::runtime::flow_observation::target_observer)
                    .flatten(),
            }));
        }
    }

    async fn send_udp_stream(
        conn: &crate::quic::QuicConnection,
        pkt: &[u8],
        admitted: Option<&AtomicBool>,
        mut current: crate::proxy::PacketAuthority<'_>,
    ) -> anyhow::Result<()> {
        let mut stream = conn.open_uni().await?;
        let mut remaining = pkt;
        while !remaining.is_empty() {
            let written =
                crate::proxy::while_current(current.take(), stream.write(remaining)).await?;
            if written == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero).into());
            }
            if let Some(admitted) = admitted {
                admitted.store(true, Ordering::Release);
            }
            remaining = &remaining[written..];
        }
        stream.finish()?;
        Ok(())
    }

    async fn send_dissociate(conn: &crate::quic::QuicConnection, session_id: u16) {
        if let Ok(mut stream) = conn.open_uni().await {
            let mut buf = Vec::with_capacity(4);
            buf.push(TUIC_VERSION);
            buf.push(CMD_DISSOCIATE);
            buf.extend_from_slice(&session_id.to_be_bytes());
            let _ = stream.write_all(&buf).await;
            let _ = stream.finish();
        }
    }
}

#[async_trait]
impl WarmableOutbound for TuicHandler {
    async fn warm(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        connect_timeout: Duration,
        _requirement: super::WarmRequirement,
    ) -> anyhow::Result<()> {
        let warm = async {
            let client = self.client_for_runtime(&runtime).await?;
            client.connection(connect_timeout).await?;
            Ok(())
        };
        let warm = crate::runtime::flow_observation::without(warm);
        warm.await
    }
}

super::packet::quic_udp_outbound!(TuicHandler, TuicUdpTransport);

#[async_trait]
impl TcpOutbound for TuicHandler {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let client = self.build_client(node, None).await?;
        self.dial_via_client(client, target, target_domain, connect_timeout)
            .await
    }

    async fn dial_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let client = self.client_for_runtime(&runtime).await?;
        self.dial_via_client(client, target, target_domain, connect_timeout)
            .await
    }

    async fn dial_with_tcp(
        &self,
        _node: &Node,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _tcp: tokio::net::TcpStream,
        _connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        anyhow::bail!("TUIC runs over QUIC; a bare TCP connection cannot be reused")
    }
}

#[async_trait]
impl ProbeableOutbound for TuicHandler {
    async fn test_connectivity(&self, node: &Node) -> bool {
        match self.build_client(node, None).await {
            Ok(client) => match client.connection(Duration::from_secs(5)).await {
                Ok((conn, _)) => crate::quic::survives_auth_close_window(&conn).await,
                Err(_) => false,
            },
            Err(e) => {
                debug!("TUIC connectivity test failed for {}: {}", node.name, e);
                false
            }
        }
    }
}

/// Framed UDP transport over a TUIC session: PACKET frames go straight onto
/// the shared QUIC connection (datagrams, or uni streams when datagrams were
/// not negotiated) and inbound frames arrive through the connection's
/// session demux queue.
pub struct TuicUdpTransport {
    state: Arc<crate::quic::TrackedState<TuicConnState>>,
    session_id: u16,
    packet_id: AtomicU16,
    rx: ReceiveMutex<(mpsc::Receiver<UdpInbound>, Defragmenter)>,
    backlog: AtomicBool,
    target_addr: TuicAddr,
    reply_ports: super::addr::ReplyPorts,
    target: SocketAddr,
    request_observer: Option<crate::runtime::flow_observation::FlowObserver>,
}

impl std::fmt::Debug for TuicUdpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TuicUdpTransport")
            .field("session_id", &self.session_id)
            .field("target", &self.target)
            .finish()
    }
}

impl Drop for TuicUdpTransport {
    fn drop(&mut self) {
        self.state
            .conn
            .forget_datagram_writer(u32::from(self.session_id));
        self.state.sessions.lock().remove(&self.session_id);
        self.state.open.fetch_sub(1, Ordering::Relaxed);
        let conn = self.state.conn.clone();
        let session_id = self.session_id;
        let _ = self.state.task_scope.spawn(async move {
            TuicHandler::send_dissociate(&conn, session_id).await;
        });
    }
}

impl crate::proxy::MultiTargetTransport for TuicUdpTransport {
    fn enable_dialed_domain_reply_ports(&self) {
        self.reply_ports.enable();
    }

    fn atomic_datagrams(&self) -> Option<&dyn AtomicDatagrams> {
        (!self.state.udp_over_stream).then_some(self)
    }

    fn carrier_addr(&self) -> Option<std::net::SocketAddr> {
        Some(self.server_addr())
    }
    fn is_interruption(&self, _: &std::io::Error) -> bool {
        false
    }
}

impl AtomicDatagrams for TuicUdpTransport {
    fn poll_send_batch(
        &self,
        cx: &mut Context<'_>,
        target: SocketAddr,
        domain: Option<&str>,
        payloads: &[&[u8]],
    ) -> Poll<Result<usize, BatchSendError>> {
        let addr = self.address(target, domain)?;
        self.state.udp_path().poll_applications(
            cx,
            self.session_id.into(),
            payloads,
            addr.packet_header(),
            u16::MAX.into(),
            |data| encode_udp_packet(self.session_id, self.next_packet(), 1, 0, &addr, data).into(),
        )
    }
}

impl PacketTransport for TuicUdpTransport {
    fn multi_target(&self) -> Option<&dyn crate::proxy::MultiTargetTransport> {
        Some(self)
    }

    fn relay_addr(&self) -> SocketAddr {
        self.target
    }
    fn allows_full_cone_replies(&self) -> bool {
        true
    }
    fn quic_path(&self) -> Option<crate::quic::QuicPathRef<'_>> {
        Some(self.state.udp_path())
    }
    fn send_timeout_is_congestion(&self) -> bool {
        !self.state.udp_over_stream
    }

    fn start_send<'a>(&'a self, send: PacketSend<'a>) -> SendUdpFuture<'a> {
        let (target, domain) = send.target(self.target, self.target_domain());
        self.send_to(target, domain, send.data, send.admitted, send.current)
    }

    fn receive<'a>(&'a self, slots: PacketSlots<'a>) -> RecvUdpFuture<'a> {
        crate::quic::defrag::receive(
            &self.rx,
            &self.backlog,
            slots,
            move |addr, frag| match addr {
                TuicAddr::Addr(addr) => addr
                    .reply_peer(self.target_domain(), self.target, &self.reply_ports)
                    .map(Some),
                TuicAddr::None => (frag != 0).then_some(None),
            },
            "TUIC packet exceeds buffer",
            move || self.state.udp_path().demux_closed("TUIC connection closed"),
        )
    }

    fn receive_backlog(&self) -> bool {
        self.backlog.load(Ordering::Acquire)
    }
}

impl TuicUdpTransport {
    pub fn server_addr(&self) -> SocketAddr {
        self.state.conn.remote_address()
    }

    fn target_domain(&self) -> Option<&str> {
        match &self.target_addr {
            TuicAddr::Addr(SocksAddr::Domain(domain, _)) => Some(domain),
            _ => None,
        }
    }

    fn address(&self, target: SocketAddr, domain: Option<&str>) -> io::Result<Cow<'_, TuicAddr>> {
        if target == self.target && domain == self.target_domain() {
            Ok(Cow::Borrowed(&self.target_addr))
        } else {
            TuicAddr::new(target, domain).map(Cow::Owned)
        }
    }

    fn next_packet(&self) -> u16 {
        self.state.touch();
        self.packet_id
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1)
    }

    pub fn send_to<'a>(
        &'a self,
        target: SocketAddr,
        target_domain: Option<&str>,
        data: &[u8],
        admitted: Option<&'a AtomicBool>,
        current: crate::proxy::PacketAuthority<'a>,
    ) -> SendUdpFuture<'a> {
        let prepare = || -> io::Result<_> {
            if data.len() > u16::MAX as usize {
                return Err(super::PacketRejection::InvalidSize.into());
            }
            let addr = self.address(target, target_domain)?;
            let packet_id = self.next_packet();
            if self.state.udp_over_stream {
                return Ok(Err(encode_udp_packet(
                    self.session_id,
                    packet_id,
                    1,
                    0,
                    &addr,
                    data,
                )));
            }
            let max = self.state.conn.max_datagram_size().unwrap_or(1200);
            fragment_udp_packets(self.session_id, packet_id, &addr, data, max)
                .map(Ok)
                .map_err(|e| {
                    self.state
                        .path_health
                        .carrier_fault
                        .classify_anyhow_io_error(e)
                })
        };
        match prepare() {
            Ok(Ok(frames)) => frames.send(
                &self.state.conn,
                &self.state.path_health,
                admitted,
                self.request_observer.as_ref(),
                current,
            ),
            Ok(Err(frame)) => SendUdpFuture::stateful(async move {
                TuicHandler::send_udp_stream(&self.state.conn, &frame, admitted, current)
                    .await
                    .map_err(|e| {
                        self.state
                            .path_health
                            .carrier_fault
                            .classify_anyhow_io_error(e)
                    })?;
                if let Some(observer) = &self.request_observer {
                    observer.milestone_once(
                        crate::runtime::flow_observation::Milestone::TargetRequestSent,
                    );
                }
                Ok(())
            }),
            Err(e) => SendUdpFuture::stateful(std::future::ready(Err(e))),
        }
    }
}

#[cfg(test)]
mod tests;
