//! Shared QUIC client plumbing for QUIC-based proxy protocols.
//!
//! Used by the TUIC v5, Juicity, and Hysteria2 outbounds.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::transport_quality::TransportQuality;
use parking_lot::Mutex as SyncMutex;
use tokio::io::AsyncReadExt as _;
use tokio::sync::Mutex;

pub(crate) mod bridge;
mod client;
mod engine;
mod flow_control;
mod metrics;
mod path_health;
mod stream;

pub use engine::{
    config::{
        QuicClientConfig, QuicCongestion, TransportOptions as QuicClientOptions, Usage as QuicUsage,
    },
    error::{ConnectionError, H3Error, QuicHandshakeData, SendDatagramError, StreamError},
    h3::H3Client,
    handle::{QuicConnection, QuicRecvStream, QuicSendStream},
    io::UdpFilter,
    probe::quic_handshake_probe,
};
use engine::{core::QuicConnStats, io::DirectUdp, tls::PreparedTls};
use metrics::QuicClientConnectionMonitor;
pub use metrics::{
    QuicConnectionMonitor, QuicStatsSnapshot, monitor_quic_connection, quic_stats_snapshot,
    record_quic_path_stall, record_quic_send_timeout,
};
pub(crate) use path_health::spawn_quic_path_watchdog;
pub use quiche::h3::{Header as H3Header, NameValue as H3NameValue};
pub use stream::QuicBiStream;
pub(crate) use stream::{
    QuicConnState, StreamDropGuard, dial_quic_stream, exporter_auth, spawn_conn_reaper,
};

pub(crate) enum DatagramFrames {
    One(bytes::Bytes),
    Many(Vec<bytes::Bytes>),
}

impl DatagramFrames {
    pub(crate) fn as_mut_slice(&mut self) -> &mut [bytes::Bytes] {
        match self {
            Self::One(frame) => std::slice::from_mut(frame),
            Self::Many(frames) => frames,
        }
    }

    pub(crate) fn send<'a>(
        mut self,
        conn: &'a QuicConnection,
        health: &'a QuicPathHealth,
        admitted: Option<&'a AtomicBool>,
        observer: Option<&'a crate::runtime::flow_observation::FlowObserver>,
        mut current: crate::proxy::PacketAuthority<'a>,
    ) -> crate::proxy::SendUdpFuture<'a> {
        crate::proxy::SendUdpFuture::stateful(async move {
            let mut tail = self.as_mut_slice();
            while !tail.is_empty() {
                let n = crate::proxy::while_current(current.take(), async {
                    conn.send_datagram_batch(tail)
                        .await
                        .map_err(|e| health.carrier_fault.classify_io_error(io::Error::other(e)))
                })
                .await?;
                if let Some(mark) = admitted {
                    mark.store(true, std::sync::atomic::Ordering::Release);
                }
                tail = &mut tail[n..];
            }
            if let Some(observer) = observer {
                observer
                    .milestone_once(crate::runtime::flow_observation::Milestone::TargetRequestSent);
            }
            Ok(())
        })
    }
}

pub(super) fn canonical_direct_peer(mut addr: SocketAddr) -> SocketAddr {
    addr.set_ip(addr.ip().to_canonical());
    addr
}

fn clamp_quic_payload_size(mtu: u16) -> u16 {
    mtu.clamp(1200, 65527)
}

fn default_gso_enabled(max_udp_payload_size: u16) -> bool {
    max_udp_payload_size > 1252
}
const MAX_QUIC_GSO_SEGMENTS: usize = 16;

fn gso_transmit_segments(enabled: bool, kernel_max: usize) -> usize {
    if enabled {
        kernel_max.min(MAX_QUIC_GSO_SEGMENTS)
    } else {
        1
    }
}

/// HKDF-Expand-Label (RFC 8446 §7.1) with the empty context QUIC uses
/// (RFC 9001 §5.1); `label` excludes the `tls13 ` prefix. Labels over 249
/// bytes and outputs over 65535 bytes do not fit the encoding.
pub fn hkdf_expand_label<H: hkdf::HmacImpl>(
    prk: &hkdf::GenericHkdf<H>,
    label: &[u8],
    out: &mut [u8],
) -> Result<(), hkdf::InvalidLength> {
    const PREFIX: &[u8] = b"tls13 ";
    let length = u16::try_from(out.len()).map_err(|_| hkdf::InvalidLength)?;
    let label_len = u8::try_from(PREFIX.len() + label.len()).map_err(|_| hkdf::InvalidLength)?;
    prk.expand_multi_info(
        &[&length.to_be_bytes(), &[label_len], PREFIX, label, &[0]],
        out,
    )
}

/// ACK tracking and connection statistics for the same physical path.
#[derive(Clone, Copy)]
pub struct QuicPathRef<'a>(pub(crate) &'a QuicPathHealth, pub(crate) &'a QuicConnection);

const QUIC_SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
/// Connection-wide QUIC delivery progress. Transport statistics are sampled at
/// most once per second, shared by packet sends, completions and the
/// watchdog's tick.
#[derive(Debug)]
pub(crate) struct QuicPathHealth {
    ack_state: AtomicU64,
    last_acked_packets: AtomicU64,
    sampled_acked_packets: AtomicU64,
    sampled_sent_ack_eliciting_packets: AtomicU64,
    waiting_sent_baseline: AtomicU64,
    waiting_acked_baseline: AtomicU64,
    unacked_since_ms: AtomicU64,
    last_sample_ms: AtomicU64,
    send_timeout_ms: AtomicU64,
    path_stall_timeout_ms: AtomicU64,
    path_stalled: AtomicBool,
    telemetry_enabled: AtomicBool,
    pub(crate) carrier_fault: crate::proxy::QuicCarrierFault,
}

#[derive(Debug, Default)]
struct AdaptiveFlowProfile {
    connection_receive_floor: u64,
    stream_receive_floor: u64,
    last_connection_receive_adjust_ms: Option<u64>,
    last_stream_receive_adjust_ms: Option<u64>,
}

#[derive(Debug, Default)]
pub(crate) struct AdaptiveFlowProfiles(SyncMutex<[AdaptiveFlowProfile; 2]>);

#[derive(Debug, Default)]
struct QuicMetricTotals {
    sent_packets: AtomicU64,
    ack_frames: AtomicU64,
    lost_packets: AtomicU64,
    sent_plpmtud_probes: AtomicU64,
    lost_plpmtud_probes: AtomicU64,
    black_holes: AtomicU64,
    congestion_events: AtomicU64,
    flow_received_bytes: AtomicU64,
    flow_sent_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    tx_datagrams: AtomicU64,
    rx_datagrams: AtomicU64,
    tx_ios: AtomicU64,
    rx_ios: AtomicU64,
    transport_tx_drops: AtomicU64,
    session_rx_drops: AtomicU64,
    send_timeouts: AtomicU64,
    path_stalls: AtomicU64,
}

#[derive(Debug)]
struct QuicMetricEntry {
    stats: QuicConnStats,
}

#[derive(Debug, Default)]
struct QuicMetrics {
    entries: SyncMutex<HashMap<u64, QuicMetricEntry>>,
    next_id: AtomicU64,
    totals: QuicMetricTotals,
}

#[derive(Debug, Default)]
struct QuicMetricTracker {
    id: Option<u64>,
    closed_received_bytes: Option<u64>,
    finished: bool,
}

/// TLS identity, resumption policy, congestion control and flow limits for one upstream.
pub async fn client_config(
    node: &honk_config::node::Node,
    alpn: &[&[u8]],
    options: QuicClientOptions,
) -> anyhow::Result<Arc<QuicClientConfig>> {
    Ok(Arc::new(QuicClientConfig::new(
        PreparedTls::for_node(node, alpn)?,
        options,
    )?))
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) async fn recv_read_exact(recv: &mut QuicRecvStream, buf: &mut [u8]) -> io::Result<()> {
    recv.read_exact(buf)
        .await
        .map(|_| ())
        .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e))
}

pub(crate) async fn survives_auth_close_window(conn: &QuicConnection) -> bool {
    let wait = (2 * conn.rtt()).max(Duration::from_millis(2));
    tokio::select! {
        _ = conn.closed() => false,
        _ = tokio::time::sleep(wait) => conn.close_reason().is_none(),
    }
}

/// UDP fragment reassembly shared by the TUIC and Hysteria2 session bridges
/// (sing `udpDefragger` parity).
pub(crate) mod defrag;
#[cfg(test)]
mod path_health_tests;

/// The reusable client and its live flows share this connection lifetime.
pub struct TrackedState<C> {
    protocol: C,
    monitor: Arc<QuicClientConnectionMonitor>,
    connections: Weak<Connections<C>>,
    _prefix_tasks: Option<Arc<crate::runtime::TaskOwner>>,
}

impl<C> TrackedState<C> {
    #[cfg(feature = "quic-test-support")]
    pub(crate) fn fixture(conn: QuicConnection, protocol: C) -> Arc<Self> {
        use metrics::spawn_quic_client_connection_monitor as monitor;
        let monitor = monitor(conn, Default::default(), false, || (), None);
        Arc::new(Self {
            protocol,
            monitor: Arc::new(monitor),
            connections: Weak::new(),
            _prefix_tasks: None,
        })
    }
    pub(crate) fn udp_path(&self) -> QuicPathRef<'_>
    where
        C: QuicConnState,
    {
        QuicPathRef(self.protocol.path_health(), &self.monitor.conn)
    }
}

impl QuicPathRef<'_> {
    pub(crate) fn demux_closed(self, message: &'static str) -> io::Error {
        self.0
            .carrier_fault
            .classify_demux_closed(self.1.close_reason(), message)
    }
}

impl<C> std::ops::Deref for TrackedState<C> {
    type Target = C;

    fn deref(&self) -> &C {
        &self.protocol
    }
}

impl<C: std::fmt::Debug> std::fmt::Debug for TrackedState<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.protocol.fmt(f)
    }
}

impl<C> Drop for TrackedState<C> {
    fn drop(&mut self) {
        if self.monitor.conn.close_reason().is_none() {
            self.monitor.conn.close(0, b"state dropped");
        }
        untrack(&self.connections, self.monitor.conn.stable_id());
    }
}

type TrackedConnection<C> = (Arc<QuicClientConnectionMonitor>, Weak<TrackedState<C>>);
type Connections<C> = SyncMutex<HashMap<usize, TrackedConnection<C>>>;

fn untrack<C>(connections: &Weak<Connections<C>>, id: usize) {
    if let Some(connections) = connections.upgrade() {
        let removed = connections.lock().remove(&id);
        drop(removed);
    }
}

struct State<C> {
    // Keep the last port bound until a replacement binds, even after peer close.
    socket: Option<Arc<DirectUdp>>,
    conn: Option<Arc<TrackedState<C>>>,
    network_epoch: crate::util::NetworkEpoch,
    quality: Option<Arc<TransportQuality>>,

    /// Set by [`QuicClient::force_close`]: future dials fail instead of
    /// re-dialing into a closed client.
    closed: bool,
}

/// Per-server QUIC connection holder.
///
/// Keeps at most one active QUIC connection to the server and re-dials on
/// demand (first use, connection loss, or explicit [`QuicClient::invalidate`]).
/// Rotation keeps the old flows' protocol state alive while new flows use the
/// replacement. Protocol setup runs once inside the single-flight section.
pub struct QuicClient<C> {
    server_host: String,
    server_port: u16,
    config: Arc<QuicClientConfig>,
    // Detachment belongs to the client, never to the cached route prefix:
    // a cold dial must also isolate QUIC hops nested under its packet carrier.
    prefix: Option<(Arc<crate::proxy::PacketPrefix>, AtomicBool)>,
    udp_filter_factory: Option<Arc<dyn Fn() -> Box<dyn UdpFilter> + Send + Sync>>,
    flow_control_profiles: Arc<AdaptiveFlowProfiles>,
    // Serialize cold setup without holding state across discovery or host callbacks.
    setup: tokio::sync::Semaphore,
    state: Mutex<State<C>>,
    connections: Arc<Connections<C>>,
    task_scope: crate::runtime::TaskScope,
}
#[cfg(any(test, feature = "quic-test-support"))]
pub mod testutil;

#[cfg(test)]
mod client_tests;

#[cfg(test)]
mod label_tests {
    use hkdf::Hkdf;
    use sha2::Sha256;

    #[test]
    fn hkdf_expand_label_rejects_labels_beyond_the_encoding() {
        let prk = Hkdf::<Sha256>::from_prk(&[7; 32]).unwrap();
        let mut out = [0; 16];
        assert!(super::hkdf_expand_label(&prk, &[b'a'; 249], &mut out).is_ok());
        assert!(super::hkdf_expand_label(&prk, &[b'a'; 250], &mut out).is_err());
    }
}
