use std::{
    net::SocketAddr,
    num::NonZeroUsize,
    sync::{Arc, LazyLock, Once},
    time::Duration,
};

use anyhow::{Result, ensure};
use quiche::CongestionControlAlgorithm as Cc;

use super::{
    buf::BytesBufFactory,
    core::QuicConnCore,
    tls::{PreparedTls, SessionPolicy, TlsOptions},
};
use crate::quic::{
    clamp_quic_payload_size, default_gso_enabled, flow_control::FLOW_CONTROL_MAX_WINDOW,
};

pub(super) const DGRAM_RECV_QUEUE_LEN: usize = 2048;
pub(super) const DGRAM_SEND_QUEUE_LEN: usize = 1024;
pub(crate) const DEFAULT_SEND_UDP_PAYLOAD_SIZE: u16 = 1252;
pub(super) const DEFAULT_RECV_UDP_PAYLOAD_SIZE: u16 = 65_527;
const SALAMANDER_SALT_OVERHEAD: u16 = 8;

#[derive(Clone, Copy, Default)]
pub enum QuicCongestion {
    #[default]
    Cubic,
    NewReno,
    Bbr,
    Brutal(u64),
}

impl QuicCongestion {
    pub fn named(name: Option<&str>) -> Self {
        match name.unwrap_or("cubic") {
            "cubic" => Self::Cubic,
            "reno" | "new_reno" => Self::NewReno,
            "bbr" => Self::Bbr,
            other => {
                tracing::warn!(other, "unknown QUIC congestion control; using cubic");
                Self::Cubic
            }
        }
    }

    fn apply(self, cfg: &mut quiche::Config) {
        let algorithm = match self {
            Self::Cubic => Cc::CUBIC,
            Self::NewReno => Cc::Reno,
            Self::Bbr => {
                static CHECK_BBR: Once = Once::new();
                CHECK_BBR.call_once(|| {
                    if std::env::var("HONK_QUIC_BBR")
                        .is_ok_and(|v| v.trim().eq_ignore_ascii_case("v1"))
                    {
                        tracing::warn!("BBR v1 is unavailable in quiche; using Bbr2Gcongestion");
                    }
                });
                cfg.set_custom_bbr_params(quiche::BbrParams {
                    loss_threshold: Some(0.05),
                    beta: Some(0.3),
                    inflight_hi_headroom: Some(0.15),
                    max_window_packets: Some(32_768),
                    ..Default::default()
                });
                Cc::Bbr2Gcongestion
            }
            Self::Brutal(rate) => {
                cfg.set_brutal_rate_bps(rate);
                Cc::Brutal
            }
        };
        cfg.set_cc_algorithm(algorithm);
    }
}

#[derive(Copy, Clone)]
pub enum Usage {
    Proxy { datagrams: bool },
    Doq,
    Doh3,
}

#[derive(Clone)]
pub struct TransportOptions {
    pub usage: Usage,
    pub congestion: QuicCongestion,
    pub keep_alive: Option<Duration>,
    pub conn_window: u64,
    pub stream_window: u64,
    pub max_udp_payload_size: Option<u16>,
    pub disable_pmtud: bool,
    pub obfuscated: bool,
    pub port_hopping: bool,
}

impl TransportOptions {
    pub fn with_congestion(name: Option<&str>) -> Self {
        Self {
            congestion: QuicCongestion::named(name),
            ..Self::default()
        }
    }
}

impl Default for TransportOptions {
    fn default() -> Self {
        Self {
            usage: Usage::Proxy { datagrams: true },
            congestion: QuicCongestion::Cubic,
            keep_alive: None,
            conn_window: 8 << 20,
            stream_window: 8 << 20,
            max_udp_payload_size: None,
            disable_pmtud: false,
            obfuscated: false,
            port_hopping: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PacketMtu {
    pub(super) send: u16,
    pub(super) recv: u16,
}

pub struct QuicClientConfig {
    pub(super) wire: parking_lot::RwLock<quiche::Config>,
    pub(super) wire_budget: Option<u16>,
    discover_pmtu: bool,
    pub(super) session: SessionPolicy,
    pub keep_alive: Option<Duration>,
    pub max_udp_payload_size: u16,
    pub(super) max_recv_udp_payload_size: u16,
    pub gso_enabled: bool,
    pub datagrams: bool,
}

struct WireRestoreGuard<'a> {
    wire: parking_lot::RwLockWriteGuard<'a, quiche::Config>,
    config: &'a QuicClientConfig,
}

impl Drop for WireRestoreGuard<'_> {
    fn drop(&mut self) {
        self.wire.discover_pmtu(self.config.discover_pmtu);
        self.wire
            .set_max_recv_udp_payload_size(self.config.max_recv_udp_payload_size.into());
        self.wire
            .set_max_send_udp_payload_size(self.config.max_udp_payload_size.into());
    }
}

impl std::fmt::Debug for QuicClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicClientConfig")
            .field("max_udp_payload_size", &self.max_udp_payload_size)
            .field("datagrams", &self.datagrams)
            .finish_non_exhaustive()
    }
}

impl QuicClientConfig {
    pub(crate) fn new(tls: PreparedTls, options: TransportOptions) -> Result<Self> {
        let mut wire =
            quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, tls.builder)?;
        wire.set_application_protos_wire_format(&tls.alpn_wire)?;
        options.congestion.apply(&mut wire);
        wire.set_pacing_granularity(Duration::from_millis(1));
        wire.set_max_idle_timeout(30_000);
        // This fork multiplies min(cwnd, remaining MAX_DATA); a factor above one can overrun peer credit.
        wire.set_send_capacity_factor(1.0);
        wire.set_max_outstanding_sent_packets(NonZeroUsize::new(65_536));
        wire.set_max_recv_buf_chunks(NonZeroUsize::new(1024));
        let stream = options.stream_window;
        let conn = options.conn_window;
        ensure!(
            stream < 1 << 62 && conn < 1 << 62,
            "QUIC receive window exceeds varint"
        );
        wire.set_initial_max_data(conn);
        wire.set_max_connection_window(conn.max(FLOW_CONTROL_MAX_WINDOW));
        wire.set_initial_max_stream_data_bidi_local(stream);
        wire.set_initial_max_stream_data_bidi_remote(stream);
        wire.set_initial_max_stream_data_uni(stream);
        wire.set_max_stream_window(stream.max(FLOW_CONTROL_MAX_WINDOW));
        wire.set_initial_max_streams_bidi(match options.usage {
            Usage::Proxy { .. } => 256,
            Usage::Doh3 | Usage::Doq => 0,
        });
        wire.set_initial_max_streams_uni(match options.usage {
            Usage::Proxy { .. } => 4096,
            Usage::Doh3 => 16,
            Usage::Doq => 0,
        });
        let datagrams = matches!(options.usage, Usage::Proxy { datagrams: true });
        wire.enable_dgram(datagrams, DGRAM_RECV_QUEUE_LEN, DGRAM_SEND_QUEUE_LEN);
        let max_cap = if options.obfuscated {
            DEFAULT_RECV_UDP_PAYLOAD_SIZE - SALAMANDER_SALT_OVERHEAD
        } else {
            DEFAULT_RECV_UDP_PAYLOAD_SIZE
        };
        let clamp_capped = |m| clamp_quic_payload_size(m).min(max_cap);
        let mtu = options.max_udp_payload_size.map(clamp_capped);
        let send_mtu = mtu.unwrap_or(DEFAULT_SEND_UDP_PAYLOAD_SIZE);
        let recv_mtu = mtu.unwrap_or(max_cap);
        wire.set_max_recv_udp_payload_size(recv_mtu.into());
        wire.set_max_send_udp_payload_size(send_mtu.into());
        wire.discover_pmtu(!options.disable_pmtud && !options.obfuscated);
        static GSO_OVERRIDE: LazyLock<Option<bool>> = LazyLock::new(|| {
            std::env::var("HONK_QUIC_GSO")
                .ok()
                .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
        });
        Ok(Self {
            wire: parking_lot::RwLock::new(wire),
            wire_budget: options.max_udp_payload_size,
            discover_pmtu: !options.disable_pmtud && !options.obfuscated,
            session: tls.session,
            keep_alive: options.keep_alive,
            max_udp_payload_size: send_mtu,
            max_recv_udp_payload_size: recv_mtu,
            gso_enabled: !options.obfuscated
                && !options.port_hopping
                && GSO_OVERRIDE.unwrap_or_else(|| default_gso_enabled(send_mtu)),
            datagrams,
        })
    }

    pub fn for_dns(host: &str, port: u16, sni: &str, doh3: bool) -> Result<Arc<Self>> {
        let alpn: &[u8] = if doh3 { b"h3" } else { b"doq" };
        let tls = PreparedTls::new(
            host,
            port,
            honk_config::node::unbracket_ipv6(sni),
            &[alpn],
            TlsOptions {
                chrome: crate::tls::chrome_mode(),
                ..Default::default()
            },
        )?;
        Ok(Arc::new(Self::new(
            tls,
            TransportOptions {
                usage: if doh3 { Usage::Doh3 } else { Usage::Doq },
                keep_alive: Some(Duration::from_secs(15)),
                ..Default::default()
            },
        )?))
    }

    fn with_packet_wire<T>(&self, mtu: PacketMtu, connect: impl FnOnce(&quiche::Config) -> T) -> T {
        // quiche snapshots transport parameters at connect; concurrent direct dials keep their defaults.
        let mut guard = WireRestoreGuard {
            wire: self.wire.write(),
            config: self,
        };
        guard.wire.discover_pmtu(false);
        guard.wire.set_max_recv_udp_payload_size(mtu.recv.into());
        guard.wire.set_max_send_udp_payload_size(mtu.send.into());
        connect(&guard.wire)
    }

    pub(in crate::quic) fn check_packet_ech(&self) -> Result<()> {
        self.session.check_packet_ech()
    }

    pub(in crate::quic) async fn discover_ech(&self) -> std::io::Result<crate::tls::EchDiscovery> {
        if let super::tls::EchIntent::Discover(query_name) = &self.session.ech {
            crate::tls::discover_ech(&self.session.name, query_name.as_deref()).await
        } else {
            Ok(Default::default())
        }
    }

    pub(crate) fn connect(
        self: &Arc<Self>,
        scid: &quiche::ConnectionId<'_>,
        local: SocketAddr,
        peer: SocketAddr,
        packet_mtu: Option<PacketMtu>,
        discovery: &crate::tls::EchDiscovery,
    ) -> Result<QuicConnCore> {
        let ip = self.session.name.parse().ok();
        let server_name = ip.is_none().then_some(self.session.name.as_str());
        let connect = |wire: &quiche::Config| {
            quiche::connect_with_shared_config::<BytesBufFactory>(
                server_name,
                scid,
                local,
                peer,
                wire,
            )
        };
        let mut conn = if let Some(mtu) = packet_mtu {
            if mtu.send < 1200 || mtu.recv < 1200 {
                return Err(
                    anyhow::Error::new(crate::proxy::PacketRejection::InvalidSize)
                        .context("packet carrier cannot fit a 1200-byte QUIC Initial"),
                );
            }
            self.with_packet_wire(mtu, connect)?
        } else {
            connect(&self.wire.read())?
        };
        let tickets = self
            .session
            .before_io(&mut conn, ip, discovery.config.as_deref())?;
        let mut core = QuicConnCore::new(conn, self.clone(), tickets);
        core.require_ech = discovery.required;
        if let Some(mtu) = packet_mtu {
            core.max_udp_payload_size = mtu.send;
            core.max_recv_udp_payload_size = mtu.recv;
        }
        Ok(core)
    }
}

#[cfg(test)]
mod tests;
