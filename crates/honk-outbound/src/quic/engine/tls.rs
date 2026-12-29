use std::{
    collections::VecDeque,
    fmt::Write as _,
    net::IpAddr,
    sync::{Arc, LazyLock},
};

use anyhow::{Context, Result, ensure};
use boring::ssl::{SslContextBuilder, SslMethod, SslVerifyMode, SslVersion};
use bytes::Bytes;
use honk_config::node::Node;
use parking_lot::Mutex;
use percent_encoding::{CONTROLS, percent_encode};

use super::buf::BytesBufFactory;

#[derive(Default)]
pub(crate) struct TlsOptions {
    pub skip_cert_verify: bool,
    pub pin_sha256: Option<[u8; 32]>,
    pub chrome: bool,
    pub ech: Option<Vec<u8>>,
}

pub(crate) struct PreparedTls {
    pub(super) builder: SslContextBuilder,
    pub(super) alpn_wire: Vec<u8>,
    pub(super) session: SessionPolicy,
}

pub(super) enum EchIntent {
    Off,
    Static(Vec<u8>),
    Discover(Option<Arc<str>>),
}

pub(super) struct SessionPolicy {
    pub name: String,
    // None for a pinned connection: a PSK handshake does not verify a certificate.
    pub ticket_key: Option<Arc<str>>,
    chrome: bool,
    pub(super) ech: EchIntent,
}

impl PreparedTls {
    pub(crate) fn for_node(node: &Node, alpn: &[&[u8]]) -> Result<Self> {
        let tls = node.tls().context("node has no QUIC TLS configuration")?;
        if !tls.alpn.is_empty() {
            return Err(honk_config::ConfigError::Validation(
                "TCP TLS ALPN is unsupported for QUIC; use protocol-specific ALPN".into(),
            )
            .into());
        }
        let pin_sha256 = tls
            .pin_sha256
            .as_deref()
            .map(|s| {
                crate::tls::parse_pin_sha256(s)
                    .context("invalid tls_pin_sha256 (expected 64 hex chars)")
            })
            .transpose()?;
        let mut prepared = Self::new(
            node.host(),
            node.port,
            &node.tls_server_name(),
            alpn,
            TlsOptions {
                skip_cert_verify: tls.skip_cert_verify,
                pin_sha256,
                chrome: crate::tls::chrome_mode(),
                ech: crate::tls::load_ech_config_list(node)?,
            },
        )?;
        if tls.uses_ech_discovery() {
            let query_name = tls.ech_query_server_name.as_deref().map(Arc::from);
            prepared.session.ech = EchIntent::Discover(query_name);
        }
        Ok(prepared)
    }

    pub(crate) fn new(
        host: &str,
        port: u16,
        name: &str,
        alpn: &[&[u8]],
        options: TlsOptions,
    ) -> Result<Self> {
        ensure!(
            !name.is_empty() && name.len() <= 255 && !name.contains('\0'),
            "invalid QUIC TLS server name"
        );
        if let Some(list) = &options.ech {
            honk_config::node::validate_ech_config_list(list).map_err(anyhow::Error::msg)?;
        }
        let mut builder = SslContextBuilder::new(SslMethod::tls())?;
        builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;
        if let Some(pin) = options.pin_sha256 {
            builder.set_custom_verify_callback(
                SslVerifyMode::PEER,
                crate::tls::pin_sha256_custom_verify(pin),
            );
        } else if options.skip_cert_verify {
            builder.set_verify(SslVerifyMode::NONE);
        } else {
            builder.set_verify(SslVerifyMode::PEER);
            builder.set_verify_cert_store(crate::tls::root_store()?)?;
        }
        if options.chrome {
            crate::tls::apply_chrome_ctx(&mut builder)?;
        }
        let mut alpn_wire = Vec::new();
        ensure!(!alpn.is_empty(), "missing QUIC ALPN");
        for proto in alpn {
            ensure!(!proto.is_empty(), "empty QUIC ALPN");
            alpn_wire.push(
                proto
                    .len()
                    .try_into()
                    .context("QUIC ALPN exceeds 255 bytes")?,
            );
            alpn_wire.extend_from_slice(proto);
        }
        let ticket_key = options.pin_sha256.is_none().then(|| {
            const SEP: &percent_encoding::AsciiSet = &CONTROLS.add(b'%').add(b',').add(b'|');
            let mut key = format!(
                "{}|{port}|{}|",
                percent_encode(host.as_bytes(), SEP),
                percent_encode(name.as_bytes(), SEP)
            );
            for (i, proto) in alpn.iter().enumerate() {
                if i != 0 {
                    key.push(',');
                }
                write!(key, "{}", percent_encode(proto, SEP)).unwrap();
            }
            write!(key, "|skip_cert_verify={}", options.skip_cert_verify).unwrap();
            Arc::from(key)
        });
        Ok(Self {
            builder,
            alpn_wire,
            session: SessionPolicy {
                name: name.to_owned(),
                ticket_key,
                chrome: options.chrome,
                ech: options.ech.map_or(EchIntent::Off, EchIntent::Static),
            },
        })
    }
}

#[derive(Default)]
pub(super) struct ConnectionTickets {
    pub key: Option<Arc<str>>,
    pub ech: bool,
    pub offered: Option<Bytes>,
}

impl SessionPolicy {
    pub(super) fn check_packet_ech(&self) -> Result<()> {
        if let EchIntent::Discover(owner) = &self.ech
            && (owner.is_some() || crate::bootstrap::ech_required()?)
        {
            return Err(crate::proxy::TunnelUnsupported("tls ech discovery").into());
        }
        Ok(())
    }

    pub(super) fn before_io(
        &self,
        conn: &mut quiche::Connection<BytesBufFactory>,
        ip: Option<IpAddr>,
        discovered: Option<&[u8]>,
    ) -> Result<ConnectionTickets> {
        let ssl = conn.as_mut();
        let param = ssl.param_mut();
        param.set_hostflags(boring::x509::verify::X509CheckFlags::NO_PARTIAL_WILDCARDS);
        // Omitting SNI also skips quiche's verification target setup.
        if let Some(ip) = ip {
            param.set_ip(ip)?;
        }
        if self.chrome {
            ssl.set_permute_extensions(true);
            crate::tls::set_chrome_key_shares_ssl_ref(ssl)?;
            ssl.set_enable_ech_grease(true);
        }
        let list = match &self.ech {
            EchIntent::Static(list) => Some(list.as_slice()),
            EchIntent::Discover(_) if discovered.is_none() => {
                self.check_packet_ech()?;
                None
            }
            EchIntent::Discover(_) => discovered,
            EchIntent::Off => None,
        };
        if let Some(list) = list {
            ssl.set_ech_config_list(list)?;
            // An unknown-only static list can yield a plain hello, so never offer a PSK.
            if !honk_config::node::has_selectable_ech_v13(list) {
                return Ok(ConnectionTickets::default());
            }
        }
        let Some(key) = &self.ticket_key else {
            return Ok(ConnectionTickets::default());
        };
        // Discovery can change on a cold dial with the same QuicClientConfig.
        let ech = list.is_some();
        let key = match (&self.ech, ech) {
            (EchIntent::Discover(Some(name)), true) => Arc::from(format!("{key}|ech-query={name}")),
            (_, true) => Arc::from(format!("{key}|ech")),
            (_, false) => Arc::clone(key),
        };
        let mut offered = TICKETS.lock().get(&key);
        if let Some(der) = &offered
            && conn.set_tls_session_1rtt(der).is_err()
        {
            if TICKETS.lock().remove_if_current(&key, der) {
                tracing::warn!("cached QUIC TLS session rejected; using a full handshake");
            }
            offered = None;
        }
        Ok(ConnectionTickets {
            key: Some(key),
            ech,
            offered,
        })
    }
}

pub(super) static TICKETS: LazyLock<Mutex<TicketCache>> = LazyLock::new(Default::default);

#[derive(Default)]
pub(super) struct TicketCache(VecDeque<(Arc<str>, Bytes)>);

impl TicketCache {
    pub(super) fn get(&self, key: &str) -> Option<Bytes> {
        self.0
            .iter()
            .find(|(k, _)| &**k == key)
            .map(|(_, der)| der.clone())
    }

    pub(super) fn insert(&mut self, key: Arc<str>, der: Bytes) {
        if let Some(i) = self.0.iter().position(|(k, _)| k == &key) {
            self.0.remove(i);
        }
        if self.0.len() == 64 {
            self.0.pop_front();
        }
        self.0.push_back((key, der));
    }

    pub(super) fn remove_if_current(&mut self, key: &str, offered: &Bytes) -> bool {
        let Some(i) = self
            .0
            .iter()
            .position(|(k, der)| &**k == key && der == offered)
        else {
            return false;
        };
        self.0.remove(i);
        true
    }
}

pub(super) enum TicketUpdate {
    Insert(Arc<str>, Bytes),
    Evict(Arc<str>, Bytes),
}

impl TicketUpdate {
    pub(super) fn apply(self) {
        match self {
            Self::Insert(key, der) => TICKETS.lock().insert(key, der),
            Self::Evict(key, offered) => {
                TICKETS.lock().remove_if_current(&key, &offered);
            }
        }
    }
}
