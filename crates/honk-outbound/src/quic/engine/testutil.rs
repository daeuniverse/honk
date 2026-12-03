use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    task::Poll,
    time::{Duration, Instant},
};

use boring::{
    hash::MessageDigest,
    pkey::PKey,
    ssl::{SslContextBuilder, SslMethod},
    x509::X509,
};
use bytes::Bytes;

use super::{
    config::{QuicClientConfig, TransportOptions},
    core::{QuicConnCore, Written},
    error::ConnectionError,
    tls::{PreparedTls, TlsOptions},
    tx::TxBatch,
};

pub(super) const CLIENT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41000);
pub(super) const SERVER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
const SERVER_ID: &[u8] = b"server01";

pub(super) struct Peer {
    pub config: quiche::Config,
    pub cert: X509,
}

impl Peer {
    pub fn new() -> Self {
        let key = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
            .unwrap();
        let cert = X509::from_der(key.cert.der()).unwrap();
        let mut builder = SslContextBuilder::new(SslMethod::tls()).unwrap();
        builder.set_certificate(&cert).unwrap();
        builder
            .set_private_key(&PKey::private_key_from_der(&key.signing_key.serialize_der()).unwrap())
            .unwrap();
        let mut config =
            quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, builder).unwrap();
        config.set_application_protos(&[b"h3"]).unwrap();
        config.set_initial_max_streams_bidi(256);
        config.set_initial_max_streams_uni(16);
        config.set_initial_max_stream_data_bidi_local(1 << 20);
        config.set_initial_max_stream_data_bidi_remote(1 << 20);
        config.set_initial_max_stream_data_uni(1 << 20);
        config.set_initial_max_data(8 << 20);
        config.enable_dgram(true, 512, 512);
        Self { config, cert }
    }

    pub fn pin(&self) -> [u8; 32] {
        self.cert
            .digest(MessageDigest::sha256())
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap()
    }
}

pub(super) fn tls(identity: &str, name: &str, options: TlsOptions) -> PreparedTls {
    PreparedTls::new(identity, 443, name, &[b"h3"], options).unwrap()
}
pub(super) fn skip() -> TlsOptions {
    TlsOptions {
        skip_cert_verify: true,
        ..Default::default()
    }
}
pub(super) fn config(tls: PreparedTls, transport: TransportOptions) -> Arc<QuicClientConfig> {
    Arc::new(QuicClientConfig::new(tls, transport).unwrap())
}
pub(super) fn client(cfg: &Arc<QuicClientConfig>) -> QuicConnCore {
    cfg.connect(&quiche::ConnectionId::from_ref(b"client01"), CLIENT, SERVER)
        .unwrap()
}

pub(super) struct Pipe {
    pub client: QuicConnCore,
    pub server: quiche::Connection,
    pub now: Instant,
    pub batch: TxBatch,
}

impl Pipe {
    pub fn new(cfg: &Arc<QuicClientConfig>, peer: &mut Peer) -> Self {
        let client = client(cfg);
        let server = quiche::accept(
            &quiche::ConnectionId::from_ref(SERVER_ID),
            None,
            SERVER,
            CLIENT,
            &mut peer.config,
        )
        .unwrap();
        Self {
            client,
            server,
            now: Instant::now(),
            batch: TxBatch::default(),
        }
    }

    pub fn ready(identity: &str) -> Self {
        let mut pipe = Self::new(
            &config(tls(identity, "localhost", skip()), Default::default()),
            &mut Peer::new(),
        );
        pipe.handshake().unwrap();
        pipe
    }

    pub fn advance(&mut self, delta: Duration) {
        self.now += delta;
        self.client.on_timeout_at(self.now).notify();
        self.server.on_timeout_at(self.now);
    }

    pub fn deliver_to_server(&mut self) -> usize {
        let mut count = 0;
        for _ in 0..64 {
            self.client
                .pack_tx_batch_at(&mut self.batch, self.now, 16)
                .unwrap();
            let n = self.batch.ready_prefix(self.now).len();
            if n == 0 {
                break;
            }
            for seg in &self.batch.segs[self.batch.next_seg_idx..self.batch.next_seg_idx + n] {
                let info = quiche::RecvInfo {
                    from: seg.info.from,
                    to: seg.info.to,
                };
                let result =
                    self.server
                        .recv_at(&mut self.batch.slab[seg.bytes.clone()], info, self.now);
                assert!(
                    result.is_ok()
                        || matches!(result, Err(quiche::Error::Done))
                        || self.server.local_error().is_some(),
                    "{result:?}"
                );
            }
            self.batch
                .commit_prefix(&mut self.client.receipts, n, true)
                .notify();
            self.client.collect_events().notify();
            count += n;
        }
        count
    }

    pub fn deliver_to_client(&mut self, packet_size: usize) -> usize {
        let mut count = 0;
        let mut buf = vec![0; packet_size];
        for _ in 0..128 {
            let (n, info) = match self.server.send_on_path_with_meta_at(
                &mut buf,
                None,
                None,
                self.now,
                quiche::SendMode::Normal,
                |_, _| {},
            ) {
                Ok(sent) => sent,
                Err(quiche::Error::Done) => break,
                Err(e) => panic!("server send: {e}"),
            };
            let result = self.client.on_recv_batch(
                self.now,
                [(
                    &mut buf[..n],
                    quiche::RecvInfo {
                        from: info.from,
                        to: info.to,
                    },
                )],
            );
            self.client.collect_events().notify();
            assert!(
                result.is_ok() || self.client.close_reason().is_some(),
                "client recv: {result:?}"
            );
            count += 1;
        }
        count
    }

    pub fn turn(&mut self) {
        self.deliver_to_server();
        self.deliver_to_client(1500);
        self.advance(Duration::from_millis(1));
    }

    pub fn handshake(&mut self) -> Result<(), ConnectionError> {
        for _ in 0..200 {
            self.turn();
            if let Some(err) = self.client.close_reason() {
                return Err(err.clone());
            }
            if self.client.conn.is_handshake_confirmed() && self.server.is_established() {
                return Ok(());
            }
        }
        panic!("handshake did not converge on the injected clock");
    }

    pub fn server_goaway(&mut self, id: u64) {
        let h3 = quiche::h3::Config::new().unwrap();
        self.client.h3 =
            Some(quiche::h3::Connection::with_transport(&mut self.client.conn, &h3).unwrap());
        let mut server = quiche::h3::Connection::with_transport(&mut self.server, &h3).unwrap();
        server.send_goaway(&mut self.server, id).unwrap();
    }
}

pub(super) fn write(
    client: &mut QuicConnCore,
    id: u64,
    chunks: &mut [Bytes],
    prefix: usize,
    track: bool,
) -> Written {
    match client.write_stream_chunks(id, chunks, prefix, track) {
        Poll::Ready(Ok(w)) => w,
        Poll::Ready(Err(e)) => panic!("write failed: {e}"),
        Poll::Pending => panic!("write unexpectedly blocked"),
    }
}
