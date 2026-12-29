use super::{
    buf::BytesBufFactory,
    config::{QuicClientConfig, TransportOptions, Usage},
    core::QuicConnCore,
    driver::{Driver, Shared},
    error::ConnectionError,
    handle::QuicConnection,
    io::{DriverIo, PacketTransportIo, UdpFilter},
    tls::{PreparedTls, TlsOptions},
};
use crate::proxy::PacketTransport;
use anyhow::Result;
use boring::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    x509::{X509, X509NameBuilder, extension::SubjectAlternativeName},
};
use parking_lot::Mutex;
use quiche::h3::{self, Header};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Weak},
};
use tokio::{net::UdpSocket, sync::mpsc};

pub struct ServerConfig {
    pub cert: X509,
    key: PKey<Private>,
    alpn: Vec<Vec<u8>>,
    pub options: TransportOptions,
    pub max_bidi: u64,
}

pub fn server_config(alpn: &[&[u8]], datagrams: bool) -> Result<ServerConfig> {
    let (cert, key) = test_identity("localhost")?;
    Ok(ServerConfig {
        cert,
        key,
        alpn: alpn.iter().map(|s| s.to_vec()).collect(),
        options: TransportOptions {
            usage: Usage::Proxy { datagrams },
            ..Default::default()
        },
        max_bidi: 256,
    })
}

pub(in crate::quic) fn test_identity(host: &str) -> Result<(X509, PKey<Private>)> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut cert = X509::builder()?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", host)?;
    let name = name.build();
    cert.set_version(2)?;
    let serial = BigNum::from_u32(1)?.to_asn1_integer()?;
    cert.set_serial_number(&serial)?;
    cert.set_subject_name(&name)?;
    cert.set_issuer_name(&name)?;
    let (start, end) = (Asn1Time::days_from_now(0)?, Asn1Time::days_from_now(1)?);
    cert.set_not_before(&start)?;
    cert.set_not_after(&end)?;
    cert.set_pubkey(&key)?;
    let san = SubjectAlternativeName::new()
        .dns(host)
        .ip("127.0.0.1")
        .build(&cert.x509v3_context(None, None))?;
    cert.append_extension(&san)?;
    cert.sign(&key, MessageDigest::sha256())?;
    Ok((cert.build(), key))
}

impl ServerConfig {
    pub fn trusted_client(&self, sni: &str, port: u16) -> Result<Arc<QuicClientConfig>> {
        let alpn: Vec<_> = self.alpn.iter().map(Vec::as_slice).collect();
        let mut tls = PreparedTls::new("localhost", port, sni, &alpn, Default::default())?;
        let mut roots = boring::x509::store::X509StoreBuilder::new()?;
        roots.add_cert(self.cert.clone())?;
        tls.builder.set_verify_cert_store(roots.build())?;
        Ok(Arc::new(QuicClientConfig::new(tls, self.options.clone())?))
    }

    fn accept(&self, addr: SocketAddr, remote: SocketAddr, carrier: Arc<PeerIo>) -> Result<Driver> {
        let alpn: Vec<_> = self.alpn.iter().map(Vec::as_slice).collect();
        let mut tls = PreparedTls::new(
            "localhost",
            addr.port(),
            "localhost",
            &alpn,
            TlsOptions {
                skip_cert_verify: true,
                ..Default::default()
            },
        )?;
        tls.builder.set_certificate(&self.cert)?;
        tls.builder.set_private_key(&self.key)?;
        tls.session.ticket_key = None;
        let mut cfg = QuicClientConfig::new(tls, self.options.clone())?;
        cfg.wire
            .get_mut()
            .set_initial_max_streams_bidi(self.max_bidi);
        let cid = rand::random::<[u8; 16]>();
        let conn = quiche::accept_with_buf_factory::<BytesBufFactory>(
            &quiche::ConnectionId::from_ref(&cid),
            None,
            addr,
            remote,
            cfg.wire.get_mut(),
        )?;
        Driver::from_core(
            DriverIo::packet(PacketTransportIo::new(carrier, remote, false)?),
            addr,
            remote,
            QuicConnCore::new(conn, Arc::new(cfg), Default::default()),
            Default::default(),
        )
    }
}

#[derive(Debug)]
struct Listener(tokio::task::AbortHandle);
impl Drop for Listener {
    fn drop(&mut self) {
        self.0.abort();
    }
}
struct PeerIo {
    socket: Arc<UdpSocket>,
    remote: SocketAddr,
    filter: Arc<Mutex<Option<Box<dyn UdpFilter>>>>,
    receive: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    _input: mpsc::UnboundedSender<Vec<u8>>,
    _listener: Arc<Listener>,
}
impl std::fmt::Debug for PeerIo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("PeerIo").field(&self.remote).finish()
    }
}
impl PacketTransport for PeerIo {
    fn relay_addr(&self) -> SocketAddr {
        self.remote
    }
    fn start_send<'a>(
        &'a self,
        send: crate::proxy::PacketSend<'a>,
    ) -> crate::proxy::SendUdpFuture<'a> {
        if send.current.is_some() {
            return crate::proxy::SendUdpFuture::Rejected(crate::proxy::PacketRejection::Policy);
        }
        crate::proxy::SendUdpFuture::stateful(async move {
            let packet = send.data;
            let mut wire = Vec::new();
            let to = self
                .filter
                .lock()
                .as_mut()
                .map(|f| f.encode(self.remote, packet, &mut wire))
                .transpose()?;
            let (bytes, to) = to.map_or((packet, self.remote), |addr| (wire.as_slice(), addr));
            self.socket.send_to(bytes, to).await?;
            Ok(())
        })
    }
    fn receive<'a>(
        &'a self,
        mut slots: crate::proxy::PacketSlots<'a>,
    ) -> crate::proxy::RecvUdpFuture<'a> {
        crate::proxy::RecvUdpFuture::new(async move {
            let buf = slots.first()?;
            let result: std::io::Result<(usize, std::net::SocketAddr)> = async {
                let packet = self
                    .receive
                    .lock()
                    .await
                    .recv()
                    .await
                    .ok_or(io::ErrorKind::BrokenPipe)?;
                buf[..packet.len()].copy_from_slice(&packet);
                Ok((packet.len(), self.remote))
            }
            .await;
            Ok(slots.filled(result?))
        })
    }
}

type Incoming = Pin<Box<dyn Future<Output = Result<QuicConnection>> + Send>>;
#[derive(Clone)]
pub struct ServerEndpoint {
    addr: SocketAddr,
    incoming: Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<Incoming>>>,
    peers: Arc<Mutex<Vec<Weak<Shared>>>>,
    _listener: Arc<Listener>,
}
impl ServerEndpoint {
    pub fn server(config: ServerConfig, bind: SocketAddr) -> Result<Self> {
        Self::filtered(config, bind, None)
    }
    pub fn filtered(
        config: ServerConfig,
        bind: SocketAddr,
        filter: Option<Box<dyn UdpFilter>>,
    ) -> Result<Self> {
        let raw = std::net::UdpSocket::bind(bind)?;
        raw.set_nonblocking(true)?;
        let socket = Arc::new(UdpSocket::from_std(raw)?);
        let addr = socket.local_addr()?;
        let filter = Arc::new(Mutex::new(filter));
        let (out, incoming) = mpsc::unbounded_channel::<Incoming>();
        let peers = Arc::new(Mutex::new(Vec::<Weak<Shared>>::new()));
        let active = peers.clone();
        let listener = Arc::new_cyclic(|weak: &Weak<Listener>| {
            let weak = weak.clone();
            let task = tokio::spawn(async move {
                let mut by_remote =
                    HashMap::<SocketAddr, mpsc::WeakUnboundedSender<Vec<u8>>>::new();
                let mut buf = vec![0; 65536];
                loop {
                    let (n, from) = socket.recv_from(&mut buf).await.unwrap();
                    let packet = match filter.lock().as_mut() {
                        Some(f) => f.decode(from, &mut buf[..n]),
                        None => Some((from, n)),
                    };
                    let Some((remote, n)) = packet else { continue };
                    if let Some(input) = by_remote.get(&remote).and_then(|weak| weak.upgrade())
                        && input.send(buf[..n].to_vec()).is_ok()
                    {
                        continue;
                    }
                    if out.is_closed() {
                        continue;
                    }
                    if !quiche::Header::from_slice(&mut buf[..n], 16)
                        .is_ok_and(|h| h.ty == quiche::Type::Initial)
                    {
                        continue;
                    }
                    let Some(listener) = weak.upgrade() else {
                        break;
                    };
                    let (input, receive) = mpsc::unbounded_channel();
                    let carrier = Arc::new(PeerIo {
                        socket: socket.clone(),
                        remote,
                        filter: filter.clone(),
                        receive: tokio::sync::Mutex::new(receive),
                        _input: input.clone(),
                        _listener: listener,
                    });
                    let driver = config.accept(addr, remote, carrier).unwrap();
                    active.lock().retain(|w| w.strong_count() != 0);
                    active.lock().push(Arc::downgrade(&driver.shared()));
                    by_remote.insert(remote, input.downgrade());
                    input.send(buf[..n].to_vec()).unwrap();
                    let _ = out.send(Box::pin(QuicConnection::connect(driver, None)));
                }
            });
            Listener(task.abort_handle())
        });
        Ok(Self {
            addr,
            incoming: Arc::new(tokio::sync::Mutex::new(incoming)),
            peers,
            _listener: listener,
        })
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.addr)
    }
    pub async fn accept(&self) -> Option<Incoming> {
        self.incoming.lock().await.recv().await
    }
    pub fn close(&self, code: u64, reason: &[u8]) {
        for c in self.peers.lock().iter().filter_map(Weak::upgrade) {
            c.close(code, reason);
        }
    }
}
pub fn server_endpoint(alpn: &[&[u8]], datagrams: bool) -> Result<(ServerEndpoint, SocketAddr)> {
    let ep = ServerEndpoint::server(server_config(alpn, datagrams)?, "127.0.0.1:0".parse()?)?;
    let addr = ep.addr;
    Ok((ep, addr))
}

pub struct H3Server {
    h3: h3::Connection,
    conn: QuicConnection,
}
impl H3Server {
    pub fn new(conn: QuicConnection) -> Result<Self> {
        let h3 = h3::Connection::with_transport(
            &mut conn.shared().core.lock().conn,
            &h3::Config::new()?,
        )?;
        conn.shared().tx_wake.notify_one();
        Ok(Self { h3, conn })
    }
    pub async fn event(&mut self) -> Result<(u64, h3::Event)> {
        let shared = self.conn.shared();
        loop {
            let mut progress = std::pin::pin!(shared.protocol_progress.notified());
            progress.as_mut().enable();
            {
                let mut core = shared.core.lock();
                if let Some(e) = core.close_reason() {
                    return Err(e.clone().into());
                }
                match self.h3.poll(&mut core.conn) {
                    Ok(ev) => return Ok(ev),
                    Err(h3::Error::Done) => (),
                    Err(e) => return Err(e.into()),
                }
            }
            progress.await;
        }
    }
    pub async fn request(&mut self) -> Result<(u64, Vec<u8>)> {
        let mut body = Vec::new();
        let mut buf = [0; 4096];
        loop {
            let (id, event) = self.event().await?;
            match event {
                h3::Event::Finished => return Ok((id, body)),
                h3::Event::Data => {
                    let mut core = self.conn.shared().core.lock();
                    loop {
                        match self.h3.recv_body(&mut core.conn, id, &mut buf) {
                            Ok(n) => body.extend_from_slice(&buf[..n]),
                            Err(h3::Error::Done) => break,
                            Err(e) => return Err(e.into()),
                        }
                    }
                    drop(core);
                    self.conn.shared().tx_wake.notify_one();
                }
                _ => (),
            }
        }
    }
    pub fn respond(&mut self, id: u64, status: u16, body: &[u8]) -> Result<()> {
        let mut core = self.conn.shared().core.lock();
        self.h3.send_response(
            &mut core.conn,
            id,
            &[Header::new(b":status", status.to_string().as_bytes())],
            body.is_empty(),
        )?;
        if !body.is_empty() {
            anyhow::ensure!(
                self.h3.send_body(&mut core.conn, id, body, true)? == body.len(),
                "fixture response is flow-controlled"
            );
        }
        drop(core);
        self.conn.shared().tx_wake.notify_one();
        Ok(())
    }
    /// Sends a response across congestion windows, until completion or peer cancellation.
    pub async fn respond_streamed(&mut self, id: u64, status: u16, mut body: &[u8]) -> Result<()> {
        let shared = self.conn.shared();
        self.h3.send_response(
            &mut shared.core.lock().conn,
            id,
            &[Header::new(b":status", status.to_string().as_bytes())],
            body.is_empty(),
        )?;
        shared.tx_wake.notify_one();
        while !body.is_empty() {
            let mut progress = std::pin::pin!(shared.protocol_progress.notified());
            progress.as_mut().enable();
            {
                let mut core = shared.core.lock();
                if let Some(e) = core.close_reason() {
                    match e {
                        ConnectionError::ApplicationClosed { error_code: 0, .. } => break,
                        _ => return Err(e.clone().into()),
                    }
                }
                match self.h3.send_body(&mut core.conn, id, body, true) {
                    Ok(n) => body = &body[n..],
                    Err(h3::Error::Done) => (),
                    Err(h3::Error::TransportError(quiche::Error::StreamStopped(0x10c))) => break,
                    Err(e) => return Err(e.into()),
                }
            }
            shared.tx_wake.notify_one();
            if !body.is_empty() {
                progress.await;
            }
        }
        Ok(())
    }
    pub fn goaway(&mut self, id: u64) -> Result<()> {
        self.h3
            .send_goaway(&mut self.conn.shared().core.lock().conn, id)?;
        self.conn.shared().tx_wake.notify_one();
        Ok(())
    }
    pub async fn request_stream(&mut self) -> Result<u64> {
        loop {
            let (id, event) = self.event().await?;
            if matches!(event, h3::Event::Headers { .. }) {
                return Ok(id);
            }
        }
    }
    pub async fn stopped(&self, id: u64) -> Result<u64> {
        let shared = self.conn.shared();
        loop {
            let mut n = std::pin::pin!(shared.protocol_progress.notified());
            n.as_mut().enable();
            {
                let mut core = shared.core.lock();
                if let Err(quiche::Error::StreamStopped(code)) = core.conn.stream_capacity(id) {
                    return Ok(code);
                };
                anyhow::ensure!(core.close_reason().is_none(), "closed before STOP_SENDING");
            }
            n.await;
        }
    }
}
