//! Loopback UDP wire peers shared by protocol and runtime suites.
use super::{
    AeadCipher, Arc, AsyncReadExt, AsyncWriteExt, Node, OutboundConfig, Rng, SocketAddr,
    TcpListener,
};
use futures_util::future::BoxFuture;
use hkdf::Hkdf;
use sha1::Sha1;
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::{io::DuplexStream, net::UdpSocket, sync::mpsc, task::JoinHandle};

/// Independent legacy-AEAD wire peer for the shared-association tests:
/// `salt | AEAD(HKDF-SHA1(key, salt, "ss-subkey"))(addr | payload)` with a
/// zero nonce, framed without the production UDP codec.
pub(crate) struct LegacyPeer {
    method: &'static str,
    key: Vec<u8>,
}

impl LegacyPeer {
    pub(crate) fn new(method: &'static str, password: &str) -> Self {
        use md5::{Digest, Md5};
        let key_len = if method == "aes-128-gcm" { 16 } else { 32 };
        let (mut key, mut prev) = (Vec::new(), Vec::new());
        while key.len() < key_len {
            prev.extend_from_slice(password.as_bytes());
            prev = Md5::digest(&prev).to_vec();
            key.extend_from_slice(&prev);
        }
        key.truncate(key_len);
        Self { method, key }
    }

    pub(crate) fn salt_len(&self) -> usize {
        self.key.len()
    }

    fn cipher(&self, salt: &[u8]) -> AeadCipher {
        let mut subkey = vec![0u8; self.key.len()];
        Hkdf::<Sha1>::new(Some(salt), &self.key)
            .expand(b"ss-subkey", &mut subkey)
            .unwrap();
        AeadCipher::new(self.method, &subkey).unwrap()
    }

    pub(crate) fn seal(&self, plain: &[u8]) -> Vec<u8> {
        let mut salt = vec![0u8; self.salt_len()];
        rand::rng().fill_bytes(&mut salt);
        let mut packet = salt.clone();
        packet.extend_from_slice(&self.cipher(&salt).seal(&[0u8; 12], plain).unwrap());
        packet
    }

    pub(crate) fn open(&self, packet: &[u8]) -> Vec<u8> {
        let (salt, sealed) = packet.split_at(self.salt_len());
        self.cipher(salt).open(&[0u8; 12], sealed).unwrap()
    }
}

/// SOCKS5 address bytes for a socket address, written by hand.
pub(crate) fn wire_addr(peer: SocketAddr) -> Vec<u8> {
    let mut out = Vec::new();
    match peer {
        SocketAddr::V4(v4) => {
            out.push(1);
            out.extend_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            out.push(4);
            out.extend_from_slice(&v6.ip().octets());
        }
    }
    out.extend_from_slice(&peer.port().to_be_bytes());
    out
}

pub(crate) fn wire_domain(domain: &str, port: u16) -> Vec<u8> {
    let mut out = vec![3, domain.len() as u8];
    out.extend_from_slice(domain.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    out
}

pub(crate) const LEGACY_METHODS: [&str; 3] =
    ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"];
pub(crate) const PASSWORD: &str = "shared-source-password";

pub(crate) fn legacy_node(server: SocketAddr, method: &str) -> Node {
    let mut node = Node {
        name: "test-ss-shared".into(),
        address: server.ip().to_string(),
        port: server.port(),
        outbound: OutboundConfig::Shadowsocks(honk_config::node::ShadowsocksConfig {
            encryption: Some(method.into()),
            password: Some(PASSWORD.into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    node.id = node.derive_id();
    node
}

pub(crate) async fn quic_relay(server: SocketAddr) -> Node {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let mut node = legacy_node(addr, LEGACY_METHODS[0]);
    node.host = addr.ip().to_string();
    node.address = addr.to_string();
    node.id = node.derive_id();
    tokio::spawn(async move {
        // The loopback QUIC listener demultiplexes by source socket, not by CID.
        let mut sources = std::collections::HashMap::new();
        let socket = Arc::new(socket);
        let peer = Arc::new(LegacyPeer::new(LEGACY_METHODS[0], PASSWORD));
        let header = wire_addr(server);
        let mut buf = vec![0; 65536];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let frame = peer.open(&buf[..n]);
            if let std::collections::hash_map::Entry::Vacant(slot) = sources.entry(from) {
                let upstream = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                upstream.connect(server).await.unwrap();
                slot.insert(upstream.clone());
                let (socket, peer, header) = (socket.clone(), peer.clone(), header.clone());
                tokio::spawn(async move {
                    let mut data = vec![0; 65536];
                    while let Ok(n) = upstream.recv(&mut data).await {
                        let reply = peer.seal(&[&header[..], &data[..n]].concat());
                        socket.send_to(&reply, from).await.unwrap();
                    }
                });
            }
            sources[&from]
                .send(frame.strip_prefix(&header[..]).unwrap())
                .await
                .unwrap();
        }
    });
    node
}

pub(crate) fn frame(address: Vec<u8>, payload: &[u8]) -> Vec<u8> {
    let mut out = address;
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(payload);
    out
}

/// Trojan UDP: SOCKS address, big-endian length, CRLF and payload.
pub(crate) async fn read_udp_frame(
    r: &mut (impl AsyncReadExt + Unpin),
) -> std::io::Result<(SocketAddr, Vec<u8>)> {
    let ip = match r.read_u8().await? {
        1 => Ipv4Addr::from(r.read_u32().await?).into(),
        4 => Ipv6Addr::from(r.read_u128().await?).into(),
        other => panic!("unexpected ATYP {other:#x}"),
    };
    let peer = SocketAddr::new(ip, r.read_u16().await?);
    let mut payload = vec![0; r.read_u16().await? as usize];
    assert_eq!(r.read_u16().await?.to_be_bytes(), *b"\r\n");
    r.read_exact(&mut payload).await?;
    Ok((peer, payload))
}

async fn relay_udp(mut stream: DuplexStream, server: SocketAddr) {
    let mut header = [0; 56 + 2 + 1 + 7 + 2];
    stream.read_exact(&mut header).await.unwrap();
    assert_eq!(header[58], 3);
    assert_eq!(&header[59..66], wire_addr(server));
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.connect(server).await.unwrap();
    let (mut read, mut write) = tokio::io::split(stream);
    let mut down = vec![0; 65536];
    tokio::select! {
        _ = async {
            while let Ok((addr, data)) = read_udp_frame(&mut read).await {
                assert_eq!(addr, server);
                udp.send(&data).await.unwrap();
            }
        } => {}
        _ = async {
            while let Ok(n) = udp.recv(&mut down).await {
                if write.write_all(&frame(wire_addr(server), &down[..n])).await.is_err() { break; }
            }
        } => {}
    }
}

pub(crate) fn xhttp_node(mut node: Node, address: Option<SocketAddr>) -> Node {
    let transport = node.transport_mut().unwrap();
    transport.transport = "xhttp".into();
    transport.xhttp = Some(Default::default());
    node.tls_mut().unwrap().alpn = vec!["h2".into()];
    if let Some(address) = address {
        node.host = address.ip().to_string();
        node.port = address.port();
        node.address = address.to_string();
        node.tls_mut().unwrap().enabled = false;
        node.transport_mut().unwrap().xhttp.as_mut().unwrap().mode =
            honk_config::node::XhttpMode::StreamOne;
    }
    node.id = node.derive_id();
    node
}

type StreamHandler = Arc<dyn Fn(DuplexStream) -> BoxFuture<'static, ()> + Send + Sync>;

#[derive(Clone)]
pub(crate) enum Service {
    #[cfg(feature = "rprx")]
    WarmOnly,
    Hold,
    Stream(StreamHandler),
}

pub(crate) async fn xhttp_relay(server: SocketAddr) -> (Node, JoinHandle<()>, mpsc::Receiver<()>) {
    let service = Service::Stream(Arc::new(move |io| Box::pin(relay_udp(io, server))));
    let (address, task, _, closed) = h2_peer(service).await;
    let node = super::node(
        "xhttp",
        "127.0.0.1",
        address.port(),
        OutboundConfig::Trojan(Default::default()),
    );
    (xhttp_node(node, Some(address)), task, closed)
}

pub(crate) async fn h2_peer(
    service: Service,
) -> (
    SocketAddr,
    JoinHandle<()>,
    mpsc::Receiver<()>,
    mpsc::Receiver<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (opened, open_events) = mpsc::channel(8);
    let (closed, close_events) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        let mut children = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (tcp, _) = accepted.unwrap();
                    let service = service.clone();
                    let opened = opened.clone();
                    let closed = closed.clone();
                    children.spawn(async move {
                        if let Ok(mut connection) = h2::server::handshake(tcp).await {
                            let _ = opened.send(()).await;
                            let mut responses = Vec::new();
                            let mut requests = Vec::new();
                            let mut streams = tokio::task::JoinSet::new();
                            while let Some(Ok((request, mut response))) = connection.accept().await {
                                #[cfg(feature = "rprx")]
                                assert!(!matches!(service, Service::WarmOnly), "physical XHTTP warming must not send a logical request");
                                let body = request.into_body();
                                if let Ok(stream) = response.send_response(http::Response::new(()), false) {
                                    if let Service::Stream(handle) = &service {
                                        streams.spawn(serve_stream(body, stream, handle.clone()));
                                    } else {
                                        requests.push(body);
                                        responses.push(stream);
                                    }
                                }
                            }
                        }
                        let _ = closed.send(()).await;
                    });
                }
                finished = children.join_next(), if !children.is_empty() => {
                    finished.unwrap().unwrap();
                }
            }
        }
    });
    (address, task, open_events, close_events)
}

async fn serve_stream(
    mut recv: h2::RecvStream,
    mut send: h2::SendStream<bytes::Bytes>,
    handle: StreamHandler,
) {
    let (mux, bridge) = tokio::io::duplex(32768);
    let (mut read, mut write) = tokio::io::split(bridge);
    tokio::select! {
        _ = async {
            while let Some(Ok(data)) = recv.data().await {
                let length = data.len();
                if write.write_all(&data).await.is_err() { break; }
                if recv.flow_control().release_capacity(length).is_err() { break; }
            }
        } => {}
        _ = async {
            let mut data = [0; 4096];
            while let Ok(length) = read.read(&mut data).await {
                if length == 0 || send.send_data(bytes::Bytes::copy_from_slice(&data[..length]), false).is_err() {
                    break;
                }
            }
        } => {}
        _ = handle(mux) => {}
    }
}
