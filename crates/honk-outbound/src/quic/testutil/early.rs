//! Real first-flight UDP datagrams, released separately so the gateway can change policy in between.
use super::super::engine::server::test_identity;
use anyhow::{Context, Result, ensure};
use boring::{
    ssl::{SslContextBuilder, SslMethod},
    x509::store::X509StoreBuilder,
};
use quiche::{Connection, ConnectionId, Header, RecvInfo, Type};
use std::{
    net::{SocketAddr, UdpSocket as StdSocket},
    sync::Arc,
};
use tokio::net::UdpSocket;

const MTU: usize = 1252;

struct Peer {
    conn: Connection,
    socket: Arc<UdpSocket>,
    remote: SocketAddr,
}

impl Peer {
    async fn receive(&mut self, buf: &mut [u8], expected: Option<&[u8]>) -> Result<()> {
        let (len, from) = self.socket.recv_from(buf).await?;
        ensure!(from == self.remote, "unexpected QUIC source: {from}");
        if let Some(bytes) = expected {
            ensure!(
                &buf[..len] == bytes,
                "received datagram differs from held flight"
            );
        }
        let info = RecvInfo {
            from,
            to: self.socket.local_addr()?,
        };
        match self.conn.recv(&mut buf[..len], info) {
            Ok(_) | Err(quiche::Error::Done) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    async fn send(&self, bytes: &[u8]) -> Result<()> {
        ensure!(self.socket.send_to(bytes, self.remote).await? == bytes.len());
        Ok(())
    }

    async fn flush(&mut self, buf: &mut [u8]) -> Result<()> {
        loop {
            match self.conn.send(buf) {
                Ok((n, info)) => {
                    ensure!(info.to == self.remote && info.from == self.socket.local_addr()?);
                    self.send(&buf[..n]).await?;
                }
                Err(quiche::Error::Done) => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        }
    }

    async fn drive_until(&mut self, done: impl Fn(&Connection) -> bool) -> Result<()> {
        let mut buf = [0; MTU];
        loop {
            self.flush(&mut buf).await?;
            if done(&self.conn) {
                return Ok(());
            }
            ensure!(
                !self.conn.is_closed() && !self.conn.is_draining(),
                "premature QUIC close: {:?} {:?}",
                self.conn.local_error(),
                self.conn.peer_error()
            );
            match self.conn.timeout() {
                Some(t) => match tokio::time::timeout(t, self.receive(&mut buf, None)).await {
                    Ok(r) => r?,
                    Err(_) => self.conn.on_timeout(),
                },
                None => self.receive(&mut buf, None).await?,
            }
        }
    }

    async fn close(&mut self, server: &mut Peer) -> Result<()> {
        self.conn.close(true, 0, b"fixture done")?;
        self.flush(&mut [0; MTU]).await?;
        server.drive_until(|c| c.peer_error().is_some()).await
    }
}

pub struct EarlyDataServer {
    socket: Arc<UdpSocket>,
    name: String,
    client: quiche::Config,
    server: quiche::Config,
}

impl EarlyDataServer {
    pub fn new(socket: StdSocket, name: &str) -> Result<Self> {
        let (cert, key) = test_identity(name)?;
        let mut server = SslContextBuilder::new(SslMethod::tls())?;
        server.set_certificate(&cert)?;
        server.set_private_key(&key)?;
        let mut roots = X509StoreBuilder::new()?;
        roots.add_cert(cert)?;
        let mut client = SslContextBuilder::new(SslMethod::tls())?;
        client.set_verify_cert_store(roots.build())?;
        let config = |tls, verify| -> Result<quiche::Config> {
            let mut c = quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, tls)?;
            c.verify_peer(verify);
            c.enable_early_data();
            c.set_application_protos(&[b"honk-test"])?;
            // Keep the complete ClientHello in the single Initial measured by the gateway.
            c.set_curves_list("X25519")?;
            c.set_max_send_udp_payload_size(MTU);
            c.set_max_recv_udp_payload_size(MTU);
            c.set_initial_max_data(4096);
            c.set_initial_max_streams_uni(1);
            c.set_initial_max_stream_data_uni(1024);
            c.enable_dgram(true, 4, 4);
            Ok(c)
        };
        Ok(Self {
            socket: Arc::new(UdpSocket::from_std(socket)?),
            name: name.into(),
            client: config(client, true)?,
            server: config(server, false)?,
        })
    }

    fn client(&mut self, socket: StdSocket) -> Result<Peer> {
        let local = socket.local_addr()?;
        let remote = self.socket.local_addr()?;
        let cid = rand::random::<[u8; 16]>();
        let conn = quiche::connect(
            Some(&self.name),
            &ConnectionId::from_ref(&cid),
            local,
            remote,
            &mut self.client,
        )?;
        Ok(Peer {
            conn,
            socket: Arc::new(UdpSocket::from_std(socket)?),
            remote,
        })
    }

    fn peer(&mut self, remote: SocketAddr) -> Result<Peer> {
        let cid = rand::random::<[u8; 16]>();
        let conn = quiche::accept(
            &ConnectionId::from_ref(&cid),
            None,
            self.socket.local_addr()?,
            remote,
            &mut self.server,
        )?;
        Ok(Peer {
            conn,
            socket: self.socket.clone(),
            remote,
        })
    }

    pub async fn warm(&mut self, socket: StdSocket) -> Result<Vec<u8>> {
        let mut server = self.peer(socket.local_addr()?)?;
        let mut client = self.client(socket)?;
        tokio::try_join!(
            client.drive_until(|c| c.is_established() && c.session().is_some()),
            server.drive_until(Connection::is_established)
        )?;
        ensure!(!client.conn.is_resumed() && !client.conn.is_in_early_data());
        let ticket = client
            .conn
            .session()
            .context("missing TLS session ticket")?
            .to_vec();
        client.close(&mut server).await?;
        Ok(ticket)
    }

    pub async fn receive_initial(&mut self, flight: &EarlyFlight) -> Result<EarlyPeer> {
        ensure!(self.socket.local_addr()? == flight.target);
        let mut server = self.peer(flight.local)?;
        server.receive(&mut [0; MTU], Some(&flight.initial)).await?;
        Ok(EarlyPeer(server))
    }
}

pub struct EarlyFlight {
    client: Peer,
    pub local: SocketAddr,
    pub target: SocketAddr,
    pub initial: Vec<u8>,
    pub early: Vec<u8>,
    pub dcid: Vec<u8>,
    pub token: [u8; 16],
}

impl EarlyFlight {
    pub fn capture(socket: StdSocket, server: &mut EarlyDataServer, ticket: &[u8]) -> Result<Self> {
        let local = socket.local_addr()?;
        let mut client = server.client(socket)?;
        let target = client.remote;
        client.conn.set_session(ticket)?;
        let held = |conn: &mut Connection, ty| -> Result<(Vec<u8>, Vec<u8>)> {
            let mut buf = [0; MTU];
            let (len, info) = conn
                .send(&mut buf)
                .with_context(|| format!("no held {ty:?} packet"))?;
            ensure!(info.from == local && info.to == target);
            let header = Header::from_slice(&mut buf[..len], 0)?;
            ensure!(
                header.version == quiche::PROTOCOL_VERSION
                    && header.ty == ty
                    && !header.dcid.is_empty(),
                "expected v1 {ty:?}, got {header:?}"
            );
            let dcid = header.dcid.to_vec();
            Ok((buf[..len].to_vec(), dcid))
        };
        let (initial, dcid) = held(&mut client.conn, Type::Initial)?;
        ensure!(
            client.conn.is_in_early_data(),
            "resumption ticket did not supply 0-RTT keys"
        );
        let token: [u8; 16] = rand::random();
        client.conn.dgram_send(&token[..])?;
        ensure!(client.conn.stream_send(2, &token, true)? == token.len());
        let (early, early_dcid) = held(&mut client.conn, Type::ZeroRTT)?;
        ensure!(dcid == early_dcid && initial != early && !client.conn.is_established());
        Ok(Self {
            client,
            local,
            target,
            initial,
            early,
            dcid,
            token,
        })
    }

    pub async fn send_initial(&self) -> Result<()> {
        self.client.send(&self.initial).await
    }
    pub async fn send_early(&self) -> Result<()> {
        self.client.send(&self.early).await
    }

    /// Poll only incoming packets: a retransmission would invalidate the gateway counters.
    pub async fn handshake_pending(&mut self) -> Result<bool> {
        let mut buf = [0; MTU];
        while let std::task::Poll::Ready(result) =
            futures_util::poll!(std::pin::pin!(self.client.receive(&mut buf, None)))
        {
            result?;
        }
        Ok(!self.client.conn.is_established()
            && !self.client.conn.is_closed()
            && !self.client.conn.is_draining())
    }
}

pub struct EarlyPeer(Peer);

impl EarlyPeer {
    pub async fn receive_early(&mut self, flight: &EarlyFlight) -> Result<Vec<u8>> {
        self.0.receive(&mut [0; MTU], Some(&flight.early)).await?;
        ensure!(self.0.conn.is_in_early_data(), "server not receiving 0-RTT");
        let mut stream = [0; 32];
        let (n, fin) = self.0.conn.stream_recv(2, &mut stream)?;
        ensure!(
            fin && stream[..n] == flight.token,
            "missing early stream token"
        );
        let received = self.0.conn.dgram_recv_buf()?;
        ensure!(received == flight.token, "missing early DATAGRAM token");
        Ok(received)
    }

    pub async fn echo(mut self, flight: &mut EarlyFlight, received: &[u8]) -> Result<()> {
        let client = &mut flight.client;
        tokio::try_join!(
            client.drive_until(Connection::is_established),
            self.0.drive_until(Connection::is_established)
        )?;
        ensure!(
            client.conn.is_resumed()
                && client.conn.early_data_reason()
                    == boring_sys::ssl_early_data_reason_t::ssl_early_data_accepted.0,
            "client did not observe accepted 0-RTT"
        );
        self.0.conn.dgram_send(received)?;
        self.0.flush(&mut [0; MTU]).await?;
        client
            .drive_until(|c| c.dgram_recv_queue_len() != 0)
            .await?;
        ensure!(
            client.conn.dgram_recv_buf()? == flight.token,
            "early token echo mismatch"
        );
        client.close(&mut self.0).await
    }
}

#[cfg(test)]
#[tokio::test]
async fn resumed_first_flight_delivers_zero_rtt_before_handshake() -> Result<()> {
    let socket = || -> std::io::Result<StdSocket> {
        let s = StdSocket::bind("127.0.0.1:0")?;
        s.set_nonblocking(true)?;
        Ok(s)
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut server = EarlyDataServer::new(socket()?, "localhost")?;
        let ticket = server.warm(socket()?).await?;
        let mut flight = EarlyFlight::capture(socket()?, &mut server, &ticket)?;
        assert_eq!(Header::from_slice(&mut flight.early, 0)?.ty, Type::ZeroRTT);
        flight.send_initial().await?;
        let mut peer = server.receive_initial(&flight).await?;
        flight.send_early().await?;
        let received = peer.receive_early(&flight).await?;
        assert_eq!(received, flight.token);
        assert!(flight.handshake_pending().await?);
        peer.echo(&mut flight, &received).await
    })
    .await?
}
