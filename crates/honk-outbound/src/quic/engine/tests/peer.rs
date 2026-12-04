use super::super::{
    config::{QuicClientConfig, TransportOptions},
    driver::until,
    handle::QuicConnection,
    io::{DirectUdp, UdpFilter},
    testutil::{Peer, config, skip, tls},
};
use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::UdpSocket, task::JoinHandle};

pub(super) fn settings(name: &str, options: TransportOptions) -> Arc<QuicClientConfig> {
    config(tls(name, "localhost", skip()), options)
}
pub(super) async fn bounded<T>(f: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(8), f)
        .await
        .expect("loopback operation stalled")
}
pub(super) fn direct(filter: Option<Box<dyn UdpFilter>>) -> DirectUdp {
    DirectUdp::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap(), filter).unwrap()
}
pub(super) async fn connect(remote: SocketAddr, cfg: Arc<QuicClientConfig>) -> QuicConnection {
    bounded(QuicConnection::connect_direct(
        direct(None),
        remote,
        cfg,
        None,
        None,
    ))
    .await
    .unwrap()
}

pub(super) struct Server {
    pub addr: SocketAddr,
    task: JoinHandle<(bool, u64, Vec<u8>)>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Server {
    pub async fn new(app: impl FnMut(&mut quiche::Connection) + Send + 'static) -> Self {
        Self::with(Peer::new(), None, app).await
    }
    pub async fn with(
        mut peer: Peer,
        mut filter: Option<Box<dyn UdpFilter>>,
        mut app: impl FnMut(&mut quiche::Connection) + Send + 'static,
    ) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = vec![0; 65536];
            let mut wire = Vec::new();
            let mut conn: Option<quiche::Connection> = None;
            loop {
                let timeout = conn.as_ref().and_then(quiche::Connection::timeout_instant);
                tokio::select! {
                    r = socket.recv_from(&mut buf) => {
                        let (n,from) = r.unwrap();
                        let (from, n) = match &mut filter { Some(f) => f.decode(from, &mut buf[..n]).expect("invalid filtered wire datagram"), None => (from,n) };
                        let c = conn.get_or_insert_with(|| quiche::accept(&quiche::ConnectionId::from_ref(b"testpeer"),None,addr,from,&mut peer.config).unwrap());
                        match c.recv(&mut buf[..n],quiche::RecvInfo {from,to:addr}) { Ok(_) | Err(quiche::Error::Done) => (), Err(e) => panic!("server receive: {e}") }
                    },
                    _ = until(timeout) => conn.as_mut().unwrap().on_timeout(),
                }
                let c = conn.as_mut().unwrap();
                if let Some(e) = c.peer_error() {
                    return (e.is_app, e.error_code, e.reason.clone());
                }
                assert!(
                    !c.is_closed(),
                    "peer closed without a client close: {:?}",
                    c.local_error()
                );
                if c.is_established() {
                    app(c);
                }
                loop {
                    let (n, info) = match c.send(&mut buf) {
                        Ok(sent) => sent,
                        Err(quiche::Error::Done) => break,
                        Err(e) => panic!("server send: {e}"),
                    };
                    if let Some(f) = &mut filter {
                        wire.clear();
                        let to = f.encode(info.to, &buf[..n], &mut wire).unwrap();
                        socket.send_to(&wire, to).await.unwrap();
                    } else {
                        socket.send_to(&buf[..n], info.to).await.unwrap();
                    }
                }
            }
        });
        Self { addr, task }
    }
    pub async fn expect_close(mut self, code: u64, reason: &[u8]) {
        assert_eq!(
            bounded(&mut self.task).await.unwrap(),
            (true, code, reason.to_vec())
        );
    }
}

pub(super) fn echo() -> impl FnMut(&mut quiche::Connection) {
    let mut pending = HashMap::<u64, (Vec<u8>, bool, usize)>::new();
    move |c| {
        let mut buf = [0; 8192];
        for id in c.readable() {
            let send = if id % 4 == 2 { id + 1 } else { id };
            while let Ok((n, fin)) = c.stream_recv(id, &mut buf) {
                let slot = pending.entry(send).or_default();
                slot.0.extend_from_slice(&buf[..n]);
                slot.1 |= fin;
                if fin {
                    break;
                }
            }
        }
        pending.retain(|&id, (buf, fin, off)| {
            match c.stream_send(id, &buf[*off..], *fin) {
                Ok(n) => *off += n,
                Err(quiche::Error::Done) => (),
                Err(e) => panic!("echo write: {e}"),
            }
            *off != buf.len() || !*fin
        });
        while let Ok(d) = c.dgram_recv_buf() {
            c.dgram_send(&d).unwrap();
        }
    }
}
