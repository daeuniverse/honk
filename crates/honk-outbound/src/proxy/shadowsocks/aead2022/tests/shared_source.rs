use super::*;

use crate::proxy::shadowsocks::tests::peer::{ClientPacket, METHODS_2022, Peer2022};

fn addr_v4_v6(peer: SocketAddr) -> Vec<u8> {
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

fn addr_domain(domain: &str, port: u16) -> Vec<u8> {
    let mut out = vec![3, domain.len() as u8];
    out.extend_from_slice(domain.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    out
}

const STEP_2022: std::time::Duration = std::time::Duration::from_secs(2);
const SERVER_SESSION: u64 = 0x5e55_1011;

struct Shared2022 {
    server: tokio::net::UdpSocket,
    peer: Peer2022,
    transport: std::sync::Arc<dyn crate::proxy::MultiTargetTransport>,
}

impl Shared2022 {
    async fn new(
        (method, password): (&'static str, &str),
        target: SocketAddr,
        domain: Option<&str>,
    ) -> Self {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let node = Node {
            name: "test-ss2022-shared".into(),
            address: addr.ip().to_string(),
            port: addr.port(),
            outbound: honk_config::node::OutboundConfig::Shadowsocks(
                honk_config::node::ShadowsocksConfig {
                    encryption: Some(method.into()),
                    password: Some(password.into()),
                    ..Default::default()
                },
            ),
            ..Default::default()
        };
        let transport = Arc::new(
            ShadowsocksHandler::udp_transport(&node, target, domain, STEP_2022)
                .await
                .unwrap(),
        );
        Self {
            server,
            peer: Peer2022::new(method),
            transport,
        }
    }

    async fn send(&self, to: SocketAddr, payload: &[u8]) {
        self.transport
            .send_to(to, None, payload, false, None)
            .await
            .unwrap();
    }

    async fn server_recv(&self) -> (SocketAddr, ClientPacket) {
        let mut buf = vec![0u8; 65536];
        let (n, from) = tokio::time::timeout(STEP_2022, self.server.recv_from(&mut buf))
            .await
            .expect("server datagram")
            .unwrap();
        (from, self.peer.open(&buf[..n]))
    }

    async fn forward(&self, client: SocketAddr, packet: Vec<u8>) {
        self.server.send_to(&packet, client).await.unwrap();
    }

    async fn client_recv(&self) -> (Vec<u8>, SocketAddr) {
        let mut buf = vec![0u8; 65536];
        let (n, from) = tokio::time::timeout(STEP_2022, self.transport.recv_packet(&mut buf))
            .await
            .expect("client datagram")
            .unwrap();
        (buf[..n].to_vec(), from)
    }
}

/// Every destination of a client source rides one SS2022 session: one
/// client session id, one strictly increasing packet counter, one server
/// replay window; replies return the authenticated inner peer.
#[tokio::test]
async fn udp_2022_one_session_serves_every_destination() {
    for method in METHODS_2022 {
        let a: SocketAddr = "198.51.100.1:5300".parse().unwrap();
        let b: SocketAddr = "[2001:db8::2]:5353".parse().unwrap();
        let c: SocketAddr = "203.0.113.9:4000".parse().unwrap();
        let c6: SocketAddr = "[2001:db8::9]:9".parse().unwrap();
        let shared = Shared2022::new(method, a, None).await;

        shared.send(a, b"to-a").await;
        shared.send(b, b"to-b").await;
        shared.send(a, b"").await;
        shared.send(b, b"to-b2").await;
        let mut first = None;
        for (index, (to, payload)) in [
            (a, &b"to-a"[..]),
            (b, &b"to-b"[..]),
            (a, &b""[..]),
            (b, &b"to-b2"[..]),
        ]
        .into_iter()
        .enumerate()
        {
            let (from, packet) = shared.server_recv().await;
            let (session, outer) = *first.get_or_insert((packet.session_id, from));
            assert_eq!(packet.session_id, session, "{}: one session id", method.0);
            assert_eq!(from, outer, "{}: one outer source", method.0);
            assert_eq!(packet.packet_id, index as u64, "{}: counter", method.0);
            assert_eq!(packet.rest, [addr_v4_v6(to), payload.to_vec()].concat());
        }
        let (session, client) = first.unwrap();

        // Unsolicited peers, then the contacted ones, share one server window.
        let reply = |pid: u64, addr: &[u8], payload: &[u8]| {
            shared
                .peer
                .seal(session, SERVER_SESSION, pid, addr, payload)
        };
        shared
            .forward(client, reply(0, &addr_v4_v6(c), b"from-c"))
            .await;
        assert_eq!(shared.client_recv().await, (b"from-c".to_vec(), c));
        shared
            .forward(client, reply(1, &addr_v4_v6(c6), b"from-c6"))
            .await;
        assert_eq!(shared.client_recv().await, (b"from-c6".to_vec(), c6));
        shared
            .forward(client, reply(2, &addr_v4_v6(b), b"from-b"))
            .await;
        assert_eq!(shared.client_recv().await, (b"from-b".to_vec(), b));
        shared.forward(client, reply(3, &addr_v4_v6(a), b"")).await;
        assert_eq!(shared.client_recv().await, (Vec::new(), a));

        // A packet id already used for another destination is a replay.
        shared
            .forward(client, reply(3, &addr_v4_v6(b), b"dup"))
            .await;
        shared
            .forward(client, reply(2, &addr_v4_v6(a), b"dup"))
            .await;
        let mapped = vec![
            4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 7, 0x1f, 0x90,
        ];
        shared.forward(client, reply(4, &mapped, b"mapped")).await;
        let expected: SocketAddr = "192.0.2.7:8080".parse().unwrap();
        assert_eq!(shared.client_recv().await, (b"mapped".to_vec(), expected));
    }
}

/// A domain source is the dialed domain and port or it is dropped.
#[tokio::test]
async fn udp_2022_domain_source_projects_only_the_dialed_name() {
    for method in METHODS_2022 {
        let a: SocketAddr = "198.51.100.1:5300".parse().unwrap();
        let c: SocketAddr = "203.0.113.9:4000".parse().unwrap();
        let shared = Shared2022::new(method, a, Some("Example.COM")).await;
        shared.transport.send_packet(b"d").await.unwrap();
        shared
            .transport
            .send_to(a, Some("other.example"), b"o", false, None)
            .await
            .unwrap();
        let (client, first) = shared.server_recv().await;
        assert_eq!(
            first.rest,
            [addr_domain("Example.COM", 5300), b"d".to_vec()].concat()
        );
        let (_, second) = shared.server_recv().await;
        assert_eq!(
            second.rest,
            [addr_v4_v6(a), b"o".to_vec()].concat(),
            "a name other than the dialed one goes out numerically"
        );

        let session = first.session_id;
        let reply = |pid: u64, addr: &[u8], payload: &[u8]| {
            shared
                .peer
                .seal(session, SERVER_SESSION, pid, addr, payload)
        };
        shared
            .forward(client, reply(0, &addr_domain("other.example", 5300), b"x"))
            .await;
        shared
            .forward(client, reply(1, &addr_domain("example.com", 5301), b"x"))
            .await;
        shared
            .forward(
                client,
                reply(2, &addr_domain("example.com", 5300), b"named"),
            )
            .await;
        assert_eq!(shared.client_recv().await, (b"named".to_vec(), a));
        shared
            .forward(client, reply(3, &addr_domain("other.example", 5300), b"x"))
            .await;
        shared
            .forward(client, reply(4, &addr_v4_v6(c), b"after"))
            .await;
        assert_eq!(shared.client_recv().await, (b"after".to_vec(), c));
    }
}

/// Bad frames each drop only their datagram, and a frame whose address fails
/// to decode leaves its packet id unspent.
#[tokio::test]
async fn udp_2022_bad_frames_drop_only_the_datagram() {
    for method in METHODS_2022 {
        let a: SocketAddr = "198.51.100.1:5300".parse().unwrap();
        let shared = Shared2022::new(method, a, None).await;
        shared.send(a, b"hello").await;
        let (client, first) = shared.server_recv().await;
        let session = first.session_id;
        let now = unix_timestamp();
        let good = [addr_v4_v6(a), b"genuine".to_vec()].concat();
        let seal = |header, ts, sid, pid, padding: &[u8], rest: &[u8]| {
            shared
                .peer
                .seal_raw(header, ts, sid, SERVER_SESSION, pid, padding, rest)
        };

        let frames = [
            vec![0u8; 8],
            seal(0, now, session, 0, &[], &good),
            seal(1, now - 100, session, 0, &[], &good),
            seal(1, now, session ^ 1, 0, &[], &good),
            // No address at all.
            seal(1, now, session, 0, &[], &[]),
            seal(1, now, session, 0, &[], &[5, 1, 2, 3, 4, 5, 6, 7]),
            seal(1, now, session, 0, &[], &[3, 0, 0, 53]),
            seal(1, now, session, 0, &[], &[3, 2, 0xff, 0xfe, 0, 53, 1]),
            {
                let mut frame = seal(1, now, session, 0, &[], &good);
                *frame.last_mut().unwrap() ^= 1;
                frame
            },
        ];
        for frame in frames {
            shared.forward(client, frame).await;
        }
        // Packet id 0 was never spent by any of the failures above.
        shared
            .forward(client, seal(1, now, session, 0, &[], &good))
            .await;
        assert_eq!(
            shared.client_recv().await,
            (b"genuine".to_vec(), a),
            "{}",
            method.0
        );
    }
}

/// The largest datagram that fits one UDP packet crosses both ways; one
/// byte more is refused without hurting the session.
#[tokio::test]
async fn udp_2022_max_size_boundary() {
    for method in METHODS_2022 {
        let a: SocketAddr = "198.51.100.1:5300".parse().unwrap();
        let shared = Shared2022::new(method, a, None).await;
        let up = vec![0x5a; 65507 - shared.peer.client_overhead()];
        shared.send(a, &up).await;
        let (client, packet) = shared.server_recv().await;
        assert_eq!(packet.rest[7..], up[..]);

        let down = vec![0xa5; 65507 - shared.peer.server_overhead()];
        shared
            .forward(
                client,
                shared
                    .peer
                    .seal(packet.session_id, SERVER_SESSION, 0, &addr_v4_v6(a), &down),
            )
            .await;
        assert_eq!(shared.client_recv().await, (down, a));

        let error = shared
            .transport
            .send_to(a, None, &vec![0; up.len() + 1], false, None)
            .await
            .unwrap_err();
        assert_eq!(
            crate::proxy::io_packet_rejection(&error),
            Some(crate::proxy::PacketRejection::InvalidSize),
            "a socket size refusal is local, not a dead tunnel"
        );
        shared.send(a, b"alive").await;
        let (_, alive) = shared.server_recv().await;
        assert_eq!(alive.rest[7..], b"alive"[..]);
        assert_eq!(alive.packet_id, 2, "a refused send still spends a counter");
    }
}
