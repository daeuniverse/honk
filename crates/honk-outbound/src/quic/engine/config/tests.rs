use super::*;
use crate::quic::engine::testutil::{CLIENT, Peer, Pipe, SERVER, config, skip, tls};

impl PacketMtu {
    pub(in crate::quic::engine) fn symmetric(size: u16) -> Self {
        Self {
            send: size,
            recv: size,
        }
    }
}

fn advertised(cfg: &Arc<QuicClientConfig>, packet_mtu: Option<PacketMtu>) -> u64 {
    let client = cfg
        .connect(
            &quiche::ConnectionId::from_ref(b"client01"),
            CLIENT,
            SERVER,
            packet_mtu,
            &Default::default(),
        )
        .unwrap();
    let mut pipe = Pipe::with_client(client, &mut Peer::new());
    pipe.handshake().unwrap();
    // A path has no discovered MTU until a probe has been acknowledged.
    if cfg.max_udp_payload_size == 1252 {
        for _ in 0..100 {
            pipe.turn();
        }
        assert_eq!(
            pipe.client.stats().sent_pmtud_probes > 0,
            packet_mtu.is_none() && cfg.discover_pmtu
        );
    }
    pipe.server
        .peer_transport_params()
        .unwrap()
        .max_udp_payload_size
}

#[test]
fn packet_override_restores_direct_advertisement() {
    for disable_pmtud in [false, true] {
        let cfg = config(
            tls("restore-budget", "localhost", skip()),
            TransportOptions {
                disable_pmtud,
                ..Default::default()
            },
        );
        assert_eq!(cfg.discover_pmtu, !disable_pmtud);
        assert_eq!(cfg.max_udp_payload_size, 1252);
        assert_eq!(advertised(&cfg, Some(PacketMtu::symmetric(1200))), 1200);
        assert_eq!(
            advertised(
                &cfg,
                Some(PacketMtu {
                    send: 1252,
                    recv: 1452
                })
            ),
            1452
        );
        assert_eq!(
            advertised(&cfg, None),
            65_527,
            "direct RX after packet connect"
        );
        let rejected = cfg.with_packet_wire(PacketMtu::symmetric(1201), |_| {
            Err::<(), _>(quiche::Error::InvalidState)
        });
        assert_eq!(rejected, Err(quiche::Error::InvalidState));
        assert_eq!(advertised(&cfg, None), 65_527);
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            cfg.with_packet_wire(PacketMtu::symmetric(1202), |_| {
                panic!("unwind during connection setup")
            });
        }));
        assert!(unwind.is_err());
        assert_eq!(advertised(&cfg, None), 65_527);
    }
}

#[test]
fn explicit_budget_limits_both_directions_and_salt_fits() {
    for (mtu, obfuscated, send, recv) in [
        (None, false, 1252, 65_527),
        (None, true, 1252, 65_519),
        (Some(1200), true, 1200, 1200),
        (Some(1350), false, 1350, 1350),
        (Some(65_527), true, 65_519, 65_519),
        (Some(65_527), false, 65_527, 65_527),
        (Some(1100), false, 1200, 1200),
    ] {
        let cfg = config(
            tls("explicit-budget", "localhost", skip()),
            TransportOptions {
                max_udp_payload_size: mtu,
                obfuscated,
                ..Default::default()
            },
        );
        assert_eq!(cfg.max_udp_payload_size, send);
        assert_eq!(advertised(&cfg, None), recv);
        let disabled = config(
            tls("disable-pmtud", "localhost", skip()),
            TransportOptions {
                max_udp_payload_size: mtu,
                obfuscated,
                disable_pmtud: true,
                ..Default::default()
            },
        );
        assert!(!disabled.discover_pmtu);
        assert_eq!(disabled.gso_enabled, cfg.gso_enabled);
        assert_eq!(disabled.max_udp_payload_size, send);
        assert_eq!(advertised(&disabled, None), recv);
        if mtu == Some(1100) {
            let error = cfg
                .connect(
                    &quiche::ConnectionId::from_ref(b"client01"),
                    CLIENT,
                    SERVER,
                    cfg.wire_budget.map(PacketMtu::symmetric),
                    &Default::default(),
                )
                .err()
                .expect("raw packet budget must reject an undersized Initial");
            assert_eq!(
                error.downcast_ref(),
                Some(&crate::proxy::PacketRejection::InvalidSize)
            );
        }
    }
}
