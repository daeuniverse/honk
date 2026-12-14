use super::*;
use honk_netstack::{Config, FlowId, GsoTx, Stack};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::net::UnixDatagram;

const DATA: &[u8] = b"two borrowed slices on one record";

fn flow_id() -> FlowId {
    let now = Instant::now();
    let mut cfg = Config::new([1; 32]);
    cfg.local_v4 = Some(Ipv4Addr::LOCALHOST);
    Stack::new(cfg, now)
        .tcp_connect(now, "192.0.2.2:443".parse().unwrap())
        .unwrap()
}

fn reseal_v4(packet: &mut [u8]) {
    let ihl = usize::from(packet[0] & 15) * 4;
    let len = packet.len() as u16;
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    packet[10..12].fill(0);
    let sum = wire::checksum::checksum(&packet[..ihl]);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
}

fn tcp_packet(ipv6: bool, options: bool) -> (Vec<u8>, usize, u16) {
    let (src, dst): (IpAddr, IpAddr) = if ipv6 {
        (
            "2001:db8::1".parse().unwrap(),
            "2001:db8::2".parse().unwrap(),
        )
    } else {
        ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap())
    };
    let header = wire::tcp::Header {
        src_port: 80,
        dst_port: 40000,
        seq: 1,
        ack: 1,
        flags: wire::tcp::ACK,
        window: 4096,
        urgent: 0,
        options: wire::tcp::Options {
            timestamps: options.then_some((9, 3)),
            ..Default::default()
        },
    };
    let mut packet = vec![0; 256];
    let n = wire::tcp::emit_packet(&mut packet, src, dst, &header, [DATA, &[]]).unwrap();
    packet.truncate(n);
    let mut start = wire::ip_header_len(ipv6);
    if !ipv6 && options {
        packet.splice(start..start, [1, 1, 1, 0]);
        start += 4;
        packet[0] = 0x46;
        reseal_v4(&mut packet);
    }
    let seed =
        wire::checksum::Checksum::pseudo(src, dst, wire::PROTO_TCP, packet.len() - start).fold();
    (packet, start, seed)
}

fn check_record(
    pair: &(UnixDatagram, UnixDatagram),
    packet: &[u8],
    end: usize,
    tx: Transmit,
    fast: bool,
) {
    let (hdr, data) = packet.split_at(end);
    let expected = vnet_header_iov(hdr, packet.len(), tx).unwrap();
    let (a, b) = data.split_at(data.len() / 2);
    let parts = [a, b];
    let before = TCP_SCATTER_HEADERS.get();
    write_packet_iov::<true>(
        pair.0.as_raw_fd(),
        hdr,
        if data.is_empty() { &[] } else { &parts },
        tx,
    )
    .unwrap();
    let mut record = [0u8; 2048];
    let n = pair.1.recv(&mut record).unwrap();
    assert_eq!(&record[..VNET_BYTES], &expected);
    assert_eq!(&record[VNET_BYTES..n], packet);
    assert_eq!(
        TCP_SCATTER_HEADERS.get() - before,
        usize::from(fast),
        "TCP scatter did not use its checked fast path, or a fallback used it"
    );
}

#[test]
fn tcp_scatter_dispatch_matches_the_validated_wire_header() {
    let pair = UnixDatagram::pair().unwrap();
    let id = flow_id();
    for ipv6 in [false, true] {
        for options in [false, true] {
            let (mut packet, start, seed) = tcp_packet(ipv6, options);
            let end = packet.len() - DATA.len();
            let full = Transmit {
                flow: Some(id),
                ..tx(packet.len())
            };
            check_record(&pair, &packet, end, full, true);
            check_record(&pair, &packet, packet.len(), full, false);
            packet[start + 16..start + 18].copy_from_slice(&seed.to_be_bytes());
            let partial = Transmit {
                csum: TxCsum::Partial {
                    start: start as u16,
                    offset: 16,
                },
                ..full
            };
            let tso = Transmit {
                gso: Some(GsoTx {
                    kind: GsoKind::Tcp,
                    size: 8,
                    hdr_len: end as u16,
                }),
                ..partial
            };
            check_record(&pair, &packet, end, partial, true);
            check_record(&pair, &packet, end, tso, true);
            check_record(&pair, &packet, end, Transmit { flow: None, ..tso }, false);
            if ipv6 {
                packet[6] = 60;
                packet.splice(40..40, [wire::PROTO_TCP, 0, 0, 0, 0, 0, 0, 0]);
                let n = packet.len();
                packet[4..6].copy_from_slice(&((n - 40) as u16).to_be_bytes());
                let tx = Transmit {
                    len: n,
                    csum: TxCsum::Partial {
                        start: 48,
                        offset: 16,
                    },
                    ..full
                };
                check_record(&pair, &packet, end + 8, tx, false);
            }
        }
    }
}

#[test]
fn non_tcp_offloads_and_fragments_use_the_general_validator() {
    let pair = UnixDatagram::pair().unwrap();
    let id = flow_id();
    for v6 in [false, true] {
        let mut packet = datagram(v6, DATA);
        let start = wire::ip_header_len(v6);
        let end = start + 8;
        let full = Transmit {
            flow: Some(id),
            ..tx(packet.len())
        };
        check_record(&pair, &packet, end, full, false);
        let ip = wire::parse_ip(&packet).unwrap();
        let seed =
            wire::checksum::Checksum::pseudo(ip.src, ip.dst, wire::PROTO_UDP, packet.len() - start)
                .fold();
        packet[start + 6..start + 8].copy_from_slice(&seed.to_be_bytes());
        check_record(
            &pair,
            &packet,
            end,
            Transmit {
                csum: TxCsum::Partial {
                    start: start as u16,
                    offset: 6,
                },
                gso: Some(GsoTx {
                    kind: GsoKind::UdpL4,
                    size: 8,
                    hdr_len: end as u16,
                }),
                ..full
            },
            false,
        );
        let mut ctrl = vec![0; 1500];
        let now = Instant::now();
        let mut cfg = Config::new([3; 32]);
        cfg.mtu = 1280;
        cfg.mode = honk_netstack::Mode::Transparent {
            exclude: Default::default(),
        };
        let mut stack = Stack::new(cfg, now);
        let quote = datagram(v6, DATA);
        let n = stack
            .udp_refuse(
                now,
                honk_netstack::UdpRefuse::PortUnreachable,
                &quote,
                &mut ctrl,
            )
            .unwrap()
            .unwrap();
        check_record(&pair, &ctrl[..n], end, Transmit { len: n, ..full }, false);
        let (a, b) = if v6 {
            ("[2001:db8::1]:53", "[2001:db8::2]:1000")
        } else {
            ("192.0.2.1:53", "192.0.2.2:1000")
        };
        let n = stack
            .udp_send_from(
                a.parse().unwrap(),
                b.parse().unwrap(),
                &[5; 3000],
                &mut ctrl,
            )
            .unwrap();
        check_record(
            &pair,
            &ctrl[..n],
            start + usize::from(v6) * 8,
            Transmit { len: n, ..full },
            false,
        );
    }
}

#[test]
fn invalid_tcp_scatter_never_reaches_the_device() {
    let (writer, reader) = UnixDatagram::pair().unwrap();
    reader.set_nonblocking(true).unwrap();
    let id = flow_id();
    for v6 in [false, true] {
        let (packet, start, _) = tcp_packet(v6, true);
        let (hdr, data) = packet.split_at(packet.len() - DATA.len());
        let full = Transmit {
            flow: Some(id),
            ..tx(packet.len())
        };
        let partial = Transmit {
            csum: TxCsum::Partial {
                start: start as u16,
                offset: 16,
            },
            ..full
        };
        let gso = GsoTx {
            kind: GsoKind::Tcp,
            size: 8,
            hdr_len: hdr.len() as u16,
        };
        let reject = |header: &[u8], tx| {
            assert_eq!(
                write_packet_iov::<true>(writer.as_raw_fd(), header, &[data], tx)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            )
        };
        for invalid in [
            Transmit {
                len: full.len + 1,
                ..full
            },
            Transmit {
                csum: TxCsum::Partial {
                    start: 0,
                    offset: 16,
                },
                ..full
            },
            Transmit {
                csum: TxCsum::Partial {
                    start: start as u16,
                    offset: 6,
                },
                ..full
            },
            Transmit {
                gso: Some(gso),
                ..full
            },
            Transmit {
                gso: Some(GsoTx {
                    kind: GsoKind::UdpL4,
                    ..gso
                }),
                ..partial
            },
            Transmit {
                gso: Some(GsoTx { size: 0, ..gso }),
                ..partial
            },
            Transmit {
                gso: Some(GsoTx {
                    size: data.len() as u16,
                    ..gso
                }),
                ..partial
            },
            Transmit {
                gso: Some(GsoTx { hdr_len: 0, ..gso }),
                ..partial
            },
        ] {
            reject(hdr, invalid);
        }
        reject(&hdr[..hdr.len() - 1], partial);
        let mut bad = hdr.to_vec();
        bad[start + 12] = 0x40;
        reject(&bad, full);
        bad[start + 12] = 0xf0;
        reject(&bad, full);
        if !v6 {
            let mut bad = hdr.to_vec();
            bad[10] ^= 1;
            reject(&bad, full);
        }
    }
    assert_eq!(
        reader.recv(&mut [0; 8]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}
