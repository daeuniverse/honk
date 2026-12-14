use super::*;
use honk_netstack::TxCsum;

#[test]
fn registered_frame_prefix_covers_vlan_padding_reuse_and_exact_cq() {
    let budget = MemoryBudget::new(1 << 20);
    let mut port = fake::<()>(config(), &budget);
    port.tx_registration = TxRegistration::Registered;
    let base = ((port.config.rx_frames + port.config.control_frames) * FRAME_SIZE) as u64;
    for l2 in [14, 18, 22] {
        for (start, offset) in [(20u16, 16u16), (40, 6)] {
            for writer in 0..3 {
                for csum in [TxCsum::Partial { start, offset }, TxCsum::Full] {
                    let len = l2 + usize::from(start + offset) + 3;
                    let frame = TxFrame {
                        len,
                        l2_len: l2,
                        csum,
                    };
                    let index = port.tx_producer;
                    let store = |p: &mut [u8]| p.fill(0xc5);
                    match writer {
                        0 => port
                            .transmit_with(TxClass::Bulk, frame, (), |_, parts| {
                                store(parts[0]);
                                Ok(())
                            })
                            .unwrap(),
                        1 => assert!(
                            port.transmit_generated(TxClass::Bulk, len, |p| {
                                store(p);
                                Ok(Some((frame, ())))
                            })
                            .unwrap()
                        ),
                        _ => port
                            .transmit_generated_burst(TxClass::Bulk, len, 1, |frames, sink| {
                                store(frames[0]);
                                sink.publish(frame, ())
                            })
                            .unwrap(),
                    }
                    let desc = port.rings.tx.as_ref().unwrap().read(index);
                    assert_eq!((desc.addr, desc.len), (base + 32, len.max(60) as u32));
                    let mut expected = [0u8; 32];
                    if csum != TxCsum::Full {
                        expected[..8].copy_from_slice(&2u64.to_ne_bytes());
                        expected[8..10].copy_from_slice(&(l2 as u16 + start).to_ne_bytes());
                        expected[10..12].copy_from_slice(&offset.to_ne_bytes());
                    }
                    assert_eq!(desc.options, if csum == TxCsum::Full { 0 } else { 2 });
                    assert_eq!(port.umem.frame(base, 32).unwrap(), expected);
                    let bytes = port.umem.frame(desc.addr, len.max(60)).unwrap();
                    assert!(
                        bytes[..len].iter().all(|&b| b == 0xc5)
                            && bytes[len..].iter().all(|&b| b == 0)
                    );
                    port.rings.tx.as_mut().unwrap().publish_consumer(index + 1);
                    port.rings.cq.write(index, desc.addr);
                    port.rings.cq.publish_producer(index + 1);
                    assert_eq!(
                        port.complete(|owners| assert_eq!(owners.len(), 1)).unwrap(),
                        1
                    );
                }
            }
        }
    }
    assert_eq!(port.counters().submitted, port.counters().completed);
    let n = port.cq_consumer;
    port.rings.cq.write(n, base + 32);
    port.rings.cq.publish_producer(n + 1);
    assert!(port.complete(|owners| assert!(owners.is_empty())).is_err());
}

#[test]
fn partial_refused_before_submission_and_bad_cq_retains_owner() {
    assert!(tx_metadata_fits(4042, 22));
    assert!(!tx_metadata_fits(4043, 22));
    assert!(!tx_metadata_fits(1500, usize::MAX));
    for (m, len, l2, start) in [
        (false, 100, 14, 20u16),
        (true, 5000, 14, 20),
        (true, 50, 22, 40),
        (true, 128, 22, u16::MAX),
    ] {
        let budget = MemoryBudget::new(1 << 20);
        let mut limits = config();
        limits.bulk_frames = 4;
        limits.ring_size = 8;
        let mut port = fake::<()>(limits, &budget);
        port.mtu = 9000;
        port.scatter_gather = true;
        if m {
            port.tx_registration = TxRegistration::Registered;
        }
        let frame = TxFrame {
            len,
            l2_len: l2,
            csum: TxCsum::Partial { start, offset: 16 },
        };
        assert!(
            port.transmit_with(TxClass::Bulk, frame, (), |_, _| panic!(
                "invalid packet was materialized"
            ))
            .is_err()
        );
        assert_eq!(port.rings().tx_producer, 0);
        assert_eq!(port.counters().submitted, 0);
    }
    for error in [0, 1, 31, 33] {
        let budget = MemoryBudget::new(1 << 20);
        let mut port = fake::<()>(config(), &budget);
        port.tx_registration = TxRegistration::Registered;
        port.transmit(TxClass::Bulk, &[1; 14], &[2; 35], ())
            .unwrap();
        let desc = port.rings.tx.as_ref().unwrap().read(0);
        port.rings.tx.as_mut().unwrap().publish_consumer(1);
        port.rings.cq.write(
            0,
            if error == 0 {
                0
            } else {
                desc.addr - 32 + error
            },
        );
        port.rings.cq.publish_producer(1);
        assert!(port.complete(|owners| assert!(owners.is_empty())).is_err());
        assert_eq!(port.counters().completed, 0);
        assert_eq!(port.outstanding().count(), 1);
    }
}

#[test]
#[ignore = "requires a disposable virtme guest private netns, ip, ethtool and Python"]
fn kernel_veth_copy_tx_metadata_wire() {
    use std::{
        fs,
        io::{BufRead, BufReader},
        os::unix::fs::MetadataExt,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    assert!(
        fs::read_to_string("/proc/cmdline")
            .unwrap()
            .split_whitespace()
            .any(|x| x.starts_with("virtme."))
    );
    assert_eq!(
        fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap()
            .trim(),
        std::env::var("HONK_CI_EXPECTED_KERNEL").unwrap()
    );
    assert_ne!(
        fs::metadata("/proc/1/ns/net").unwrap().ino(),
        fs::metadata("/proc/self/ns/net").unwrap().ino()
    );
    fn command(program: &str, args: &[&str]) -> String {
        let out = Command::new(program).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }
    command(
        "ip",
        &[
            "link",
            "add",
            "a5tx",
            "address",
            "02:00:00:00:00:01",
            "type",
            "veth",
            "peer",
            "name",
            "a5peer",
            "address",
            "02:00:00:00:00:02",
        ],
    );
    struct Link;
    impl Drop for Link {
        fn drop(&mut self) {
            let _ = Command::new("ip").args(["link", "del", "a5tx"]).status();
        }
    }
    let _link = Link;
    for link in ["a5tx", "a5peer"] {
        command("ip", &["link", "set", link, "up"]);
    }
    command("ethtool", &["-K", "a5tx", "tx", "off"]);
    assert!(
        command("ethtool", &["-k", "a5tx"])
            .lines()
            .any(|row| row.starts_with("tx-checksumming: off"))
    );
    let info = crate::device::DeviceInfo::discover("a5tx").unwrap();
    assert!(!info.tx_checksum);
    let budget = MemoryBudget::new(4 << 20);
    let mut port = Port::<()>::open_device(
        info.ifindex,
        0,
        BindMode::Copy,
        config(),
        1500,
        false,
        0,
        TxChecksumRequest::CopyWitness,
        &budget,
    )
    .unwrap();
    assert!(!port.zerocopy());
    assert_eq!(port.tx_registration(), TxRegistration::Registered);
    let mut peer = Command::new("python3")
        .args(["-IBu", "-c", include_str!("txmd_peer.py")])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut rows = 0;
    let mut partials = 0;
    for line in BufReader::new(peer.stdout.take().unwrap()).lines() {
        let line = line.unwrap();
        let v: Vec<_> = line.split_whitespace().collect();
        if v[0] == "VERIFIED" {
            assert_eq!(v[1].parse::<usize>().unwrap(), rows);
            break;
        }
        let l2_len = v[0].parse().unwrap();
        let start = v[1].parse::<u16>().unwrap();
        let offset = v[2].parse().unwrap();
        let (pairs, remainder) = v[3].as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty());
        let bytes: Vec<u8> = pairs
            .iter()
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect();
        let frame = TxFrame {
            len: bytes.len(),
            l2_len,
            csum: if start != 0 {
                TxCsum::Partial { start, offset }
            } else {
                TxCsum::Full
            },
        };
        let index = port.tx_producer;
        match rows % 3 {
            0 => port
                .transmit_with(TxClass::Bulk, frame, (), |_, p| {
                    p[0].copy_from_slice(&bytes);
                    Ok(())
                })
                .unwrap(),
            1 => assert!(
                port.transmit_generated(TxClass::Bulk, bytes.len(), |p| {
                    p.copy_from_slice(&bytes);
                    Ok(Some((frame, ())))
                })
                .unwrap()
            ),
            _ => port
                .transmit_generated_burst(TxClass::Bulk, bytes.len(), 1, |p, sink| {
                    p[0].copy_from_slice(&bytes);
                    sink.publish(frame, ())
                })
                .unwrap(),
        }
        let desc = port.rings.tx.as_ref().unwrap().read(index);
        assert_eq!(desc.addr % FRAME_SIZE as u64, 32);
        assert_eq!(desc.options, if start == 0 { 0 } else { 2 });
        let end = Instant::now() + Duration::from_secs(3);
        while port.complete(|_| {}).unwrap() == 0 {
            assert!(Instant::now() < end, "missing CQ");
            port.kick_outstanding_tx().unwrap();
            std::thread::yield_now();
        }
        rows += 1;
        partials += usize::from(start != 0);
    }
    assert!(peer.wait().unwrap().success());
    assert_eq!((rows, partials), (42, 12));
    assert_eq!(port.outstanding().count(), 0);
    assert_eq!(
        (port.counters().submitted, port.counters().completed),
        (42, 42)
    );
    eprintln!(
        "TXMD_WIRE rows=42 partial=12 full=30 vlan_depths=0,1,2 v4_v6=true tx_checksum_device=off advertised=false registered=32 copy=true submitted=42 completed=42 outstanding=0"
    );
}
