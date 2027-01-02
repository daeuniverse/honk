use super::*;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn truncated_kernel_fields_remain_unknown_instead_of_zero_measurements() {
    // SAFETY: the Linux TCP_INFO ABI consists entirely of integer fields.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    info.tcpi_state = 1;
    info.tcpi_rtt = 40_000;
    info.tcpi_snd_mss = 308;
    info.tcpi_advmss = 1460;
    info.tcpi_bytes_acked = 16384;
    info.tcpi_data_segs_out = 64;
    info.tcpi_total_retrans = 4;
    info.tcpi_bytes_retrans = 4096;
    info.tcpi_bytes_sent = 65536;
    info.tcpi_bytes_received = 8192;
    let now = Instant::now();
    let truncated = |offset| sample_from_info(&info, offset + 3, now);
    assert!(
        truncated(std::mem::offset_of!(libc::tcp_info, tcpi_snd_mss))
            .snd_mss
            .is_none()
    );
    assert!(
        truncated(std::mem::offset_of!(libc::tcp_info, tcpi_advmss))
            .advmss
            .is_none()
    );
    let short = sample_from_info(
        &info,
        std::mem::offset_of!(libc::tcp_info, tcpi_bytes_acked) + 7,
        now,
    );
    assert_eq!(short.rtt, Some(Duration::from_millis(40)));
    assert_eq!(short.lost, Some(4));
    assert_eq!((short.snd_mss, short.advmss), (Some(308), Some(1460)));
    assert!(short.acknowledged.is_none());
    assert!(short.transmitted.is_none());
    assert!(short.tx_bytes.is_none());
    assert!(short.lost_bytes.is_none());
    let tail = sample_from_info(
        &info,
        std::mem::offset_of!(libc::tcp_info, tcpi_bytes_retrans) + 7,
        now,
    );
    assert_eq!(tail.tx_bytes, Some(65536));
    assert!(tail.lost_bytes.is_none());
    info.tcpi_state = 7;
    let closed = sample_from_info(&info, std::mem::size_of_val(&info), now);
    assert!(closed.acknowledged.is_none());
    assert!(closed.rtt.is_none());
}

#[tokio::test]
async fn observed_tcp_loopback_preserves_cancelled_reads_payload_and_half_close() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let quality = Arc::new(TransportQuality::default());
        quality.enable();
        let mut observed = quality
            .clone()
            .scope(async { ObservedTcp::new(socket) })
            .await;
        observed.activate();
        let mut output = [0u8; 8192];
        assert!(
            tokio::time::timeout(Duration::from_millis(10), observed.read_exact(&mut output))
                .await
                .is_err()
        );
        tokio::time::sleep(Duration::from_millis(1001)).await;
        peer.write_all(&[42; 8192]).await.unwrap();
        observed.read_exact(&mut output).await.unwrap();
        assert_eq!(output, [42; 8192]);
        observed.write_all(&[17; 8192]).await.unwrap();
        observed.flush().await.unwrap();
        peer.read_exact(&mut output).await.unwrap();
        assert_eq!(output, [17; 8192]);
        let sample = read_sample(&observed.inner, Instant::now());
        assert!(sample.rtt.is_some_and(|rtt| !rtt.is_zero()));
        assert!(sample.rx_bytes.is_none_or(|bytes| bytes >= 8192));
        assert!(sample.tx_bytes.is_none_or(|bytes| bytes >= 8192));
        assert!(quality.snapshot().iter().all(Option::is_none));
        observed.shutdown().await.unwrap();
        assert_eq!(peer.read(&mut output).await.unwrap(), 0);
        peer.write_all(b"after-half-close").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut remaining = Vec::new();
        observed.read_to_end(&mut remaining).await.unwrap();
        assert_eq!(remaining, b"after-half-close");
    })
    .await
    .unwrap();
}

#[test]
fn t1a_pressure_dispatches_one_ipv6_episode() {
    use crate::transport_quality::PressureReason;
    let quality = Arc::new(TransportQuality::default());
    quality.enable();
    let mut pressure = TcpPressure {
        sampler: Some(CarrierSampler::new(quality.clone(), true)),
        last_sample: None,
    };
    let mailbox = pressure.mailbox();
    let start = Instant::now();
    for sec in 0..=3 {
        let at = start + Duration::from_secs(sec);
        let published = pressure.publish(&mailbox, at, || CarrierSample {
            tx_bytes: Some(sec * 8192),
            acknowledged: Some(sec * 8192),
            snd_mss: Some(300),
            advmss: Some(1440),
            ..unknown_sample(at)
        });
        assert_eq!(published, sec == 3);
    }
    assert!(!quality.has_pending());
    std::thread::scope(|s| s.spawn(|| mailbox.dispatch()).join().unwrap());
    let [None, Some(event)] = quality.snapshot() else {
        panic!("expected IPv6 only")
    };
    assert_eq!(event.reason, PressureReason::Loss);
    assert_eq!(event.observed_at, start + Duration::from_secs(3));
    assert!(quality.take_pending());
    mailbox.dispatch();
    assert!(!quality.take_pending());
    // A duplicate report could be masked by the sink's 30 s deduplication.
    let next = start + Duration::from_secs(4);
    assert!(!pressure.publish(&mailbox, next, || unknown_sample(next)));
    assert_eq!(pressure.last_sample, Some(next));
}
