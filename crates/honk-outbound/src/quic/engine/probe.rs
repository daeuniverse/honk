use super::{
    config::QuicClientConfig,
    driver::{Admission, Driver},
    error::ConnectionError,
    io::{DriverIo, PacketTransportIo},
};
use crate::{
    alive::{HealthCheckError, ProbeCancellation, ProbeMeasurement},
    proxy::{PacketTransport, io_packet_rejection},
};
use anyhow::Context as _;
use std::{
    net::SocketAddr,
    pin::pin,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

pub async fn quic_handshake_probe(
    transport: Arc<dyn PacketTransport>,
    target: SocketAddr,
    config: Arc<QuicClientConfig>,
    timeout: Duration,
    cancel: ProbeCancellation,
) -> anyhow::Result<ProbeMeasurement> {
    if cancel.is_cancelled() {
        return Err(HealthCheckError::Stopped.into());
    }
    let io = PacketTransportIo::new(transport, target, false)?;
    let start = Instant::now();
    let driver = Driver::new(DriverIo::Packet(io), target, config, Admission::default())?;
    let shared = driver.shared();
    let mut run = pin!(driver.run());
    let result = cancel.run(tokio::time::timeout(timeout, async {
        tokio::select! {
            r = shared.handshake() => r,
            () = &mut run => Err(shared.core.lock().close_reason().cloned().unwrap_or(ConnectionError::LocallyClosed)),
        }
    })).await.ok_or(HealthCheckError::Stopped)?.context("QUIC handshake timeout")?;
    result.map_err(|e| {
        if let ConnectionError::CarrierLost(cause) = &e
            && let Some(r) = io_packet_rejection(cause)
        {
            return anyhow::Error::new(r);
        }
        anyhow::Error::new(e)
    })?;
    let measured = ProbeMeasurement {
        latency: start.elapsed(),
        observed_at: SystemTime::now(),
    };
    // A client can finish TLS before its Finished flight has left the socket. A 1-RTT
    // close sent immediately can then be unreadable to the peer. Do not add the
    // confirmation RTT to the measurement or extend the existing cleanup budget.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let confirmed = async {
        loop {
            let mut progress = pin!(shared.protocol_progress.notified());
            progress.as_mut().enable();
            {
                let core = shared.core.lock();
                if core.conn.is_handshake_confirmed() || core.close_reason().is_some() {
                    break;
                }
            }
            progress.await;
        }
    };
    let _ = cancel.run(async {
        tokio::select! { () = &mut run => return, _ = tokio::time::timeout_at(deadline, confirmed) => () }
        shared.close(0, b"probe");
        let _ = tokio::time::timeout_at(deadline, &mut run).await;
    }).await;
    Ok(measured)
}
