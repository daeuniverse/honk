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

pub(crate) async fn quic_handshake_probe(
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
    shared.close(0, b"probe");
    let _ = cancel
        .run(tokio::time::timeout(Duration::from_secs(2), run))
        .await;
    Ok(measured)
}
