use super::*;
use crate::native_api::diagnostic_dial::{
    DialClassification, bounded, classify_dial_error, pinned_operation,
};
use futures::StreamExt;
use honk_outbound::proxy::{PacketOutbound as _, TcpOutbound as _};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) async fn execute(
    state: &NativeState,
    plan: &mut PreparedPlan,
    deadline: Instant,
    stop: watch::Receiver<bool>,
) -> Result<(), honk_outbound::runtime::RuntimeCleanupError> {
    let mut cleanup = Ok(());
    for skipped in &plan.skipped {
        for &row in &skipped.rows {
            plan.result.results[row].error = Some(
                if plan.context.spec.kind == Kind::TcpConnect && !plan.context.network.is_current()
                {
                    "local_refusal"
                } else {
                    "address_unavailable"
                },
            );
            plan.result.results[row].observed_at = timestamp(skipped.observed_at);
        }
    }
    let context = &plan.context;
    let width = honk_outbound::urltest::urltest_concurrency(&context.registry);
    let group_id = plan
        .result
        .target
        .group_id()
        .map(|id| Uuid::parse_str(id).expect("catalog UUID"));
    // An explicit group URL is private even if its spelling matches the global one.
    let global = context.spec.kind != Kind::Http
        || context
            .group
            .as_deref()
            .and_then(|name| context.manager.group(name))
            .is_none_or(|group| group.check_url.is_none());
    let mut pending = plan.attempts.iter();
    let mut running = futures::stream::FuturesUnordered::new();
    loop {
        while running.len() < width
            && let Some(attempt) = pending.next()
        {
            let stop = stop.clone();
            running.push(async move {
                if *stop.borrow() {
                    return (attempt, Err("cancelled"));
                }
                if Instant::now() >= deadline {
                    return (attempt, Err("not_started"));
                }
                let until = deadline.min(Instant::now() + context.spec.attempt_timeout);
                let outcome = attempt_wire(context, attempt, until, stop).await;
                (attempt, Ok(outcome))
            });
        }
        let Some((attempt, outcome)) = running.next().await else {
            break;
        };
        let candidate = &attempt.candidate;
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(reason) => {
                for &row in &candidate.rows {
                    plan.result.results[row].error = Some(reason);
                    plan.result.results[row].observed_at = timestamp(SystemTime::now());
                }
                continue;
            }
        };
        cleanup = cleanup.and(outcome.cleanup);
        let sample = outcome.sample;
        let completed = outcome.completed;
        let error = outcome.error;
        let warmth = if sample.is_some() {
            if plan.context.spec.kind == Kind::Http && plan.context.spec.warmth == Warmth::Warm {
                "warm"
            } else {
                "cold"
            }
        } else {
            "unknown"
        };
        let observed_at = outcome.observed_at;
        let observation = HealthObservation {
            transport: if candidate.transport == Transport::Tcp {
                HealthTransport::Tcp
            } else {
                HealthTransport::Udp
            },
            purpose: if plan.context.spec.purpose == Purpose::Data {
                HealthPurpose::Data
            } else {
                HealthPurpose::Dns
            },
            measurement: match plan.context.spec.kind {
                Kind::TcpConnect => HealthMeasurement::TcpConnect,
                Kind::Http => HealthMeasurement::HttpHeaders,
                Kind::Dns => HealthMeasurement::DnsRoundTrip,
            },
            ip_version: candidate.family.ip(),
            warmth: match warmth {
                "cold" => HealthWarmth::Cold,
                "warm" => HealthWarmth::Warm,
                _ => HealthWarmth::Unknown,
            },
            state: if sample.is_some() {
                HealthState::Healthy
            } else {
                HealthState::Unavailable
            },
            latency: sample.map(|sample| sample.latency),
            observed_at,
            error,
        };
        // One node sample per physical measurement, independent of member aliases.
        let mut publish = || {
            let node_updated = completed
                && global
                && state
                    .alive_set
                    .complete_probe(&candidate.ticket, None, observation);
            for &index in &candidate.rows {
                let row = &mut plan.result.results[index];
                row.health_updated = if let Some(group_id) = group_id {
                    let context = GroupProbeContext {
                        group_id,
                        member_id: Uuid::parse_str(&row.member_id).expect("catalog member UUID"),
                    };
                    completed
                        && state.alive_set.complete_probe(
                            &candidate.ticket,
                            Some(context),
                            observation,
                        )
                } else {
                    node_updated
                };
                row.state = if sample.is_some() {
                    "healthy"
                } else if completed {
                    "unavailable"
                } else {
                    "unknown"
                };
                row.latency_ms = sample.map(|sample| sample.latency.as_secs_f64() * 1000.0);
                row.warmth = warmth;
                row.error = error;
                row.socket_error = outcome.socket_error;
                row.observed_at = timestamp(observed_at);
            }
        };
        if context.spec.kind != Kind::TcpConnect || !completed {
            publish();
        } else if context.network.with_current(publish).is_err() {
            // No part of an old attempt (including member aliases) can
            // publish into the new network, even after a successful connect.
            for &index in &candidate.rows {
                let row = &mut plan.result.results[index];
                row.error = Some("local_refusal");
                row.observed_at = timestamp(SystemTime::now());
            }
        }
    }
    plan.result.selection_after = planning::selections(
        &plan.context.manager,
        &plan.context.identity,
        plan.context.group.as_deref(),
    );
    plan.result.selection_changed = TransportMap {
        tcp: plan.result.selection_before.tcp != plan.result.selection_after.tcp,
        udp: plan.result.selection_before.udp != plan.result.selection_after.udp,
    };
    cleanup
}

pub(super) struct AttemptOutcome {
    pub(super) sample: Option<ProbeMeasurement>,
    pub(super) completed: bool,
    pub(super) error: Option<&'static str>,
    socket_error: Option<PhysicalSocketError>,
    pub(super) observed_at: SystemTime,
    pub(super) cleanup: Result<(), honk_outbound::runtime::RuntimeCleanupError>,
}
impl AttemptOutcome {
    fn completed(
        result: anyhow::Result<ProbeMeasurement>,
        deadline: Instant,
        cancel: &watch::Receiver<bool>,
    ) -> Self {
        match result {
            Ok(sample) => Self {
                sample: Some(sample),
                completed: true,
                error: None,
                socket_error: None,
                observed_at: sample.observed_at,
                cleanup: Ok(()),
            },
            Err(error) => {
                let class = classify_dial_error(&error, deadline, cancel);
                // `PhysicalSocketError` omits refusals; only the socket's own carries an OS code.
                let refused = error
                    .chain()
                    .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
                    .any(|cause| cause.raw_os_error() == Some(libc::ECONNREFUSED));
                let reason = match class {
                    DialClassification::Cancelled => "cancelled",
                    DialClassification::Deadline => "deadline",
                    DialClassification::ProtocolUnsupported | DialClassification::LocalRefusal => {
                        "local_refusal"
                    }
                    DialClassification::Timeout => "timeout",
                    DialClassification::Failed if refused => "connection_refused",
                    DialClassification::Failed => "probe_failed",
                };
                let completed = matches!(
                    class,
                    DialClassification::Timeout | DialClassification::Failed
                );
                Self {
                    sample: None,
                    completed,
                    error: Some(reason),
                    socket_error: completed
                        .then(|| PhysicalSocketError::extract(error.as_ref()))
                        .flatten(),
                    observed_at: SystemTime::now(),
                    cleanup: Ok(()),
                }
            }
        }
    }
    fn refused() -> Self {
        Self {
            sample: None,
            completed: false,
            error: Some("local_refusal"),
            socket_error: None,
            observed_at: SystemTime::now(),
            cleanup: Ok(()),
        }
    }
}

async fn attempt_wire(
    plan: &Context,
    attempt: &Attempt,
    deadline: Instant,
    cancel: watch::Receiver<bool>,
) -> AttemptOutcome {
    let addr = attempt.addr;
    let candidate = &attempt.candidate;
    if plan.spec.kind == Kind::TcpConnect {
        if !plan.network.is_current() {
            return AttemptOutcome::refused();
        }
        let result = bounded(deadline, cancel.clone(), async {
            let _permit = plan.registry.acquire_dial_permit().await;
            let start = std::time::Instant::now();
            let mut connect = std::pin::pin!(honk_outbound::util::connect_marked_addr(
                addr,
                Some(honk_outbound::util::bypass_mark()),
                deadline.saturating_duration_since(Instant::now()),
            ));
            // A permit may have waited across a network change. Fence each
            // poll through socket admission/connect, never the async wait.
            let socket = std::future::poll_fn(|cx| {
                plan.network.with_current(|| connect.as_mut().poll(cx))?
            })
            .await?;
            let sample = ProbeMeasurement {
                latency: start.elapsed(),
                observed_at: SystemTime::now(),
            };
            drop(socket);
            Ok(sample)
        })
        .await
        .map_err(anyhow::Error::from)
        .and_then(|result| result);
        return AttemptOutcome::completed(result, deadline, &cancel);
    }
    let Some(entry) = plan.proxy_registry.find(candidate.node.protocol()) else {
        return AttemptOutcome::refused();
    };
    let Ok(mut ephemeral) = plan.registry.try_ephemeral_guarded(&candidate.node) else {
        return AttemptOutcome::refused();
    };
    let runtime = ephemeral.runtime();
    let operation = async {
        if plan.spec.kind == Kind::Http {
            let timeout = deadline.saturating_duration_since(Instant::now());
            bounded(
                deadline,
                cancel.clone(),
                honk_outbound::urltest::measure_pinned_http_probe(
                    &runtime,
                    entry,
                    plan.http.as_ref().expect("HTTP plan"),
                    addr,
                    plan.spec.warmth == Warmth::Cold,
                    timeout,
                ),
            )
            .await?
        } else {
            bounded(deadline, cancel.clone(), async {
                let connect_timeout = Duration::from_millis(plan.config.global.connect_timeout_ms)
                    .min(deadline.saturating_duration_since(Instant::now()));
                match candidate.transport {
                    Transport::Tcp => {
                        let mut proxy = entry
                            .dial_runtime(Arc::clone(&runtime), addr, None, connect_timeout)
                            .await?;
                        tcp_dns(proxy.io_mut()).await
                    }
                    Transport::Udp => {
                        let packet = entry.has_packet().then_some(entry).ok_or(
                            honk_outbound::proxy::MissingProtocolHandler(candidate.node.protocol()),
                        )?;
                        let transport = packet
                            .dial_udp_transport_runtime(
                                Arc::clone(&runtime),
                                addr,
                                None,
                                connect_timeout,
                            )
                            .await?;
                        crate::dns::probe::udp_dns_probe(transport.as_ref()).await
                    }
                }
            })
            .await?
        }
    };
    let result =
        pinned_operation(&runtime, &plan.registry, attempt.servers.clone(), operation).await;
    let mut outcome = AttemptOutcome::completed(result, deadline, &cancel);
    drop(runtime);
    // Never cancel this owner boundary: close must drain every factory/driver
    // admitted before the request deadline, even when the HTTP caller is gone.
    outcome.cleanup = ephemeral.close().await;
    outcome
}

async fn tcp_dns<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized>(
    stream: &mut S,
) -> anyhow::Result<ProbeMeasurement> {
    let query = crate::dns::probe::dns_probe_query();
    let start = std::time::Instant::now();
    stream.write_u16(u16::try_from(query.len())?).await?;
    stream.write_all(&query).await?;
    stream.flush().await?;
    let length = usize::from(stream.read_u16().await?);
    let mut response = vec![0; length];
    stream.read_exact(&mut response).await?;
    crate::dns::probe::validate_dns_probe_response(&query, &response)?;
    Ok(ProbeMeasurement {
        latency: start.elapsed(),
        observed_at: SystemTime::now(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn completed_error_survives_later_cancel_and_deadline() {
        let (cancel, receiver) = watch::channel(false);
        let error = anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::ConnectionReset));
        cancel.send_replace(true);
        let outcome = AttemptOutcome::completed(Err(error), Instant::now(), &receiver);
        assert!(outcome.completed);
        assert_eq!(outcome.error, Some("probe_failed"));
    }

    #[test]
    fn ordinary_address_not_available_is_still_a_completed_failure() {
        let (_stop, cancel) = watch::channel(false);
        let outcome = AttemptOutcome::completed(
            Err(std::io::Error::from(std::io::ErrorKind::AddrNotAvailable).into()),
            Instant::now() + DEADLINE,
            &cancel,
        );
        assert!(outcome.completed);
        assert_eq!(outcome.error, Some("probe_failed"));
    }

    #[test]
    fn timeouts_and_refused_connections_are_named_completed_failures() {
        let (_stop, cancel) = watch::channel(false);
        for (error, reason) in [
            (std::io::ErrorKind::TimedOut.into(), "timeout"),
            (
                std::io::Error::from_raw_os_error(libc::ECONNREFUSED),
                "connection_refused",
            ),
            // An error kind alone is not kernel evidence.
            (std::io::ErrorKind::ConnectionRefused.into(), "probe_failed"),
        ] {
            let outcome =
                AttemptOutcome::completed(Err(error.into()), Instant::now() + DEADLINE, &cancel);
            assert!(outcome.completed);
            assert_eq!(outcome.error, Some(reason));
        }
    }

    #[test]
    fn typed_probe_refusals_are_not_completed_health_samples() {
        use honk_outbound::proxy::{MissingProtocolHandler, PacketRejection};

        let (_, receiver) = watch::channel(false);
        for error in [
            anyhow::Error::new(MissingProtocolHandler(
                honk_config::types::NodeProtocol::VLess,
            )),
            anyhow::Error::new(PacketRejection::Capacity),
        ] {
            let outcome = AttemptOutcome::completed(Err(error), Instant::now(), &receiver);
            assert!(!outcome.completed);
            assert_eq!(outcome.error, Some("local_refusal"));
            assert_eq!(outcome.socket_error, None);
        }
    }

    #[tokio::test]
    async fn dns_probes_validate_framed_tcp_and_udp_answers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let tcp = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let size = stream.read_u16().await.unwrap() as usize;
            let mut query = vec![0; size];
            stream.read_exact(&mut query).await.unwrap();
            query[2] |= 0x80;
            stream.write_u16(size as u16).await.unwrap();
            stream.write_all(&query).await.unwrap();
        });
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let sample = tcp_dns(&mut stream).await.unwrap();
        assert!(sample.observed_at <= SystemTime::now());
        tcp.await.unwrap();
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let udp = tokio::spawn(async move {
            let mut query = [0; 512];
            let (size, peer) = server.recv_from(&mut query).await.unwrap();
            query[2] |= 0x80;
            // Echoing the right transaction is insufficient: the question must match.
            query[13] = b'x';
            server.send_to(&query[..size], peer).await.unwrap();
        });
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(address).await.unwrap();
        let transport = honk_outbound::proxy::UdpSocketTransport::new(Arc::new(socket), address);
        assert!(crate::dns::probe::udp_dns_probe(&transport).await.is_err());
        udp.await.unwrap();
    }
}
