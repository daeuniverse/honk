use super::dial::{DialContext, dial_candidates};
use crate::dns::endpoint::DnsEndpoint;
use honk_outbound::{
    quic::{ConnectionError, QuicClientConfig, QuicConnection},
    runtime::TaskOwner,
};
use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;

type Drivers = Arc<TaskOwner>;
pub(super) fn dns_drivers() -> Drivers {
    Arc::new(TaskOwner::production())
}

pub(super) fn with_packet_cause(error: anyhow::Error) -> anyhow::Error {
    if let Some(rejection) = honk_outbound::proxy::packet_rejection(&error) {
        return anyhow::Error::new(rejection).context(error);
    }
    error
}

pub(super) async fn quic_connect_endpoint(
    dial: &DialContext,
    drivers: &Drivers,
    config: &Arc<QuicClientConfig>,
    target: &DnsEndpoint,
    deadline: tokio::time::Instant,
    label: &str,
) -> anyhow::Result<QuicConnection> {
    let addresses = target
        .resolve_addrs_budgeted(&dial.socket_budget, deadline)
        .await?;
    dial_candidates(
        addresses,
        deadline,
        label,
        dial.packet_admission(),
        |address, budget, mut permit| async move {
            let deadline = tokio::time::Instant::now() + budget;
            let packet = if dial.proxy.is_some() {
                Some(
                    dial.dial_packet_transport_until(address, deadline, permit.take())
                        .await?,
                )
            } else {
                None
            };
            use honk_outbound::runtime::flow_observation::{
                ResolutionLocation, TransportAttempt, TransportError, TransportStatus,
            };
            let mut observation =
                TransportAttempt::start(Some(address), ResolutionLocation::Unknown);
            let handshake = async {
                match packet {
                    Some(transport) => {
                        QuicConnection::connect_packet_transport(
                            transport,
                            address,
                            config.clone(),
                            true,
                            Some(drivers),
                        )
                        .await
                    }
                    None => {
                        QuicConnection::connect_marked(
                            address,
                            config.clone(),
                            Some(permit.expect("direct QUIC has socket admission")),
                            Some(drivers),
                        )
                        .await
                    }
                }
            };
            let r = tokio::time::timeout_at(deadline, handshake)
                .await
                .unwrap_or_else(|_| Err(ConnectionError::TimedOut.into()));
            if let Some(o) = &mut observation {
                o.finish(
                    if r.is_ok() {
                        TransportStatus::Succeeded
                    } else {
                        TransportStatus::Failed
                    },
                    r.as_ref().err().map(|_| TransportError::QuicConnectFailed),
                );
            }
            r.map_err(|e| with_packet_cause(e).context(format!("{label} handshake")))
        },
    )
    .await
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod direct_endpoint_tests {
    use super::*;
    use crate::dns::transport::tests_proto::{insecure_quic_config, quic_server_endpoint};

    #[tokio::test]
    async fn every_direct_dial_binds_a_fresh_local_port() {
        let (server, address) = quic_server_endpoint(b"doq");
        let dial = DialContext {
            endpoint: DnsEndpoint::parse(
                &address.to_string(),
                honk_config::types::DnsProtocol::Quic,
                Some("localhost"),
            )
            .unwrap(),
            query_timeout: Duration::from_secs(2),
            dial_timeout: Duration::from_secs(2),
            socket_budget: Default::default(),
            proxy: None,
        };
        let endpoint = dns_drivers();
        let config = insecure_quic_config(b"doq").await;
        let mut ports = Vec::new();
        for _ in 0..2 {
            let (client, accepted) = tokio::join!(
                quic_connect_endpoint(
                    &dial,
                    &endpoint,
                    &config,
                    &dial.endpoint,
                    tokio::time::Instant::now() + dial.dial_timeout,
                    "DoQ",
                ),
                async { server.accept().await.unwrap().await.unwrap() },
            );
            let connection = client.unwrap();
            ports.push(accepted.remote_address().port());
            connection.close(0, b"redial");
            drop(connection);
        }
        assert_ne!(ports[0], ports[1]);
        endpoint.close().await;
        server.close(0, b"done");
    }

    #[tokio::test]
    async fn direct_failed_or_cancelled_setup_releases_one_credit_before_redial() {
        tokio::time::timeout(Duration::from_secs(6), async {
            for cancel in [true, false] {
                let (server, address) = quic_server_endpoint(b"doq");
                let budget = super::super::DnsSocketBudget::new(1);
                let dial = DialContext {
                    endpoint: DnsEndpoint::parse(
                        &address.to_string(),
                        honk_config::types::DnsProtocol::Quic,
                        Some("localhost"),
                    )
                    .unwrap(),
                    query_timeout: Duration::from_secs(1),
                    dial_timeout: Duration::from_secs(2),
                    socket_budget: budget.clone(),
                    proxy: None,
                };
                let endpoints = dns_drivers();
                let config = insecure_quic_config(b"doq").await;
                if cancel {
                    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    let target = DnsEndpoint::parse(
                        &sink.local_addr().unwrap().to_string(),
                        honk_config::types::DnsProtocol::Quic,
                        Some("localhost"),
                    )
                    .unwrap();
                    let connecting = quic_connect_endpoint(
                        &dial,
                        &endpoints,
                        &config,
                        &target,
                        tokio::time::Instant::now() + dial.dial_timeout,
                        "DoQ",
                    );
                    tokio::pin!(connecting);
                    let mut initial = [0; 1500];
                    tokio::select! {
                        result = &mut connecting => panic!("setup ended before cancellation: {result:?}"),
                        packet = sink.recv_from(&mut initial) => {
                            assert!(packet.unwrap().0 >= 1200);
                        }
                    }
                } else {
                    let (rejecting, address) = quic_server_endpoint(b"mismatch");
                    let target = DnsEndpoint::parse(
                        &address.to_string(),
                        honk_config::types::DnsProtocol::Quic,
                        Some("localhost"),
                    )
                    .unwrap();
                    let (client, accepted) = tokio::join!(
                        quic_connect_endpoint(
                            &dial,
                            &endpoints,
                            &config,
                            &target,
                            tokio::time::Instant::now() + dial.dial_timeout,
                            "DoQ",
                        ),
                        async { rejecting.accept().await.unwrap().await },
                    );
                    assert!(client.is_err());
                    assert!(accepted.is_err());
                }

                let (client, accepted) = tokio::join!(
                    quic_connect_endpoint(
                        &dial,
                        &endpoints,
                        &config,
                        &dial.endpoint,
                        tokio::time::Instant::now() + dial.dial_timeout,
                        "DoQ",
                    ),
                    async { server.accept().await.unwrap().await.unwrap() },
                );
                let connection = client.unwrap();
                assert_eq!(budget.available_sockets(), 0);
                connection.close(0, b"done");
                connection.shutdown(Duration::ZERO).await;
                drop(connection);
                endpoints.close().await;
                assert_eq!(budget.available_sockets(), 1);
                accepted.close(0, b"done");
                server.close(0, b"done");
            }
        })
        .await
        .expect("unpublished native setup must release its real socket before redial admission");
    }

    #[tokio::test]
    async fn direct_quic_credit_outlives_endpoint_handles_until_socket_teardown() {
        let budget = super::super::DnsSocketBudget::new(1);
        let endpoints = dns_drivers();
        let (server, address) = quic_server_endpoint(b"doq");
        let (client, peer) = tokio::join!(
            QuicConnection::connect_marked(
                address,
                insecure_quic_config(b"doq").await,
                Some(budget.try_acquire().unwrap()),
                Some(&endpoints)
            ),
            async { server.accept().await.unwrap().await.unwrap() }
        );
        let client = client.unwrap();
        let (stream, _) = client.open_bi().await.unwrap();
        drop(client);
        assert_eq!(budget.available_sockets(), 0);
        drop(stream);
        drop(peer);
        endpoints.close().await;
        tokio::time::timeout(Duration::from_secs(1), async {
            while budget.available_sockets() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn direct_quic_capacity_refusal_sends_no_packet() {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dial = DialContext {
            endpoint: DnsEndpoint::parse(
                &peer.local_addr().unwrap().to_string(),
                honk_config::types::DnsProtocol::Quic,
                Some("localhost"),
            )
            .unwrap(),
            query_timeout: Duration::from_secs(1),
            dial_timeout: Duration::from_millis(10),
            socket_budget: super::super::DnsSocketBudget::new(0),
            proxy: None,
        };
        let endpoints = dns_drivers();
        let config = insecure_quic_config(b"doq").await;
        let error = quic_connect_endpoint(
            &dial,
            &endpoints,
            &config,
            &dial.endpoint,
            tokio::time::Instant::now() + dial.dial_timeout,
            "DoQ",
        )
        .await
        .unwrap_err();
        assert_eq!(
            honk_outbound::proxy::packet_rejection(&error),
            Some(honk_outbound::proxy::PacketRejection::Capacity)
        );
        let mut wire = [0; 1500];
        assert_eq!(
            peer.try_recv_from(&mut wire).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        endpoints.close().await;
    }
}
#[cfg(test)]
mod packet_cause_tests {
    use super::*;
    use honk_outbound::group::ScoreOutcome;
    use honk_outbound::proxy::{NodeFailure, PacketTransport};
    use std::{io, net::SocketAddr, sync::Arc};

    #[derive(Debug)]
    struct FailedCarrier(SocketAddr);

    impl PacketTransport for FailedCarrier {
        fn relay_addr(&self) -> SocketAddr {
            self.0
        }

        fn start_send<'a>(
            &'a self,
            send: honk_outbound::proxy::PacketSend<'a>,
        ) -> honk_outbound::proxy::SendUdpFuture<'a> {
            if send.current.is_some() {
                return honk_outbound::proxy::SendUdpFuture::Rejected(
                    honk_outbound::proxy::PacketRejection::Policy,
                );
            }
            honk_outbound::proxy::SendUdpFuture::stateful(async move {
                let _data = send.data;
                Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    NodeFailure(io::Error::from_raw_os_error(libc::ECONNRESET).into()),
                ))
            })
        }

        fn receive<'a>(
            &'a self,
            _slots: honk_outbound::proxy::PacketSlots<'a>,
        ) -> honk_outbound::proxy::RecvUdpFuture<'a> {
            honk_outbound::proxy::RecvUdpFuture::new(async move { std::future::pending().await })
        }
    }

    #[tokio::test]
    async fn dns_quic_keeps_carrier_causes_through_candidate_failure() {
        let remote = "127.0.0.1:443".parse().unwrap();
        let owner = dns_drivers();
        let config = super::super::tests_proto::insecure_quic_config(b"doq").await;
        let error = dial_candidates(
            vec![remote],
            tokio::time::Instant::now() + Duration::from_secs(2),
            "DoQ",
            None,
            |address, _, _| {
                let config = config.clone();
                let owner = owner.clone();
                async move {
                    QuicConnection::connect_packet_transport(
                        Arc::new(FailedCarrier(remote)),
                        address,
                        config,
                        true,
                        Some(&owner),
                    )
                    .await
                    .map_err(with_packet_cause)
                }
            },
        )
        .await
        .unwrap_err();
        let cause = error
            .chain()
            .find_map(|e| e.downcast_ref::<ConnectionError>())
            .unwrap()
            .clone();
        let endpoint_loss = ScoreOutcome::from_error(&error);
        assert!(
            matches!(endpoint_loss, ScoreOutcome::SharedNodeFailure(_)),
            "{error:#?}"
        );
        let failure: anyhow::Error =
            super::super::lifecycle::SessionFailure::new(Arc::clone(&owner), error).into();
        assert!(Arc::ptr_eq(
            &super::super::lifecycle::SessionFailure::session(&failure).unwrap(),
            &owner
        ));
        assert_eq!(ScoreOutcome::from_error(&failure), endpoint_loss);
        use honk_outbound::quic::{H3Error, StreamError};
        assert_eq!(
            ScoreOutcome::from_error(&with_packet_cause(H3Error::Connection(cause).into())),
            endpoint_loss
        );
        for e in [
            H3Error::Protocol("malformed response".into()),
            H3Error::StreamReset(0x10c),
        ] {
            assert_eq!(
                ScoreOutcome::from_error(&with_packet_cause(e.into())),
                ScoreOutcome::Other
            );
        }
        for error in [
            io::Error::new(io::ErrorKind::ConnectionReset, StreamError::Reset(7)),
            io::Error::from(io::ErrorKind::UnexpectedEof),
        ] {
            let kind = error.kind();
            let error = with_packet_cause(error.into());
            assert_eq!(ScoreOutcome::from_error(&error), ScoreOutcome::Io(kind));
        }
        let target_closed = with_packet_cause(
            ConnectionError::ApplicationClosed {
                error_code: 7,
                reason: bytes::Bytes::new(),
            }
            .into(),
        );
        assert!(!honk_outbound::proxy::node_failure(&target_closed));
        owner.close().await;
    }
}
