use super::UpstreamPool;
use anyhow::Context;
use std::net::{IpAddr, SocketAddr};
use thiserror::Error;
use tracing::debug;

#[derive(Debug, Error)]
enum AsIsExchangeError {
    #[error("create asis UDP socket: {source}")]
    Socket {
        #[source]
        source: std::io::Error,
    },
    #[error("configure asis UDP socket as nonblocking: {source}")]
    Nonblocking {
        #[source]
        source: std::io::Error,
    },
    #[error("apply asis UDP bypass mark: {source}")]
    BypassMark {
        #[source]
        source: std::io::Error,
    },
    #[error("bind asis UDP socket: {source}")]
    Bind {
        #[source]
        source: std::io::Error,
    },
}

async fn new_asis_socket_with_mark(
    destination: SocketAddr,
    mark: impl FnOnce(&socket2::Socket) -> std::io::Result<()>,
) -> Result<socket2::Socket, AsIsExchangeError> {
    let domain = if destination.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let (socket, admission) = honk_outbound::util::open_outbound_socket(
        Some(destination.ip()),
        domain,
        socket2::Type::DGRAM,
        None,
    )
    .await
    .map_err(|source| AsIsExchangeError::Socket { source })?;
    socket
        .set_nonblocking(true)
        .map_err(|source| AsIsExchangeError::Nonblocking { source })?;
    if !admission.uses_protector() {
        mark(&socket).map_err(|source| AsIsExchangeError::BypassMark { source })?;
    }
    let bind_address = SocketAddr::new(
        if destination.is_ipv4() {
            IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        },
        0,
    );
    socket
        .bind(&bind_address.into())
        .map_err(|source| AsIsExchangeError::Bind { source })?;
    Ok(socket)
}

impl UpstreamPool {
    pub(super) async fn query_asis_udp(
        &self,
        (raw_query, submitted): crate::dns::transport::WireQuery<'_>,
        destination: SocketAddr,
    ) -> anyhow::Result<Vec<u8>> {
        debug!(%destination, "DNS forwarder: asis UDP dial");
        crate::observe::flows::dns::transport("udp", "udp");
        let _permit = self
            .socket_budget
            .acquire_until(tokio::time::Instant::now() + self.dns_dial_timeout)
            .await?;
        let mut observation = honk_outbound::runtime::flow_observation::TransportAttempt::start(
            Some(destination),
            honk_outbound::runtime::flow_observation::ResolutionLocation::OriginalIp,
        );
        let socket = async {
            let sock2 = new_asis_socket_with_mark(destination, |socket| {
                #[cfg(target_os = "linux")]
                {
                    honk_outbound::util::set_mark_best_effort(
                        socket,
                        honk_outbound::util::bypass_mark(),
                    )
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = socket;
                    Ok(())
                }
            })
            .await?;
            let socket =
                tokio::net::UdpSocket::from_std(sock2.into()).context("asis UDP from_std")?;
            socket
                .connect(destination)
                .await
                .context("asis UDP connect")?;
            Ok::<_, anyhow::Error>(socket)
        }
        .await;
        if let Some(observation) = &mut observation {
            observation.finish(
                if socket.is_ok() {
                    honk_outbound::runtime::flow_observation::TransportStatus::Succeeded
                } else {
                    honk_outbound::runtime::flow_observation::TransportStatus::Failed
                },
                socket.as_ref().err().map(|_| {
                    honk_outbound::runtime::flow_observation::TransportError::UdpSocketFailed
                }),
            );
        }
        let socket = socket?;

        tokio::time::timeout(self.dns_query_timeout, async {
            socket.send(raw_query).await?;
            submitted.record();
            let mut response = vec![0u8; usize::from(u16::MAX)];
            let received = socket.recv(&mut response).await?;
            response.truncate(received);
            Ok::<_, std::io::Error>(response)
        })
        .await
        .context("asis UDP query timeout")?
        .context("asis UDP exchange")
    }

    pub(super) async fn query_asis_tcp(
        &self,
        query: crate::dns::transport::WireQuery<'_>,
        destination: SocketAddr,
    ) -> anyhow::Result<Vec<u8>> {
        debug!(%destination, "DNS forwarder: asis TCP dial");
        crate::observe::flows::dns::transport("tcp", "tcp");
        let deadline = tokio::time::Instant::now() + self.dns_dial_timeout;
        let _permit = self.socket_budget.acquire_until(deadline).await?;
        let mut stream = honk_outbound::util::connect_marked_addr(
            destination,
            Some(honk_outbound::util::bypass_mark()),
            deadline.saturating_duration_since(tokio::time::Instant::now()),
        )
        .await
        .context("asis TCP connect")?;
        crate::dns::transport::exchange_length_prefixed_reported(
            &mut stream,
            query,
            self.dns_query_timeout,
            None,
            None,
        )
        .await
        .context("asis TCP exchange")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{DnsService, transport::DnsSocketBudget};
    use honk_dns::query::{DnsRequestMeta, IngressProfile};
    use std::{sync::Arc, time::Duration};
    fn make_a_query() -> Vec<u8> {
        honk_dns::wire::build_dns_query("example.com", 1)
    }
    fn make_a_response(ip: [u8; 4], ttl: u32) -> Vec<u8> {
        let w = make_a_query();
        let q = honk_dns::query::QueryContext::parse(&w).unwrap();
        honk_dns::response::make_address_response(&w, &q, &[ip.into()], ttl)
    }
    fn service(budget: DnsSocketBudget, query: Duration, dial: Duration) -> DnsService {
        let mut dns = honk_config::dns::DnsConfig::default();
        dns.routing.request.fallback = honk_config::dns::DnsRequestAction::AsIs;
        dns.cache.ttl = 0;
        let pool = Arc::new(
            UpstreamPool::new(&dns.upstream)
                .unwrap()
                .with_socket_budget(budget)
                .with_timeouts(query, dial),
        );
        DnsService::standalone(crate::dns::fixtures::bound(dns, pool))
    }
    async fn bind_tcp_udp() -> (
        tokio::net::TcpListener,
        tokio::net::UdpSocket,
        std::net::SocketAddr,
    ) {
        for _ in 0..8 {
            let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = tcp.local_addr().unwrap();
            match tokio::net::UdpSocket::bind(address).await {
                Ok(udp) => return (tcp, udp, address),
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {}
                Err(error) => panic!("bind matching UDP endpoint: {error}"),
            }
        }
        panic!("bind matching TCP and UDP endpoints after bounded retries");
    }

    async fn answer_one_tcp_query(
        listener: tokio::net::TcpListener,
        answer_ip: [u8; 4],
    ) -> Vec<u8> {
        let (mut stream, _) = listener.accept().await.expect("accept asis TCP query");
        let mut query = Vec::new();
        crate::dns::transport::read_length_prefixed_into(
            &mut stream,
            &mut query,
            Some(Duration::from_secs(1)),
        )
        .await
        .expect("read asis TCP query");
        let mut response = make_a_response(answer_ip, 60);
        response[..2].copy_from_slice(&query[..2]);
        crate::dns::transport::write_length_prefixed(&mut stream, &response)
            .await
            .expect("write asis TCP response");
        query
    }

    async fn answer_one_udp_query(socket: tokio::net::UdpSocket, answer_ip: [u8; 4]) -> Vec<u8> {
        let mut query = vec![0u8; 512];
        let (received, peer) = socket
            .recv_from(&mut query)
            .await
            .expect("receive asis query");
        query.truncate(received);
        let mut response = make_a_response(answer_ip, 60);
        response[..2].copy_from_slice(&query[..2]);
        socket
            .send_to(&response, peer)
            .await
            .expect("send asis response");
        query
    }

    #[tokio::test]
    async fn tcp_asis_reaches_tcp_only_original_destination() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind TCP-only DNS endpoint");
        let original_dst = listener.local_addr().expect("TCP endpoint address");
        let responder = tokio::spawn(answer_one_tcp_query(listener, [203, 0, 113, 10]));
        let query = make_a_query();

        let response = service(
            Default::default(),
            Duration::from_millis(250),
            Duration::from_millis(250),
        )
        .resolve_with_context(
            &query,
            DnsRequestMeta::new(None, Some(original_dst)),
            IngressProfile::Tcp,
        )
        .await
        .expect("TCP asis response");
        let received_query = tokio::time::timeout(Duration::from_millis(250), responder)
            .await
            .expect("TCP responder must receive the asis query")
            .expect("TCP responder");

        assert_eq!(received_query, query);
        assert_eq!(&response[response.len() - 4..], &[203, 0, 113, 10]);
    }

    #[tokio::test]
    async fn udp_asis_truncation_retries_tcp_on_the_same_endpoint() {
        let (tcp, udp, original_dst) = bind_tcp_udp().await;
        let budget = crate::dns::transport::DnsSocketBudget::new(1);
        let tcp_responder = tokio::spawn(answer_one_tcp_query(tcp, [203, 0, 113, 11]));
        let udp_responder = tokio::spawn(async move {
            let mut query = vec![0u8; 512];
            let (received, peer) = udp
                .recv_from(&mut query)
                .await
                .expect("receive asis UDP query");
            query.truncate(received);
            let mut truncated = query.clone();
            truncated[2..4].copy_from_slice(&0x8380u16.to_be_bytes());
            udp.send_to(&truncated, peer)
                .await
                .expect("send truncated UDP response");
            query
        });
        let query = make_a_query();

        let response = service(
            budget.clone(),
            Duration::from_millis(250),
            Duration::from_millis(250),
        )
        .resolve_with_context(
            &query,
            DnsRequestMeta::new(None, Some(original_dst)),
            IngressProfile::Udp {
                advertised_size: 1232,
            },
        )
        .await
        .expect("UDP asis fallback response");
        let udp_query = udp_responder.await.expect("UDP responder");
        let tcp_query = tokio::time::timeout(Duration::from_millis(250), tcp_responder)
            .await
            .expect("TC response must trigger the TCP responder")
            .expect("TCP responder");

        assert_eq!(udp_query, query);
        assert_eq!(tcp_query, query);
        assert_eq!(&response[response.len() - 4..], &[203, 0, 113, 11]);
        assert_eq!(budget.available_sockets(), 1);
    }

    #[tokio::test]
    async fn asis_socket_capacity_is_terminal_for_both_ingress_transports() {
        let (tcp, udp, address) = bind_tcp_udp().await;
        let query = make_a_query();
        for ingress in [
            IngressProfile::Tcp,
            IngressProfile::Udp {
                advertised_size: 1232,
            },
        ] {
            let forwarder = service(
                crate::dns::transport::DnsSocketBudget::new(0),
                Duration::from_secs(1),
                Duration::from_millis(10),
            );
            let error = forwarder
                .resolve_with_context(&query, DnsRequestMeta::new(None, Some(address)), ingress)
                .await
                .unwrap_err();
            assert_eq!(
                honk_outbound::proxy::packet_rejection(&error),
                Some(honk_outbound::proxy::PacketRejection::Capacity)
            );
        }
        let mut wire = [0; 512];
        assert_eq!(
            udp.try_recv_from(&mut wire).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(10), tcp.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn udp_asis_cache_is_partitioned_by_original_destination() {
        let first = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind first endpoint");
        let first_addr = first.local_addr().expect("first endpoint");
        let second = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind second endpoint");
        let second_addr = second.local_addr().expect("second endpoint");
        let first_responder = tokio::spawn(answer_one_udp_query(first, [192, 0, 2, 1]));
        let second_responder = tokio::spawn(answer_one_udp_query(second, [198, 51, 100, 1]));
        let query = make_a_query();
        let forwarder = service(
            Default::default(),
            Duration::from_millis(250),
            Duration::from_millis(250),
        );
        let ingress = IngressProfile::Udp {
            advertised_size: 1232,
        };

        let first_response = forwarder
            .resolve_with_context(&query, DnsRequestMeta::new(None, Some(first_addr)), ingress)
            .await
            .expect("first asis response");
        let second_response = forwarder
            .resolve_with_context(
                &query,
                DnsRequestMeta::new(None, Some(second_addr)),
                ingress,
            )
            .await
            .expect("second asis response");
        first_responder.await.expect("first responder");
        second_responder.await.expect("second responder");

        assert_eq!(&first_response[first_response.len() - 4..], &[192, 0, 2, 1]);
        assert_eq!(
            &second_response[second_response.len() - 4..],
            &[198, 51, 100, 1]
        );
        for (destination, expected) in [
            (first_addr, [192, 0, 2, 1]),
            (second_addr, [198, 51, 100, 1]),
        ] {
            let cached = forwarder
                .resolve_with_context(
                    &query,
                    DnsRequestMeta::new(None, Some(destination)),
                    ingress,
                )
                .await
                .expect("cached asis response");
            assert_eq!(&cached[cached.len() - 4..], &expected);
        }
    }

    #[tokio::test]
    async fn udp_asis_receives_valid_datagrams_larger_than_4096_bytes() {
        let socket = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind large UDP responder");
        let original_dst = socket.local_addr().expect("large UDP endpoint address");
        let mut query = make_a_query();
        query[10..12].copy_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&[
            0x00, 0x00, 0x29, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        let ingress = IngressProfile::Udp {
            advertised_size: u16::MAX,
        };
        let responder = tokio::spawn(async move {
            let mut query = vec![0u8; 512];
            let (received, peer) = socket
                .recv_from(&mut query)
                .await
                .expect("receive large-response query");
            query.truncate(received);
            let question_end = honk_dns::query::QueryContext::parse(&query)
                .expect("large-response query")
                .question_offsets()
                .expect("large-response question")
                .end();
            let opt = query[question_end..].to_vec();
            let mut response = query[..question_end].to_vec();
            response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
            response[6..8].copy_from_slice(&1u16.to_be_bytes());
            response
                .extend_from_slice(&[0xc0, 0x0c, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c]);
            response.extend_from_slice(&5000u16.to_be_bytes());
            response.resize(response.len() + 5000, 0x5a);
            response.extend_from_slice(&opt);
            socket
                .send_to(&response, peer)
                .await
                .expect("send large UDP response");
            response
        });

        let response = service(
            Default::default(),
            Duration::from_millis(250),
            Duration::from_millis(250),
        )
        .resolve_with_context(
            &query,
            DnsRequestMeta::new(None, Some(original_dst)),
            ingress,
        )
        .await
        .expect("large UDP asis response");
        let sent = tokio::time::timeout(Duration::from_millis(250), responder)
            .await
            .expect("large UDP responder must receive the asis query")
            .expect("large UDP responder");

        assert!(response.len() > 4096);
        assert_eq!(response, sent);
    }

    #[tokio::test]
    async fn udp_asis_honors_configured_query_timeout() {
        let socket = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind silent UDP responder");
        let original_dst = socket.local_addr().expect("silent UDP endpoint address");
        let (received_tx, received_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let responder = tokio::spawn(async move {
            let mut query = vec![0u8; 512];
            socket
                .recv_from(&mut query)
                .await
                .expect("receive timeout probe");
            let _ = received_tx.send(());
            let _ = release_rx.await;
        });
        let query = make_a_query();
        let budget = crate::dns::transport::DnsSocketBudget::new(1);
        let forwarder = service(
            budget.clone(),
            Duration::from_millis(37),
            Duration::from_secs(10),
        );
        let started = tokio::time::Instant::now();
        let mut running = tokio::spawn(async move {
            forwarder
                .resolve_with_context(
                    &query,
                    DnsRequestMeta::new(None, Some(original_dst)),
                    IngressProfile::Udp {
                        advertised_size: 1232,
                    },
                )
                .await
        });
        received_rx.await.expect("timeout probe reached endpoint");
        assert_eq!(budget.available_sockets(), 0);

        let completed = tokio::time::timeout(Duration::from_millis(250), &mut running).await;
        let elapsed = started.elapsed();
        if completed.is_err() {
            running.abort();
        }
        let _ = release_tx.send(());
        responder.await.expect("silent UDP responder");
        let error = completed
            .expect("configured timeout must finish promptly")
            .expect("timeout query task")
            .expect_err("silent endpoint must time out");

        assert!(elapsed >= Duration::from_millis(30));
        assert!(error.to_string().contains("timeout"));
        assert_eq!(budget.available_sockets(), 1);
    }
}
