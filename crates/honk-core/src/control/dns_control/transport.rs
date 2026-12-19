use super::DnsController;
use crate::dns::transport::{read_length_prefixed_into, write_length_prefixed};
use crate::observe::DnsTelemetry;
use honk_dns::query::{
    DnsRequestMeta, DnsRequestOrigin, IngressProfile, ValidatedDnsQuery, is_exact_dns_query,
};
use honk_dns::response::build_dns_refused;
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tracing::debug;

pub(super) const TCP_DNS_IO_TIMEOUT: Duration = Duration::from_secs(30);

pub(in crate::control) struct DnsDatagramSession<'a> {
    pub data: &'a [u8],
    pub validated: ValidatedDnsQuery,
    pub client: SocketAddr,
    pub metadata: DnsRequestMeta,
    pub started: Instant,
    pub audit: Option<crate::audit::DnsAuditQuery>,
}

impl DnsDatagramSession<'_> {
    pub(in crate::control) async fn complete(
        self,
        dns: &DnsController,
        admission: &super::AdmittedDnsQuery,
        retired: &(dyn Fn() -> bool + Sync),
        send: impl AsyncFnOnce(&[u8]) -> std::io::Result<usize>,
    ) {
        let query = DnsTelemetry::new(
            self.data,
            self.validated.ingress(),
            dns.dns_service.observer.recording(),
        );
        let metadata = self.metadata;
        let operation = std::pin::pin!(async {
            let Ok(response) = dns.answer_query(admission, &query, metadata, retired).await else {
                crate::observe::flows::dns::delivery("cancelled", Some("intentional_retirement"));
                return;
            };
            if retired_delivery(retired) {
                return;
            }
            let wire = response.wire();
            if let Some(audit) = self.audit {
                audit.finish(wire, response.outcome());
            }
            if retired_delivery(retired) {
                return;
            }
            let delivery = admission.run_reply(send(wire)).await;
            if !matches!(delivery, Ok(Ok(_))) && retired_delivery(retired) {
                return;
            }
            if let Ok(Err(error)) = &delivery {
                debug!(error_kind = ?error.kind(), client = %self.client, "UDP DNS response send failed");
            }
            crate::observe::flows::dns::reply_delivery(&delivery, wire.len(), "client_send_failed");
            dns.dns_service.observer.observe_client(
                &query,
                Some(self.client),
                (response.outcome(), response.1),
                wire,
                self.started.elapsed(),
            );
        });
        crate::observe::flows::dns::client_scope(&query, metadata, operation).await;
    }
}

#[derive(Debug, thiserror::Error)]
#[error("packet DNS scope retired")]
pub(in crate::control) struct PacketDnsScopeRetired;

fn retired_delivery(retired: &(dyn Fn() -> bool + Sync)) -> bool {
    if retired() {
        crate::observe::flows::dns::delivery("cancelled", Some("intentional_retirement"));
        true
    } else {
        false
    }
}

impl DnsController {
    pub(in crate::control) async fn handle_udp_dns_admitted(
        &self,
        admission: &super::AdmittedDnsQuery,
        data: &[u8],
        (client_addr, original_dst): (SocketAddr, SocketAddr),
        (validated, audit): (ValidatedDnsQuery, Option<crate::audit::DnsAuditQuery>),
        send: impl AsyncFnOnce(&[u8], SocketAddr, SocketAddr) -> std::io::Result<usize>,
        retired: &(dyn Fn() -> bool + Sync),
    ) {
        debug!(%client_addr, "DNS controller (UDP): forwarding query");
        DnsDatagramSession {
            data,
            validated,
            client: client_addr,
            metadata: DnsRequestMeta::new(Some(client_addr.ip()), Some(original_dst))
                .with_origin(DnsRequestOrigin::Transparent),
            started: Instant::now(),
            audit,
        }
        .complete(self, admission, retired, async |wire| {
            send(wire, client_addr, original_dst).await
        })
        .await;
    }

    /// Handle a transparent DNS-over-TCP stream after traffic-policy admission.
    pub async fn handle_tcp_dns(
        &self,
        stream: &mut TcpStream,
        client_addr: SocketAddr,
        original_dst: SocketAddr,
    ) -> anyhow::Result<bool> {
        if original_dst.port() != 53 {
            return Ok(false);
        }
        stream.set_nodelay(true)?;
        let metadata = DnsRequestMeta::new(Some(client_addr.ip()), Some(original_dst))
            .with_origin(DnsRequestOrigin::Transparent);
        self.serve_tcp_frames(stream, client_addr, metadata, true, &|| false)
            .await
    }

    pub(in crate::control) async fn handle_packet_tcp_dns(
        &self,
        stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
        client_addr: SocketAddr,
        original_dst: SocketAddr,
        project_dns: bool,
        retired: &(dyn Fn() -> bool + Sync),
    ) -> anyhow::Result<bool> {
        self.serve_tcp_frames(
            stream,
            client_addr,
            DnsRequestMeta::new(Some(client_addr.ip()), Some(original_dst))
                .with_origin(DnsRequestOrigin::Transparent),
            project_dns,
            retired,
        )
        .await
    }

    /// Serve a standalone DNS-over-TCP connection in the host namespace.
    pub(crate) async fn serve_bound_tcp_dns(
        &self,
        stream: &mut TcpStream,
        client_addr: SocketAddr,
    ) -> anyhow::Result<()> {
        stream.set_nodelay(true)?;
        let metadata =
            DnsRequestMeta::new(Some(client_addr.ip()), None).with_origin(DnsRequestOrigin::Bind);
        self.serve_tcp_frames(stream, client_addr, metadata, true, &|| false)
            .await?;
        Ok(())
    }

    /// Sequential RFC 7766 request loop shared by transparent and bound TCP.
    /// Port 53 belongs to DNS once intercepted; malformed, idle, or partial
    /// frames close the connection rather than falling through after consuming bytes.
    async fn serve_tcp_frames(
        &self,
        stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
        client_addr: SocketAddr,
        metadata: DnsRequestMeta,
        project_dns: bool,
        retired: &(dyn Fn() -> bool + Sync),
    ) -> anyhow::Result<bool> {
        let mut query = Vec::new();
        let mut served = false;
        loop {
            if retired_delivery(retired) {
                return Err(PacketDnsScopeRetired.into());
            }
            if !read_tcp_dns_query(stream, &mut query, Some(TCP_DNS_IO_TIMEOUT)).await {
                if retired_delivery(retired) {
                    return Err(PacketDnsScopeRetired.into());
                }
                return Ok(served || metadata.original_dst().is_some());
            }
            if !served {
                debug!(%client_addr, "DNS controller (TCP): forwarding query");
            }
            self.process_tcp_query(stream, &query, client_addr, metadata, project_dns, retired)
                .await?;
            served = true;
        }
    }

    async fn process_tcp_query(
        &self,
        stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
        query: &[u8],
        client_addr: SocketAddr,
        metadata: DnsRequestMeta,
        project_dns: bool,
        retired: &(dyn Fn() -> bool + Sync),
    ) -> anyhow::Result<()> {
        let query = DnsTelemetry::new(
            query,
            IngressProfile::Tcp,
            self.dns_service.observer.recording(),
        );
        let operation = std::pin::pin!(self.process_tcp_query_inner(
            stream,
            &query,
            client_addr,
            metadata,
            project_dns,
            retired
        ));
        crate::observe::flows::dns::client_scope(&query, metadata, operation).await
    }

    async fn process_tcp_query_inner(
        &self,
        stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
        query: &DnsTelemetry<'_>,
        client_addr: SocketAddr,
        metadata: DnsRequestMeta,
        project_dns: bool,
        retired: &(dyn Fn() -> bool + Sync),
    ) -> anyhow::Result<()> {
        let started = std::time::Instant::now();
        let audit = self
            .dns_service
            .audit
            .begin(query.wire, query.ingress, client_addr);
        // Each persistent frame gets the current generation independently.
        let admission = match self.admit_query_in(false, project_dns) {
            Ok(admission) => admission,
            Err(_) => {
                if retired_delivery(retired) {
                    return Err(PacketDnsScopeRetired.into());
                }
                crate::observe::flows::dns::decision("rejected", Some("admission_refused"));
                let response = build_dns_refused(query.wire);
                if let Some(audit) = audit {
                    audit.finish(&response, None);
                }
                if retired_delivery(retired) {
                    return Err(PacketDnsScopeRetired.into());
                }
                let result = write_tcp_dns_response(stream, &response, TCP_DNS_IO_TIMEOUT).await;
                if result.is_err() && retired_delivery(retired) {
                    return Err(PacketDnsScopeRetired.into());
                }
                crate::observe::flows::dns::delivery(
                    if result.is_ok() {
                        "delivered"
                    } else {
                        "delivery_failed"
                    },
                    if result.is_ok() {
                        None
                    } else {
                        Some("client_write_failed")
                    },
                );
                self.dns_service.observer.observe_client(
                    query,
                    Some(client_addr),
                    (None, Default::default()),
                    &response,
                    started.elapsed(),
                );
                return result;
            }
        };
        let response = self
            .answer_query(&admission, query, metadata, retired)
            .await
            .inspect_err(|_| {
                crate::observe::flows::dns::delivery("cancelled", Some("intentional_retirement"));
            })?;
        if retired_delivery(retired) {
            return Err(PacketDnsScopeRetired.into());
        }
        if let Some(audit) = audit {
            audit.finish(response.wire(), response.outcome());
        }
        if retired_delivery(retired) {
            return Err(PacketDnsScopeRetired.into());
        }
        let result = admission
            .run_reply(write_tcp_dns_response(
                stream,
                response.wire(),
                TCP_DNS_IO_TIMEOUT,
            ))
            .await
            .map_err(|_| anyhow::anyhow!("DNS runtime retired during TCP response write"));
        if !matches!(result, Ok(Ok(()))) && retired_delivery(retired) {
            return Err(PacketDnsScopeRetired.into());
        }
        crate::observe::flows::dns::reply_delivery(&result, (), "client_write_failed");
        self.dns_service.observer.observe_client(
            query,
            Some(client_addr),
            (response.outcome(), response.1),
            response.wire(),
            started.elapsed(),
        );
        result?
    }
}

async fn write_tcp_dns_response(
    stream: &mut (impl tokio::io::AsyncWrite + Unpin),
    response: &[u8],
    timeout: Duration,
) -> anyhow::Result<()> {
    tokio::time::timeout(timeout, write_length_prefixed(stream, response))
        .await
        .map_err(|_| anyhow::anyhow!("DNS TCP response write timed out"))?
}

async fn read_tcp_dns_query(
    stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    query: &mut Vec<u8>,
    read_timeout: Option<Duration>,
) -> bool {
    read_length_prefixed_into(stream, query, read_timeout)
        .await
        .is_ok()
        && is_exact_dns_query(query)
}

#[cfg(all(feature = "embedded", packet_datapath))]
const APP_DIRECT_DNS_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(all(feature = "embedded", packet_datapath))]
const APP_DIRECT_DNS_ATTEMPT_MAX: Duration = Duration::from_millis(1_500);
#[cfg(all(feature = "embedded", packet_datapath))]
const APP_DIRECT_UDP_MAX_RESPONSE: usize = 4096;

#[cfg(all(feature = "embedded", packet_datapath))]
fn is_matching_dns_reply(query: &[u8], response: &[u8]) -> bool {
    response.len() >= 12
        && query.len() >= 2
        && response[..2] == query[..2]
        && (response[2] & 0x80) != 0
}

/// Forward a raw DNS UDP wire query directly to active physical `fallback_dns`
/// over `SocketPurpose::AppDirect`, returning RFC 1035 SERVFAIL if no server succeeds.
#[cfg(all(feature = "embedded", packet_datapath))]
pub(in crate::control) async fn forward_app_direct_udp_dns(query: &[u8]) -> Vec<u8> {
    let servers = honk_outbound::bootstrap::fallback_resolvers();
    if servers.is_empty() {
        return honk_dns::response::build_dns_servfail(query);
    }
    let deadline = tokio::time::Instant::now() + APP_DIRECT_DNS_TIMEOUT;
    let mut buf = vec![0u8; APP_DIRECT_UDP_MAX_RESPONSE];
    for (index, &server) in servers.iter().enumerate() {
        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let attempt_timeout = if index + 1 < servers.len() {
            remaining.min(APP_DIRECT_DNS_ATTEMPT_MAX)
        } else {
            remaining
        };
        let bind: SocketAddr = match server {
            SocketAddr::V4(_) => ([0; 4], 0).into(),
            SocketAddr::V6(_) => ([0u16; 8], 0).into(),
        };
        let exchange = honk_outbound::proxy::SocketPurpose::AppDirect.scope(async {
            let std_sock = honk_outbound::util::udp_bind_for_peer(bind, server).await?;
            let sock = tokio::net::UdpSocket::from_std(std_sock)?;
            sock.connect(server).await?;
            sock.send(query).await?;
            loop {
                let n = sock.recv(&mut buf).await?;
                if is_matching_dns_reply(query, &buf[..n]) {
                    return std::io::Result::Ok(buf[..n].to_vec());
                }
            }
        });
        match tokio::time::timeout(attempt_timeout, exchange).await {
            Ok(Ok(reply)) => return reply,
            Ok(Err(err)) if honk_outbound::util::socket_protection_refused(&err) => break,
            Ok(Err(_)) | Err(_) => continue,
        }
    }
    honk_dns::response::build_dns_servfail(query)
}

#[cfg(all(feature = "embedded", packet_datapath))]
async fn forward_app_direct_tcp_dns_query(query: &[u8]) -> Vec<u8> {
    let servers = honk_outbound::bootstrap::fallback_resolvers();
    if servers.is_empty() {
        return honk_dns::response::build_dns_servfail(query);
    }
    let deadline = tokio::time::Instant::now() + APP_DIRECT_DNS_TIMEOUT;
    let mut response = Vec::new();
    for (index, &server) in servers.iter().enumerate() {
        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let attempt_timeout = if index + 1 < servers.len() {
            remaining.min(APP_DIRECT_DNS_ATTEMPT_MAX)
        } else {
            remaining
        };
        let exchange = honk_outbound::proxy::SocketPurpose::AppDirect.scope(async {
            let mut upstream = honk_outbound::util::connect_marked_resolved(
                &[server],
                Some(honk_outbound::util::bypass_mark()),
                attempt_timeout,
            )
            .await?;
            let _ = upstream.set_nodelay(true);
            write_length_prefixed(&mut upstream, query)
                .await
                .map_err(std::io::Error::other)?;
            response.clear();
            read_length_prefixed_into(&mut upstream, &mut response, Some(attempt_timeout))
                .await
                .map_err(std::io::Error::other)?;
            if is_matching_dns_reply(query, &response) {
                std::io::Result::Ok(std::mem::take(&mut response))
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid TCP DNS reply",
                ))
            }
        });
        match tokio::time::timeout(attempt_timeout, exchange).await {
            Ok(Ok(reply)) => return reply,
            Ok(Err(err)) if honk_outbound::util::socket_protection_refused(&err) => break,
            Ok(Err(_)) | Err(_) => continue,
        }
    }
    honk_dns::response::build_dns_servfail(query)
}

/// Serve a bare-TUN `AppDirect` TCP/53 stream targeting a virtual TUN DNS IP by
/// forwarding each RFC 7766 wire query directly to active `fallback_dns` over
/// `SocketPurpose::AppDirect`.
#[cfg(all(feature = "embedded", packet_datapath))]
pub(in crate::control) async fn serve_app_direct_tcp_dns(
    stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    retired: &(dyn Fn() -> bool + Sync),
) -> anyhow::Result<bool> {
    let mut query = Vec::new();
    let mut served = false;
    loop {
        if retired() {
            return Err(PacketDnsScopeRetired.into());
        }
        if !read_tcp_dns_query(stream, &mut query, Some(TCP_DNS_IO_TIMEOUT)).await {
            if retired() {
                return Err(PacketDnsScopeRetired.into());
            }
            return Ok(served);
        }
        let reply = forward_app_direct_tcp_dns_query(&query).await;
        if retired() {
            return Err(PacketDnsScopeRetired.into());
        }
        write_tcp_dns_response(stream, &reply, TCP_DNS_IO_TIMEOUT).await?;
        served = true;
    }
}
