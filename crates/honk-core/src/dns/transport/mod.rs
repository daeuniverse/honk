//! Encrypted and pooled DNS transports (DoT / DoH / DoQ / DoH3).
//!
//! Design goals (performance-first):
//! - Never TLS/QUIC-handshake per query when a live session exists.
//! - DoT: small idle pool of TLS streams (sequential req/resp per stream).
//! - DoH: long-lived HTTP/2 session (`h2`) multiplexing concurrent queries.
//! - DoQ: one QUIC connection, one bi-stream per query (RFC 9250).
//! - DoH3: one QUIC+H3 session, POST `application/dns-message`.
//! - TCP plain: idle stream pool (same shape as DoT without TLS).
//!
//! All direct dials use the configured bypass mark so eBPF does not re-intercept
//! control-plane DNS. Hostnames resolve via `honk_outbound::bootstrap`.

mod body;
mod budget;
mod dial;
mod doh;
mod doh3;
mod doh_message;
mod doq;
mod feedback;
pub(crate) use feedback::AttemptFeedback;
pub use feedback::SpeculativeSettlement;
pub(crate) use retry::{ProtocolRetry, TransportPass, score_failure};
mod framing;
mod idle_pool;
mod lifecycle;
mod owned_task;
mod quic;
mod retry;
mod udp_pool;

#[cfg(test)]
mod tests_proto;

use body::{DnsMessageBody, doh_content_length};
#[cfg(test)]
use body::{DnsMessageTooLarge, MAX_DNS_MESSAGE_SIZE};
use doh_message::{build_doh_request, check_doh_status, finish_doh_response};
use quic::{dns_drivers, quic_connect_endpoint};
pub(crate) use retry::{RouteExchange, RouteFailures, TcpRouteExchange};

pub(crate) type WireQuery<'a> = (&'a [u8], honk_dns::executor::Submission<'a>);

fn is_valid_response(query: &[u8], response: &[u8]) -> bool {
    honk_dns::query::QueryContext::parse(query)
        .is_ok_and(|query| honk_dns::response::ResponseTemplate::check(&query, response).is_ok())
}

pub(crate) use budget::DEFAULT_DNS_SOCKET_LIMIT;
pub use budget::DnsSocketBudget;
pub(crate) use budget::IdlePressureRelease;
#[cfg(test)]
pub(crate) use budget::MAX_EXTRA_UDP_SOCKETS;
pub use dial::{DialContext, ProxyDial};
pub use doh::DohClient;
pub use doh3::Doh3Client;
pub use doq::DoqClient;
pub use framing::{exchange_length_prefixed, force_dns_id_zero, restore_dns_id};
pub(crate) use framing::{
    exchange_length_prefixed_reported, read_length_prefixed_into, write_length_prefixed,
};
pub use idle_pool::DotPool;
pub use idle_pool::TcpPool;
pub(crate) use lifecycle::{LifecycleSlot, Teardown};
pub use udp_pool::UdpPool;
pub(crate) use udp_pool::UdpPoolCapacity;
