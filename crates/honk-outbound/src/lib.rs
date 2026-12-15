#![recursion_limit = "256"]

//! Outbound connection management — proxy handlers, alive tracking, group selection.
//!
//! ## Modules
//! - `proxy` — Proxy protocol implementations (SOCKS5, Trojan, Shadowsocks, etc.)
//! - `alive` — Per-protocol-per-IP-version alive detection with exponential backoff
//! - `group` — Node group manager with load balancing policies

mod address_race;

pub mod alive;
pub mod bootstrap;
pub mod descriptor;
pub mod fault;
pub mod group;
pub mod proxy;
pub mod quic;
pub mod reality;
pub mod runtime;
pub(crate) mod session;
mod shared_error;
pub mod socket_error;
#[cfg(test)]
mod test_support;
pub mod tls;
pub mod transport_quality;
pub mod urltest;
pub mod util;

pub use fault::{AmbiguousKind, FaultOrigin, FaultPhase, HealthEffect, LocalRefusal};
pub use proxy::{
    AsyncReadWrite, PacketOutbound, PacketTransport, PreparedUdpTransport, ProbeableOutbound,
    ProtocolEntry, ProxyRegistry, ProxyStream, RegisteredProtocol, TcpOutbound, WarmOutcome,
    WarmRequirement, WarmableOutbound,
};
pub use shared_error::SharedError;
pub use util::{connect_marked, connect_marked_addr, connect_outbound, udp_marked_bind};
