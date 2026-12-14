//! Generation-pinned DNS I/O, persistence, observation and routing projection.

#[cfg(feature = "dns-bench")]
pub mod bench_support;
pub(crate) mod ecs_probe;
pub mod endpoint;
#[cfg(test)]
pub(crate) mod fixtures;
pub(crate) mod hosts;
pub(crate) mod node_host;
pub mod persist;
pub mod probe;
pub(crate) mod projection;
mod resolver;
pub(crate) mod runtime;
pub(crate) mod service;
pub mod transport;
pub mod upstream_pool;

pub use resolver::{DnsResolver, ResolvedAddr};
pub use runtime::DnsResources;
pub use service::DnsService;
