//! One synchronized QUIC core and one physical I/O owner per connection.
#![forbid(unsafe_code)]

pub(crate) mod buf;
pub(crate) mod config;
pub(crate) mod core;
pub(crate) mod driver;
pub(crate) mod error;
pub(crate) mod h3;
pub(crate) mod handle;
pub(crate) mod io;
pub(crate) mod probe;
pub(crate) mod tls;
pub(crate) mod tx;

#[cfg(any(test, feature = "quic-test-support"))]
pub(crate) mod server;
#[cfg(any(test, feature = "quic-test-support"))]
pub(crate) mod test_support;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod testutil;
