//! Private quiche client: one synchronized protocol core and one physical I/O owner.
#![forbid(unsafe_code)]
#![expect(
    dead_code,
    reason = "the existing Quinn callers cut over in a later wave"
)]

pub(crate) mod buf;
pub(crate) mod config;
pub(crate) mod core;
pub(crate) mod driver;
pub(crate) mod error;
pub(crate) mod h3;
pub(crate) mod handle;
pub(crate) mod io;
pub(crate) mod probe;
pub(crate) mod receipts;
pub(crate) mod tls;
pub(crate) mod tx;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod testutil;
