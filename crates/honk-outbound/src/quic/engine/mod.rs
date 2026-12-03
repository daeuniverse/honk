//! Parallel sans-I/O client core. The caller owns synchronization and physical submission.
#![forbid(unsafe_code)]
#![expect(
    dead_code,
    reason = "the existing Quinn callers cut over in a later wave"
)]

pub(crate) mod buf;
pub(crate) mod config;
pub(crate) mod core;
pub(crate) mod error;
pub(crate) mod receipts;
pub(crate) mod tls;
pub(crate) mod tx;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod testutil;
