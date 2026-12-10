//! Shared traffic and DNS matching algorithms. Callers own syntax, file I/O and diagnostics.
#![forbid(unsafe_code)]

pub mod domain;
pub mod eval;
pub mod geo;
pub mod ip;
pub mod lpm;
