#![forbid(unsafe_code)]
//! DNS policy execution over an injected transport. Socket, persistence and projection owners stay outside.

pub mod cache;
pub mod compiler;
pub mod ecs;
pub mod endpoint;
pub mod executor;
pub mod hosts;
pub mod ir;
pub mod outcome;
pub mod policy;
pub mod query;
pub mod response;
pub mod singleflight;
pub mod ttl;
pub mod wire;
