//! TUN framing is shared; Linux alone owns kernel capture and setup.
#[cfg(feature = "embedded")]
pub(crate) mod admission;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod multiqueue;
#[cfg(target_os = "linux")]
pub(crate) mod pump;
#[cfg(target_os = "linux")]
mod setup;
#[cfg(all(target_os = "linux", feature = "packet-ebpf"))]
mod source;
#[cfg(packet_datapath)]
pub(crate) mod worker;
#[cfg(target_os = "linux")]
pub(crate) use linux::{poll_flush, poll_topology, run, validate_config, validate_runtime};
#[cfg(target_os = "linux")]
pub(crate) use setup::TunDevice;
#[cfg(all(test, target_os = "linux"))]
mod tests;
