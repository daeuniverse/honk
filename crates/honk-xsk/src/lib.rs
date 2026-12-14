//! Linux AF_XDP capture, all-queue devices and fail-closed attachment ownership.
//!
//! One owner drives each `Port`. CQ returns retained output ownership, not peer delivery.
//! UMEM mappings and their budget charges deliberately survive close and Drop until process
//! exit: socket close does not acknowledge deferred kernel/NIC pool release.

// On Apple Silicon compile the private Linux encoder and assembler for unit tests only.
#[cfg(all(
    test,
    target_os = "macos",
    target_arch = "aarch64",
    target_endian = "little"
))]
mod bpf {
    mod encoding;
    mod routing;
    mod general {
        mod gateway;
    }
}

#[cfg(all(
    test,
    target_os = "macos",
    target_arch = "aarch64",
    target_endian = "little"
))]
mod topology {
    mod framing;
    pub use framing::HostFraming;
}

#[cfg(target_os = "linux")]
mod bpf;
#[cfg(target_os = "linux")]
mod capture;
#[cfg(target_os = "linux")]
pub mod device;
#[cfg(target_os = "linux")]
mod port;
#[cfg(target_os = "linux")]
pub mod rtnl;
#[cfg(target_os = "linux")]
pub mod topology;

#[cfg(all(target_os = "linux", feature = "host"))]
pub use bpf::{TunKernelOffsets, TunMaps, TunProgramConfig, TunPrograms, TunTraceTarget};
#[cfg(target_os = "linux")]
pub use {
    bpf::gateway::{
        BpfReaderGrace, GATEWAY_HOLD_ENTRIES, GatewayArbitration, GatewayDnsMaps, GatewayLoad,
        GatewayMaps, HoldSweepOutcome, HoldValue, gateway_dns_load_failure,
    },
    bpf::{
        Attachment, AuxDevicePair, AuxGatewayProgram, AuxReturnLink, AuxTcxLink, AuxTunGuard,
        CaptureCounters, ConntrackKfuncs, OwnedXdpLink, ProgramQueueMaps, Programs,
        SkbConntrackKfuncs, XdpState, kernel_memory_bytes, xdp_absent, xdp_state,
    },
    bpf::{HostCleanupProgress, HostConntrack, HostFifo, HostGatewayLoad},
    capture::{Capture, DecodeError, DecodedPacket, GeneralCapture, Protocol, Reject},
    port::{
        BindMode, FRAME_SIZE, GeneratedTx, KickGate, MAX_SEGMENTS, Port, PortBudget, PortConfig,
        PortCounters, RetainedRxHandle, RetainedRxIdentity, RingSnapshot, RxCompletion,
        RxDisposition, SocketStats, TX_METADATA_LEN, TxBatchWake, TxChecksumRequest, TxFrame,
        TxRegistration, TxSink, tx_metadata_fits,
    },
    rtnl::TopologyDrain,
};
