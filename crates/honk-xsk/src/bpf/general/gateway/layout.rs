//! Byte offsets in the shared ABI. Stack and scratch bases are emitter-local.
use honk_ebpf_common::{RoutingInput, xdp_gateway::GatewayKey};
use std::mem::offset_of;

pub(super) mod key {
    use super::super::emit::KEY;
    use super::*;
    pub const FAMILY: i16 = KEY + offset_of!(GatewayKey, family) as i16;
    pub const SRC: i16 = KEY + offset_of!(GatewayKey, src) as i16;
    pub const DST: i16 = KEY + offset_of!(GatewayKey, dst) as i16;
    pub const SPORT: i16 = KEY + offset_of!(GatewayKey, sport) as i16;
    pub const DPORT: i16 = KEY + offset_of!(GatewayKey, dport) as i16;
    pub const PROTO: i16 = KEY + offset_of!(GatewayKey, proto) as i16;
    const _: () = assert!(
        size_of::<GatewayKey>() == 48
            && offset_of!(GatewayKey, realm_id) == 0
            && FAMILY - KEY == 4
            && SRC - KEY == 8
            && DST - KEY == 24
            && SPORT - KEY == 40
            && DPORT - KEY == 42
            && PROTO - KEY == 44
    );
}

pub(super) mod input {
    use super::super::emit::SCRATCH_INPUT as BASE;
    use super::*;
    pub const SRC: i16 = BASE + offset_of!(RoutingInput, src_ip) as i16;
    pub const MAC: i16 = BASE + offset_of!(RoutingInput, mac) as i16 + 10; // Six low bytes of the 16-byte field.
    pub const NAME: i16 = BASE + offset_of!(RoutingInput, pname) as i16;
    pub const SPORT: i16 = BASE + offset_of!(RoutingInput, src_port) as i16;
    pub const DPORT: i16 = BASE + offset_of!(RoutingInput, dst_port) as i16;
    pub const PROTO: i16 = BASE + offset_of!(RoutingInput, l4proto) as i16;
    pub const FAMILY: i16 = BASE + offset_of!(RoutingInput, ip_version) as i16;
    pub const DSCP: i16 = BASE + offset_of!(RoutingInput, dscp) as i16;
    pub const NAME_LEN: i16 = BASE + offset_of!(RoutingInput, pname_len) as i16;
    pub const FLAGS: i16 = BASE + offset_of!(RoutingInput, flags) as i16;
    const _: () = assert!(
        SRC - BASE == 0
            && offset_of!(RoutingInput, dst_ip) == 16
            && MAC - BASE == 42
            && NAME - BASE == 48
            && SPORT - BASE == 96
            && DPORT - BASE == 100
            && PROTO - BASE == 104
            && FAMILY - BASE == 108
            && DSCP - BASE == 112
            && NAME_LEN - BASE == 120
            && FLAGS - BASE == 124
    );
}
