use std::io;
use std::mem::size_of;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aya_obj::{
    btf::{Btf, BtfKind},
    generated::bpf_insn,
};

use crate::{Capture, Protocol};
mod attachment;
mod ct;
pub use attachment::{Attachment, OwnedXdpLink};
pub mod gateway;
mod general;
pub use ct::{ConntrackKfuncs, HostConntrack, SkbConntrackKfuncs};
use gateway::{GatewayLoad, GatewayMaps};
pub use general::{AuxGatewayProgram, HostGatewayLoad};
mod tcx_aux;
pub use tcx_aux::{AuxDevicePair, AuxReturnLink, AuxTcxLink, AuxTunGuard, HostFifo};
#[cfg(feature = "host")]
mod tun;

#[cfg(feature = "host")]
pub use tun::{TunKernelOffsets, TunMaps, TunProgramConfig, TunPrograms, TunTraceTarget};
fn fdinfo_memlock(info: &str) -> io::Result<usize> {
    let mut charge = None;
    for line in info.lines() {
        if let Some(value) = line.strip_prefix("memlock:") {
            let value = value.trim();
            if charge.is_some()
                || value.is_empty()
                || !value.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(invalid_data("invalid or duplicate BPF fdinfo memlock"));
            }
            charge = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| invalid_data("BPF fdinfo memlock overflow"))?,
            );
        }
    }
    // Empty LPM tries report zero (kernel/bpf/lpm_trie.c, 6.12 and 7.2.5).
    charge.ok_or_else(|| invalid_data("BPF fdinfo memlock missing"))
}

pub fn kernel_memory_bytes(fd: BorrowedFd<'_>) -> io::Result<usize> {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))?;
    fdinfo_memlock(&info)
}

const BPF_MAP_CREATE: u32 = 0;
const BPF_MAP_LOOKUP_ELEM: u32 = 1;
const BPF_MAP_UPDATE_ELEM: u32 = 2;
const BPF_MAP_DELETE_ELEM: u32 = 3;
const BPF_PROG_LOAD: u32 = 5;
const BPF_OBJ_GET_INFO_BY_FD: u32 = 15;
const BPF_BTF_LOAD: u32 = 18;
const MAX_INSNS: usize = 1_000_000;
const BPF_LINK_CREATE: u32 = 28;
const BPF_LINK_UPDATE: u32 = 29;
const BPF_PROG_TYPE_XDP: u32 = 6;
const BPF_XDP: u32 = 37;
const BPF_LINK_TYPE_XDP: u32 = 6;
const BPF_F_REPLACE: u32 = 4;
#[cfg(test)]
const XDP_FLAGS_UPDATE_IF_NOEXIST: u32 = 1;
#[cfg(test)]
const XDP_FLAGS_REPLACE: u32 = 1 << 4;
const XDP_FLAGS_DRV_MODE: u32 = 4;
const XDP_DROP: i32 = 1;
const XDP_PASS: i32 = 2;
const MAX_QUEUES: u32 = 256;

#[repr(C)]
struct MapCreateAttr {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    inner_map_fd: u32,
    numa_node: u32,
    map_name: [u8; 16],
}

#[repr(C)]
struct MapElemAttr {
    map_fd: u32,
    reserved: u32,
    key: u64,
    value: u64,
    flags: u64,
}

#[repr(C)]
#[derive(Default)]
struct ProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
    prog_btf_fd: u32,
    func_info_rec_size: u32,
    func_info: u64,
    func_info_cnt: u32,
    line_info_rec_size: u32,
    line_info: u64,
    line_info_cnt: u32,
    attach_btf_id: u32,
    attach_prog_fd: u32,
    core_relo_cnt: u32,
    fd_array: u64,
}

#[repr(C)]
#[derive(Default)]
struct BtfLoadAttr {
    btf: u64,
    btf_log_buf: u64,
    btf_size: u32,
    btf_log_size: u32,
    btf_log_level: u32,
    btf_log_true_size: u32,
}

#[repr(C)]
struct FuncInfo {
    insn_off: u32,
    type_id: u32,
}

struct RoutingSubprog {
    insn_off: u32,
    input_size: u32,
    output_size: u32,
}

impl RoutingSubprog {
    fn func_info(&self) -> [FuncInfo; 2] {
        [
            FuncInfo {
                insn_off: 0,
                type_id: 12,
            },
            FuncInfo {
                insn_off: self.insn_off,
                type_id: 14,
            },
        ]
    }
}

#[repr(C)]
struct InfoAttr {
    bpf_fd: u32,
    info_len: u32,
    info: u64,
}
#[repr(C)]
#[derive(Default)]
struct ProgInfo {
    kind: u32,
    id: u32,
}

fn bpf<T>(command: u32, attr: &mut T) -> io::Result<RawFd> {
    // SAFETY: callers supply the command's repr(C) UAPI layout and keep every
    // referenced buffer alive and appropriately readable/writable through this call.
    let result = unsafe { libc::syscall(libc::SYS_bpf, command, attr as *mut T, size_of::<T>()) };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        i32::try_from(result).map_err(|_| io::Error::other("BPF syscall result exceeds RawFd"))
    }
}

fn bpf_fd<T>(command: u32, attr: &mut T) -> io::Result<OwnedFd> {
    let fd = bpf(command, attr)?;
    // SAFETY: these commands return a newly owned descriptor on success.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn object_info<T>(fd: BorrowedFd<'_>, info: &mut T) -> io::Result<()> {
    let mut attr = InfoAttr {
        bpf_fd: fd.as_raw_fd() as u32,
        info_len: size_of::<T>() as u32,
        info: info as *mut T as u64,
    };
    bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr)?;
    if (attr.info_len as usize) < size_of::<T>() {
        return Err(invalid_data("short BPF object information"));
    }
    Ok(())
}

fn object_name(name: &[u8]) -> [u8; 16] {
    let mut result = [0; 16];
    assert!(name.len() < result.len());
    result[..name.len()].copy_from_slice(name);
    result
}

fn create_map(kind: u32, value_size: u32, entries: u32, name: &[u8]) -> io::Result<OwnedFd> {
    bpf_fd(
        BPF_MAP_CREATE,
        &mut MapCreateAttr {
            map_type: kind,
            key_size: 4,
            value_size,
            max_entries: entries,
            map_flags: 0,
            inner_map_fd: 0,
            numa_node: 0,
            map_name: object_name(name),
        },
    )
}

fn map_attr(fd: BorrowedFd<'_>, key: &u32, value: u64) -> MapElemAttr {
    MapElemAttr {
        map_fd: fd.as_raw_fd() as u32,
        reserved: 0,
        key: key as *const u32 as u64,
        value,
        flags: 0,
    }
}

struct GatewayProgramConfig {
    capture: crate::capture::GeneralCapture,
    ipv4_broadcasts: Vec<Ipv4Addr>,
}

/// Queue registrations and capture counters survive replacement of either XDP program.
pub struct ProgramQueueMaps {
    counters: OwnedFd,
    xsks: OwnedFd,
    queues: u32,
}

pub struct Programs {
    queue_maps: Arc<ProgramQueueMaps>,
    discover: OwnedFd,
    data: OwnedFd,
    discover_id: u32,
    data_id: u32,
    _gateway_fds: Vec<OwnedFd>,
    gateway_config: Option<std::sync::Arc<GatewayProgramConfig>>,
}

impl Programs {
    pub fn queue_maps(&self) -> &Arc<ProgramQueueMaps> {
        &self.queue_maps
    }

    pub fn object_fds(&self) -> [BorrowedFd<'_>; 4] {
        [
            &self.queue_maps.counters,
            &self.queue_maps.xsks,
            &self.discover,
            &self.data,
        ]
        .map(AsFd::as_fd)
    }

    pub fn load_general_gateway(
        capture: &crate::capture::GeneralCapture,
        queues: u32,
        ipv4_broadcasts: &[Ipv4Addr],
        gateway: gateway::GatewayLoad<'_>,
    ) -> io::Result<Self> {
        validate_capture(capture, queues)?;
        let config = std::sync::Arc::new(GatewayProgramConfig {
            capture: capture.clone(),
            ipv4_broadcasts: ipv4_broadcasts.to_vec(),
        });
        Self::load_gateway_with_maps(
            config,
            ProgramQueueMaps::new(queues, b"honk_xdp_count", b"honk_xdp_xsks")?,
            gateway,
        )
    }

    pub fn reload_general_gateway(&self, gateway: gateway::GatewayLoad<'_>) -> io::Result<Self> {
        let config = self
            .gateway_config
            .as_ref()
            .ok_or_else(|| invalid_data("not a gateway program"))?;
        Self::load_gateway_with_maps(
            std::sync::Arc::clone(config),
            Arc::clone(&self.queue_maps),
            gateway,
        )
    }

    fn load_gateway_with_maps(
        config: std::sync::Arc<GatewayProgramConfig>,
        queue_maps: Arc<ProgramQueueMaps>,
        gateway: gateway::GatewayLoad<'_>,
    ) -> io::Result<Self> {
        let retained = gateway.validate_and_retain()?;
        let capture = &config.capture;
        let vlan_kfunc = vlan_kfunc(capture)?;
        Self::load_pair(&queue_maps, Some(&config), retained, |data, log| {
            let mut program = general::build_gateway(
                capture,
                &config.ipv4_broadcasts,
                queue_maps.queues,
                queue_maps.counters.as_raw_fd(),
                queue_maps.xsks.as_raw_fd(),
                data,
                vlan_kfunc,
                &gateway,
            )?;
            program.kfunc_btf = gateway
                .conntrack
                .and_then(|ct| ct.btf.as_ref())
                .map(OwnedFd::try_clone)
                .transpose()?;
            let (fd, id) = load_program(
                &program,
                if data {
                    b"honk_gw_data"
                } else {
                    b"honk_gw_boot"
                },
                log,
            )?;
            if let Some(dns) = gateway.dns {
                dns.validate_program(fd.as_fd(), id)?;
                if tracing::enabled!(tracing::Level::DEBUG)
                    && let Some(stats) = log_text(log)
                        .lines()
                        .rev()
                        .find(|line| line.starts_with("processed "))
                {
                    tracing::debug!(program_id = id, data, stats, "gateway DNS shadow verifier");
                }
            }
            Ok((fd, id))
        })
    }

    fn load_pair(
        queue_maps: &Arc<ProgramQueueMaps>,
        config: Option<&Arc<GatewayProgramConfig>>,
        retained: Vec<OwnedFd>,
        mut load: impl FnMut(bool, &mut [u8]) -> io::Result<(OwnedFd, u32)>,
    ) -> io::Result<Self> {
        let mut log = vec![0; 1 << 20];
        let (discover, discover_id) = load(false, &mut log)?;
        let (data, data_id) = load(true, &mut log)?;
        Ok(Self {
            queue_maps: Arc::clone(queue_maps),
            discover,
            data,
            discover_id,
            data_id,
            _gateway_fds: retained,
            gateway_config: config.cloned(),
        })
    }

    pub fn load_general(
        capture: &crate::capture::GeneralCapture,
        queues: u32,
        ipv4_broadcasts: &[Ipv4Addr],
    ) -> io::Result<Self> {
        validate_capture(capture, queues)?;
        let maps = ProgramQueueMaps::new(queues, b"honk_xdp_count", b"honk_xdp_xsks")?;
        let vlan_kfunc = vlan_kfunc(capture)?;
        Self::load_pair(&maps, None, Vec::new(), |data, log| {
            let program = general::build(
                capture,
                ipv4_broadcasts,
                queues,
                maps.counters.as_raw_fd(),
                maps.xsks.as_raw_fd(),
                data,
                vlan_kfunc,
            )?;
            load_program(
                &program,
                if data {
                    b"honk_xdp_data"
                } else {
                    b"honk_xdp_guard"
                },
                log,
            )
        })
    }
}

#[derive(Debug)]
pub struct CaptureCounters {
    pub per_queue: Vec<u64>,
    pub fragments: u64,
    pub options: u64,
    pub malformed: u64,
}

impl Programs {
    pub fn load(capture: &Capture, queues: u32) -> io::Result<Self> {
        validate_queues(queues)?;
        let maps = ProgramQueueMaps::new(queues, b"honk_x0_count", b"honk_x0_xsks")?;
        Self::load_pair(&maps, None, Vec::new(), |data, log| {
            let program = build_program(
                capture,
                queues,
                maps.counters.as_raw_fd(),
                maps.xsks.as_raw_fd(),
                data,
            )?;
            load_program(
                &program,
                if data {
                    b"honk_x0_data"
                } else {
                    b"honk_x0_disc"
                },
                log,
            )
        })
    }

    pub fn discover_prog_id(&self) -> u32 {
        self.discover_id
    }

    pub fn data_prog_id(&self) -> u32 {
        self.data_id
    }

    pub fn discover_fd(&self) -> BorrowedFd<'_> {
        self.discover.as_fd()
    }

    pub fn data_fd(&self) -> BorrowedFd<'_> {
        self.data.as_fd()
    }

    pub fn counters(&self) -> io::Result<CaptureCounters> {
        self.queue_maps.counters()
    }

    pub fn metadata_failures(&self) -> io::Result<u64> {
        self.queue_maps.metadata_failures()
    }

    pub fn insert_xsk(&self, queue: u32, fd: BorrowedFd<'_>) -> io::Result<()> {
        self.queue_maps.insert_xsk(queue, fd)
    }

    pub fn delete_xsk(&self, queue: u32) -> io::Result<()> {
        self.queue_maps.delete_xsk(queue)
    }
}

impl ProgramQueueMaps {
    fn new(queues: u32, counter: &[u8], xsk: &[u8]) -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            counters: create_map(2, 8, queues + 4, counter)?,
            xsks: create_map(17, 4, queues, xsk)?,
            queues,
        }))
    }
    fn counters(&self) -> io::Result<CaptureCounters> {
        let mut per_queue = Vec::with_capacity(self.queues as usize);
        for queue in 0..self.queues {
            per_queue.push(self.counter(queue)?);
        }
        Ok(CaptureCounters {
            per_queue,
            fragments: self.counter(self.queues)?,
            options: self.counter(self.queues + 1)?,
            malformed: self.counter(self.queues + 2)?,
        })
    }

    /// Runtime metadata-preparation failures, not a preflight capability proof.
    /// Wire-only and legacy narrow-tuple programs reserve this slot but never increment it.
    pub fn metadata_failures(&self) -> io::Result<u64> {
        self.counter(self.queues + 3)
    }

    fn counter(&self, key: u32) -> io::Result<u64> {
        let mut value = 0u64;
        bpf(
            BPF_MAP_LOOKUP_ELEM,
            &mut map_attr(self.counters.as_fd(), &key, &mut value as *mut u64 as u64),
        )?;
        Ok(value)
    }

    fn insert_xsk(&self, queue: u32, fd: BorrowedFd<'_>) -> io::Result<()> {
        self.check_queue(queue)?;
        let value = fd.as_raw_fd() as u32;
        bpf(
            BPF_MAP_UPDATE_ELEM,
            &mut map_attr(self.xsks.as_fd(), &queue, &value as *const u32 as u64),
        )?;
        Ok(())
    }

    pub fn delete_xsk(&self, queue: u32) -> io::Result<()> {
        self.check_queue(queue)?;
        match bpf(
            BPF_MAP_DELETE_ELEM,
            &mut map_attr(self.xsks.as_fd(), &queue, 0),
        ) {
            Ok(_) => Ok(()),
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn check_queue(&self, queue: u32) -> io::Result<()> {
        if queue >= self.queues {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "XSK queue exceeds capture map",
            ))
        } else {
            Ok(())
        }
    }
}

fn validate_capture(capture: &crate::GeneralCapture, queues: u32) -> io::Result<()> {
    validate_queues(queues)?;
    if !capture.authority.is_valid()
        || capture.bypass_mark == 0
        || capture.bypass_mark & honk_ebpf_common::CLASSIFIED_MARK != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid XDP capture authority or bypass mark",
        ));
    }
    Ok(())
}

fn vlan_kfunc(capture: &crate::GeneralCapture) -> io::Result<Option<u32>> {
    capture
        .vlan_metadata
        .then(|| {
            Btf::from_sys_fs()?.id_by_type_name_kind("bpf_xdp_metadata_rx_vlan_tag", BtfKind::Func)
        })
        .transpose()
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!("RX VLAN kfunc BTF: {error}"),
            )
        })
}

fn validate_queues(queues: u32) -> io::Result<()> {
    if !(1..=MAX_QUEUES).contains(&queues) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "RX queue count must be 1..=256",
        ));
    }
    Ok(())
}

fn load_program(program: &Program, name: &[u8], log: &mut [u8]) -> io::Result<(OwnedFd, u32)> {
    load_typed_program(program, name, log, BPF_PROG_TYPE_XDP, BPF_XDP)
}

fn build_gateway_btf(input_size: u32, output_size: u32) -> Vec<u8> {
    use BtfKind::{Array, Func, FuncProto, Int, Ptr, Struct};
    let mut strings = vec![0];
    let mut name = |s: &str| {
        let off = strings.len() as u32;
        strings.extend(s.bytes().chain([0]));
        off
    };
    let [words, ctx, input, output, ready] =
        ["words", "ctx", "input", "output", "ready"].map(&mut name);
    // IDs are one-based and local to this table; func_info names the FUNC, not its prototype.
    let mut types = Vec::new();
    let mut record = |name: u32, kind: BtfKind, vlen: u32, size: u32, payload: &[u32]| {
        types.extend([name, (kind as u32) << 24 | vlen, size]);
        types.extend_from_slice(payload);
    };
    record(name("int"), Int, 0, 4, &[1 << 24 | 32]);
    record(name("u32"), Int, 0, 4, &[32]);
    record(name("u64"), Int, 0, 8, &[64]);
    for (id, size, tag) in [
        (4, input_size, "honk_gw_in"),
        (7, output_size, "honk_gw_out"),
    ] {
        record(0, Array, 0, 0, &[3, 2, size / 8]);
        record(name(tag), Struct, 1, size, &[words, id, 0]);
        record(0, Ptr, 0, id + 1, &[]);
    }
    record(0, Ptr, 0, 0, &[]);
    record(0, FuncProto, 1, 1, &[ctx, 10]);
    record(name("honk_gw_main"), Func, 1, 11, &[]);
    record(0, FuncProto, 3, 1, &[input, 6, output, 9, ready, 2]);
    record(name("honk_gw_route"), Func, 1, 13, &[]);
    let len = (types.len() * 4) as u32;
    let mut bytes = Vec::with_capacity(24 + len as usize + strings.len());
    bytes.extend(0xeb9fu16.to_ne_bytes());
    bytes.extend([1, 0]);
    bytes.extend(
        [24, 0, len, len, strings.len() as u32]
            .into_iter()
            .chain(types)
            .flat_map(u32::to_ne_bytes),
    );
    bytes.extend(strings);
    bytes
}

fn resource_errno(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM)
    )
}
fn log_text(log: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(log.split(|&b| b == 0).next().unwrap_or_default())
}

fn load_gateway_btf(input_size: u32, output_size: u32) -> io::Result<OwnedFd> {
    let bytes = build_gateway_btf(input_size, output_size);
    let mut attr = BtfLoadAttr {
        btf: bytes.as_ptr() as u64,
        btf_size: bytes.len() as u32,
        ..Default::default()
    };
    bpf_fd(BPF_BTF_LOAD, &mut attr).map_err(|first| {
        if resource_errno(&first) {
            return first;
        }
        let mut log = vec![0u8; 64 << 10];
        attr.btf_log_buf = log.as_mut_ptr() as u64;
        attr.btf_log_size = log.len() as u32;
        attr.btf_log_level = 1;
        let _diagnostic = bpf_fd(BPF_BTF_LOAD, &mut attr);
        io::Error::new(
            first.kind(),
            format!("BPF_BTF_LOAD: {first}\n{}", log_text(&log)),
        )
    })
}

fn program_load_error(shadow: bool, error: io::Error, name: &[u8], log: &[u8]) -> io::Error {
    if resource_errno(&error) {
        return error;
    }
    let budget = shadow && error.raw_os_error() == Some(libc::E2BIG);
    let error = io::Error::new(
        error.kind(),
        format!(
            "BPF_PROG_LOAD {}: {error}\n{}",
            String::from_utf8_lossy(name),
            log_text(log)
        ),
    );
    if budget {
        gateway::dns_load_error("verifier_budget", error)
    } else {
        error
    }
}

fn load_typed_program(
    program: &Program,
    name: &[u8],
    log: &mut [u8],
    kind: u32,
    attach_type: u32,
) -> io::Result<(OwnedFd, u32)> {
    log.fill(0);
    let fd_array = [
        0u32,
        program
            .kfunc_btf
            .as_ref()
            .map_or(0, |fd| fd.as_raw_fd() as u32),
    ];
    let mut attr = ProgLoadAttr {
        prog_type: kind,
        insn_cnt: u32::try_from(program.len)
            .map_err(|_| invalid_data("XDP instruction count overflow"))?,
        insns: program.insns.as_ptr() as u64,
        license: c"GPL".as_ptr() as u64,
        log_level: if program.dns_shadow { 4 } else { 1 }, // BPF_LOG_STATS for the shadow budget gate.
        log_size: log.len() as u32,
        log_buf: log.as_mut_ptr() as u64,
        prog_flags: program.flags,
        prog_name: object_name(name),
        prog_ifindex: program.ifindex,
        expected_attach_type: attach_type,
        fd_array: if program.kfunc_btf.is_some() {
            fd_array.as_ptr() as u64
        } else {
            0
        },
        ..ProgLoadAttr::default()
    };
    let (btf_fd, funcs);
    if let Some(route) = &program.routing_subprog {
        btf_fd = load_gateway_btf(route.input_size, route.output_size)?;
        funcs = route.func_info();
        attr.prog_btf_fd = btf_fd.as_raw_fd() as u32;
        attr.func_info_rec_size = size_of::<FuncInfo>() as u32;
        attr.func_info = funcs.as_ptr() as u64;
        attr.func_info_cnt = funcs.len() as u32;
    }
    let fd = bpf_fd(BPF_PROG_LOAD, &mut attr).map_err(|first| {
        if program.dns_shadow
            && !resource_errno(&first)
            && first.raw_os_error() != Some(libc::E2BIG)
        {
            log.fill(0);
            attr.log_level = 1;
            let _diagnostic = bpf_fd(BPF_PROG_LOAD, &mut attr);
        }
        program_load_error(program.dns_shadow, first, name, log)
    })?;
    let mut info = ProgInfo::default();
    object_info(fd.as_fd(), &mut info)?;
    if info.kind != kind || info.id == 0 {
        return Err(invalid_data("BPF program identity readback mismatch"));
    }
    Ok((fd, info.id))
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct XdpState {
    pub attached: u8,
    pub prog_id: u32,
    pub drv_prog_id: u32,
    pub skb_prog_id: u32,
    pub hw_prog_id: u32,
    pub flags: u32,
}

pub(crate) fn require_native(state: XdpState, program: u32) -> io::Result<XdpState> {
    if state.attached != 1
        || state.prog_id != program
        || state.drv_prog_id != program
        || state.skb_prog_id != 0
        || state.hw_prog_id != 0
    {
        return Err(invalid_data("native DRV XDP attachment readback mismatch"));
    }
    Ok(state)
}

pub fn xdp_absent(ifindex: u32) -> io::Result<bool> {
    let state = xdp_state(ifindex)?;
    Ok(state.attached == 0
        && state.prog_id == 0
        && state.drv_prog_id == 0
        && state.skb_prog_id == 0
        && state.hw_prog_id == 0)
}

fn validate_ifindex(ifindex: u32) -> io::Result<()> {
    if ifindex == 0 || ifindex > i32::MAX as u32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid XDP interface index",
        ));
    }
    Ok(())
}

pub fn xdp_state(ifindex: u32) -> io::Result<XdpState> {
    validate_ifindex(ifindex)?;
    let mut request = [0u8; 32];
    request[..4].copy_from_slice(&32u32.to_ne_bytes());
    request[4..6].copy_from_slice(&18u16.to_ne_bytes());
    request[6..8].copy_from_slice(&1u16.to_ne_bytes());
    request[8..12].copy_from_slice(&1u32.to_ne_bytes());
    request[20..24].copy_from_slice(&(ifindex as i32).to_ne_bytes());
    exchange_netlink(&request, |bytes| parse_link_messages(bytes, 1, ifindex))
}

#[cfg(test)]
fn xdp_update_request(ifindex: u32, program: RawFd, expected: Option<RawFd>) -> ([u8; 60], usize) {
    let mut request = [0u8; 60];
    let length = if expected.is_some() { 60 } else { 52 };
    request[..4].copy_from_slice(&(length as u32).to_ne_bytes());
    request[4..6].copy_from_slice(&19u16.to_ne_bytes()); // RTM_SETLINK
    request[6..8].copy_from_slice(&5u16.to_ne_bytes()); // REQUEST | ACK
    request[8..12].copy_from_slice(&1u32.to_ne_bytes());
    request[20..24].copy_from_slice(&(ifindex as i32).to_ne_bytes());
    request[32..34].copy_from_slice(&((length - 32) as u16).to_ne_bytes());
    request[34..36].copy_from_slice(&(43u16 | 0x8000).to_ne_bytes()); // IFLA_XDP
    let flags = XDP_FLAGS_DRV_MODE
        | if expected.is_some() {
            XDP_FLAGS_REPLACE
        } else {
            XDP_FLAGS_UPDATE_IF_NOEXIST
        };
    for (offset, kind, value) in [(36, 1u16, program as u32), (44, 3, flags)] {
        request[offset..offset + 2].copy_from_slice(&8u16.to_ne_bytes());
        request[offset + 2..offset + 4].copy_from_slice(&kind.to_ne_bytes());
        request[offset + 4..offset + 8].copy_from_slice(&value.to_ne_bytes());
    }
    if let Some(expected) = expected {
        request[52..54].copy_from_slice(&8u16.to_ne_bytes());
        request[54..56].copy_from_slice(&8u16.to_ne_bytes()); // IFLA_XDP_EXPECTED_FD
        request[56..60].copy_from_slice(&expected.to_ne_bytes());
    }
    (request, length)
}

#[cfg(test)]
fn set_xdp(ifindex: u32, program: RawFd, expected: Option<RawFd>) -> io::Result<()> {
    let (request, length) = xdp_update_request(ifindex, program, expected);
    exchange_netlink(&request[..length], |bytes| parse_setlink_ack(bytes, 1))
}

#[cfg(test)]
fn parse_setlink_ack(bytes: &[u8], sequence: u32) -> io::Result<Option<()>> {
    let mut outcome = None;
    for message in crate::rtnl::messages(bytes, crate::rtnl::TailPolicy::AllowUnpaddedTail) {
        let message = message?;
        if message.seq == sequence {
            if message.flags & 0x10 != 0 {
                return Err(invalid_data("interrupted netlink ACK"));
            }
            if message.kind == 2 {
                if message.body.len() < 20 {
                    return Err(invalid_data("truncated netlink ACK request"));
                }
                let request = &message.body[4..20];
                if u32::from_ne_bytes(request[..4].try_into().unwrap()) < 32
                    || u16::from_ne_bytes(request[4..6].try_into().unwrap()) != 19
                    || u16::from_ne_bytes(request[6..8].try_into().unwrap()) & 5 != 5
                    || u32::from_ne_bytes(request[8..12].try_into().unwrap()) != sequence
                {
                    return Err(invalid_data("netlink ACK request identity mismatch"));
                }
                let error = i32::from_ne_bytes(message.body[..4].try_into().unwrap());
                if error > 0 || error == i32::MIN || outcome.replace(error).is_some() {
                    return Err(invalid_data("invalid or duplicate netlink ACK outcome"));
                }
            }
        }
    }
    match outcome {
        Some(0) => Ok(Some(())),
        Some(error) => Err(io::Error::from_raw_os_error(-error)),
        None => Ok(None),
    }
}

fn exchange_netlink<T>(
    request: &[u8],
    parse: impl FnMut(&[u8]) -> io::Result<Option<T>>,
) -> io::Result<T> {
    let mut buffer = [0u8; 16_384];
    exchange_netlink_buffer(request, &mut buffer, parse)
}

pub(crate) fn exchange_netlink_buffer<T>(
    request: &[u8],
    buffer: &mut [u8],
    mut parse: impl FnMut(&[u8]) -> io::Result<Option<T>>,
) -> io::Result<T> {
    let fd = crate::rtnl::open_route_socket(true, 0)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match crate::rtnl::send_kernel_nonblocking(fd.as_fd(), request) {
            Ok(sent) if sent == request.len() => break,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short route netlink send",
                ));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                crate::rtnl::wait_netlink(fd.as_fd(), libc::POLLOUT, deadline)?;
            }
            Err(error) => return Err(error),
        }
    }
    loop {
        crate::rtnl::wait_netlink(fd.as_fd(), libc::POLLIN, deadline)?;
        let received = match crate::rtnl::recv_kernel_nonblocking(
            fd.as_fd(),
            buffer,
            "invalid route netlink reply sender or extent",
        ) {
            Ok(received) => received,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        };
        if let Some(reply) = parse(&buffer[..received])? {
            return Ok(reply);
        }
    }
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn parse_xdp_attributes(bytes: &[u8]) -> io::Result<XdpState> {
    let mut state = XdpState::default();
    crate::rtnl::attributes(bytes, |kind, value| {
        if kind == 2 {
            if value.len() != 1 {
                return Err(invalid_data("invalid IFLA_XDP_ATTACHED extent"));
            }
            state.attached = value[0];
        } else if (3..=7).contains(&kind) {
            let value = u32::from_ne_bytes(
                value
                    .try_into()
                    .map_err(|_| invalid_data("invalid IFLA_XDP integer extent"))?,
            );
            match kind {
                3 => state.flags = value,
                4 => state.prog_id = value,
                5 => state.drv_prog_id = value,
                6 => state.skb_prog_id = value,
                7 => state.hw_prog_id = value,
                _ => unreachable!(),
            }
        }
        Ok(())
    })?;
    Ok(state)
}

fn parse_link_messages(bytes: &[u8], sequence: u32, ifindex: u32) -> io::Result<Option<XdpState>> {
    let mut found = None;
    for message in crate::rtnl::messages(bytes, crate::rtnl::TailPolicy::AllowUnpaddedTail) {
        let message = message?;
        if message.seq == sequence {
            if message.flags & 0x10 != 0 {
                return Err(invalid_data("interrupted RTM_GETLINK reply"));
            }
            let body = message.body;
            match message.kind {
                2 => {
                    let error = i32::from_ne_bytes(
                        body.get(..4)
                            .ok_or_else(|| invalid_data("truncated netlink error"))?
                            .try_into()
                            .unwrap(),
                    );
                    if error < 0 {
                        return Err(io::Error::from_raw_os_error(
                            error
                                .checked_neg()
                                .ok_or_else(|| invalid_data("invalid netlink errno"))?,
                        ));
                    }
                    if error != 0 {
                        return Err(invalid_data("invalid positive netlink errno"));
                    }
                }
                3 if found.is_none() => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "RTM_GETLINK did not return the interface",
                    ));
                }
                4 => return Err(invalid_data("RTM_GETLINK overrun")),
                16 => {
                    if body.len() < 16 {
                        return Err(invalid_data("truncated ifinfomsg"));
                    }
                    let actual_index = i32::from_ne_bytes(body[4..8].try_into().unwrap());
                    if actual_index == ifindex as i32 {
                        let mut state = XdpState::default();
                        crate::rtnl::attributes(&body[16..], |kind, value| {
                            if kind == 43 {
                                state = parse_xdp_attributes(value)?;
                            }
                            Ok(())
                        })?;
                        if found.replace(state).is_some() {
                            return Err(invalid_data("duplicate RTM_GETLINK interface reply"));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(found)
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Insn {
    code: u8,
    regs: u8,
    off: i16,
    imm: i32,
}

impl Insn {
    const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        let regs = if cfg!(target_endian = "little") {
            dst | src << 4
        } else {
            dst << 4 | src
        };
        Self {
            code,
            regs,
            off,
            imm,
        }
    }
}

const LD_MAP: u8 = 0x18;
const LDX_W: u8 = 0x61;
const LDX_H: u8 = 0x69;
const LDX_B: u8 = 0x71;
const ST_W: u8 = 0x62;
const STX_W: u8 = 0x63;
const ATOMIC_ADD_DW: u8 = 0xdb;
const MOV_K: u8 = 0xb7;
const MOV_X: u8 = 0xbf;
const MOV32_X: u8 = 0xbc;
const XOR32_X: u8 = 0xac;
const RSH32_K: u8 = 0x74;
const AND32_K: u8 = 0x54;
const ADD_K: u8 = 0x07;
const ADD_X: u8 = 0x0f;
const AND_K: u8 = 0x57;
const LSH_K: u8 = 0x67;
const RSH_K: u8 = 0x77;
const BE16: u8 = 0xdc;
const JA: u8 = 0x05;
const JEQ_K: u8 = 0x15;
const JGT_K: u8 = 0x25;
const JGT_X: u8 = 0x2d;
const JGE_K: u8 = 0x35;
const JSET_K: u8 = 0x45;
const JNE_K: u8 = 0x55;
const JNE_X: u8 = 0x5d;
const JNE32_K: u8 = 0x56;
const JLT_K: u8 = 0xa5;
const CALL: u8 = 0x85;
const EXIT: u8 = 0x95;

#[derive(Clone, Copy)]
#[repr(usize)]
enum Label {
    Pass,
    Drop,
    Fragments,
    Options,
    Malformed,
    CountDrop,
    Ipv4,
    Ipv6,
    Selected,
}

struct Program {
    insns: Vec<Insn>,
    len: usize,
    flags: u32,
    dns_shadow: bool,
    ifindex: u32,
    routing_subprog: Option<RoutingSubprog>,
    pub(super) kfunc_btf: Option<OwnedFd>,
}

struct Builder {
    program: Program,
    labels: [usize; 9],
    jumps: [(usize, Label); 512],
    jump_count: usize,
    error: Option<io::Error>,
}

impl Builder {
    fn new() -> Self {
        Self {
            program: Program {
                insns: Vec::with_capacity(4096),
                len: 0,
                flags: 0,
                dns_shadow: false,
                ifindex: 0,
                routing_subprog: None,
                kfunc_btf: None,
            },
            labels: [usize::MAX; 9],
            jumps: [(0, Label::Pass); 512],
            jump_count: 0,
            error: None,
        }
    }

    fn emit(&mut self, instruction: Insn) -> usize {
        let at = self.program.len;
        self.program.insns.push(instruction);
        self.program.len += 1;
        at
    }

    fn jump(&mut self, instruction: Insn, target: Label) {
        let at = self.emit(instruction);
        if let Some(slot) = self.jumps.get_mut(self.jump_count) {
            *slot = (at, target);
            self.jump_count += 1;
        } else {
            self.error = Some(io::Error::other("too many XDP program jumps"));
        }
    }

    fn label(&mut self, label: Label) {
        if self.labels[label as usize] != usize::MAX {
            self.error = Some(io::Error::other("duplicate XDP program label"));
        }
        self.labels[label as usize] = self.program.len;
    }

    fn map_fd(&mut self, fd: RawFd) {
        self.emit(Insn::new(LD_MAP, 1, 1, 0, fd));
        self.emit(Insn::default());
    }

    fn bound(&mut self, length: i32, target: Label) {
        self.emit(Insn::new(MOV_X, 0, 6, 0, 0));
        self.emit(Insn::new(ADD_K, 0, 0, 0, length));
        self.jump(Insn::new(JGT_X, 0, 7, 0, 0), target);
    }

    fn count(&mut self, counters_fd: RawFd) {
        self.map_fd(counters_fd);
        self.emit(Insn::new(MOV_X, 2, 10, 0, 0));
        self.emit(Insn::new(ADD_K, 2, 0, 0, -4));
        self.emit(Insn::new(CALL, 0, 0, 0, 1));
        self.jump(Insn::new(JEQ_K, 0, 0, 0, 0), Label::Drop);
        self.emit(Insn::new(MOV_K, 1, 0, 0, 1));
        self.emit(Insn::new(ATOMIC_ADD_DW, 0, 1, 0, 0));
    }

    fn finish(mut self) -> io::Result<Program> {
        if let Some(error) = self.error {
            return Err(error);
        }
        for &(at, label) in &self.jumps[..self.jump_count] {
            let target = self.labels[label as usize];
            if target >= self.program.len {
                return Err(io::Error::other("unresolved XDP program label"));
            }
            let offset = target
                .checked_sub(at)
                .and_then(|n| n.checked_sub(1))
                .and_then(|n| i16::try_from(n).ok())
                .ok_or_else(|| io::Error::other("XDP jump offset exceeds i16 or is backward"))?;
            self.program.insns[at].off = offset;
        }
        Ok(self.program)
    }
}

fn build_program(
    capture: &Capture,
    queues: u32,
    counters_fd: RawFd,
    xsks_fd: RawFd,
    data: bool,
) -> io::Result<Program> {
    validate_queues(queues)?;
    let mut b = Builder::new();
    b.emit(Insn::new(LDX_W, 6, 1, 0, 0));
    b.emit(Insn::new(LDX_W, 7, 1, 4, 0));
    b.emit(Insn::new(LDX_W, 8, 1, 16, 0));
    b.bound(14, Label::Pass);
    b.emit(Insn::new(LDX_H, 0, 6, 12, 0));
    b.jump(
        Insn::new(JNE_K, 0, 0, 0, u16::from_ne_bytes([8, 0]) as i32),
        Label::Pass,
    );
    b.bound(34, Label::Pass);
    b.emit(Insn::new(LDX_B, 0, 6, 23, 0));
    b.jump(
        Insn::new(JNE_K, 0, 0, 0, i32::from(capture.protocol.number())),
        Label::Pass,
    );
    b.emit(Insn::new(LDX_W, 0, 6, 26, 0));
    b.jump(
        Insn::new(
            JNE32_K,
            0,
            0,
            0,
            u32::from_ne_bytes(capture.client.ip().octets()) as i32,
        ),
        Label::Pass,
    );
    b.emit(Insn::new(LDX_W, 0, 6, 30, 0));
    b.jump(
        Insn::new(
            JNE32_K,
            0,
            0,
            0,
            u32::from_ne_bytes(capture.service.ip().octets()) as i32,
        ),
        Label::Pass,
    );
    // The exclusive IP/protocol fence must precede ports and MAC guards: later
    // fragments have no ports and must never reach the colocated kernel service.
    b.emit(Insn::new(LDX_H, 0, 6, 20, 0));
    b.jump(
        Insn::new(JSET_K, 0, 0, 0, u16::from_be(0x3fff) as i32),
        Label::Fragments,
    );
    b.emit(Insn::new(LDX_B, 0, 6, 14, 0));
    b.emit(Insn::new(AND_K, 0, 0, 0, 0xf0));
    b.jump(Insn::new(JNE_K, 0, 0, 0, 0x40), Label::Malformed);
    b.emit(Insn::new(LDX_B, 0, 6, 14, 0));
    b.emit(Insn::new(AND_K, 0, 0, 0, 0x0f));
    b.jump(Insn::new(JNE_K, 0, 0, 0, 5), Label::Options);
    let l4_min = match capture.protocol {
        Protocol::Tcp => 20,
        Protocol::Udp => 8,
    };
    b.emit(Insn::new(LDX_H, 9, 6, 16, 0));
    b.emit(Insn::new(BE16, 9, 0, 0, 16));
    b.jump(Insn::new(JLT_K, 9, 0, 0, 20 + l4_min), Label::Malformed);
    b.jump(Insn::new(JGT_K, 9, 0, 0, 1500), Label::Malformed);
    b.emit(Insn::new(MOV_X, 0, 6, 0, 0));
    b.emit(Insn::new(ADD_K, 0, 0, 0, 14));
    b.emit(Insn::new(ADD_X, 0, 9, 0, 0));
    b.jump(Insn::new(JGT_X, 0, 7, 0, 0), Label::Malformed);
    b.bound(34 + l4_min, Label::Malformed);
    match capture.protocol {
        Protocol::Tcp => {
            b.emit(Insn::new(LDX_B, 0, 6, 46, 0));
            b.emit(Insn::new(RSH_K, 0, 0, 0, 4));
            b.emit(Insn::new(LSH_K, 0, 0, 0, 2));
            b.jump(Insn::new(JLT_K, 0, 0, 0, 20), Label::Malformed);
            b.emit(Insn::new(ADD_K, 0, 0, 0, 20));
            b.jump(Insn::new(JGT_X, 0, 9, 0, 0), Label::Malformed);
        }
        Protocol::Udp => {
            b.emit(Insn::new(LDX_H, 0, 6, 38, 0));
            b.emit(Insn::new(BE16, 0, 0, 0, 16));
            b.emit(Insn::new(MOV_X, 1, 9, 0, 0));
            b.emit(Insn::new(ADD_K, 1, 0, 0, -20));
            b.jump(Insn::new(JNE_X, 0, 1, 0, 0), Label::Malformed);
        }
    }
    for (offset, port) in [(34, capture.client.port()), (36, capture.service.port())] {
        b.emit(Insn::new(LDX_H, 0, 6, offset, 0));
        b.jump(
            Insn::new(JNE_K, 0, 0, 0, i32::from(port.to_be())),
            Label::Pass,
        );
    }
    for (offset, mac) in [(0, capture.own_mac), (6, capture.peer_mac)] {
        b.emit(Insn::new(LDX_W, 0, 6, offset, 0));
        b.jump(
            Insn::new(
                JNE32_K,
                0,
                0,
                0,
                u32::from_ne_bytes(mac[..4].try_into().unwrap()) as i32,
            ),
            Label::Malformed,
        );
        b.emit(Insn::new(LDX_H, 0, 6, offset + 4, 0));
        b.jump(
            Insn::new(
                JNE_K,
                0,
                0,
                0,
                i32::from(u16::from_ne_bytes([mac[4], mac[5]])),
            ),
            Label::Malformed,
        );
    }
    b.jump(Insn::new(JGE_K, 8, 0, 0, queues as i32), Label::Malformed);
    b.emit(Insn::new(STX_W, 10, 8, -4, 0));
    b.count(counters_fd);
    if data {
        b.map_fd(xsks_fd);
        b.emit(Insn::new(MOV_X, 2, 8, 0, 0));
        b.emit(Insn::new(MOV_K, 3, 0, 0, XDP_DROP));
        b.emit(Insn::new(CALL, 0, 0, 0, 51));
        b.emit(Insn::new(EXIT, 0, 0, 0, 0));
    } else {
        b.jump(Insn::new(JA, 0, 0, 0, 0), Label::Drop);
    }
    for (label, key) in [
        (Label::Fragments, queues),
        (Label::Options, queues + 1),
        (Label::Malformed, queues + 2),
    ] {
        b.label(label);
        b.emit(Insn::new(ST_W, 10, 0, -4, key as i32));
        b.jump(Insn::new(JA, 0, 0, 0, 0), Label::CountDrop);
    }
    b.label(Label::CountDrop);
    b.count(counters_fd);
    b.label(Label::Drop);
    b.emit(Insn::new(MOV_K, 0, 0, 0, XDP_DROP));
    b.emit(Insn::new(EXIT, 0, 0, 0, 0));
    b.label(Label::Pass);
    b.emit(Insn::new(MOV_K, 0, 0, 0, XDP_PASS));
    b.emit(Insn::new(EXIT, 0, 0, 0, 0));
    b.finish()
}

#[cfg(test)]
mod tests {
    use super::attachment::{LinkCreateAttr, LinkInfo, LinkUpdateAttr};
    use super::*;

    #[test]
    fn gateway_function_btf_has_two_global_typed_entry_points() {
        use std::ffi::CStr;
        let bytes = build_gateway_btf(128, 376);
        let btf = Btf::parse(&bytes, Default::default()).unwrap();
        let records = RoutingSubprog {
            insn_off: 37,
            input_size: 128,
            output_size: 376,
        }
        .func_info();
        assert_eq!(
            records.map(|r| (r.insn_off, r.type_id)),
            [(0, 12), (37, 14)]
        );
        for (name, id) in [("honk_gw_main", 12), ("honk_gw_route", 14)] {
            assert_eq!(btf.id_by_type_name_kind(name, BtfKind::Func).unwrap(), id);
        }
        assert_eq!(u16::from_ne_bytes(bytes[..2].try_into().unwrap()), 0xeb9f);
        assert_eq!(&bytes[2..4], &[1, 0]);
        let word = |at: usize| u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap());
        assert_eq!((word(4), word(8), word(12)), (24, 0, word(16)));
        let end = 24 + word(12) as usize;
        let strings = &bytes[end..];
        assert_eq!(strings.len(), word(20) as usize);
        assert_eq!((strings.first(), strings.last()), (Some(&0), Some(&0)));
        let name = |off: u32| {
            CStr::from_bytes_until_nul(&strings[off as usize..])
                .unwrap()
                .to_str()
                .unwrap()
        };
        let (words, tail) = bytes[24..end].as_chunks::<4>();
        assert!(tail.is_empty());
        let types: Vec<_> = words.iter().copied().map(u32::from_ne_bytes).collect();
        assert_eq!(24 + 4 * types.len(), end);
        let mut cursor = types.as_slice();
        let mut record = |tag: &str, kind: u32, vlen: u32, size: u32, payload: usize| {
            let (r, rest) = cursor.split_at(3 + payload);
            cursor = rest;
            assert_eq!((name(r[0]), r[1], r[2]), (tag, (kind << 24) | vlen, size));
            &r[3..]
        };
        assert_eq!(record("int", 1, 0, 4, 1), [0x01000020]);
        assert_eq!(record("u32", 1, 0, 4, 1), [32]);
        assert_eq!(record("u64", 1, 0, 8, 1), [64]);
        for (id, count, tag) in [(4, 16, "honk_gw_in"), (7, 47, "honk_gw_out")] {
            assert_eq!(record("", 3, 0, 0, 3), [3, 2, count]);
            let member = record(tag, 4, 1, count * 8, 3);
            assert_eq!((name(member[0]), member[1], member[2]), ("words", id, 0));
            record("", 2, 0, id + 1, 0);
        }
        record("", 2, 0, 0, 0);
        let main = record("", 13, 1, 1, 2);
        assert_eq!((name(main[0]), main[1]), ("ctx", 10));
        record("honk_gw_main", 12, 1, 11, 0);
        let route = record("", 13, 3, 1, 6);
        assert_eq!(
            route
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| (name(p[0]), p[1]))
                .collect::<Vec<_>>(),
            [("input", 6), ("output", 9), ("ready", 2)]
        );
        record("honk_gw_route", 12, 1, 13, 0);
        assert!(cursor.is_empty());
    }

    #[test]
    fn gateway_load_attributes_match_uapi_prefixes() {
        use std::mem::offset_of;
        assert_eq!(
            [
                size_of::<BtfLoadAttr>(),
                size_of::<FuncInfo>(),
                size_of::<ProgLoadAttr>()
            ],
            [32, 8, 128]
        );
        assert_eq!(
            [
                offset_of!(BtfLoadAttr, btf),
                offset_of!(BtfLoadAttr, btf_log_buf),
                offset_of!(BtfLoadAttr, btf_size),
                offset_of!(BtfLoadAttr, btf_log_size),
                offset_of!(BtfLoadAttr, btf_log_level),
                offset_of!(BtfLoadAttr, btf_log_true_size)
            ],
            [0, 8, 16, 20, 24, 28]
        );
        assert_eq!(
            [
                offset_of!(FuncInfo, insn_off),
                offset_of!(FuncInfo, type_id)
            ],
            [0, 4]
        );
        assert_eq!(
            [
                offset_of!(ProgLoadAttr, prog_btf_fd),
                offset_of!(ProgLoadAttr, func_info_rec_size),
                offset_of!(ProgLoadAttr, func_info),
                offset_of!(ProgLoadAttr, func_info_cnt),
                offset_of!(ProgLoadAttr, fd_array)
            ],
            [72, 76, 80, 88, 120]
        );
    }

    #[test]
    fn gateway_routing_validation_preserves_branches_and_map_authority() {
        let i = |code, src, off, imm| bpf_insn {
            code,
            _bitfield_1: bpf_insn::new_bitfield_1(0, src),
            off,
            imm,
        };
        let good = [
            i(LDX_H, 6, 48, 0),
            i(JLT_K, 0, 2, 2),
            i(JNE32_K, 0, 1, -1),
            i(0x4f, 3, 0, 0),
            i(EXIT, 0, 0, 0),
        ];
        for retain in [false, true] {
            let validate = |v: &[bpf_insn]| {
                if retain {
                    gateway::retain_routing(v).map(drop)
                } else {
                    gateway::validate_routing(v)
                }
            };
            validate(&good).unwrap();
            for off in [-3, 3] {
                let mut bad = good;
                bad[1].off = off;
                assert!(validate(&bad).is_err());
            }
            for branch in [JLT_K, JNE32_K] {
                assert!(
                    validate(&[
                        i(branch, 0, 1, 0),
                        i(LD_MAP, 1, 0, 0),
                        i(0, 0, 0, 0),
                        i(EXIT, 0, 0, 0)
                    ])
                    .is_err()
                );
            }
            assert!(validate(&[i(CALL, 0, 1, 1), i(EXIT, 0, 0, 0)]).is_err());
        }
        let scalar = [i(LD_MAP, 0, 0, 0), i(0, 0, 0, 42), i(EXIT, 0, 0, 0)];
        gateway::validate_routing(&scalar).unwrap();
        assert!(gateway::retain_routing(&scalar).is_err());
    }

    #[test]
    fn only_shadow_e2big_is_a_program_verifier_budget_failure() {
        for shadow in [false, true] {
            for errno in [
                libc::E2BIG,
                libc::EMFILE,
                libc::ENFILE,
                libc::ENOMEM,
                libc::EACCES,
                libc::ENOSPC,
                libc::EINVAL,
                libc::EPERM,
                libc::ENODEV,
            ] {
                let err = program_load_error(
                    shadow,
                    io::Error::from_raw_os_error(errno),
                    b"honk_host_gw",
                    b"diagnostic\0old bytes",
                );
                assert_eq!(
                    gateway::gateway_dns_load_failure(&err),
                    (shadow && errno == libc::E2BIG).then_some("verifier_budget")
                );
                if [libc::EMFILE, libc::ENFILE, libc::ENOMEM].contains(&errno) {
                    assert_eq!(err.raw_os_error(), Some(errno));
                } else {
                    assert!(err.to_string().ends_with("diagnostic"));
                }
            }
        }
    }

    #[test]
    fn canonical_instruction_storage_exceeds_wrapper_capacity_without_panicking() {
        let mut builder = Builder::new();
        for _ in 0..5000 {
            builder.emit(Insn::new(MOV_K, 0, 0, 0, 0));
        }
        assert_eq!(builder.program.len, 5000);
        assert_eq!(builder.program.insns.len(), 5000);
    }

    fn capture(protocol: Protocol) -> Capture {
        Capture {
            protocol,
            client: "10.10.10.251:41000".parse().unwrap(),
            service: "10.10.10.252:42000".parse().unwrap(),
            own_mac: [0x58, 0x47, 0xca, 0x74, 0xec, 0x9d],
            peer_mac: [0xba, 0xda, 0x2e, 0x00, 0x76, 0xa0],
        }
    }

    #[test]
    fn program_builder_rejects_invalid_queue_domains() {
        assert!(build_program(&capture(Protocol::Udp), 0, 10, 11, true).is_err());
        assert!(build_program(&capture(Protocol::Udp), 257, 10, 11, true).is_err());
        let mut unresolved = Builder::new();
        unresolved.jump(Insn::new(JA, 0, 0, 0, 0), Label::Drop);
        assert!(unresolved.finish().is_err());
    }

    #[test]
    fn native_attachment_requires_consistent_driver_identity() {
        let native = XdpState {
            attached: 1,
            prog_id: 12,
            drv_prog_id: 12,
            ..XdpState::default()
        };
        assert!(require_native(native, 12).is_ok());
        for foreign in [
            XdpState {
                prog_id: 13,
                ..native
            },
            XdpState {
                skb_prog_id: 13,
                ..native
            },
            XdpState {
                hw_prog_id: 13,
                ..native
            },
            XdpState {
                attached: 2,
                drv_prog_id: 0,
                skb_prog_id: 12,
                ..native
            },
            XdpState {
                drv_prog_id: 13,
                ..native
            },
            XdpState {
                attached: 3,
                drv_prog_id: 0,
                hw_prog_id: 12,
                ..native
            },
            XdpState {
                attached: 4,
                ..native
            },
            XdpState::default(),
        ] {
            assert!(require_native(foreign, 12).is_err());
        }
    }

    #[test]
    fn queued_kernel_setlink_ack_survives_an_expired_send_deadline() {
        // No interface index or name: the kernel must reject this without touching a link.
        let (request, length) = xdp_update_request(0, -1, Some(-1));
        // SAFETY: socket has scalar arguments and returns a unique owned descriptor.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        assert!(raw >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: the request and kernel address remain live during the synchronous send.
        assert_eq!(
            unsafe {
                libc::sendto(
                    raw,
                    request.as_ptr().cast(),
                    length,
                    0,
                    std::ptr::from_ref(&kernel).cast(),
                    size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            },
            length as isize
        );
        let deadline = Instant::now() - Duration::from_secs(1);
        crate::rtnl::wait_netlink(fd.as_fd(), libc::POLLIN, deadline).unwrap();
        let mut reply = [0u8; 512];
        // SAFETY: reply is writable for its whole extent; no sender address is requested.
        let received = unsafe {
            libc::recv(
                raw,
                reply.as_mut_ptr().cast(),
                reply.len(),
                libc::MSG_DONTWAIT,
            )
        };
        assert!(received >= 20);
        let error = parse_setlink_ack(&reply[..received as usize], 1).unwrap_err();
        assert!(matches!(
            error.raw_os_error(),
            Some(libc::EINVAL | libc::EPERM)
        ));
        assert_eq!(
            crate::rtnl::wait_netlink(fd.as_fd(), libc::POLLIN, deadline)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            crate::rtnl::wait_netlink(fd.as_fd(), libc::POLLOUT, deadline)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }

    fn attribute(bytes: &mut Vec<u8>, kind: u16, value: &[u8]) {
        let length = 4 + value.len();
        bytes.extend_from_slice(&(length as u16).to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(value);
        bytes.resize((bytes.len() + 3) & !3, 0);
    }

    #[test]
    fn netlink_readback_checks_nested_extents_and_native_identity() {
        let mut nested = Vec::new();
        attribute(&mut nested, 2, &[1]);
        attribute(&mut nested, 3, &4u32.to_ne_bytes());
        attribute(&mut nested, 4, &123u32.to_ne_bytes());
        attribute(&mut nested, 5, &123u32.to_ne_bytes());
        let mut reply = vec![0; 32];
        reply[4..6].copy_from_slice(&16u16.to_ne_bytes());
        reply[8..12].copy_from_slice(&1u32.to_ne_bytes());
        reply[20..24].copy_from_slice(&7i32.to_ne_bytes());
        attribute(&mut reply, 43 | 0x8000, &nested);
        let length = reply.len() as u32;
        reply[..4].copy_from_slice(&length.to_ne_bytes());
        let state = parse_link_messages(&reply, 1, 7).unwrap().unwrap();
        assert_eq!(require_native(state, 123).unwrap().flags, 4);
        assert!(require_native(state, 124).is_err());
        assert!(parse_link_messages(&reply, 2, 7).unwrap().is_none());
        assert!(parse_link_messages(&reply, 1, 8).unwrap().is_none());
        for end in 1..reply.len() {
            assert!(parse_link_messages(&reply[..end], 1, 7).is_err());
        }
        for bad in [
            &[3, 0, 2, 0][..],
            &[8, 0, 4, 0, 1][..],
            &[5, 0, 4, 0, 1][..],
        ] {
            assert!(parse_xdp_attributes(bad).is_err());
        }
        assert_eq!(size_of::<MapElemAttr>(), 32);
        assert_eq!(size_of::<ProgLoadAttr>(), 128);
        assert_eq!(std::mem::offset_of!(ProgLoadAttr, attach_btf_id), 108);
        assert_eq!(std::mem::offset_of!(ProgLoadAttr, attach_prog_fd), 112);
        assert_eq!(std::mem::offset_of!(ProgLoadAttr, core_relo_cnt), 116);
        assert_eq!(std::mem::offset_of!(ProgLoadAttr, fd_array), 120);
        assert_eq!(size_of::<LinkCreateAttr>(), 16);
        assert_eq!(size_of::<LinkUpdateAttr>(), 16);
        assert_eq!(std::mem::offset_of!(LinkInfo, ifindex), 16);
    }
}
