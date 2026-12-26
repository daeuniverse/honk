use aya::Ebpf;
use aya::maps::{Map, MapData};
use aya_obj::generated::{
    bpf_attach_type, bpf_attr,
    bpf_cmd::{BPF_LINK_CREATE, BPF_OBJ_GET_INFO_BY_FD},
    bpf_link_info, bpf_map_info, bpf_map_type,
};
use std::ffi::c_long;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

pub(crate) unsafe fn bpf_syscall(cmd: c_long, attr: &mut bpf_attr) -> Result<c_long, c_long> {
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            attr as *mut bpf_attr,
            core::mem::size_of::<bpf_attr>(),
        )
    };
    if ret < 0 {
        Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO) as c_long)
    } else {
        Ok(ret)
    }
}

pub(crate) fn map_data(map: &Map) -> &MapData {
    match map {
        Map::Array(d)
        | Map::ArrayOfMaps(d)
        | Map::BloomFilter(d)
        | Map::CgroupArray(d)
        | Map::CgroupStorage(d)
        | Map::CgrpStorage(d)
        | Map::CpuMap(d)
        | Map::DevMap(d)
        | Map::DevMapHash(d)
        | Map::HashMap(d)
        | Map::HashOfMaps(d)
        | Map::InodeStorage(d)
        | Map::LpmTrie(d)
        | Map::LruHashMap(d)
        | Map::PerCpuArray(d)
        | Map::PerCpuCgroupStorage(d)
        | Map::PerCpuHashMap(d)
        | Map::PerCpuLruHashMap(d)
        | Map::PerfEventArray(d)
        | Map::ProgramArray(d)
        | Map::Queue(d)
        | Map::ReusePortSockArray(d)
        | Map::RingBuf(d)
        | Map::SockHash(d)
        | Map::SockMap(d)
        | Map::SkStorage(d)
        | Map::Stack(d)
        | Map::StackTraceMap(d)
        | Map::Unsupported(d)
        | Map::XskMap(d) => d,
    }
}

pub(in crate::ebpf) fn map_raw_fd(map: &Map) -> RawFd {
    map_data(map).fd().as_fd().as_raw_fd()
}

/// Attach a loaded cgroup program via FD-owned `BPF_LINK_CREATE` (`flags = 0`).
/// Linux `cgroup_bpf_link_attach` requires zero flags and internally attaches
/// `ALLOW_MULTI`; bypassing Aya avoids its `KernelVersion::at_least(5, 7, 0)`
/// fallback to legacy `BPF_PROG_ATTACH` on 2-segment kernel release strings.
pub(crate) fn attach_cgroup_link(
    prog_fd: BorrowedFd<'_>,
    cgroup: BorrowedFd<'_>,
    attach_type: bpf_attach_type,
) -> io::Result<OwnedFd> {
    let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
    attr.link_create.__bindgen_anon_1.prog_fd = prog_fd.as_raw_fd() as u32;
    attr.link_create.__bindgen_anon_2.target_fd = cgroup.as_raw_fd() as u32;
    attr.link_create.attach_type = attach_type as u32;
    attr.link_create.flags = 0;
    let fd = unsafe { bpf_syscall(BPF_LINK_CREATE as c_long, &mut attr) }
        .map_err(|errno| io::Error::from_raw_os_error(errno as i32))?;
    let fd = RawFd::try_from(fd).map_err(io::Error::other)?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(crate) fn raw_link_info(fd: RawFd) -> io::Result<bpf_link_info> {
    let mut info: bpf_link_info = unsafe { core::mem::zeroed() };
    let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
    attr.info.bpf_fd = fd as u32;
    attr.info.info_len = core::mem::size_of::<bpf_link_info>() as u32;
    attr.info.info = (&mut info as *mut bpf_link_info) as u64;
    unsafe { bpf_syscall(BPF_OBJ_GET_INFO_BY_FD as c_long, &mut attr) }
        .map_err(|errno| io::Error::from_raw_os_error(errno as i32))?;
    Ok(info)
}

pub(crate) fn raw_map_info(fd: RawFd) -> anyhow::Result<bpf_map_info> {
    let mut info: bpf_map_info = unsafe { core::mem::zeroed() };
    let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
    attr.info.bpf_fd = fd as u32;
    attr.info.info_len = core::mem::size_of::<bpf_map_info>() as u32;
    attr.info.info = (&mut info as *mut bpf_map_info) as u64;
    unsafe { bpf_syscall(BPF_OBJ_GET_INFO_BY_FD as c_long, &mut attr) }
        .map_err(|error| anyhow::anyhow!("BPF_OBJ_GET_INFO_BY_FD errno={error}"))?;
    Ok(info)
}

pub(crate) fn validate_map_layout(
    bpf: &Ebpf,
    name: &str,
    type_: bpf_map_type,
    key: u32,
    value: u32,
    entries: u32,
    flags: u32,
) -> anyhow::Result<()> {
    let map = bpf
        .map(name)
        .ok_or_else(|| anyhow::anyhow!("map '{name}' not found"))?;
    let info = raw_map_info(map_raw_fd(map))?;
    anyhow::ensure!(
        info.type_ == type_ as u32
            && info.key_size == key
            && info.value_size == value
            && info.max_entries == entries
            && info.map_flags == flags,
        "map '{name}' has incompatible lifetime layout: type={} key={} value={} entries={} flags={}",
        info.type_,
        info.key_size,
        info.value_size,
        info.max_entries,
        info.map_flags
    );
    Ok(())
}
