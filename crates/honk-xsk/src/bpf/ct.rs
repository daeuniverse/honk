use super::encoding::{HostLayout, TCP_CLOSE, TCP_TIME_WAIT};
use super::{bpf, bpf_fd, invalid_data, object_info};
use honk_netstack::{MemoryBudget, MemoryReservation};
use std::io::{self, Read as _};
use std::mem::size_of;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::{Arc, OnceLock};

const BTF_LIMIT: usize = 256 << 20;
const BTF_RECORD_HEADER: usize = 12;
const VMLINUX: &str = "/sys/kernel/btf/vmlinux";
const CONNTRACK: &str = "/sys/kernel/btf/nf_conntrack";
static TCX_STRUCT_SIZES: OnceLock<[usize; 3]> = OnceLock::new();
static CT_TCP_STATE: OnceLock<i16> = OnceLock::new();

struct Bounds {
    base: usize,
    module: Option<usize>,
}

impl Bounds {
    fn read() -> io::Result<Self> {
        let base = admitted_size(std::fs::metadata(VMLINUX)?.len())?;
        let module = match std::fs::metadata(CONNTRACK) {
            Ok(metadata) => Some(admitted_size(metadata.len())?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        if base
            .checked_add(module.unwrap_or(0))
            .is_none_or(|size| size > BTF_LIMIT)
        {
            return Err(invalid_data(
                "combined kernel BTF exceeds construction bound",
            ));
        }
        Ok(Self { base, module })
    }

    fn construction_bytes(&self) -> usize {
        let base = btf_footprint(self.base);
        // The module readback or merged image can coexist with the base parser and module bytes.
        base + self.module.map_or(0, |module| self.base + 2 * module)
    }
}

fn admitted_size(size: u64) -> io::Result<usize> {
    usize::try_from(size)
        .ok()
        .filter(|size| (24..=BTF_LIMIT).contains(size))
        .ok_or_else(|| invalid_data("kernel BTF size outside construction bound"))
}

fn record_capacity(bytes: usize) -> usize {
    1 + bytes / BTF_RECORD_HEADER
}

fn btf_footprint(bytes: usize) -> usize {
    bytes + record_capacity(bytes) * size_of::<usize>()
}

fn reserve_btf(root: &Arc<MemoryBudget>, bytes: usize) -> io::Result<MemoryReservation> {
    root.reserve(bytes).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::OutOfMemory,
            "kernel BTF construction capacity",
        )
    })
}

fn read_bounded(path: &str, admitted: usize) -> io::Result<Vec<u8>> {
    let mut file = std::fs::File::open(path)?;
    if admitted_size(file.metadata()?.len())? != admitted {
        return Err(invalid_data("kernel BTF size changed after admission"));
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(admitted)
        .map_err(io::Error::other)?;
    bytes.resize(admitted, 0);
    file.read_exact(&mut bytes)?;
    if file.read(&mut [0u8; 1])? != 0 || file.metadata()?.len() != admitted as u64 {
        return Err(invalid_data("kernel BTF grew beyond admitted read"));
    }
    Ok(bytes)
}

pub(super) fn tcx_struct_sizes() -> io::Result<[usize; 3]> {
    TCX_STRUCT_SIZES
        .get()
        .copied()
        .ok_or_else(|| invalid_data("kernel TCX object sizes were not admitted"))
}

pub(super) fn tcx_struct_sizes_accounted(root: &Arc<MemoryBudget>) -> io::Result<[usize; 3]> {
    if let Some(&sizes) = TCX_STRUCT_SIZES.get() {
        return Ok(sizes);
    }
    let size = admitted_size(std::fs::metadata(VMLINUX)?.len())?;
    let _memory = reserve_btf(root, btf_footprint(size))?;
    let sizes = Types::parse(read_bounded(VMLINUX, size)?)?.tcx_struct_sizes()?;
    let _ = TCX_STRUCT_SIZES.set(sizes);
    Ok(sizes)
}

#[repr(C)]
struct CtOptions {
    netns_id: i32,
    error: i32,
    l4proto: u8,
    dir: u8,
    ct_zone_id: u16,
    ct_zone_dir: u8,
    reserved: [u8; 3],
}

const CT_OPTIONS_FIELDS: [(&str, u32, i16); 7] = [
    (
        "netns_id",
        4,
        std::mem::offset_of!(CtOptions, netns_id) as i16,
    ),
    ("error", 4, std::mem::offset_of!(CtOptions, error) as i16),
    (
        "l4proto",
        1,
        std::mem::offset_of!(CtOptions, l4proto) as i16,
    ),
    ("dir", 1, std::mem::offset_of!(CtOptions, dir) as i16),
    (
        "ct_zone_id",
        2,
        std::mem::offset_of!(CtOptions, ct_zone_id) as i16,
    ),
    (
        "ct_zone_dir",
        1,
        std::mem::offset_of!(CtOptions, ct_zone_dir) as i16,
    ),
    (
        "reserved",
        3,
        std::mem::offset_of!(CtOptions, reserved) as i16,
    ),
];

/// Conntrack kfunc IDs and their independently selected BTF FD-array indices.
pub struct ConntrackKfuncs {
    pub lookup: u32,
    pub release: u32,
    /// Zero selects vmlinux; one selects the module FD in `btf`.
    pub lookup_offset: i16,
    /// Zero selects vmlinux; one selects the module FD in `btf`.
    pub release_offset: i16,
    /// Keeps split-module BTF alive while programs using its IDs are loaded.
    pub btf: Option<OwnedFd>,
}

/// Running-kernel fields used for the association attached to this outgoing skb.
pub struct HostConntrack {
    pub(super) layout: HostLayout,
    pub(super) lookup: SkbConntrackKfuncs,
    skb_shared_info_size: usize,
}

impl HostConntrack {
    pub fn skb_shared_info_size(&self) -> usize {
        self.skb_shared_info_size
    }

    pub(super) fn skb_end_limit(&self) -> io::Result<i32> {
        use honk_ebpf_common::xdp_gateway::HOST_SKB_CHARGE_MAX;

        // SKB_DATA_ALIGN rounds the tail to SMP_CACHE_BYTES. A page upper-bounds
        // that alignment on the supported kernels without assuming a cache line size.
        let page = super::tcx_aux::kernel_page_size()?;
        self.skb_shared_info_size
            .checked_next_multiple_of(page)
            .and_then(|tail| (HOST_SKB_CHARGE_MAX as usize).checked_sub(tail))
            .and_then(|end| i32::try_from(end).ok())
            .filter(|end| *end > 0)
            .ok_or_else(|| invalid_data("skb shared tail exceeds Host queue capacity"))
    }

    pub fn discover_accounted(root: &Arc<MemoryBudget>) -> io::Result<Self> {
        let bounds = Bounds::read()?;
        let _memory = reserve_btf(root, bounds.construction_bytes())?;
        let base = Types::parse(read_bounded(VMLINUX, bounds.base)?)?;
        let (types, module, base_types) =
            base.with_conntrack(bounds.module, "bpf_skb_ct_lookup")?;
        let lookup = SkbConntrackKfuncs(ConntrackKfuncs::from_types(
            &types,
            module,
            base_types,
            "bpf_skb_ct_lookup",
            "__sk_buff",
        )?);
        let (_, skb) = types.named("sk_buff", 4)?;
        let (headers_offset, headers_type) = types
            .member(skb, "headers", 0)?
            .ok_or_else(|| invalid_data("missing sk_buff.headers"))?;
        let headers = types.resolve(headers_type)?;
        let (_, device) = types.named("net_device", 4)?;
        // __dev_queue_xmit sets this bit around TC redirect so the private hop
        // skips netfilter egress writers before the TUN's timestamp check.
        if types.member(device, "nf_hooks_egress", 0)?.is_some() {
            types.bit(headers, "nf_skip_egress")?;
        }
        let (encap, mask) = types.bit(headers, "encapsulation")?;
        let encap = i16::try_from(i64::from(headers_offset) + i64::from(encap))
            .map_err(|_| invalid_data("skb encapsulation offset overflow"))?;
        let (_, sock) = types.named("sock", 4)?;
        let (_, ct) = types.named("nf_conn", 4)?;
        let (_, shinfo) = types.named("skb_shared_info", 4)?;
        let skb_shared_info_size = types.word(shinfo + 8)? as usize;
        if skb_shared_info_size == 0 || types.field(ct, "ct_general", 4)? != 0 {
            return Err(invalid_data(
                "incompatible skb_shared_info or nf_conn reference",
            ));
        }
        let cast = types.named("bpf_cast_to_kern_ctx", 12)?.0;
        Ok(Self {
            lookup,
            skb_shared_info_size,
            layout: HostLayout {
                cast: i32::try_from(cast).map_err(|_| invalid_data("BTF function ID overflow"))?,
                nfct: i16::try_from(types.field(skb, "_nfct", 8)?)
                    .map_err(|_| invalid_data("skb CT offset overflow"))?,
                mac_header: i16::try_from(types.field(skb, "mac_header", 2)?)
                    .map_err(|_| invalid_data("skb MAC offset overflow"))?,
                network_header: i16::try_from(types.field(skb, "network_header", 2)?)
                    .map_err(|_| invalid_data("skb network offset overflow"))?,
                encapsulation: (encap, mask),
                sk: i16::try_from(types.field(skb, "sk", 8)?)
                    .map_err(|_| invalid_data("skb socket offset overflow"))?,
                zone: types.ct_zone_offset(ct)?,
                skb_truesize: i16::try_from(types.field(skb, "truesize", 4)?)
                    .map_err(|_| invalid_data("skb truesize offset overflow"))?,
                skb_end: i16::try_from(types.field(skb, "end", 4)?)
                    .map_err(|_| invalid_data("skb end offset overflow"))?,
                disconnects: i32::try_from(types.field(sock, "sk_disconnects", 4)?)
                    .map_err(|_| invalid_data("TCP disconnect offset overflow"))?,
                kernel_socket: types.bit(sock, "sk_kern_sock")?,
            },
        })
    }
}

/// Conntrack lookup authority for a `SCHED_CLS` skb context.
pub struct SkbConntrackKfuncs(pub(super) ConntrackKfuncs);

impl SkbConntrackKfuncs {
    /// Resolve the running kernel's TC conntrack lookup and release ABI.
    pub fn read() -> io::Result<Self> {
        Self::read_with_bounds(Bounds::read()?)
    }

    /// Charge the temporary BTF images and type indexes to the shared capture budget.
    pub fn read_accounted(root: &Arc<MemoryBudget>) -> io::Result<Self> {
        let bounds = Bounds::read()?;
        let _memory = reserve_btf(root, bounds.construction_bytes())?;
        Self::read_with_bounds(bounds)
    }

    fn read_with_bounds(bounds: Bounds) -> io::Result<Self> {
        ConntrackKfuncs::read_lookup(bounds, "bpf_skb_ct_lookup", "__sk_buff").map(Self)
    }
}

impl ConntrackKfuncs {
    pub(super) fn has_call_authority(&self) -> bool {
        self.lookup != 0
            && self.release != 0
            && [self.lookup_offset, self.release_offset]
                .into_iter()
                .all(|i| i == 0 || (i == 1 && self.btf.is_some()))
    }

    /// Resolve the running kernel's XDP conntrack lookup and release ABI.
    pub fn read() -> io::Result<Self> {
        Self::read_lookup(Bounds::read()?, "bpf_xdp_ct_lookup", "xdp_md")
    }

    pub(super) fn tcp_state_offset(&self) -> io::Result<i16> {
        if let Some(&offset) = CT_TCP_STATE.get() {
            return Ok(offset);
        }
        // Callers may construct the public kfunc descriptor themselves.
        Self::read()?;
        CT_TCP_STATE
            .get()
            .copied()
            .ok_or_else(|| invalid_data("missing CT TCP layout"))
    }

    fn read_lookup(bounds: Bounds, lookup_name: &str, context: &str) -> io::Result<Self> {
        let base = Types::parse(read_bounded(VMLINUX, bounds.base)?)?;
        if context == "__sk_buff"
            && TCX_STRUCT_SIZES.get().is_none()
            && let Ok(sizes) = base.tcx_struct_sizes()
        {
            let _ = TCX_STRUCT_SIZES.set(sizes);
        }
        let (btf, module, base_types) = base.with_conntrack(bounds.module, lookup_name)?;
        Self::from_types(&btf, module, base_types, lookup_name, context)
    }

    fn from_types(
        btf: &Types,
        module: Option<OwnedFd>,
        base_types: u32,
        lookup_name: &str,
        context: &str,
    ) -> io::Result<Self> {
        let (_, opts) = btf.named("bpf_ct_opts", 4)?;
        if btf.word(opts + 8)? as usize != size_of::<CtOptions>() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "conntrack requires 16-byte bpf_ct_opts",
            ));
        }
        for (name, size, expected) in CT_OPTIONS_FIELDS {
            if btf.field(opts, name, size)? != expected as u32 {
                return Err(invalid_data("conntrack options layout mismatch"));
            }
        }
        let lookup = btf.function(lookup_name, Some(context))?;
        let release = btf.function("bpf_ct_release", None)?;
        let state = btf.ct_tcp_state()?;
        if *CT_TCP_STATE.get_or_init(|| state) != state {
            return Err(invalid_data("kernel CT TCP layout changed"));
        }
        Ok(Self {
            lookup,
            release,
            lookup_offset: i16::from(lookup > base_types),
            release_offset: i16::from(release > base_types),
            btf: module,
        })
    }
}

struct Types {
    bytes: Vec<u8>,
    records: Vec<usize>,
    strings: usize,
    strings_end: usize,
}

impl Types {
    fn word(&self, at: usize) -> io::Result<u32> {
        let bytes = self
            .bytes
            .get(at..at + 4)
            .ok_or_else(|| invalid_data("short kernel BTF"))?;
        Ok(u32::from_ne_bytes(
            bytes
                .try_into()
                .map_err(|_| invalid_data("short kernel BTF word"))?,
        ))
    }

    fn name(&self, offset: u32) -> io::Result<&str> {
        let start = self
            .strings
            .checked_add(offset as usize)
            .ok_or_else(|| invalid_data("BTF string overflow"))?;
        let bytes = self
            .bytes
            .get(start..self.strings_end)
            .ok_or_else(|| invalid_data("BTF string outside section"))?;
        let end = bytes
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(|| invalid_data("unterminated BTF string"))?;
        std::str::from_utf8(&bytes[..end]).map_err(|_| invalid_data("invalid BTF name"))
    }

    fn record(&self, id: u32) -> io::Result<usize> {
        self.records
            .get(id as usize)
            .copied()
            .filter(|at| *at != usize::MAX)
            .ok_or_else(|| invalid_data("invalid BTF type reference"))
    }

    fn resolve(&self, mut id: u32) -> io::Result<usize> {
        for _ in 0..32 {
            let at = self.record(id)?;
            match self.word(at + 4)? >> 24 & 31 {
                8..=11 | 18 => id = self.word(at + 8)?,
                _ => return Ok(at),
            }
        }
        Err(invalid_data("cyclic BTF qualifiers"))
    }

    fn named(&self, name: &str, kind: u32) -> io::Result<(u32, usize)> {
        for (id, &at) in self.records.iter().enumerate().skip(1) {
            if self.word(at + 4)? >> 24 & 31 == kind && self.name(self.word(at)?)? == name {
                return Ok((id as u32, at));
            }
        }
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("conntrack requires kernel BTF {name}"),
        ))
    }

    fn ct_tcp_state(&self) -> io::Result<i16> {
        for (kind, stride) in [(6, 8), (19, 12)] {
            let at = match self.named("tcp_conntrack", kind) {
                Ok((_, at)) => at,
                Err(error) if error.kind() == io::ErrorKind::Unsupported => continue,
                Err(error) => return Err(error),
            };
            for (name, expected) in [
                ("TCP_CONNTRACK_TIME_WAIT", TCP_TIME_WAIT),
                ("TCP_CONNTRACK_CLOSE", TCP_CLOSE),
            ] {
                let mut found = false;
                for i in 0..(self.word(at + 4)? & 0xffff) as usize {
                    let entry = at + 12 + i * stride;
                    if self.name(self.word(entry)?)? == name {
                        if found
                            || self.word(entry + 4)? != expected as u32
                            || (kind == 19 && self.word(entry + 8)? != 0)
                        {
                            return Err(invalid_data(
                                "kernel TCP conntrack enum conflicts with UAPI",
                            ));
                        }
                        found = true;
                    }
                }
                if !found {
                    return Err(invalid_data("incomplete kernel TCP conntrack enum"));
                }
            }
        }

        let (_, mut parent) = self.named("nf_conn", 4)?;
        let mut offset = 0u32;
        for (field, kind, name) in [
            ("proto", 5, "nf_conntrack_proto"),
            ("tcp", 4, "ip_ct_tcp"),
            ("state", 1, ""),
        ] {
            let (member_offset, id) = self
                .member(parent, field, 0)?
                .ok_or_else(|| invalid_data("missing CT TCP state member"))?;
            let child = self.resolve(id)?;
            let size = self.word(child + 8)?;
            let parent_size = self.word(parent + 8)?;
            if self.word(child + 4)? >> 24 & 31 != kind
                || (!name.is_empty() && self.name(self.word(child)?)? != name)
                || size == 0
                || member_offset
                    .checked_add(size)
                    .is_none_or(|end| end > parent_size)
            {
                return Err(invalid_data("incompatible CT TCP state member"));
            }
            offset = offset
                .checked_add(member_offset)
                .ok_or_else(|| invalid_data("CT TCP state offset overflow"))?;
            parent = child;
        }
        if self.word(parent + 8)? != 1 || self.word(parent + 12)? & !(2 << 24) != 8 {
            return Err(invalid_data("CT TCP state requires a full unsigned byte"));
        }
        i16::try_from(offset)
            .map_err(|_| invalid_data("CT TCP state outside BPF instruction range"))
    }

    fn tcx_struct_sizes(&self) -> io::Result<[usize; 3]> {
        let mut sizes = [0; 3];
        for (name, size) in ["tcx_link", "tcx_entry", "file"]
            .into_iter()
            .zip(&mut sizes)
        {
            let (_, at) = self.named(name, 4)?;
            *size = self.word(at + 8)? as usize;
            if *size == 0 {
                return Err(invalid_data("zero-sized kernel TCX object"));
            }
        }
        Ok(sizes)
    }

    fn ct_zone_offset(&self, ct: usize) -> io::Result<Option<i16>> {
        // In both stock layouts the declarations are timeout, [zone], tuplehash.
        // Checking the adjacent names also rejects an unexpected bitfield or a
        // renamed member where a disabled CONFIG_NF_CONNTRACK_ZONES has no field.
        let count = (self.word(ct + 4)? & 0xffff) as usize;
        let mut previous = "";
        for index in 0..count {
            let member = ct + 12 + index * 12;
            let name = self.name(self.word(member)?)?;
            if name == "tuplehash" {
                let timeout_end = self
                    .field(ct, "timeout", 4)?
                    .checked_add(4)
                    .ok_or_else(|| invalid_data("CT timeout offset overflow"))?;
                let (tuple_offset, tuple_type) = self
                    .member(ct, "tuplehash", 0)?
                    .ok_or_else(|| invalid_data("invalid nf_conn.tuplehash"))?;
                let array = self.resolve(tuple_type)?;
                if tuple_offset < timeout_end
                    || tuple_offset >= self.word(ct + 8)?
                    || self.word(array + 4)? >> 24 & 31 != 3
                    || self.word(array + 20)? != 2
                {
                    return Err(invalid_data("invalid nf_conn timeout or tuplehash"));
                }
                return match previous {
                    "timeout"
                        if self.member(ct, "zone", 0)?.is_none()
                            && timeout_end.checked_next_multiple_of(8) == Some(tuple_offset) =>
                    {
                        Ok(None)
                    }
                    "zone" => {
                        let (base, ty) = self
                            .member(ct, "zone", 0)?
                            .ok_or_else(|| invalid_data("invalid nf_conn.zone"))?;
                        let zone = self.resolve(ty)?;
                        if self.word(zone + 4)? >> 24 & 31 != 4
                            || self.name(self.word(zone)?)? != "nf_conntrack_zone"
                        {
                            return Err(invalid_data("incompatible nf_conn.zone type"));
                        }
                        let size = self.word(zone + 8)?;
                        if base < timeout_end
                            || base.checked_add(size).is_none_or(|end| end > tuple_offset)
                        {
                            return Err(invalid_data("nf_conn.zone overlaps adjacent fields"));
                        }
                        let id = self.field(zone, "id", 2)?;
                        if id.checked_add(2).is_none_or(|end| end > size) {
                            return Err(invalid_data("CT zone id outside its structure"));
                        }
                        let offset = base
                            .checked_add(id)
                            .and_then(|offset| i16::try_from(offset).ok())
                            .ok_or_else(|| invalid_data("CT zone offset overflow"))?;
                        Ok(Some(offset))
                    }
                    _ => Err(invalid_data("unrecognized nf_conn zone layout")),
                };
            }
            previous = name;
        }
        Err(invalid_data("missing nf_conn tuplehash"))
    }

    fn bit(&self, root: usize, name: &str) -> io::Result<(i32, i32)> {
        let info = self.word(root + 4)?;
        for index in 0..info & 0xffff {
            let member = root + 12 + index as usize * 12;
            if self.name(self.word(member)?)? != name {
                continue;
            }
            let bits = self.word(member + 8)?;
            let bit = bits & 0xffffff;
            if info >> 31 == 1 && bits >> 24 == 1 && bit / 8 < self.word(root + 8)? {
                let shift = if cfg!(target_endian = "little") {
                    bit % 8
                } else {
                    7 - bit % 8
                };
                return Ok(((bit / 8) as i32, 1 << shift));
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("missing or incompatible kernel flag {name}"),
        ))
    }

    fn member(&self, at: usize, name: &str, depth: usize) -> io::Result<Option<(u32, u32)>> {
        if depth == 8 {
            return Err(invalid_data("nested BTF member depth"));
        }
        let info = self.word(at + 4)?;
        if !matches!(info >> 24 & 31, 4 | 5) {
            return Err(invalid_data("BTF member is not aggregate"));
        }
        let mut result = None;
        for index in 0..info & 0xffff {
            let member = at + 12 + index as usize * 12;
            let member_name = self.name(self.word(member)?)?;
            let bits = self.word(member + 8)?;
            if bits & 7 != 0 || (info >> 31 != 0 && bits >> 24 != 0) {
                continue;
            }
            let offset = if info >> 31 != 0 {
                bits & 0xffffff
            } else {
                bits
            } / 8;
            let ty = self.word(member + 4)?;
            let found = if member_name == name {
                Some((offset, ty))
            } else if member_name.is_empty() {
                self.member(self.resolve(ty)?, name, depth + 1)?
                    .map(|(inner, ty)| {
                        offset
                            .checked_add(inner)
                            .map(|offset| (offset, ty))
                            .ok_or_else(|| invalid_data("BTF member overflow"))
                    })
                    .transpose()?
            } else {
                None
            };
            if let Some(found) = found
                && result.replace(found).is_some()
            {
                return Err(invalid_data("ambiguous BTF member"));
            }
        }
        Ok(result)
    }

    fn field(&self, root: usize, name: &str, size: u32) -> io::Result<u32> {
        let (offset, ty) = self
            .member(root, name, 0)?
            .ok_or_else(|| invalid_data("missing conntrack options member"))?;
        let at = self.resolve(ty)?;
        let kind = self.word(at + 4)? >> 24 & 31;
        let actual_size = if kind == 3 {
            let element = self.resolve(self.word(at + 12)?)?;
            let element_size = if self.word(element + 4)? >> 24 & 31 == 2 {
                8
            } else {
                self.word(element + 8)?
            };
            element_size
                .checked_mul(self.word(at + 20)?)
                .ok_or_else(|| invalid_data("BTF array extent overflow"))?
        } else if kind == 2 {
            8
        } else {
            self.word(at + 8)?
        };
        if actual_size != size {
            return Err(invalid_data("conntrack options member size mismatch"));
        }
        Ok(offset)
    }

    fn pointer(&self, id: u32, name: &str, kind: u32) -> io::Result<()> {
        let pointer = self.resolve(id)?;
        if self.word(pointer + 4)? >> 24 & 31 != 2 {
            return Err(invalid_data("conntrack kfunc argument is not pointer"));
        }
        let target = self.resolve(self.word(pointer + 8)?)?;
        if self.word(target + 4)? >> 24 & 31 != kind || self.name(self.word(target)?)? != name {
            return Err(invalid_data("conntrack kfunc pointee type mismatch"));
        }
        Ok(())
    }

    fn function(&self, name: &str, context: Option<&str>) -> io::Result<u32> {
        let (id, at) = self.named(name, 12)?;
        let proto = self.resolve(self.word(at + 8)?)?;
        let info = self.word(proto + 4)?;
        let parameters = if context.is_some() { 5 } else { 1 };
        if info >> 24 & 31 != 13 || info & 0xffff != parameters as u32 {
            return Err(invalid_data("conntrack kfunc prototype mismatch"));
        }
        if let Some(context) = context {
            self.pointer(self.word(proto + 8)?, "nf_conn", 4)?;
            self.pointer(self.word(proto + 16)?, context, 4)?;
            self.pointer(self.word(proto + 24)?, "bpf_sock_tuple", 4)?;
            self.pointer(self.word(proto + 40)?, "bpf_ct_opts", 4)?;
            for parameter in [2, 4] {
                let integer = self.resolve(self.word(proto + 16 + parameter * 8)?)?;
                if self.word(integer + 4)? >> 24 & 31 != 1 || self.word(integer + 8)? != 4 {
                    return Err(invalid_data("conntrack kfunc length argument mismatch"));
                }
            }
        } else {
            if self.word(proto + 8)? != 0 {
                return Err(invalid_data("conntrack release return mismatch"));
            }
            self.pointer(self.word(proto + 16)?, "nf_conn", 4)?;
        }
        Ok(id)
    }

    fn parse(bytes: Vec<u8>) -> io::Result<Self> {
        admitted_size(bytes.len() as u64)?;
        let mut result = Self {
            bytes,
            records: Vec::new(),
            strings: 0,
            strings_end: 0,
        };
        if result.bytes.get(..4) != Some(&[0x9f, 0xeb, 1, 0]) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "conntrack requires little-endian BTF v1",
            ));
        }
        let header = result.word(4)? as usize;
        let mut at = header
            .checked_add(result.word(8)? as usize)
            .ok_or_else(|| invalid_data("BTF type section overflow"))?;
        let end = at
            .checked_add(result.word(12)? as usize)
            .ok_or_else(|| invalid_data("BTF type section overflow"))?;
        result.strings = header
            .checked_add(result.word(16)? as usize)
            .ok_or_else(|| invalid_data("BTF strings overflow"))?;
        result.strings_end = result
            .strings
            .checked_add(result.word(20)? as usize)
            .ok_or_else(|| invalid_data("BTF strings overflow"))?;
        if header < 24 || end > result.strings || result.strings_end > result.bytes.len() {
            return Err(invalid_data("BTF section exceeds file or overlaps strings"));
        }
        result
            .records
            .try_reserve_exact(record_capacity(end - at))
            .map_err(io::Error::other)?;
        result.records.push(usize::MAX);
        while at < end {
            if end - at < BTF_RECORD_HEADER {
                return Err(invalid_data("short BTF type record"));
            }
            result.records.push(at);
            let info = result.word(at + 4)?;
            let count = (info & 0xffff) as usize;
            let extra = match info >> 24 & 31 {
                1 | 14 | 17 => 4,
                3 => 12,
                4 | 5 | 15 | 19 => count * 12,
                6 | 13 => count * 8,
                2 | 7..=12 | 16 | 18 => 0,
                _ => return Err(invalid_data("unsupported BTF type kind")),
            };
            at = at
                .checked_add(BTF_RECORD_HEADER + extra)
                .ok_or_else(|| invalid_data("BTF type extent overflow"))?;
        }
        if at != end {
            return Err(invalid_data("BTF type section boundary mismatch"));
        }
        Ok(result)
    }

    fn with_conntrack(
        self,
        admitted: Option<usize>,
        lookup_name: &str,
    ) -> io::Result<(Self, Option<OwnedFd>, u32)> {
        let base_types = u32::try_from(self.records.len() - 1)
            .map_err(|_| invalid_data("BTF type count overflow"))?;
        if self.named(lookup_name, 12).is_ok() && self.named("bpf_ct_release", 12).is_ok() {
            return Ok((self, None, base_types));
        }
        let admitted = admitted.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "nf_conntrack module BTF was not admitted",
            )
        })?;
        let module = read_bounded(CONNTRACK, admitted)?;
        let fd = module_fd(&module)?;
        let word = |at: usize| -> io::Result<usize> {
            Ok(u32::from_ne_bytes(
                module
                    .get(at..at + 4)
                    .ok_or_else(|| invalid_data("short split BTF"))?
                    .try_into()
                    .map_err(|_| invalid_data("short split BTF word"))?,
            ) as usize)
        };
        if module.get(..4) != Some(&[0x9f, 0xeb, 1, 0]) {
            return Err(invalid_data("invalid split BTF header"));
        }
        let header = word(4)?;
        let mt = header
            .checked_add(word(8)?)
            .ok_or_else(|| invalid_data("split BTF extent overflow"))?;
        let me = mt
            .checked_add(word(12)?)
            .ok_or_else(|| invalid_data("split BTF extent overflow"))?;
        let ms = header
            .checked_add(word(16)?)
            .ok_or_else(|| invalid_data("split BTF extent overflow"))?;
        let mse = ms
            .checked_add(word(20)?)
            .ok_or_else(|| invalid_data("split BTF extent overflow"))?;
        if header < 24 || me > ms || mse > module.len() {
            return Err(invalid_data("split BTF sections overlap or exceed file"));
        }
        let module_types = module
            .get(mt..me)
            .ok_or_else(|| invalid_data("split BTF types exceed section"))?;
        let module_strings = module
            .get(ms..mse)
            .ok_or_else(|| invalid_data("split BTF strings exceed section"))?;
        let base_header = self.word(4)? as usize;
        let bt = base_header + self.word(8)? as usize;
        let be = bt + self.word(12)? as usize;
        let base_types_bytes = &self.bytes[bt..be];
        let base_strings = &self.bytes[self.strings..self.strings_end];
        let types_len = base_types_bytes
            .len()
            .checked_add(module_types.len())
            .ok_or_else(|| invalid_data("split BTF types overflow"))?;
        let strings_len = base_strings
            .len()
            .checked_add(module_strings.len())
            .ok_or_else(|| invalid_data("split BTF strings overflow"))?;
        let extent = 24usize
            .checked_add(types_len)
            .and_then(|x| x.checked_add(strings_len))
            .ok_or_else(|| invalid_data("split BTF extent overflow"))?;
        admitted_size(extent as u64)?;
        let mut merged = Vec::new();
        merged.try_reserve_exact(extent).map_err(io::Error::other)?;
        merged.extend_from_slice(&self.bytes[..24]);
        for (offset, value) in [
            (4, 24),
            (8, 0),
            (12, types_len),
            (16, types_len),
            (20, strings_len),
        ] {
            merged[offset..offset + 4].copy_from_slice(
                &u32::try_from(value)
                    .map_err(|_| invalid_data("split BTF section exceeds u32"))?
                    .to_ne_bytes(),
            );
        }
        merged.extend_from_slice(base_types_bytes);
        merged.extend_from_slice(module_types);
        merged.extend_from_slice(base_strings);
        merged.extend_from_slice(module_strings);
        drop(module);
        drop(self);
        Ok((Self::parse(merged)?, Some(fd), base_types))
    }
}

fn module_fd(expected: &[u8]) -> io::Result<OwnedFd> {
    #[repr(C)]
    struct Id {
        start: u32,
        next: u32,
        flags: u32,
    }
    #[repr(C)]
    #[derive(Default)]
    struct Info {
        data: u64,
        size: u32,
        id: u32,
        name: u64,
        name_len: u32,
        kernel: u32,
    }
    let mut start = 0;
    for _ in 0..4096 {
        let mut id = Id {
            start,
            next: 0,
            flags: 0,
        };
        match bpf(23, &mut id) {
            Ok(_) => {}
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => break,
            Err(error) => return Err(error),
        }
        if id.next <= start {
            return Err(invalid_data("BTF inventory failed to advance"));
        }
        start = id.next;
        let fd = match bpf_fd(
            19,
            &mut Id {
                start,
                next: 0,
                flags: 0,
            },
        ) {
            Ok(fd) => fd,
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(error) => return Err(error),
        };
        let mut name = [0u8; 256];
        let mut info = Info {
            name: name.as_mut_ptr() as u64,
            name_len: name.len() as u32,
            ..Info::default()
        };
        object_info(fd.as_fd(), &mut info)?;
        let len = name
            .iter()
            .position(|x| *x == 0)
            .ok_or_else(|| invalid_data("unterminated module BTF name"))?;
        if &name[..len] != b"nf_conntrack" {
            continue;
        }
        if info.id != start || info.kernel != 1 || info.size as usize != expected.len() {
            return Err(invalid_data(
                "BTF descriptor is not running nf_conntrack module",
            ));
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(expected.len())
            .map_err(io::Error::other)?;
        bytes.resize(expected.len(), 0);
        let mut verify = Info {
            data: bytes.as_mut_ptr() as u64,
            size: bytes.len() as u32,
            ..Info::default()
        };
        object_info(fd.as_fd(), &mut verify)?;
        if verify.kernel != 1
            || verify.id != start
            || verify.size as usize != expected.len()
            || bytes != expected
        {
            return Err(invalid_data("module BTF descriptor differs from sysfs"));
        }
        return Ok(fd);
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "running nf_conntrack module BTF descriptor unavailable",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_state_requires_a_bounded_unsigned_byte_and_known_enum_values() {
        fn layout(width: u32, field: &str, proto_at: u32, close: Option<u32>) -> io::Result<i16> {
            let strings = b"\0u8\0state\0other\0ip_ct_tcp\0tcp\0nf_conntrack_proto\0proto\0nf_conn\0tcp_conntrack\0TCP_CONNTRACK_TIME_WAIT\0TCP_CONNTRACK_CLOSE\0";
            let name = |s: &str| {
                strings
                    .windows(s.len() + 1)
                    .position(|v| v.starts_with(s.as_bytes()) && v[s.len()] == 0)
                    .unwrap() as u32
            };
            let mut words = vec![
                name("u8"),
                1 << 24,
                width,
                width * 8,
                name("ip_ct_tcp"),
                (4 << 24) | 1,
                16,
                name(field),
                1,
                24,
                name("nf_conntrack_proto"),
                (5 << 24) | 1,
                16,
                name("tcp"),
                2,
                0,
                name("nf_conn"),
                (4 << 24) | 1,
                proto_at + 16,
                name("proto"),
                3,
                proto_at * 8,
            ];
            if let Some(close) = close {
                words.extend([
                    name("tcp_conntrack"),
                    (6 << 24) | 2,
                    4,
                    name("TCP_CONNTRACK_CLOSE"),
                    close,
                    name("TCP_CONNTRACK_TIME_WAIT"),
                    7,
                ]);
            }
            let len = (4 * words.len()) as u32;
            let mut bytes = vec![0x9f, 0xeb, 1, 0];
            for word in [24, 0, len, len, strings.len() as u32]
                .into_iter()
                .chain(words)
            {
                bytes.extend_from_slice(&word.to_ne_bytes());
            }
            bytes.extend_from_slice(strings);
            Types::parse(bytes)?.ct_tcp_state()
        }
        assert_eq!(layout(1, "state", 12, None).unwrap(), 15);
        assert_eq!(layout(1, "state", 32, Some(8)).unwrap(), 35);
        assert!(layout(2, "state", 12, Some(8)).is_err());
        assert!(layout(1, "other", 12, None).is_err());
        assert!(layout(1, "state", 32766, None).is_err());
        assert!(layout(1, "state", 12, Some(7)).is_err());
    }

    #[test]
    #[ignore = "requires a disposable guest with nf_conntrack BTF"]
    fn guest_tcp_state_layout_matches_both_gateway_hooks() {
        super::super::gateway::tests::require_vm();
        let xdp = ConntrackKfuncs::read().unwrap().tcp_state_offset().unwrap();
        let skb = SkbConntrackKfuncs::read()
            .unwrap()
            .0
            .tcp_state_offset()
            .unwrap();
        assert_eq!(xdp, skb);
        println!("gateway_tcp_state_offset={xdp}");
    }

    #[test]
    fn pointer_array_field_uses_pointer_width_not_pointee_id() {
        let words = [
            1u32,
            1 << 24,
            4,
            32,
            0,
            2 << 24,
            1,
            0,
            3 << 24,
            0,
            2,
            1,
            5,
            5,
            (4 << 24) | 1,
            40,
            10,
            3,
            0,
        ];
        let strings = b"\0u32\0Root\0hooks\0";
        let type_bytes = (words.len() * 4) as u32;
        let mut bytes = vec![0x9f, 0xeb, 1, 0];
        for word in [24, 0, type_bytes, type_bytes, strings.len() as u32] {
            bytes.extend_from_slice(&word.to_ne_bytes());
        }
        for word in words {
            bytes.extend_from_slice(&word.to_ne_bytes());
        }
        bytes.extend_from_slice(strings);
        let types = Types::parse(bytes).unwrap();
        let (_, root) = types.named("Root", 4).unwrap();
        assert_eq!(types.field(root, "hooks", 40).unwrap(), 0);
        assert!(types.field(root, "hooks", 5).is_err());
        assert!(types.field(root, "hooks", 20).is_err());
        assert!(types.resolve(0).is_err());
        assert!(types.resolve(types.records.len() as u32).is_err());
    }

    #[test]
    fn implicit_zone_requires_the_stock_zone_less_layout() {
        fn offset(
            zone_member: Option<(&str, u32, u32)>,
            tuple_bit: u32,
        ) -> io::Result<Option<i16>> {
            let strings =
                b"\0u32\0u16\0nf_conntrack_zone\0id\0timeout\0zone\0other\0tuplehash\0nf_conn\0";
            let name = |s: &str| {
                strings
                    .windows(s.len() + 1)
                    .position(|n| n.starts_with(s.as_bytes()) && n[s.len()] == 0)
                    .unwrap() as u32
            };
            let mut words = vec![
                name("u32"),
                1 << 24,
                4,
                32,
                name("u16"),
                1 << 24,
                2,
                16,
                name("nf_conntrack_zone"),
                (4 << 24) | 1,
                4,
                name("id"),
                2,
                0,
                0,
                3 << 24,
                0,
                1,
                1,
                2,
                name("nf_conn"),
                (4 << 24) | (2 + u32::from(zone_member.is_some())),
                32,
                name("timeout"),
                1,
                64,
            ];
            if let Some((field, ty, bit)) = zone_member {
                words.extend([name(field), ty, bit]);
            }
            words.extend([name("tuplehash"), 4, tuple_bit]);
            let len = (words.len() * 4) as u32;
            let mut bytes = vec![0x9f, 0xeb, 1, 0];
            for word in [24, 0, len, len, strings.len() as u32]
                .into_iter()
                .chain(words)
            {
                bytes.extend(word.to_ne_bytes());
            }
            bytes.extend(strings);
            let types = Types::parse(bytes)?;
            types.ct_zone_offset(types.named("nf_conn", 4)?.1)
        }
        assert_eq!(offset(None, 128).unwrap(), None);
        assert_eq!(offset(Some(("zone", 3, 96)), 128).unwrap(), Some(12));
        assert!(offset(Some(("other", 3, 96)), 128).is_err());
        assert!(offset(Some(("zone", 1, 96)), 128).is_err());
        assert!(offset(Some(("zone", 3, 104)), 128).is_err());
        assert!(offset(None, 192).is_err());
    }

    #[test]
    fn conntrack_options_match_stock_kernel_abi() {
        assert_eq!(size_of::<CtOptions>(), 16);
        assert_eq!(
            CT_OPTIONS_FIELDS,
            [
                ("netns_id", 4, 0),
                ("error", 4, 4),
                ("l4proto", 1, 8),
                ("dir", 1, 9),
                ("ct_zone_id", 2, 10),
                ("ct_zone_dir", 1, 12),
                ("reserved", 3, 13),
            ]
        );
    }
}
