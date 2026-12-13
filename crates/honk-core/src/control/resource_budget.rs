//! Immutable process-wide descriptor and memory budgets for the control plane.

use std::{
    io::Read,
    path::{Component, Path, PathBuf},
};

use crate::control::dns_control::MAX_UDP_CLIENT_QUERIES;
use crate::control::udp_endpoint::{MAX_ENDPOINTS, MAX_REPLY_SOCKETS_PER_ENDPOINT};
use crate::dns::transport::DEFAULT_DNS_SOCKET_LIMIT;
use crate::pool::MAX_TOTAL_ENTRIES;

pub(crate) const MAX_EFFECTIVE_NOFILE: usize = 1_048_576;
const MAX_FIXED_RESERVE: usize = 256;
const MAX_ACTIVE_TCP_FLOWS: usize = 16_384;
const MAX_TRANSIENT_DIALS: usize = 1_024;
const MAX_UDP_SLOW_PATH: usize = 256;
// Sizing allowance for the boxed upstream future and multiple maximum-size wire copies.
const DNS_UDP_QUERY_MEMORY_BYTES: u64 = 256 * 1024;
const MAX_VLESS_CARRIERS: usize = 8_192;
// About twice a measured Shadowsocks shared source (~35 KiB).
const UDP_ENDPOINT_MEMORY_BYTES: u64 = 64 * 1024;
const TCP_FLOW_DESCRIPTOR_COST: usize = 6;
// One upstream socket, a possible SOCKS5 control connection, and every reply socket.
const UDP_ENDPOINT_DESCRIPTOR_COST: usize = 2 + MAX_REPLY_SOCKETS_PER_ENDPOINT;
// Keep half of the non-TCP budget available for bursty gateway DNS/UDP work.
const ELASTIC_NON_TCP_RESERVE_DIVISOR: usize = 2;
// The netstack's own default limit when RAM is unknown; otherwise 1/8 of RAM within bounds.
const WIREGUARD_MEMORY_DEFAULT: u64 = 256 << 20;
const WIREGUARD_MEMORY_MIN: u64 = 64 << 20;
const MAX_MEMORY_SHARE: u64 = 4 << 30;
pub(crate) const CAPTURE_MEMORY: usize = 384 << 20;

pub(crate) fn bounded_read(path: impl AsRef<Path>, limit: usize) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut bytes).ok()?;
    if bytes.len() > limit {
        return None;
    }
    String::from_utf8(bytes).ok()
}

pub(crate) fn unsigned(value: &str) -> Option<u64> {
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

pub(crate) fn mount_path(value: &str) -> Option<PathBuf> {
    let mut bytes = Vec::with_capacity(value.len());
    let mut source = value.as_bytes().iter().copied();
    while let Some(byte) = source.next() {
        bytes.push(if byte == b'\\' {
            match [source.next()?, source.next()?, source.next()?] {
                [b'0', b'4', b'0'] => b' ',
                [b'0', b'1', b'1'] => b'\t',
                [b'0', b'1', b'2'] => b'\n',
                [b'1', b'3', b'4'] => b'\\',
                _ => return None,
            }
        } else {
            byte
        });
    }
    let path = PathBuf::from(String::from_utf8(bytes).ok()?);
    safe_absolute(&path).then_some(path)
}

fn safe_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
}

/// Returns the process directory and its visible cgroup2 mount point, inclusive.
pub(crate) fn cgroup_directory(membership: &str, mountinfo: &str) -> Option<(PathBuf, PathBuf)> {
    let mut memberships = membership
        .lines()
        .filter_map(|line| line.strip_prefix("0::"));
    let member = Path::new(memberships.next()?);
    if memberships.next().is_some() || !safe_absolute(member) {
        return None;
    }
    mountinfo
        .lines()
        .filter_map(|line| {
            let (left, right) = line.split_once(" - ")?;
            if right.split_whitespace().next()? != "cgroup2" {
                return None;
            }
            let mut fields = left.split_whitespace();
            let root = mount_path(fields.nth(3)?)?;
            let mount = mount_path(fields.next()?)?;
            let relative = member.strip_prefix(&root).ok()?;
            Some((root.components().count(), (mount.join(relative), mount)))
        })
        .max_by_key(|(depth, _)| *depth)
        .map(|(_, path)| path)
}

pub(crate) fn process_cgroup(proc_self: &Path) -> Option<(PathBuf, PathBuf)> {
    cgroup_directory(
        &bounded_read(proc_self.join("cgroup"), 64 * 1024)?,
        &bounded_read(proc_self.join("mountinfo"), 256 * 1024)?,
    )
}

/// Distinguish a readable unlimited cgroup (`Some(None)`) from unavailable telemetry.
pub(crate) fn cgroup_limit(directory: &Path) -> Option<Option<u64>> {
    match bounded_read(directory.join("memory.max"), 128)?.trim() {
        "max" => Some(None),
        value => unsigned(value).map(Some),
    }
}

pub(crate) fn effective_memory(proc_root: &Path) -> Option<(u64, &'static str)> {
    let host = bounded_read(proc_root.join("meminfo"), 64 * 1024).and_then(|info| {
        let total = info
            .lines()
            .find_map(|line| line.strip_prefix("MemTotal:"))?;
        unsigned(total.trim().strip_suffix("kB")?)?.checked_mul(1024)
    });
    if cfg!(target_os = "linux")
        && let Some((leaf, mount)) = process_cgroup(&proc_root.join("self"))
        && let Some(limit) = leaf
            .ancestors()
            .take_while(|dir| dir.starts_with(&mount))
            .filter_map(|dir| cgroup_limit(dir).flatten())
            .min()
        && host.is_none_or(|bytes| limit < bytes)
    {
        return Some((limit, "cgroup"));
    }
    host.map(|bytes| (bytes, "host"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResourceBudget {
    pub effective_nofile: usize,
    pub fixed_reserve: usize,
    pub active_tcp_flows: usize,
    pub tcp_pool_entries: usize,
    pub transient_dials: usize,
    pub vless_carriers: usize,
    pub udp_endpoints: usize,
    pub udp_slow_path: usize,
    pub dns_sockets: usize,
    pub dns_udp_queries: usize,
    /// Bytes every WireGuard tunnel's netstack may hold together (see `honk_outbound`).
    pub wireguard_memory: u64,
    pub capture_memory: usize,
    pub memory_source: &'static str,
}

impl ResourceBudget {
    pub(crate) fn for_nofile(nofile: usize) -> Self {
        let effective_nofile = nofile.min(MAX_EFFECTIVE_NOFILE);
        let fixed_reserve = (effective_nofile / 8).min(MAX_FIXED_RESERVE);
        let allocatable = effective_nofile.saturating_sub(fixed_reserve);

        let active_tcp_descriptors = (allocatable / 4)
            .min(MAX_ACTIVE_TCP_FLOWS * TCP_FLOW_DESCRIPTOR_COST)
            / TCP_FLOW_DESCRIPTOR_COST
            * TCP_FLOW_DESCRIPTOR_COST;
        let active_tcp_flows = active_tcp_descriptors / TCP_FLOW_DESCRIPTOR_COST;
        let after_active_tcp = allocatable.saturating_sub(active_tcp_descriptors);

        let tcp_pool_entries = (allocatable / 8)
            .min(MAX_TOTAL_ENTRIES)
            .min(after_active_tcp);
        let after_tcp_pool = after_active_tcp.saturating_sub(tcp_pool_entries);

        let transient_dials = if allocatable == 0 {
            0
        } else {
            allocatable
                .div_ceil(16)
                .min(MAX_TRANSIENT_DIALS)
                .min(after_tcp_pool)
        };
        let after_dials = after_tcp_pool.saturating_sub(transient_dials);
        let dns_sockets = transient_dials
            .min(DEFAULT_DNS_SOCKET_LIMIT)
            .min(after_dials);
        let after_dns = after_dials.saturating_sub(dns_sockets);
        let vless_carriers = if cfg!(feature = "rprx") {
            (after_dns / 8).min(MAX_VLESS_CARRIERS)
        } else {
            0
        };
        let udp_endpoints = (after_dns.saturating_sub(vless_carriers)
            / UDP_ENDPOINT_DESCRIPTOR_COST)
            .min(MAX_ENDPOINTS);

        Self {
            effective_nofile,
            fixed_reserve,
            active_tcp_flows,
            tcp_pool_entries,
            transient_dials,
            vless_carriers,
            udp_endpoints,
            udp_slow_path: udp_endpoints.min(MAX_UDP_SLOW_PATH),
            dns_sockets,
            dns_udp_queries: MAX_UDP_CLIENT_QUERIES,
            wireguard_memory: WIREGUARD_MEMORY_DEFAULT,
            capture_memory: CAPTURE_MEMORY,
            memory_source: "default",
        }
    }

    /// Caps UDP endpoints and DNS clients independently at a quarter of RAM each.
    pub(crate) fn with_memory(mut self, total_bytes: u64, source: &'static str) -> Self {
        let cap = total_bytes / 4 / UDP_ENDPOINT_MEMORY_BYTES;
        self.udp_endpoints = self
            .udp_endpoints
            .min(usize::try_from(cap).unwrap_or(usize::MAX));
        self.udp_slow_path = self.udp_endpoints.min(MAX_UDP_SLOW_PATH);
        let dns_cap = total_bytes / 4 / DNS_UDP_QUERY_MEMORY_BYTES;
        self.dns_udp_queries = self
            .dns_udp_queries
            .min(usize::try_from(dns_cap).unwrap_or(usize::MAX));
        self.wireguard_memory = (total_bytes / 8).clamp(WIREGUARD_MEMORY_MIN, MAX_MEMORY_SHARE);
        let target = (total_bytes / 8).clamp(CAPTURE_MEMORY as u64, MAX_MEMORY_SHARE);
        let ceiling = (total_bytes / 2).max(64 << 20).min(total_bytes);
        self.capture_memory = usize::try_from(target.min(ceiling)).unwrap_or(usize::MAX);
        self.memory_source = source;
        self
    }

    pub(crate) fn clamp_dials(self, requested: usize) -> usize {
        requested.max(1).min(self.transient_dials)
    }
    /// Returns the TCP permit target after borrowing currently idle non-TCP headroom.
    pub(crate) fn elastic_tcp_flows(self, active_permits: usize, open_fds: usize) -> usize {
        let floor = self.active_tcp_flows;
        if floor == 0 {
            return active_permits;
        }
        let non_tcp_budget = self
            .tcp_pool_entries
            .saturating_add(self.transient_dials)
            .saturating_add(self.dns_sockets)
            .saturating_add(self.vless_carriers)
            .saturating_add(
                self.udp_endpoints
                    .saturating_mul(UDP_ENDPOINT_DESCRIPTOR_COST),
            );
        let non_tcp_used = open_fds
            .saturating_sub(self.fixed_reserve)
            .saturating_sub(active_permits.saturating_mul(TCP_FLOW_DESCRIPTOR_COST));
        let idle_non_tcp = non_tcp_budget
            .saturating_sub(non_tcp_budget / ELASTIC_NON_TCP_RESERVE_DIVISOR)
            .saturating_sub(non_tcp_used);
        floor
            .saturating_add(idle_non_tcp / TCP_FLOW_DESCRIPTOR_COST)
            .min(floor.saturating_mul(2))
            .max(active_permits)
    }

    #[cfg(test)]
    fn accounted_descriptors(self) -> usize {
        self.fixed_reserve
            .saturating_add(
                self.active_tcp_flows
                    .saturating_mul(TCP_FLOW_DESCRIPTOR_COST),
            )
            .saturating_add(self.tcp_pool_entries)
            .saturating_add(self.transient_dials)
            .saturating_add(self.dns_sockets)
            .saturating_add(self.vless_carriers)
            .saturating_add(
                self.udp_endpoints
                    .saturating_mul(UDP_ENDPOINT_DESCRIPTOR_COST),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn effective_memory_uses_the_tighter_readable_limit() -> std::io::Result<()> {
        use std::fs;
        let tmp = tempfile::tempdir()?;
        let root = tmp.path();
        let mount = root.join("cgroup mount");
        let group = mount.join("parent/group");
        let host = root.join("meminfo");
        let limit = group.join("memory.max");
        fs::create_dir(root.join("self"))?;
        fs::create_dir_all(&group)?;
        assert_eq!(effective_memory(root), None);
        fs::write(&host, "MemTotal:  8388608 kB\n")?;
        assert_eq!(effective_memory(root), Some((8 << 30, "host")));
        fs::write(root.join("self/cgroup"), "0::/slice/parent/group\n")?;
        fs::write(
            root.join("self/mountinfo"),
            format!(
                "1 0 0:1 /slice {} rw - cgroup2 cgroup rw\n",
                mount
                    .display()
                    .to_string()
                    .replace('\\', "\\134")
                    .replace(' ', "\\040")
            ),
        )?;
        assert_eq!(effective_memory(root), Some((8 << 30, "host")));
        for value in ["max\n", "-1", "garbage", "17179869184"] {
            fs::write(&limit, value)?;
            assert_eq!(effective_memory(root), Some((8 << 30, "host")));
        }
        fs::write(&limit, "536870912\n")?;
        let (bytes, source) = effective_memory(root).unwrap();
        assert_eq!((bytes, source), (512 << 20, "cgroup"));
        let budget = ResourceBudget::for_nofile(MAX_EFFECTIVE_NOFILE).with_memory(bytes, source);
        assert_eq!(budget.capture_memory, 256 << 20);
        assert_eq!(budget.wireguard_memory, 64 << 20);
        assert_eq!((budget.udp_endpoints, budget.dns_udp_queries), (2048, 512));
        let parent = mount.join("parent/memory.max");
        fs::write(root.join("memory.max"), "1")?;
        fs::write(mount.join("memory.max"), "max")?;
        fs::write(&parent, "536870912")?;
        for (leaf, expected) in [("max", 512), ("1073741824", 512), ("268435456", 256)] {
            fs::write(&limit, leaf)?;
            assert_eq!(effective_memory(root), Some((expected << 20, "cgroup")));
        }
        fs::write(&limit, "max")?;
        fs::write(&parent, "max")?;
        assert_eq!(effective_memory(root), Some((8 << 30, "host")));
        fs::write(mount.join("memory.max"), "536870912")?;
        assert_eq!(effective_memory(root), Some((bytes, source)));
        fs::remove_file(&host)?;
        assert_eq!(effective_memory(root), Some((bytes, source)));
        fs::write(mount.join("memory.max"), "max")?;
        assert_eq!(effective_memory(root), None);
        fs::write(&limit, "536870912")?;
        assert_eq!(effective_memory(root), Some((bytes, source)));
        Ok(())
    }

    #[test]
    fn capture_memory_scales_with_effective_memory() {
        let base = ResourceBudget::for_nofile(MAX_EFFECTIVE_NOFILE);
        assert_eq!(
            (base.capture_memory, base.memory_source),
            (384 << 20, "default")
        );
        for (mib, capture) in [
            (0, 0u64),
            (32, 32),
            (96, 64),
            (256, 128),
            (512, 256),
            (768, 384),
            (1024, 384),
            (2048, 384),
            (3072, 384),
            (4096, 512),
            (8192, 1024),
            (16384, 2048),
            (32768, 4096),
            (65536, 4096),
        ] {
            let budget = base.with_memory(mib << 20, "host");
            assert_eq!(
                budget.capture_memory,
                usize::try_from(capture << 20).unwrap_or(usize::MAX),
                "{mib} MiB"
            );
        }
    }

    #[test]
    fn partitions_never_exceed_effective_limit() {
        for nofile in [
            0,
            1,
            16,
            64,
            256,
            1_024,
            4_096,
            MAX_EFFECTIVE_NOFILE,
            usize::MAX,
        ] {
            let budget = ResourceBudget::for_nofile(nofile);
            assert_eq!(budget.effective_nofile, nofile.min(MAX_EFFECTIVE_NOFILE));
            assert!(budget.accounted_descriptors() <= budget.effective_nofile);
            assert!(budget.active_tcp_flows <= MAX_ACTIVE_TCP_FLOWS);
            assert!(budget.tcp_pool_entries <= MAX_TOTAL_ENTRIES);
            assert!(budget.transient_dials <= MAX_TRANSIENT_DIALS);
            assert!(budget.vless_carriers <= MAX_VLESS_CARRIERS);
            assert!(budget.udp_endpoints <= MAX_ENDPOINTS);
            assert!(budget.udp_slow_path <= budget.udp_endpoints);
            assert!(budget.dns_sockets <= DEFAULT_DNS_SOCKET_LIMIT);
            assert!(budget.dns_udp_queries <= MAX_UDP_CLIENT_QUERIES);
        }
    }

    #[test]
    fn udp_endpoints_stay_within_a_quarter_of_memory() {
        const GIB: u64 = 1 << 30;
        let unbounded = ResourceBudget::for_nofile(MAX_EFFECTIVE_NOFILE);
        for (memory, endpoints) in [
            (GIB / 2, 2_048),
            (2 * GIB, 8_192),
            (16 * GIB, MAX_ENDPOINTS),
        ] {
            let budget = unbounded.with_memory(memory, "host");
            assert_eq!(budget.udp_endpoints, endpoints);
            assert_eq!(budget.udp_slow_path, endpoints.min(MAX_UDP_SLOW_PATH));
        }
        let fd_bound = ResourceBudget::for_nofile(4_096);
        let capped = fd_bound.with_memory(16 * GIB, "host");
        assert_eq!(
            ResourceBudget {
                wireguard_memory: fd_bound.wireguard_memory,
                capture_memory: fd_bound.capture_memory,
                memory_source: fd_bound.memory_source,
                ..capped
            },
            fd_bound
        );
    }

    #[test]
    fn wireguard_memory_is_an_eighth_of_ram_within_bounds() {
        const MIB: u64 = 1 << 20;
        let unbounded = ResourceBudget::for_nofile(MAX_EFFECTIVE_NOFILE);
        assert_eq!(
            unbounded.wireguard_memory,
            256 * MIB,
            "default without MemTotal"
        );
        for (memory, share) in [
            (128 * MIB, 64 * MIB),
            (2048 * MIB, 256 * MIB),
            (8192 * MIB, 1024 * MIB),
            (1 << 40, 4096 * MIB),
        ] {
            assert_eq!(
                unbounded.with_memory(memory, "host").wireguard_memory,
                share
            );
        }
    }

    #[test]
    fn dns_client_admission_is_memory_sized_not_descriptor_sized() {
        const MIB: u64 = 1024 * 1024;
        for (memory, clients) in [
            (0, 0),
            (128 * MIB, 128),
            (256 * MIB, 256),
            (1536 * MIB, 1536),
            (16384 * MIB, 1536),
        ] {
            for nofile in [64, 1024, MAX_EFFECTIVE_NOFILE] {
                let budget = ResourceBudget::for_nofile(nofile).with_memory(memory, "host");
                assert_eq!(budget.dns_udp_queries, clients);
                assert!(budget.dns_udp_queries < 2048);
                assert!(budget.dns_udp_queries as u64 * DNS_UDP_QUERY_MEMORY_BYTES <= memory / 4);
            }
        }
    }

    #[cfg(not(feature = "rprx"))]
    #[test]
    fn udp_endpoints_reclaim_disabled_vless_partition() {
        for nofile in [256, 1_024, 4_096] {
            let budget = ResourceBudget::for_nofile(nofile);
            let available = budget.effective_nofile
                - budget.fixed_reserve
                - budget.active_tcp_flows * TCP_FLOW_DESCRIPTOR_COST
                - budget.tcp_pool_entries
                - budget.transient_dials
                - budget.dns_sockets;
            assert_eq!(
                budget.udp_endpoints,
                available / UDP_ENDPOINT_DESCRIPTOR_COST
            );
        }
    }

    #[test]
    fn worst_case_udp_endpoint_max_fits_descriptor_partition() {
        for nofile in [64, 1_024, 4_096, usize::MAX] {
            let budget = ResourceBudget::for_nofile(nofile);
            let non_udp_descriptors = budget.fixed_reserve
                + budget.active_tcp_flows * TCP_FLOW_DESCRIPTOR_COST
                + budget.tcp_pool_entries
                + budget.transient_dials
                + budget.dns_sockets
                + budget.vless_carriers;
            let endpoint_descriptors = budget.udp_endpoints * (2 + MAX_REPLY_SOCKETS_PER_ENDPOINT);

            assert!(non_udp_descriptors + endpoint_descriptors <= budget.effective_nofile);
        }
    }

    #[test]
    fn elastic_tcp_flows_borrow_only_idle_non_tcp_headroom() {
        let budget = ResourceBudget::for_nofile(4_096);
        let tcp_only_fds =
            budget.fixed_reserve + budget.active_tcp_flows * TCP_FLOW_DESCRIPTOR_COST;
        let fully_reserved_fds = tcp_only_fds
            + budget.tcp_pool_entries
            + budget.transient_dials
            + budget.dns_sockets
            + budget.vless_carriers
            + budget.udp_endpoints * UDP_ENDPOINT_DESCRIPTOR_COST;

        let borrowed = budget.elastic_tcp_flows(budget.active_tcp_flows, tcp_only_fds);
        assert!(borrowed > budget.active_tcp_flows);
        assert!(borrowed <= budget.active_tcp_flows * 2);
        assert_eq!(
            budget.elastic_tcp_flows(0, fully_reserved_fds),
            budget.active_tcp_flows
        );
        assert_eq!(budget.elastic_tcp_flows(300, fully_reserved_fds), 300);

        let cap = ResourceBudget::for_nofile(usize::MAX);
        let cap_tcp_only_fds = cap.fixed_reserve + cap.active_tcp_flows * TCP_FLOW_DESCRIPTOR_COST;
        let cap_borrowed = cap.elastic_tcp_flows(cap.active_tcp_flows, cap_tcp_only_fds);
        assert!(cap_borrowed >= cap.active_tcp_flows);
        assert!(cap_borrowed <= cap.active_tcp_flows * 2);
    }
    #[test]
    fn configured_dials_are_clamped_to_reserved_ceiling() {
        let budget = ResourceBudget::for_nofile(1_024);
        assert_eq!(budget.clamp_dials(0), 1);
        assert_eq!(budget.clamp_dials(32), 32);
        assert_eq!(budget.clamp_dials(usize::MAX), 56);
    }
}
