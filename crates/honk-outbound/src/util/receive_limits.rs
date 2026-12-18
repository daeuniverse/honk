//! Share host memory across sockets, but recheck the live receive ceiling.
use std::sync::LazyLock;

pub(crate) static MEM_TOTAL_KIB: LazyLock<Option<u64>> =
    LazyLock::new(|| mem_total_kib(&read("/proc/meminfo")?));

fn mem_total_kib(info: &str) -> Option<u64> {
    let mut fields = info
        .lines()
        .find_map(|s| s.strip_prefix("MemTotal:"))?
        .split_whitespace();
    let kib = fields.next()?.parse().ok()?;
    (fields.next()? == "kB" && kib != 0).then_some(kib)
}

pub(crate) fn read(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

pub(crate) fn rmem_max(read: impl FnOnce(&str) -> Option<String>) -> Option<u64> {
    read("/proc/sys/net/core/rmem_max")?.trim().parse().ok()
}

#[test]
fn mem_total_requires_nonzero_kib() {
    assert_eq!(
        mem_total_kib("Other: 3 kB\nMemTotal: 4294967296 kB\n"),
        Some(1 << 32)
    );
    for bad in ["", "0 kB", "1 MB", "1", "18446744073709551616 kB"] {
        assert_eq!(mem_total_kib(&format!("MemTotal: {bad}")), None);
    }
}
