Fixed

- Linux kernels with two-segment release strings (such as `7.4` or `7.4-rc1`) now attach TCX classifiers and FD-owned cgroup BPF links directly instead of falling back to legacy netlink TC or `BPF_PROG_ATTACH`, and parse kernel release strings without failing or truncating the patch version.
