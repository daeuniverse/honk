Changed

- Concurrent TCP uploads over Linux TUN with segmentation offload share 6 MiB of receive credit per queue to reduce queue overflows. Other users of `honk-netstack` have no shared limit unless they set `Config::tcp_gro_flight_cap`.
- Userspace TCP congestion control now defaults to BBRv3 (`bbr`) across `honk-netstack`, Linux TUN, XDP, and WireGuard; `cubic` remains available as an opt-in setting.
