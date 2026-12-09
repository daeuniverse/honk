Changed

- Select `tc`, `xdp` or `tun` in a `datapath` block. XDP takes ordered `lan`, `wan` and `host` name lists; only an optional raw-IP LAN (`wg0?`) may wait for a missing interface at startup. Legacy keys report migration errors.
- XDP and TUN disable omitted NFQUEUE and refuse explicit enablement.
