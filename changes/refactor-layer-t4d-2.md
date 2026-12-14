Changed

- Trusted LAN, auxiliary LAN, Host, TUN, TC and standalone DNS inputs now share routing facts within a control plane. Physical XDP WAN still answers DNS without learning or using those facts. Closing one auxiliary link does not withdraw facts learned elsewhere.
- Gateway DNS permission expiry and revocation are isolated by destination shard. The API reports policy revocations, renewals and saturation rotations separately instead of per-realm counts.
