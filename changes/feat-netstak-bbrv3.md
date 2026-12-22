Added

- Opt-in fixed-point BBRv3 (`draft-ietf-ccwg-bbr-07`, excluding ECN) sender-side TCP congestion control for `honk-netstack`, keeping CUBIC as the default with zero `Tcb` size or idle memory regression.
- Per-backend `tcp_congestion_control` (`cubic` | `bbr`) option for `datapath.xdp` (primary realms and auxiliary L3 LAN / Host scopes) and `datapath.tun` (plain and `host_facts` scopes), rejected on `datapath.tc`.
- Per-node `wg_tcp_congestion_control` (`cubic` | `bbr`) option and `tcp_congestion_control` / `tcp-congestion-control` share-link query support for WireGuard outbounds.
