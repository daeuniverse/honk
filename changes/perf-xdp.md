Changed

- Native datapath and Clash stats report XDP handoff, worker, Direct UDP, and queue wakeup edge counters without polling sockets on request.
- Physical XDP soft-drops valid over-MTU RX chains without closing the port, eliminates redundant per-turn ZeroCopy RX wakeups, uses `epoll_pwait2` sub-millisecond waits with `ENOSYS` fallback, and optimizes uplink/downlink UDP and multi-flow Direct UDP hot paths.
- `ProtocolCore` uses unified O(1) `SlotIndex` lookup across shared XDP, TUN, and auxiliary scopes instead of linear scans.
