Fixed

- Short bursts of link and address updates no longer stop packet capture just because one notification batch filled up. Host capture can rebind after a reload even with DNS projection disabled.
- Group configuration reads now return the revision of the document they describe. Interrupted reloads force a full recovery on the next reload.
- Kernel TCP connections pick up changes during sniffing and domain verification without redirecting an existing group decision to a different group.
- XDP can renew expired DNS entries after a routing bitmap change and use coarse monotonic clocks. A widened zero-copy queue plan falls back to smaller rings when needed.
