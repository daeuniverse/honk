# Migrating XDP router configurations

Current `honk` (`main`) rejects `datapath.direct: core` and any `datapath.firewall` or `datapath.nat` key. No policy is silently ignored, including an empty block, `{}` or JSON `null`. A rejected live update leaves the active configuration in place.

If you relied on the historical userspace L3 router, stay on the legacy `feat/xdp-core` branch until you replace its forwarding and security policies. XDP Endpoint terminates and relays connections; it is not an equivalent replacement for transit routing, firewalling or NAT.

Remove neutral `firewall: null` and empty `nat` from old structured configurations too. Once transit and security policy have been replaced, a physical Endpoint configuration can use:

```dae
datapath { xdp { lan: eth1 } }
```

For other flat keys and stored revisions, see [datapath backend migration](./datapath-v2.md).

[Quick migration](./quick-migration.md) · [简体中文](../zh/xdp-core.md)
