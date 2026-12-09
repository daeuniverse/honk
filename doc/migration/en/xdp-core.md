# Migrating XDP router configurations

The proxy branch rejects `datapath.direct: core` and any `datapath.firewall` or `datapath.nat` key. No policy is silently ignored, including an empty block, `{}` or JSON `null`. A rejected live update leaves the active configuration in place.

If you used the userspace L3 router, keep the `feat/xdp-core` branch at `5127e1a0b62e186f9bc0dece502d6f577a3cbf3a` until you replace its forwarding and security policies. XDP Endpoint terminates and relays connections; it is not an equivalent replacement for transit, firewall or NAT.

Remove neutral `firewall: null` and empty `nat` from old structured configurations too. Once transit and security policy have been replaced, a physical Endpoint configuration can use:

```dae
datapath { xdp { lan: eth1 } }
```

For other flat keys and stored revisions, see [datapath backend migration](./datapath-v2.md).
