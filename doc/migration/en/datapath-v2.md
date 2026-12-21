# Migrate to datapath backend blocks

> **Using default TC without a `datapath {}` block?** You need zero changes — omitting `datapath` still selects TC. See the [Quick Migration Guide](./quick-migration.md) for a full lookup across all subsystems.

Select one backend under `datapath`. Omitting the section keeps the daemon on TC; `datapath {}` and `datapath { tc {} }` explicitly select TC. XDP and TUN use Endpoint for relayed flows. The old flat fields are rejected with `removed-datapath-setting`, not translated on load.

| Old field under `datapath` | Replacement |
| --- | --- |
| `backend: tc`, `xdp` or `tun` | Use the corresponding `tc {}`, `xdp { ... }` or `tun { ... }` block. Keep the existing TUN settings inside `tun`. |
| `direct: endpoint` | Remove it. For `direct: core`, `firewall` or `nat`, see [XDP router migration](./xdp-core.md); Endpoint does not replace a router or its security policy. |
| `interface` / structured `interfaces` | Move physical names to `xdp.lan` or `xdp.wan` by role. Move `l3_lan` names to `xdp.lan` too. |
| `host.interface` | Move the names to `xdp.host`. Delete `host.xsk_mode` (`removed-host-xsk-mode`); Host has no AF_XDP queues. See [Host migration](./gateway-host.md). |
| `xsk_mode` | `xdp.xsk` for physical capture: `copy`, `zerocopy` (default) or `auto`. |
| `workers`, `dns_projection`, `poll_mode`, `busy_poll` | Move each setting or block under `xdp`, keeping its name. |

Before (rejected):

```dae
datapath {
    backend: xdp
    direct: endpoint
    interface {
        eth1: lan
        wg0: l3_lan
    }
}
```

After, to keep waiting for `wg0` at startup:

```dae
datapath {
    xdp { lan: eth1, wg0? }
}
```

Only a raw-IP LAN can wait for a missing link. Use `wg0` instead if it must exist at startup. An Ethernet LAN with `?` is rejected; `wan` and `host` never take `?`. An auxiliary LAN still needs a physical XDP root. Once ready, both `wg0` and `wg0?` rebind after deletion and recreation; an incompatible replacement is not attached.

On TC, `global.nfqueue_enable` still defaults to `true`. On XDP/TUN, omission disables it and emits one `datapath-nfqueue-auto-disabled` Info. Explicit `false` needs no such notice. An explicit `true` in either the global or deprecated experimental setting rejects admission, even if the other is `false`.

## Reload and calibration

`same_device_setup` compares the ordered LAN, WAN and Host lists (including each LAN's `?`) and the effective `xsk`, `workers` and `dns_projection`. Changing any of these, the backend or the TUN configuration requires a restart. `poll_mode` and `busy_poll`, including calibration, can be reloaded without reopening devices. Physical LANs now precede WANs. If an old mixed list put a WAN before a LAN, keeping the same names does not preserve the polling context digest: recalibrate for the new order and executable. Adaptive polling stays in Event without matching evidence.

## Recover a `--store db` revision

1. With a `native-api` build, run `honk-core --data-dir /var/lib/honk config export --out recovered.dae` against the **existing** data directory. The destination must be new. Export checks the stored hashes and inlines the active revision without validating it against the new schema. The file is mode 0600 and includes listener secrets by default; `--without-secrets` is for a redacted copy.
2. Edit the exported file using the mapping above. A stored configuration rejected by the new schema is `InvalidConfig`, not `Corrupt`. A failed integrity check is not a migration error: do not discard the database.
3. Start in file mode with the migrated entry, or import it into an empty configuration store (keep the original database and backups). For an already running writable db, use the [configuration import API](../../en/reference/api.md#configuration-db---store-db) with the same `-c` entry. Changing `-c` alone never replaces an existing active revision.

[Backend reference](../../en/reference/global.md#capture-backend-selection) · [简体中文](../zh/datapath-v2.md)
