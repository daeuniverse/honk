# Quick Migration Guide

Use this page to migrate an existing configuration from upstream **`dae`** or an older **`honk`** release to current `main` in a few minutes.

> **Using default TC without a `datapath {}` block?** You do not need any datapath changes — omitting `datapath` still selects TC.

## 1. 30-second error and symptom lookup

Find the error code, warning, or legacy setting you hit and jump straight to the fix:

| Symptom / diagnostic / old setting | Fix on current `main` | Details |
| --- | --- | --- |
| `removed-datapath-setting` (`datapath.backend`, `direct`, `interface`, `xsk_mode`, `workers`, `dns_projection`, `poll_mode`, `busy_poll`) | Move fields into one backend block: `datapath { tc {} }`, `datapath { xdp { ... } }`, or `datapath { tun { ... } }`. | [Datapath backend blocks](./datapath-v2.md) |
| `removed-host-xsk-mode` / old `datapath.host.interface` | Delete `host.xsk_mode` (Host has no AF_XDP queues) and move egress names to `datapath.xdp.host`. | [XDP Gateway Host](./gateway-host.md) |
| `datapath.direct: core`, `datapath.firewall`, or `datapath.nat` rejected | Removed; XDP Endpoint relays connections and does not replace an L3 router, firewall, or NAT. | [XDP router migration](./xdp-core.md) |
| `policy: honk` error, or `dae` `policy: min` / `random` / `fixed(N)` | Use `policy: score` (Score v2, automatic, zero tuning knobs) or `policy: selector` with `default:`. | [Group policies](../../en/reference/groups.md#policies) · [Score policy](../../en/reference/groups.md#score-policy) |
| `must_rules {}` ignored (`unknown-block`) or `must_direct` / `must_proxy` rejected | Replace with `<outbound>(must)` inside `routing {}` (for example `direct(must)`). | [Routing reference](../../en/reference/routing.md) |
| `removed-vless-mode` (`vless_mode=...`) or standalone `mux:` in `node {}` | Replace with canonical `packetEncoding=`, `mux=`, and `udp=` URI query parameters (and block QUIC in `routing {}` if desired). | [Migration from `vless_mode`](../../en/reference/nodes.md#migration-from-vless_mode) |
| `removed-dns-hosts-file` (`dns.hosts_file`) | Replace with repeatable `dns { use_host: 'path' }` (or `use_host: true` for `/etc/hosts`). | [Hosts snapshot (`use_host`)](../../en/reference/dns.md#hosts-snapshot-use_host) |
| `mixed-dns-routing`, `mixed-dns-cache`, `mixed-dns-node-host`, or unknown `ip(...)` in Tier 2 DNS | Do not mix Tier 0 (`request`/`response`, `optimistic_cache*`, `max_cache_size`, request `subtag()`) with Tier 2 (flat `routing`, `cache {}`, `node_host {}`); use `resp_ip(...)` in Tier 2 response rules. | [Section 3 below](#3-migrating-dns-from-tier-0-to-tier-2) · [DNS pipelines](../../en/reference/dns.md#resolver-pipelines) |
| `legacy-nfqueue` (`experimental.udp_nfqueue.enabled`) or XDP/TUN NFQUEUE admission error | Move to `global { nfqueue_enable: true\|false }`; on XDP/TUN set `nfqueue_enable: false` (or omit it) and remove any explicit `true` from both places. | [`nfqueue_enable`](../../en/reference/global.md#nfqueue_enable) |
| `legacy-assets-key` / `conflicting-assets-setting` (`experimental.*_download_*`) | Move geodata and UI download URLs/routes into `assets {}` and delete the legacy `experimental` keys. | [Assets reference](../../en/reference/assets.md) · [`v0.1.0-beta.1`](./v0.1.0-beta.1.md) |
| `legacy-cache-file` (`experimental.cache_file.{path, cache_id, store_fakeip}`) | Delete those keys; state now lives in `<data_dir>/state/honk.db`. Set `cache_file { enabled: true }` only if persisting Clash mode/GLOBAL or `store_dns: true`. | [`v0.1.0-beta.1`](./v0.1.0-beta.1.md) · [`cache_file`](../../en/reference/experimental.md#cache_file) |
| `removed-config-setting` (`global.syslog_dns_template`, `syslog_dns_json`) | Delete them; DNS syslog uses fixed JSON v1 via `global.syslog_addr`, `syslog_dns_enabled`, `syslog_cee_enabled`, `syslog_hostname`, `syslog_app_name` (requires `--features dns-syslog`). | [`syslog_dns_enabled`](../../en/reference/global.md#syslog_dns_enabled) |
| `legacy-quoted-list` (`udp_check_dns: 'a,b'`) or wrong `lan_interface: 'eth0,eth1'` | Quote items individually (`'a', 'b'`) or leave them bare (`eth0, eth1`); never wrap multiple comma-separated items in one quote pair. | [Dialect reference](../../en/reference/dialect.md) |
| `--store db` fails to start with `InvalidConfig` after upgrading | Do **not** delete `honk.db`. Export the active revision with `honk-core config export`, migrate the `.dae` file, and re-import it. | [Recover a `--store db` revision](./datapath-v2.md#recover-a---store-db-revision) |
| VLAN traffic skipped on parent NIC or `interface_binding` degradation | List VLAN devices (`eth1.20` / `br0.N`) explicitly and monitor `degradations` in `GET /api/v1/runtime`. | [`v0.1.0-beta.3`](./v0.1.0-beta.3.md) |

## 2. Datapath migration (TC / XDP / TUN)

Select at most one backend block under `datapath`. Changing the backend, interface lists, or device parameters requires restarting `honk-core`.

| Backend | Before (legacy / `dae`) | After (current `main`) | Key requirements & gotchas |
| --- | --- | --- | --- |
| **TC (default)** | `datapath` omitted (or flat `datapath.backend: tc`), `global.lan_interface` / `wan_interface` | **No change needed** when `datapath` is omitted (or write `datapath { tc {} }`) | `global.lan_interface` / `wan_interface` are TC-only. `global.nfqueue_enable` defaults to `true`. |
| **XDP Gateway & Host** | Flat `datapath.backend: xdp`, `direct: endpoint`, `interface` (`eth1: lan`, `wg0: l3_lan`), `host.interface` / `host.xsk_mode`, `xsk_mode: auto` | `global.nfqueue_enable: false` + `datapath.xdp` (`lan: eth1, wg0?`, `host: eth0`, `xsk: auto`) — see multi-line block below | Leave `global.lan_interface` / `wan_interface` **unset**. Set `nfqueue_enable: false` (omission emits `datapath-nfqueue-auto-disabled` Info; explicit `true` rejects). |
| **Linux TUN** | Flat `datapath.backend: tun` + `datapath.tun { ... }` | `global.nfqueue_enable: false` + `datapath { tun { ... } }` — see multi-line block below | Leave `global.lan_interface` / `wan_interface` **unset**; set `nfqueue_enable: false`. With IPv4 `address4`, `sysctl net.ipv4.conf.all.rp_filter` must be `0` or `2` (strict `1` rejects startup). |

### XDP and TUN traps to check before restarting

- **`xdp.host` vs `xdp.wan`**: Do **not** put the router's default-route WAN interface in `xdp.wan` — XDP rejects any physical `lan`/`wan` port that owns a default route. Put the router's own egress in **`xdp.host`** (requires an `ebpf` or `packet-ebpf` build).
- **`xsk` defaults to forced `zerocopy`**: Omitting `xsk` does **not** fall back to Copy. Virtual NICs and drivers without AF_XDP zero-copy support must set `xsk: auto` or `xsk: copy`.
- **Optional `?` suffix**: Only `xdp.lan` accepts `?` (for example `wg0?`), and only for missing raw-IP (`ARPHRD_NONE`) auxiliary LAN links alongside a physical XDP root. Ethernet links with `?`, `xdp.wan`, and `xdp.host` never accept `?` (`host` already waits for missing links).
- **TUN prerequisites**: Set `net.ipv4.conf.all.rp_filter` to `0` or `2` when `address4` is configured. `pname()` rules on TUN require `host_facts: true`, `queues: 1`, and a `packet-ebpf`/`ebpf` build. TUN rejects `mac()` predicates and nonzero traffic marks.

Zero-warning XDP and TUN starter blocks:

```dae
# XDP router (physical LAN + optional WireGuard LAN + router Host egress)
global {
    nfqueue_enable: false
    log_level: info
    dial_mode: domain
    bootstrap_resolver: '223.5.5.5:53'
}

datapath {
    xdp {
        lan: eth1, wg0?
        host: eth0
        xsk: auto
    }
}
```

```dae
# Linux TUN endpoint (set sysctl net.ipv4.conf.all.rp_filter=0 or 2 for IPv4 first)
global {
    nfqueue_enable: false
    log_level: info
    dial_mode: domain
    bootstrap_resolver: '223.5.5.5:53'
}

datapath {
    tun {
        name: honk0
        address4: 198.18.0.1/32
        address6: fd00:686f:6e6b:100::1/128
        table: 202
        rule_priority: 10000
        capture {
            0.0.0.0/0
            ::/0
        }
    }
}
```

## 3. Migrating DNS from Tier 0 to Tier 2

Legacy Tier 0 (`dns.routing.request` + `dns.routing.response`) still works unchanged if you do not mix it with Tier 2 features. When you are ready to move to Tier 2, convert the `dns {}` block cleanly in one step:

### Before (Tier 0 `request` / `response`)

```dae
dns {
    use_host: true
    ipversion_prefer: 4
    optimistic_cache: true
    optimistic_cache_ttl: 600
    max_cache_size: 10000

    upstream {
        alidns: 'udp://223.5.5.5:53' -> direct
        googledns: 'https://dns.google/dns-query' -> proxy
    }

    routing {
        request {
            subtag('paid') -> alidns
            qtype(https, svcb) -> reject
            qname(geosite: category-ads-all) -> reject
            qname(geosite: cn) -> alidns
            qname(geosite: geolocation-!cn) -> googledns
            default: alidns
        }
        response {
            upstream(googledns) -> accept
            !ip(geoip: cn) -> googledns
            default: accept
        }
    }
}
```

### After (Tier 2 pipeline — recommended)

```dae
# Set bootstrap_resolver: '223.5.5.5:53' under global for hostname upstreams.
dns {
    use_host: true
    ipversion_prefer: 4

    cache {
        size: 10000
    }

    upstream {
        alidns: 'udp://223.5.5.5:53' -> direct
        googledns: 'https://dns.google/dns-query' -> proxy
    }

    resolver {
        smart_cn: fallback(alidns, googledns, accept: resp_ip(geoip: cn))
    }

    node_host {
        subtag('paid') -> alidns
    }

    routing {
        qtype(https, svcb) -> reject(nodata)
        qname(geosite: category-ads-all) -> reject(nxdomain)
        qname(geosite: cn) -> alidns
        qname(geosite: geolocation-!cn) -> googledns
        fallback: smart_cn
    }
}
```

### Key DNS migration gotchas

- **`ip(...)` → `resp_ip(...)`**: Tier 2 `response {}` tables and `accept:` conditions reject legacy `ip(...)`; always write `resp_ip(...)`.
- **`cache {}` changes defaults**: Adding `cache {}` changes default `ttl` from legacy `600` seconds to **`0` (upstream wire TTL)** and rejects `size: 0` (`size` must be positive; changing effective size requires a restart). Set `ttl: 600` explicitly inside `cache {}` only if you want the old fixed TTL.
- **`subtag(...)` moves to `node_host {}`**: Tier 2 rejects `subtag(...)` inside client `routing {}` (`dns-subtag-context`). Move node-hostname rules into `node_host {}`; every upstream reachable from `node_host {}` must explicitly declare `-> direct` (and cannot use non-direct-safe stages such as `ttl` or `response`).
- **`default:` → `fallback:`**: `default:` is accepted only in legacy Tier 0/1 `request`/`response`. Tier 2 flat `routing`, `node_host`, and resolver `response` require `fallback:`. Also, declaring any `upstream {}` block replaces the built-in `default` upstream, so always set `fallback:` (or declare `default:`).
- **Do not mix tiers (including across `include` files)**: Never combine flat `routing` with `request`/`response` (`mixed-dns-routing`), `cache {}` with `optimistic_cache*`/`max_cache_size` (`mixed-dns-cache`), or `node_host {}` with legacy request `subtag()` (`mixed-dns-node-host`).
- **Comments, detours, and multi-line chains**: Never put an inline `#` comment on a `dns.upstream` line (`legacy-upstream-comment` — place `#` on its own line above). Use spaced ` -> ` outside URI quotes (`|>` is rejected in `upstream`). For multi-line Tier 2 stage chains, put a spaced `->` (or `|>`) at the **start** of the next line with no blank line between lines (a trailing connector at the end of a line is rejected).
- **Use `global.bootstrap_resolver`**: `global.fallback_resolver` is an unused `dae` compatibility field. Set numeric `global.bootstrap_resolver: '223.5.5.5:53'` so DoH/DoT and proxy hostnames do not depend on `/etc/resolv.conf`.

## 4. Upstream `dae` → `honk` checklist

If you are moving a configuration directly from upstream `dae`, check these six items:

1. **Replace `must_rules {}` and `must_direct` / `must_proxy`**: `must_rules {}` is ignored (`unknown-block`) and `must_direct` fails validation. Write `<outbound>(must)` directly inside `routing {}` (for example `direct(must)`). Disable `dae.service` before starting `honk` so both daemons do not contend for hooks.
2. **Add explicit local self-protection**: `honk` never synthesizes gateway-IP bypass rules. Put `dip(geoip: private) && !dport(53) -> direct(must)` (and `dip(224.0.0.0/3, 'ff00::/8') -> direct(must)`) at the top of `routing {}` so router management stays reachable while LAN port-53 DNS is still intercepted.
3. **Update group policies and routing targets**: Replace `policy: min`, `min_moving_avg`, or `random` with **`policy: score`** (`min` and `random` warn and fall back to `selector`), and replace `fixed(N)` with `policy: selector` + `default:`. Routing rules target only a `group`, `direct`, or `block` (never a bare node name), and group `idle_timeout` takes bare integer seconds (`1800`, not `30m`).
4. **Fix quoted lists and empty interface lists**: `'eth0,eth1'` is parsed as **one** interface named `eth0,eth1`, not two — write `lan_interface: eth0, eth1` or `'eth0', 'eth1'`. Clear an interface list with `''`, not `[]`. Quote `udp_check_dns` / `tcp_check_url` items individually instead of `'a,b'`.
5. **Follow strict spacing and comment rules**: Always put whitespace before `{` (`global {`, never `global{` → `block-delimiter-spacing`). Put whitespace before inline `#` comments, never put `{` or `}` inside `#` comments inside a block (`legacy-comment-brace`), and remove `//`, `/* ... */`, and `[add_latency: ...]` annotations.
6. **Check booleans, marks, and compatibility no-ops**: Use `true`/`false` (strict settings reject `t`/`f`/`y`/`n`). `global.so_mark_from_dae` parses hex-first — always write `0x100`, whereas `direct(mark: 10)` is decimal (`0x10` for hex). Keys such as `auto_config_kernel_parameter`, `allow_insecure`, `fallback_resolver`, and `sniffing_timeout` are accepted as compatibility no-ops (use `bootstrap_resolver` and per-node share-link parameters instead).

## 5. Verify your migrated configuration

`honk-core` does not have a `--check` flag. Verify your migrated file using the path that matches your deployment (see the [CLI reference](../../en/reference/cli.md) and [API reference](../../en/reference/api.md)):

- **TC configuration — unprivileged dry run (no kernel eBPF loaded)**:

  ```bash
  honk-core --mock-ebpf --config /etc/honk/config.dae
  ```

  Confirm startup logs show no config errors or legacy warnings, then stop with `Ctrl+C`. *(XDP and TUN reject `--mock-ebpf`; on TC with `nfqueue_enable: true`, mock mode logs one warning and skips NFQUEUE.)*

- **Any backend (TC, XDP, or TUN) — offline full validation via a running Native API**:

  ```bash
  jq -Rs '{mode:"full", sources:[{content:.}]}' /etc/honk/config.dae \
    | curl -fsS -X POST http://127.0.0.1:9527/api/v1/config/validate \
        -H 'Authorization: Bearer <token>' \
        -H 'Content-Type: application/json' \
        --data-binary @-
  ```

  Check `"valid": true` and `"diagnostics": []` without writing to disk or reloading. Use `"mode": "syntax"` to check syntax independently of the running entry file.

- **Hot-reloadable changes on a running daemon**:

  ```bash
  honk-core reload
  ```

  Check the daemon log for `applied` or `rejected` (a rejected candidate leaves the active configuration untouched). Changes to `datapath`, interfaces, `nfqueue_enable`, `dns.bind`, `cache.size`, `syslog_*`, or `experimental.*` require restarting the service instead.

- **Locked-out `--store db` instance**:

  ```bash
  honk-core --data-dir /var/lib/honk config export --out /tmp/recovered.dae
  ```

  Edit `/tmp/recovered.dae` using the tables above, then follow [Recover a `--store db` revision](./datapath-v2.md#recover-a---store-db-revision).

## Detailed migration guides

- [Datapath v2, DNS v2, and Score v2 upgrade](./refactor-layer.md)
- [Datapath backend blocks (`tc` / `xdp` / `tun`) & `--store db` recovery](./datapath-v2.md)
- [XDP Gateway Host migration](./gateway-host.md)
- [XDP router (`direct: core` / `firewall` / `nat`) migration](./xdp-core.md)
- [VLESS `vless_mode` migration](../../en/reference/nodes.md#migration-from-vless_mode)
- [Historical release notes: `v0.1.0-beta.1`](./v0.1.0-beta.1.md) · [`v0.1.0-beta.3`](./v0.1.0-beta.3.md)
- [Full `dae` syntax & dialect reference](../../en/reference/dialect.md)

[简体中文](../zh/quick-migration.md)
