# honk Configuration Guide

Use this guide to assemble and operate a honk configuration. For installation and direct-only, proxy, and UI/API starting points, begin with the [startup guide](./how-to-start.md#minimal-configuration). The reference docs list every individual field.

**Quick template & migration map:**
- [`config.min.dae`](../../config.min.dae) — Minimal TC starter for a local host or `--mock-ebpf` development.
- [`config.dae`](../../config.dae) — Production-ready English template (Tier 2 DNS, Score v2, subscriptions, APIs).
- [`example.dae`](../../example.dae) — Annotated Simplified Chinese template covering all major sections.
- **Migrating from `dae` or older `honk`?** Start with the [Quick Migration Guide](../migration/en/quick-migration.md).

honk uses a dialect of dae configuration syntax; the [dialect reference](./reference/dialect.md) lists known differences. The table below lists the runtime sections and the CLI entry point. `include {}` composes files.

| Section | Purpose | Reference |
| --- | --- | --- |
| `global` | Select interfaces, dial behavior, health checks, and runtime paths. | [Global reference](./reference/global.md) |
| `datapath` | Select TC, XDP, or TUN; omission preserves TC. | [Capture backend selection](./reference/global.md#capture-backend-selection) |
| `node` | Declare static proxy nodes and chains. | [Node reference](./reference/nodes.md) |
| `group` | Select among nodes and nested groups. | [Group reference](./reference/groups.md) |
| `routing` | Apply ordered traffic rules and a fallback outbound. | [Routing reference](./reference/routing.md) |
| `dns` | Configure upstreams, resolver pipelines, flat or legacy routing, and cache. | [DNS reference](./reference/dns.md) |
| `subscription` | Fetch remote node lists. | [Subscription reference](./reference/subscription.md) |
| `assets` | Set download defaults for geodata, the external UI, and subscriptions. | [Assets reference](./reference/assets.md) |
| `experimental` | Enable the native API (doona), Clash API, or persistent state cache. | [Experimental reference](./reference/experimental.md) |
| CLI | Select a config, backend, object file, or local command. | [CLI reference](./reference/cli.md) |

honk injects the built-in outbounds `direct` and `block` at startup. Use them in groups and routing rules.

## Configuration format

The entry file and all included `.dae` files must be UTF-8.

- **Blocks and key/value pairs:** Put settings in `section { ... }` blocks (one `key: value` per line; one-line blocks such as `global { log_level: debug }` are also accepted). Always leave whitespace before `{`.
- **Quotes and lists:** Quote URLs, whitespace, and syntax characters (`:`, `+`, `#`) with single or double quotes closed on the same line. Quotes are literal (`\n` is not decoded; `\` only escapes the closing quote, so `name(regex: '^edge\.example$')` passes `^edge\.example$` to regex). Separate list items with commas outside quotes (`lan_interface: eth0, eth1`, `dport(80, 443)`) — never wrap a whole list in one quote (`'eth0,eth1'` is parsed as a single interface name). Inside matchers, quotes keep `,`, `)`, `&&`, and `->` literal (except `group(...)` and `qtype(...)`, which still split quoted commas).
- **Durations:** Second-based settings (`check_interval`, subscription `interval`) take whole seconds (bare, `s`, `m`, or `h`; `ms` rounds up; invalid values warn and become `0`, which `check_interval` rejects). Millisecond settings (`check_tolerance`) take bare ms, `ms`, or decimal `s` (e.g. `1.5s` = `1500` ms; invalid values warn and keep the default).
- **Comments and braces:** An unquoted token-head `#` starts a comment; put whitespace before inline `#` (`val # note`, not `val#note`, which emits `legacy-glued-hash`), avoid `{`/`}` inside comments, and put `#` on its own line inside `dns.upstream`. Braces inside quotes are data; an unmatched `}` warns and is ignored, while an unclosed block rejects the file.
- **Lenient vs. strict sections:** In lenient sections, unknown scalar keys warn and are ignored, and unknown nested blocks are skipped as balanced subtrees (only documented `node`/`subscription` wrappers remain). Unknown outer `experimental` settings and unsupported legacy NFQUEUE content are errors. **`datapath` is strict**: unknown settings or blocks, duplicates, invalid values, and unsupported combinations reject the configuration. See the [dialect reference](./reference/dialect.md#sections-and-includes).

### Splitting a configuration with `include {}`

```dae
include {
    config.d/*.dae
    config.d/*/*.dae
    'config.d/extra config.dae'
}
```

- **Globs and ordering:** Entries are bare or quoted `.dae` globs (`*`, `?`, `[]`; `**` matches only one directory level, not recursively). Patterns expand in declaration order and each pattern's matches load lexically. Unmatched patterns, directories, non-`.dae` files are skipped; empty or comment-only fragments are allowed.
- **Syntax:** Write `include {` on one line (`include` with a next-line `{` warns `legacy-include-opener`), put whitespace before inline `#` (quote literal `#` in paths), and do not splice fragments into an open block.
- **Confinement and merging:** Relative paths resolve against the entry config's directory; paths or symlinks escaping that directory and duplicate/cyclic includes are rejected. Entry sections merge first regardless of where `include {}` sits, followed by included files in order: later scalars win, while collection entries (nodes, subscriptions, groups, DNS upstreams, fixed TTLs, routing rules) append.

## Choosing a datapath

Choose one capture backend in `datapath`: `tc {}`, `xdp { ... }`, or `tun { ... }`. Omitting `datapath` or writing `datapath {}` selects TC. Included files may extend the same backend (XDP interface lists append in declaration order), while duplicate interface names, repeated scalar settings, or mixed backends reject the configuration.

| Topology | Backend | Minimal config | Key rules & prerequisites |
| --- | --- | --- | --- |
| **TC — Local host** | TC (default) | Omit `datapath`; `global.wan_interface: auto` | Linux 6.12+ (`ebpf`). Omit `global.lan_interface` (never `lo`). `lan_interface`/`wan_interface` are TC-only. |
| **TC — LAN router / gateway** | TC (default) | Omit `datapath`; `global.wan_interface: auto` + `global.lan_interface: br-lan` | `nfqueue_enable` defaults `true` on TC for ambiguous LAN UDP. Add explicit `dip(geoip: private) && !dport(53) -> direct(must)` for router access. |
| **XDP — Gateway & host egress** | `datapath { xdp { ... } }` | `global.nfqueue_enable: false` + `datapath.xdp` (`lan: bond0, wg0?`, `host: eth0`, `xsk: auto`) | Leave `global.lan_interface`/`wan_interface` empty; set `nfqueue_enable: false` (`true` is rejected). Put default-route host egress in `xdp.host` (`packet-ebpf`), **never** `xdp.wan`. `xsk` defaults to `zerocopy` (use `auto`/`copy` if NIC lacks ZC). Only raw-IP `xdp.lan` entries accept `?`. No `--mock-ebpf`. |
| **TUN — Policy-routed endpoint** | `datapath { tun { ... } }` | `global.nfqueue_enable: false` + `datapath.tun` (`name`, `address4`/`address6`, `table`, `rule_priority`, `capture`) | Leave `global.lan_interface`/`wan_interface` empty; set `nfqueue_enable: false` (`true` is rejected). IPv4 TUN requires `net.ipv4.conf.all.rp_filter` = `0` or `2` (not `1`). `pname()` needs `host_facts: true` + `queues: 1` + `packet-ebpf`; `mac()` and nonzero routing marks are rejected. No `--mock-ebpf`. |

### XDP gateway example

For an XDP Endpoint gateway, declare the logical LAN interface (a numbered Ethernet interface or bond) and optionally set `xsk: auto` so honk picks the bind mode per member. Only a raw-IP LAN may carry `?` to wait for a missing interface; an existing Ethernet port with `?` is rejected:

```dae
datapath {
    xdp {
        lan: bond0, wg0?
        xsk: auto
    }
}
routing {
    dip(10.10.10.1) && dport(53) -> direct(must)
    fallback: direct
}
```

> **Note:** Omitting `global.nfqueue_enable` on XDP automatically disables NFQUEUE with one `datapath-nfqueue-auto-disabled` Info notice. In production XDP configs, add `global { nfqueue_enable: false }` and keep `global.lan_interface`/`wan_interface` unset.

The DNS rule above is only needed when that address and local listener should receive port 53; put it before domain rules. See [gateway admission and limits](./design/datapath.md#full-xdp-startup).

On an XDP Endpoint LAN, an eligible TCP SYN or complete UDP datagram can follow the kernel route using shared DNS routing facts (IP fragments requiring reassembly cannot establish or renew a DNS-native UDP flow). Physical LAN, [auxiliary LAN](./reference/global.md#auxiliary-l3-lan) (`wg0?`), and optional [Host egress](./reference/global.md#xdp-host-endpoint) (`packet-ebpf` required) share these facts within one control plane; physical XDP WAN neither publishes nor consults them. Set `datapath.xdp.dns_projection: false` and restart to disable [DNS-derived routing](./reference/global.md#xdp-endpoint-dns-projection).

### Linux TUN Endpoint starter

A [Linux TUN Endpoint](./reference/global.md#linux-tun-endpoint) owns its own device, addresses, routing table, five consecutive policy-rule priorities (`rule_priority` through `rule_priority + 4`), and capture prefixes. Ensure `net.ipv4.conf.all.rp_filter` is `0` or `2` before starting IPv4 TUN:

```dae
# IPv4 TUN prerequisite: net.ipv4.conf.all.rp_filter must be 0 or 2 (not 1).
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

See [Capture backend selection](./reference/global.md#capture-backend-selection) and, for upgrading legacy flat `datapath.*` keys, the [Quick Migration Guide](../migration/en/quick-migration.md).

## Runtime data directory

`global.data_dir` is the process-wide root for runtime state and relative runtime-supplied files. It defaults to `/var/lib/honk` and must be a non-empty absolute path. Changing it requires restart.

At startup, honk recursively creates the directory and probes it by creating and removing a new private file. If the candidate is unusable, honk falls back only to the process working directory when it passes the same probe. `--store db` and an enabled native API password login refuse this fallback.

Relative writable artifacts and read-only dependencies use the first existing candidate:

1. `<data_dir>/<path>`.
2. `/var/share/honk/<path>`.
3. The caller's legacy location: the original config directory for cache, or the working directory for other dependencies.

If none exists, honk returns `<data_dir>/<path>` for creation. Existing artifacts under `/var/share/honk` (`LEGACY_DATA_DIR`) remain usable through these fallbacks. Legacy cache and subscription imports are the exception: they copy eligible state into `state/honk.db`. Relative logs always use `<data_dir>/<path>` for creation. Absolute paths stay literal.

Geo assets use an independent regular-file search order: `$DAE_LOCATION_ASSET`, `<data_dir>`, `/var/share/honk`, the working directory, honk share directories, then dae share directories.

See the [global reference](./reference/global.md).

## Minimal configuration

Replace `eth0` and the example node address before deployment. The comments give one purpose per setting or rule.

```dae
# Set the interception baseline.
global {
    # Follow the IPv4 default-route interface.
    wan_interface: auto
    # Intercept forwarded traffic from this LAN interface.
    lan_interface: eth0
    # Emit normal operational logs.
    log_level: info
    # Also append logs to <data_dir>/honk.log.
    log_file: 'honk.log'
    # Sniff domains and verify their destination IP.
    dial_mode: domain
    # Accepted for dae compatibility; honk applies its own fixed sysctl setup.
    auto_config_kernel_parameter: true
    # Resolve proxy hostnames without self-interception.
    bootstrap_resolver: '1.1.1.1:53'
}

# Declare one static proxy node.
node {
    # Name the SOCKS5 share link `edge`.
    edge: 'socks5://192.0.2.2:1080'
}

# Turn the node into a selectable outbound.
group {
    proxy {
        # Include only the named node.
        filter: name('edge')
        # Pin the first matching member.
        policy: fixed(0)
    }
}

# Route private destinations directly and web traffic through the group.
routing {
    # Keep private destinations off the proxy.
    # This also bypasses private DNS; add && !dport(53) if interception is wanted.
    dip(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) -> direct(must)
    # Proxy common web ports.
    dport(80, 443) -> proxy
    # Send everything else directly.
    fallback: direct
}

# Keep DNS usable on a direct path.
dns {
    upstream {
        # Use a plain direct DNS server.
        public: 'udp://1.1.1.1:53' -> direct
    }
    routing {
        request {
            # Send unmatched questions to `public`.
            fallback: public
        }
    }
}
```

> **Tip for new setups:** For production configs, prefer modern Tier 2 `dns {}` and `policy: score` (shown in [`config.dae`](../../config.dae), [Building groups](#building-groups), and [DNS setup](#dns-setup) below). `auto_config_kernel_parameter` is a legacy `dae`-compatibility no-op and can be omitted.

## Fuller configuration

This example combines a subscription, a static backup, a `subtag` filter, geo routing, proxied DoH, the Clash API, and persistent state.

```dae
global {
    wan_interface: auto
    lan_interface: br-lan
    log_level: info
    log_file: 'honk.log'
    dial_mode: domain++
    auto_config_kernel_parameter: true
    data_dir: '/var/lib/honk'
    bootstrap_resolver: '1.1.1.1:53'
    store_subscribe: true
}

node {
    backup: 'socks5://192.0.2.2:1080'
}

subscription {
    paid: 'https://subscription.example/sub' {
        interval: 3600s
    }
}

assets {
    subscription {
        ua: 'clash.meta'
    }
    ui {
        url: 'https://example.com/dashboard.zip'
        route: proxy
    }
}

group {
    proxy {
        filter: subtag('paid') && !name(keyword: 'ExpireAt-')
        filter: name('backup')
        policy: fallback
        final: block
    }
}

routing {
    # This also bypasses private DNS; add && !dport(53) if interception is wanted.
    dip(geoip: private) -> direct(must)
    domain(geosite: geolocation-cn) -> direct
    domain(geosite: geolocation-!cn) -> proxy
    fallback: proxy
}

dns {
    ipversion_prefer: 4
    # client_subnet: auto  # Optional: infer one public-path /24 for named upstreams.
    upstream {
        direct_dns: 'udp://1.1.1.1:53' -> direct
        proxy_doh: 'https://dns.google/dns-query' -> proxy
    }
    routing {
        request {
            qname(geosite: geolocation-cn) -> direct_dns
            fallback: proxy_doh
        }
        response {
            fallback: accept
        }
    }
}

experimental {
    clash_api {
        external_controller: '127.0.0.1:9090'
        external_ui: 'ui'
        secret: 'replace-me'
        default_mode: 'Rule'
    }
    cache_file {
        enabled: true
        store_dns: true
    }
}
```

> **Tip for new setups:** The block above demonstrates legacy Tier 0 `dns` and `policy: fallback`. For new deployments, see [`config.dae`](../../config.dae) and [DNS setup](#dns-setup) below for modern Tier 2 `dns {}` + `policy: score`, and omit the legacy no-op `auto_config_kernel_parameter`.

## Choosing interfaces

`global.lan_interface` and `global.wan_interface` apply to the **TC backend only**; leave both unset when using `datapath { xdp { ... } }` or `datapath { tun { ... } }`.

- Set `lan_interface` to the interface receiving forwarded LAN traffic; separate multiple interfaces with commas outside quotes (`eth0, eth1`, not `'eth0,eth1'`).
- Set `wan_interface` to the interface carrying host-originated traffic. `auto` follows the IPv4 default-route interface. Without a default route it stays pending, rather than falling back to loopback, and reconciles on link, address or route changes.
- For a WAN-only host proxy, omit `lan_interface`: configured WAN hooks still process host-originated TCP and UDP. Never add `lo` as a synthetic LAN interface.

An absent, refused (`lo`, a VRF device, `dae0`) or unattachable interface never stops startup. See [interface semantics](./reference/global.md#interface-semantics).

See the [global reference](./reference/global.md).

## Choosing a dial mode

| Mode | When to use it |
| --- | --- |
| `ip` | Route only on IP metadata; disables domain sniffing. |
| `domain` | Default: sniff a domain, verify its destination IP, and re-run routing only when that verification succeeds. A miss falls through to ordinary IP/port rules. Proxy outbounds may dial by the verified name. |
| `domain+` | Sniff without the destination-IP reality check; keep the initial route and use the sniffed name only as a proxy target. |
| `domain++` | Sniff without verification and force non-reserved routing to run again from SNI/HTTP Host. |

See the [global reference](./reference/global.md).

## Declaring nodes

A `node` line is usually a share link: `tag: 'scheme://...'` or a bare quoted link. An explicit tag becomes the routing/API name and overrides a name embedded in the link. A bare link uses its fragment or a generated protocol/host name. Keep credentials, TLS/REALITY, transport, and protocol tuning in the link's userinfo and query parameters. A malformed link is skipped with a diagnostic. An unknown or removed scheme, the removed VLESS `vless_mode` parameter, or a standalone `mux` line is a configuration error. Set `mux=` on each VLESS link instead. A tagged line of node names joined by unquoted `->`, such as `via: front -> land`, declares a [proxy chain](./reference/nodes.md#proxy-chains) instead; an invalid chain is a configuration error.

`direct` and `block` are reserved for the built-in outbounds and cannot name a node. A group cannot share a name with a node; when honk loads a subscription, it drops a node that has the name of a group and logs a warning. A new group cannot take the name of a subscription node in use.

See the [node reference](./reference/nodes.md).

## Building groups

Build a group in this order:

1. Select members with `filter: name(...)` for static names, `filter: subtag(...)` for subscription provenance, or `filter: group(...)` for nested groups.
2. Combine `name(...)` and `subtag(...)` predicates with `&&` for AND and `!` to negate one predicate. `group(...)` must be the whole `filter:` value; honk ignores a line that combines it with `&&` or `!` and emits a diagnostic. Separate `filter:` lines mean OR. A group with neither filters nor nested groups includes all ordinary proxy nodes, never built-in `direct` or `block`; a group with only nested-group filters does not.
3. Choose `score` (recommended automatic policy with live TCP/UDP health tracking and zero tuning knobs), `selector`/`fixed`, `urltest`/`min_moving_avg`, `loadbalance`/`roundrobin`, or `fallback`. Set `final` for an empty policy selection.

For most production setups, pair automatic `policy: score` pools with a top-level `policy: selector` group:

```dae
group {
    hk {
        filter: subtag('paid') && name(keyword: 'HK')
        policy: score
    }
    proxy {
        filter: group(hk)
        filter: name('backup')
        policy: selector
        default: 'hk'
        final: block
    }
}
```

Leave group names unquoted in the group header and after `->` or `fallback:`, even when they contain spaces. Quotes in these positions become part of the name, so `fallback: 'proxy'` does not find group `proxy`. `group(...)`, `final`, and `default` strip the quotes. Put subgroup and node selections on separate filter lines:

```dae
group {
    Hong Kong {
        filter: name(regex: '^edge\.example$')
    }
    proxy {
        filter: group('Hong Kong')
        filter: name('edge')
    }
}
routing {
    dport(443) -> Hong Kong
    fallback: Hong Kong
}
```

Selector TCP and UDP follow the chosen member and never switch to a sibling because of health. The same-leaf TCP last resort does not bypass nested Selector choices. A group with [`exit`](./reference/groups.md#exit) appends the exit to the selected leaf's path. For multi-hop UDP, every hop including the entry must qualify for tunneled TCP, and the exit must support tunneled UDP. A path that collapses to one node follows that node's ordinary UDP rules.

A configuration may define at most 250 top-level user groups; the routing ABI reserves higher ordinals.

See the [group reference](./reference/groups.md).

## Writing routing rules

Rules are evaluated by ascending `priority`. The dae parser assigns `0, 1, ...` in source order, and stable equal-priority ordering preserves source order. Targets are `direct`, `block`, or a group. A bare node name is rejected at load, so wrap it in a group (for example, `filter: name('node')`). A `(must)` decision is final: sniffing is skipped, and Clash Global/Direct mode never overrides `must` or `block`. Use `dip(geoip: private)`/`dip(geoip: cn)` for GeoIP and `domain(geosite: category)` for geosite data.

For gateway management and private-DNS bypass, use the [explicit local-rule migration](./reference/routing.md#explicit-local-rules); honk does not synthesize interface rules. Dead outbounds normally fail closed: honk drops new flows instead of leaking them through `direct`. A TCP group with exactly one unique leaf and no `final` may retry that same proxy, but only within current Selector member paths. UDP groups and all-dead multi-leaf groups remain fail-closed. Point an internet `fallback` at a multi-member group with `policy: fallback` and an explicit fail-closed `final`. Keep at least one DNS upstream forced through `direct`.

See the [routing reference](./reference/routing.md).

## DNS setup

For new configurations, use **modern DNS v2 (Tier 2)**: `cache {}`, `upstream {}` with explicit `-> direct` / `-> proxy` detours, named `resolver {}` pipelines, flat `routing {}`, and optional `node_host {}`. Legacy `request`/`response` routing remains supported for existing configs. See [DNS resolver pipelines](./reference/dns.md#resolver-pipelines).

### Recommended modern DNS v2 (Tier 2)

```dae
dns {
    use_host: true
    ipversion_prefer: 4
    cache {
        size: 10000
    }

    upstream {
        # Direct IP upstreams need no bootstrap lookup.
        alidns: 'udp://223.5.5.5:53' -> direct
        dnspod: 'udp://119.29.29.29:53' -> direct
        # Trusted remote upstream via proxy group.
        googledns: 'https://dns.google/dns-query' -> proxy
    }

    resolver {
        cn_direct {
            upstream: fallback(alidns, dnspod, wait: 150ms)
            ttl: 60..600
        }
        smart_cn: fallback(cn_direct, googledns, accept: resp_ip(geoip: cn))
    }

    # Optional: resolve subscription node hostnames directly (direct-safe targets only).
    node_host {
        subtag('paid') -> alidns
    }

    routing {
        qtype(https, svcb) -> reject(nodata)
        qname(geosite: category-ads-all) -> reject(nxdomain)
        qname(geosite: cn) -> cn_direct
        qname(geosite: geolocation-!cn) -> googledns
        fallback: smart_cn
    }
}
```

**How new DNS works & migrating from legacy `request`/`response`:**
- **Response IP matcher:** Tier 2 `accept:` and `response {}` use `resp_ip(...)` instead of legacy `ip(...)`.
- **No mixing tiers (even across `include`):** Never mix flat `routing {}` with `request`/`response` (`mixed-dns-routing`), `cache {}` with `optimistic_cache*`/`max_cache_size` (`mixed-dns-cache`), or `node_host {}` with legacy request `subtag()` (`mixed-dns-node-host`).
- **Wire-TTL cache default:** Adding `cache {}` changes default positive `ttl` from legacy `600`s to `0` (respect upstream wire TTL) and rejects `size: 0`.
- **Bootstrap & direct-safe node resolution:** Set a numeric `global.bootstrap_resolver` (e.g. `'223.5.5.5:53'`) whenever proxies or DoH/DoT upstreams use hostnames (`fallback_resolver` is unused), keep at least one upstream `-> direct`, and target only direct-safe upstreams in `node_host {}`.
- **Syntax guardrails:** Put `#` comments on their own lines inside `upstream {}` (inline `#` warns `legacy-upstream-comment`), put multi-line continuation `->` at the start of the next line, and write `fallback:` explicitly (`default:` is legacy-only).

Upstream forms are bare `host:port` (UDP) or `udp://`, `tcp://`, `tcp+udp://`/`udp+tcp://`, `tls://`, `https://`, `quic://`, and `h3://` or its alias `http3://`. Add `-> node-or-group` to force the dial path. Every listed transport can use a proxy outbound when the selected leaf supplies its required capability. DoQ and DoH3 require the leaf's UDP-capable `PacketTransport`; a missing proxy registry or packet capability fails closed.

### Legacy Tier 0 / source-IP (`sip`) example

Legacy `request`/`response` routing chooses `reject`, `asis`, or a named upstream in `request`, and `accept`, `reject`, or a named upstream in `response` for a bounded re-query:

```dae
dns {
    upstream {
        home: 'udp://223.5.5.5:53' -> direct
        lan_proxy: 'https://dns.google/dns-query' -> proxy
    }
    routing {
        request {
            sip(192.168.50.0/24, 100.64.0.0/10) -> lan_proxy
            sip(127.0.0.0/8, ::1/128) && qname(suffix: example-isp.cn) -> asis
            fallback: home
        }
    }
}
```

`sip(...)` is request-only (available in both Tier 2 flat `routing {}` and legacy `request {}`) and matches the logical DNS client IP against host addresses or CIDRs. Transparent port-53 and `dns.bind` queries use their socket peer. DNS lookups made for an admitted TCP/UDP flow use that flow's client address. Internal, bootstrap, prefetch, and Clash API queries have no client source, so neither `sip(...)` nor `!sip(...)` matches and routing falls through. A source-aware flow lookup still lacks an intercepted DNS-server destination, so selecting `asis` fails closed.

Leave `bind` empty to disable only standalone listening, not transparent port-53 interception. Transparent port-53 interception still follows [traffic-rule ownership](./reference/routing.md#outbound-targets-and-must). Standalone forms require an explicit port: bare numeric `IP:port` (UDP), `udp://host:port`, `tcp://host:port`, or `tcp+udp://host:port`; an empty host binds wildcard addresses. Bind loopback unless a host firewall protects LAN exposure. Omit `ipversion_prefer` for `both`, or set `4`/`6` to prefer that family for both DNS results and bootstrap-resolved upstream dials; a failed preferred-family dial falls back to the other family.

`client_subnet` is off by default. Use a fixed IPv4/CIDR for deterministic ECS, or `auto` to infer the first public path hop as a `/24` without DNS or HTTP. Automatic inference is refreshed on reload and network changes; a bounded failure sends no generated ECS. Existing client ECS always wins. See the privacy warning in the reference before enabling it.

See the [DNS reference](./reference/dns.md).

## Subscriptions

Declare each source as `tag: 'url'`; `subtag(...)` matches that tag. To override `ua`, `interval`, `cache` or `route` for one subscription, add a block after its quoted URL.

- Shared defaults: `assets.subscription` supplies `ua`, `interval` and `cache`; `assets.route` supplies the download route unless the entry overrides it.
- Request identity: requests use `honk/<version>` unless the entry or `assets.subscription` sets `ua`. The cache key includes the configured override, so distinct request identities keep distinct stored bodies.
- Persistence: honk stores a successfully fetched and parsed raw body in the state db only when both `global.store_subscribe` (default `true`) and the entry's effective `cache` are true. Changing `store_subscribe` requires restart.
- Startup and reload: startup restores valid non-empty stored bodies before background refresh. SIGHUP carries active subscription nodes but does not restore from the store.
- Failure: fetch, parse or no-usable-node failures keep the active nodes and last valid body. Subscription nodes remain runtime-only.

See the [subscription reference](./reference/subscription.md).

## Native API (doona), Clash API, state cache, and NFQUEUE

### Native API (doona)
- **Build & auth:** Opt-in via `--features native-api` or `native-ui` (included in full and `-native-api` releases). Enable with `experimental.native_api.enabled: true` plus one auth mode: bearer `secret` (use a long random value), `password_auth: true`, or loopback-only `allow_anonymous_loopback: true` (local dev only). Default address: `127.0.0.1:9527`; all effective fields except the legacy geodata URLs and route require restart.
- **UI & history:** Point `ui` at a directory containing `index.html`, or use `ui: embedded` / `ui: embedded-lite` (preview) with `--features native-ui` (pinned doona; no runtime download or build). Bounded history defaults on (traffic: 3,600 pts / 3,600 s; memory: 600 pts / 600 s); set `record_traffic` or `record_memory` to `false` and restart to release those buffers.
- **Config edits & `--store db`:** `config_write` defaults `false` and requires `secret` or `password_auth`. It authorizes main-source node/provider edits, whole-source PUT, restricted Group PATCH, non-credential include edits, and verified geodata reloads (written bytes are not auto-rolled back on activation failure — avoid concurrent external edits). Reads mask listener secrets; sources holding one refuse whole-source writes but accept group, node and provider edits. With `--store db`, honk runs the active db revision and imports `-c` only when empty.
- See [native settings](./reference/experimental.md#native_api), [API contract](./reference/api.md#native-api), [configuration safety](./reference/api.md#accepted-configuration-and-reload-operations), [entry and geodata management](./reference/api.md#managed-entries-and-geodata), and [configuration db](./reference/api.md#configuration-db---store-db).

### Clash API
- Enabled whenever `experimental.clash_api.external_controller` is non-empty. Bind loopback unless a firewall and non-empty `secret` protect it (empty `secret` disables auth).
- Relative `external_ui` prefers an existing directory under `<data_dir>`, `/var/share/honk`, then the working directory; if none exists, honk downloads the ZIP under `data_dir` from `assets.ui.url` (overridable via `HONK_UI_DOWNLOAD_URL`) through `assets.ui.route` (defaulting to `assets.route`, or normal traffic routing if unset).

### State cache (`cache_file`)
- Selector choices and delay samples persist in `<data_dir>/state/honk.db` by default.
- `experimental.cache_file.enabled: true` also persists Clash mode and GLOBAL selection when Native API is disabled (Native API keeps them transient); adding `store_dns: true` persists eligible DNS answers too. `enabled: false` disables all of them.
- Legacy `path`, `cache_id`, and `store_fakeip` have no effect; first start imports and removes old `cache.db` ([upgrade notes](./reference/experimental.md#upgrading-from-cachedb)).

### NFQUEUE (held-first-packet UDP)
- **TC backend:** `global.nfqueue_enable` defaults `true` to stage ambiguous LAN-forwarded UDP through fixed queue `320` (`inet honk_nfqueue` / `udp_decision`; firewall managers must not mutate those reserved objects). Changing it requires restart. Under `--mock-ebpf`, without `legacy-tc`, or on preflight failure, honk warns and disables NFQUEUE for that process without editing the config file.
- **XDP / TUN backends:** Omitting `global.nfqueue_enable` disables it with one `datapath-nfqueue-auto-disabled` Info; explicit `false` silences the notice. Explicit `true` in either `global.nfqueue_enable` or deprecated `experimental.udp_nfqueue.enabled` is rejected, even if the other is `false`.

See the [global reference](./reference/global.md), [experimental reference](./reference/experimental.md), and [UDP NFQUEUE design](./design/nfqueue.md).

## Warm-up and dial budget

These mechanisms are independent and bounded by configured groups or explicit budgets rather than raw subscription size. On-demand Clash delay tests are separate: cold session/QUIC nodes use a throwaway warm transport for measurement and close it afterward.

| Mechanism | Key | Default | Behavior |
| --- | --- | --- | --- |
| Bare TCP preconnect | `preconnect_node_count` | `'auto'` | One startup pass. `'auto'` selects at most 8 eligible nodes, group picks first, and runs at most 4 attempts concurrently; `0` disables it. Explicit `N` selects up to N nodes and runs at most min(N, 8) concurrently. honk skips session-owning AnyTLS/VLESS modes, QUIC, `direct`, and `block`. |
| Selector pin | — | Always on | Keeps every Selector's configured leaf warm, including an unhealthy explicit choice. It retains a reusable session/client or one bare server TCP as the protocol permits; choice changes and reload transfer ownership without cutting active flows. |
| UDP warm set | `udp_warm_node_count` | `0` | Takes the top `min(N,3)` UDP leaves per group and IP family, runs at most 4 attempts concurrently, and caps retained nodes at `4×N`. UDP and Selector ownership are independent. |
| Concurrent dial cap | `max_concurrent_dials` | `64` | Bounds physical proxy connects and handshakes per generation. Ready-pool hits, logical streams on warm transports, `direct`, and `block` are exempt; overlapping reload generations also share the startup descriptor gate. |

Periodic HTTP health checks use the same throwaway warm-path timing as Clash delay tests. Cold reusable transports warm outside the timer and close afterward. The reported latency is the second request on the warmed connection: one round trip, with dial and TLS excluded. Only a successful post-warm target exchange reports health and supplies selection RTT; setup and exchange failures update liveness/cooldown without a latency sample or ranking strike. Scans never retain one idle tunnel per node.

See the [group selection design](./design/groups.md).

## Running

```bash
# Real eBPF with the embedded object.
sudo ./target/release/honk-core --config /etc/honk/config.dae

# Real eBPF with an external object.
sudo ./target/release/honk-core \
  --config /etc/honk/config.dae \
  --bpf-object /etc/honk/honk-ebpf.o

# Unprivileged development with the mock backend.
cargo run --release -p honk-core -- \
  --config config.min.dae --mock-ebpf --debug
```

See the [CLI reference](./reference/cli.md).

## Validation tips

1. Start from the repository's `config.min.dae` or `config.dae` and replace its interfaces, endpoints, and credentials.
2. Check that every routing rule, fallback, DNS fallback, group `final` and `->` proxy target names an existing group, node, `direct` or `block`.
3. For first-connection domain rules, use `dial_mode: domain`/`domain++` or make client DNS pass through honk, so the domain routing map is populated.
4. After changing groups or policies, SIGHUP rebuilds `GroupManager`; a still-valid Selector choice migrates to the replacement generation.
5. Changing `global.nfqueue_enable` requires a restart. To enable staging, verify the real eBPF backend and startup prerequisites, and confirm that the firewall manager leaves `inet honk_nfqueue` / `udp_decision` untouched.
6. When adding or changing configuration fixtures, run `cargo test -p honk-config` to keep parser examples valid.

## Related docs

- [Quick Migration Guide](../migration/en/quick-migration.md)
- [Design overview](./design/overview.md)
- [Global configuration reference](./reference/global.md)
- [DNS rollout operations](./operations/dns-rollout.md)
