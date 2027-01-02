# Global and datapath configuration reference

This page covers both `global { ... }` (process-wide settings, TC interfaces, marks, health checks, logging, and paths) and `datapath { tc {} | xdp { ... } | tun { ... } }` (capture backend selection).

## Quick start: pick your datapath

| Scenario | Datapath selection | Interfaces | NFQUEUE & key prerequisites |
| --- | --- | --- | --- |
| **TC — local host** | Omit `datapath` (or `datapath {}` / `datapath { tc {} }`) | `global.wan_interface: auto` (omit `lan_interface`; never use `lo`) | `nfqueue_enable` defaults to `true` (set `false` for `--mock-ebpf`). Linux 6.12+ with `ebpf` (`legacy-tc`). |
| **TC — LAN router / gateway** | Omit `datapath` (or `datapath {}` / `datapath { tc {} }`) | `global.lan_interface: br0` (comma-separated for multiple) + optional `global.wan_interface: auto` | `nfqueue_enable: true` (default; holds ambiguous LAN UDP first packet). Linux 6.12+ with `ebpf` (`legacy-tc`). |
| **XDP — gateway & host** | `datapath { xdp { ... } }` | `xdp.lan` (physical Ethernet/802.3ad bond + optional `?` raw-IP LANs such as `wg0?`), `xdp.wan` (physical only, no default route), `xdp.host` (router/host own egress). Leave `global.lan_interface` and `wan_interface` unset. | Set `global.nfqueue_enable: false` (omitting emits Info `datapath-nfqueue-auto-disabled`; `true` is rejected). `xsk` defaults to forced `zerocopy`; use `xsk: auto` or `copy` on NICs without zero-copy. `xdp.host` requires `packet-ebpf` (`ebpf`). |
| **TUN — endpoint** | `datapath { tun { ... } }` | Nonpersistent TUN owned by honk (`name`, `address4`/`address6`, `table`, `rule_priority`, `capture { ... }`). Leave `global.lan_interface` and `wan_interface` unset. | Set `global.nfqueue_enable: false` (omitting emits Info; `true` is rejected). IPv4 TUN requires `net.ipv4.conf.all.rp_filter` set to `0` or `2` (strict `1` rejects startup). `host_facts: true` requires `queues: 1` and `packet-ebpf`. |

Key backend and syntax constraints:

- **TC-only interface keys:** `global.lan_interface` and `global.wan_interface` are TC-only; setting either with `datapath.xdp` or `datapath.tun` rejects startup.
- **NFQUEUE mutual exclusion:** `global.nfqueue_enable: true` (or legacy `experimental.udp_nfqueue.enabled: true`) is rejected on XDP and TUN; set `nfqueue_enable: false` explicitly for zero diagnostics.
- **`xdp.host` vs `xdp.wan`:** On XDP, startup rejects any physical `xdp.lan` or `xdp.wan` interface that carries a default route. Put a router or host's own default-route egress in `xdp.host`, not `xdp.wan`.
- **XDP `xsk` default:** Omitting `xdp.xsk` forces `zerocopy` and never falls back to `copy`; set `xsk: auto` (or `xsk: copy`) for virtual NICs or drivers without AF_XDP zero-copy.
- **TUN IPv4 `rp_filter`:** Set `sysctl net.ipv4.conf.all.rp_filter` to `0` or `2` before starting IPv4 TUN.

Migrating from upstream `dae` or an older `honk` release? Start with the [Quick Migration Guide](../../migration/en/quick-migration.md), or see the focused notes for [flat `datapath` to v2](../../migration/en/datapath-v2.md), [XDP Host migration](../../migration/en/gateway-host.md), and [removed XDP core mode](../../migration/en/xdp-core.md).

## Example

```dae
global {
    tproxy_port: 12345
    log_level: info
    log_file: 'honk.log'
    data_dir: '/var/lib/honk'
    store_subscribe: true
    nfqueue_enable: true

    lan_interface: br0
    wan_interface: auto

    tcp_check_url: 'https://www.gstatic.com/generate_204'
    tcp_check_http_method: HEAD
    # List targets explicitly to authorize routed UDP recovery.
    # udp_check_dns: 'dns.google:53', '8.8.8.8', '2001:4860:4860::8888'
    check_interval: 30s
    check_tolerance: 50ms

    dial_mode: domain++
    bootstrap_resolver: '223.5.5.5:53'

    preconnect_node_count: 'auto'
    udp_warm_node_count: 0
    max_concurrent_dials: 64
}
```

### Datapath starter recipes

Zero-warning starter blocks for each capture backend (see [Capture backend selection](#capture-backend-selection) for full rules):

**TC router (LAN clients + gateway host):** omitting `datapath` selects TC (equivalent to `datapath { tc {} }`). Remove `lan_interface` for local-host-only TC, and set `nfqueue_enable: false` for `--mock-ebpf` development.

```dae
global {
    wan_interface: auto            # host-originated egress
    lan_interface: br-lan          # forwarded LAN traffic (multiple: eth1, eth2)
    log_level: info
    dial_mode: domain++
    bootstrap_resolver: '223.5.5.5:53'
    nfqueue_enable: true           # default on TC; holds ambiguous LAN UDP first packet
}
```

**XDP gateway + host (physical LAN + optional WireGuard LAN + host egress):** for Host-only XDP without physical LAN capture, omit `lan` and `xsk` (`datapath { xdp { host: eth0 } }`, default `workers: 1`, `packet-ebpf`/`ebpf` build).

```dae
global {
    nfqueue_enable: false          # avoids datapath-nfqueue-auto-disabled Info; true is rejected on XDP
    log_level: info
    dial_mode: domain
    bootstrap_resolver: '223.5.5.5:53'
    # Leave lan_interface and wan_interface unset (TC-only).
}

datapath {
    xdp {
        lan: eth1, wg0?            # physical LAN root + optional raw-IP (WireGuard) auxiliary LAN
        host: eth0                 # router's own egress (requires packet-ebpf; do not put default-route WAN in wan)
        xsk: auto                  # zerocopy (default) | auto | copy
        # workers: 2               # 1..=4 (default 1); needs >=W queues on one physical NIC and >=W CPUs
        # dns_projection: true     # default true whenever lan or host is configured
    }
}
```

**TUN endpoint (isolated L3 capture):**

```dae
# Prerequisite for IPv4 TUN: sysctl net.ipv4.conf.all.rp_filter must be 0 or 2 (not 1).
global {
    nfqueue_enable: false          # avoids datapath-nfqueue-auto-disabled Info; true is rejected on TUN
    log_level: info
    dial_mode: domain
    bootstrap_resolver: '223.5.5.5:53'
    # Leave lan_interface and wan_interface unset (TC-only).
}

datapath {
    tun {
        name: honk0
        address4: 198.18.0.1/32
        address6: fd00:686f:6e6b:100::1/128  # omit for IPv4-only (also drop ::/0 below)
        table: 202
        rule_priority: 10000                 # reserves 10000..=10004 (must be unused and < 32766)
        # mtu: 1500                          # default 1500 (1280..=65535)
        # queues: 1                          # default 1 (1..=8); >1 requires host_facts: false
        # host_facts: true                   # default false; enables pname() rules (needs queues: 1 and packet-ebpf)
        capture {
            0.0.0.0/0
            ::/0
        }
    }
}
```

## Fields

Every field in `global` is optional and uses the default in the tables below when omitted. `syslog_addr` becomes required when DNS audit is enabled.

A restart is required to change `tproxy_port`, `tproxy_port_protect`, `pprof_port`, `so_mark_from_dae`, `log_level`, `log_file` (when its resolved destination changes), `syslog_addr`, `syslog_dns_enabled`, `syslog_cee_enabled`, `syslog_hostname`, `syslog_app_name`, `lan_interface`, `wan_interface`, `auto_config_kernel_parameter`, `nfqueue_enable` (except after an actual startup downgrade), `data_dir`, `store_subscribe`, or one of the health-check inputs in [Reloading health checks and TLS mode](#reloading-health-checks-and-tls-mode). A reload that changes a health-check input is rejected and keeps the active configuration.

### Active runtime settings

#### Interception and marks

| Key | Internal field | Default | Meaning |
| --- | -------------- | ------- | ------- |
| `tproxy_port` | `tproxy_port` | `12345` | TCP and UDP transparent-listener port (TC); see [`tproxy_port`](#tproxy_port). |
| `so_mark_from_dae` | `so_mark_from_dae` | `0` (effective `0x100`) | Process-wide `SO_MARK` for honk-originated sockets and exact datapath bypass. **Hex-first in `.dae`** (bare `10` means `0x10` = 16; always write `0x100`); see [Socket marks](#socket-marks). |
| `lan_interface` | `lan_interface` | `[]` | **TC-only** comma-separated LAN interfaces whose hooks intercept forwarded traffic (`eth0, eth1` or `'eth0', 'eth1'`, never `'eth0,eth1'`); rejected if non-empty on XDP/TUN. See [Interface semantics](#interface-semantics). |
| `wan_interface` | `wan_interface` | `[]` | **TC-only** comma-separated WAN interfaces whose hooks intercept host-originated TCP and UDP (`auto` = lowest-metric IPv4 default route); rejected if non-empty on XDP/TUN. See [Interface semantics](#interface-semantics). |
| `nfqueue_enable` | `nfqueue_enable` | TC: `true`; XDP/TUN: `false` | NFQUEUE hold for ambiguous LAN-forwarded UDP (TC only; rejected if `true` on XDP/TUN); see [`nfqueue_enable`](#nfqueue_enable). |

#### Routing, dial, and TLS

| Key | Internal field | Default | Meaning |
| --- | -------------- | ------- | ------- |
| `dial_mode` | `dial_mode` | `"domain"` | Destination-domain discovery and routing mode (`ip`, `domain`, `domain+`, `domain++`); see [`dial_mode`](#dial_mode). |
| `bootstrap_resolver` | `bootstrap_resolver` | `""` | Marked UDP/TCP resolver for node hostnames and control-plane dials (also `direct` health-check target); see [`bootstrap_resolver`](#bootstrap_resolver). |
| `tls_implementation` | `tls_implementation` | `"tls"` | `utls`, in any letter case, enables honk's Chrome-oriented ClientHello emulation, not exact browser identity. Every other value, including empty text and misspellings, selects the regular BoringSSL client profile without an error or warning. |

#### Health checks, warm-up, and dial budget

| Key | Internal field | Default | Meaning |
| --- | -------------- | ------- | ------- |
| `tcp_check_url` | `tcp_check_url` | `["https://www.gstatic.com/generate_204"]` | TCP/HTTP health-check URLs (first URL is also the Score QUIC probe target); see [`tcp_check_url`](#tcp_check_url). |
| `tcp_check_http_method` | `tcp_check_http_method` | `"HEAD"` | HTTP method sent by the URL health check, such as `HEAD` or `GET`. An empty value is `HEAD`; an invalid method makes every HTTP probe fail as an invalid request. |
| `udp_check_dns` | `udp_check_dns` | `["dns.google:53", "8.8.8.8", "2001:4860:4860::8888"]` | UDP health-check DNS targets (explicit non-empty list also authorizes routed UDP recovery); see [`udp_check_dns`](#udp_check_dns). |
| `check_interval` | `check_interval_secs` | `30s` | Global health-check interval in whole seconds; see [`check_interval`](#check_interval). |
| `check_tolerance` | `check_tolerance_ms` | `50ms` | Latency improvement URLTest requires before it switches members; see [`check_tolerance`](#check_tolerance). |
| `preconnect_node_count` | `preconnect_node_count` | `"auto"` | Startup bare-TCP warm-up node count; see [`preconnect_node_count`](#preconnect_node_count). |
| `udp_warm_node_count` | `udp_warm_node_count` | `0` | Per-group UDP warm-candidate count; see [`udp_warm_node_count`](#udp_warm_node_count). |
| `max_concurrent_dials` | `max_concurrent_dials` | `64` | Per-generation cap on physical outbound connects and protocol handshakes; see [`max_concurrent_dials`](#max_concurrent_dials). |

#### Logging, paths, shutdown, and DNS syslog

| Key | Internal field | Default | Meaning |
| --- | -------------- | ------- | ------- |
| `log_level` | `log_level` | `"info"` | Startup log filter in `RUST_LOG` syntax; see [`log_level`](#log_level). |
| `log_file` | `log_file` | `""` | Append-only log path; see [`log_file`](#log_file). |
| `data_dir` | `data_dir` | `"/var/lib/honk"` | Root for generated state and relative runtime assets; see [Data directory and asset paths](#data-directory-and-asset-paths). |
| `store_subscribe` | `store_subscribe` | `true` | Persist each last valid subscription body in `data_dir/state/honk.db` for startup recovery; reload carries active nodes without reading stored bodies. |
| `shutdown_wait_connections` | `shutdown_wait_connections` | `false` | Opt-in TC business-connection grace on shutdown (no effect on XDP/TUN); see [Shutdown](#shutdown). |
| `syslog_addr` | `syslog_addr` | `""` | TCP syslog destination; required when `syslog_dns_enabled: true`. See [`syslog_addr`](#syslog_addr). |
| `syslog_dns_enabled` | `syslog_dns_enabled` | `false` | Client DNS audit over RFC 5424 syslog (requires `dns-syslog` feature); see [`syslog_dns_enabled`](#syslog_dns_enabled). |
| `syslog_cee_enabled` | `syslog_cee_enabled` | `false` | `@cee: ` prefix for CEE receivers; see [`syslog_cee_enabled`](#syslog_cee_enabled). |
| `syslog_hostname` | `syslog_hostname` | `""` | RFC 5424 sender hostname; see [`syslog_hostname`](#syslog_hostname). |
| `syslog_app_name` | `syslog_app_name` | `"honk"` | Application name in the RFC 5424 header only: 1–48 printable ASCII bytes without spaces. |

### Compatibility no-ops (accepted from `dae`, no runtime effect)

The dae parser accepts these keys only for `dae` compatibility. honk stores them in `GlobalConfig`, but the current runtime does not consume them; omit them in new configurations.

| Key | Internal field | Default | Meaning |
| --- | -------------- | ------- | ------- |
| `tproxy_port_protect` | `tproxy_port_protect` | `true` | Compatibility switch intended to prevent re-interception of the transparent port; the current runtime does not read it. |
| `pprof_port` | `pprof_port` | `0` | Compatibility pprof HTTP port; see [`pprof_port`](#pprof_port). |
| `disable_waiting_network` | `disable_waiting_network` | `false` | Compatibility key; the current startup path does not read it. Unresolved `auto` interfaces already remain pending without blocking startup. |
| `auto_config_kernel_parameter` | `auto_config_kernel_parameter` | `false` | Compatibility switch for automatic sysctl setup; see [`auto_config_kernel_parameter`](#auto_config_kernel_parameter). |
| `allow_insecure` | `allow_insecure` | `false` | Compatibility global TLS-verification fallback; see [`allow_insecure`](#allow_insecure). |
| `sniffing_timeout` | `sniffing_timeout_ms` | `30ms` | Compatibility sniffing timeout; see [`sniffing_timeout`](#sniffing_timeout). |
| `utls_imitate` | `utls_imitate` | `"chrome_auto"` | Compatibility fingerprint request; see [`utls_imitate`](#utls_imitate). |
| `tls_fragment` | `tls_fragment` | `false` | Compatibility TLS ClientHello-fragmentation switch; the current TLS connector does not read it. |
| `tls_fragment_length` | `tls_fragment_length` | `""` | Compatibility fragmentation-length range; the current TLS connector does not read it. |
| `tls_fragment_interval` | `tls_fragment_interval` | `""` | Compatibility fragmentation-interval range; the current TLS connector does not read it. |
| `mptcp` | `mptcp` | `false` | Compatibility MPTCP switch; the current dial path does not read it. |
| `fallback_resolver` | `fallback_resolver` | `"8.8.8.8:53"` | Compatibility fallback-resolver value; the current runtime does not read it (use [`bootstrap_resolver`](#bootstrap_resolver) instead). |
| `bandwidth_max_tx` | `bandwidth_max_tx` | `""` | Compatibility transmit-bandwidth hint, such as `'200 mbps'`; the current runtime does not read it. |
| `bandwidth_max_rx` | `bandwidth_max_rx` | `""` | Compatibility receive-bandwidth hint; the current runtime does not read it. |

### Internal-only fields (not settable in `.dae`)

These five `GlobalConfig` fields cannot be set in dae syntax (putting them in `global {}` produces `unknown-key` and is ignored).

| Internal field | Default | Meaning |
| -------------- | ------- | ------- |
| `tproxy_mark` | `0x08000000` | Fixed fwmark shared by userspace policy routing and the compiled eBPF datapath. |
| `udphop_interval_secs` | `30s` | Legacy global UDP-hop interval. The current dialers do not read it; protocol-specific hopping uses node fields. |
| `connect_timeout_ms` | `3000ms` | Stage timeout used by proxy connects, protocol preparation, preconnect, health probes, and control-plane dials. Transparent TCP candidate races and UDP transport preparation also share an absolute budget of `max(10s, 4 × connect_timeout)`; this adds no configuration key. |
| `dns_resolve_timeout_ms` | `2000ms` | Timeout for control-plane DNS resolution, including targets that must be converted to an IP before dialing. |
| `relay_idle_timeout_secs` | `300s` | Legacy relay-idle timeout field. The current relay path does not read it. |

## Field details

### tproxy_port

Programs the TCP and UDP transparent-listener port into the userspace listeners and the eBPF datapath.

Takes a decimal port. For other text, including hexadecimal, honk warns with `legacy-config-warning` and falls back to `12345`.

### pprof_port

Compatibility pprof HTTP port; `0` means disabled. honk currently starts no pprof server and does not read this field.

A value that is not a decimal port warns and falls back to `0`.

### log_level

Sets the startup log filter in `RUST_LOG` syntax, such as `info` or `'info,honk_core=debug'`. Blank text means `info`.

A valid `RUST_LOG` takes precedence, followed by `--debug`, then this value.

`info` covers runtime state: startup, reloads, health and subscriptions. The per-connection routing lines (`TCP connection`, `UDP connection`, eBPF offload) are `debug`, so a router's syslog is not flooded by traffic.

UDP connection and offload decisions include `dscp` when known and `domain_verification`. `UDP blocked` identifies a policy block, including packet DNS on port 53; it is not a dial failure. `reason=auxiliary_retired` means the reply binding retired before the first send was confirmed. On Linux TC, ordinary UDP reply sockets request a 512 KiB send buffer; the shared port-53 socket for each family requests 2 MiB. The kernel may cap either request.

A SIGHUP change requires a restart. A native API `log.level` PATCH replaces the filter until the next activation.

To audit routing decisions, run with `debug` or read `/logs?level=debug` from the API.

### log_file

Append-only log path. Empty or whitespace-only text disables file output; console logging remains enabled.

A relative path resolves below `data_dir`; see [Data directory and asset paths](#data-directory-and-asset-paths).

A SIGHUP change requires a restart only when the resolved effective destination changes. `--log-file` shadows this value.

### syslog_addr

TCP syslog destination: a numeric IP and port, for example `192.0.2.10:514` or `[2001:db8::10]:514`.

Required when DNS audit is enabled. Then anything other than a unicast IP with a nonzero port fails validation with `invalid-config-value`.

### syslog_dns_enabled

Requires the `dns-syslog` Cargo feature. Sends client DNS outcomes as fixed RFC 5424 messages with a JSON body over persistent TCP with RFC 6587 octet counting.

The audit is independent of native API history and log level. Batching is bounded and reconnects back off; there is no application acknowledgment and no disk persistence.

See [DNS audit](../design/dns-syslog.md).

### syslog_cee_enabled

Prefixes the fixed JSON body with `@cee: ` for receivers that support CEE, such as VictoriaLogs. Leave it `false` for ordinary JSON.

The key does not enable auditing and does not compile the `dns-syslog` feature.

### syslog_hostname

Sets the sender hostname in the RFC 5424 header only. Empty text reads the system hostname once at startup and falls back to `-`.

Explicit values must be 1–255 printable ASCII bytes without spaces, even when DNS audit is disabled.

### auto_config_kernel_parameter

Compatibility switch for automatic sysctl setup. On TC, the runtime does not branch on this field; the real TC datapath applies its fixed best-effort sysctl setup.

That setup pins `net.ipv6.conf.all.forwarding=1`. It therefore writes `net.ipv6.conf.<wan>.accept_ra=2` for every WAN root interface, including one that is also a LAN interface. The write happens as soon as the interface appears in the interface topology, at startup or later, without waiting for its hooks or for the link to come up. A SLAAC/RA-learned IPv6 default route therefore survives the forwarding pin.

The setup also writes `net.ipv4.conf.<lan>.rp_filter=0` for the first resolved LAN name that exists and is not refused, as configured and not canonicalized.

Each value is written again about one second later, because udev's `systemd-sysctl` run for a newly added device restores the distribution default right after the first write. After that, honk leaves the value alone until the device is recreated.

Hosts running systemd-networkd should prefer the explicit `IPv6AcceptRA=yes` in the WAN `.network` file.

### nfqueue_enable

Holds ambiguous LAN-forwarded UDP originals in NFQUEUE until userspace reaches a terminal decision. The setting requires the real eBPF backend.

On XDP/TUN, including an embedded bare TUN without a `datapath` section, omitting `global.nfqueue_enable` disables it with one `datapath-nfqueue-auto-disabled` Info. Explicit `global.nfqueue_enable: false` emits no such notice. An explicit `true` in either the global or the deprecated experimental setting is rejected, even if the other is `false`.

On TC, the startup downgrade logs `NFQUEUE is unavailable at startup; continuing with NFQUEUE staging disabled` with a `reason` field: `the mock eBPF backend was selected`, `honk-core was built without the ebpf feature`, or the fixed-queue preflight error. honk leaves the configuration file unchanged and keeps the setting off for the process.

After the singleton instance handoff, honk logs a warning and disables the setting for the process, without rewriting the configuration, when the fixed queue is unavailable or a pre-admission queue, rules or health check fails. Installing the queue reclaims the reserved nftables table.

Persistent token-generation recovery failures and [post-admission failures](../design/nfqueue.md#activation-and-scope) remain fatal.

`experimental.udp_nfqueue.enabled` is deprecated; use `nfqueue_enable` instead. The old spelling is accepted with a migration warning, and on TC `nfqueue_enable` wins when both are present.

A write or reload may still request `nfqueue_enable: true` while the effective value stays disabled, but only after an actual downgrade. A request that omits the key counts too, because its default is `true`. An early startup downgrade is a mock backend, a build without `legacy-tc` support (`ebpf` enables it), or a failed fixed-queue preflight. A late downgrade is a queue, rules or health downgrade before datapath admission. The requested source stays unchanged, but effective `false` persists for the process lifetime. Nothing retries activation automatically, so trying again requires a restart. Without a downgrade, toggles remain restart-only. [Common reload normalization](../design/control-plane.md#reload-and-runtime-generations) runs before fingerprint/no-op checks; native pre-write checks apply the same rule.

In `0.1.0-beta.4` and earlier, an actual startup downgrade did not relax the restart-required check for this field. A write or reload that requested `true`, including one that omitted the key, was refused as needing a restart, also after a restart. Setting `nfqueue_enable: false` in the source was the only way to write.

`nfqueue_enable` also controls [fragmented LAN UDP/53 delivery](../design/nfqueue.md#fragmented-lan-dns): controller/raw-group fragments require ready NFQUEUE and otherwise drop, without bypassing DNS policy. Native `direct(must)` and unfragmented DNS are unchanged.

### tcp_check_url

Sets the comma-separated TCP/HTTP health-check URLs. The health loop uses the first value; a missing or empty first value falls back to a plain TCP check.

Only `http://`, `https://` and schemeless URLs work. Another scheme or port `0` still loads, but every HTTP probe then fails as an invalid request.

URI parsing separates userinfo, bracketed IPv6, port, path, query and fragment. Userinfo adds no authorization header. Path and query are sent without the fragment, including `/?query` for a slashless query.

Explicit HTTP/HTTPS targets default to ports 80/443. Schemeless health targets use HTTP/80, while URLTest defaults schemeless targets to HTTPS/443 and sends HEAD to the decoded path and query.

The first URL is also the Score QUIC probe target; see [Reloading health checks and TLS mode](#reloading-health-checks-and-tls-mode).

```dae
global {
    tcp_check_url: 'https://www.gstatic.com/generate_204'
}
```

### udp_check_dns

Sets the comma-separated DNS targets for UDP health checks. Bare IPv4/IPv6, `[IPv6]` and hostnames default to port `53`; explicit ports must be numeric and in `1..65535`.

Malformed brackets or ports fail validation with a located diagnostic.

For ordinary node checks, the first IP literal wins over domain entries. Otherwise the first domain is resolved. Resolution and Score use the same decoded host and port, and a domain keeps its identity after resolution. Omitting the setting uses the defaults shown above.

For [routed UDP recovery](./groups.md#exit-liveness), list the DNS servers you authorize honk to query over the affected chain or group exit. An omitted or empty list authorizes no recovery query. Recovery prefers the first configured IP literal in the affected health address family. Otherwise it looks for a same-family address for a configured hostname using the configured DNS service, without bootstrap DNS fallback. The destination port must be allowed by the hop that frames UDP.

```dae
global {
    udp_check_dns: 'dns.google:53', '8.8.8.8', '2001:4860:4860::8888'
}
```

### check_interval

Sets the global health-check interval in whole seconds. Takes an integer, bare or with `s`, `m` or `h`; `ms` values round up to a whole second (`500ms` becomes `1s`), and `1.5s` is invalid.

The value must be positive. A value that fails to parse becomes zero and is rejected at validation.

The UDP warm coordinator also uses this interval, with an effective minimum of 10 seconds.

```dae
global {
    check_interval: 30s
}
```

### check_tolerance

Sets the latency improvement URLTest requires before it changes its selected member, in whole milliseconds. Accepts bare milliseconds, an integer with `ms`, or `s`, including zero.

Fractions of a millisecond are truncated, so `0.0005s` becomes `0ms`; `0.5ms` is invalid. Any other value keeps the default `50ms` and logs a warning.

```dae
global {
    check_tolerance: 50ms
}
```

### dial_mode

Selects the destination-domain discovery and routing mode: `ip`, `domain`, `domain+` or `domain++`. Spellings are case-insensitive.

Unknown names reject validation with `invalid-config-value`. Each mode is described in [Dial modes](#dial-modes).

```dae
global {
    dial_mode: domain++
}
```

### allow_insecure

Compatibility global TLS-verification fallback. The current TLS connectors do not read it.

Certificate skipping is configured per node in its share link.

### sniffing_timeout

Compatibility sniffing timeout; the current control plane does not use it. Duration syntax and invalid-value handling match [`check_tolerance`](#check_tolerance); an invalid value keeps the default `30ms` and logs a warning.

### utls_imitate

Compatibility fingerprint request. The `utls` mode uses one Chrome-oriented profile, so this value does not switch profiles.

A value that is not empty and does not start with lowercase `chrome` logs a warning at startup.

### bootstrap_resolver

Sets the marked UDP/TCP resolver for node hostnames and control-plane dials. Takes a numeric IP and port: `223.5.5.5:53`, `udp://223.5.5.5:53`, `tcp://223.5.5.5:53` or `[2001:4860:4860::8888]:53`.

Only `tcp://` selects TCP; any other scheme, such as `tls://`, means plain UDP. A hostname or a missing port disables the resolver without an error.

Empty or failed bootstrap resolution uses `/etc/hosts`, then marked DNS to the first numeric `/etc/resolv.conf` nameserver; there is no libc NSS and no search suffix.

The same address, without its scheme, is the target of the periodic `direct` health check, which falls back to `223.5.5.5:53`.

For subscription node hostnames, a modern DNS [`node_host` block](./dns.md#node-server-hosts) (`dns { node_host { ... } }`)—or a legacy `subtag()` rule in `dns.routing.request`—can claim resolution instead.

```dae
global {
    bootstrap_resolver: '223.5.5.5:53'
}
```

### preconnect_node_count

Runs one startup-only bare-TCP pass over eligible nodes. `"auto"` selects at most eight and runs at most four attempts concurrently; an explicit `N` selects up to `N` and runs at most `min(N, 8)` concurrently. Current group picks come first, then node configuration order. `0` disables the pass.

See [Warm-up and dial budget](#warm-up-and-dial-budget) for the accepted values.

### udp_warm_node_count

Enables the independent UDP warm coordinator and sets the per-group UDP warm-candidate count. `0` disables it.

A positive `N` ranks the top `min(N, 3)` reusable UDP leaves per group and IP family, deduplicates them, and retains at most `4 × N` globally. Up to four attempts run concurrently.

The first pass starts immediately. Later passes wait `max(check_interval, 10s)` after each completed batch, or start sooner when a group selection changes.

### max_concurrent_dials

Requests a generation-local cap on physical outbound connects and protocol handshakes. Runtime resource budgeting can clamp it.

The effective value is at least one and never exceeds `1024`; larger configured values are accepted and clamped. Overlapping reload generations share an additional file-descriptor-derived ceiling.

Ready-pool hits and logical streams opened on an already warm transport do not consume permits. `block` never dials; a new physical `direct` TCP connect does consume one. Datapath-offloaded direct flows and direct UI downloads through the marked HTTP client do not use this gate.

## List values

`[]` in the Default column means an empty list. dae has no list literal, and `lan_interface: []` creates an interface literally named `[]`; clear an interface list with `lan_interface: ''` or `wan_interface: ''`. `tcp_check_url: ''` keeps one empty item, which disables HTTP probing.

Quote list items one by one or leave them bare:

- For `lan_interface` and `wan_interface`, write `eth0, eth1` or `'eth0', 'eth1'`. Wrapping the entire comma-separated list in one pair of quotes (`'eth0,eth1'`) creates **one** interface literally named `eth0,eth1`, not two.
- For `tcp_check_url` and `udp_check_dns`, quoting the whole list—as in `'dns.google:53,8.8.8.8'`—still splits for legacy compatibility but warns with `legacy-quoted-list`.

## Removed keys

`syslog_dns_template` and `syslog_dns_json` were removed because DNS syslog uses a fixed JSON schema. Either key rejects the configuration with `removed-config-setting`, whatever its value; delete it.

## HTTP health-check requests

HTTP health checks and URLTest send a credential-free authority in `Host`: IPv6 stays bracketed, and non-default ports are retained. Connection and TLS server-name handling use the unbracketed host.

The configured request path and query retain their original dot segments and percent-encoding. URLs with surplus authority slashes, backslashes, or embedded ASCII whitespace/control characters are rejected before building a request. A rejected URL is not echoed in the health-check warning.

HTTP probes count any final status `200–499` as success, so a redirect or `404` passes. Response headers over 16 KiB, or incomplete headers, fail the probe.

## Shutdown

On the TC backend, setting `shutdown_wait_connections: true` gives accepted connections up to five seconds to finish on ordinary, healthy shutdown with an active runtime epoch; remaining connections are then closed and joined. Other cases skip this grace. It does not distinguish short and long connections.

Shutdown uses the latest accepted configuration; rejected reloads preserve the previous value. The flag does not change reload retirement, DNS/state persistence, NFQUEUE/eBPF cleanup or the native API's independent [five-second HTTP grace](./api.md#native-api).


The XDP backend closes capture admission and detaches its physical links before joining packet endpoint output/CQ teardown. This flag does not provide natural-completion grace for XDP packet TCP connections.

TUN closes admission and removes its active capture routes before joined Endpoint
cleanup, retaining blackhole guards throughout the drain. Normal confirmed stop
then removes owned policy resources; failure keeps guards and the setup receipt.
This flag supplies no natural-completion grace for TUN packet connections.

This is neither a graceful restart nor a total exit deadline: [owned cleanup and blocking work](../design/control-plane.md#runtime-teardown) still have to finish.

## Socket marks

`so_mark_from_dae: 0` (or omission) retains the historical effective mark `0x100`. A nonzero value replaces `0x100` instead of OR-ing with it. honk applies the mark exactly before connect/send, including proxy carriers, bootstrap/DNS traffic, health checks, subscriptions and UI downloads. The datapath bypass compares this exact configured value: merely containing bit `0x100` is not an exemption. TC clears the inherited mark on accepted transparent TCP sockets. TUN and XDP Host set and verify the bypass mark on DNS, Clash and native API listeners before binding; accepted service sockets keep it. Required physical egress sockets propagate mark failures, including permission errors.

The dae global scalar keeps honk's **hexadecimal-first** lexical parsing: bare `10` and `0x10` both mean **16** (decimal), not 10. Malformed or overflowing text produces a diagnostic and falls back to raw `0`, hence effective `0x100`. Always write an explicit `0x` prefix (such as `0x100`). This differs from [direct rule marks](./routing.md#policy-routing-marks), where unprefixed values like `direct(mark: 10)` are decimal (`10`) and malformed values reject the configuration.

Validation rejects the reserved bits `0xc0000000` for both global and rule marks. For the global mark it also rejects the TPROXY bit `0x08000000`, which daens routes to its local listeners; the global mark therefore reserves `0xc8000000`.

honk captures the setting before startup network I/O, and the value is process-scoped; use a restart, not SIGHUP, to change it. A nonzero direct-rule mark replaces the global mark for that direct flow's policy-routing payload, while proxy carriers and bootstrap traffic keep the global value. Direct traffic also carries internal classification metadata; use the masked IPv4/IPv6 `ip rule` examples in the [routing reference](./routing.md#policy-routing-marks). honk does not install WAN policy tables, routes, source-address rules or NAT configuration.

## Reloading health checks and TLS mode

honk captures these inputs at startup. It rejects a reload that changes their effective values, preserving the active configuration and installed probes:

- `check_interval`.
- The first `tcp_check_url`, including its fallback, path, and query text. A missing or empty first value disables HTTP probing; later values do not affect this comparison.
- `tcp_check_http_method` while HTTP probing is enabled. Empty and `HEAD` are equivalent.
- The effective `udp_check_dns` target for ordinary node probes. Selection trims whitespace, ignores empty entries and takes the first IP literal, the first domain, or ultimately `8.8.8.8:53`. Admission compares configured addresses or domain names and ports without resolving DNS. Domain names compare case-insensitively and ignore one trailing dot, so `dns.example:53` and `DNS.EXAMPLE.:53` are the same target. A reload that preserves this effective target can change the explicit list used for route recovery.
- Switching `tls_implementation` between native TLS and uTLS. The `utls` comparison is case-insensitive.

DAE `check_tolerance` still updates URLTest group tolerances on reload. Group-specific check URLs and direct checks retain their existing live-update paths. Reloading `utls_imitate` stores the compatibility value but does not change the fingerprint.

Score groups also probe the first `tcp_check_url` with a QUIC handshake. Adding the first Score group by reload enables these probes without restarting. The URL must start with lowercase `https://`; otherwise Score uses its other probes and reports the `quic_probe` degradation.

honk starts UDP DNS target initialization at startup, within the health-check timeout. A local refusal or an initialization timeout leaves the configured target pending for a later health cycle. There is no default substitution and no node-health penalty, and independent QUIC checks can continue. The first successfully resolved address stays pinned. Deferred resolution and the DNS exchange share one probe deadline. Ordinary resolution failures keep the existing default fallback.

## Traffic entry and interception

TC is the default interception backend. Opt in to [Linux XDP](#capture-backend-selection) (gateway and/or [Host Endpoint](#xdp-host-endpoint)) or [Linux TUN Endpoint](#linux-tun-endpoint) through `datapath { ... }`.

- **TC (default):** `lan_interface` hooks intercept traffic that LAN clients forward through the host, and `wan_interface` hooks intercept TCP and UDP that the host itself originates. Flows needing userspace handling travel through `dae0` into the `daens` namespace, where `sk_lookup` delivers them to the transparent TCP or UDP listener on `tproxy_port`; NFQUEUE staging (`nfqueue_enable`) holds ambiguous LAN-forwarded UDP.
- **XDP (`datapath.xdp`):** physical `lan`/`wan` ports capture packets via AF_XDP (plus TCX ingress and private `honk-l3-<n>` TUNs for [auxiliary raw-IP LANs](#auxiliary-l3-lan)), while `xdp.host` intercepts locally originated egress via TCX and private `honk-host-<n>` TUNs. Relayed TCP/UDP terminates locally in Endpoint without `dae0`, `daens`, or NFQUEUE.
- **TUN (`datapath.tun`):** routes matching `capture { ... }` prefixes enter a daemon-owned Linux TUN via five owned RPDB rules and terminate locally in Endpoint without TC hooks, `dae0`/`daens`, or NFQUEUE.
- **Mock (`--mock-ebpf`):** intercepts nothing (TC only; rejected by XDP and TUN).

honk provides no `mixed-port`, `redir-port`, HTTP or SOCKS proxy listeners. The Clash API's `GET /configs` reports `port`, `socks-port` and `mixed-port` as `0`. Its `tun` object reports the accepted TUN configuration, including `enable`. Readiness is reported separately. Besides transparent listeners, honk listens only on the optional [DNS listener](./dns.md#standalone-listener-bind) and the API listeners configured in [experimental](./experimental.md). See the [TC packet walk](../design/overview.md#packet-walk).

## Interface semantics

An empty `lan_interface` is literal: honk installs no LAN TC hooks and never substitutes `lo`. A WAN-only gateway therefore uses only `wan_interface`; host-originated TCP and UDP that traverse those WAN hooks are still proxied, while no synthetic LAN interception is added.

Use `lan_interface: 'eth0', 'eth1'` for multiple interfaces; the same syntax applies to `wan_interface`. Quoting the entire comma-separated list, as in `lan_interface: 'eth0,eth1'`, creates one interface name, not two.

On an Ethernet parent, frames with a non-zero VLAN ID belong to the VLAN device; list `eth1.20` (or `br0.N` on a VLAN-aware bridge) to manage that subnet. The VLAN-aware bridge topology has not been verified by the real-traffic tests. See [Interface hook sets](../design/datapath.md#interface-hook-sets).

`auto` resolves to the interface that owns the lowest-metric IPv4 default route. The `auto` keyword is trimmed and ASCII case-insensitive in every consumer, so `AUTO`, ` auto ` and a whitespace-only entry all count. The `.dae` list parser drops a truly empty item, so an empty list still means no interfaces. If no such route exists, that entry stays pending (never `lo`) until a default route appears. Explicitly named interfaces in the same list continue to work. honk reads the routing table only when an entry is `auto`. An unreadable table is an error, not "no default route": it fails startup, and a failure later in the run leaves the bindings as they were.

honk binds an interface as soon as it exists; `IFF_UP` is not required. Roles are per interface (see [Interface hook sets](../design/datapath.md#interface-hook-sets)), so a shared LAN/WAN interface does not change the hooks of the other LAN interfaces. A member of a bond, bridge or other master is bound through that master, except `vrf` and `openvswitch` members, which stay themselves. A LAN bridge also binds its ports in the LAN role. Bond hooks stay on the logical master, never its members.

honk binds each configured entry lazily, and a binding failure never fails startup. Three cases bind nothing and leave traffic unintercepted until binding succeeds: an interface that does not exist yet, an `auto` entry without a default route, and a refused link type (below). If a TCX link cannot be created, updated or verified, the entry can stay only partly bound, so the hooks that work may still intercept traffic. The `interface_binding` [degradation](./api.md#native-api) reports either case, and `lifecycle.state` stays `running`, so monitoring must read that degradation. Only the kernel's primary interface name matches; an altname is treated as absent. honk binds a device that appears, releases the hooks of a device that disappears, and binds again a device that is recreated with a new interface index. A `dns.bind` address that belongs to an interface that does not exist yet is not an interface entry: binding it still fails startup (`EADDRNOTAVAIL`).

The link type chooses the program family:

| Link type (`ifi_type`) | Framing |
| --- | --- |
| Ethernet: eth, bond/team (while their first port is Ethernet), bridge, vlan, macvlan/macvtap, ipvlan, veth, netkit, vxlan, geneve, gretap, tap, dummy, macsec | `_l2` |
| `ARPHRD_NONE` (wireguard, tun, `collect_md` GRE, geneve/VXLAN-GPE in no-MAC mode), PPP, RAWIP, IPIP, IP6TNL, SIT | `_l3` |
| GRE / IP6GRE | `_l3` only when `IFF_POINTOPOINT` is set and `IFF_BROADCAST` is not; otherwise refused |
| `lo`, `vcan`, InfiniBand, 802.15.4, nlmon, and every other type | refused |

The table describes the classifier, not a verified-device support matrix. The IPv4 GRE and `collect_md` GRE kernel tests inspect flags and TCX hooks, not tunnel payload forwarding. Real IP6GRE, IPIP, SIT, IP6TNL, PPP, RAWIP, tun and wireguard devices remain unverified on real hardware; GRE and all of these L3/NONE families also lack end-to-end traffic coverage.

An `_l3` program parses an Ethernet header instead of bare IP when two things hold. The kernel reports the network header 14 bytes into the frame, and bytes 12–13 match the packet's protocol. This happens on a device set up as Ethernet and then retyped, for example to RAWIP. A frame whose linear head exceeds 65550 bytes is still parsed as bare IP. Bare IP sent through an AF_PACKET raw socket on an L3 bond is misread as Ethernet when its source-address bytes equal the EtherType; such a sender needs `CAP_NET_RAW`, which already permits setting honk's bypass mark. Kernel tests cover a TAP retyped to RAWIP, not real modem hardware.

IP6GRE with a unicast remote but no explicit local address may lack `IFF_POINTOPOINT` and is refused even when its packets would be bare IP. Changing an existing IP6GRE device with `ip link change` is unsupported: the kernel can change the point-to-point flags without clearing `header_ops`, so the flags can make this classifier select `_l3` while a tunnel header remains. Delete and recreate the tunnel rather than changing it in place; IP6GRE creation and traffic remain unverified.

A refused entry binds nothing. honk logs one error per episode, naming the interface and the reason: unsupported link type, unsupported bond/bridge nesting or self-master, a `vrf` device (configure a member; members of a VRF bind themselves), or `dae0`/`dae0peer`. The degradation reports reason `unsupported_type` and never fails startup, even when the refused entry is the first resolved LAN or WAN entry; other entries still bind. A bridge port of an unsupported type is skipped silently. A bond or team master takes its type from its current first port, so an InfiniBand bond is refused. ipvlan in L3S mode and a VLAN device with `reorder_hdr off` are unsupported combinations.

`IfaceWatcher` subscribes to link, address, and IPv4/IPv6 route events and also runs a 60-second reconciliation. If it cannot subscribe or register for polling, it keeps reconciling every 60 seconds without event notifications and reports the `iface_watch` degradation. It creates, updates, or drops the required LAN/WAN hooks as interfaces and default routes change. A changed topology immediately wakes health-backed outbound probing. honk still observes interface addresses for topology/ECS/health events, but startup, reload and network events never synthesize gateway-address routing rules. Configure [explicit local rules](./routing.md#explicit-local-rules) when needed. Interface-list configuration changes themselves require a restart. The startup sequence and the conditions that fail startup are in [Interface reconciliation](../design/datapath.md#interface-reconciliation).

Real LAN bindings also receive an advisory [self-protection coverage check](./routing.md#explicit-local-rules). An unconfirmed result warns without rejecting startup/reload or inserting routing rules.

## Dial modes

| Mode | Sniffing | Domain verification | Routing and dial behavior |
| ---- | -------- | ------------------- | ------------------------- |
| `ip` | No | Not applicable | Keep the original destination IP; do not sniff or re-run routing. |
| `domain` | Yes | The sniffed name must pass the destination-IP reality check. | A verified name may re-run routing; if no domain rule matches, normal IP/port rules still decide. Proxy outbounds may dial by the verified name. |
| `domain+` | Yes | No | Keep the initial IP-rule decision, but let proxy outbounds use the sniffed domain as their target. |
| `domain++` | Yes | No | Re-evaluate non-reserved decisions from the sniffed SNI/Host, then use the resulting proxy domain target. |

Direct, block, `must`, and other reserved handoffs remain final and keep the original IP target.

## Data directory and asset paths

`data_dir` defaults to `/var/lib/honk`, must be an absolute non-empty path, and is installed once for the process. At startup honk creates it recursively and verifies it with a private random create-new/remove probe. If the candidate is unusable, honk falls back only to a process working directory that passes the same probe. When neither works, startup fails and reports both causes. With `--store db` or enabled native API password login, startup refuses this fallback. The legacy root is `/var/share/honk` (`LEGACY_DATA_DIR`), kept so existing artifacts stay usable. Legacy cache and subscription imports copy eligible state into `state/honk.db`. A custom `data_dir` follows the same fallback order. Absolute child paths remain unchanged.

`geoip.dat` and `geosite.dat` use the first existing regular file in this exact order:

1. `$DAE_LOCATION_ASSET/<name>`
2. `<data_dir>/<name>`
3. `/var/share/honk/<name>` (`LEGACY_DATA_DIR`)
4. `./<name>` in the process working directory
5. `/usr/local/share/honk/<name>`, then `/usr/share/honk/<name>`
6. `/usr/local/share/dae/<name>`, `/usr/share/dae/<name>`, then `/etc/dae/<name>`

Other relative runtime paths preserve legacy installations as follows. Except for logs, each lookup checks the existing configured-data-directory copy first, then an existing `/var/share/honk` copy, then the existing per-caller legacy candidate. If none exists, the path below `data_dir` is returned for creation. Absolute paths remain explicit.

| Path | Resolution and legacy fallback |
| ---- | ------------------------------ |
| Node `ech_config_path` | Prefer an existing `<data_dir>/<path>`, then an existing `/var/share/honk/<path>`, then an existing working-directory-relative path. If none exists, resolve to `<data_dir>/<path>` so the read error names the intended location. |
| `global.log_file` | Relative paths always resolve to `<data_dir>/<path>` through the creation-only path helper, and parent directories are created at startup. Existing `/var/share/honk` logs are not read or migrated. Absolute paths remain explicit. On Linux, new logs are mode `0600`; symlinks and non-regular destinations are rejected, while permissions on an existing regular file are preserved. honk appends and rotates at 10 MiB. It renames the file to `<name>.1`, replacing an older copy, and opens a new file with the same checks, so the log takes at most 20 MiB. When two instances share the file during a restart handoff, only the one whose file is still at the path renames it; the other switches to the new file, so neither overwrites the other's copy. If rotation fails, for example because the new file cannot be opened, honk stops rotating. It keeps writing to the file it has up to 20 MiB, then drops log lines with one warning on stderr until restart. Timestamps on the console and in the file are the machine's local time with its UTC offset (`2026-09-12T02:30:15.123456+10:00`). |
| `experimental.cache_file.path` | No longer a storage location; state is kept in `<data_dir>/state/honk.db`. The first start reads it once, with the old resolution order, to import a legacy `cache.db` ([upgrade notes](./experimental.md#upgrading-from-cachedb)). |
| `experimental.clash_api.external_ui` | Prefer an existing `<data_dir>/<path>`, then an existing `/var/share/honk/<path>`, then an existing working-directory-relative directory. If none exists, use `<data_dir>/<path>` for the dashboard download. |
| Subscription store | Bodies live in `<data_dir>/state/honk.db`. Each start imports the enabled bodies from the first private legacy `.sub` found in `<data_dir>/.sub`, `/var/share/honk/.sub`, `./.sub`, and removes the copied files ([subscription reference](./subscription.md#fetch-persistence-and-recovery)). |

## Warm-up and dial budget

`preconnect_node_count`, `udp_warm_node_count` and `max_concurrent_dials` take nonnegative integers such as `4`; `preconnect_node_count` also takes `auto` in any letter case. Anything else rejects the configuration with `invalid-config-value`. The three keys follow [Group design](../design/groups.md) for their group interaction.

## Capture backend selection

Omit `datapath` to keep the daemon on TC, or select TC explicitly with `datapath {}` or `datapath { tc {} }`. Select Linux XDP with an `xdp` block:

```dae
global {
    dial_mode: ip
}
datapath {
    xdp {
        lan: lan0
        wan: wan0
    }
}
```

At least one interface across `xdp.lan`, `xdp.wan`, or `xdp.host` is required.

| `xdp` field | Default | Values, limits, and admission |
| --- | --- | --- |
| `lan` | `[]` | Comma-separated explicit interface names (1–15 ASCII `[A-Za-z0-9_.-]`; rejects `.`, `..`, `lo`, and case-insensitive `auto`); appends across repeated lines/includes. Holds physical Ethernet/802.3ad-bond roots and [auxiliary raw-IP (`ARPHRD_NONE`) links](#auxiliary-l3-lan). Only `lan` accepts a trailing unquoted `?` immediately after the name (e.g., `wg0?` or `'wg0'?`; rejects `'wg0?'`, `wg0 ?`, and existing Ethernet with `?`). Limits: `lan + wan <= 24`, optional `?` L3 LANs `<= 8` (requires at least one non-optional physical candidate in `lan` or `wan`), physical roots `<= 16`; names must be unique across `lan`/`wan`/`host` (`wg0` and `wg0?` collide). No default route may exit through a captured LAN port. Restart required. |
| `wan` | `[]` | Comma-separated physical-only explicit names (`<= 16`; `lan + wan <= 24`; never accepts `?`; unique across `lan`/`wan`/`host`). Startup rejects any default route exiting through a captured port—put a router/host's own default-route egress in `host` instead. Restart required. |
| `host` | `[]` | Comma-separated local-egress explicit names (`0..=4`; never accepts `?` because `host` already waits for missing links; unique across all three lists and non-overlapping with physical/auxiliary capture trees). May run alone (Host-only requires `packet-ebpf`/`ebpf` and default `workers: 1`). See [XDP Host Endpoint](#xdp-host-endpoint). Restart required. |
| `xsk` | `zerocopy` (forced) | `zerocopy`, `auto`, or `copy` for physical AF_XDP capture. Omission forces `zerocopy` and does **not** fall back to `copy`; `auto` selects per member from capabilities and required segments. Omitted and explicit `zerocopy` are equivalent on reload; changing effective mode requires restart. Host uses no AF_XDP queue. |
| `workers` | `1` | Canonical single digit `1`, `2`, `3`, or `4`. `W > 1` requires at least one non-optional physical candidate in `lan`/`wan`, at least one physical member with `W` bidirectional queues, and `>= W` CPUs in inherited affinity. Host-only requires `1`. Restart required. |
| `dns_projection` | `true` (when `lan` or `host` is set) | Strict `true` or `false`. Permitted only when `lan` or `host` is non-empty; WAN-only XDP rejects any explicit boolean. See [XDP Endpoint DNS projection](#xdp-endpoint-dns-projection). Restart required. |
| `poll_mode` | `adaptive` (policy) | `event` or `adaptive`. Both start in Event; Busy activates only with matching `busy_poll` and `calibration`. **Hot-reloadable** (resets local qualification, not process quota or debt). See [Bounded adaptive polling](#bounded-adaptive-polling). |
| `busy_poll { ... }` | none | Optional singleton block of 9 required unsigned decimal integers + optional singleton `calibration { ... }` child. **Hot-reloadable.** See [Bounded adaptive polling](#bounded-adaptive-polling). |
| `tcp_congestion_control` | `bbr` | `bbr` (BBRv3, excluding ECN) or `cubic` for userspace TCP across primary XDP realms and auxiliary L3 LAN / Host scopes. Omitted and explicit `bbr` are equivalent on reload; explicit `null` and `datapath.tc` usage are rejected. Changing the effective algorithm requires restart. Defaults to `bbr`; select `cubic` if you specifically want loss-based control on low-loss LANs. |

Endpoint terminates relayed Direct TCP/UDP locally and opens new outbound sockets; selecting XDP does not make every packet a relay. See [migrating a flat datapath configuration](../../migration/en/datapath-v2.md).

Interface roles are trusted ingress LAN/WAN zones, not execution dispositions;
every discovered RX queue is required, and honk refuses foreign XDP programs.
Do not also set `global.lan_interface` or `global.wan_interface` for XDP.
The backend, ordered LAN/WAN/Host lists (including LAN `?`) and effective device settings require restart. Unknown settings and unsupported traffic marks are rejected. `wan` is physical only; `lan` accepts physical roots or [auxiliary raw-IP links](#auxiliary-l3-lan).

`datapath.xdp.xsk` accepts `copy`, `zerocopy`, or `auto` for physical capture. Omission remains forced ZeroCopy; Auto selects per member from its capabilities and required segments. Every bind is read back; a failed selected bind does not retry another mode. Omitted and explicit `zerocopy` are equivalent for reload; changing mode requires restart. TC and TUN reject an explicit mode. Host uses no AF_XDP queue.

`datapath.xdp.workers` accepts `1` (default), `2`, `3` or `4` on XDP only. Changing the effective count requires a restart.
For `W > 1`, at least one physical member must have `W` bidirectional queues and the inherited CPU affinity must contain at least `W` CPUs. Queues on different members do not add up. Host and auxiliary LANs do not supply physical queues.
Each physical worker owns its queues and Stack shards. A separate async coordinator manages Host capture; Host-only capture starts no physical workers. Physical workers share the memory and flow limits and one optional Busy grant. Calibration covers every worker’s queue and CPU context.

If the old deployment depended on Copy, set `xsk: copy` inside `xdp` before upgrading; omitted `xsk` does not fall back to Copy.

JSON, TOML and YAML use one non-null backend object under `datapath`. An empty object or multiple backend keys is invalid; explicit TC is `{"datapath":{"tc":{}}}`. Interface lists are arrays of strings. These three examples select the same devices:

```json
{"datapath":{"xdp":{"lan":["eth1","wg0?"],"xsk":"auto"}}}
```

```toml
[datapath.xdp]
lan = ["eth1", "wg0?"]
xsk = "auto"
```

```yaml
datapath:
  xdp:
    lan: [eth1, "wg0?"]
    xsk: auto
```

Domain predicates use the shared projection on trusted ingress. Physical ingress supplies the source MAC but no authenticated process fact. Without Host capture, pname uses Missing semantics and reports the existing `pname_routing` degradation; router-originated flows remain in the kernel. Endpoint accepts Ethernet and bond interfaces with addresses. At startup it checks that no default route exits through a captured port; the operator must maintain that condition at runtime. Physical FD-owned links detach on process exit; honk restores VLAN RX stripping bits it changed on normal stop or startup failure, but they stay off after SIGKILL. See [Full-XDP startup and limitations](../design/datapath.md).

### Auxiliary L3 LAN

```dae
datapath {
    xdp { lan: eth1, wg0? }
}
```

`xdp.lan` can add a raw-IP ingress alongside at least one physical XDP LAN or WAN.
Configure up to eight distinct auxiliary names. They do not count as physical
workers or RX queues. The interface must actually carry bare IP (`ARPHRD_NONE`),
have no hardware address, have an MTU of 1280–65535, not be used by a default
route, and not have BIG TCP enabled. An Ethernet,
PPP or GRE device is not admitted merely because of its name. The role is not
available with TC or TUN. Host egress interfaces must be distinct. A physical
interface that fails XDP admission never falls back to TCX.

A missing `wg0?` starts in `waiting_link`; missing `wg0` or a present Ethernet `eth1?` rejects startup. A present, eligible but down link may wait with either spelling. After readiness both spellings rebind on recreation, but never to an incompatible replacement. An active binding uses TCX ingress
and its own unnumbered, nonpersistent `honk-l3-<n>` TUN. Do not use those
generated names for configured interfaces. honk creates no routes, policy
rules or addresses for the internal TUN. It does not remove existing ingress
filters: if Endpoint redirection would skip an existing legacy classifier,
the auxiliary cannot bind. A WireGuard server listening on UDP port 53 on a
*physical capture interface* needs an explicit static `direct(must)` traffic
rule for that listener; the local-service exemption does not include port 53.

### XDP Endpoint DNS projection

`datapath.xdp.dns_projection` is an optional boolean for XDP with at least one `lan` or `host` interface. Omission and `true` enable projection; `false` disables it. A
change to the effective value requires a restart. TC, TUN and XDP
Endpoint without an eligible interface require omission. Either explicit boolean is
rejected in those configurations. Duplicate declarations across merged sections
or includes and explicit null in structured input are also rejected.

LAN, auxiliary L3 LAN, Host, TUN, TC and the configured `dns.bind` listener share DNS routing facts within one control plane. Physical XDP WAN can answer port 53 but neither publishes nor consults these facts or triggers backfill; a VLAN inherits its root role.

A pure TCP SYN or complete UDP datagram to a port other than 53 can take the kernel route when the ordered policy selects unmarked `direct(must)`, or ordinary unmarked `direct` in Rule mode in any `dial_mode`. Missing, expired or conflicting facts do not authorize a new native flow; static D1 rules, including `:53 direct(must)`, are unchanged.

A complete UDP datagram may have an empty payload or an IPv6 atomic fragment header. A first fragment that actually needs reassembly cannot acquire or renew DNS-native ownership: a new flow takes the Endpoint path, and an existing native-pending flow without a conntrack match drops that packet. Later fragments have no ports and follow the existing fragment verdict, not a new DNS decision. Static Direct and confirmed conntrack matches keep their original behavior.

TCP and UDP share at most 8,192 DNS-native flows awaiting matching conntrack evidence. At capacity, a fresh flow competes for Endpoint ownership instead. Until conntrack takes over, a repeated SYN or subsequent datagram must still qualify under the current policy; loss of permission drops that packet rather than splitting a flow. If bounded checks cannot determine the owner during a same-flow race, only that packet is dropped. A matching conntrack entry or collection after 30 seconds of inactivity can retire a pending record; 30 seconds is not a guaranteed deletion time.

With DNS projection enabled, observing `notrack` warns once per capture and sets [`notrack_observed`](./api.md); it does not disable projection. Unreachable or loopback-only rules and Host egress are unaffected. If a rule prevents conntrack on captured LAN or auxiliary L3 LAN traffic, non-SYN TCP can drop and distinct unconfirmed tuples can accumulate toward the 8,192 limit. Set `datapath.xdp.dns_projection: false` and restart in that case. Nonzero or unprovable zones remain fatal at startup and during periodic checks.

### XDP Host Endpoint

Use a build with `packet-ebpf` (also included by `ebpf`) to classify locally originated TCP/UDP on explicit egress interfaces:

```dae
datapath {
    xdp { host: eth0 }
}
```

Configure 1–4 distinct names. `lo`, `auto`, overlap with physical capture (including bond members and VLANs) or with an auxiliary LAN are rejected. See the [migration note](../../migration/en/gateway-host.md). A Host-only configuration needs no physical queue; a Host-only configuration therefore requires the default of one worker. Changing the interface list requires a restart.

A supported Ethernet, VLAN, bridge or raw-IP egress (for example WireGuard) needs MTU 1280–65535 and ordinary GRO/GSO sizes. A missing device waits for a link; an incompatible device cannot acquire a hook. Each active egress owns one unnumbered, nonpersistent `honk-host-<n>` TUN. Do not add addresses, routes or packet-rewriting programs to these private devices. honk does not change main routes or require the host firewall to be empty.

`ARPHRD_RAWIP` accepts an absent, empty or six-byte link address. Each transmitted IP packet may have no link header or one verified 14-byte Ethernet header; replies are always bare IP. Keep any carrier outside the capture tree, including carriers the device does not expose. Point-to-point `ipip`, `ip6tnl`, `sit` and IPv4 `gre` require fixed unicast endpoints and an explicit, nonoverlapping carrier in the same network namespace. `ip6gre`, multipoint or metadata GRE, GRE tap/ERSPAN, automatic SIT and `vti`/`vti6`/`bareudp` are not admitted. These rules do not widen auxiliary raw-IP LAN admission.

Fixed tunnels do not support FOU/GUE and require MTU 1280–65535 with no BIG TCP. A carrier cannot be loopback, an unverifiable device (including a private TUN), or another configured Host interface; sibling VLANs may share an uncaptured lower interface.

A PPP egress such as `pppoe0` must report `ARPHRD_PPP`, kind `ppp`, `POINTOPOINT` without `BROADCAST`, no hardware address or separate parent, MTU 1280–65535, and no BIG TCP. Keep its carrier, including its VLAN and master, out of both physical and auxiliary capture: RTNL does not identify the device behind the PPP channel. Deletion/recreation or a change of ifindex, administrative state or MTU triggers rebinding. An IP address change alone does not. Established TCP connections do not migrate to the replacement binding.

Packets already proved Direct continue on the original socket. Endpoint traffic stays on its original binding; replies enter Linux on that egress. Process names are socket observations, not evidence of the caller of every `sendmsg`. In Host mode honk requires its effective bypass mark on originated sockets and management/DNS listeners. See [capture and ownership](../design/datapath.md#host-source-custody) for capacity and delayed packets. `datapath.tun` has its own independent `host_facts` contract.

### Linux TUN Endpoint

Select TUN explicitly with `datapath.tun`. honk creates and
owns a new, nonpersistent Linux TUN. The resources below are chosen by the operator.

```dae
global {
    so_mark_from_dae: 0x100
    dial_mode: ip
}
datapath {
    tun {
        name: honk0
        mtu: 1500
        queues: 1
        host_facts: true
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
routing {
    fallback: direct
}
```

| `tun` field | Required value and admission |
| --- | --- |
| `name` | Required; 1–15 ASCII bytes from `[A-Za-z0-9_.-]`. `.`, `..`, `lo` and case-insensitive `auto` are rejected. The name must be unused in this network namespace; existing links are never adopted or replaced. |
| `mtu` | Optional, default `1500`; integer `1280..=65535`. |
| `queues` | Optional integer from 1 through 8, including non-powers of two. Defaults to 1. Counts above 1 require `host_facts: false`. Changes require restart. |
| `address4` / `address6` | At least one required; exact host prefixes `/32` and `/128`. Unspecified, multicast, broadcast, mapped IPv6, link-local and duplicate local addresses are rejected. |
| `table` | Required; `1..=0xfffffffe`, excluding `253..=255`. No existing route or rule may use this dedicated table. |
| `rule_priority` | Required first priority P; `P >= 1` and checked `P+4 < 32766`. All five priorities `[P,P+4]` must be unused. |
| `host_facts` | Optional strict boolean, default `false`. `true` requires `queues: 1`, a `packet-ebpf` build and real source capture. Changes require restart. |
| `capture { ... }` | Required, 1–64 canonical CIDR networks in configured address families. Host bits and mutually containing redundant prefixes are rejected; entries are sorted and deduplicated. Only bare prefixes are accepted, without keyed entries or nested blocks. |
| `tcp_congestion_control` | Optional, default `bbr` (omitted when serialized); `bbr` (BBRv3, excluding ECN) or `cubic` for plain and `host_facts` TUN scopes. Explicit `null` is rejected; changing the effective algorithm requires restart. Defaults to `bbr`; select `cubic` if you specifically want loss-based control on low-loss local links. |

TUN rejects XDP interface, binding and polling settings. Dae includes may extend the same `tun` block with distinct settings; a repeated field or `capture` block is an error. Structured input takes one `tun` object.

Run on Linux with `/dev/net/tun`, permission to create/configure TUN and apply
`SO_MARK`, and no `--mock-ebpf`. Leave NFQUEUE omitted or false and keep
`global.lan_interface`/`wan_interface` empty. Nonzero traffic-rule/default marks
and MAC predicates (including negations) are unsupported. Process-name predicates
require single-queue HostFacts. All four dial modes remain available. See [pname](./routing.md#pname).

For every enabled address family honk validates the standard priority-0 local
rule and installs exactly five owned RPDB rules, where M is the effective
`global.so_mark_from_dae`, T is `tun.table`, and P is `tun.rule_priority`:

| Priority | Exact match | Action |
| --- | --- | --- |
| P | `fwmark M/0xffffffff` | `lookup main` |
| P+1 | `fwmark M/0xffffffff` | `prohibit` |
| P+2 | `iif <tun.name>` | `lookup main` |
| P+3 | `iif <tun.name>` | `prohibit` |
| P+4 | All traffic | `lookup T` |

The system local rule runs first; ordinary system main/default rules at
32766/32767 remain. Each capture prefix gets a static blackhole guard in T with
metric 32760, then a metric-1024 unicast route through TUN only after Endpoint startup.
No main-table copy or private-subnet exemption is synthesized. Daemon sockets
escape through P/P+1; replies written to TUN enter the kernel as new interface
ingress and use P+2/P+3. Missing main routes terminate instead of looping.

Active capture uses metric 1024 for both families because Linux normalizes IPv6
metric 0 and treats IPv4 delete metric 0 as a wildcard. Exclusive
creation, readback and deletion use the full route key: table, address family,
prefix, output interface and metric. Blackhole guards remain metric 32760.

The operator owns main/default routes, WAN/LAN addresses, NAT, firewall and
forwarding switches, and must keep that topology stable. Each enabled family
needs a usable source and non-TUN main uplink; main/default paths through TUN,
extra local rules, rules before P, VRF/l3mdev, unknown selectors/actions and other
references to T are rejected. Capture and reply paths must preserve the L3 policy
input; external NAT equivalence is not established. Topology changes or lost
notifications close capture; the watcher is not an atomic fence against a
concurrent privileged route writer. Only the owned TUN gets `rp_filter=0` and
explicit IPv6 NODAD addresses with automatic address generation/RA disabled.

When IPv4 is enabled, TUN startup reads `net.ipv4.conf.all.rp_filter` before
creating the TUN attachment or its setup receipt. With `host_facts: true`, the
source receipt, pin directory and BPF programs are created first. Values `0` and `2` are accepted; strict mode (`1`),
unknown values and read failures reject startup. Set it to `0` or `2` before
starting honk. Linux validates the source of locally delivered replies with a
reverse lookup using `iif=lo` and the packet's mark (`0` for unmarked physical
carrier replies). Under the TUN capture RPDB, that lookup reaches the capture
route through TUN instead of the real ingress, so strict mode drops proxy/direct
carrier replies. The effective setting is `max(all, interface)`, so the owned
TUN's `0` cannot lower global `1`. honk never writes the global value or changes
WAN/LAN `rp_filter` values. A later operator change to strict mode is not detected
at runtime. IPv6-only TUN neither reads nor rejects this IPv4 setting; IPv6 has
no equivalent `rp_filter` setting.

Setup writes a create-new, nonsymlink, mode-0600 receipt at
`<data_dir>/state/tun-<netns_cookie>-<instance_nonce>.json`. It records full source
SHA, PID/starttime, namespace cookie, link/attachment identity and exact
address/route/rule keys. Intent is persisted before each external mutation;
ACK and Removed states are persisted and fsynced. It is evidence for exact
operator cleanup, never authority to replay setup, adopt resources or delete an
ambiguous object. See [TUN setup and teardown](../design/datapath.md#linux-tun-endpoint).

Direct TCP/UDP is an explicit Endpoint relay: real TUN FD read → scoped Stack →
canonical Router → new direct/proxy outbound → generated reply → the owning shard's FD.
With `host_facts: true`, authenticated application-socket records carry their
original source facts into a separate Host scope; witnessed unattributed records
remain plain, not proven Transit. Process names are available only for authenticated
Host sources when present: Missing does not match a positive predicate but matches
its negation. Both scopes share one process capture budget: 384 MiB when effective memory is unreadable, otherwise one eighth of effective memory (the smaller readable host or cgroup limit) clamped to 384 MiB–4 GiB, with further reduction below 768 MiB ([netstack design](../design/netstack.md)). Standalone and transparent DNS share routing facts. Source admission requires real support and fails closed;
it does not fall back to plain on source errors. The original source expiry is not
refreshed by read delay. Generated replies provide no original operation or
pre-NAT/TTL equivalence.

Changing the backend or any canonical TUN device setting, including `queues`,
`host_facts` and `tcp_congestion_control`, requires a restart. Omission is equivalent to MTU 1500,
`queues: 1`, `host_facts: false` and `tcp_congestion_control: bbr`. Policy/group/DNS/subscription/mode updates retain
the FDs and scopes. Semantic `dns.bind` changes still require restart. Normal joined stop
removes capture first, drains actual owners, then removes owned rules/guards and
the receipt to restore main routing. Failure or unconfirmed cleanup retains
blackholes, rules and receipt for stop-source inspection and exact cleanup;
there is no automatic reopen, adoption or backend fallback.

`/configs.tun` reports accepted configuration (`enable`, `device`, `mtu`,
`stack: "honk"`); its IPv6 projection follows `address6`. These fields do not
prove readiness. Readiness follows `capture_ready()`, lifecycle Running,
`TUN datapath ready` and sd_notify; native datapath `visibility` is `partial` (its `state` can be `unknown`).

### Bounded adaptive polling

For XDP, `datapath.xdp.poll_mode` accepts `event` or `adaptive`. Omission selects the adaptive
**policy**, not Busy operation: the owner starts in Event. Explicit `event` forbids
active polling and can retain the identical complete tuning/calibration block for
an Event-versus-adaptive comparison. TC/TUN reject either explicit mode (even `event`)
and any `busy_poll` block. Polling and calibration changes are reloadable without
changing device setup; they reset local qualification, not process quota or debt.

`datapath.xdp.busy_poll` is an optional singleton block. When present, all nine integers
below are required; there are no calibrated PPS defaults. Values use unsigned
decimal integers, not duration strings or floating-point values.

| Field | Type | Accepted safety/representation bounds |
| --- | --- | --- |
| `pps_enter` | `u32` | `1..=4294967295` |
| `pps_exit` | `u32` | `0 <= pps_exit < pps_enter` |
| `observation_window_us` | `u32` | `1..=60000000` microseconds |
| `enter_windows` | `u16` | `2..=65535` consecutive complete windows |
| `exit_windows` | `u16` | `1..=65535` consecutive complete windows |
| `max_busy_us` | `u32` | `1..=1000` microseconds and `<= budget_us` |
| `empty_rounds` | `u16` | `1..=65535` complete empty device rounds |
| `budget_window_us` | `u32` | `1..=60000000` microseconds (W) |
| `budget_us` | `u32` | `0 < budget_us < budget_window_us` (B) |

The only optional child is `datapath.xdp.busy_poll.calibration`, also a singleton. All
its fields are required when present: positive `schema: u16`, positive
`counting_revision: u32`, `executable_sha256`, `context_sha256`, `parameter_sha256`,
`status: candidate | qualified`, and `evidence_manifest_sha256`. Each of the four
digests is exactly 64 lowercase hexadecimal characters. The consumer expects schema
1/counting revision 1; well-formed other revisions remain Event with a mismatch
reason, rather than being assumed compatible.

For `candidate`, `evidence_manifest_sha256` binds the **already preregistered
experiment manifest**. Candidate eligibility
also requires the process-start `--busy-poll-calibration-experiment` opt-in;
configuration reload cannot enable it. For `qualified`, the digest binds the reviewed completed
qualification evidence manifest. Both statuses require exact executable, actual
device/context and parameter binding. A digest/status is not a signature, fetched
measurement, or proof of benefit; configuration supplies no manifest path or URL.

Unknown keys/blocks, duplicate fields/blocks (including merged sections/includes),
partial blocks, signs, fractions, overflow and invalid bounds reject admission.
Typed adapters reject explicit `null` for optional XDP fields, including `xsk`.
There is no global/top-level calibration alias or per-interface quota.

Missing tuning/calibration, mismatched evidence, unavailable required context or
unproven shared process accounting leave normal Event networking available with an
eligibility reason. Busy additionally requires sustained separately measured RX or
TX PPS, concrete pollable device work and process credit. RX counts proven
admitted outcomes; source receipts do not count. TX counts complete producer
publications; descriptors and CQ events do not count. One process ledger permits at most one Busy interval,
starts with zero credit, charges full BOOTTIME elapsed (including stalls), retains
debt across reloads and forfeits refill grants crossed by an outstanding interval.
Busy ends at its bounds/deadlines and yields before reevaluation; quota alone never
wakes an idle owner. Event processing is not a cap on useful work or total CPU.

These are cooperative safety bounds, not measured thresholds or hard realtime
guarantees. Clock continuity observations cannot exclude suspend below the retained
non-atomic-read/resolution uncertainty. No throughput, latency, CPU or energy benefit
is claimed without completed, reviewed evidence for the exact bound context.

## Related docs

- [Quick Migration Guide](../../migration/en/quick-migration.md)
- [Configuration guide](../configuration.md)
- [Linux capture datapaths design](../design/datapath.md)
- [Node reference](./nodes.md)
- [Group reference](./groups.md)
- [Group design](../design/groups.md)
