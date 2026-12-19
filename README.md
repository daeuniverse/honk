<div align="center">

# honk

**An experimental transparent-proxy engine for Linux, written in Rust.**

**[Documentation](https://daeuniverse.org/honk/)** / **[Web UI demo](https://demo.daeuniverse.org/)** / **[Releases](https://github.com/daeuniverse/honk/releases)**

English / [简体中文](README.zh.md)

[Capabilities](#capabilities) / [Install](#install) / [Web interface](#web-interface) / [Report problems](#report-problems)

</div>

> **Early alpha, not recommended for production.** Expect breaking changes, incomplete features, and limited real-world validation.

honk follows the design of dae's eBPF datapath and configuration syntax, and of sing-box's outbound groups and Clash API. It is an independent implementation, not a port of either project.

## Capabilities

- Transparent TCP/UDP for LAN-forwarded and host-originated traffic with three [capture backends](doc/en/reference/global.md#capture-backend-selection) and no automatic fallback: TC eBPF (`dae0`/`daens` and compiled routing, default, Linux 6.12+), explicit XDP (LAN/Host gateway), or TUN (isolated L3 capture).
- Outbounds include SOCKS5, Shadowsocks/2022, Trojan, AnyTLS, Hysteria2, TUIC, Juicity, VMess, VLESS, single-peer WireGuard, `direct`, and `block`. Trojan, VMess, and VLESS support H2 XHTTP (`packet-up`, `stream-up`, `stream-one`). VMess supports opt-in UDP over TCP (UoT v2). [Proxy chains](doc/en/reference/nodes.md#proxy-chains) (`front -> land`) carry TCP through two to four supported proxies. UDP chains require a compatible prefix and an eligible Trojan, VMess UoT v2, native VLESS or QUIC exit. See [protocol limits](doc/en/reference/nodes.md).
- Groups: Selector (the default), URLTest, LoadBalance, Fallback, and Score. Score uses business observations and bounded validation; see [group policies](doc/en/reference/groups.md#score-policy). A group [`exit`](doc/en/reference/groups.md#exit) appends a fixed exit to the selected path. Multi-hop UDP follows the same hop requirements as a chain.
- DNS: UDP, TCP, DoT, DoH, DoQ, and DoH3 upstreams (optionally routed through a node or group), with [DNS v2 resolver pipelines](doc/en/reference/dns.md) (`resolver`, flat `routing`, `node_host`, `cache {}`) and legacy `request`/`response` compatibility.
- Configuration and control: dae syntax, subscriptions, reload, a [Native API](doc/en/reference/api.md) with optional embedded doona web UI, a Clash-compatible REST/WebSocket API, and the `honk-tool` CLI toolbox.

There is no FakeIP engine, full mihomo parity, or Windows/macOS datapath.

## Install

Download an archive for your platform from [Releases](https://github.com/daeuniverse/honk/releases). Releases cover x86_64 and aarch64 Linux; `full` suits most deployments.

| Build | Native API | Clash API | Embedded doona and doona lite |
| --- | --- | --- | --- |
| `full` | Yes | Yes | Yes |
| `native-api` | Yes | No | No |
| `clash-api` | No | Yes | No |

Every build comes as a static musl binary; `full` also comes linked against glibc (`gnu`). Archives with `stock` in the name use the system allocator instead of jemalloc. Each release's Downloads section lists checksums and provenance.

The [installation guide](https://daeuniverse.org/honk/installation/) covers packages for Debian, Ubuntu, Fedora, RHEL, openSUSE and Arch Linux. For OpenWrt, use the [daeuniverse package feed](https://daeuniverse.org/openwrt/).

For source builds, follow [Build from source](doc/en/how-to-start.md#build-from-source). Release binaries embed eBPF; plain `cargo build --release` leaves TC on the mock backend, while physical XDP capture and plain TUN still run. XDP Host egress and TUN `host_facts: true` require `packet-ebpf`, which `ebpf` includes.

Follow the [startup guide](doc/en/how-to-start.md) for kernel checks, installation, and connectivity verification. Initial deployment changes network hooks, namespaces, and sysctls; keep an out-of-band management path available.

## Web interface

honk works with two kinds of web UI:

- [doona](https://github.com/Zakkaus/doona) uses the native API, which adds observations, diagnostics and configuration editing. doona lite is a lighter preview edition. Try the [demo](https://demo.daeuniverse.org/) or the [lite demo](https://demo.daeuniverse.org/lite/).
- Clash dashboards such as [zashboard](https://github.com/Zephyruso/zashboard) use the Clash-compatible API.

![doona Activity page with traffic charts and status cards](https://daeuniverse.org/doona/screenshots/en/activity-light.webp)

![doona lite Nodes page](https://daeuniverse.org/doona/images/lite-nodes-light.webp)

For doona, enable `experimental.native_api` and set `ui: 'embedded'` in a `full` build, or `ui: 'embedded-lite'` for doona lite; the [doona quick start](https://daeuniverse.org/doona/quick-start) walks through it. A `native-api` build can serve a separately [installed doona](https://daeuniverse.org/doona/install) from its directory instead. For honk to serve a Clash dashboard, enable the `experimental.clash_api` listener and set a nonempty `external_ui`; at each start, honk downloads the dashboard (zashboard by default) when that directory is missing or empty. A dashboard hosted elsewhere only needs the listener. The [experimental settings](doc/en/reference/experimental.md) list every field of both.

On Android, [doona for Android](https://github.com/Zakkaus/doona-android) is a VPN client that runs honk inside the app. It needs an arm64 device with Android 12 or later.

![doona for Android Activity, Policies, Connections, Statistics, Settings and node detail pages](https://github.com/Zakkaus/doona-android/raw/main/doc/images/overview-en.webp)

## Documentation

The [documentation index](doc/README.md) links configuration guides, native and Clash API references, subsystem designs, and operations guides in English, Simplified Chinese, and Traditional Chinese (Taiwan).

- **Quick start & minimal config:** [Startup guide](doc/en/how-to-start.md) and minimal template [config.min.dae](config.min.dae).
- **Configuration guide & templates:** [Configuration guide](doc/en/configuration.md), production-leaning [config.dae](config.dae), and annotated Chinese template [example.dae](example.dae).
- **Datapath & DNS v2 references:** [capture backend selection (`tc` / `xdp` / `tun`)](doc/en/reference/global.md#capture-backend-selection) and [DNS v2 resolver pipelines](doc/en/reference/dns.md#resolver-pipelines).
- **Migration hub:** [Quick Migration Guide](doc/migration/en/quick-migration.md) (from upstream `dae` or older `honk`), [Datapath, DNS v2 & Score v2 upgrade](doc/migration/en/refactor-layer.md), and [datapath backend blocks](doc/migration/en/datapath-v2.md).

## Versions and compatibility

- Releases follow [SemVer](https://semver.org/) from `v0.1.0`; `-alpha.N`, `-beta.N`, and `-rc.N` tags are prereleases. Before `1.0`, minor releases may change configuration or behaviour; read the release notes before upgrading.
- Transparent proxying requires root and the required kernel options. The TC backend needs Linux 6.12+, and TC and TUN `host_facts` need bpffs. See the startup guide linked above.
- Configuration uses [dae syntax](doc/en/configuration.md). Before upgrading or changing an existing deployment, start with the [Quick Migration Guide](doc/migration/en/quick-migration.md), and see [Datapath, DNS v2 & Score v2 upgrade](doc/migration/en/refactor-layer.md), [datapath backend blocks](doc/migration/en/datapath-v2.md), [VLESS migration](doc/en/reference/nodes.md#migration-from-vless_mode), and [NFQUEUE operation](doc/en/design/nfqueue.md).
- The native API uses `/api/v1`; before `1.0` its contract may change in a minor release. `GET /api/v1/version` reports the contract identity.

## Development

The workspace contains configuration, matching, DNS, shared eBPF types, NFQUEUE, UDP I/O, netstack, datapath, XSK, outbound, core, and tooling crates; `crates/honk-ebpf` builds separately. See the [Justfile](Justfile) and [contribution policy](CONTRIBUTING.md).

On TC, use [mock mode](doc/en/how-to-start.md#unprivileged-development) for unprivileged userspace development; XDP and TUN reject `--mock-ebpf`. Mock mode does not intercept traffic or test the datapath.

The rolling [Debug prerelease](https://github.com/daeuniverse/honk/releases/tag/debug) provides the latest `debug.*` build from `main` for testing. These use the release profile, not Cargo's debug profile; retention and publication follow the [release rules](.agents/rules/release.md).

## Report problems

Report proxy, routing, and DNS problems in [honk issues](https://github.com/daeuniverse/honk/issues); report web interface problems in [doona issues](https://github.com/Zakkaus/doona/issues).

For vulnerabilities, follow [SECURITY.md](.github/SECURITY.md).

Most userspace subsystems were largely AI-authored with partial maintainer review; the maintainer's primary focus is eBPF. WireGuard, `honk-netstack` and the explicit XDP and TUN Endpoint paths still require maintainer review. Automated checks do not replace the [human review and AI disclosure requirements](CONTRIBUTING.md#5-responsibility-for-ai-assisted-work).

## Acknowledgments

- [dae](https://github.com/daeuniverse/dae) / daed-rs: eBPF transparent proxy lineage
- [sing-box](https://github.com/SagerNet/sing-box): outbound group and Clash API patterns
- [daeuniverse/outbound](https://github.com/daeuniverse/outbound): protocol reference
- [juicity-rs](https://github.com/juicity/juicity-rs) by Markson Pigeonzilla Plus: Juicity protocol reference, wire-format alignment, and live interop testing
- [aya-rs](https://github.com/aya-rs/aya): Rust eBPF

## License

[GPL-3.0-only](LICENSE).

```text
SPDX-License-Identifier: GPL-3.0-only
Copyright (c) 2025, glassyiris <honk@catmint.cc> and honk contributors
```

The development-only [dae parser oracle](tools/dae-parse/README.md) links dae (AGPL-3.0-only). It is never shipped or linked into `honk-core`.

## TODO

- [ ] Measure AF_XDP/XDP performance on real hardware; the implemented backend does not establish hardware, ARM or performance acceptance
- [ ] Add inbound support
