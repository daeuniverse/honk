# honk Quick Start

Install, configure, and start honk. honk is an experimental transparent proxy engine for Linux.

> **Warning**
>
> honk is an alpha release. The default real TC backend loads eBPF programs, attaches TC and cgroup hooks, creates `dae0`/`daens`, changes sysctls, and uses NFQUEUE 320 by default. Keep an out-of-band management path available during the first deployment.

## Pick your datapath in 30 seconds

Choose one datapath backend for your topology, then jump to [Installation](#installation) and [Minimal configuration](#minimal-configuration).

| Topology | Backend | Minimal config hint | Key prerequisites and gotchas |
| --- | --- | --- | --- |
| **Local Linux host (host traffic only)** | TC (default) | Omit `datapath`; set `global.wan_interface: auto` (omit `lan_interface`, never `lo`) | Linux `6.12+`, `ebpf` build, cgroup v2, mounted `bpffs`. |
| **Linux router / side-router (LAN + host)** | TC (default) | Omit `datapath`; set `global.wan_interface: auto` and `global.lan_interface: br-lan` | Same + NFQUEUE (`nf_tables` + `nfnetlink_queue`). Add explicit `direct(must)` for router management; single-arm gateways are unsupported. |
| **XDP Gateway (LAN + optional Host)** | `datapath.xdp` | `global.nfqueue_enable: false` + `datapath.xdp` (`lan: eth1`, optional `host: eth0`, `xsk: auto`, optional `wg0?` aux L3 LAN) | `CONFIG_XDP_SOCKETS` (`ebpf`/`packet-ebpf` for `host`). Leave `global.lan_interface`/`wan_interface` unset; no default route on `xdp.lan`/`xdp.wan`; `xsk` defaults to forced `zerocopy` (`auto`/`copy` if NIC lacks zero-copy). |
| **XDP Host-only (local host egress)** | `datapath.xdp` | `global.nfqueue_enable: false` + `datapath.xdp` (`host: eth0` only) | `ebpf`/`packet-ebpf` build, cgroup v2 root capture, default `workers: 1`. Leave `global.lan_interface`/`wan_interface` unset; needs no physical XDP queues. |
| **TUN Endpoint (policy-routed L3)** | `datapath.tun` | `global.nfqueue_enable: false` + `datapath.tun` (`name`, `address4`/`address6`, `table`, `rule_priority`, `capture`) | `/dev/net/tun`. IPv4 requires `net.ipv4.conf.all.rp_filter` set to `0` or `2` (strict `1` rejects startup). Leave `global.lan_interface`/`wan_interface` unset; `pname()` needs `host_facts: true`, `queues: 1`, and `packet-ebpf`; no `mac()` or nonzero marks. |

See [Capture backend selection](./reference/global.md#capture-backend-selection) for the full backend contract, or jump straight to the [XDP](#xdp-gateway-and-host-egress) and [TUN](#tun-endpoint) starter snippets below.

> **Migrating from `dae` or older `honk`?**
>
> Start with the [Quick Migration Guide](../migration/en/quick-migration.md). It maps `dae` syntax and routing differences, old flat `datapath` keys to nested `tc`/`xdp`/`tun` blocks, legacy DNS to DNS v2, `policy: honk`/`min` to `score`, `vless_mode` removal, and `--store db` recovery.

## Requirements

- **Linux kernel**: Only Linux is supported. The default TC backend requires Linux `6.12+` (with eBPF, TCX, cgroup v2, and mounted `bpffs` at `/sys/fs/bpf`). Physical XDP requires `CONFIG_XDP_SOCKETS`; TUN requires `/dev/net/tun` (`CONFIG_TUN`).
- **Privileges**: Real transparent datapaths must run as `root` (requiring `CAP_BPF`, `CAP_NET_ADMIN`, and network namespace/mount/sysctl privileges). For unprivileged testing without traffic interception, see [Unprivileged development](#unprivileged-development).
- **Geo data (optional)**: `geosite.dat` and `geoip.dat` are only required when your rules reference `geosite:` or `geoip:`; see [GeoIP and Geosite](#geoip-and-geosite).

For required kernel flags, NFQUEUE modules, `sock_ops` and BTF lookup order, UDP receive-trace fallback, and `bpffs` mounting (especially on OpenWrt, Armbian, or VyOS), see [Kernel prerequisites and runtime details](#kernel-prerequisites-and-runtime-details).

## Installation

### Prebuilt binaries

Download the package matching the device architecture from [GitHub Releases](https://github.com/daeuniverse/honk/releases). Every package name ends with its variant suffix; older releases name the full build without a suffix.

| Variant | Package suffix | Release label | Contents |
|---|---|---|---|
| full | `-full` | `fullapi` | Clash API, native API and the embedded doona UI (`x86_64`/`aarch64`, gnu and musl) |
| clash-api | `-clash-api` | `clashapi` | Clash API only; no native API and no embedded UI (musl only) |
| native-api | `-native-api` | `nativeapi` | Native API only; no Clash API and no embedded UI (musl only) |

The musl packages are static binaries intended for gateways. A GNU build that reports a missing `GLIBC_*` version needs a newer glibc than the host provides; use the musl build for the same architecture.

| Allocator variant | Release label | Intended use |
| --- | --- | --- |
| No `-stock` suffix: jemalloc | `jemalloc` | Prioritize throughput. |
| `-stock`: system allocator | `stockalloc` | Small devices where the RSS high-water mark matters more than throughput. |

Each release's Downloads section lists every archive with its `{allocator}-{API}-{arch}-{libc}` label.

The lean variants fail closed. Enabling `experimental.native_api` on `-clash-api` fails startup, as does `ui: embedded` or `ui: embedded-lite` without `native-ui`. `--store db` and native configuration administration require `native-api`. `embedded-lite` selects the lighter doona lite edition (preview).

```shell
pkg=honk-core-<version>-<target>-full   # or -stock-full, -clash-api, -stock-native-api, as downloaded
awk -v file="$pkg.tar.gz" '$2 == file' SHA256SUMS | sha256sum -c -   # SHA256SUMS comes from the same release
tar -xzf "$pkg.tar.gz"
sudo install -m 0755 "$pkg/honk-core" /usr/local/bin/honk-core
honk-core --version
```

With the GitHub CLI installed, `gh attestation verify "$pkg.tar.gz" -R daeuniverse/honk` also confirms that the package was built by this repository's release workflow.

Release binaries embed the eBPF object, so `honk-ebpf` does not need to be installed separately. At runtime, the engine does not invoke `ip`, `nft`, `iptables`, or `nsenter` subprocesses.

### Distribution packages

Formal releases also attach packages of the static musl full build for `x86_64` and `aarch64`: `.deb` for Debian and Ubuntu, `.rpm` for Fedora and RHEL, and `.pkg.tar.zst` for Arch Linux. Each installs `/usr/bin/honk-core`, the `honk-core.service` unit and `/etc/honk/example.dae`, so [Run with systemd](#run-with-systemd) does not apply.

```shell
sudo apt install ./honk-core-<version>-x86_64.deb       # Debian, Ubuntu
sudo dnf install ./honk-core-<version>-x86_64.rpm       # Fedora, RHEL
sudo pacman -U ./honk-core-<version>-x86_64.pkg.tar.zst # Arch Linux
sudo install -m 0600 /etc/honk/example.dae /etc/honk/config.dae # then edit it
sudo systemctl enable --now honk-core
```

Upgrading the package restarts a running `honk-core.service`; removing it stops and disables the service. honk and dae attach to the same interfaces and cannot run at the same time. The unit declares `Conflicts=dae.service`, so starting either service stops the other. When switching from dae, also run `sudo systemctl disable dae` so that dae does not start at boot.

### OpenWrt

The [daeuniverse feed](https://daeuniverse.org/openwrt/) supports OpenWrt and ImmortalWrt 25.12 and later. It installs the backend as `honk` and the LuCI app as `luci-app-honk`. Its service is `/etc/init.d/honk`, and its data directory is `/etc/honk/data`. Follow the feed's enable and upgrade instructions; do not create a second service.

```shell
apk add honk@daeuniverse luci-app-honk@daeuniverse
/etc/init.d/honk enable
/etc/init.d/honk start
```

honk needs Linux `6.12+`. Official OpenWrt images also need the `vmlinux-btf` package.

Without the feed, install a musl release at `/usr/bin/honk-core`, then set `global.data_dir` to a persistent directory:

```shell
install -m 0755 honk-core /usr/bin/honk-core
/usr/bin/honk-core --version
```

```dae
global {
    data_dir: '/etc/honk/data'
}
```

`/var` is volatile on OpenWrt: keep the configuration under `/etc/honk/` and the data directory at `/etc/honk/data`. The rest of this page uses `/usr/local/bin/honk-core` and `/var/lib/honk`; substitute the OpenWrt paths.

apk records a package installed from a file in `/etc/apk/world` as a file pin. Once a repository carries another version, every `apk add` fails with `breaks: world[...]`, even for unrelated packages. Install from the feed with `apk add honk@daeuniverse`, naming any other packages in the same command, or name the local file again in the same command.

### Build from source

The real-eBPF source build below uses:

- the stable Rust version in the root `rust-toolchain.toml` (`rustfmt`, `clippy`);
- the nightly in `crates/honk-ebpf/rust-toolchain.toml` (`rust-src`, `llvm-tools`);
- the `bpf-linker` version in `.github/ci/pins.env`;
- a C/C++ toolchain, CMake, Clang, LLVM, libclang, libbpf headers, binutils, pkg-config, and Git;
- network access to crates.io and GitHub.

Debian/Ubuntu:

```shell
sudo apt-get update
sudo apt-get install -y \
  build-essential clang llvm libbpf-dev pkg-config \
  cmake libclang-dev binutils git curl ca-certificates
```

Arch Linux/CachyOS:

```shell
sudo pacman -S --needed \
  base-devel clang llvm libbpf cmake pkgconf git curl ca-certificates
```

Clone the repository, then install its pinned Rust toolchains:

```shell
git clone https://github.com/daeuniverse/honk.git
cd honk
rustup toolchain install $(grep -oP '^channel\s*=\s*"\K[^"]+' rust-toolchain.toml) \
  --profile minimal --component rustfmt --component clippy
rustup toolchain install $(grep -oP '^channel\s*=\s*"\K[^"]+' crates/honk-ebpf/rust-toolchain.toml) \
  --profile minimal --component rust-src --component llvm-tools
source .github/ci/pins.env
cargo install bpf-linker --version "$BPF_LINKER_VERSION"
```

Build the current `main` branch with its verified eBPF objects:

```shell
# Build the engine; build.rs embeds verified objects.
cargo build --release -p honk-core --features ebpf
sudo install -m 0755 target/release/honk-core /usr/local/bin/honk-core

# Optional: prebuild and verify the TC, Host and TUN objects.
just build-ebpf                 # legacy-tc profile
just build-ebpf packet-ebpf     # packet-only profile
# Without just:
sh ci/ebpf-objects.sh build legacy-tc
sh ci/ebpf-objects.sh build packet-ebpf
```

`build.rs` runs `ci/ebpf-objects.sh embed`, rebuilding missing or stale objects with the pinned nightly compiler and verifying `.BTF` and object receipts. The script clears inherited `RUSTFLAGS`,
`CARGO_ENCODED_RUSTFLAGS` and `CARGO_PROFILE_*` overrides; do not replace this flow with a bare `cargo build` in `crates/honk-ebpf`.

## Minimal configuration

Start with a direct-only TC configuration to verify the datapath, then add subscriptions or proxy nodes. On TC, `lan_interface` intercepts forwarded client traffic from the LAN and `wan_interface` intercepts locally originated traffic (`wan_interface: auto` follows the lowest-metric IPv4 default route):

- LAN only: intercept forwarded traffic only.
- WAN only: intercept locally originated traffic only (remove `lan_interface`).
- Both: intercept forwarded and locally originated traffic.

Replace `br-lan` with the LAN interface receiving client traffic. To use XDP or TUN instead of TC, see [XDP gateway and Host egress](#xdp-gateway-and-host-egress), [TUN Endpoint](#tun-endpoint), and [`datapath`](./reference/global.md#capture-backend-selection).

```dae
global {
    wan_interface: auto
    lan_interface: br-lan
    data_dir: '/var/lib/honk'
    log_level: info
    dial_mode: domain
    auto_config_kernel_parameter: true
}

routing {
    fallback: direct
}
```

Install the configuration:

```shell
sudo install -d -m 0700 /etc/honk /var/lib/honk
sudo install -m 0600 /path/to/config.dae /etc/honk/config.dae
```

The default runtime root is `/var/lib/honk`. Artifacts under the legacy `/var/share/honk` root remain usable through the documented per-path fallback. Legacy cache and subscription imports copy eligible state into `state/honk.db`. Custom `data_dir` values use the same fallback order. honk resolves a relative cache, subscription store, ECH/UI file or other read-only dependency against the directory selected by `global.data_dir`, then `/var/share/honk`, then its caller-specific legacy path. It creates relative logs only below that runtime directory, never below the directory that contains the configuration file.

Start honk in the foreground:

```shell
sudo /usr/local/bin/honk-core --config /etc/honk/config.dae
```

honk ships no OpenRC service script. On an OpenRC host, use this foreground start to complete the first sign-in; Ctrl+C stops the process, and the command does not enable startup at boot. Stop the foreground process before starting a service wrapper.

After `honk-core is running` appears, verify connectivity from a real LAN client before adding nodes, subscriptions, groups, routing, and DNS. To apply the minimal proxy example:

1. Keep the direct-only configuration's `global` section.
2. Add the example's `node` and `group` sections.
3. Replace the entire `routing { fallback: direct }` section with `routing { fallback: proxy }`. Do not append a second `routing` section.
4. Replace the example address and credentials with a real node.

```dae
node {
    edge: 'socks5://user:password@proxy.example.com:1080'
}

group {
    proxy {
        filter: name('edge')
        policy: fixed(0)
    }
}

routing {
    fallback: proxy
}
```

> **Recommended group policies for production**
>
> The minimal example above uses `policy: fixed(0)` (a `selector` alias) for upstream `dae` syntax compatibility. For multi-node deployments, prefer `policy: score` (Score v2, which adapts automatically using real TCP/UDP flow health and probes with zero tuning knobs) for automatic groups, and `policy: selector` (with optional `default:`) for manual switching. See [Group policies](./reference/groups.md#policies) and [Score policy](./reference/groups.md#score-policy).

When a proxy server uses a hostname, add an independent bootstrap resolver under `global` to avoid recursive DNS interception:

```dae
bootstrap_resolver: '1.1.1.1:53'
```

See the [configuration guide](configuration.md) for the complete configuration flow. The repository root also ships three ready-to-adapt templates (replace placeholder interfaces, nodes, and credentials before deployment):

- `config.min.dae` — minimal TC / `--mock-ebpf` starter (upstream `dae`-syntax compatible).
- `config.dae` — modern English production template with Score v2 (`policy: score`), DNS v2 (`cache {}`, `resolver {}`, flat `routing {}`), and Clash/Native API setup (also installed as `/etc/honk/example.dae` by distribution packages).
- `example.dae` — annotated Simplified Chinese template walking through datapath selection, protocols, Score v2, and DNS v2.

### XDP gateway and Host egress

To run the Linux XDP backend instead of TC, disable NFQUEUE (`true` is rejected on XDP), leave `global.lan_interface` and `global.wan_interface` unset, and declare `datapath { xdp { ... } }`:

```dae
global {
    nfqueue_enable: false
    log_level: info
    dial_mode: domain
    bootstrap_resolver: '223.5.5.5:53'
}

datapath {
    xdp {
        lan: eth1
        host: eth0
        xsk: auto
    }
}

routing {
    fallback: direct
}
```

- Replace `eth1` with your physical LAN interface and `eth0` with the router's own egress interface (`host` requires an `ebpf` or `packet-ebpf` build). Never place an interface carrying a default route in `xdp.lan` or `xdp.wan`.
- For **Host-only XDP** on a single Linux machine (no physical LAN capture), remove `lan: eth1` and keep only `host: eth0`.
- To also capture an optional WireGuard or raw-IP auxiliary LAN alongside a physical LAN, list it with `?`, for example `lan: eth1, wg0?`.
- Omitting `xsk` defaults to forced `zerocopy`; keep `xsk: auto` (or `xsk: copy`) on virtual NICs or drivers without AF_XDP zero-copy.
- Before switching `fallback` to a proxy group, add explicit local-bypass rules such as `dip(geoip: private) && !dport(53) -> direct(must)`. See [Capture backend selection](./reference/global.md#capture-backend-selection).

### TUN Endpoint

To use a policy-routed Linux TUN interface instead of TC or XDP, first confirm `net.ipv4.conf.all.rp_filter` is `0` or `2` (strict `1` rejects IPv4 TUN startup), set `nfqueue_enable: false`, leave `global.lan_interface` and `global.wan_interface` unset, and declare `datapath { tun { ... } }`:

```dae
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

routing {
    fallback: direct
}
```

- For IPv4-only hosts, remove `address6` and `::/0`.
- `rule_priority: 10000` reserves five consecutive RPDB priorities (`10000`–`10004`), which must be unused.
- To match process names with `pname(...)` on TUN, add `host_facts: true` (requires `queues: 1` and a `packet-ebpf`/`ebpf` build). TUN does not support `mac()` rules or nonzero routing marks. See [Linux TUN Endpoint](./reference/global.md#linux-tun-endpoint).

### DNS v2

For new configurations, prefer honk's DNS v2 pipeline (`cache {}` + flat `routing {}`, plus optional `resolver {}` and `node_host {}`). Pair this starter with `global { bootstrap_resolver: '223.5.5.5:53' }`, a declared `proxy` group, and `geosite.dat`:

```dae
dns {
    cache {}

    upstream {
        alidns: 'udp://223.5.5.5:53' -> direct
        googledns: 'https://dns.google/dns-query' -> proxy
    }

    routing {
        qname(geosite: cn) -> alidns
        fallback: googledns
    }
}
```

Do not mix flat `routing {}` with legacy `request {}`/`response {}`, or `cache {}` with legacy `optimistic_cache*`/`max_cache_size` scalars (even across `include` files). For hedged resolvers and anti-pollution split-DNS (`accept: resp_ip(geoip: cn)`), see the [configuration guide](configuration.md), `config.dae`, and [DNS resolver pipelines](./reference/dns.md#resolver-pipelines).

### Side-router LAN clients

A side router forwards client traffic through honk, while another router remains the WAN gateway. Set `lan_interface` to the interface that faces the clients, then point each client's gateway and DNS server at the side router's LAN address, either on the client or in the main router's DHCP settings.

```dae
global {
    lan_interface: br-lan
    wan_interface: auto
}
```

`lan_interface: auto` does not select the LAN: it selects the interface with the lowest-metric IPv4 default route, usually the WAN. Name the LAN interface explicitly.

This topology has a separate LAN interface. The [single-arm gateway](#single-arm-gateways) below puts the LAN and the WAN on one interface or bridge, and honk does not support that deployment.

### Single-arm gateways

honk does not support this setup, and questions and bug reports about it are not answered.

A single-arm gateway, also called a bypass router, uses one interface or bridge for `lan_interface` and the WAN. Clients use the honk host as their gateway, and the host sends their traffic back out through that interface to the upstream router. Set the three kernel parameters below on such a host. honk does not set these three, and `auto_config_kernel_parameter` does not change that; see the [global reference](reference/global.md).

- With `send_redirects` on, the kernel sends clients ICMP redirects that point them at the upstream router, and their traffic then bypasses honk. The kernel sends redirects when either the `all` or the interface value is `1`, so set both to `0`.
- honk sets `rp_filter` to `0` only on the first bound LAN interface. The kernel applies the higher of the `all` and interface values, so a value of `1` or `2` under `all` overrides it. Set `all` to `0`.

Replace `br-lan` with the interface named in `lan_interface`, then load the file:

```shell
sudo tee /etc/sysctl.d/60-honk-single-arm.conf <<'EOF'
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.br-lan.send_redirects = 0
net.ipv4.conf.all.rp_filter = 0
EOF
sudo sysctl -p /etc/sysctl.d/60-honk-single-arm.conf
```

The file is also applied at every boot. Check the values; each should be `0`:

```shell
sysctl net.ipv4.conf.all.send_redirects net.ipv4.conf.br-lan.send_redirects net.ipv4.conf.all.rp_filter
```

A client that already received a redirect may keep the learned route for a while; reconnect it to the network before testing.

#### Direct traffic fails

Symptoms: proxied sites load, direct sites do not, `ping` fails, and the honk host itself reaches every destination. honk accepts proxied TCP and UDP on the host and opens a new connection from there. Direct traffic and ICMP are forwarded by the host instead, so a firewall that drops forwarded traffic breaks only them. Two firewall settings cause this.

Docker usually sets the default policy of the iptables `FORWARD` chain to `DROP`, which drops all forwarded traffic. Check the policy. If the first command prints `-P FORWARD DROP`, accept traffic that enters and leaves the LAN interface in Docker's `DOCKER-USER` chain:

```shell
sudo iptables -S FORWARD | head -1
sudo iptables -I DOCKER-USER -i br-lan -o br-lan -j ACCEPT
```

Other firewalls drop packets that connection tracking marks `INVALID`; OpenWrt's default zones do. The upstream router shares a subnet with the clients, so it replies to a client directly, and the host sees only one direction of each direct connection. Connection tracking then marks later packets of the connection `INVALID`. Masquerade forwarded traffic so that replies return through the host; the upstream router then sees every client as the host's address:

```shell
sudo iptables -t nat -A POSTROUTING -o br-lan -j MASQUERADE
```

On OpenWrt, enable masquerading on the LAN zone instead. Neither iptables rule persists across reboots; add the one you need to the host's firewall configuration.

### Web UI and APIs

Add one of the following blocks to the configuration, then restart honk. These examples listen only on the local machine. See the [experimental reference](reference/experimental.md) for all other fields and reverse-proxy requirements.

**doona (native API).** The example below uses a `full` release, which embeds the UI. A build with `native-api` can instead serve a separately installed doona directory: set `ui` to that directory's path.

```dae
experimental {
    native_api {
        enabled: true
        listen: '127.0.0.1:9527'
        password_auth: true
        config_write: true
        ui: 'embedded'
    }
}
```

Open `http://127.0.0.1:9527/ui/` after startup.

- `enabled` starts the native API listener; `listen` sets its address and port.
- `password_auth` enables password login. Follow doona's [First sign-in](https://daeuniverse.org/doona/first-sign-in) to create the administrator account; honk stores it under `data_dir` in `state/honk.db`, not in the configuration file.
- `config_write` permits authenticated configuration writes and reloads. Sources containing listener credentials cannot be replaced as a whole; group, node and provider edits still work in them.
- `ui: 'embedded'` serves the standard doona bundled in the binary; it does not download a dashboard at startup.

**doona lite.** The embedded example uses the same build requirements, address and login procedure. This lighter edition is a preview. Choose this block instead of the standard doona block:

```dae
experimental {
    native_api {
        enabled: true
        listen: '127.0.0.1:9527'
        password_auth: true
        config_write: true
        ui: 'embedded-lite'
    }
}
```

**Clash API for Clash dashboards.** Use a build with `clash-api` enabled, such as the `full` or `clash-api` release. Replace the secret with a long random string:

```dae
experimental {
    clash_api {
        external_controller: '127.0.0.1:9090'
        external_ui: 'zashboard'
        secret: '<a long random string>'
    }
}
```

`external_controller` starts the Clash listener. `external_ui` selects the dashboard directory; honk downloads zashboard on first start when that directory is missing or empty. Open `http://127.0.0.1:9090/ui/` and use the configured `secret` to connect the dashboard to the API. The API uses the secret for authentication; static UI files are public.

Both APIs can run together in a build that includes both features, such as `full`. Put `native_api` and `clash_api` beside each other inside one `experimental` block; keep their separate listen ports.

### GeoIP and Geosite

Download these files only when the configuration references `geoip:` or `geosite:`:

```shell
sudo curl -fL --retry 3 -o /var/lib/honk/geosite.dat \
  https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat
sudo curl -fL --retry 3 -o /var/lib/honk/geoip.dat \
  https://github.com/v2fly/geoip/releases/latest/download/geoip.dat
```

The engine selects the first existing regular file in this order:

1. `$DAE_LOCATION_ASSET/<name>`
2. `<data_dir>/<name>`
3. `/var/share/honk/<name>`
4. `./<name>`
5. `/usr/local/share/honk/<name>`
6. `/usr/share/honk/<name>`
7. `/usr/local/share/dae/<name>`
8. `/usr/share/dae/<name>`
9. `/etc/dae/<name>`

On OpenWrt, the `v2ray-geosite` and `v2ray-geoip` packages install under `/usr/share/v2ray`, which honk does not search. Link the files into `/usr/share/dae`:

```shell
mkdir -p /usr/share/dae
ln -s ../v2ray/geosite.dat /usr/share/dae/geosite.dat
ln -s ../v2ray/geoip.dat /usr/share/dae/geoip.dat
```

Files in the configured `data_dir` take precedence over these links.

## Run with systemd

Create `/etc/systemd/system/honk-core.service`:

```ini
[Unit]
Description=honk transparent proxy engine
Wants=network-online.target
After=network-online.target
Conflicts=dae.service

[Service]
Type=notify
User=root
WorkingDirectory=/var/lib/honk
ExecStart=/usr/local/bin/honk-core --config /etc/honk/config.dae --disable-timestamp
ExecReload=/usr/local/bin/honk-core reload
Restart=on-failure
RestartSec=2s
TimeoutStopSec=30s
LimitNOFILE=1048576
LimitMEMLOCK=infinity
UMask=0077

[Install]
WantedBy=multi-user.target
```

Start the service and enable it at boot:

```shell
sudo systemctl daemon-reload
sudo systemctl enable --now honk-core
sudo systemctl status honk-core
sudo journalctl -xefu honk-core
```

Do not add strict capability bounding, a read-only `/proc/sys`, or `NoNewPrivileges=yes` before validating them. Startup needs BPF, network administration, network namespace, mount, sysctl, and transparent-socket privileges.

## Run with OpenWrt procd

Create `/etc/init.d/honk-core` on a manually installed router. The [daeuniverse feed](#openwrt) already ships `/etc/init.d/honk`; do not create a second service beside it.

```shell
cat > /etc/init.d/honk-core <<'EOF'
#!/bin/sh /etc/rc.common

START=99
STOP=10
USE_PROCD=1

start_service() {
    procd_open_instance
    procd_set_param command /usr/bin/honk-core --config /etc/honk/config.dae --disable-timestamp
    procd_set_param limits nofile="1048576 1048576"
    procd_set_param respawn
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}

reload_service() {
    /usr/bin/honk-core reload
}
EOF
chmod 0755 /etc/init.d/honk-core
```

Set `global.data_dir` to `/etc/honk/data` in the configuration. procd sends the service's stdout and stderr to `logread`.

```shell
/etc/init.d/honk-core enable
/etc/init.d/honk-core start
/etc/init.d/honk-core status
```

`status` reports `running` after startup. Stop, restart or disable the service with the same subcommands. `disable` cancels startup at boot but does not stop a running process.

A normal sysupgrade preserves the paths in the sysupgrade backup list. Confirm that the list covers the configuration, the data files and the init script:

```shell
printf '%s\n' '/etc/honk/' '/etc/init.d/honk-core' >> /etc/sysupgrade.conf
sysupgrade -l
```

The backup does not restore `/usr/bin/honk-core`, kernel modules or geodata packages. Install those again after the upgrade.

## Run with Docker

The image `ghcr.io/daeuniverse/honk` on [GitHub Container Registry](https://github.com/daeuniverse/honk/pkgs/container/honk) contains the musl `full` release binary and the GeoIP and Geosite files pinned by the repository. The build checks every download against its SHA-256 checksum. Each release is tagged with its version without the `v`, for example `ghcr.io/daeuniverse/honk:0.1.0-beta.4`. `latest` follows formal releases only, never pre-releases. Images are published for linux/amd64 and linux/arm64. Pulling needs no login.

The container runs privileged in the host's network and PID namespaces. It needs that access because honk loads and attaches eBPF programs, creates `dae0` and the `daens` namespace, changes sysctls, and pins maps on the host's bpffs. It therefore changes the host exactly as a native installation does and provides no isolation. The host must meet the [kernel prerequisites](#kernel-prerequisites-and-runtime-details), including Linux 6.12+ and a mounted bpffs.

Prepare `/etc/honk/config.dae` and `/var/lib/honk` as in [Minimal configuration](#minimal-configuration), then start the repository's `docker-compose.yml` with the release version in `.env`:

```shell
curl -fLO https://raw.githubusercontent.com/daeuniverse/honk/main/docker-compose.yml
echo 'HONK_VERSION=<version>' > .env   # for example 0.1.0-beta.4
sudo touch /run/honk-core.lock
sudo docker compose up -d
sudo docker compose logs -f
```

The file mounts `/sys`, `/etc/honk` and `/var/lib/honk` from the host. It also mounts `/etc/localtime` read-only, which gives the container the host's time zone for log timestamps and the geodata update schedule. On a host without `/etc/localtime`, remove that mount and set `TZ` in the service's `environment` to a POSIX string such as `CST-8`. The configuration mount replaces the image's direct-only default. `/var/lib/honk` keeps the runtime state across restarts and upgrades, including the native API administrator account. Reload the configuration with `sudo docker compose exec honk honk-core reload`. The image ships iproute2 and nftables. The container shares the host's network namespace, so `sudo docker compose exec honk ip rule`, `ip route show table all`, `tc filter show dev <interface> ingress` and `nft list ruleset` show the host's state.

The lock-file bind shares the native instance's `/run/honk-core.lock`, so a container cannot take over an active datapath. Leave this file in place after stopping; never delete, replace or truncate an active lock. It must exist before automatic container startup on every boot. On systemd hosts, arrange non-truncating boot-time creation:

```shell
echo 'f /run/honk-core.lock 0600 root root -' | sudo tee /etc/tmpfiles.d/honk-container.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/honk-container.conf
```

On other init systems, create the file without truncation before the container's boot-time start. Direct `docker run` or `podman run` deployments must bind the same lock file too.

If the host uses an external raw BTF file instead of `/sys/kernel/btf/vmlinux`, save this as `docker-compose.override.yml` beside `docker-compose.yml`. Compose loads it for every command, including upgrades. Adjust `source` to the host's raw BTF file; the environment variable names the mounted path inside the container:

```yaml
services:
  honk:
    environment:
      HONK_VMLINUX_BTF: /run/honk-vmlinux
    volumes:
      - type: bind
        source: /usr/lib/debug/boot/vmlinux
        target: /run/honk-vmlinux
        read_only: true
        bind:
          create_host_path: false
```

To upgrade, change `HONK_VERSION` in `.env` and recreate the container:

```shell
sudo docker compose pull
sudo docker compose up -d
```

In a repository checkout, `sudo docker compose build` builds the same image from the published release instead of pulling it.

## Service logs

systemd writes the service output to the journal. The procd service writes to the system log, which `logread` reads.

```shell
sudo journalctl -u honk-core -e
sudo journalctl -u honk-core -f
```

```shell
logread -e honk-core
logread -f -e honk-core
```

Earlier service runs may also be in the journal. Diagnose the current start from the latest `honk-core <version> starting` line, which also reports the running version.

A successful start logs `native API listener ready` for an enabled listener, then `honk-core is running.` With a terminal attached, the last line reads `honk-core is running. Press Ctrl+C to stop.` A reachable `/api` or `/ui/` does not prove that the eBPF backend can route traffic; see [Check runtime status](#check-runtime-status).

## Check runtime status

A running process does not prove that the datapath is usable. On TC, the logs should show that the real eBPF backend, interface hooks, listeners, and control plane are all ready. XDP and TUN log `XDP datapath ready` or `TUN datapath ready` after admission opens.

On TC, interface binding produces the following logs:

| Interface state | Log level and frequency | Message |
| --- | --- | --- |
| Hooks are ready | `info`, once on binding | `configured interface is bound` |
| Interface is absent, or `auto` has no default route | One warning, then `debug` | `configured interface is not bound yet` |
| Attachment fails | One warning, then `debug` | `configured interface attach failed; retrying` |
| Link type is unsupported | One error | `configured interface is not supported` |

`GET /runtime` reports unbound interfaces through the `interface_binding` degradation. See the [API reference](./reference/api.md#native-api).

```shell
ip link show dae0
sudo bpftool prog show
sudo bpftool map show
sudo journalctl -u honk-core --since '5 minutes ago'
```

If you built `honk-tool` from source, run its read-only diagnosis, which checks the TC datapath's `daens`, `dae0` and pinned maps. `--api ''` skips the Clash API check; if you enabled that API, pass its address and `--secret` instead:

```shell
cargo build --release -p honk-tool
sudo ./target/release/honk-tool diagnose \
  --api '' --pin-root /sys/fs/bpf
```

Use a real client to exercise direct and proxied TCP, UDP, and DNS traffic, plus IPv4/IPv6 where required. The presence of `dae0` or a reachable API is not an end-to-end traffic check.

## Reload and stop

```shell
sudo systemctl reload honk-core
# or
sudo /usr/local/bin/honk-core reload
```

The running process logs the outcome:

| Log message | Meaning |
| --- | --- |
| `SIGHUP reload applied` | The candidate configuration passed validation and is active. |
| `SIGHUP reload rejected` | The candidate was refused. The `stage` field and the accompanying error name the reason. A restart-required rejection means a process-scoped setting changed; edit it on the host and restart. |
| `SIGHUP reload committed with degraded datapath` | The configuration is active, but a datapath component stayed degraded. Read the accompanying errors before treating the service as healthy. |

The control plane also logs `SIGHUP reload request <id> started` and either `SIGHUP reload request <id> applied` or `SIGHUP reload request <id> rejected` for the same request.

`honk-core reload` signals the process that holds `/run/honk-core.lock`. If no process holds it, the command reports `no running honk-core instance` and exits non-zero; a foreground `--mock-ebpf` process does not hold that lock. The command only delivers the signal: it does not prove that the candidate configuration passed validation.

| Task | systemd | OpenWrt procd |
| --- | --- | --- |
| Start | `sudo systemctl start honk-core` | `/etc/init.d/honk-core start` |
| Reload configuration | `sudo systemctl reload honk-core` | `/etc/init.d/honk-core reload` |
| Restart | `sudo systemctl restart honk-core` | `/etc/init.d/honk-core restart` |
| Stop | `sudo systemctl stop honk-core` | `/etc/init.d/honk-core stop` |
| Disable startup at boot | `sudo systemctl disable honk-core` | `/etc/init.d/honk-core disable` |

Disabling startup at boot does not stop a running service. To keep honk stopped after a reboot, run both stop and disable.

Restart honk after changing the datapath backend or device setup (LAN/WAN/Host lists, `xsk`, `workers`, `dns_projection`, TUN settings). Changes to TC interface settings, TPROXY, `data_dir`, NFQUEUE, DNS bind, the Clash API listener/secret, cache, and other process-scoped fields also need a restart. On TC, interface appearance or disappearance needs no reload.

Stop normally with:

```shell
sudo systemctl stop honk-core
```

Do not use `kill -9` for routine shutdown. honk closes datapath admission, fences NFQUEUE, then removes hooks and links. Only one real datapath instance may run on a host; `/run/honk-core.lock` prevents fixed-resource conflicts.

## Kernel prerequisites and runtime details

### Kernel version

```shell
uname -r
```

- Only Linux is supported. The real transparent datapath must run as `root`.
- The TC backend requires Linux `6.12+`: compiled routing needs synchronous map-in-map publication, and honk rejects older kernels before loading its TC eBPF objects.
- `netkit` is optional. honk falls back to veth when the kernel does not support it. XDP physical capture needs `CONFIG_XDP_SOCKETS`; TUN needs `/dev/net/tun` (`CONFIG_TUN`).

### Kernel configuration

Desktop and server distributions usually enable the required features. Check them explicitly on minimal systems such as OpenWrt, Armbian, and VyOS. Display the current kernel configuration with:

```shell
zcat /proc/config.gz 2>/dev/null || cat /boot/config-$(uname -r)
```

The TC backend needs at least these kernel options:

```text
CONFIG_BPF=y
CONFIG_BPF_SYSCALL=y
CONFIG_BPF_JIT=y
CONFIG_CGROUP_BPF=y
CONFIG_NET_SCHED=y
CONFIG_NET_CLS_ACT=y
CONFIG_NET_XGRESS=y
CONFIG_NET_NS=y
```

The TCX backend needs `CONFIG_NET_XGRESS`. `CONFIG_NET_CLS_ACT` selects that hidden option, not legacy `CONFIG_NET_CLS_BPF` or `CONFIG_NET_SCH_INGRESS`. XDP auxiliary LANs and Host egress also use TCX. See [hook and qdisc ownership](./design/datapath.md#interface-hook-sets).

On XDP/TUN, omitting `global.nfqueue_enable` disables it with one `datapath-nfqueue-auto-disabled` Info. Explicit `false` emits no such notice. An explicit `true` in either the global or the deprecated experimental setting is rejected, even if the other is `false`. TC enables held-first-packet UDP by default and needs:

```text
CONFIG_NF_TABLES=y|m
CONFIG_NF_TABLES_INET=y|m
CONFIG_NFT_CT=y|m
CONFIG_NFT_QUEUE=y|m
CONFIG_NETFILTER_NETLINK_QUEUE=y|m
```

honk relies on kernel module autoloading for `nfnetlink_queue` and `nft_queue`. On a system with autoloading disabled, load both with `modprobe` and list them in `/etc/modules-load.d/`.

The TC backend requires cgroup v2 with `CONFIG_CGROUP_BPF` and attaches socket-identity hooks and the TCP `sock_ops` program `honk_tcp_passive` to the root cgroup. Startup fails if either is unavailable. A legacy program with flags=0 that occupies the root cgroup's `sock_ops` slot also prevents startup, even one attached with `bpftool cgroup attach`. XDP Host process-name rules require cgroup2 root capture; TUN `host_facts` uses the same root cgroup2 socket identity.

`honk_tcp_passive` receives every host TCP `sock_ops` callback, several per connection. It returns immediately for sockets outside honk's namespace. TCP ownership proof needs no in-kernel BTF, ftrace, or built-in IPv6 support; an external raw BTF file is enough.

For the TC backend, startup loads raw BTF for its target and for the process-name and receive-trace offsets. It selects the file in this order. XDP capture, XDP Host and TUN `host_facts` instead read the running kernel's `/sys/kernel/btf/vmlinux` and any required module BTF (`nf_conntrack`, `tun`) directly; `HONK_VMLINUX_BTF` applies only to the TC loader.

1. The file specified by `HONK_VMLINUX_BTF`.
2. `/sys/kernel/btf/vmlinux` when no override is set.
3. `/usr/lib/debug/boot/vmlinux` when the preceding default path is unreadable. OpenWrt's `vmlinux-btf` package installs this file.

On TC, the optional native UDP receive-trace fallback attaches fentry/fexit programs only with the native API attached and `native_api.record_flows` enabled. It runs when UDP receive-priority ancillary metadata is unavailable, requires the in-kernel BTF and ftrace (`HONK_VMLINUX_BTF` does not substitute), and degrades without them:

```text
CONFIG_DEBUG_INFO_BTF=y
CONFIG_FUNCTION_TRACER=y
CONFIG_DYNAMIC_FTRACE=y
```

A missing or incompatible `udp_recvmsg` or `udpv6_recvmsg` hook disables the fallback for that socket family only. Both families require the shared `__skb_recv_udp` hook. honk does not retry a partial or failed fallback attachment when it reloads a listener. Restart honk after changing kernel or BTF support. See [receive-trace ownership](./design/control-plane.md#startup-and-shutdown).

### bpffs

Pin TC and TUN `host_facts` eBPF maps on bpffs, not an ordinary directory:

```shell
sudo install -d -m 0755 /sys/fs/bpf
mountpoint -q /sys/fs/bpf || sudo mount -t bpf bpf /sys/fs/bpf
mountpoint /sys/fs/bpf
```

If the system does not mount bpffs automatically, add this entry to `/etc/fstab`:

```fstab
bpf /sys/fs/bpf bpf defaults 0 0
```

## Unprivileged development

`--mock-ebpf` can exercise configuration, API, DNS, and userspace outbounds, but it never intercepts real traffic.

Save this configuration as `/tmp/honk.dae`:

```dae
global {
    data_dir: '/tmp/honk'
    nfqueue_enable: false
    preconnect_node_count: 0
    udp_warm_node_count: 0
}

routing {
    fallback: direct
}
```

```shell
cargo run --release -p honk-core -- \
  --config /tmp/honk.dae --mock-ebpf
```

## Current capabilities and limitations

- Outbounds include Direct, Block, SOCKS5, Shadowsocks/2022, Trojan, AnyTLS, Hysteria2, TUIC, Juicity, VMess, VLESS, and WireGuard. [Proxy chains](reference/nodes.md#proxy-chains) dial two to four supported nodes in order; later hops need tunneled dial support, and UDP chains need an eligible prefix and exit.
- UDP: Direct, SOCKS5, Shadowsocks, Trojan, AnyTLS, Hysteria2, TUIC, Juicity, VMess with explicit UoT v2, VLESS with its packet permission enabled, and WireGuard for numeric targets inside `wg_allowed_ips`. VLESS fallback encoding and multiplex carrier are independent choices. See the [VLESS node reference](reference/nodes.md#vless-udp-and-multiplexing).
- Groups: Selector, URLTest, LoadBalance, Fallback, and Score.
- DNS upstreams: UDP, TCP, DoT, DoH, DoH3, and DoQ, optionally through a node or group.
- `direct` and `block` are built-in nodes and must not be redeclared.
- On TC, `nfqueue_enable` defaults to enabled, always uses queue 320, and exclusively owns `inet honk_nfqueue` / `udp_decision`. Firewall managers in the same network namespace must not modify those objects.
- In a plain build with neither `legacy-tc` nor `packet-ebpf`, TC uses the mock backend and does not intercept traffic; a packet-only build rejects TC. `ebpf` enables TC, NFQUEUE, XDP and TUN. Physical XDP and plain TUN also run without `packet-ebpf`; XDP Host egress and TUN `host_facts` require it (`ebpf` includes it).
- Native VMess UDP (`CMD_UDP` or XUDP), a rootless datapath, and non-Linux platforms are not currently supported.

## Troubleshooting

| Symptom | Action |
| --- | --- |
| `bpf-linker` is missing | Install it as shown in [Build from source](#build-from-source) and add Cargo's bin directory to PATH. |
| `no BTF parsed for object` | Clear `RUSTFLAGS` and `CARGO_ENCODED_RUSTFLAGS`, rebuild the eBPF object, and confirm `.BTF` with `readelf`. |
| The kernel or verifier rejects compiled routing | Use Linux `6.12+` with BPF/BTF and freplace support. Keep the full verifier log and the generated rule attribution; do not bypass the startup failure. |
| Pinning a map returns `Invalid argument` | `/sys/fs/bpf` is not bpffs; mount it as shown in [bpffs](#bpffs). |
| Mock mode starts but traffic bypasses honk | This is expected. Build with the `ebpf` feature and run as root. |
| NFQUEUE is disabled or queue 320 is busy | Check nftables/NFQUEUE kernel support, the queue owner, and stale honk instances. Set `nfqueue_enable: false` only when staging is intentionally unnecessary. |
| Traffic fails after stopping OpenWrt's firewall | Stopping the firewall can remove honk's `inet honk_nfqueue` table and `udp_decision` chain. Start the firewall again, then restart the honk service. The firewall manager must leave both objects intact while honk runs. |
| The NFQUEUE startup warning says `nfnetlink_queue is unavailable; the module may need loading` | The kernel could not load the module. Run `modprobe nfnetlink_queue nft_queue` and list both in `/etc/modules-load.d/`; if the module is missing, enable `CONFIG_NETFILTER_NETLINK_QUEUE`. |
| LAN traffic is not intercepted | `lan_interface` is empty or names the wrong interface. honk does not substitute `lo`. If the interface is named correctly, see the next row. |
| `GET /runtime` shows an `interface_binding` degradation | A configured interface is not bound yet; the logs name it. `pending`: it does not exist or an `auto` entry has no IPv4 default route. `unsupported_type`: the link type is refused (for example `lo`, a VRF device or `dae0`); name a supported interface or a member. `attach_failed`: the TCX link could not be created, updated or verified; see the warning in the logs. See the [native API reference](./reference/api.md#native-api) for interface-state fields. |
| On a single-arm gateway, clients bypass honk or forwarded traffic is dropped | Set `send_redirects` to `0` for `all` and the LAN interface, and `net.ipv4.conf.all.rp_filter` to `0`. See [Single-arm gateways](#single-arm-gateways); if direct traffic still fails, see [Direct traffic fails](#direct-traffic-fails). |
| VLESS/VMess reports `No handler for protocol` | The build lacks `rprx`; use the default features or add `rprx` explicitly. |
| A Geo rule fails to load | Put `geoip.dat`/`geosite.dat` in the configured `data_dir`, or verify the documented legacy/share search locations; remove unused Geo rules if not needed. |
| XDP rejects startup (`xsk` bind, default route, or TC interfaces) | Set `xsk: auto` (or `xsk: copy`) if the NIC lacks AF_XDP zero-copy, leave `global.lan_interface`/`wan_interface` unset, set `nfqueue_enable: false`, and put default-route host egress in `xdp.host` instead of `xdp.wan`. |
| IPv4 TUN rejects startup on `rp_filter` | Set `net.ipv4.conf.all.rp_filter` to `0` or `2` (strict `1` rejects IPv4 TUN startup), set `nfqueue_enable: false`, and leave `global.lan_interface`/`wan_interface` unset. |
| A GNU binary does not execute on VyOS or a minimal system | Use the musl release for the same architecture. |

## Further reading

- [Quick migration guide](../migration/en/quick-migration.md)
- [Configuration guide](configuration.md)
- [Global configuration](reference/global.md)
- [Nodes and protocols](reference/nodes.md)
- [Subscriptions](reference/subscription.md)
- [Group policies](reference/groups.md)
- [Routing rules](reference/routing.md)
- [DNS configuration](reference/dns.md)
- [CLI](reference/cli.md)
- [Architecture overview](design/overview.md)

## Contributor appendix: check parser changes

This section is for contributors modifying honk's configuration parser or CI gates; users deploying honk can skip it.

From the repository root, run `just parser-ci` with the pinned stable Rust compiler, Go 1.26 or newer, Python 3.11 or newer, and network access. Case instructions are in `crates/honk-config/conformance/README.md`; oracle and licence details are in `tools/dae-parse/README.md`.

The command performs these checks in order:

1. Build the pinned dae oracle.
2. Fetch upstream examples and verify their manifest SHA256 values.
3. Compare decoded structure and recorded dialect differences.
4. Replay saved fuzz inputs.

With Cargo dependencies cached, `just fuzz-replay` needs only stable Rust. It uses the same assertions as the fuzz targets. A replay failure prints the input path; a hung input fails after five seconds.

The `parser` CI lane runs when configuration code, the oracle, fuzz inputs, corpus source documents or their build inputs change. It also runs with `ci:full`. Ordinary workspace commands enable neither `conformance` nor `fuzz-checks`, so they require neither Go nor nightly.

On a pull request, the `ebpf` lane runs the real-kernel VM gate on the Linux 6.12 floor kernel when eBPF, XDP, datapath, netstack, routing or the `honk-dns` crate changes, or with `ci:ebpf` or `ci:full`. `ci:full` also runs it on the recent kernel, and a push to main runs both. The `ebpf-build` lane compiles the test binaries once, and two VMs per kernel share the gates. A failing gate does not stop the others, so one run shows every failure; the job summary lists each gate's result and time.

The weekly fuzz job uses:

| Setting | Value |
| --- | --- |
| Rust channel | Nightly pinned in `crates/honk-ebpf/rust-toolchain.toml` |
| cargo-fuzz version | Pinned in `.github/ci/pins.env` |
| Targets | `document`, `share_link`, `lexer` |
| Duration and concurrency | 480 seconds per target, two workers |
| Uploaded artifacts | Findings and corpus files |

Place a retained finding under `fuzz/artifacts/<target>/` to replay it on stable. Sanitizer-only findings still require the nightly fuzz target.
