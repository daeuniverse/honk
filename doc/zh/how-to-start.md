# honk 快速上手

安装、配置并启动 honk。honk 是 Linux 上的实验性透明代理引擎。

> 注意
>
> honk 仍处于 alpha 阶段。默认的真实 TC 后端会加载 eBPF、挂接 TC/cgroup hook、创建 `dae0`/`daens`、调整 sysctl，默认还占用 NFQUEUE 320。首次部署时请保留一条带外管理通道。

## 30 秒选定数据路径

先按你的网络拓扑选定一个数据路径后端，再直接跳到[安装](#安装)和[最小配置](#最小配置)。

| 拓扑场景 | 后端 | 最小配置要点 | 关键前提与注意事项 |
| --- | --- | --- | --- |
| **Linux 本机（仅代理本机流量）** | TC（默认） | 省略 `datapath`；设置 `global.wan_interface: auto`（省略 `lan_interface`，绝不写 `lo`） | Linux `6.12+`、`ebpf` 构建、cgroup v2、已挂载 `bpffs`。 |
| **Linux 路由器 / 旁路由（LAN + 本机）** | TC（默认） | 省略 `datapath`；设置 `global.wan_interface: auto` 和 `global.lan_interface: br-lan` | 同上 + NFQUEUE（`nf_tables` + `nfnetlink_queue`）。为路由器管理流量显式配置 `direct(must)`；不支持单臂网关。 |
| **XDP 网关（LAN + 可选 Host）** | `datapath.xdp` | `global.nfqueue_enable: false` + `datapath.xdp`（`lan: eth1`，可选 `host: eth0`、`xsk: auto`、可选辅助 L3 LAN `wg0?`） | 需要 `CONFIG_XDP_SOCKETS`（`host` 需要 `ebpf`/`packet-ebpf`）。保持 `global.lan_interface`/`wan_interface` 为空；`xdp.lan`/`xdp.wan` 不能有默认路由；`xsk` 默认强制 `zerocopy`（网卡不支持零拷贝时改用 `auto`/`copy`）。 |
| **仅 XDP Host（本机出口代理）** | `datapath.xdp` | `global.nfqueue_enable: false` + `datapath.xdp`（仅 `host: eth0`） | 需要 `ebpf`/`packet-ebpf` 构建、根 cgroup v2 捕获、默认 `workers: 1`。保持 `global.lan_interface`/`wan_interface` 为空；不需要物理 XDP 队列。 |
| **TUN 端点（策略路由三层捕获）** | `datapath.tun` | `global.nfqueue_enable: false` + `datapath.tun`（`name`、`address4`/`address6`、`table`、`rule_priority`、`capture`） | 需要 `/dev/net/tun`。IPv4 要求 `net.ipv4.conf.all.rp_filter` 为 `0` 或 `2`（严格模式 `1` 会拒绝启动）。保持 `global.lan_interface`/`wan_interface` 为空；`pname()` 需要 `host_facts: true`、`queues: 1` 和 `packet-ebpf`；不支持 `mac()` 和非零 mark。 |

完整后端契约见[捕获后端选择](./reference/global.md#捕获后端选择)，也可直接跳到下方的 [XDP](#xdp-网关与-host-出口) 和 [TUN](#tun-端点) 起步示例。

> **从 `dae` 或旧版 `honk` 迁移？**
>
> 请先阅读[快速迁移指南](../migration/zh/quick-migration.md)。该指南汇总了 `dae` 语法与路由差异、旧版平铺 `datapath` 到嵌套 `tc`/`xdp`/`tun` 子块、旧版 DNS 到 DNS v2、`policy: honk`/`min` 到 `score`、`vless_mode` 移除以及 `--store db` 恢复步骤。

## 运行前提

- **Linux 内核**：仅支持 Linux。默认 TC 后端要求 Linux `6.12+`（含 eBPF、TCX、cgroup v2 及已挂载在 `/sys/fs/bpf` 的 `bpffs`）；物理 XDP 需要 `CONFIG_XDP_SOCKETS`；TUN 需要 `/dev/net/tun`（`CONFIG_TUN`）。
- **权限**：真实透明代理数据路径必须以 `root` 运行（需要 `CAP_BPF`、`CAP_NET_ADMIN` 及网络命名空间、挂载、sysctl 权限）。无需拦截真实流量的无 root 测试见[无 root 开发](#无-root-开发)。
- **Geo 数据（可选）**：只有规则引用 `geosite:` 或 `geoip:` 时才需要 `geosite.dat` 和 `geoip.dat`；见 [GeoIP 和 Geosite](#geoip-和-geosite)。

完整的内核编译选项、NFQUEUE 模块、`sock_ops` 与 BTF 查找顺序、UDP 接收追踪回退和 `bpffs` 挂载说明（OpenWrt、Armbian、VyOS 等精简系统尤其需要核对）见[内核前提与运行细节](#内核前提与运行细节)。

## 安装

### 预编译二进制

从 [GitHub Releases](https://github.com/daeuniverse/honk/releases) 下载与设备架构匹配的包。每个包名都以变体后缀结尾；旧版本的 full 构建没有后缀：

| 变体 | 包后缀 | Release 标签 | 内容 |
|---|---|---|---|
| full | `-full` | `fullapi` | Clash API、原生 API 与内嵌 doona UI；平台为 `x86_64` 和 `aarch64`，libc 为 gnu 和 musl |
| clash-api | `-clash-api` | `clashapi` | 仅 Clash API；不含原生 API 与内嵌 UI，只发布 musl 包 |
| native-api | `-native-api` | `nativeapi` | 仅原生 API；不含 Clash API 与内嵌 UI，只发布 musl 包 |

musl 包是静态二进制，适合网关部署。GNU 版本在 glibc 较旧的主机上启动时会报缺少 `GLIBC_*` 版本；改用同架构的 musl 版本。

| 内存分配器变体 | 发布标签 | 适用场景 |
| --- | --- | --- |
| 无 `-stock` 后缀：jemalloc | `jemalloc` | 优先考虑吞吐。 |
| `-stock`：系统内存分配器 | `stockalloc` | 更关注 RSS 峰值的小内存设备。 |

每个发布版本的 Downloads 一节按 `{allocator}-{API}-{arch}-{libc}` 标签列出全部归档。

精简变体一律 fail-closed。在 `-clash-api` 上启用 `experimental.native_api` 会启动失败；没有 `native-ui` 却设置 `ui: embedded` 或 `ui: embedded-lite`，同样会失败。`--store db` 和原生配置管理需要 `native-api`。`embedded-lite` 选择更轻量的 doona lite 预览版。

```shell
pkg=honk-core-<version>-<target>-full   # 或按下载的包改为 -stock-full、-clash-api、-stock-native-api 等
awk -v file="$pkg.tar.gz" '$2 == file' SHA256SUMS | sha256sum -c -   # SHA256SUMS 从同一个 release 下载
tar -xzf "$pkg.tar.gz"
sudo install -m 0755 "$pkg/honk-core" /usr/local/bin/honk-core
honk-core --version
```

装有 GitHub CLI 时，还可以用 `gh attestation verify "$pkg.tar.gz" -R daeuniverse/honk` 确认该包由本仓库的发布工作流构建。

发布二进制已内嵌 eBPF 目标文件，不需要单独安装 `honk-ebpf`。运行时也不会调用 `ip`、`nft`、`iptables` 或 `nsenter` 子进程。

### 发行版软件包

正式版本还附带 `x86_64` 与 `aarch64` 静态 musl full 构建的软件包：Debian 和 Ubuntu 用 `.deb`，Fedora 和 RHEL 用 `.rpm`，Arch Linux 用 `.pkg.tar.zst`。软件包会安装 `/usr/bin/honk-core`、`honk-core.service` 和 `/etc/honk/example.dae`，因此不需要再按[使用 systemd 运行](#使用-systemd-运行)操作。

```shell
sudo apt install ./honk-core-<version>-x86_64.deb       # Debian、Ubuntu
sudo dnf install ./honk-core-<version>-x86_64.rpm       # Fedora、RHEL
sudo pacman -U ./honk-core-<version>-x86_64.pkg.tar.zst # Arch Linux
sudo install -m 0600 /etc/honk/example.dae /etc/honk/config.dae # 然后按需修改
sudo systemctl enable --now honk-core
```

升级软件包会重启正在运行的 `honk-core.service`，卸载软件包会停止并禁用该服务。honk 与 dae 挂接到同一批网卡上，不能同时运行：该服务声明了 `Conflicts=dae.service`，启动其中一个就会停止另一个。从 dae 切换过来时，还要执行 `sudo systemctl disable dae`，避免 dae 开机自启。

### OpenWrt

[daeuniverse feed](https://daeuniverse.org/openwrt/) 支持 OpenWrt 和 ImmortalWrt 25.12 及更新版本。它提供后端软件包 `honk` 和 LuCI 应用 `luci-app-honk`；自带服务脚本是 `/etc/init.d/honk`，数据目录是 `/etc/honk/data`。按 feed 的说明启用和升级，不要再创建第二个服务。

```shell
apk add honk@daeuniverse luci-app-honk@daeuniverse
/etc/init.d/honk enable
/etc/init.d/honk start
```

honk 需要 Linux `6.12+`。官方 OpenWrt 镜像还要安装 `vmlinux-btf` 软件包。

没有 feed 时，把 musl 发布版本安装到 `/usr/bin/honk-core`，再把 `global.data_dir` 设为持久目录：

```shell
install -m 0755 honk-core /usr/bin/honk-core
/usr/bin/honk-core --version
```

```dae
global {
    data_dir: '/etc/honk/data'
}
```

OpenWrt 的 `/var` 是易失的：配置放在 `/etc/honk/`，数据目录放在 `/etc/honk/data`。本页其余部分使用 `/usr/local/bin/honk-core` 和 `/var/lib/honk`，在 OpenWrt 上换成这两个路径。

apk 会把从文件安装的软件包固定在 `/etc/apk/world` 中。软件仓库出现另一个版本后，所有 `apk add` 都会失败并报 `breaks: world[...]`，即使安装的是无关工具。改用 feed 时执行 `apk add honk@daeuniverse`，并在同一条命令里列出其他软件包；要保留本地构建，就在同一条命令里再次写出该文件。

### 从源码构建

编译带真实 eBPF 的源码版本需要下面这些工具：

- 根目录 `rust-toolchain.toml` 中固定的 Rust stable，含 `rustfmt` 和 `clippy`；
- `crates/honk-ebpf/rust-toolchain.toml` 中固定的 nightly，含 `rust-src` 和 `llvm-tools`；
- `.github/ci/pins.env` 中固定的 `bpf-linker` 版本；
- C/C++ 工具链、CMake、Clang、LLVM、libclang、libbpf 头文件、binutils、pkg-config 和 Git；
- 能访问 crates.io 和 GitHub 的网络。

Debian/Ubuntu：

```shell
sudo apt-get update
sudo apt-get install -y \
  build-essential clang llvm libbpf-dev pkg-config \
  cmake libclang-dev binutils git curl ca-certificates
```

Arch Linux/CachyOS：

```shell
sudo pacman -S --needed \
  base-devel clang llvm libbpf cmake pkgconf git curl ca-certificates
```

克隆仓库，然后安装仓库指定的 Rust 工具链：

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

构建当前 `main` 及已校验的 eBPF 对象：

```shell
# 构建引擎；build.rs 会嵌入已校验的对象。
cargo build --release -p honk-core --features ebpf
sudo install -m 0755 target/release/honk-core /usr/local/bin/honk-core

# 可选：先预构建并校验 TC、Host 和 TUN 对象。
just build-ebpf                 # legacy-tc profile
just build-ebpf packet-ebpf     # packet-only profile
# 不使用 just 时：
sh ci/ebpf-objects.sh build legacy-tc
sh ci/ebpf-objects.sh build packet-ebpf
```

`build.rs` 会运行 `ci/ebpf-objects.sh embed`，用固定的 nightly 编译器重建缺失或过期的对象，并校验 `.BTF` 和对象收据。脚本会清除继承的 `RUSTFLAGS`、
`CARGO_ENCODED_RUSTFLAGS` 和 `CARGO_PROFILE_*` 覆盖；不要改用 `crates/honk-ebpf` 里直接运行 `cargo build` 的方式取代这个流程。

## 最小配置

先用仅直连的 TC 配置确认数据路径能正常启动，再加入订阅或代理节点。在 TC 上，`lan_interface` 拦截从局域网进入网关的转发流量，`wan_interface` 拦截本机发起的流量（`wan_interface: auto` 跟随最低 metric 的 IPv4 默认路由）：

- 只配置 LAN：只代理转发流量。
- 只配置 WAN：只代理本机流量（删除 `lan_interface`）。
- 两者都配置：同时代理转发和本机流量。

把 `br-lan` 替换为客户端流量实际进入的 LAN 接口。要改用 XDP 或 TUN 而不是 TC，请看下方的 [XDP 网关与 Host 出口](#xdp-网关与-host-出口)、[TUN 端点](#tun-端点)与 [`datapath`](./reference/global.md#捕获后端选择)。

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

安装配置：

```shell
sudo install -d -m 0700 /etc/honk /var/lib/honk
sudo install -m 0600 /path/to/config.dae /etc/honk/config.dae
```

默认运行时根目录是 `/var/lib/honk`。旧根目录 `/var/share/honk` 里的资源仍可按各路径规则继续使用；旧缓存和订阅导入会把符合条件的状态复制到 `state/honk.db`。自定义 `data_dir` 也遵循同样的回退顺序。缓存、订阅存储、ECH/UI 和其他只读依赖如果是相对路径，会依次在 `global.data_dir` 选定的运行时目录、`/var/share/honk` 和调用方的旧位置查找，取第一个存在的。相对日志只在该运行时目录下创建，不会写到配置文件所在目录。

前台启动：

```shell
sudo /usr/local/bin/honk-core --config /etc/honk/config.dae
```

honk 不提供 OpenRC 服务脚本。OpenRC 主机用这条前台命令完成首次登录；Ctrl+C 停止进程，命令不会设置开机启动。启动服务包装前要先停掉前台进程。

日志出现 `honk-core is running` 后，先用真实 LAN 客户端确认能上网，再添加节点、订阅、代理组、路由和 DNS。按下面几步换成最小代理配置：

1. 保留仅直连配置的 `global` 小节。
2. 添加示例中的 `node` 和 `group` 小节。
3. 将整个 `routing { fallback: direct }` 小节替换为 `routing { fallback: proxy }`。不要追加第二个 `routing` 小节。
4. 将示例地址和凭据替换为真实节点的信息。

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

> **生产环境推荐的代理组策略**
>
> 上面的最小示例为了兼容上游 `dae` 语法使用了 `policy: fixed(0)`（等价于 `selector`）。实际多节点部署时，自动选路组推荐使用 `policy: score`（Score v2，基于真实 TCP/UDP 流量健康与探测自动选路，无需调参），手动切换组使用 `policy: selector`（可配 `default:`）。详见[分组策略](./reference/groups.md#策略)与 [Score 策略](./reference/groups.md#score-策略)。

代理服务器使用域名时，应在 `global` 中配置独立 bootstrap resolver，避免 DNS 自拦截：

```dae
bootstrap_resolver: '1.1.1.1:53'
```

完整配置方法见[中文配置指南](configuration.md)。仓库根目录还提供三份可直接改用的模板（部署前请替换其中的示例网卡、节点与凭据）：

- `config.min.dae`：最小 TC / `--mock-ebpf` 起步配置（兼容上游 `dae` 语法）。
- `config.dae`：现代英文生产模板，包含 Score v2（`policy: score`）、DNS v2（`cache {}`、`resolver {}`、扁平 `routing {}`）及 Clash/原生 API 示例（发行版软件包也会把它安装到 `/etc/honk/example.dae`）。
- `example.dae`：带详细中文注释的配置模板，涵盖数据路径选择、协议、Score v2 与 DNS v2。

### XDP 网关与 Host 出口

改用 Linux XDP 后端而非 TC 时，关闭 NFQUEUE（XDP 拒绝 `true`），保持 `global.lan_interface` 和 `global.wan_interface` 为空，并声明 `datapath { xdp { ... } }`：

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

- 将 `eth1` 替换为物理 LAN 接口，`eth0` 替换为路由器自身的出口网卡（`host` 需要含 `ebpf` 或 `packet-ebpf` 的构建）。切勿把存在默认路由的网卡放进 `xdp.lan` 或 `xdp.wan`。
- 单台 Linux 主机只需**仅 XDP Host**（不捕获物理 LAN）时，去掉 `lan: eth1`，只保留 `host: eth0`。
- 若要在物理 LAN 之外同时捕获可选的 WireGuard 或裸 IP 辅助 LAN，用 `?` 标记，例如 `lan: eth1, wg0?`。
- 省略 `xsk` 默认强制 `zerocopy`；虚拟网卡或不支持 AF_XDP 零拷贝的驱动请保留 `xsk: auto`（或 `xsk: copy`）。
- 把 `fallback` 切换到代理组之前，请先加上显式本地直连规则（如 `dip(geoip: private) && !dport(53) -> direct(must)`）。详见[捕获后端选择](./reference/global.md#捕获后端选择)。

### TUN 端点

要使用基于策略路由的 Linux TUN 而非 TC 或 XDP，请先确认 `net.ipv4.conf.all.rp_filter` 为 `0` 或 `2`（严格模式 `1` 会拒绝 IPv4 TUN 启动），设置 `nfqueue_enable: false`，保持 `global.lan_interface` 和 `global.wan_interface` 为空，并声明 `datapath { tun { ... } }`：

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

- 纯 IPv4 主机删除 `address6` 和 `::/0` 即可。
- `rule_priority: 10000` 会保留五个连续的 RPDB 优先级（`10000`–`10004`），它们必须均未被占用。
- 在 TUN 上使用 `pname(...)` 进程名规则需要添加 `host_facts: true`（要求 `queues: 1` 和 `packet-ebpf`/`ebpf` 构建）。TUN 不支持 `mac()` 规则和非零路由 mark。详见 [Linux TUN Endpoint](./reference/global.md#linux-tun-endpoint)。

### DNS v2

新配置推荐使用 honk 的 DNS v2 管线（`cache {}` + 扁平 `routing {}`，以及可选的 `resolver {}` 和 `node_host {}`）。下面的起步配置需配合 `global { bootstrap_resolver: '223.5.5.5:53' }`、已声明的 `proxy` 组以及 `geosite.dat`：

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

切勿把扁平 `routing {}` 与旧版 `request {}`/`response {}` 混用，也不要把 `cache {}` 与旧版 `optimistic_cache*`/`max_cache_size` 标量混用（跨 `include` 文件同样不允许）。带竞速/回退与防污染分流（`accept: resp_ip(geoip: cn)`）的完整示例见[中文配置指南](configuration.md)、`config.dae`、`example.dae` 和 [DNS 解析器管线](./reference/dns.md#解析器管线)。

### 独立 LAN 接口的旁路由

这种旁路由拓扑受 honk 支持：`lan_interface` 面向客户端，WAN 出口由另一台主路由承担。把 `lan_interface` 设为面向客户端的接口，并在每个客户端上、或在主路由的 DHCP 设置里，把客户端网关和 DNS 服务器指向旁路由的 LAN 地址。

```dae
global {
    lan_interface: br-lan
    wan_interface: auto
}
```

`lan_interface: auto` 不会选中 LAN：它选择的是 IPv4 默认路由 metric 最低的接口，通常就是 WAN。要明确写出 LAN 接口。

这种部署有独立的 LAN 接口，受 honk 支持。下一节的[单臂网关](#单臂网关)把 LAN 和 WAN 放在同一个接口或网桥上（俗称“单网口旁路由”），honk 不支持那种部署。

### 单臂网关

<a id="旁路由"></a>

honk 不支持这种部署，相关的提问和问题报告不予答复。

单臂网关（常俗称“单网口旁路由”）把 `lan_interface` 和 WAN 放在同一个接口或网桥上：客户端把 honk 主机设为网关，主机再从同一接口把流量转给上游路由器。这类主机要设置下面三个内核参数。honk 不会自己设置，`auto_config_kernel_parameter` 也不改这三项，见[全局配置参考](reference/global.md)。

- 开启 `send_redirects` 时，内核会向客户端发 ICMP 重定向，让客户端把流量直接发给上游路由器，流量就绕过了 honk。`all` 和接口的值只要有一个是 `1`，内核就会发重定向，所以两者都要设为 `0`。
- honk 只把第一个已绑定 LAN 接口的 `rp_filter` 设为 `0`，但内核取 `all` 和接口两者中较大的值，所以 `all` 上的 `1` 或 `2` 会覆盖这个设置。要把 `all` 设为 `0`。

把 `br-lan` 替换为 `lan_interface` 中的接口名，然后加载该文件：

```shell
sudo tee /etc/sysctl.d/60-honk-single-arm.conf <<'EOF'
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.br-lan.send_redirects = 0
net.ipv4.conf.all.rp_filter = 0
EOF
sudo sysctl -p /etc/sysctl.d/60-honk-single-arm.conf
```

该文件在每次开机时也会生效。检查取值，三项均应为 `0`：

```shell
sysctl net.ipv4.conf.all.send_redirects net.ipv4.conf.br-lan.send_redirects net.ipv4.conf.all.rp_filter
```

收到过重定向的客户端可能还会用学到的路由一段时间，测试前先让它重新连一次网络。

#### 直连流量不通

症状是客户端能打开走代理的网站，打不开直连的网站，`ping` 也不通，而 honk 主机本身访问正常。走代理的 TCP 和 UDP 由 honk 在主机上接管，再由主机另建连接；直连流量和 ICMP 则由主机转发，因此丢弃转发流量的防火墙只影响后者。以下两种防火墙设置会造成这种情况。

Docker 通常会把 iptables `FORWARD` 链的默认策略设为 `DROP`，所有转发流量都会被丢弃。先检查默认策略，如果第一条命令输出 `-P FORWARD DROP`，就在 Docker 的 `DOCKER-USER` 链中放行从 LAN 接口进出的流量：

```shell
sudo iptables -S FORWARD | head -1
sudo iptables -I DOCKER-USER -i br-lan -o br-lan -j ACCEPT
```

另一些防火墙会丢弃连接跟踪标记为 `INVALID` 的数据包，OpenWrt 的默认区域就是这样。上游路由器和客户端在同一网段，会直接回复客户端，于是主机只看到直连连接的一个方向，连接跟踪就会把这条连接后续的数据包标成 `INVALID`。给转发流量做地址伪装后，回复会经主机返回；代价是上游路由器把所有客户端都看成主机的地址：

```shell
sudo iptables -t nat -A POSTROUTING -o br-lan -j MASQUERADE
```

OpenWrt 上改为在 LAN 区域开启 IP 动态伪装。以上 iptables 规则重启后都会失效，请把需要的那条写入主机的防火墙配置。

### 网页界面与 API

把下面任意一种配置加入配置文件，然后重启 honk。这些示例只监听本机地址；其他字段和反向代理要求见 [experimental 参考](reference/experimental.md)。

doona 通过原生 API 提供。下例使用内嵌界面的 `full` 发布版本；构建时启用 `native-api` 的版本也可以用单独安装的 doona 目录，把 `ui` 设为该目录的路径即可。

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

启动后打开 `http://127.0.0.1:9527/ui/`。

- `enabled` 启用原生 API listener；`listen` 指定监听地址和端口。
- `password_auth` 启用密码登录。按 doona 手册的[首次登录](https://daeuniverse.org/doona/first-sign-in)创建管理员账号；账号保存在 `data_dir` 下的 `state/honk.db` 里，不在配置文件中。
- `config_write` 允许通过认证的用户写入配置并 reload。含 listener 凭据的源文件不能整源替换，但仍可编辑其中的组、节点和 provider。
- `ui: 'embedded'` 提供二进制程序内嵌的标准版 doona，启动时不下载面板。

doona lite 是更轻量的预览版，构建要求、访问地址和登录步骤与上面的内嵌示例相同。用下面的配置替换标准版 doona 配置：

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

Clash 面板要通过 Clash API 访问。使用启用了 `clash-api` 的构建，例如 `full` 或 `clash-api` 发布版本，并把 secret 换成一个足够长的随机字符串：

```dae
experimental {
    clash_api {
        external_controller: '127.0.0.1:9090'
        external_ui: 'zashboard'
        secret: '<a long random string>'
    }
}
```

`external_controller` 启用 Clash listener，`external_ui` 指定面板目录。首次启动时如果目录不存在或为空，honk 会下载 zashboard。打开 `http://127.0.0.1:9090/ui/`，在面板里填入配置的 `secret` 连接 API。API 用它认证，静态界面文件不需要认证就能访问。

同时包含两种 API feature 的构建可以一起运行，例如 `full`。把 `native_api` 和 `clash_api` 并排写在同一个 `experimental` 小节里，各自使用不同的监听端口。

### GeoIP 和 Geosite

只有配置引用 `geoip:` 或 `geosite:` 时才需要下载：

```shell
sudo curl -fL --retry 3 -o /var/lib/honk/geosite.dat \
  https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat
sudo curl -fL --retry 3 -o /var/lib/honk/geoip.dat \
  https://github.com/v2fly/geoip/releases/latest/download/geoip.dat
```

引擎按以下顺序选择第一个已存在的普通文件：

1. `$DAE_LOCATION_ASSET/<name>`
2. `<data_dir>/<name>`
3. `/var/share/honk/<name>`
4. `./<name>`
5. `/usr/local/share/honk/<name>`
6. `/usr/share/honk/<name>`
7. `/usr/local/share/dae/<name>`
8. `/usr/share/dae/<name>`
9. `/etc/dae/<name>`

OpenWrt 上，`v2ray-geosite` 和 `v2ray-geoip` 软件包把文件装在 `/usr/share/v2ray`，honk 不搜索这个目录。把文件链接到 `/usr/share/dae`：

```shell
mkdir -p /usr/share/dae
ln -s ../v2ray/geosite.dat /usr/share/dae/geosite.dat
ln -s ../v2ray/geoip.dat /usr/share/dae/geoip.dat
```

配置的 `data_dir` 里已有的文件优先于这些链接。

## 使用 systemd 运行

创建 `/etc/systemd/system/honk-core.service`：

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

启动并设为开机自启：

```shell
sudo systemctl daemon-reload
sudo systemctl enable --now honk-core
sudo systemctl status honk-core
sudo journalctl -xefu honk-core
```

严格的 capability bounding、只读 `/proc/sys` 和 `NoNewPrivileges=yes` 都要先验证再加。启动需要 BPF、网络管理、网络命名空间、挂载、sysctl 和透明 socket 权限。

## 使用 OpenWrt procd 运行

手动安装的路由器要创建 `/etc/init.d/honk-core`。[daeuniverse feed](#openwrt) 已经提供 `/etc/init.d/honk`，不要再创建第二个服务。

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

在配置中把 `global.data_dir` 设为 `/etc/honk/data`。procd 把服务的 stdout 和 stderr 交给 `logread`。

```shell
/etc/init.d/honk-core enable
/etc/init.d/honk-core start
/etc/init.d/honk-core status
```

启动后 `status` 报告 `running`。停止、重启和禁用使用同名子命令；`disable` 只取消开机启动，不停止正在运行的进程。

常规 sysupgrade 会保留备份清单中的路径。确认 `/etc/sysupgrade.conf` 列出的路径包含配置、数据文件和 init 脚本：

```shell
printf '%s\n' '/etc/honk/' '/etc/init.d/honk-core' >> /etc/sysupgrade.conf
sysupgrade -l
```

备份不会恢复 `/usr/bin/honk-core`、内核模块或 geodata 软件包；升级后要重新安装。

## 使用 Docker 运行

[GitHub Container Registry](https://github.com/daeuniverse/honk/pkgs/container/honk) 上的镜像 `ghcr.io/daeuniverse/honk` 包含 musl `full` 发布版二进制，以及仓库固定版本的 GeoIP 和 Geosite 文件，构建时对每个下载文件做 SHA-256 校验。镜像标签是去掉 `v` 的版本号，例如 `ghcr.io/daeuniverse/honk:0.1.0-beta.4`；`latest` 只指向正式版，不含预发布版。镜像有 linux/amd64 和 linux/arm64 两种架构，拉取不需要登录。

honk 要加载并挂接 eBPF 程序、创建 `dae0` 和 `daens` 命名空间、修改 sysctl，还要在宿主机的 bpffs 上固定 map，所以容器以特权模式运行，并共享宿主机的网络和 PID 命名空间。它对宿主机的改动和直接安装一样，没有任何隔离。宿主机必须满足[内核前提与运行细节](#内核前提与运行细节)，包括 Linux 6.12+ 和已挂载的 bpffs。

按[最小配置](#最小配置)准备 `/etc/honk/config.dae` 和 `/var/lib/honk`，然后在 `.env` 中写入发布版本号，再启动仓库中的 `docker-compose.yml`：

```shell
curl -fLO https://raw.githubusercontent.com/daeuniverse/honk/main/docker-compose.yml
echo 'HONK_VERSION=<version>' > .env   # 例如 0.1.0-beta.4
sudo touch /run/honk-core.lock
sudo docker compose up -d
sudo docker compose logs -f
```

该文件把宿主机的 `/sys`、`/etc/honk`、`/var/lib/honk` 挂载进容器，并以只读方式挂载 `/etc/localtime`，让容器的日志时间戳和 geodata 更新时间跟随宿主机时区。宿主机没有 `/etc/localtime` 时，删除这项挂载，改在服务的 `environment` 里把 `TZ` 设为 `CST-8` 这类 POSIX 字符串。配置目录的挂载会覆盖镜像里仅直连的默认配置；`/var/lib/honk` 保存运行时状态，例如原生 API 的管理员账户，重启或升级后仍然保留。要 reload 配置，执行 `sudo docker compose exec honk honk-core reload`。镜像自带 iproute2 和 nftables，容器又和宿主机共用网络命名空间，所以 `sudo docker compose exec honk ip rule`、`ip route show table all`、`tc filter show dev <网卡> ingress` 和 `nft list ruleset` 显示的就是宿主机的状态。

锁文件挂载让容器和原生实例共用 `/run/honk-core.lock`，容器因此无法接管正在运行的数据路径。停止后也要保留这个文件，不要删除、替换或截断仍可能被实例持有的锁。每次开机都要先创建锁文件，再启动容器。使用 systemd 的宿主机可以配置不截断已有文件的开机创建规则：

```shell
echo 'f /run/honk-core.lock 0600 root root -' | sudo tee /etc/tmpfiles.d/honk-container.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/honk-container.conf
```

其他 init 系统也要在开机启动容器之前，用不截断的方式创建这个文件。直接用 `docker run` 或 `podman run` 部署时，同样要挂载这个锁文件。

如果宿主机用外部原始 BTF 文件，而不是 `/sys/kernel/btf/vmlinux`，把下面内容保存为 `docker-compose.yml` 同目录的 `docker-compose.override.yml`。Compose 的每条命令都会加载它，升级也一样。把 `source` 改成宿主机的原始 BTF 文件路径，环境变量写容器内的挂载路径：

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

升级时修改 `.env` 中的 `HONK_VERSION`，然后重新创建容器：

```shell
sudo docker compose pull
sudo docker compose up -d
```

在仓库检出目录里执行 `sudo docker compose build`，可以直接用已发布的版本构建同一个镜像，不必拉取。

## 读取服务日志

systemd 把服务输出写进 journal。procd 服务写入系统日志，由 `logread` 读取。

```shell
sudo journalctl -u honk-core -e
sudo journalctl -u honk-core -f
```

```shell
logread -e honk-core
logread -f -e honk-core
```

journal 里可能还有服务的历次运行记录。判断本次启动，从最后一条 `honk-core <version> starting` 开始看，它也给出运行的版本。

成功启动时，启用原生 API 的构建先记录 `native API listener ready`，再记录 `honk-core is running.`；在终端里运行时，最后一行是 `honk-core is running. Press Ctrl+C to stop.`。`/api` 或 `/ui/` 可访问，不能证明 eBPF 后端能转发流量，见[检查运行状态](#检查运行状态)。

## 检查运行状态

进程启动不等于数据路径可用。在 TC 上，日志应显示真实 eBPF 后端、接口 hook、listener 和控制面均已就绪；XDP 和 TUN 会在 admission 打开后记录 `XDP datapath ready` 或 `TUN datapath ready`。

在 TC 上，接口绑定状态对应以下日志：

| 接口状态 | 日志级别与频率 | 消息 |
| --- | --- | --- |
| hook 已就绪 | 绑定时记录一次 `info` | `configured interface is bound` |
| 接口不存在，或 `auto` 没有默认路由 | 一次 warning，之后为 `debug` | `configured interface is not bound yet` |
| 挂接失败 | 一次 warning，之后为 `debug` | `configured interface attach failed; retrying` |
| 不支持的链路类型 | 一次 error | `configured interface is not supported` |

`GET /runtime` 会在 `interface_binding` 中以降级状态报告未绑定的接口。见 [API 参考](./reference/api.md#原生-api)。

```shell
ip link show dae0
sudo bpftool prog show
sudo bpftool map show
sudo journalctl -u honk-core --since '5 minutes ago'
```

若从源码构建了 `honk-tool`，可执行一次只读诊断（它检查 TC 数据路径的 `daens`、`dae0` 和已固定 map）。`--api ''` 跳过 Clash API 检查；启用了该 API 时，改为传入它的地址和 `--secret`：

```shell
cargo build --release -p honk-tool
sudo ./target/release/honk-tool diagnose \
  --api '' --pin-root /sys/fs/bpf
```

最终必须从真实客户端分别验证应直连和应代理的 TCP、UDP、DNS，以及部署需要的 IPv4/IPv6。`dae0` 存在或 API 可访问不能替代端到端验证。

## 热 reload 和停止

```shell
sudo systemctl reload honk-core
# 或
sudo /usr/local/bin/honk-core reload
```

运行中的进程会记录结果：

| 日志 | 含义 |
| --- | --- |
| `SIGHUP reload applied` | 候选配置通过校验并已生效。 |
| `SIGHUP reload rejected` | 候选配置被拒绝；`stage` 字段和随附错误说明原因。因需重启而拒绝时，说明改动了进程级设置；要在主机上修改该设置并重启。 |
| `SIGHUP reload committed with degraded datapath` | 配置已生效，但数据路径仍有降级；阅读随附错误后再判断服务是否健康。 |

控制面还会为同一请求记录 `SIGHUP reload request <id> started`，以及 `SIGHUP reload request <id> applied` 或 `SIGHUP reload request <id> rejected`。

`honk-core reload` 向持有 `/run/honk-core.lock` 的进程发送信号。没有进程持有时，命令报告 `no running honk-core instance` 并以非零状态退出；前台 `--mock-ebpf` 进程不持有该锁。命令只负责发送信号；候选配置是否通过校验，应查看进程日志。

| 操作 | systemd | OpenWrt procd |
| --- | --- | --- |
| 启动 | `sudo systemctl start honk-core` | `/etc/init.d/honk-core start` |
| reload 配置 | `sudo systemctl reload honk-core` | `/etc/init.d/honk-core reload` |
| 重启 | `sudo systemctl restart honk-core` | `/etc/init.d/honk-core restart` |
| 停止 | `sudo systemctl stop honk-core` | `/etc/init.d/honk-core stop` |
| 取消开机启动 | `sudo systemctl disable honk-core` | `/etc/init.d/honk-core disable` |

取消开机启动不会停止正在运行的服务。要让 honk 在重启后保持停止，要同时执行停止和取消开机启动。

数据路径后端或其设备配置（LAN/WAN/Host 列表、`xsk`、`workers`、`dns_projection`、TUN 设置）、TC 接口配置、TPROXY、`data_dir`、NFQUEUE、DNS 绑定、Clash API listener/secret、缓存等进程级设置发生变化时，需要重启。在 TC 上，接口出现或消失不用 reload。

正常停止：

```shell
sudo systemctl stop honk-core
```

不要用 `kill -9` 做日常停止。honk 会先关闭数据路径 admission，再 fence NFQUEUE，然后拆掉 hook 和 link。同一主机只能运行一个真实数据路径实例，`/run/honk-core.lock` 用来避免固定资源冲突。

## 内核前提与运行细节

### 内核版本

```shell
uname -r
```

- 仅支持 Linux；真实透明代理必须以 `root` 运行。
- TC 后端要求 Linux `6.12+`：编译式路由及其 map-in-map 同步发布需要该版本，honk 会在加载 TC eBPF 对象前拒绝旧内核。
- `netkit` 不是必需项；内核不支持时 honk 自动回退到 veth。物理 XDP 捕获需要 `CONFIG_XDP_SOCKETS`；TUN 需要 `/dev/net/tun`（`CONFIG_TUN`）。

### 内核配置

桌面和服务器发行版通常已经启用所需 feature；OpenWrt、Armbian、VyOS 等精简系统需要额外确认。查看当前内核配置：

```shell
zcat /proc/config.gz 2>/dev/null || cat /boot/config-$(uname -r)
```

TC 后端至少需要以下内核选项提供的 capability：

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

TCX 后端需要 `CONFIG_NET_XGRESS`。这个选项是隐藏的，由 `CONFIG_NET_CLS_ACT` 选中；旧的 `CONFIG_NET_CLS_BPF` 和 `CONFIG_NET_SCH_INGRESS` 都不需要。XDP 辅助 LAN 和 Host 出口也使用 TCX。参见 [hook 与 qdisc 所有权](./design/datapath.md#接口-hook-集合)。

XDP/TUN 省略 `global.nfqueue_enable` 时自动关闭 NFQUEUE，并产生一条 `datapath-nfqueue-auto-disabled` Info；显式 `false` 不产生这条提示。全局键或已弃用的实验键任一显式为 `true`，即使另一处为 `false`，也会被拒绝。TC 默认启用 UDP 首包暂存，还需要：

```text
CONFIG_NF_TABLES=y|m
CONFIG_NF_TABLES_INET=y|m
CONFIG_NFT_CT=y|m
CONFIG_NFT_QUEUE=y|m
CONFIG_NETFILTER_NETLINK_QUEUE=y|m
```

`nfnetlink_queue` 和 `nft_queue` 由内核的模块自动加载机制加载。如果系统关闭了自动加载，用 `modprobe` 手动加载这两个模块，并写进 `/etc/modules-load.d/`。

TC 后端必须启用 cgroup v2 和 `CONFIG_CGROUP_BPF`。它会在根 cgroup 上挂接 socket 身份 hook 和 TCP `sock_ops` 程序 `honk_tcp_passive`。两项缺任何一项，启动都会失败。根 cgroup 的 `sock_ops` 槽位如果已经被 flags=0 的旧式程序占着，启动同样会失败，用 `bpftool cgroup attach` 挂上的程序也算。XDP Host 的进程名规则要求 cgroup2 根挂接捕获；TUN `host_facts` 使用同一套根 cgroup2 socket 身份。

`honk_tcp_passive` 会收到主机上每次 TCP `sock_ops` 回调，每条连接若干次；遇到不属于 honk 命名空间的 socket 就直接返回。TCP 归属证明不需要内核自带 BTF、ftrace 或内置 IPv6，有外部原始 BTF 文件就够了。

TC 后端启动时会加载原始 BTF，用作目标 BTF，并从中取进程名和接收追踪所需的偏移；选择文件的顺序如下。XDP 捕获、XDP Host 和 TUN `host_facts` 则直接读取运行中内核的 `/sys/kernel/btf/vmlinux` 及所需模块 BTF（`nf_conntrack`、`tun`）；`HONK_VMLINUX_BTF` 只适用于 TC 加载器。

1. `HONK_VMLINUX_BTF` 指定的文件。
2. 未设置覆盖路径时，读取 `/sys/kernel/btf/vmlinux`。
3. 前一默认路径不可读时，读取 `/usr/lib/debug/boot/vmlinux`。OpenWrt 的 `vmlinux-btf` 包将文件安装在此处。

在 TC 上，只有原生 API 已挂接且启用 `native_api.record_flows` 时，可选的 UDP 接收追踪回退才会挂接 fentry/fexit 程序，用于 UDP 接收优先级辅助元数据不可用的情况。它需要内核自带 BTF 和 ftrace（`HONK_VMLINUX_BTF` 不能替代）；缺了就降级运行：

```text
CONFIG_DEBUG_INFO_BTF=y
CONFIG_FUNCTION_TRACER=y
CONFIG_DYNAMIC_FTRACE=y
```

`udp_recvmsg` 或 `udpv6_recvmsg` hook 缺失或不兼容时，只会禁用对应 socket 地址族的回退机制；两个地址族都依赖共享的 `__skb_recv_udp` hook。回退机制部分成功或失败后，listener reload 不会重试，改完内核或 BTF 支持要重启。见[接收追踪所有权](./design/control-plane.md#启动与关闭)。

### bpffs

TC 和 TUN `host_facts` 的 eBPF map 必须固定在 bpffs，不能使用普通目录：

```shell
sudo install -d -m 0755 /sys/fs/bpf
mountpoint -q /sys/fs/bpf || sudo mount -t bpf bpf /sys/fs/bpf
mountpoint /sys/fs/bpf
```

若系统不会自动挂载，可加入 `/etc/fstab`：

```fstab
bpf /sys/fs/bpf bpf defaults 0 0
```

## 无 root 开发

`--mock-ebpf` 可以验证配置、API、DNS 和用户态出站，但不会拦截任何真实流量。

将以下内容保存为 `/tmp/honk.dae`：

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

## 当前 capability 和限制

- 出站支持 Direct、Block、SOCKS5、Shadowsocks/2022、Trojan、AnyTLS、Hysteria2、TUIC、Juicity、VMess、VLESS 和 WireGuard。[链式节点](reference/nodes.md#链式节点)按顺序经两到四个受支持的节点拨号；后续各跳必须支持隧道拨号，UDP 链还要求符合条件的入口前缀与出口。
- UDP 支持 Direct、SOCKS5、Shadowsocks、Trojan、AnyTLS、Hysteria2、TUIC、Juicity，显式开启 UoT v2 的 VMess，允许 UDP 的 VLESS，以及目标位于 `wg_allowed_ips` 内数字地址的 WireGuard。VLESS 的回退编码和多路复用 carrier 是两个独立选择。见 [VLESS 节点参考](reference/nodes.md#vless-udp-and-multiplexing)。
- 组支持 Selector、URLTest、LoadBalance、Fallback 和 Score。
- DNS 上游支持 UDP、TCP、DoT、DoH、DoH3 和 DoQ，也可经 node/group 出站。
- `direct` 和 `block` 是内置节点，不要在配置中重复声明。
- 在 TC 上，`nfqueue_enable` 默认开启，固定使用队列 320，并独占 `inet honk_nfqueue` / `udp_decision`。同一网络命名空间中的防火墙管理器不能改动这些对象。
- 既未启用 `legacy-tc` 也未启用 `packet-ebpf` 的普通构建在 TC 上使用 mock 后端，不拦截流量；仅启用 `packet-ebpf` 的构建会拒绝 TC。`ebpf` 启用 TC、NFQUEUE、XDP 和 TUN。物理 XDP 和普通 TUN 也无需 `packet-ebpf` 即可运行；XDP Host 出口和 TUN `host_facts` 需要它（`ebpf` 已包含）。
- 当前没有 VMess 原生 UDP（`CMD_UDP` 或 XUDP）和无 root 数据路径，也不支持非 Linux 系统。

## 常见问题

| 现象 | 处理 |
| --- | --- |
| `bpf-linker` 不存在 | 按[从源码构建](#从源码构建)安装，并把 Cargo 的 bin 目录加入 PATH。 |
| `no BTF parsed for object` | 清除 `RUSTFLAGS` 和 `CARGO_ENCODED_RUSTFLAGS`，重新构建 eBPF 目标文件，并用 `readelf` 确认 `.BTF`。 |
| 内核或 verifier 拒绝编译式路由 | 使用支持 BPF/BTF 和 freplace 的 Linux `6.12+`；保留完整的 verifier 日志和生成规则的定位信息，不要绕过启动失败。 |
| pin map 报 `Invalid argument` | `/sys/fs/bpf` 不是 bpffs；按 [bpffs](#bpffs) 重新挂载。 |
| mock 启动成功但流量不经过 honk | 这是预期行为；改用含 `ebpf` feature 的构建，并以 root 启动。 |
| NFQUEUE disabled 或 queue busy | 检查 nftables/NFQUEUE 内核支持、队列 320 的占用者和残留的 honk 实例；确实不需要时设置 `nfqueue_enable: false`。 |
| 停止 OpenWrt 防火墙后流量不通 | 停止防火墙可能删掉 honk 的 `inet honk_nfqueue` table 和 `udp_decision` chain。重新启动防火墙，然后重启 honk 服务。honk 运行期间，防火墙管理器必须保留这两个对象。 |
| NFQUEUE 启动警告为 `nfnetlink_queue is unavailable; the module may need loading` | 内核没能加载该模块。执行 `modprobe nfnetlink_queue nft_queue`，并把这两个模块写进 `/etc/modules-load.d/`；模块不存在时启用 `CONFIG_NETFILTER_NETLINK_QUEUE`。 |
| LAN 流量未被代理 | `lan_interface` 为空或接口名错误；honk 不会自动改用 `lo`。接口名无误时看下一项。 |
| `GET /runtime` 出现 `interface_binding` 降级 | 某个已配置的接口还没绑定，日志里有接口名。`pending`：接口不存在，或 `auto` 条目没有 IPv4 默认路由。`unsupported_type`：链路类型被拒绝，例如 `lo`、VRF 设备或 `dae0`，请改成受支持的接口或其成员。`attach_failed`：TCX link 无法创建、更新或校验，原因见日志中的 warning。接口状态字段见[原生 API 参考](./reference/api.md#原生-api)。 |
| 单臂网关（单网口旁路由）的客户端绕过 honk，或转发的流量被丢弃 | 把 `all` 和 LAN 接口的 `send_redirects` 设为 `0`，并把 `net.ipv4.conf.all.rp_filter` 设为 `0`，见[单臂网关](#单臂网关)；直连流量仍不通时，见[直连流量不通](#直连流量不通)。 |
| VLESS/VMess 报 `No handler for protocol` | 构建缺少 `rprx`；使用默认 feature，或显式加上 `rprx`。 |
| Geo 规则加载失败 | 把 `geoip.dat`/`geosite.dat` 放进配置的 `data_dir`，或检查文档列出的旧目录和共享目录；不需要 Geo 规则就删掉。 |
| XDP 拒绝启动（`xsk` 绑定、默认路由或 TC 接口冲突） | 网卡不支持 AF_XDP 零拷贝时设 `xsk: auto`（或 `xsk: copy`），保持 `global.lan_interface`/`wan_interface` 为空，设 `nfqueue_enable: false`，并把带默认路由的本机出口写到 `xdp.host` 而非 `xdp.wan`。 |
| IPv4 TUN 因 `rp_filter` 拒绝启动 | 将 `net.ipv4.conf.all.rp_filter` 设为 `0` 或 `2`（严格模式 `1` 会拒绝 IPv4 TUN 启动），设 `nfqueue_enable: false`，并保持 `global.lan_interface`/`wan_interface` 为空。 |
| GNU 二进制在 VyOS/精简系统无法执行 | 改用同架构的 musl 发布版本。 |

## 继续阅读

- [快速迁移指南](../migration/zh/quick-migration.md)
- [配置指南](configuration.md)
- [全局配置](reference/global.md)
- [节点和协议](reference/nodes.md)
- [订阅](reference/subscription.md)
- [分组策略](reference/groups.md)
- [路由规则](reference/routing.md)
- [DNS 配置](reference/dns.md)
- [CLI](reference/cli.md)
- [架构概览](design/overview.md)

## 贡献者附录：检查解析器改动

本节面向修改 honk 配置解析器或 CI 检查的贡献者；普通部署用户可跳过。

在仓库根目录执行 `just parser-ci`，需要固定版本的 stable Rust、Go 1.26 或更高版本、Python 3.11 或更高版本，以及网络。案例写法见 `crates/honk-config/conformance/README.md`；oracle 及其许可证见 `tools/dae-parse/README.md`。

该命令依次执行以下检查：

1. 构建固定版本的 dae oracle。
2. 拉取上游示例，并校验清单中的 SHA-256。
3. 比较解码后的结构与已记录的方言差异。
4. 重放保存的模糊测试输入。

Cargo 依赖已缓存时，`just fuzz-replay` 只需要 stable Rust。它使用与模糊测试目标相同的断言。重放失败会打印输入路径；输入处理停滞时，五秒后判定失败。

配置代码、oracle、模糊测试输入、语料来源文档或它们的构建输入发生变化时，会执行 `parser` CI 任务；指定 `ci:full` 时也会执行。普通工作区命令不启用 `conformance` 和 `fuzz-checks`，所以不需要 Go 或 nightly。

在 PR 中，eBPF、XDP、datapath、netstack、routing 或 `honk-dns` crate 代码有变化，或指定 `ci:ebpf`、`ci:full` 时，`ebpf` 任务会在 Linux 6.12 floor 内核上执行真实内核 VM gate。`ci:full` 还会执行 recent-kernel 任务，推送到 main 时两者都会执行。`ebpf-build` 任务只编译一次测试程序，每个内核由两台 VM 分担所有 gate。一个 gate 失败后，其余 gate 仍会执行，一次就能看到所有失败；任务摘要列出每个 gate 的结果和耗时。

每周模糊测试任务使用以下设置：

| 设置 | 值 |
| --- | --- |
| Rust 通道 | `crates/honk-ebpf/rust-toolchain.toml` 中固定的 nightly |
| cargo-fuzz 版本 | 由 `.github/ci/pins.env` 固定 |
| 目标 | `document`、`share_link`、`lexer` |
| 时长与并发 | 每个目标执行 480 秒，两个 worker |
| 上传的产物 | 发现的问题与语料文件 |

将保留的问题输入放在 `fuzz/artifacts/<target>/` 下，即可在 stable 上重放。仅由 sanitizer 检出的问题仍需使用 nightly 模糊测试目标。
