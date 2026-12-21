<div align="center">

# honk

**用 Rust 编写的实验性 Linux 透明代理引擎。**

**[文档](https://daeuniverse.org/zh-CN/honk/)** / **[网页界面示范](https://demo.daeuniverse.org/)** / **[下载](https://github.com/daeuniverse/honk/releases)**

[English](README.md) / 简体中文

[功能概览](#功能概览) / [安装](#安装) / [网页界面](#网页界面) / [报告问题](#报告问题)

</div>

> **早期 alpha，不建议用于生产。** 可能发生破坏性变更，部分功能尚未完成，真实环境验证仍然有限。

honk 的 eBPF 数据面和配置语法参考 dae 的设计，出站组与 Clash API 参考 sing-box 的设计。它是独立实现，并非任一项目的移植。

## 功能概览

- 透明 TCP/UDP：面向 LAN 转发和本机发起的流量，提供三种[捕获后端](doc/zh/reference/global.md#捕获后端选择)且不会自动回退——默认 TC eBPF（`dae0`/`daens` 与编译路由，Linux 6.12+）、显式 XDP（LAN/Host 网关）或 TUN（独立 L3 捕获）。
- 出站：SOCKS5、Shadowsocks/2022、Trojan、AnyTLS、Hysteria2、TUIC、Juicity、VMess、VLESS、单 peer WireGuard、`direct` 和 `block`。Trojan/VMess/VLESS 支持 H2 XHTTP（`packet-up`、`stream-up`、`stream-one`），VMess 可显式开启 UoT v2。[链式节点](doc/zh/reference/nodes.md#链式节点)（`front -> land`）让 TCP 依次经过两到四个符合各跳限制的代理节点。UDP 链需要兼容的前缀及合格的 Trojan、VMess UoT v2、原生 VLESS 或 QUIC 出口。详见[协议限制](doc/zh/reference/nodes.md)。
- 组策略：Selector（默认）、URLTest、LoadBalance、Fallback 和 Score。Score 使用业务观测与有界验证，详见[组策略参考](doc/zh/reference/groups.md#score-策略)。组的 [`exit`](doc/zh/reference/groups.md#出口) 把固定出口附加到选中的路径。多跳 UDP 的各跳要求与链式节点相同。
- DNS：支持 UDP、TCP、DoT、DoH、DoQ、DoH3 上游（可经节点或组出站），提供 [DNS v2 解析器管线](doc/zh/reference/dns.md)（`resolver`、扁平 `routing`、`node_host`、`cache {}`）并兼容旧版 `request`/`response` 写法。
- 配置与控制：dae 语法、订阅、重载、支持可选内嵌 doona 网页界面的[原生 API](doc/zh/reference/api.md)、Clash 兼容 REST/WebSocket API，以及 `honk-tool` CLI 工具箱。

不提供 FakeIP 引擎、完整 mihomo 兼容性或 Windows/macOS 数据面。

## 安装

从 [Releases](https://github.com/daeuniverse/honk/releases) 下载适合目标平台的归档。发布物支持 x86_64 与 aarch64 Linux，一般用途建议选择 `full`。

| 构建 | 原生 API | Clash API | 内嵌 doona 与 doona lite |
| --- | --- | --- | --- |
| `full` | 是 | 是 | 是 |
| `native-api` | 是 | 否 | 否 |
| `clash-api` | 否 | 是 | 否 |

各构建均提供静态链接的 musl 版本，`full` 另提供链接 glibc 的 `gnu` 版本。名称含 `stock` 的归档使用系统分配器而非 jemalloc。每个版本的 Downloads 一节列出校验和及构建来源证明。

Debian、Ubuntu、Fedora、RHEL、openSUSE 和 Arch Linux 的软件包安装见[安装指南](https://daeuniverse.org/zh-CN/honk/installation/)。OpenWrt 用户可使用 [daeuniverse 软件源](https://daeuniverse.org/zh-CN/openwrt/)。

自行编译请按[从源码构建](doc/zh/how-to-start.md#从源码构建)准备。发布二进制内嵌 eBPF；仅执行 `cargo build --release` 时 TC 使用 mock 后端，物理 XDP 和普通 TUN 仍可运行。XDP Host 出口和 TUN `host_facts: true` 需要 `packet-ebpf`（`ebpf` 已包含）。

按[启动指南](doc/zh/how-to-start.md)检查内核、安装程序并验证连通性。首次部署会修改网络 hook、命名空间和 sysctl，须保留带外管理通道。

## 网页界面

honk 可配合以下两类网页界面使用：

- [doona](https://github.com/Zakkaus/doona)：基于原生 API，提供运行观测、诊断与配置编辑功能。doona lite 为其轻量预览版。在线演示见[标准版](https://demo.daeuniverse.org/)与 [lite 版](https://demo.daeuniverse.org/lite/)。
- Clash 面板：基于 Clash 兼容 API，例如 [zashboard](https://github.com/Zephyruso/zashboard)。

![doona 活动页的流量图表与状态卡片](https://daeuniverse.org/doona/screenshots/zh-CN/activity-light.webp)

![doona lite 节点页](https://daeuniverse.org/doona/images/lite-nodes-light.webp)

使用 `full` 构建时，启用 `experimental.native_api` 并将 `ui` 设为 `'embedded'` 即可启用 doona，设为 `'embedded-lite'` 则启用 doona lite。`native-api` 构建可将 `ui` 设为另行[安装的 doona](https://daeuniverse.org/zh-CN/doona/install) 所在目录。配置步骤见 [doona 快速入门](https://daeuniverse.org/zh-CN/doona/quick-start)。由 honk 提供 Clash 面板时，需开启 `experimental.clash_api` 监听并配置非空的 `external_ui`；每次启动时，若该目录不存在或为空，honk 会下载面板（默认为 zashboard）。使用其他位置托管的面板时，只需开启监听。各设置项的说明见 [experimental 设置](doc/zh/reference/experimental.md)。

Android 上可使用 [doona for Android](https://github.com/Zakkaus/doona-android)。它是在应用内运行 honk 的 VPN 客户端，需要 Android 12 及以上版本的 arm64 设备。

![doona for Android 的活动、策略、连接、统计、设置和节点详情页](https://github.com/Zakkaus/doona-android/raw/main/doc/images/overview-zh-TW.webp)

## 文档

[文档索引](doc/README.md)汇总英文、简体中文和正体中文（台湾）的配置指南、原生与 Clash API 参考、子系统设计及运维指南。

- **快速上手与最小配置：** [启动指南](doc/zh/how-to-start.md)与最小模板 [config.min.dae](config.min.dae)。
- **配置指南与模板：** [配置指南](doc/zh/configuration.md)、面向实际部署的 [config.dae](config.dae) 与带中文注释的模板 [example.dae](example.dae)。
- **Datapath 与 DNS v2 参考：** [捕获后端选择（`tc` / `xdp` / `tun`）](doc/zh/reference/global.md#捕获后端选择)与 [DNS v2 解析器管线](doc/zh/reference/dns.md#解析器管线)。
- **迁移总览：** [快速迁移指南](doc/migration/zh/quick-migration.md)（从上游 `dae` 或旧版 `honk` 迁移）、[Datapath、DNS v2 与 Score v2 升级](doc/migration/zh/refactor-layer.md)与[数据路径后端子块迁移](doc/migration/zh/datapath-v2.md)。

## 版本与兼容性

- 自 `v0.1.0` 起，发布遵循 [SemVer](https://semver.org/lang/zh-CN/)；带 `-alpha.N`、`-beta.N` 或 `-rc.N` 后缀的标签为预发布。`1.0` 之前，次版本可能改变配置或行为，升级前应阅读发布说明。
- 透明代理需要 root 权限和所需内核选项。TC 后端需要 Linux 6.12+，TC 与 TUN `host_facts` 需要 bpffs。详见上方链接的启动指南。
- 配置使用 [dae 语法](doc/zh/configuration.md)。升级或修改已有部署前，请先查阅[快速迁移指南](doc/migration/zh/quick-migration.md)，并按需查看 [Datapath、DNS v2 与 Score v2 升级](doc/migration/zh/refactor-layer.md)、[数据路径后端子块迁移](doc/migration/zh/datapath-v2.md)、[VLESS 迁移指南](doc/zh/reference/nodes.md#从-vless_mode-迁移)与 [NFQUEUE 运行说明](doc/zh/design/nfqueue.md)。
- 原生 API 使用 `/api/v1`，其契约在 `1.0` 之前可能随次版本变化。`GET /api/v1/version` 返回契约标识。

## 开发

工作区包含配置、匹配、DNS、共享 eBPF 类型、NFQUEUE、UDP I/O、netstack、datapath、XSK、出站、核心和工具 crate；`crates/honk-ebpf` 单独构建。详见 [Justfile](Justfile) 与[贡献政策](CONTRIBUTING.md)。

无 root 的用户态开发可在 TC 上使用 [mock 模式](doc/zh/how-to-start.md#无-root-开发)；XDP 和 TUN 拒绝 `--mock-ebpf`。mock 模式不会拦截流量，不能代替数据面测试。

滚动的 [Debug 预发布](https://github.com/daeuniverse/honk/releases/tag/debug)提供来自 `main` 的最新 `debug.*` 测试构建。它们使用 release profile，并非 Cargo debug profile；保留期限与发布流程见[发布规则](.agents/rules/release.md)。

## 报告问题

代理、路由和 DNS 问题请提交至 [honk issues](https://github.com/daeuniverse/honk/issues)；网页界面问题请提交至 [doona issues](https://github.com/Zakkaus/doona/issues)。

安全漏洞请按 [SECURITY.md](.github/SECURITY.md) 报告。

多数用户态子系统主要由 AI 编写，维护者只完成了部分审查，主要关注 eBPF。WireGuard、`honk-netstack` 和显式 XDP/TUN Endpoint 路径仍须维护者审查。自动化检查不能替代[人工审查与 AI 使用披露要求](CONTRIBUTING.md#5-responsibility-for-ai-assisted-work)。

## 致谢

- [dae](https://github.com/daeuniverse/dae) / daed-rs：eBPF 透明代理谱系
- [sing-box](https://github.com/SagerNet/sing-box)：出站组与 Clash API 模式
- [daeuniverse/outbound](https://github.com/daeuniverse/outbound)：协议参考
- [juicity-rs](https://github.com/juicity/juicity-rs)（Markson Pigeonzilla Plus）：Juicity 协议参考、wire 格式对齐及真实互通测试
- [aya-rs](https://github.com/aya-rs/aya)：Rust eBPF

## 许可证

[GPL-3.0-only](LICENSE)。

```text
SPDX-License-Identifier: GPL-3.0-only
Copyright (c) 2025, glassyiris <honk@catmint.cc> and honk contributors
```

仅用于开发的 [dae 解析器 oracle](tools/dae-parse/README.md)链接了 dae（AGPL-3.0-only）。它不随发布物分发，也不链接进 `honk-core`。

## TODO

- [ ] 在真实硬件上测量 AF_XDP/XDP 性能；后端已经实现不等于通过硬件、ARM 或性能验收
- [ ] 添加入站支持
