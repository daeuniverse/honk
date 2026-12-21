# 快速迁移指南

本文把上游 **`dae`** 和旧版 **`honk`** 迁移到当前 `main` 的全部高频改动汇总在一页，方便几分钟内定位并改完。

> **还在使用默认 TC 且未写 `datapath {}`？** 数据路径无需任何改动——省略 `datapath` 依然选择 TC。

## 1. 30 秒报错与旧写法速查表

按遇到的诊断码、现象或旧字段直接找对应改法：

| 现象 / 诊断码 / 旧设置 | 当前 `main` 改法 | 详细说明 |
| --- | --- | --- |
| `removed-datapath-setting`（`datapath` 下平铺的 `backend`、`direct`、`interface`、`xsk_mode`、`workers`、`dns_projection`、`poll_mode`、`busy_poll`） | 迁入唯一后端子块：`datapath { tc {} }`、`datapath { xdp { ... } }` 或 `datapath { tun { ... } }`。 | [datapath 后端子块迁移](./datapath-v2.md) |
| `removed-host-xsk-mode` / 旧 `datapath.host.interface` | 删除 `host.xsk_mode`（Host 没有 AF_XDP 队列），将出口网卡名移到 `datapath.xdp.host`。 | [XDP Gateway Host 迁移](./gateway-host.md) |
| `datapath.direct: core`、`datapath.firewall`、`datapath.nat` 被拒 | 已移除；XDP Endpoint 只中继连接，不替代三层路由器、防火墙或 NAT。 | [XDP 路由器迁移](./xdp-core.md) |
| `policy: honk` 报错，或上游 `dae` 的 `policy: min` / `random` / `fixed(N)` | 自动选路改用 `policy: score`（Score v2，零调参），手动选路改用 `policy: selector` 搭配 `default:`。 | [代理组策略](../../zh/reference/groups.md#策略) · [Score 策略](../../zh/reference/groups.md#score-策略) |
| `must_rules {}` 被忽略（`unknown-block`）或 `must_direct` / `must_proxy` 报错 | 改写为 `routing {}` 内的 `<出站>(must)`，例如 `direct(must)`。 | [路由参考](../../zh/reference/routing.md) |
| `removed-vless-mode`（`vless_mode=...`）或 `node {}` 内独立的 `mux:` | 改用规范查询参数 `packetEncoding=`、`mux=`、`udp=`（如需阻断 QUIC，在 `routing {}` 中添加规则）。 | [从 `vless_mode` 迁移](../../zh/reference/nodes.md#从-vless_mode-迁移) |
| `removed-dns-hosts-file`（`dns.hosts_file`） | 改用可重复的 `dns { use_host: '路径' }`（`use_host: true` 表示 `/etc/hosts`）。 | [Hosts 快照（`use_host`）](../../zh/reference/dns.md#hosts-快照use_host) |
| `mixed-dns-routing`、`mixed-dns-cache`、`mixed-dns-node-host`，或 Tier 2 中 `ip(...)` 报错 | 不要混用 Tier 0（`request`/`response`、`optimistic_cache*`、`max_cache_size`、请求规则 `subtag()`）与 Tier 2（平铺 `routing`、`cache {}`、`node_host {}`）；Tier 2 响应规则改用 `resp_ip(...)`。 | [见下文第 3 节](#3-从旧版-dns-迁移到新版-tier-2) · [解析器管线](../../zh/reference/dns.md#解析器管线) |
| `legacy-nfqueue`（`experimental.udp_nfqueue.enabled`）或 XDP/TUN NFQUEUE 准入被拒 | 迁移到 `global { nfqueue_enable: true\|false }`；XDP/TUN 设为 `nfqueue_enable: false`（或省略），且两处都不得显式写 `true`。 | [`nfqueue_enable`](../../zh/reference/global.md#nfqueue_enable) |
| `legacy-assets-key` / `conflicting-assets-setting`（`experimental.*_download_*`） | 将 geodata 与 UI 的下载 URL/路由移到 `assets {}`，并删除 `experimental` 中的旧键。 | [Assets 参考](../../zh/reference/assets.md) · [`v0.1.0-beta.1`](./v0.1.0-beta.1.md) |
| `legacy-cache-file`（`experimental.cache_file.{path, cache_id, store_fakeip}`） | 删除这三个键；运行状态统一存入 `<data_dir>/state/honk.db`。仅在需要持久化 Clash 模式/GLOBAL 或启用 `store_dns: true` 时写 `cache_file { enabled: true }`。 | [`v0.1.0-beta.1`](./v0.1.0-beta.1.md) · [`cache_file`](../../zh/reference/experimental.md#cache_file) |
| `removed-config-setting`（`global.syslog_dns_template`、`syslog_dns_json`） | 删除这两个键；DNS syslog 使用固定 JSON v1，改配 `global.syslog_addr`、`syslog_dns_enabled`、`syslog_cee_enabled`、`syslog_hostname`、`syslog_app_name`（需 `--features dns-syslog` 构建）。 | [`syslog_dns_enabled`](../../zh/reference/global.md#syslog_dns_enabled) |
| `legacy-quoted-list`（`udp_check_dns: 'a,b'`）或 `lan_interface: 'eth0,eth1'` 识别错网卡 | 列表项逐个加引号（`'a', 'b'`）或不加引号（`eth0, eth1`），不要用一对引号包住整串逗号列表。 | [方言参考](../../zh/reference/dialect.md) |
| 升级后 `--store db` 启动报 `InvalidConfig` | **不要**删除 `honk.db`。先用 `honk-core config export` 导出活动版本，手动迁移后再导入。 | [恢复 `--store db` 中的版本](./datapath-v2.md#恢复---store-db-中的版本) |
| 父网卡跳过 VLAN 流量，或出现 `interface_binding` 降级 | 显式列出 VLAN 设备（`eth1.20` / `br0.N`），并监控 `GET /api/v1/runtime` 中的 `degradations`。 | [`v0.1.0-beta.3`](./v0.1.0-beta.3.md) |

## 2. Datapath 迁移（TC / XDP / TUN）

`datapath` 下最多只能选择一个后端子块。切换后端、调整网卡列表或修改设备参数后必须重启 `honk-core`。

| 后端 | 迁移前（旧版 / `dae`） | 迁移后（当前 `main`） | 关键前提与坑点 |
| --- | --- | --- | --- |
| **TC（默认）** | 省略 `datapath`（或平铺 `datapath.backend: tc`），搭配 `global.lan_interface` / `wan_interface` | 省略 `datapath` 时**无需改动**（或显式写 `datapath { tc {} }`） | `global.lan_interface` / `wan_interface` 仅用于 TC；`global.nfqueue_enable` 默认 `true`。 |
| **XDP 网关与本机出口** | 平铺 `datapath.backend: xdp`、`direct: endpoint`、`interface`（`eth1: lan`、`wg0: l3_lan`）、`host.interface` / `host.xsk_mode`、`xsk_mode: auto` | `global.nfqueue_enable: false` + `datapath.xdp`（`lan: eth1, wg0?`、`host: eth0`、`xsk: auto`），见下方多行模板 | 必须**留空** `global.lan_interface` / `wan_interface`。建议显式设 `nfqueue_enable: false`（省略会输出 `datapath-nfqueue-auto-disabled` Info；显式 `true` 会拒绝启动）。 |
| **Linux TUN** | 平铺 `datapath.backend: tun` + `datapath.tun { ... }` | `global.nfqueue_enable: false` + `datapath { tun { ... } }`，见下方多行模板 | 必须**留空** `global.lan_interface` / `wan_interface` 并设 `nfqueue_enable: false`。启用 IPv4 `address4` 时，`sysctl net.ipv4.conf.all.rp_filter` 必须为 `0` 或 `2`（严格模式 `1` 拒绝启动）。 |

### 重启前务必核对的 XDP / TUN 要点

- **`xdp.host` 与 `xdp.wan` 不要写反**：XDP 启动时会拒绝任何作为默认路由出口的物理 `xdp.lan` / `xdp.wan` 口。要接管路由器本机默认出口流量，请放进 **`xdp.host`**（需要 `ebpf` 或 `packet-ebpf` 构建），不要写进 `xdp.wan`。
- **`xsk` 省略时强制 `zerocopy`**：省略 `xsk` 不会自动回退 Copy。虚拟机网卡或不支持 AF_XDP zero-copy 的驱动必须显式设置 `xsk: auto` 或 `xsk: copy`。
- **可选 `?` 后缀规则**：只有 `xdp.lan` 接受 `?`（例如 `wg0?`），且仅限与物理 XDP 根接口配合使用的裸 IP（`ARPHRD_NONE`）辅助 LAN。以太网口带 `?`、`xdp.wan` 与 `xdp.host` 均不接受 `?`（`host` 本身已支持等待缺失链路）。
- **TUN 前置条件**：配置 `address4` 时须先把 `net.ipv4.conf.all.rp_filter` 设为 `0` 或 `2`；在 TUN 上使用 `pname()` 需要 `host_facts: true`、`queues: 1` 及 `packet-ebpf`/`ebpf` 构建；TUN 拒绝 `mac()` 谓词与非零流量 mark。

零警告 XDP 与 TUN 最小模板：

```dae
# XDP 路由器（物理 LAN + 可选 WireGuard 辅助 LAN + 本机出口）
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
# Linux TUN 端点（启用 IPv4 前请先设置 sysctl net.ipv4.conf.all.rp_filter=0 或 2）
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

## 3. 从旧版 DNS 迁移到新版 Tier 2

如果不混用新旧特性，旧版 Tier 0（`dns.routing.request` + `dns.routing.response`）仍可原样运行。准备切换到 Tier 2 管线时，按下面对照一次性改写 `dns {}`：

### 迁移前（Tier 0 `request` / `response`）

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

### 迁移后（Tier 2 管线，推荐）

```dae
# 若上游含域名，请同时在 global 中设置 bootstrap_resolver: '223.5.5.5:53'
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

### DNS 迁移核心避坑

- **`ip(...)` → `resp_ip(...)`**：Tier 2 的 `response {}` 表和 `accept:` 条件拒绝旧谓词 `ip(...)`，必须改写为 `resp_ip(...)`。
- **`cache {}` 默认值变化**：新增 `cache {}` 会把默认 `ttl` 从旧版固定 `600` 秒改为 **`0`（沿用上游报文 TTL）**，且拒绝 `size: 0`（`size` 必须为正整数，修改有效容量需重启）。如需保持固定 TTL，须在 `cache {}` 内显式写 `ttl: 600`。
- **`subtag(...)` 迁入 `node_host {}`**：Tier 2 在客户端 `routing {}` 中拒绝 `subtag(...)`（`dns-subtag-context`）。请将节点域名规则移入 `node_host {}`，且 `node_host {}` 可达的每个上游都必须显式声明 `-> direct`（且不能包含 `ttl`、`response` 等非直连安全阶段）。
- **`default:` → `fallback:`**：`default:` 只在旧版 Tier 0/1 `request`/`response` 中作为兼容别名；Tier 2 平铺 `routing`、`node_host` 与解析器 `response` 必须写 `fallback:`。另外，一旦显式声明 `upstream {}`，内置 `default` 上游就会被替换，务必写明 `fallback:`（或声明名为 `default` 的上游）。
- **严禁混用新旧层级（包括跨 `include` 文件）**：不得混用平铺 `routing` 与 `request`/`response`（`mixed-dns-routing`）、`cache {}` 与 `optimistic_cache*`/`max_cache_size`（`mixed-dns-cache`），或 `node_host {}` 与旧请求 `subtag()`（`mixed-dns-node-host`）。
- **注释、出站箭头与多行续接**：`dns.upstream` 条目行尾不要写行内 `#` 注释（会触发 `legacy-upstream-comment`，请把注释单独写在上一行）；出站必须使用引号外带空格的 ` -> `（`upstream` 中拒绝 `|>`）；Tier 2 多行阶段链续行必须把带空格的 `->`（或 `|>`）放在**下一行行首**且中间不能留空行（行尾连接符会被拒绝）。
- **改用 `global.bootstrap_resolver`**：`global.fallback_resolver` 是不生效的 `dae` 兼容字段；请设置数字 IP+端口的 `global.bootstrap_resolver: '223.5.5.5:53'`，避免 DoH/DoT 和代理节点域名依赖 `/etc/resolv.conf`。

## 4. 从上游 `dae` 迁移到 `honk` 的 6 项核对清单

1. **用 `direct(must)` 替代 `must_direct` / `must_rules {}`**：`must_rules {}` 会被忽略（`unknown-block`），`must_direct` / `must_proxy` 会校验失败；请直接在 `routing {}` 中写 `<出站>(must)`（如 `direct(must)`）。启动 `honk` 前先停止并禁用 `dae.service`，避免抢占 hook。
2. **显式写本地自保规则**：`honk` 不会自动合成网关 IP 绕过规则。请在 `routing {}` 顶部添加 `dip(geoip: private) && !dport(53) -> direct(must)`（以及 `dip(224.0.0.0/3, 'ff00::/8') -> direct(must)`），既保住路由器管理访问，又不绕过 LAN 53 端口的透明 DNS 接管。
3. **更新组策略与路由目标**：将 `policy: min`、`min_moving_avg`、`random` 改为 **`policy: score`**（`min` 和 `random` 会告警并回退到 `selector`）；将 `fixed(N)` 改为 `policy: selector` 搭配 `default:`。路由规则只能指向 `group`、`direct` 或 `block`（不能直接指向裸节点名）；组内的 `idle_timeout` 只接受裸整数秒（写 `1800`，不要写 `30m`）。
4. **避开引号列表与空列表陷阱**：`lan_interface: 'eth0,eth1'` 会被解析为**一个**名为 `eth0,eth1` 的网卡而非两个，请写成 `eth0, eth1` 或 `'eth0', 'eth1'`；清空网卡列表写 `''`，不要写 `[]`；`udp_check_dns` / `tcp_check_url` 也要逐项加引号或裸写，不要整体用一对引号包裹。
5. **遵守空格与注释规则**：块头与 `{` 之间必须留空格（写 `global {`，写 `global{` 会报 `block-delimiter-spacing`）；行内 `#` 注释前须有空格；块内 `#` 注释中不要出现 `{` 或 `}`（`legacy-comment-brace`）；移除 `//`、`/* ... */` 与 `[add_latency: ...]` 注解。
6. **核对布尔值、mark 与兼容空字段**：布尔值统一写 `true`/`false`（严格字段拒绝 `t`/`f`/`y`/`n`）；`global.so_mark_from_dae` 按十六进制优先解析，请始终写 `0x100`，而 `direct(mark: 10)` 无前缀按十进制解析（十六进制写 `0x10`）；`auto_config_kernel_parameter`、`allow_insecure`、`fallback_resolver`、`sniffing_timeout` 仅为兼容空字段（请改用 `bootstrap_resolver` 与节点分享链接参数）。

## 5. 验证迁移后的配置

`honk-core` 没有 `--check` 参数。请按部署方式选用下面对应的验证命令（参见[命令行参考](../../zh/reference/cli.md)和 [API 参考](../../zh/reference/api.md)）：

- **TC 配置 — 无 root 空跑检查（不加载内核 eBPF）**：

  ```bash
  honk-core --mock-ebpf --config /etc/honk/config.dae
  ```

  确认启动日志没有配置错误或旧语法告警后按 `Ctrl+C` 退出。*（XDP 与 TUN 拒绝 `--mock-ebpf`；TC 开启 `nfqueue_enable: true` 时，mock 模式会记一条 warning 并跳过 NFQUEUE。）*

- **任意后端（TC / XDP / TUN）— 通过运行中的原生 API 离线完整校验**：

  ```bash
  jq -Rs '{mode:"full", sources:[{content:.}]}' /etc/honk/config.dae \
    | curl -fsS -X POST http://127.0.0.1:9527/api/v1/config/validate \
        -H 'Authorization: Bearer <token>' \
        -H 'Content-Type: application/json' \
        --data-binary @-
  ```

  检查返回的 `"valid": true` 与 `"diagnostics": []`（不写盘，也不触发重载）。仅检查独立文件语法时可把 `"mode"` 改为 `"syntax"`。

- **运行中实例的热重载检查**：

  ```bash
  honk-core reload
  ```

  查看守护进程日志确认 `applied` 或 `rejected`（被拒时保留现有配置）。涉及 `datapath`、网卡、`nfqueue_enable`、`dns.bind`、`cache.size`、`syslog_*` 或 `experimental.*` 的改动必须重启服务。

- **`--store db` 升级后被拒无法启动时先导出**：

  ```bash
  honk-core --data-dir /var/lib/honk config export --out /tmp/recovered.dae
  ```

  按上文修改 `/tmp/recovered.dae`，再按[恢复 `--store db` 中的版本](./datapath-v2.md#恢复---store-db-中的版本)完成导入或切换。

## 专项迁移文档

- [升级到 Datapath v2、DNS v2 与 Score v2](./refactor-layer.md)
- [迁移到 datapath 后端子块与 `--store db` 恢复](./datapath-v2.md)
- [迁移 XDP Gateway Host 配置](./gateway-host.md)
- [迁移 XDP 路由器配置（`direct: core` / `firewall` / `nat`）](./xdp-core.md)
- [从 `vless_mode` 迁移](../../zh/reference/nodes.md#从-vless_mode-迁移)
- [历史版本迁移说明：`v0.1.0-beta.1`](./v0.1.0-beta.1.md) · [`v0.1.0-beta.3`](./v0.1.0-beta.3.md)
- [完整的 `dae` 语法与方言参考](../../zh/reference/dialect.md)

[English](../en/quick-migration.md)
