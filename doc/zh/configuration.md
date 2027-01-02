# honk 配置指南

安装步骤以及仅直连、代理、界面/API 的起步配置见[启动指南](./how-to-start.md#最小配置)，各字段的含义见参考文档。

**模板与迁移快速导航：**
- [`config.min.dae`](../../config.min.dae) — 最小 TC 起步模板（适合本机代理或 `--mock-ebpf` 开发）。
- [`config.dae`](../../config.dae) — 生产级英文模板（包含新版 DNS v2、Score v2、订阅与 API）。
- [`example.dae`](../../example.dae) — 带完整中文注释的示例模板，覆盖全部主要配置段。
- **从 `dae` 或旧版 `honk` 迁移？** 先看[快速迁移指南](../migration/zh/quick-migration.md)。

honk 使用 dae 配置语法的方言，与 dae 的已知差异见[方言参考](./reference/dialect.md)。下表列出运行时配置段和 CLI 入口。`include {}` 用于把配置拆到多个文件。

| 配置段 | 用途 | 参考 |
| --- | --- | --- |
| `global` | 选择接口、拨号行为、健康检查与运行时路径。 | [Global 参考](./reference/global.md) |
| `datapath` | 选择 TC、XDP 或 TUN；省略保留 TC。 | [捕获后端选择](./reference/global.md#捕获后端选择) |
| `node` | 声明静态代理节点与链式节点。 | [节点参考](./reference/nodes.md) |
| `group` | 在节点与嵌套代理组之间选择。 | [代理组参考](./reference/groups.md) |
| `routing` | 应用有序流量规则与默认出站。 | [路由参考](./reference/routing.md) |
| `dns` | 配置上游、解析器管线、扁平或旧版路由与缓存。 | [DNS 参考](./reference/dns.md) |
| `subscription` | 获取远程节点列表。 | [订阅参考](./reference/subscription.md) |
| `assets` | 为 geodata、外部 UI 和订阅设置下载默认值。 | [Assets 参考](./reference/assets.md) |
| `experimental` | 启用原生 API（doona）、Clash API 或持久化状态缓存。 | [Experimental 参考](./reference/experimental.md) |
| CLI | 选择配置、后端、目标文件或本地命令。 | [CLI 参考](./reference/cli.md) |

内置出站 `direct` 和 `block` 在启动时注入，可以用在组和路由规则里。

## 配置格式

入口文件和所有被包含的 `.dae` 文件必须使用 UTF-8。

- **配置块与键值：** 配置项放在 `section { ... }` 块中，每行一个 `key: value`（也接受 `global { log_level: debug }` 这样的单行块）。左花括号 `{` 前必须留空白。
- **引号与列表：** URL、含空白的值以及含 `:`、`+`、`#` 的值建议用单引号或双引号括起，并在同一行闭合。引号内按字面读取（不解码 `\n`，反斜杠只防止下一个引号结束字符串，因此 `name(regex: '^edge\.example$')` 向正则传入 `^edge\.example$`）。列表项用引号外的逗号分隔（`lan_interface: eth0, eth1`、`dport(80, 443)`），不要把整串列表放进同一对引号（`'eth0,eth1'` 会被解析成一个接口名）。matcher 里的引号保留 `,`、`)`、`&&` 和 `->` 的字面含义（`group(...)` 和 `qtype(...)` 仍会按逗号拆分）。
- **时长格式：** 秒级配置项（`check_interval`、订阅 `interval`）只接受整秒（裸数字或 `s`/`m`/`h`；`ms` 向上取整；无效值报 warning 并变为 `0`，`check_interval` 会拒绝 `0`）。毫秒配置项（`check_tolerance`）接受裸毫秒、`ms` 或带小数的 `s`（如 `1.5s` = `1500` ms；无效值报 warning 并保留默认）。
- **注释与花括号：** 引号外、词法单元开头的 `#` 开始注释；行内 `#` 前必须留空白（`val # note`，紧贴会触发 `legacy-glued-hash`），注释内不要写 `{`/`}`，且 `dns.upstream` 行尾不要加行内 `#`。引号内花括号按数据处理；多余的 `}` 报诊断并忽略，未闭合块直接拒绝文件。
- **宽松段与严格段：** 宽松段中未知标量键报诊断并忽略，未知嵌套块按已闭合子树跳过（仅保留文档列出的 `node`/`subscription` 包装兼容）。未知的 `experimental` 外层设置和不支持的旧版 NFQUEUE 内容都是错误。**`datapath` 采用严格规则**：未知设置/块、重复设置/子块、无效值和不支持的组合都会拒绝配置，不会被忽略。见[方言参考](./reference/dialect.md#配置段与-include)。

### 使用 `include {}` 拆分配置

```dae
include {
    config.d/*.dae
    config.d/*/*.dae
    'config.d/extra config.dae'
}
```

- **Glob 与加载顺序：** 条目为裸路径或带引号的 `.dae` glob（支持 `*`、`?`、`[]`；`**` 只匹配一层目录，不递归）。模式按声明顺序展开，每个模式的匹配项按字典序加载；未匹配模式、目录和非 `.dae` 文件会被跳过；允许空文件或纯注释片段。
- **语法要点：** 建议在同一行写 `include {`（另起一行会触发 `legacy-include-opener`），行内 `#` 前留空白（路径里的字面 `#` 请加引号），且不能把片段拼接到未闭合的块中。
- **目录限制与合并顺序：** 相对路径一律相对 `--config` 入口文件所在目录解析；越出该目录的绝对路径/符号链接以及重复或循环包含均被拒绝。无论 `include {}` 写在哪里，入口文件自身配置段都最先合并，随后按序合并被包含文件：后出现的标量覆盖先前值，集合条目（节点、订阅、组、DNS 上游、固定 TTL、路由规则）按序追加。

## 选择数据路径

在 `datapath` 中只选一个后端：`tc {}`、`xdp { ... }` 或 `tun { ... }`。省略 `datapath` 或写 `datapath {}` 都选择 TC。多个 `include` 文件可补充同一后端（XDP 接口列表按声明顺序追加）；重名接口、重复标量或混用后端都会被拒绝。

| 拓扑场景 | 后端 | 最小配置 | 关键规则与前置条件 |
| --- | --- | --- | --- |
| **TC — 单机本机代理** | TC（默认） | 省略 `datapath`，设 `global.wan_interface: auto` | Linux 6.12+（`ebpf`）。省略 `global.lan_interface`（绝不填 `lo`）。`lan_interface`/`wan_interface` 仅限 TC。 |
| **TC — LAN 路由器 / 网关** | TC（默认） | 省略 `datapath`，设 `global.wan_interface: auto` + `global.lan_interface: br-lan` | TC 上 `nfqueue_enable` 默认 `true` 以暂存有歧义的 LAN UDP。需显式添加 `dip(geoip: private) && !dport(53) -> direct(must)` 保护路由器管理流量。 |
| **XDP — 网关与主机出口** | `datapath { xdp { ... } }` | `global.nfqueue_enable: false` + `datapath.xdp`（`lan: bond0, wg0?`、`host: eth0`、`xsk: auto`） | 必须留空 `global.lan_interface`/`wan_interface`，设 `nfqueue_enable: false`（显式 `true` 拒绝）。默认路由上的本机出口放 `xdp.host`（需 `packet-ebpf`），**不要**放 `xdp.wan`。`xsk` 默认强制 `zerocopy`（不支持 ZC 的网卡改用 `auto`/`copy`）。仅裸 IP `xdp.lan` 允许 `?`。不支持 `--mock-ebpf`。 |
| **TUN — 策略路由端点** | `datapath { tun { ... } }` | `global.nfqueue_enable: false` + `datapath.tun`（`name`、`address4`/`address6`、`table`、`rule_priority`、`capture`） | 必须留空 `global.lan_interface`/`wan_interface`，设 `nfqueue_enable: false`（显式 `true` 拒绝）。IPv4 TUN 要求 `net.ipv4.conf.all.rp_filter` 为 `0` 或 `2`（不能是 `1`）。`pname()` 需 `host_facts: true` + `queues: 1` + `packet-ebpf`；拒绝 `mac()` 与非零路由 mark。不支持 `--mock-ebpf`。 |

### XDP 网关示例

XDP Endpoint 网关配置逻辑 LAN 接口（允许带地址的以太网接口或 bond），还可把 `xsk` 设为 `auto`，由 honk 按每个成员选择绑定模式。只有裸 IP LAN 可用 `?` 等待缺失接口；已存在的以太网口带 `?` 会被拒绝：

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

> **提示：** 在 XDP 上省略 `global.nfqueue_enable` 会自动关闭 NFQUEUE 并产生一条 `datapath-nfqueue-auto-disabled` Info 提示。生产 XDP 配置建议显式写上 `global { nfqueue_enable: false }`，并确保 `global.lan_interface`/`wan_interface` 未设置。

只有该地址的本机 listener 应接收 53 流量时才需要上面的 DNS 规则，并须放在域名规则之前。见[网关准入与限制](./design/datapath.md#full-xdp-启动)。

XDP Endpoint LAN 可用共享的 DNS 路由事实，将符合条件的 TCP SYN 或完整 UDP 数据报交给内核路由（需要重组的 IP 分片不能建立或更新 DNS 原生 UDP 流）。物理 LAN、[辅助 LAN](./reference/global.md#辅助-l3-lan)（`wg0?`）和可选的 [Host 出口](./reference/global.md#xdp-host-endpoint)（需要 `packet-ebpf` 构建）在同一控制面内共享这些事实；物理 XDP WAN 既不发布也不查询这些事实。设置 `datapath.xdp.dns_projection: false` 并重启可对两个协议关闭 [DNS 派生路由](./reference/global.md#xdp-endpoint-dns-投影)。

### Linux TUN Endpoint 起步配置

[Linux TUN Endpoint](./reference/global.md#linux-tun-endpoint) 自行管理 TUN 设备、地址、路由表、连续 5 条策略规则优先级（`rule_priority` 至 `rule_priority + 4`）和捕获前缀。启用 IPv4 TUN 前需先确认 `net.ipv4.conf.all.rp_filter` 为 `0` 或 `2`：

```dae
# IPv4 TUN 前置条件：net.ipv4.conf.all.rp_filter 必须为 0 或 2（不能为 1）。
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

详见[捕获后端选择](./reference/global.md#捕获后端选择)；若需迁移旧版平铺 `datapath.*` 键，请见[快速迁移指南](../migration/zh/quick-migration.md)。

## 运行时数据目录

`global.data_dir` 是运行时状态和相对运行时资源的进程级根目录，默认 `/var/lib/honk`，必须是非空绝对路径。修改后要重启。

启动时，honk 递归创建目录，然后新建并删除一个私有文件，检查目录能不能用。`data_dir` 不可用时，只有通过同一检查的工作目录才能作为回退；`--store db` 和启用的原生 API 密码登录不允许这种回退。

相对路径的可写资源和只读依赖，按顺序使用第一个存在的路径：

1. `<data_dir>/<path>`。
2. `/var/share/honk/<path>`。
3. 调用方的旧位置：缓存使用原始配置目录，其他依赖使用工作目录。

都不存在时，honk 返回 `<data_dir>/<path>` 供创建。旧根目录 `/var/share/honk` 对应常量 `LEGACY_DATA_DIR`，里面的资源仍可经这些回退路径使用，但旧缓存和订阅导入会把符合条件的状态复制到 `state/honk.db`。相对日志始终创建在 `<data_dir>/<path>`。绝对路径保持原样。

Geo 资源独立按普通文件查找：`$DAE_LOCATION_ASSET`、`<data_dir>`、`/var/share/honk`、工作目录、honk share 目录，最后是 dae share 目录。

详见 [Global 参考](./reference/global.md)。

## 最小配置

部署前要替换 `eth0` 和示例节点地址。

```dae
# 设置拦截基线。
global {
    # 跟随 IPv4 默认路由接口。
    wan_interface: auto
    # 拦截来自该 LAN 接口的转发流量。
    lan_interface: eth0
    # 输出常规运行日志。
    log_level: info
    # 同时追加写入 <data_dir>/honk.log。
    log_file: 'honk.log'
    # 嗅探域名并校验目的 IP。
    dial_mode: domain
    # 为兼容 dae 而保留；honk 按固定规则设置 sysctl。
    auto_config_kernel_parameter: true
    # 解析代理主机名时避免自拦截。
    bootstrap_resolver: '1.1.1.1:53'
}

# 声明一个静态代理节点。
node {
    # 将 SOCKS5 分享链接命名为 `edge`。
    edge: 'socks5://192.0.2.2:1080'
}

# 将节点组成可选择的出站。
group {
    proxy {
        # 只包含指定节点。
        filter: name('edge')
        # 固定第一个匹配成员。
        policy: fixed(0)
    }
}

# 私网目的地直连，Web 流量经过代理组。
routing {
    # 私网目的地不经过代理。
    # 此规则也会绕过私网 DNS；需保留接管时显式加上 && !dport(53)。
    dip(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) -> direct(must)
    # 代理常用 Web 端口。
    dport(80, 443) -> proxy
    # 其余流量直连。
    fallback: direct
}

# 用直连路径保持 DNS 可用。
dns {
    upstream {
        # 使用普通直连 DNS 服务器。
        public: 'udp://1.1.1.1:53' -> direct
    }
    routing {
        request {
            # 未匹配问题发送到 `public`。
            fallback: public
        }
    }
}
```

> **新部署建议：** 生产环境推荐使用新版 Tier 2 `dns {}` 与 `policy: score`（见 [`config.dae`](../../config.dae)、下文[构建代理组](#构建代理组)与 [DNS 设置](#dns-设置)）。`auto_config_kernel_parameter` 仅为兼容旧 `dae` 而保留，在 honk 中不起作用，新配置可直接省略。

## 完整配置

本例组合了订阅、静态后备节点、`subtag` 过滤、Geo 路由、经代理的 DoH、Clash API 与持久化状态。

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
    # 此规则也会绕过私网 DNS；需保留接管时显式加上 && !dport(53)。
    dip(geoip: private) -> direct(must)
    domain(geosite: geolocation-cn) -> direct
    domain(geosite: geolocation-!cn) -> proxy
    fallback: proxy
}

dns {
    ipversion_prefer: 4
    # client_subnet: auto  # 可选：为命名上游推断公网路径上的一个 /24。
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

> **新部署建议：** 上例展示的是兼容旧版的 Tier 0 `dns` 与 `policy: fallback`。全新配置建议参考 [`config.dae`](../../config.dae) 与下文 [DNS 设置](#dns-设置)，采用新版 Tier 2 `dns {}` 与 `policy: score`，并省略无实际作用的 `auto_config_kernel_parameter`。

## 选择接口

`global.lan_interface` 和 `global.wan_interface` **仅适用于 TC 后端**；使用 `datapath { xdp { ... } }` 或 `datapath { tun { ... } }` 时必须将这两项留空。

- `lan_interface` 设为接收 LAN 转发流量的接口，多个接口用引号外的逗号分隔（`eth0, eth1`，不要写成 `'eth0,eth1'`）。
- `wan_interface` 设为承载本机发起流量的接口。`auto` 跟随 IPv4 默认路由接口；没有默认路由时保持待定，不会回退到 loopback 接口，等链路、地址或路由变化时再重新协调。
- 只代理本机流量时省略 `lan_interface`：已配置的 WAN hook 仍会处理本机发起的 TCP 和 UDP。不要把 `lo` 当成 LAN 接口加进配置。

接口不存在、被拒绝或挂接不上，都不会阻止启动。被拒绝的包括 `lo`、VRF 设备和 `dae0`。见[网卡语义](./reference/global.md#网卡语义)。

接口设置详见 [Global 参考](./reference/global.md)。

## 选择拨号模式

| 模式 | 适用场景 |
| --- | --- |
| `ip` | 只按 IP 元数据路由，不做域名嗅探。 |
| `domain` | 默认：嗅探域名并校验目的 IP，只有校验通过才重新执行路由。没命中就继续用普通 IP/端口规则。代理出站可以按校验过的名称拨号。 |
| `domain+` | 嗅探但不做目的 IP reality check，保留初始路由，只把嗅探到的名称当作代理目标。 |
| `domain++` | 嗅探但不校验，并强制按 SNI/HTTP Host 重新执行非保留决策。 |

拨号模式详见 [Global 参考](./reference/global.md)。

## 声明节点

`node` 行通常是一条分享链接，写作 `tag: 'scheme://...'`，或者只写带引号的链接。显式 tag 会成为路由和 API 中使用的名称，并覆盖链接里内嵌的名称；没有 tag 的链接使用 fragment 或生成的协议/主机名。凭据、TLS/REALITY、传输和协议调优都放在链接的 userinfo 与 query 参数里。格式错误的链接会附上诊断后跳过。未知或已移除的协议、已移除的 VLESS `vless_mode` 参数，以及单独的 `mux` 行，都是配置错误；`mux=` 要写在每条 VLESS 链接上。用不带引号的 `->` 连接节点名的带 tag 行（如 `via: front -> land`）声明的是[链式节点](./reference/nodes.md#链式节点)；无效的链式节点是配置错误。

`direct` 和 `block` 保留给内置出站，不能用作节点名。组名不能和节点名相同；加载订阅时，与组同名的节点会被丢弃，并记录一条警告。新增的组不能使用正在使用的订阅节点的名称。

详见 [节点参考](./reference/nodes.md)。

## 构建代理组

按以下顺序构建组：

1. 选择成员：静态名称使用 `filter: name(...)`，订阅来源使用 `filter: subtag(...)`，嵌套组使用 `filter: group(...)`。
2. `name(...)` 和 `subtag(...)` 谓词用 `&&` 组合表示 AND，用 `!` 对单个谓词取反。`group(...)` 必须独占整个 `filter:` 值，和 `&&` 或 `!` 组合在一起的行会附上诊断后被忽略。多个 `filter:` 行之间是 OR。既没有过滤条件也没有嵌套组时包含全部普通代理节点，不包含内置 `direct` 或 `block`；只有嵌套组时不会自动包含全部节点。
3. 选择策略：推荐使用 `score`（Score v2 自动策略，结合真实 TCP/UDP 流量健康度且零调参旋钮），也可用 `selector`/`fixed`、`urltest`/`min_moving_avg`、`loadbalance`/`roundrobin` 或 `fallback`。用 `final` 指定策略选不出成员时的结果。

大多数生产环境推荐用 `policy: score` 组建自动地区池，再由顶层 `policy: selector` 组做手动切换：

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

组声明块头，以及 `->`、`fallback:` 后面的组名，即使含空格也不要加引号。这些位置的引号会成为名称的一部分，所以 `fallback: 'proxy'` 找不到组 `proxy`。`group(...)`、`final` 和 `default` 会去掉引号。子组和节点选择要放在不同的过滤行：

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

Selector 的 TCP 和 UDP 都跟随已选成员，不会因健康状态切到同级成员。同一叶节点的 TCP 最后尝试也绕不过嵌套 Selector 的选择。带 [`exit`](./reference/groups.md#出口) 的组会把出口附加到选定叶节点的路径。多跳 UDP 路径的每跳（包括入口）都必须支持隧道 TCP，出口还必须支持隧道内的 UDP。折叠成单个节点的路径沿用该节点的常规 UDP 规则。

每份配置最多可定义 250 个顶层用户组；更高序号由路由 ABI 保留。

详见 [组参考](./reference/groups.md)。

## 编写路由规则

规则按 `priority` 升序执行，dae 解析器按源码顺序分配 `0, 1, ...`，同优先级的规则保持源码顺序。目标可以是 `direct`、`block` 或组；直接写节点名会在加载时被拒绝，要先把节点加进组，例如 `filter: name('node')`。`(must)` 决策是最终结果：跳过嗅探，Clash Global/Direct 模式也覆盖不了 `must` 或 `block`。GeoIP 用 `dip(geoip: private)`/`dip(geoip: cn)`，geosite 用 `domain(geosite: category)`。

网关管理访问和私网 DNS 绕过按[显式本地路由迁移](./reference/routing.md#显式本地路由)配置；honk 不会自动生成接口规则。

出站失活时通常按 fail-closed 处理：新流会被丢弃，不会漏到 `direct`。没配 `final`、只有一个唯一叶节点的 TCP 组，只能在当前 Selector 成员路径内对同一个代理做最后尝试；UDP 组和全部叶节点都失活的多叶节点组仍然 fail-closed。公网 `fallback` 要指向这样的组：多成员、`policy: fallback`、带显式 fail-closed 的 `final`；同时至少保留一个强制经 `direct` 的 DNS 上游。

详见 [路由参考](./reference/routing.md)。

## DNS 设置

新配置推荐使用 **新版 DNS v2（Tier 2）**：`cache {}`、带显式 `-> direct` / `-> proxy` 的 `upstream {}`、命名 `resolver {}` 管线、扁平 `routing {}` 以及可选的 `node_host {}`。已有配置可继续保留旧版 `request`/`response` 路由。见[解析器管线](./reference/dns.md#解析器管线)。

### 推荐的新版 DNS v2（Tier 2）配置

```dae
dns {
    use_host: true
    ipversion_prefer: 4
    cache {
        size: 10000
    }

    upstream {
        # 直连 IP 上游无需 bootstrap 解析。
        alidns: 'udp://223.5.5.5:53' -> direct
        dnspod: 'udp://119.29.29.29:53' -> direct
        # 经代理组访问的可信远程上游。
        googledns: 'https://dns.google/dns-query' -> proxy
    }

    resolver {
        cn_direct {
            upstream: fallback(alidns, dnspod, wait: 150ms)
            ttl: 60..600
        }
        smart_cn: fallback(cn_direct, googledns, accept: resp_ip(geoip: cn))
    }

    # 可选：直连解析订阅节点域名（目标必须全链路 direct-safe）。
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

**新版 DNS 要点及从旧版 `request`/`response` 迁移速查：**
- **响应 IP 匹配器变更：** Tier 2 的 `accept:` 与 `response {}` 使用 `resp_ip(...)`，不再使用旧版 `ip(...)`。
- **严禁跨层级混用（含 `include`）：** 不能混用扁平 `routing {}` 与 `request`/`response`（`mixed-dns-routing`）、`cache {}` 与 `optimistic_cache*`/`max_cache_size`（`mixed-dns-cache`），或 `node_host {}` 与旧版请求 `subtag()`（`mixed-dns-node-host`）。
- **缓存 TTL 默认值变化：** 写 `cache {}` 后默认正向 `ttl` 从旧版 `600` 秒变为 `0`（遵循上游线缆 TTL），且拒绝 `size: 0`。
- **Bootstrap 与节点域名解析：** 只要代理节点或 DoH/DoT 上游含域名，务必配置数字 IP 的 `global.bootstrap_resolver`（如 `'223.5.5.5:53'`；`fallback_resolver` 不会被运行时读取），至少保留一个 `-> direct` 上游，并确保 `node_host {}` 只指向 direct-safe 目标。
- **语法护栏：** `upstream {}` 中 `#` 注释必须单独成行（行内 `#` 会报 `legacy-upstream-comment`）；多行管线续行时把 `->` 写在下一行开头；Tier 2 规则表请显式写 `fallback:`（`default:` 仅限旧版）。

上游可以只写 `host:port`，默认走 UDP，也可以用 `udp://`、`tcp://`、`tcp+udp://`/`udp+tcp://`、`tls://`、`https://`、`quic://`，以及 `h3://` 或其别名 `http3://`。加上 `-> node-or-group` 可以强制拨号路径；只要所选叶节点具备对应 capability，上面这些 transport 都能走代理出站。DoQ 和 DoH3 要求叶节点提供 UDP-capable `PacketTransport`；缺少代理 registry 或 packet capability 时会 fail-closed。

### 旧版 Tier 0 / 源 IP（`sip`）示例

旧版 `request`/`response` 路由中，请求路由选择 `reject`、`asis` 或命名上游，响应路由选择 `accept`、`reject` 或用于有界重查询的命名上游：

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

`sip(...)` 仅用于请求侧（同时支持 Tier 2 扁平 `routing {}` 与旧版 `request {}`），把逻辑 DNS 客户端 IP 与主机地址或 CIDR 匹配。透明 53 端口和 `dns.bind` 查询使用 socket peer；为已通过 admission 的 TCP/UDP 流做的 DNS 查询使用该流的客户端地址。内部、bootstrap、prefetch 和 Clash API 查询没有客户端来源，所以 `sip(...)` 和 `!sip(...)` 都不匹配，直接走 fallback。有来源的流查询仍然没有被拦截 DNS 服务器的原始目的地址，所以选 `asis` 会 fail-closed。

`bind` 留空只关闭独立 listener，不关闭透明 53 端口拦截；[流量规则所有权](./reference/routing.md#出站目标与-must)仍然适用。独立 listener 的每种写法都要求显式端口：裸 `IP:port`（UDP）、`udp://host:port`、`tcp://host:port` 或 `tcp+udp://host:port`（host 为空表示通配地址）。除非有主机防火墙保护 LAN 侧暴露，否则只绑定 loopback。不写 `ipversion_prefer` 时为 `both`；设为 `4`/`6` 会同时决定 DNS 结果和 bootstrap 解析出的上游拨号顺序，首选地址族拨号失败时回退到另一个地址族。

`client_subnet` 默认关闭。要确定性的 ECS，写固定 IPv4/CIDR；写 `auto` 则不用 DNS 或 HTTP，而是把公网路径上的第一个公网 hop 推断成 `/24`。自动推断会在 reload 和网络变化时刷新，有界探测失败时不生成 ECS。客户端自带的 ECS 始终优先。启用前先读参考文档里的隐私警告。

详见 [DNS 参考](./reference/dns.md)。

## 订阅

每个来源写作 `tag: 'url'`，`subtag(...)` 匹配该标签。要单独覆盖 `ua`、`interval`、`cache` 或 `route`，在带引号的 URL 后接一个块。

- 共用默认值：`assets.subscription` 提供 `ua`、`interval` 和 `cache`；未单独设置下载出口时使用 `assets.route`。
- 请求身份：请求默认使用 `honk/<version>`，条目或 `assets.subscription` 设置的 `ua` 会覆盖它。缓存 key 包含配置中的覆盖值，因此不同请求身份使用不同的已存正文。
- 持久化：`global.store_subscribe` 默认为 `true`。只有它和条目生效的 `cache` 都为 `true` 时，成功获取并解析的原始正文才会存入状态数据库。修改 `store_subscribe` 后要重启。
- 启动与 reload：启动时先恢复有效且非空的已存正文，再在后台刷新。SIGHUP 沿用活动订阅节点，不从存储恢复。
- 失败处理：获取、解析失败或没有可用节点时，活动节点和上一次有效正文都会保留。订阅节点只存在于运行时。

详见 [订阅参考](./reference/subscription.md)。

## 原生 API（doona）、Clash API、状态缓存与 NFQUEUE

### 原生 API（doona）
- **构建与认证：** 按需启用，编译需加 `--features native-api` 或 `native-ui`（full 与 `-native-api` 发布产物已包含）。配置 `experimental.native_api.enabled: true`，并三选一配置认证：bearer `secret`（请使用足够长的随机值）、`password_auth: true`，或仅限本地开发的 loopback `allow_anonymous_loopback: true`。默认监听 `127.0.0.1:9527`，除旧的 geodata URL 和出口字段外，所有生效字段变更均需重启。
- **UI 与历史：** `ui` 可指向含可读 `index.html` 的目录，或搭配 `--features native-ui` 使用 `ui: embedded` / `ui: embedded-lite`（轻量预览版），内嵌固定版本 doona，运行时不下载也不构建。观测与有界历史默认开启（流量 3,600 点 / 3,600 秒，内存 600 点 / 600 秒）；将 `record_traffic` 或 `record_memory` 设为 `false` 并重启可释放对应缓冲。
- **配置写入与 `--store db`：** `config_write` 默认 `false`，需非空 `secret` 或 `password_auth` 才可开启，涵盖主文件节点/订阅增删改、整源 PUT、受限组 PATCH、非凭据 include 编辑及校验后的 geodata 更新（激活失败后不自动回滚已写入字节，避免并发外部编辑）。读取配置会遮蔽 listener secret，含 listener secret 的源文件不能整源写入，但可以编辑其中的组、节点和 provider。使用 `--store db` 时运行数据库当前修订，仅在库空时导入 `-c`。
- 详见[原生设置](./reference/experimental.md#native_api)、[API 契约](./reference/api.md#原生-api)、[配置来源与重载安全](./reference/api.md#配置来源校验与操作)、[主文件条目与 geodata 管理](./reference/api.md#主文件条目与-geodata-管理)及[配置数据库](./reference/api.md#配置数据库--store-db)。

### Clash API
- `experimental.clash_api.external_controller` 非空即启用；没有防火墙和非空 `secret` 保护时应只绑定 loopback（`secret` 为空会关闭认证）。
- 相对路径 `external_ui` 依次查找 `<data_dir>`、`/var/share/honk` 和工作目录；都不存在时按 `assets.ui.url`（可用 `HONK_UI_DOWNLOAD_URL` 覆盖）与 `assets.ui.route`（默认继承 `assets.route`，未配则走普通路由）下载 ZIP 到 `data_dir` 下。

### 状态缓存（`cache_file`）
- 默认将 Selector 选择和延迟样本保存在 `<data_dir>/state/honk.db`。
- 设 `experimental.cache_file.enabled: true` 后，在未启用原生 API 时还会保存 Clash 模式与 GLOBAL 选择（原生 API 启用时这两项保持临时）；再加 `store_dns: true` 可持久化符合条件的 DNS 应答。设 `enabled: false` 则上述状态均不保存。
- 旧键 `path`、`cache_id`、`store_fakeip` 已失效；首次启动会自动导入并删除旧 `cache.db`（见[升级说明](./reference/experimental.md#从-cachedb-升级)）。

### NFQUEUE（首包保留 UDP）
- **TC 后端：** `global.nfqueue_enable` 默认 `true`，通过固定队列 `320` 与自有 nftables 对象（`inet honk_nfqueue` / `udp_decision`；运行期间防火墙管理器不得修改）暂存有歧义的 LAN 转发 UDP。变更需重启；mock eBPF、缺少 `legacy-tc` 或前置检查失败时会记 warning 并在当前进程关闭 NFQUEUE，不改写配置文件。
- **XDP / TUN 后端：** 省略 `global.nfqueue_enable` 时自动关闭并产生一条 `datapath-nfqueue-auto-disabled` Info；显式写 `false` 可静默。若 `global.nfqueue_enable` 或已弃用的 `experimental.udp_nfqueue.enabled` 任一为 `true`（即使另一处为 `false`），均会直接拒绝。

详见 [Global 参考](./reference/global.md)、[Experimental 参考](./reference/experimental.md)与 [UDP NFQUEUE 设计](./design/nfqueue.md)。

## 预热与拨号预算

这些机制彼此独立，都受已配置组或显式预算限制，不会随原始订阅规模无限增长。按需 Clash 延迟测试走另一条路径：冷的 session/QUIC 节点只在临时 runtime 里预热 transport，测量结束后关闭。

| 机制 | 配置项 | 默认 | 行为 |
| --- | --- | --- | --- |
| 裸 TCP 预连接 | `preconnect_node_count` | `'auto'` | 启动时执行一轮。`'auto'` 最多选择 8 个合格节点，优先组当前选择，并最多并发 4 个尝试；`0` 关闭。显式 `N` 最多选择 N 个节点，最多并发 min(N, 8) 个。带 session 的 AnyTLS/VLESS 模式、QUIC、`direct` 和 `block` 会跳过。 |
| Selector 常驻 | — | 始终启用 | 保持每个 Selector 已配置叶节点的热态，包括不健康但被显式选中的节点。协议允许时保留可复用的 session/client 或一条到服务端的裸 TCP；切换选择和 reload 只转移所有权，不打断活动流。 |
| UDP 预热集合 | `udp_warm_node_count` | `0` | 每组每个 IP 族取前 `min(N,3)` 个 UDP 叶节点，最多并发 4 个尝试，驻留节点不超过 `4×N`。UDP 和 Selector 的所有权互不影响。 |
| 并发拨号上限 | `max_concurrent_dials` | `64` | 按 generation 限制物理代理连接和握手。Ready 池命中、已热 transport 上的逻辑流、`direct` 和 `block` 不占额度；重叠的 reload generation 还共用启动时的描述符 gate。 |

周期 HTTP 健康检查和 Clash 延迟测试用同一条临时预热路径：冷但可复用的 transport 在计时之外预热，结束后关闭。报告的延迟是预热连接上第二个请求的耗时，也就是一次往返，不含拨号和 TLS 握手。只有预热后的目标交换成功，才报告健康并提供选择 RTT；setup 或交换失败都会更新活性和冷却，但不产生延迟样本，也不计排名 strike。扫描不会给每个节点留一条空闲隧道。

详见 [组选择设计](./design/groups.md)。

## 运行

```bash
# 使用内嵌目标文件的真实 eBPF。
sudo ./target/release/honk-core --config /etc/honk/config.dae

# 使用外部目标文件的真实 eBPF。
sudo ./target/release/honk-core \
  --config /etc/honk/config.dae \
  --bpf-object /etc/honk/honk-ebpf.o

# 使用 mock 后端进行非特权开发。
cargo run --release -p honk-core -- \
  --config config.min.dae --mock-ebpf --debug
```

详见 [CLI 参考](./reference/cli.md)。

## 校验建议

1. 从仓库的 `config.min.dae` 或 `config.dae` 开始，替换其中的接口、endpoint 和凭据。
2. 确认每条路由规则和 `fallback`、DNS `fallback`、组 `final`，以及 `->` 后面的代理目标，都按场景指向已有的组、节点、`direct` 或 `block`。
3. 对首连域名规则使用 `dial_mode: domain`/`domain++`，或者确保客户端 DNS 经过 honk，填充域名路由 map。
4. 修改组或策略后，SIGHUP 会重建 `GroupManager`；仍有效的 Selector 选择会迁移到新的运行时 generation。
5. 修改 `global.nfqueue_enable` 后要重启；想启用暂存，就先确认真实 eBPF 后端和启动前置条件都满足，并确认防火墙管理器不会改 `inet honk_nfqueue` / `udp_decision`。
6. 增改配置 fixture 时，运行 `cargo test -p honk-config`，保持解析器示例有效。

## 相关文档

- [快速迁移指南](../migration/zh/quick-migration.md)
- [设计总览](./design/overview.md)
- [Global 配置参考](./reference/global.md)
- [DNS 发布运维](./operations/dns-rollout.md)
