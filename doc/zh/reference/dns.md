# DNS 配置参考

`dns { ... }` 用 dae 语法配置 DNS，覆盖命名上游、平铺路由与解析器管线、节点域名路由、hosts 快照、EDNS Client Subnet、缓存策略和可选的独立 listener。

> **建议：** 新配置请使用新版 DNS（Tier 2）：平铺 `routing {}`、`cache {}`，以及按需使用的 `resolver {}` 和 `node_host {}`。旧版 Tier 0 语法（`routing { request {} response {} }` 与 `optimistic_cache*`）仍保留兼容（见[旧版 DNS 语法（Tier 0）](#旧版-dns-语法tier-0)），但新旧写法不能混用。

## 快速开始

### 极简分流 DNS

直接用平铺 `routing {}` 与 `cache {}` 实现国内直连、海外走代理 DoH。只要任意上游使用了域名（例如 `dns.google`），同时配置 `global { bootstrap_resolver: '223.5.5.5:53' }`：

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

### 推荐防污染分流 DNS

此配置启用本机 `/etc/hosts`、IPv4 偏好、国内双上游对冲解析器（`cn_direct`）、基于 `accept: resp_ip(geoip: cn)` 的防污染回退（`smart_cn`）、屏蔽 `HTTPS`/`SVCB` 与广告域名，并附带可选的订阅节点域名规则 `node_host {}`。建议搭配 `global { bootstrap_resolver: '223.5.5.5:53' }`：

```dae
dns {
    use_host: true
    ipversion_prefer: 4
    cache {
        size: 10000
    }

    upstream {
        # 国内直连上游（IP 字面量无需 bootstrap 解析）
        alidns: 'udp://223.5.5.5:53' -> direct
        dnspod: 'udp://119.29.29.29:53' -> direct
        # 经代理组访问的可信海外上游
        googledns: 'https://dns.google/dns-query' -> proxy
    }

    resolver {
        cn_direct {
            upstream: fallback(alidns, dnspod, wait: 150ms)
            ttl: 60..600
        }
        smart_cn: fallback(cn_direct, googledns, accept: resp_ip(geoip: cn))
    }

    node_host {
        # 可选：直连解析匹配订阅的节点服务器域名
        subtag(MyAirport) -> alidns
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

## 从旧版 DNS 或 dae 迁移

完整升级步骤见[快速迁移指南](../../migration/zh/quick-migration.md)。从旧版 Tier 0 或上游 `dae` 迁移到新版 Tier 2 的关键对应关系：

| 旧版 DNS / `dae` | 新版 DNS（Tier 2） | 注意事项与常见坑 |
| --- | --- | --- |
| `routing { request { ... } response { ... } }` | 平铺 `routing { ... }` + 解析器 `accept:` 或 `response { ... }` | 即使跨 `include` 也禁止混用平铺与旧版路由（`mixed-dns-routing`）。 |
| 旧版 `routing.response` 中的 `ip(...)` | `accept:` 与管线 `response { ... }` 中的 `resp_ip(...)` | 管线中写 `ip(...)` 会被拒绝（`invalid-dns-pipeline`）。 |
| `optimistic_cache*`、`max_cache_size` | `cache {}`（`size`、`ttl` 等） | 禁止与旧版缓存标量混用（`mixed-dns-cache`）。**默认 `ttl` 从 `600` 秒变为 `0`（遵循上游报文 TTL）**，且 **`cache { size: 0 }` 会直接报错**（`invalid-dns-cache`），不会像旧版那样钳位到 `1`。 |
| `routing.request` 中的 `subtag(...)` | 独立 `node_host { subtag(...) -> ... }` | 禁止混用 `node_host` 与旧请求 `subtag()`（`mixed-dns-node-host`）；平铺 `routing` 拒绝 `subtag()`。 |
| `default: <target>` | `fallback: <target>` | `default:` **仅限**旧版 `request`/`response`；平铺 `routing`、`node_host` 和管线 `response` 只认 `fallback:`。 |
| `dns.hosts_file` | 可重复的 `dns.use_host` | `hosts_file` 已移除并报错 `removed-dns-hosts-file`；改用 `use_host: true`（`/etc/hosts`）或规则文件路径。 |
| `global.fallback_resolver` | `global.bootstrap_resolver` | `fallback_resolver` 在运行时被忽略；请将 `global.bootstrap_resolver` 设为数字 `IP:port`、`udp://IP:port` 或 `tcp://IP:port`。 |

## 解析器管线

`dns { ... }` 支持三个层级，并统一编译为同一套执行模型：

- **Tier 2（推荐）：** 平铺客户端 `routing { ... }`、`cache { ... }`，以及按需配置的 `resolver { ... }` 与 `node_host { ... }`。
- **Tier 1（过渡）：** 保留旧 `routing.request` 和 `routing.response` 表，并增加可供 `request` 规则和其他解析器引用的命名 `resolver { ... }`（旧版 `response` 不可调用解析器）。
- **Tier 0（旧版）：** `routing.request`、`routing.response` 与旧版缓存标量（`optimistic_cache*`、`max_cache_size`）。

即使跨 `include` 文件，也不能混写平铺路由与旧版路由（`mixed-dns-routing`）、旧版缓存标量与 `cache {}`（`mixed-dns-cache`），或旧请求 `subtag()` 与 `node_host`（`mixed-dns-node-host`）。

```dae
dns {
    cache { size: 10000 }
    upstream {
        primary: 'udp://192.0.2.53:53' -> direct
        backup: 'tcp://192.0.2.54:53' -> direct
    }
    resolver {
        local {
            upstream: fallback(primary, backup, wait: 500ms)
            ttl: 60..300
        }
        local_v4: local -> prefer(ipv4)
    }
    node_host { qname(suffix: nodes.example) -> primary }
    routing {
        qtype(https, svcb) -> reject(nodata)
        ingress(bind) -> local_v4
        fallback: local
    }
}
```

解析器和上游共用一个 ASCII 小写命名空间（`[a-z0-9_.-]`）。只要启用了任意管线特性（`resolver`、`node_host`、平铺 `routing` 或 `cache {}`），**无论是解析器名还是上游名**，都不能使用保留关键字（`asis`、`hosts`、`reject`、`reply`、`accept`、`direct`、`fallback`、`parallel`、`forward`、`cache`、`prefer`、`project`、`ttl`、`ecs`、`drop_qtype`、`response`），也不能重复声明（`dns-name-conflict`）。解析器名此外也不能命名为 `default`。

解析器可写成 `key: value` 设置块，也可写成阶段链，如上例中的 `local` 和 `local_v4`。设置块字段有 `upstream`、`timeout`、`ecs`、`cache`、`project`、`prefer`、`ttl`、`drop_qtype`、`reject`、`reply` 和 `response`。`upstream` 必须指定解析器或上游名称、`asis`、`hosts`，或它们组成的 `fallback`/`parallel` 组合。`forward(name[, timeout: <duration>])` 在链中指定目标，并可附加超时。

### 续行规则、阶段执行顺序与 `accept:`

- **行首连接符续行：** 阶段链跨行书写时，必须把带空格的 `->` 或 `|>` 放在**下一行行首**。把 `->` 或 `|>` 留在行尾会被拒绝（`invalid-dns-pipeline`）。续行之间允许只有 `#` 注释的行，但空行会中断该链。平铺规则里条件与第一个目标阶段之间必须用 `->`，后续阶段连接允许使用带空格的 `->` 或 `|>`。解析器设置块里的 `key: value` 字段不支持用阶段连接符续行。
- **自动规范化阶段执行顺序：** 一条链必须正好有一个目标阶段，其他每种阶段最多一个；重复阶段会被拒绝。无论在块中还是链中按何种顺序书写，各阶段都会自动按规范顺序编译和执行：
  1. `cache(off)`
  2. `drop_qtype(...)`
  3. `ecs(...)`
  4. 目标阶段（`forward` / 上游 / 解析器 / `asis` / `hosts` / `accept` / `reject` / `reply` / `fallback` / `parallel`）
  5. `timeout(...)`
  6. `response { ... }`
  7. `ttl(...)`
  8. `prefer(...)`
  9. `project(...)`
  多层解析器嵌套时：离上游最近的 `ecs` 生效（被遮蔽会报 `shadowed-ecs-policy`）；最小的 `timeout` 生效；最外层的 `ttl` 生效并覆盖 `fixed_domain_ttl`（被遮蔽会报 `shadowed-ttl-policy`）；`drop_qtype` 丢弃了 `prefer` 所偏好的地址族时会报 `drop-preferred-qtype`。
- **组合条件 `accept: <conditions>`：** `fallback(...)` 和 `parallel(...)` 支持可选的 `accept:` 参数，可填写 response 侧条件表达式（用 `&&` 连接、可 `!` 取反的 response 谓词，如 `resp_ip(...)`、`rcode(...)`、`has_wanted_ans`、`cname(...)`、`qname(...)`）。分支应答必须满足 `accept:` 才会被采纳，否则 `fallback` 转入下一分支（`parallel` 等待其他分支）。用它可以简洁表达防污染分流，无需再套一层 `response {}`：

```dae
dns {
    cache {}
    upstream {
        cn_udp: 'udp://223.5.5.5:53' -> direct
        overseas: 'https://dns.google/dns-query' -> proxy
    }
    resolver {
        smart_split: fallback(cn_udp, overseas, accept: resp_ip(geoip: cn))
            -> ttl(60..)
            -> prefer(ipv4)
    }
    routing {
        fallback: smart_split
    }
}
```

- **图上限与诊断提示：** 解析器引用不能成环。每条路径上的解析器引用、组合分支和 `response` 表共用 8 层深度上限。组合包含 2 到 4 个分支；一条链的分支合计最多 4 个并发叶子。`parallel` 不能包含另一个 `parallel`。当 `fallback` 或 `parallel` 的次级分支（`index > 0`）指向 `tcp://` 或 `tls://` 上游且 `wait` 小于 `500ms` 时，honk 会发出 `short-dns-secondary-wait` 警告，提示过短的等待时间可能在 TCP/TLS 握手完成前到期。

### 阶段

| 阶段 | 参数 | 作用 |
| --- | --- | --- |
| 上游或解析器名 | 标识符 | 查询该上游，或执行该命名解析器。 |
| `forward(name[, timeout: <duration>])` | 目标名；可选正时长 | 选择目标，并把超时应用到该阶段。 |
| `asis` | | 重新查询被拦截的原始目的地址。没有原始目的地址时失败。 |
| `hosts` | | 用 `use_host` 快照回答 IN A/AAAA；未命中时继续下一条规则或分支，没有下一条时返回不匹配。 |
| `reject` 或 `reject(nodata\|nxdomain\|refused)` | 可选 RCODE | 返回该 RCODE 的本地应答；裸 `reject` 是 `nodata`。 |
| `reply(IP, ..., [ttl: <seconds>])` | 一个或多个字面 IP；可选正 TTL，默认 `60` | 返回合成的 NOERROR 应答，带上匹配的 A/AAAA 记录；其他 QTYPE 得到 NODATA。`reply` 默认不发布路由事实；设置 `project(on)` 后，只有符合条件且非回环、非未指定的字面地址才发布。 |
| `fallback(branch, ... [, wait: <duration>] [, primary_timeout: <duration>] [, accept: <conditions>])` | 2 到 4 条用 `->` 连接的阶段链 | 按顺序启动分支。前一个分支失败、返回不可用应答或不满足 `accept:`（若已设置）时启动下一个分支；设置 `wait` 时，等待到期也会启动下一个分支；任何分支返回 `Closed` 或 `BudgetExceeded`，或第一分支出现拒绝、过载或终止型上游错误，都会结束整组；`primary_timeout` 限制第一个分支。 |
| `parallel(branch, ... [, wait: <duration>] [, primary_timeout: <duration>] [, accept: <conditions>])` | 2 到 4 条用 `->` 连接的阶段链 | 符合推测执行资格的分支同时启动；不符合资格的分支会等待，直到取得主分支资格。设置 `accept:` 时仅满足条件的应答获胜。`primary_timeout` 限制第一个分支的执行时间。可以设置 `wait`，但它只在 `fallback` 中错开分支启动时间。 |
| `accept` | | 仅用于 response 表：保留当前应答并结束该表。 |
| `cache(off\|false)` | | 该路径绕过缓存读写；普通阶段链可直接使用，`fallback` 或 `parallel` 内则要放在整个组合上，不能放在分支内。 |
| `drop_qtype(type, ...)` | QTYPE 名称或数字码 | 在交换前对匹配的 QTYPE 返回 NODATA，不缓存也不生成路由投影。 |
| `ecs(strip\|auto\|auto(IPv4)\|IPv4\|IPv4/prefix)` | | 覆盖该路径的 ECS：停用 honk 注入的 ECS 并原样转发原始查询、自动推断或设置前缀。离上游最近的策略优先。 |
| `prefer(ipv4\|ipv6\|off\|none)` | | 覆盖该路径渲染时的地址族偏好。 |
| `project(on\|true\|off\|false)` | | 启用或禁止该路径的路由投影。 |
| `ttl(<n> \| <min>..<max> \| <min>.. \| ..<max> \| min: <n> \| max: <n> \| min: <n>, max: <n>)` | 正的 `u32` 边界（`min <= max`） | 把正应答的所选 TTL 限制在闭区间内。单个值同时设置上下界；单边开放写法（`ttl(60..)`、`ttl(..300)`、`ttl(min: 60)`、`ttl(max: 300)`）仅限制下界或上界。 |
| `timeout(<duration>)` | 正时长 | 限制该路径的交换；最小的边界生效。 |
| `response { ... }` | response 规则表 | 判断返回的应答。每个 `response` 阶段在每个新的上游应答上按书写顺序执行（Tier 2 中包含 NXDOMAIN、SERVFAIL 和 NODATA）。 |

时长接受 `ms` 或 `s` 后缀，如 `150ms`、`2s`，也可以是不带单位的毫秒数。请求链中的裸 `accept` 会被拒绝。`reject`、`reply` 和 `drop_qtype` 不读取也不写入缓存。`hosts` 地址条目不读取也不写入缓存；`hosts` 别名会为目标名称重新选择请求计划，该计划可以使用缓存或查询上游，合成应答不缓存。

Tier 2 的平铺 `routing`、`node_host` 和 `response` 表只接受 `fallback:`，不接受旧版别名 `default:`。平铺 `routing` 中，除非声明了名为 `default` 的上游，否则必须显式写出 `fallback:`。`response` 表使用相同的规则语法和下文列出的 response 谓词；`upstream(name)` 匹配产生该应答的叶子上游，不是解析器名。命中的 response 规则可以保留当前应答（`accept`）、返回合成应答（`reject` 或 `reply`），或转查其他上游或解析器（单次遍历最多 3 个上游）。

### 管线条件

同一规则里的条件用 `&&` 连接；谓词参数按 OR 组合；谓词前加 `!` 表示取反。

| 语法 | 表 | 含义 |
| --- | --- | --- |
| `qname(...)` | Request、response、`node_host` | 用 `suffix:`、`keyword:`、`full:`、`regex:`、`geosite:` 或裸后缀匹配查询名。 |
| `cname(...)` | Response | 用与 `qname` 相同的匹配形式匹配应答中的 CNAME 目标。 |
| `qtype(type, ...)` | Request、response、`node_host` | 匹配 QTYPE 名称或数字码。 |
| `qclass(in, ch, hs, any, ...)` | Request、response、`node_host` | 匹配 QCLASS 名称或数字码。 |
| `sip(IP, CIDR, ...)` | Request、`node_host` | 匹配逻辑客户端来源。 |
| `ingress(transparent, bind, internal, api)` | Request、`node_host` | 匹配查询来源。 |
| `subtag(tag, ...)` | 仅 `node_host` | 匹配订阅 tag：精确值、`keyword:` 或 `regex:`，区分大小写。 |
| `upstream(name, ...)` | Response | 匹配产生应答的叶子上游；名称按 ASCII 转小写。 |
| `resp_ip(IP, CIDR, geoip: name, ...)` | Response | 匹配属于某个 CIDR 或 GeoIP 集的任一应答 IP。管线 `response {}` 与 `accept:` 中请用 `resp_ip(...)`（旧版 `ip(...)` 在此处会被拒绝）。 |
| `rcode(noerror, formerr, servfail, nxdomain, notimp, refused, ...)` | Response | 按名称或数字值匹配响应码。 |
| `has_resp` | Response | 存在应答报文时匹配。 |
| `has_wanted_ans` | Response | 应答中存在所查询 QTYPE 的记录时匹配。 |

`sip` 和 `subtag` 在来源或订阅 tag 不存在时，即使取反也为 false。`qname`、`qtype`、`qclass`、`sip` 和 `ingress` 是请求侧谓词；`cname`、`upstream`、`resp_ip`、`rcode`、`has_resp` 和 `has_wanted_ans` 只在 response 中有效。`node_host` 规则还能看到索引主机的订阅 tag；平铺 `routing` 和 response 表中会拒绝 `subtag`。

### 缓存块

`cache {}` 设置新版平铺缓存策略，不能与旧版缓存标量同时声明（`mixed-dns-cache`），也不能声明两次。默认值：`size: 10000`、`ttl: 0`、`neg_ttl: 300`、`stale_ttl: 30`、`stale_retention: 3600`、`persist: true`。与旧版 `optimistic_cache_ttl`（默认 `600` 秒）不同，`cache {}` 默认 `ttl: 0`（遵循上游报文 TTL）；与 `max_cache_size: 0`（钳位到 `1`）不同，`cache { size: 0 }` 会直接报错（`invalid-dns-cache`）。修改钳位后的有效容量必须重启。

| 字段 | 含义 |
| --- | --- |
| `size` | 最大应答条目数；必须为正（`> 0`，否则报 `invalid-dns-cache`），并遵循 [`max_cache_size`](#max_cache_size) 的分片与字节预算规则。**修改需重启。** |
| `ttl` | 带记录的正 NOERROR 应答的缓存和回复 TTL（秒）；`0`（默认）使用非 OPT 报文的最小 TTL。解析器 `ttl` 阶段会改为限制应答 TTL；否则由 `fixed_domain_ttl` 覆盖此值。 |
| `neg_ttl` | NXDOMAIN、SERVFAIL 和 NODATA 生命周期的上限。 |
| `stale_ttl` | 写入 serve-stale 正应答的 TTL；`0` 保留缓存里的报文 TTL。 |
| `stale_retention` | 过期的正应答或 NODATA 仍可用于 serve-stale 的秒数。 |
| `persist` | 严格布尔值（仅接受 `true` 或 `false`）：正缓存写入是否通知 [`store_dns`](./experimental.md) 持久化。 |

没有 `cache {}` 块时，使用旧版缓存默认值，包括 600 秒固定 TTL。`cache(off)` 绕过复用；`project(off)` 独立禁止路由更新。仅 `prefer` 或 `project` 不同的包装器共享缓存条目；不同解析链不共享。Tier 2 `reject` 和 `drop_qtype` 不缓存也不清除路由事实。旧版响应 `reject` 会发布合成应答，但缓存资格仍按原始上游应答判断；例如上游 `REFUSED` 被渲染为空 `NOERROR` 后仍不缓存。`reply` 默认不投影，也不清除地址族。

## 字段

| Key | 语法层级 | 默认值 | 含义 |
| --- | --- | --- | --- |
| `bind` | 新版 / 旧版 | `省略`（`""`） | 可选的独立 DNS listener；空值只关掉这个 listener。**修改需重启。**见 [`bind`](#独立-listenerbind)。 |
| `use_host` | 新版 / 旧版 | `省略`（`false`） | 可重复配置的 hosts 来源：`true` 或路径 `/etc/hosts` 按标准 hosts 语法读取，其他路径按 OxiDNS 兼容的规则文件读取。见 [`use_host`](#hosts-快照use_host)。 |
| `client_subnet` | 新版 / 旧版 | `省略`（`""`） | 命名上游使用的可选 EDNS Client Subnet 预设值，可取 IPv4、IPv4 CIDR、`auto` 或 `auto(IPv4)`。见 [`client_subnet`](#edns-client-subnetclient_subnet)。 |
| `ech_upstream` | 新版 / 旧版 | `省略` | 用于严格 ECH 发现的直连加密 DNS 上游。见 [ECH 发现](#ech-发现ech_upstream)。 |
| `upstream { ... }` | 新版 / 旧版 | `省略`（`default: 'udp://223.5.5.5:53'`） | 命名上游服务器，即 Clash 配置中的 `nameserver`；第一个显式 `upstream` 块会替换内置条目。见[上游](#上游)。 |
| `routing { ... }` | 新版 / 旧版 | `省略`（无规则；request fallback 为 `default`；response fallback 为 `accept`） | 新版 Tier 2 平铺客户端规则，或旧版 Tier 0/1 `request` 和 `response` 表；第一条匹配的规则生效。见[解析器管线](#解析器管线)和[DNS 路由](#dns-路由)。 |
| `resolver { ... }` | **新版** | `省略` | 命名解析器管线，可用于 Tier 2 规则、Tier 1 请求路由和其他解析器。见[解析器管线](#解析器管线)。 |
| `node_host { ... }` | **新版** | `省略` | 专用于订阅节点与物理节点域名的规则表。见[节点服务器域名](#节点服务器域名)。 |
| `cache { ... }` | **新版** | `省略` | 平铺缓存策略（默认 `ttl: 0` 报文 TTL）；不能与旧版缓存标量组合。有效 `size` **修改需重启。**见[缓存块](#缓存块)。 |
| `ipversion_prefer` | 新版 / 旧版 | `省略`（`both`） | 地址族偏好；honk 解析不了的值保持 `both`，并输出诊断。见 [`ipversion_prefer`](#ipversion_prefer)。 |
| `fixed_domain_ttl { domain: seconds }` | 新版 / 旧版 | `省略`（空） | 按域名覆盖正应答和 NODATA 的 TTL；写 `0` 时，除带解析器 `ttl` 阶段的正应答外，所有响应码的应答都不缓存。见 [`fixed_domain_ttl`](#fixed_domain_ttl)。 |
| `optimistic_cache` | 旧版 | `省略`（`true`） | 启用正、负缓存的读取和写入。新配置请优先用 `cache {}`。见 [`optimistic_cache`](#optimistic_cache)。 |
| `optimistic_cache_ttl` | 旧版 | `省略`（`600` 秒） | 可缓存且带记录的正 NOERROR 应答的固定缓存和报文 TTL；`0` 使用上游的最小 TTL。新配置请优先用 `cache { ttl: ... }`。见 [`optimistic_cache_ttl`](#optimistic_cache_ttl)。 |
| `optimistic_stale_reply_ttl` | 旧版 | `省略`（`30` 秒） | serve-stale 正应答使用的 TTL；`0` 保留缓存里已按策略改写的 wire TTL。新配置请优先用 `cache { stale_ttl: ... }`。见 [`optimistic_stale_reply_ttl`](#optimistic_stale_reply_ttl)。 |
| `max_cache_size` | 旧版 | `省略`（`10000`） | 缓存条目数上限，钳位到 `1..=100,000`；同时决定分片字节预算。钳位后的有效容量**修改需重启。**新配置请优先用 `cache { size: ... }`。见 [`max_cache_size`](#max_cache_size)。 |

所有 key 都是可选的。默认值栏写 `省略`，表示该 key 可以省略，括号里是它的默认值或等效写法。标量的延伸范围、注释规则和布尔取值见[解析规则](#解析规则)。

**需重启才生效的 DNS 相关配置（SIGHUP reload 会拒绝）：**

- `dns.bind` 的主机、端口或传输集合变化（见 [`bind`](#独立-listenerbind)）。
- 钳位后的有效缓存容量（`cache.size` 或 `max_cache_size`）。
- 位于 `global {}` 中的 DNS syslog 审计项（`syslog_addr`、`syslog_dns_enabled`、`syslog_cee_enabled`、`syslog_hostname`、`syslog_app_name`）——即使当前关闭，修改这 5 项仍需重启；启用 `syslog_dns_enabled` 还要求二进制编译时开启默认关闭的 Cargo feature `dns-syslog`（见 [DNS syslog 设计](../design/dns-syslog.md) 与 [`global.syslog_dns_enabled`](./global.md#syslog_dns_enabled)）。

## 独立 listener（`bind`）

独立监听使用普通 host-netns socket。TUN 和启用 Host 出口的 XDP 在 bind/listen 前必须设置并回读有效的 `global.so_mark_from_dae`，accepted TCP 继承它；两者均在捕获前预备已启用的监听地址。独立 TUN DNS 始终在 plain 域学习，包括回环客户端。XDP Host 的回环客户端使用活动出口共享的 Host 事实域，其他客户端使用独立监听域。所有 Host 出口离线时，回环查询仍有应答，但不发布 Host 事实。持久 TCP 每帧重查准入。其他 XDP、TC 和普通嵌入保留原先不打 mark 的独立监听。

| 值 | 结果 |
| --- | --- |
| 省略或 `""` | 不创建独立 listener。 |
| 数字 `IP:port`，如 `127.0.0.1:1053` 或 `[::1]:1053` | UDP listener。 |
| `udp://host:port` | UDP listener。 |
| `tcp://host:port` | TCP listener。 |
| `tcp+udp://host:port` | 在同一地址和端口创建 TCP 和 UDP listener。 |

主机名必须带 scheme，例如 `udp://localhost:1053`。IPv6 字面量必须加方括号。`tcp+udp://:1053` 这种空 host 表示通配地址。每种形式都要显式写出十进制 `u16` 端口。端口写 `0` 表示申请临时端口，honk 会记录最终选定的地址。

裸主机名无效。解析器还会拒绝 userinfo、path、query、fragment、反斜杠、IPv6 zone identifier、错误的方括号、不支持的 scheme 和超范围的端口。用主机名时，honk 按系统解析顺序逐个尝试地址，选出第一个能让所有请求传输都绑定成功的地址。绑定是同步执行的，而且必须全部成功；有一个失败，honk 就关掉其他已选的 socket，让启动失败。

listener 归进程所有。SIGHUP reload 接受语义等价的不同写法；但主机、端口或传输集合只要变了，就算需重启项，SIGHUP 会拒绝。通配绑定或绑在 LAN 侧会暴露一个无认证的递归解析器，必须用主机防火墙限制来源，绝不能发布到不可信网络。

TC 上监听 `:53` 不会抢先于 LAN 流量策略接收查询：即使 dnsmasq 或 `dns.bind` 占用 socket，非 `must` 的 LAN TCP/UDP53 仍进入 honk 透明 DNS。Host-loopback 与显式 native `direct(must)` 仍可到达普通 listener，见[监听器矩阵](../design/dns.md#dns-所有权状态机)。TUN 的系统 local RPDB rule 在捕获前处理本地目的；被捕获的 Direct 使用 Endpoint relay，不是 TC native 投递。

```dae
dns {
    bind: 'tcp+udp://127.0.0.1:1053'
}
```

## Hosts 快照（`use_host`）

`use_host` 可以重复配置。不区分大小写的 `true`、`yes`、`1` 或 `on` 会把 `/etc/hosts` 加进来。`false`、`no`、`0`、`off` 或空值不加来源，也不会移除此前的来源。其他值都是路径。`/etc/hosts` 不管是用 `true` 加入还是直接写成路径，都按标准 `IP canonical-name aliases...` 语法读取；其他路径都是 OxiDNS 兼容的 `matcher target...` 规则文件。honk 按声明顺序把每个来源读一次，合并成一份快照；后面的来源会覆盖前面相同的精确名称或 matcher。同一路径只加载一次。

```dae
dns {
    use_host: true
    use_host: false # 不会移除上面加入的 /etc/hosts。
    use_host: 'hosts.txt'
}
```

绝对路径保持原样。相对路径依次在 `global.data_dir` 下、`/var/share/honk` 下和工作目录里找已有的副本；三处都没有时，路径仍定位到 `global.data_dir` 下。查询时只用生成好的不可变快照，不做文件 I/O。

自定义 matcher 支持 `full:example.com`，也可以只写不带前缀的精确名称；`domain:example.com` 匹配该名称以及标签边界内的所有子域；另外支持 `keyword:text` 和 `regexp:pattern`。匹配优先级依次是精确名称、最长的 domain 后缀、第一个匹配的 regexp、第一个匹配的 keyword。同一 matcher 定义多次时，后者替换它的目标。full、domain 和 keyword 名称按 ASCII 大小写不敏感处理，末尾点会归一化。regexp 保持大小写敏感，匹配的是不带末尾点的小写名称；需要忽略大小写时写 `(?i)`。honk 会去掉重复地址。

规则文件每行一个 matcher，后面跟一个或多个 IPv4/IPv6 地址，或者恰好一个别名目标主机名。`#` 总是开始注释，也没有引号机制，所以 matcher 里不能有空白或 `#`。`hosts.txt` 示例：

```text
full:api.example.com 192.0.2.10 2001:db8::10
domain:example.org 192.0.2.20
keyword:internal 192.0.2.30
regexp:^(foo|bar)\.example$ 192.0.2.40 # 共享地址
```

`ipv4only`/`ipv6only` 的硬地址族过滤之后，当没有任何请求计划使用 `hosts` 阶段时，已知名称的 IN class A 或 AAAA 查询优先于 request 规则、缓存查询和上游交换，`reject` 规则也不例外。`hosts` 阶段改为在计划中的位置读取快照。地址条目没有所请求的地址族时，honk 返回 NOERROR/NODATA，不查上游。其他 class 和 qtype 照常走正常管线。本地地址记录默认用 60 秒 TTL；直接选中的地址规则会用计划中的 `ttl` 阶段限制它，`fallback` 或 `parallel` 里的 `hosts` 地址分支仍保持 60 秒。hosts 地址应答不走 honk 的 DNS 缓存。

honk 在 OxiDNS 格式上做了扩展：规则可以只写域名、不写地址，此时这个名称就成为该域名的别名：

```text
full:a.example b.example
domain:corp.example gateway.example
```

目标和 matcher 名称一样要归一化，并且必须是有效主机名。名称与地址混写、写两个域名，或者精确名称以自身为别名，都是无效规则。查询别名的 A 或 AAAA 记录时，honk 用相同 qtype 让目标走完整管线：hosts、request 规则、缓存、上游。应答先给出从查询名称经各级别名到目标的 `CNAME` 记录，再附上目标应答里的 CNAME 和所请求的地址记录。本地别名 CNAME 和本地地址记录用 60 秒 TTL；来自目标应答的记录沿用目标自己的 TTL 策略。合成的应答不缓存；目标查询保留调用者的缓存策略，显式绕过缓存也一样。

派生的目标查询要求恰好一个问题，即 `QD=1`；answer 和 authority section 为空，即 `AN=NS=0`；additional section 为空，或恰好包含一个 OPT，即 `AR=0` 或 `1`。派生查询替换 QNAME，保留事务 ID、全部 header flags、QTYPE 和 QCLASS。有 OPT 时，精确保留它的 class、TTL 和选项字节，根名称 owner 单独编码，不依赖原问题的编码方式。其他 section 形状会让查询在发往目标前就失败；honk 不会把记录直接丢掉，也不会退回去查原名称。

目标为 NODATA 时，honk 返回只含 CNAME 链的 NOERROR；目标为 NXDOMAIN 时，按 RFC 6604 返回带 CNAME 链的 NXDOMAIN。其他完整的 12 位 RCODE 不带 answer 记录：EDNS 客户端收到完整 RCODE；客户端没用 EDNS、无法表示该 RCODE 时，返回不带记录的 SERVFAIL。目标查询失败，本次查询就失败。合成应答保留目标最终应答的 `TC` 位，即使合成后的包没有超出客户端的大小限制。

全部来源合并后，每个别名目标都必须在 8 级以内走到一个不是别名的名称。出现环路，或者链更长，都算无效配置，错误信息会给出对应的 matcher 和目标。经[节点域名 hook](#节点服务器域名) 解析的域名也遵守别名规则。

SIGHUP 会构建新快照。启动时任一来源不可读，或者自定义规则无效，启动就失败。reload 时，新的运行时 generation 会在发布前失败，当前的运行时 generation 继续运行。

## EDNS Client Subnet（`client_subnet`）

ECS 会把近似的客户端网络告诉上游权威服务器。只有 CDN 本地性确实需要时才设置 `client_subnet`，否则留空。该设置只作用于命名上游。

- 显式值：IPv4 地址表示 `/32`；honk 会把 IPv4 CIDR 规范化为网络地址，所以 `203.0.113.7/24` 实际发送 `203.0.113.0/24`。写 IPv6、主机名或端口会让配置失败。
- 自动值：不区分大小写的 `auto` 会带 bypass mark 向 `1.1.1.1` 的 `33434` 到 `33469` 端口发 UDP 探测；`auto(IPv4)` 只替换目标地址。路由选出的本地地址是公网地址时，honk 直接用它。否则每个 TTL 用 3 个独立 UDP 流，最多检查 12 个 TTL，选第一个公网 ICMP 路由跳点。结果总是 `/24`。推断在 2 秒后放弃。探测不依赖 DNS 或 HTTP 服务。
- 刷新：启动时、SIGHUP 时，以及路由、链路或地址变化时，honk 都会为新的 DNS 运行时 generation 解析出一个不可变值。有界探测失败时，这个 generation 不生成 ECS。

改用其他探测目标：

```dae
dns {
    client_subnet: auto(9.9.9.9)
}
```

客户端自己带的 ECS，honk 不会覆盖，`/0` 也不覆盖。客户端查询只要带任何 EDNS 选项，包括自带的 ECS，就既不缓存也不合并；honk 自己添加的 ECS 不影响缓存。生成的 ECS 按下面的规则走：

- 显式 `-> tag` 选择和普通流量路由都走完后，以最终解析出的拨号路径为准。直连尝试可以注入 ECS，`-> direct` 也算；走代理叶节点的尝试不注入。
- 每次 UDP 地址重试，honk 都单独判断。失败的直连尝试带上的 ECS 不会进入后续代理重试。
- 查询没有 ECS、又发往合格的命名上游时，honk 在 cache/singleflight admission 之后加上配置的选项，校验上游回显的 ECS，并在缓存或答复之前只移除自己注入的状态。
- 有效前缀参与 DNS 策略身份，所以自动前缀变化前后的应答不会交叉复用。`asis` 请求保持逐字节不变。

## ECH 发现（`ech_upstream`）

在 `dns { ... }` 中设置 `ech_upstream: secure`，即可要求使用动态发现（`ech=1`）的节点必须启用加密客户端问候（ECH）。在 `upstream { ... }` 中声明 `secure: 'https://dns.example/dns-query' -> direct`。Tier 0、1、2 和结构化配置的字符串字段 `dns.ech_upstream` 均适用同一规则。

名称不区分 ASCII 大小写，不能为空或管线保留关键字（如 `direct`、`reject`、`forward`）。必须唯一指向显式指定 `-> direct` 的 DoH、DoT、DoQ 或 DoH3 上游，不能使用 `resolver` 管线、隐式路由、代理或明文传输。即使在 Tier 0，所选上游重名也报错，不采用最后一条声明。上游使用域名时需配置 bootstrap 解析；替换内置 `default` 后仍需为客户端配置有效的回退目标。

内部 HTTPS 记录查询（类型 65）直接发给该上游，不携带 ECS，绕过包括 `qtype(https, svcb) -> reject` 在内的客户端规则。DNS 连接器本身不执行 ECH 发现。查询失败、记录缺失、配置列表格式错误或没有可选配置时，连接会在发送 ClientHello 前终止。TCP 要求 TLS 1.3。TCP 和 QUIC 均拒绝未接受 ECH 的握手，不回退到明文。

配置 `ech_upstream` 时，若 `ech=1` 且生效的 TLS 服务器名为 IP 字面量，就没有可查询的域名。直连和链式 TCP、QUIC 均在本地拒绝，不回退到未使用 ECH 的握手。后续跳不发起本地发现查询。在最终查询名下的 HTTPS 记录中，honk 选择含可用 ECH 配置且正优先级数值最小的记录。如果其中有优先级为零的记录（AliasMode），honk 不跟随该别名，也不使用这组记录中的 ECH 配置。

显式 `ech_query_server_name`（`ech=<domain>`、Clash 的 `query-server-name` 或 sing-box 的 `query_server_name`）必须配合 `dns.ech_upstream`。它只改变 HTTPS 记录查询名，不改变 SNI 或证书校验名称。导入时不检查当前 DNS 配置。若拨号时生效的配置缺少该上游，honk 会在 DNS 查询、TCP 连接、UDP 绑定或发送 ClientHello 前拒绝新建连接。这是本地能力限制，不影响 Score 评分或节点健康状态。

省略 `ech_upstream` 时，只有 `ech=1` 这类默认发现才通过 bootstrap 解析尽力查询。静态列表不走此查询。直连 QUIC 新建连接时，各地址和重试共用一次发现结果；复用连接不查询。正缓存采用 CNAME 链和选中 HTTPS 记录中的最短 TTL，最长一天。TTL 为 0 时仅供本次连接使用。仅尽力发现模式将空答、不可用答案和查询超时缓存五分钟，其他 DNS 错误不缓存。重载 DNS 设置或清空 DNS 缓存会使发现缓存失效。

嵌入模式下，若宿主解析器只支持地址查询，honk 跳过尽力发现，不改用其他网络。

## 上游

每行写 `name: 'uri'`，后面可选 `-> node-or-group`：

```dae
upstream {
    default: 'udp://223.5.5.5:53'
    google_doh: 'https://dns.google/dns-query' -> proxy
}
```

上游和解析器名在查找前都会按 ASCII 转成小写。请求和应答动作解析器先去掉首尾空白并转小写，再识别关键字或生成目标；结构化旧版目标和声明也同样按 ASCII 转小写。请写小写名称，如 `alidns`。在 dae 语法中，只有大小写不同的两个上游声明会冲突。

启动和 reload 时，完整配置校验会检查生效的请求规则、应答规则，以及 `fallback` 引用的每个上游名称。只解析配置的 API 不做这项校验。第一个显式 `upstream` 块会替换内置条目，所以必须保留名为 `default` 的声明，或者选一个已声明的回退上游，或者把请求 `fallback` 设为 `reject`、`asis`。即使请求规则覆盖了所有查询，`fallback` 校验也免不掉。

后续的 `upstream` 块，honk 会追加到第一个块后面。没有解析器管线时，除 `ech_upstream` 指向的名称外，重复名称使用最后一条声明。使用 `resolver`、`node_host`、平铺 `routing` 或 `cache {}` 时，重复的上游或解析器名称，以及与管线保留关键字同名的上游名称，都是 `dns-name-conflict` 错误。

### URI scheme 与默认值

| URI 形式 | 运行时协议 | 默认端口 / path |
| --- | --- | --- |
| `host[:port]` 或 `udp://host[:port]` | UDP；应答带 `TC` 时改用 TCP 重试 | `53` |
| `tcp://host[:port]` | TCP DNS | `53` |
| `tcp+udp://host[:port]` 或 `udp+tcp://host[:port]` | 与 UDP 相同 | `53` |
| `tls://host[:port]` | DNS over TLS（DoT） | `853` |
| `https://host[:port][/path]` | DNS over HTTPS（DoH，HTTP/2） | `443`，path 为 `/dns-query` |
| `h3://host[:port][/path]` 或 `http3://host[:port][/path]` | DNS over HTTP/3（DoH3） | `443`，path 为 `/dns-query` |
| `quic://host[:port]` | DNS over QUIC（DoQ） | `853` |

scheme 只能小写。未知或大写的 scheme，honk 不会拒绝，而是把整个字符串当作 UDP 地址，所以要自己检查拼写。

带端口的 IPv6 字面量要加方括号，例如 `[2606:4700:4700::1111]:53`；不带端口的 IPv6 字面量用默认端口。

```dae
upstream {
    default: 'udp://[2606:4700:4700::1111]:53'
    cloudflare_v6_dot: 'tls://[2606:4700:4700::1111]:853?tls_server_name=cloudflare-dns.com'
}
```

基于 TLS 的协议由解析器从主机名派生 `tls_server_name`。证书校验需要 DNS 名称时，IP 字面量 endpoint 要显式写 query 参数：

```dae
cloudflare_dot: 'tls://1.1.1.1:853?tls_server_name=cloudflare-dns.com'
```

这个参数会从拨号地址里移除，并覆盖从主机名派生的值。key 名区分大小写，值不做百分号解码，出现多次时最后一个非空值生效。其他 query 项留在地址里；写在 DoH 或 DoH3 路径之后时，它们会成为请求 URI 的一部分。

DoH 和 DoH3 用 `application/dns-message` 发 `POST` 请求。HTTP authority 是 endpoint 的主机和端口。`tls_server_name` 只改 SNI 和证书校验，所以 IP 字面量形式的 DoH 服务器必须接受把这个 IP 当作 authority。

### 出站选择

末尾的 `-> tag` 强制该上游走指定的节点或代理组。`-> direct` 直接拨号，不经过流量路由；`-> block` 让每个查询都失败。tag 与任何节点或组都不匹配，或者组里没有可用节点时，查询失败，不会退回直连。省略后缀时，honk 解析上游目的地址，再套用普通流量的 `routing { ... }` 规则；这条路由仍然可以选到代理叶节点。旧版的同行写法 `name: 'uri' outbound: tag` 也还接受。

```dae
upstream {
    default: 'udp://223.5.5.5:53' -> direct
}
```

流量路由把上游当作 honk 自己发起的流量。输入有上游主机名、解析出的 IP 和端口、来源 `0.0.0.0:0`，还有 `l4proto`；上游主机名只在写明了的时候才有。`l4proto` 的取值是：UDP、DoQ 和 DoH3 为 `udp`，TCP、DoT 和 DoH 为 `tcp`。即使选中的代理用 TCP-DNS 承载，UDP 上游仍按 `udp` 路由。

只有引号外带空格的 `->`（此处写 `|>` 会报 `invalid-dns-detour`）和 `outbound:` 后缀才选出站。它们写在 URI 引号里仍算数据；如果这种写法与旧版的拆分结果不同，会产生 `legacy-upstream-separator` warning。上游声明行尾的行内 `#` 注释会产生 `legacy-upstream-comment` warning；请把 `#` 注释单独写在上一行，并把出站后缀写在 URI 引号外。

| 协议 | 经过选定的节点或组 |
| --- | --- |
| UDP（`udp`、裸地址、`tcp+udp`、`udp+tcp`） | 通过该出站承载为 TCP-DNS。 |
| TCP | 支持通过出站 TCP stream。 |
| DoT | 支持；TLS 在出站 TCP stream 上运行。 |
| DoH | 支持；TLS 与 HTTP/2 在出站 TCP stream 上运行。 |
| DoQ | 支持经出站的 UDP-capable `PacketTransport`。 |
| DoH3 | 支持经出站的 UDP-capable `PacketTransport`。 |

带 [`exit`](./groups.md#出口) 的组通过路由的 TCP 流传输 TCP、DoT、DoH 和经代理的 UDP 上游。DoQ 和 DoH3 在组选路前排除由组出口组成的多跳路由。支持 UDP 且符合条件的节点可以承载这两种上游，包括支持 UDP 的配置链和折叠为一个合格节点的路由。选中的 `block` 仍是终止动作。

## DNS 路由

旧版 Tier 0/1 表位于 `routing.request` 和 `routing.response`。Tier 2 用直接写在 `routing` 下的平铺规则替换它们；其谓词和阶段见[解析器管线](#解析器管线)。第一条匹配的规则生效。同一个条件里的参数按 OR 组合；用 `&&` 连起来的条件按 AND 组合。条件前加 `!` 表示取反。

要按路由规则拒绝 AAAA，可在 `dns.routing.request` 中使用 `qtype(aaaa) -> reject`。嵌入方也可以为单次隧道设置 `TunnelConfig.disable_ipv6: true`：客户端的 AAAA 查询会收到不缓存的 NOERROR/NODATA，即使 hosts 中有地址。传入 `false` 保留正常双栈 DNS。这不会关闭 IPv6 套接字、改变 IPv6 字面地址连接，也不筛除 SVCB（64）或 HTTPS（65）记录。节点域名和原生 API 诊断仍按配置解析。

在 `request` 和 `response` 规则里，matcher 参数内的单引号或双引号可以保护 `,`、`)`、`&&`、`->`、`#` 和 `//`。只有引号外、词法单元开头的 `#` 才开始注释，前面的空格或制表符可以留。紧贴前文的 `#` 仍是数据。`//` 不是注释：行尾写斜杠注释会让规则无效，产生 `legacy-slash-comment` warning，整条规则被省略；应改用 `#`。`qtype('a,aaaa')` 仍然选中两种类型，并产生 `legacy-quoted-list` warning；建议裸写，或者逐项加引号。

未知、格式错误或不支持的条件会产生带位置的 warning，整条规则被省略，不会只丢掉合取里的一个条件。未知的 QTYPE 名称产生 `invalid-qtype`，混合列表和取反条件也一样；应改正名称或改用数字类型码。显式写的 `qtype()` 仍不匹配任何类型。无效的 `qname` 或 `subtag` 正则表达式，以及空的 `sip()`，能通过解析，但会让启动或 reload 失败。

每条完整调用和它的动作必须写在同一物理行上。不完整的非空行会被省略，并产生带位置的 `incomplete-dns-rule`；DNS 不会把这些行拼起来。完整 matcher 后面多了文本，会产生 `trailing-matcher-text`，整条规则省略。词法单元开头和参数位置的引号，都必须在同一行闭合。未闭合引号会产生一条词法诊断；只有每个块都保留了有效的右花括号时，honk 才省略该行并继续处理，否则整个文档失败。未闭合引号覆盖到的右花括号不算块结束符。

### 条件

| 语法 | 范围 | 含义 |
| --- | --- | --- |
| `qname(suffix: example.com)` | Request 与 response | 点边界后缀；裸参数也表示后缀。 |
| `qname(keyword: ads)` | Request 与 response | 子串匹配。 |
| `qname(full: api.example.com)` | Request 与 response | 精确域名匹配。 |
| `qname(regex: ...)` | Request 与 response | Rust 正则表达式匹配；包含括号时需加引号。 |
| `qname(geosite: cn)` | Request 与 response | 匹配指定 geosite 类别展开出来的域名；`category@attr` 只保留带该属性的条目。 |
| `qtype(a, aaaa, ...)` | Request 与 response | 匹配 QTYPE 名称或数字 `u16`。可识别名称为 `A`、`AAAA`、`CNAME`、`MX`、`TXT`、`NS`、`PTR`、`SOA`、`SRV`、`HTTPS`、`SVCB`、`ANY` 和 `*`。`*` 是 `ANY` 的别名，不是通配符。 |
| `sip(192.168.50.1, 100.64.0.0/10, 2001:db8::/32)` | 仅 request | 把逻辑客户端来源和列出的任一个 IP 主机地址或 CIDR 匹配。 |
| `subtag(MyAirport, keyword: Air, regex: ^Paid)` | 仅 request | 匹配[节点服务器域名](#节点服务器域名)查询所属订阅的 tag：精确值、`keyword:` 或 `regex:`，区分大小写。 |
| `upstream(name, ...)` | 仅 response | 匹配产生当前应答的叶子上游。名称和声明一样按 ASCII 转小写。 |
| `ip(192.0.2.0/24, geoip: private, ...)` | 仅旧版 response | 任一应答 IP 属于所列 CIDR 或 GeoIP 集时匹配。Tier 2 的 `response {}` 和 `accept:` 须改用 `resp_ip(...)`。 |

`qname` 用去掉末尾点的小写查询名称匹配。`full:` 和 `suffix:` 的模式会转成小写，但模式里的末尾点会保留，所以带末尾点的模式永远匹配不上。`keyword:` 和 `regex:` 模式区分大小写；应写小写，或者加 `(?i)`。

第一个没加引号的 `)` 会结束条件，所以含括号的正则表达式要加引号：

```dae
dns {
    routing {
        request {
            qname('regex: ^(foo|bar)\.example$') -> default
            qname(geosite: geolocation-!cn@cn) -> default
            qtype(*) -> reject
            qtype(a, aaaa) -> default
        }
    }
}
```

`geosite.dat` 或 `geoip.dat` 不可用时，对应的展开结果不匹配任何内容。未知的类别、代码或属性会产生 warning，同样不匹配任何内容，所以单独把它们取反，条件就恒为真。`geoip: private` 是内置集合，不需要资源文件；见[资源位置](./global.md#数据目录与资源路径)。

整个 `subtag` 参数加引号时表示精确 tag：`subtag('keyword: Air')` 匹配名为 `keyword: Air` 的 tag，而 `subtag(keyword: Air)` 匹配包含 `Air` 的任意 tag。

透明 53 端口和 `dns.bind` 入口的逻辑来源是 socket peer。为已通过 admission 的 TCP/UDP 流做 DNS 解析时，逻辑来源是这条流的客户端地址。内部查询、bootstrap 查询、prefetch 和 Clash API 查询都没有逻辑来源。来源未知时，正向和取反的 `sip` 条件都是 false，请求路由继续看下一条规则或 fallback。response 路由不接受 `sip`。

DNS 的 `sip()` 和 `ip()` 共用同一个 IP/CIDR 解码器。裸 IPv4 和 IPv6 地址分别表示 `/32` 和 `/128`；honk 会把 CIDR 里的主机位清零，并产生 `dns-network-host-bits` warning。无效网络会产生带位置的 `invalid-dns-network` 诊断，整条 dae 规则被省略；用代码构造的无效路由则在路由器或策略构建时失败。等价的网络写法使用相同的策略标识，参数顺序不变，重复参数也不会删除。

### 节点服务器域名

在新版 Tier 2 配置中，请将节点域名规则写入独立的 `node_host { ... }` 块，使其与客户端 DNS 路由隔离：

```dae
global {
    bootstrap_resolver: '223.5.5.5:53'
}

dns {
    upstream {
        alidns: 'udp://223.5.5.5:53' -> direct
        providerdoh: 'https://doh.provider.example/dns-query' -> direct
    }
    node_host {
        subtag(MyAirport) && qname(suffix: private.provider.example) -> providerdoh
    }
    routing {
        fallback: alidns
    }
}
```

当 `node_host` 规则指向域名形式的上游（如上例中的 `doh.provider.example`）且未设置 `global.bootstrap_resolver` 时，honk 会发出 `node-host-needs-bootstrap` 警告；请设置 `global.bootstrap_resolver` 或改用 IP 字面量上游。若 `node_host` 中的 `fallback`/`parallel` 组合在次级分支使用 TCP/TLS 上游且 `wait < 500ms`，honk 会发出 `short-dns-secondary-wait` 警告。

在旧版 Tier 0/1，含 `subtag(...)` 的请求规则可接管匹配订阅的节点服务器域名，包括 XHTTP 下载域名：

```dae
dns {
    upstream {
        alidns: 'udp://223.5.5.5:53'
        providerdoh: 'https://doh.provider.example/dns-query' -> direct
    }
    routing {
        request {
            subtag(MyAirport) && qname(suffix: private.provider.example) -> providerdoh
            fallback: alidns
        }
    }
}
```

- 代理链本身没有服务器域名；各物理节点的域名保留各自的订阅标签。
- 旧请求 fallback 不接管节点。`node_host` 的显式 fallback 只接管索引中的物理节点域名；省略时未命中交给 bootstrap。静态节点不带订阅，`subtag` 及其否定都不匹配。
- 被接管的查询只发往选中的上游，遵守 `strategy` 和 `use_host`，不走缓存和 response 规则，也不回退：查询失败就表示物理节点连接或探测连接失败。
- 接管按域名生效，不是端到端的下载目标解析策略。下载时为选路而预先解析 URL 域名，只是尽力而为；代理下载的 URL 域名仍由代理解析，而承载代理自身的节点服务器解析遵守这条规则。显式使用 bootstrap 解析器的下载绕过这个 hook。
- tag 属于主机名，不属于节点：不同订阅里共用同一主机名的节点，各自的 tag 会合并，所以第一条匹配的规则就为这个主机名选定一个上游。
- 旧 `subtag` 规则只能与 `qname` 组合。`node_host` 目标可达的每个叶子上游都必须显式声明 `-> direct`，可用 ECS、超时、并发和备用分支，不接受缓存、视图、hosts、合成应答及响应阶段。
- 上游自身的域名和离线 `delay` 子命令仍使用 bootstrap 解析器。只有省略 `ech_upstream` 时，ECH 发现才使用 bootstrap 解析器。
- 域名匹配到 `use_host` 中的[别名](#hosts-快照use_host)时，honk 改为解析别名目标。别名链停在地址条目上，就直接用这些地址；否则把目标域名当作节点域名解析，也就是交给接管该目标的 `subtag()` 规则，没有接管就走 bootstrap。直接匹配原始域名的地址条目不会经这个 hook 接管；honk 用的是别名链终点的地址条目。所有被接管的查询，包括本地地址结果和 bootstrap 目标，都遵守 DNS 运行时 admission 与取消机制。目标或 subtag 路径一旦选定，该路径失败就是最终结果。查询执行前 reload 删掉了这个别名时，原域名按没有别名的情况解析。
- 别名匹配所有交给 bootstrap 解析器的域名，不限于节点服务器域名：没有指定显式 bootstrap 解析器的订阅、Geo 数据和外部 UI 下载的 URL 域名，SOCKS5 节点的 UDP 中继域名，以及健康检查、延迟测试、连通性探测和内部解析回退到 bootstrap 时的域名。DNS 上游自身的域名和 ECH 发现不走这个 hook。
- 流记录显示本代实际采用的节点规则、索引未命中、别名或权威失败。`bootstrap::query_ech_config` 直接使用全局 bootstrap 解析器，不查此表。

### Request 动作

这些动作属于 Tier 0/1 请求表。Tier 2 目标阶段见[阶段](#阶段)。

| 动作 | 结果 |
| --- | --- |
| `reject` | 返回空的成功应答。 |
| `asis` | 用 honk 自己发起的 socket，向拦截时得到的原始 DNS 目的地址重新查询，不保留客户端的网络来源 IP 和端口。透明查询保留入口 transport；UDP 应答带 `TC` 时，对同一目的地址改用 TCP 重试。独立查询没有原始目的地址，会直接失败，不会递归拨回 listener。 |
| 上游名 | 查询该命名上游。 |
| `fallback: reject\|asis\|<upstream>` | 没有 request 规则匹配时使用的动作；默认用上游 `default`。 |

旧版 `routing.request` 和 `routing.response` 块都接受 `default:` 作为 `fallback:` 的旧版别名。Tier 2 平铺 `routing`、`node_host` 和管线 `response` 表只接受 `fallback:`。

带客户端来源的查询没有被截获的 DNS 服务器目的地址。普通查询需要 `asis` 时按失败处理。只有嗅探域名验证可以补查实际缺少目的地址的 A 或 AAAA 子查询，且请求 `fallback` 必须能为该类型选到命名上游。补查绕过共享缓存，不发布路由事实，不使用 bootstrap DNS，也不默认选择第一个上游。

对于私网、回环、链路本地、未指定、多播、有限广播或共享地址（`100.64.0.0/10`），验证不发出额外查询；IPv4 映射地址也按此判断。同族精确匹配记为 `matched`；缺少原始目的地址且不能补查记为 `unavailable`。只要尝试过补查，仅有异族答案就记为 `failed`，不能据此信任嗅探域名。

原生 `direct(must)` 的绕过与 `asis` 重新查询不同；见[DNS 来源/NAT 与投影限制](../design/dns.md#入口路径)。

### Response 动作

这些动作属于 Tier 0/1 response 表。Tier 2 response 表使用[解析器管线](#解析器管线)里列出的谓词和目标阶段。

| 动作 | 结果 |
| --- | --- |
| `accept` | 返回当前应答。 |
| `reject` | 把当前应答换成空的成功应答。 |
| 上游名 | 通过该命名上游重新查询，然后再次执行 response 路由。 |
| `fallback: accept\|reject\|<upstream>` | 没有 response 规则匹配时使用的判定或命名上游；默认是 `accept`。 |

`NXDOMAIN` 和 `SERVFAIL` 跳过应答规则和回退动作。对可缓存的查询，如果上游交换失败或返回 `SERVFAIL`，而[过期应答](#缓存与固定-ttl)还在，honk 就改为返回它；本地数据包拒绝不会触发这一行为。

一次 response 遍历最多查三个上游，初始上游也算在内；第四次交换 honk 会拒绝。重新查询形成环路时，honk 同样拒绝。

## 旧版 DNS 语法（Tier 0）

使用 `routing { request {} response {} }` 和 `optimistic_cache*` 标量的旧版 Tier 0 语法仍保留支持，便于现有 `dae` 和早期 `honk` 配置继续工作（升级到 Tier 2 见[从旧版 DNS 或 dae 迁移](#从旧版-dns-或-dae-迁移)）：

```dae
dns {
    # 省略 bind 可保持独立 listener 关闭。
    # bind: 'tcp+udp://:1053'
    use_host: true
    ipversion_prefer: 4

    upstream {
        default: 'udp://223.5.5.5:53'
        cloudflare_dot: 'tls://1.1.1.1:853?tls_server_name=cloudflare-dns.com'
        google_doh: 'https://dns.google/dns-query' -> proxy
    }

    routing {
        request {
            sip(192.168.50.0/24, 100.64.0.0/10) -> google_doh
            qname(geosite: category-ads-all) -> reject
            qname(suffix: cn) -> default
            qtype(https) -> reject
            fallback: default
        }
        response {
            upstream(google_doh) -> accept
            ip(geoip: private) && !qname(geosite: cn) -> google_doh
            fallback: accept
        }
    }

    optimistic_cache: true
    optimistic_cache_ttl: 600
    max_cache_size: 10000
    fixed_domain_ttl {
        ddns.example.org: 10
        nocache.test: 0
    }
}
```

## 地址族策略

### ipversion_prefer

`ipversion_prefer` 设置 A 和 AAAA 查询的地址族偏好。

| dae 设置 | 内部策略 | 行为 |
| --- | --- | --- |
| 省略 | `both` | 并发执行符合条件的 A 和 AAAA 查询，不压制任何地址族。 |
| `ipversion_prefer: 0` | `both` | dae 的无偏好取值，行为与省略相同。 |
| `ipversion_prefer: 4` | `preferipv4` | 偏好 IPv4，同时保留 IPv6 回退。 |
| `ipversion_prefer: 6` | `preferipv6` | 偏好 IPv6，同时保留 IPv4 回退。 |

`ipversion_prefer` 默认 `both`。honk 解析不了的值保持 `both`，并输出诊断。内部的 `ipv4only` 和 `ipv6only` 模式无法用 dae 的 `ipversion_prefer` 语法表达。

```dae
dns {
    ipversion_prefer: 4
}
```

### 偏好族查询

偏好模式下，两个地址族仍可查询。收到非偏好族的 A/AAAA 请求时，honk 会让偏好族的 sibling query 走同一条管线，并保留调用方的逻辑来源、原始目的地址、入口 profile，以及除 QTYPE 外的 wire profile。偏好族有地址时，honk 把非偏好族应答压制为 NODATA；偏好族没有地址，或者 sibling 遇到普通的可用性失败时，就返回非偏好族的应答。typed local packet refusal 会按原始原因终止解析，carrier Capacity 也算在内，honk 不会拿过期缓存应答替换它。相关缓存未命中时，这样做会多出一次上游查询。

### bootstrap 拨号顺序

方括号中只能写 IPv6 字面量，例如 `[2001:db8::1]:853`。同池的具名上游复用正地址 5–300 秒。bootstrap 发包和重试与 DNS 交换共用每次执行 12 次尝试的限额；即使只查单族，每轮解析器也预留两个 socket 额度。

同一策略也决定上游主机名经 bootstrap 解析后的拨号顺序。`both` 和 `preferipv4` 先拨 IPv4，`preferipv6` 先拨 IPv6。TCP、DoT、DoH、DoQ、DoH3 以及经代理承载的 DNS，在拨号失败后会继续试后面的地址。直连 UDP 把那唯一一次重试优先给另一个地址族，再考虑同族的其他地址，并复用连接成功的 socket。`ipv4only` 和 `ipv6only` 只在兼容格式里可用，会把上游拨号候选限制在对应地址族。

## 缓存与固定 TTL

`optimistic_cache`、`optimistic_cache_ttl`、`optimistic_stale_reply_ttl` 和 `max_cache_size` 属于旧版缓存标量；新配置请优先使用 [`cache {}`](#缓存块)（两者不可混用）。`fixed_domain_ttl` 同时适用于新版与旧版配置。

### optimistic_cache

启用正、负缓存的读取和写入。默认 `true`；设为 `false` 时不读取也不写入缓存，回复保留上游 TTL，除非解析器 `ttl` 阶段设置了边界。

```dae
dns {
    optimistic_cache: false
}
```

### optimistic_cache_ttl

设置可缓存且带记录的正 NOERROR 应答的缓存生命周期和回复里的 RR TTL。NXDOMAIN、SERVFAIL 和 NODATA 按[负应答](#负应答)处理；其他响应码不缓存。默认 `600` 秒。写 `0` 用上游应答里的最小 TTL。只接受十进制秒数：`10m` 这类值会产生诊断，并回落到 `60`，不是 `600`。

```dae
dns {
    optimistic_cache_ttl: 600
}
```

### optimistic_stale_reply_ttl

设置 serve-stale 正应答使用的 TTL。默认 `30` 秒。非零值替换每个非 OPT RR 的 TTL。写 `0` 时保留缓存里已按策略改写的 wire TTL，不用权威 TTL。此时 outcome TTL 从该 wire 的 `extract_min_ttl` 得出，没有正 TTL 时回落到 60 秒。非零时，即使没有正 TTL，outcome TTL 仍是配置值。值无效会产生诊断，并回落到 `30`。

```dae
dns {
    optimistic_stale_reply_ttl: 30
}
```

### max_cache_size

设置缓存条目数上限和每个分片的应答字节预算。默认 `10000`。条目上限最多分摊到 16 个分片，每个分片的预算按 `max(条目容量 × 1 KiB, 65,535 字节)` 计算；honk 按 LRU 淘汰，直到两个上限都满足。单条超过 65,535 字节的应答不缓存。大于 100,000 的值会被钳到 100,000，`0` 会被钳成一个条目；两种情况都产生 warning。无法解析的值会触发诊断，并回落到 `10000`。

```dae
dns {
    max_cache_size: 20000
}
```

### fixed_domain_ttl

按域名覆盖正应答和 NODATA 的 TTL，先于 `optimistic_cache_ttl` 应用。默认空。写 `0` 时，所有响应码的应答都不缓存，NXDOMAIN 和 SERVFAIL 也一样；只有解析器 `ttl` 阶段限制正应答 TTL 的情况例外。key 只匹配一个精确名称，用不带末尾点的小写形式，不覆盖子域。

例如，`www.example.com` 需要单独的条目：

```dae
dns {
    fixed_domain_ttl {
        example.com: 120
        www.example.com: 120
        ddns.example.org: 10
        nocache.test: 0
    }
}
```

每个固定 TTL 必须正好是一个无符号 32 位十进制标量。裸值和带引号的值都接受，包括 `0` 和 `4294967295`；新接受的带引号十进制值会产生 `legacy-ttl-quoting` warning。值无效或溢出会产生 `invalid-ttl`，多出词法单元会产生 `trailing-value`，两种情况都会省略该条目。说明文字写在 ` # ` 后面，不要紧贴数值。

### 缓存条目与过期

Request 路由在缓存查询之前执行。查询除事务 ID 外完全相同，走同一入口 profile，选中相同的解析计划和 DNS 策略（使用 `asis` 时还要有相同的原始目的地址）时，客户端才共享缓存条目；原始客户端来源不参与缓存 key。偏好地址族的渲染仍保留来源元数据，所以依赖来源的 sibling 策略不会经由 foreground singleflight 泄漏。

设了 `optimistic_cache_ttl: 0`，又没有 `fixed_domain_ttl` 覆盖时，`NOERROR` 正应答取 answer、authority 和 additional 段里所有非 OPT 记录的最小 TTL。缓存这份应答时，honk 把每个非 OPT 记录的 TTL 改写成这个最小值。只要有一条记录的 TTL 为零，honk 就不缓存该应答，并移除精确缓存槽，避免旧地址或更早的负应答再次返回。非零的配置 TTL 或固定 TTL 仍能覆盖零值。

honk 在保留可缓存的正应答时改写其回复 TTL，也会在解析器 `ttl` 阶段限制正应答 TTL 时改写。其他不可缓存的查询，或者没有 `ttl` 阶段的 `optimistic_cache: false`，保留上游 TTL。NOERROR、SERVFAIL 和 NXDOMAIN 之外的响应码，例如 REFUSED，不缓存。

旧响应路由：即使响应策略 `reject` 把回复换成合成的 NOERROR，缓存生命周期仍按原始上游应答的分类、响应码和 TTL 决定。没有配置 TTL 或固定 TTL 覆盖时，被拒绝的 NOERROR 正应答用原始 TTL；被拒绝的失败响应码不缓存。

缓存命中时，报文里的记录 TTL 不会递减。这种改写只发生在内存里，已保存的持久化行不会被删。

### 负应答

NXDOMAIN 的缓存时间是 `min(SOA TTL, SOA MINIMUM, neg_ttl)` 秒，`neg_ttl` 默认为 `300`。缺少 SOA，或者 SOA 生命周期为零时，honk 不缓存，并移除精确缓存 key 下已有的正、负缓存，避免旧地址又作为过期应答返回。前台结果替换当时已有的写入结果；后台刷新只移除它开始时读到的那一版。`fixed_domain_ttl: 0` 禁止缓存，但已有的条目不删。除此之外，SERVFAIL 仍按 SOA 算出的生命周期处理，默认 60 秒，并限制在 `1..=neg_ttl` 秒。

这里的 NODATA 指没有 answer 记录的 NOERROR 应答，即 `ANCOUNT=0`。answer 非空时，honk 仍把它归为正应答，只含 CNAME/DNAME 的也算。NODATA 的完整报文留在正缓存槽里，生命周期是 `min(SOA TTL, SOA MINIMUM, neg_ttl)` 秒。非零的 `fixed_domain_ttl` 优先于 SOA 和上限，即使缺 SOA 也生效。没有这个覆盖值时，缺 SOA 或生命周期为零的 NODATA 和 NXDOMAIN 一样处理：移除精确缓存槽，新应答不保留。

旧响应路由：缓存的 NODATA 仍能作为过期应答返回；过期应答改写的是 SOA 记录 TTL，不是 SOA MINIMUM。对上游 NODATA 套用响应策略 `reject`，会生成空的 NOERROR 报文；它的缓存生命周期按同样的 TTL 规则算，SOA 取被拒绝的应答，不取合成报文。后续请求在这个生命周期内复用合成应答。

### serve-stale 与刷新

过期应答，包括缓存的 `NODATA`，到期后在 `stale_retention` 秒内（默认 `3600`）还能用于 serve-stale，除非已经被淘汰。`optimistic_stale_reply_ttl` 或 `stale_ttl` 只设置回复 TTL，不管这个窗口。缓存命中时，剩余时间不超过 `max(原 TTL / 10, 1)` 秒就启动一次后台刷新。

### 路由投影

不保留缓存不等于关闭 DNS 路由投影。已接受但不可缓存的正应答，`fixed_domain_ttl: 0` 的结果也算，用 wire 里非 OPT 记录的最小正 TTL 作为投影寿命；这些 TTL 全为零时回落到 60 秒。这条规则不改写应答，也不会让应答变得可缓存；缓存命中的剩余寿命和 served-stale 寿命都不变。

## 解析规则

### 标量与注释

标量值占掉该物理行剩下的部分，只在 key 后面的冒号处切开，所以裸写的 IPv6 地址和 `client_subnet: auto(9.9.9.9)` 都能保持完整。解析器只去掉包围整个值的一对匹配引号。值一旦以引号开头，就必须在同一行闭合，否则配置失败。

标量设置里，只有引号外、词法单元开头的 `#` 才开始注释。`use_host: /tmp/a#b` 选的是字面路径 `/tmp/a#b`，并产生 `legacy-glued-hash` warning；注释要写成 `use_host: /tmp/a # comment`。重复的 `use_host` 声明按来源顺序保留，去重行为与原来一样。

### 布尔值

`optimistic_cache` 接受 `true`、`yes`、`1`、`on`、`false`、`no`、`0` 和 `off`，不区分大小写。其他值会关掉缓存，并产生诊断。

对 `optimistic_cache`，布尔简写 `t`、`y`、`f`、`n` 仍表示假，但会产生 `legacy-bool-shorthand` warning；应改用 `true` 或 `false`。

在 `cache {}` 中，`persist` 是严格布尔值，只接受 `true` 或 `false`。

### 未知 key 与已移除的 key

`dns` 里的未知 key、块和语句会产生 `unknown-key`、`unknown-block` 或 `unknown-statement` warning，honk 直接忽略。`dns.routing` 接受新版 Tier 2 直接写在 `routing { ... }` 内的平铺规则，或者旧版 `request` 和 `response` 子块，但两者不能混用（`mixed-dns-routing`）；在旧版 `routing` 中，其他块或语句会产生 `unknown-block` 或 `unknown-statement` warning。

`hosts_file` 已移除，改用 `use_host` 路径；配置里仍写着它时，honk 以 `removed-dns-hosts-file` 报错，配置失败。

## 旧版转换

兼容性配置里保留扁平的 `routing.rules` 条目，字段是 `domain` 和 `upstream`，另外还有命名 `fallback`。这些是结构化兼容字段，不是当前 dae 语法里的附加语句。`suffix:`、`keyword:`、`full:` 和 `regex:` 前缀用来选匹配方式；不带前缀的旧版域名按 `full` 精确匹配。

结构化的 YAML、TOML 或 JSON 输入不能包含 request 或 response 规则：`dns.routing.request` 和 `dns.routing.response` 必须省略，或者写成 `null`。这类规则请用 dae 写。

生效的请求路由按下面的优先级选：

1. 新式 `request.rules` 非空时，用新式规则和它的回退动作，忽略所有旧版字段。
2. 新式规则为空、旧版 `rules` 非空时，把旧版规则转换成请求规则，旧版回退名称按 ASCII 转小写。即使另外配了新式回退动作，也以旧版为准。
3. 两组规则都为空时，用已配置的请求路由。只有回退动作是 `Upstream("default")`，并且旧版回退值不是 `""`、`"upstream"` 或 `"default"` 时，才用旧版值替换它。

`"upstream"` 只在第三个分支里当哨兵值忽略；有旧版规则时，它就是普通的上游名称，必须有对应声明。旧版结构化目标会按 ASCII 转小写，并作为名称精确匹配，不按关键字解释。

校验诊断保留原始字段路径。新式规则和回退用 `dns.routing.request.rules[i].action` 和 `dns.routing.request.fallback`；转换后的旧版规则用 `dns.routing.rules[i].upstream`；转换或提升的回退用 `dns.routing.fallback`。

旧版规则生效时，默认回退的 `upstream` 没声明会报告 `missing-dns-fallback`；空回退没有匹配声明会报告 `empty-dns-fallback`；其他没声明的目标会报告 `unknown-dns-upstream`。诊断保留字段路径，但不回显目标名称，也不列出已声明的名称。省略旧版回退等同于显式写 `upstream`，只要声明了该上游，两种写法都有效。没有旧版规则时，honk 仍会忽略空值和 `upstream` 哨兵。

## 相关文档

- [快速迁移指南](../../migration/zh/quick-migration.md)
- [DNS 设计](../design/dns.md)
- [DNS syslog 审计设计](../design/dns-syslog.md)
- [DNS 灰度与回滚操作手册](../operations/dns-rollout.md)
- [实验性配置参考（`store_dns`）](./experimental.md)
- [全局配置参考](./global.md)
