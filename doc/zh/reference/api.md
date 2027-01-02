# 原生 API、Clash API 与 `/stats` 参考

原生 API 和已实现的 Clash 兼容 HTTP 接口共用同一个引擎 handle 和用户态统计，但两者的 Cargo feature、listener、凭据和 HTTP 边界各自独立。Clash 兼容接口从[启用与认证](#启用与认证)开始，路由见 [endpoint 表](#endpoint-表)。

## 原生 API

原生 API 不是默认功能，构建时要显式启用 `native-api` feature：加 `--features native-api`，或改用 `native-ui`。不需要 Clash API 时，用 `--no-default-features --features native-api` 单独构建。发布产物按包含的接口区分：

| 发布产物 | 原生 API | 内嵌 UI | Clash API |
| --- | --- | --- | --- |
| Full | 有 | 有（`native-ui`） | 有 |
| `-native-api` | 有 | 无 | 无 |
| `-clash-api` | 无 | 无 | 有 |

listener 默认关闭，要在配置里显式启用 [`experimental.native_api`](./experimental.md#native_api)。配置格式仍是 `.dae`。获得写入授权后，原生 API 可以读取和替换 `-c` 指定的已接受源文件；也可以加 `--store db`，把修订记录存进 SQLite 配置数据库，见[配置数据库](#配置数据库--store-db)。

原生契约来自 [api-standardize e6b0dbab5599689d965bc18a71be67c809d99d0f](https://github.com/daeuniverse/api-standardize/tree/e6b0dbab5599689d965bc18a71be67c809d99d0f)，覆盖认证、节点与 provider 管理、geodata 和自动策略覆盖，另有 `read_only_reason`、geodata cron 计划等本地扩展。本地测试使用的契约定义在 `crates/honk-core/tests/fixtures/native_api_openapi.yaml`。`GET` 和 `PUT /api/v1/x-honk/runtime/mode` 可读写运行模式。honk 声明 `base` profile，尚不提供 `full_transparency`。

在 Linux 与 Android 上启用 `embedded` feature 时，`EmbeddedEngine::api_router()` 在进程内提供同一组路由，不绑定 HTTP listener，也不套用 listener 凭据。尚未挂载裸 TUN 时，`GET /api/v1/runtime` 报告 `lifecycle.state: "standby"`。待命命令被拒绝后，状态保持不变；待命循环只在命令分派返回 `false` 时发布 `failed`，例如已接受的重载丢失 supervisor 交接。如果存储的配置未通过准入，路由器进入 recovery，只提供 `GET /api/v1/runtime`（返回 `{"lifecycle":"recovery"}`）、`GET /api/v1/x-honk/config/revisions`、`POST /api/v1/config/validate`、`POST /api/v1/x-honk/nodes/preview` 和 `POST /api/v1/x-honk/config/revisions/{number}/activate`；激活某个修订后恢复运行。

通过 HTTP listener 访问时，源管理要求 honk 从真实 `.dae` 文件启动。写入还需要启用 `config_write`，并配置非空 `secret` 或 `password_auth`。嵌入模式在进程内运行，属于受信调用方，直接使用已存储的修订，不需要这些 listener 凭据。某个功能是否可用，看 capability 声明和每个源的权限，不要按路由名称推断。

| 方法 | 路径 | 含义 |
| --- | --- | --- |
| GET | `/api` | 公共发现接口。所有请求都能获得认证状态和登录 links；已放行的请求还会获得固定的 `/api/v1` base 和全部契约 links。 |
| POST | `/api/v1/auth/setup` | 创建首个密码模式管理员，并签发 session。 |
| POST | `/api/v1/auth/login` | 校验密码模式管理员，并签发 session。 |
| POST | `/api/v1/auth/logout` | 撤销已认证的密码模式 session。 |
| GET | `/api/v1/version` | 返回原生契约身份、引擎构建版本、构建提交和目标平台；`built_at` 始终为 `null`。 |
| GET | `/api/v1/capabilities` | 返回已实现的资源和请求上限。 |
| GET | `/api/v1/runtime?detail=summary\|full` | 引擎阶段、已接受的 generation、可空的 `mode`，以及独立采样的用户态流量。 |
| GET | `/api/v1/connections?type=all\|tcp\|udp&src=192.0.2.1&mac=aa:bb:cc:dd:ee:ff&limit=100&detail=summary\|full` | 列出可见的活跃用户态连接。可选的 `src` 必须是不带端口的 IP literal。 |
| DELETE | `/api/v1/connections/{connection_id}`、`/api/v1/connections` | 确认精确的传输 owner 已关闭。批量关闭要带过滤器，或显式 `all=true`。 |
| GET | `/api/v1/flows`、`/api/v1/flows/{flow_id}` | 列出活跃和保留下来的终态用户态决策。详情里带追踪，证据按来源记录。 |
| GET | `/api/v1/nodes` | 返回稳定的节点 ID、当前直接成员或来源，以及符合资格要求的测量。 |
| POST | `/api/v1/nodes` | 用 `{name,link}` 创建主源内联节点，或用 `{name,hops}` 创建链式节点。激活后返回 201。 |
| GET | `/api/v1/nodes/{id}` | 返回节点详情，`health[].history` 列出最近成功的探测；未知 ID 返回 404。 |
| DELETE | `/api/v1/nodes/{id}` | 删除主源内联或链式节点，返回 `{deleted:0\|1}`。 |
| GET | `/api/v1/groups`、`/api/v1/groups/{groupId}` | 只读的代理组观测，含直接成员、配置修订和捕获的健康数据；列表按配置中的声明顺序排列。 |
| POST | `/api/v1/groups` | 在主源中创建代理组，返回 `201`、`Location` 和已生效的组详情。 |
| GET | `/api/v1/groups/{groupId}/config` | 读取 `{name,policy,config}`，`ETag` 为已接受的修订。 |
| PUT | `/api/v1/groups/{groupId}/selection` | 按直接成员 ID 设置 `tcp`、`udp` 或 `both` 的选择。写入 Selector 会替换它的选择；写入自动代理组会固定成员。 |
| DELETE | `/api/v1/groups/{groupId}/selection` | 清除自动代理组在 `tcp`、`udp` 或 `both` 上的固定成员。 |
| PATCH | `/api/v1/groups/{groupId}/config` | 对可写的 `.dae` 来源执行受限 JSON Patch，并返回真实执行的更新操作。 |
| DELETE | `/api/v1/groups/{groupId}` | 从声明该组的来源中删除这条声明；激活后返回 `{deleted:0\|1}`。 |
| GET | `/api/v1/events` | 有界、需认证的 SSE。续传游标绑定过滤器。 |
| GET | `/api/v1/runtime/outbounds` | 按 `kind/name` 区分出站计数，生命周期与共用计数器一致。 |
| GET | `/api/v1/runtime/memory` | 返回实际进程 RSS，以及可读的 cgroup v2 内存事实。 |
| GET | `/api/v1/runtime/traffic/history` | 流量样本和窗口峰值。`window_seconds` 为 1–3600，默认 3600。`max_points` 为 1–600，默认 600。 |
| GET | `/api/v1/runtime/memory/history` | 内存样本。两个参数范围均为 1–600，默认 600。 |
| GET, PUT | `/api/v1/x-honk/runtime/mode` | 读取或原子发布运行模式及可选的 Global 目标身份。 |
| GET | `/api/v1/x-honk/config/export` | 下载 `portable`（默认）或 `archive` 格式的已接受配置。 |
| POST | `/api/v1/x-honk/config/import` | 重新读取 `-c` 源树，通过 reload 操作记录为新的数据库修订。 |
| GET | `/api/v1/x-honk/config/revisions` | 由新到旧列出数据库中的修订元数据，不含正文。 |
| GET, PATCH | `/api/v1/x-honk/config/revisions/{number}` | 读取修订的源文件或设置修订名称。 |
| POST | `/api/v1/x-honk/config/revisions/{number}/activate` | 校验并激活已存修订；正常激活会记录新修订，嵌入式 recovery 则将 `head` 指向既有修订。 |
| PATCH | `/api/v1/x-honk/providers/{provider_id}` | 编辑主源中的 HTTP(S) 订阅。 |
| GET | `/api/v1/x-honk/runtime/usage` | 按小时或按日读取保留 90 天的用户态流量字节数和连接数。 |
| GET | `/api/v1/x-honk/nodes/{node_id}/share-link` | 导出可无损表示的单跳代理节点分享链接。 |
| POST | `/api/v1/x-honk/nodes/preview` | 预览按行分隔的分享链接，不导入节点。 |
| GET, PATCH | `/api/v1/runtime/settings` | 读取或更新记录器设置，以及可用的持久化 geodata 和订阅设置。 |
| GET | `/api/v1/datapath?detail=summary\|full` | 有界的后端观测，默认 `summary`。 |
| POST | `/api/v1/probes` | 对节点或组做有界的 TCP、HTTP、DNS 测量。 |
| POST | `/api/v1/dns/query` | 显式 DNS 诊断。 |
| GET | `/api/v1/dns/cache`、`/api/v1/dns/log` | 精确缓存快照与客户端查询历史。 |
| DELETE | `/api/v1/dns/cache/{entry_id}`、`/api/v1/dns/cache` | 删除精确的缓存 incarnation，或按完整名称和可选 type 删除。 |
| POST | `/api/v1/dns/cache/flush` | 等待内存缓存和已启用的持久化缓存确认失效；不清空域名路由事实。 |
| POST | `/api/v1/routing/trace` | 固定当前 generation 的离线路由模拟，只支持 `resolve=none`。 |
| GET | `/api/v1/rules` | 读取当前 generation 的规则字典、来源位置和字节计数，含回退行。 |
| GET | `/api/v1/dns/rules` | 返回当前 generation 的 DNS 规则：旧请求与响应列表、扁平的 `routing` 与 `node_host` 表，以及解析器响应表。 |
| GET | `/api/v1/x-honk/dns/upstreams` | 同一代内生效的 DNS 上游及其来源；不返回 URI 路径、凭据或查询参数。 |
| GET | `/api/v1/x-honk/dns/stats` | 返回当前原生 API 实例启动以来的进程级 DNS 计数增量。 |
| GET | `/api/v1/providers`、`/api/v1/providers/{id}` | 返回真实订阅 owner 的状态；读取时不拉取。 |
| POST | `/api/v1/providers/{id}/refresh` | 显式刷新订阅，并等待真实的运行时发布操作。 |
| POST | `/api/v1/providers` | 用 `{name,kind:"subscription",url}` 创建尚未拉取的主文件订阅，可选 `update_interval`、`user_agent`、`route`、`cache`。 |
| DELETE | `/api/v1/providers/{id}` | 删除主文件的 HTTP(S) 订阅及其已加载节点。 |
| GET | `/api/v1/geodata` | 读取流量和 DNS 路由加载的资产及 `updating` 状态。 |
| POST | `/api/v1/geodata/update` | 下载配置资产，完整校验后通过操作激活精确的候选字节。 |
| GET | `/api/v1/logs` | 经过安全投影的结构化原生日志 SSE，独立于 Clash 格式化日志。 |
| GET | `/api/v1/config` | 认证后返回已接受的源快照、配置修订和安全诊断；只遮蔽 listener secret 值。 |
| GET | `/api/v1/config/sources/{source_id}` | 认证后返回单个已接受源的元数据和正文；只遮蔽 listener secret 值。 |
| POST | `/api/v1/config/validate` | `syntax` 或离线 `full` 校验；不写盘，也不 reload。 |
| PUT | `/api/v1/config/sources/{source_id}` | 在 RFC 9110 `If-Match` 保护下替换单个源的原文。写盘后排队真实 reload，并返回对应操作。 |
| PUT | `/api/v1/x-honk/config/sources/{source_id}/sections/{section}` | 在 RFC 9110 `If-Match` 保护下只替换源中的 `routing` 或 `dns` 段，再排队真实 reload，并返回对应操作。 |
| POST | `/api/v1/config/sources` | 新建一个由 include 模式加载的 `.dae` 文件；写盘后排队 reload 并返回操作。 |
| POST | `/api/v1/operations/reload` | 从磁盘 reload，返回守护进程持有的操作。正文留空或为 `{}`。 |
| POST | `/api/v1/operations/suspend`、`/api/v1/operations/resume` | 已注册但不可用，返回 `404 capability_not_supported`。 |
| GET | `/api/v1/operations/{id}` | 查询操作的排队、运行和终态结果。 |

### 连接观测

使用 Bearer 认证的请求和已放行的匿名 loopback 请求读到同一份连接数据。返回的显示字段会遮蔽 listener secret 值。

| 参数 | 默认值 | 取值 |
| --- | --- | --- |
| `detail` | `summary` | `summary` 省略 `src`、`src_mac`、`dst`、`domain`；`full` 会带上这些字段。未知域名为 null。 |
| `type` | `all` | `all`、`tcp`、`udp` |
| `src` | — | 精确匹配不带端口的来源 IP |
| `mac` | — | 精确匹配来源 MAC，不区分大小写：`aa:bb:cc:dd:ee:ff`、`aa-bb-cc-dd-ee-ff`、`aabb.ccdd.eeff` 或 `aabbccddeeff` |
| `limit` | 100 | 1–1000，TCP 与 UDP 共用此上限 |

返回完整详情不会扩大权限。API 会拒绝未知参数和重复的单值参数。

`GET /connections?detail=full` 返回以下结构：

```json
{"observed_at":"2026-11-13T00:00:00Z","instance_id":"instance","visibility":"partial","truncated":false,"tcp":[{"id":"connection-id","flow_id":null,"owner_uid":null,"pname":null,"state":"active","src":"192.0.2.1:50000","src_mac":"aa:bb:cc:dd:ee:ff","dst":"198.51.100.1:443","domain":null,"outbound":"proxy","chain":[],"chain_source":"unknown","rule_id":null,"rule_expression":null,"rule_source":"unknown","ingress":null,"domain_source":null,"started_at":"2026-11-12T23:59:59Z","observed_by":"userspace","upload_bytes":"128","download_bytes":"256","upload_bytes_per_second":null,"download_bytes_per_second":null}],"udp":[],"total_tcp":1,"total_udp":0}
```

`total_tcp` 和 `total_udp` 是应用上限之前的匹配数。`src`、`src_mac`、`dst`、`domain` 只在 `detail=full` 时出现。字节计数用十进制字符串表示。

`src_mac` 是准入时取得的来源 MAC，以小写冒号格式表示。交接数据或报文快照没有可靠来源 MAC 时为 `null`，不能仅凭回程路径推断。未知 MAC 不匹配 `mac`。摘要模式也可过滤。混用分隔符或格式错误返回 400。

`owner_uid` 是可空的 SafeUInt（0–4294967294）。嵌入端可注册系统 UID 解析器，引擎在后台按原始 TCP 或 UDP 元组查询。`started_at` 优先取保留的流记录时间，关闭流录制或记录已淘汰时取连接登记的 UTC 时间。进程内直接调用 router 的客户端需在观测期间持有 `enable_connection_tracking()` 返回的 guard。

过滤发生在总量统计和合计上限检查之前，总量包含所有匹配的可见记录。记录按注册的观测时间从新到旧排列；时间相同时，按 ID 字典序从低到高排列。

IPv4 映射的 IPv6 来源按 IPv4 地址比较。

连接里的 `outbound` 是选路当时的组或动作，既不是当前叶节点，也不是按现状重建的选择。开启记录后，`flow_id`、`chain`、首次观测的 UTC 时间，以及规则与域名来源都会关联到保留下来的证据。`chain` 列出从根开始的组 ID 和最后的叶 ID；若选路记录了该选择，`chain_source` 为 `evaluation`，否则为 `unknown`。证据缺失或已被淘汰时保持 unknown。

逐连接速率仍为 null。列表为空只说明 `visibility: partial`，不能据此断定设备上没有连接。Mock 数据面显示 `disabled` 和 `none`。

真实后端只根据实际程序、hook、路由 root、listener 和 admission 的观测报告状态。未知项为 unknown 或 null，覆盖范围仍是 partial。HTTP 已就绪时，数据面仍可能尚未就绪。

TCP 在 copy 读取成功或 splice 写入目标 socket 成功时立即计数，成功写出的嗅探前缀只计一次。UDP 仍按逐包语义计数。进程内只有一个一秒采样器，用它实际经过的时间间隔。

初次采样、重置和 overflow 时速率返回 null，不补零。`counter_since` 属于共用计数器的生命周期，`sampled_at` 属于流量样本，`observed_at` 属于本次 HTTP 观察。UInt64 用十进制字符串表示，有界的数量仍是 JSON number。

`process.cpu_percent` 在获得两次可用 CPU 样本之前为 null，见[出站、内存与历史](#出站内存与历史)。`generation.activated_at` 是当前 generation 的发布时间；启动时的 generation 取引擎首次进入运行状态的时间。配置激活期间，`generation.state` 为 `reloading`；引擎运行且健康时，`lifecycle.state` 也报告 `reloading`。

有源管理器时，响应会带配置修订。`last_reload` 是最近完成的 API reload 操作结果，没有时是 null。

`GET /runtime` 接受 `detail=summary`（默认）或 `full`。响应包含 `observed_at`、`instance_id`、`mode`、`lifecycle`、`generation`、`datapath`、`traffic`、`process`、`last_reload` 和 `degradations`：

| 字段 | 内容 |
| --- | --- |
| `lifecycle` | `state`、UTC `started_at`，以及十进制字符串 `uptime_seconds`。`state` 为 `starting`、`running`、`reloading`、`degraded`、`draining` 或 `failed`；嵌入模式尚未挂载裸 TUN 时为 `standby`，待命控制命令失败后为 `failed`。 |
| `mode` | `rule`、`direct` 或 `global`。尚未安装模式控制器时为 `null`。 |
| `generation` | `active_id`、可空的 `config_revision`、`state`（`active` 或 `reloading`）与可空的 `activated_at` |
| `datapath` | `kind`、`state`、`visibility` 与 `ebpf`，同 [`GET /datapath`](#连接关闭模式与数据面生命周期) 摘要 |
| `traffic` | `scope: "visible"`、`observed_by: "userspace"`、`counter_since`、`sampled_at`、`connections`（`tcp`、`udp`、`total`）、`bytes`（`upload`、`download`）与 `rates`（`null`，或含 `window_seconds`、`upload_bytes_per_second`、`download_bytes_per_second`）。首次采样前，`sampled_at`、计数、字节与 `rates` 均为 `null`。 |
| `process` | `cpu_percent`；只有 `detail=full` 额外包含 `pid` |

### 运行时降级

`degradations` 列出功能受损的组件。原因有两种：故障恢复之后仍处于降级状态，或已配置的接口还没完全绑定。每个组件最多一项。

| 字段 | 含义 |
| --- | --- |
| `code`、`message`、`details.reason` | 安全错误信息 |
| `component` | 受影响的组件 |
| `since` | 首次降级时间；重复故障不更新 |

空列表表示没有已知的降级项。条目不会改变 `lifecycle.state`：已配置接口还没绑定时，该状态仍是 `running`。要监控这类问题，请检查 `interface_binding`。

条目新增、变化或清除时发布 `runtime.updated`。

| 组件 | 条件 | 重新判定或恢复时机 |
| --- | --- | --- |
| `persistence` | 启动时无法打开或重置状态数据库。 | 重启 |
| `state_cache` | 无法打开状态数据库的缓存表。 | 重启 |
| `quic_probe` | Score 组需要 QUIC 探测，但启动时的目标或客户端不可用，详见下文。 | 已应用的配置不再含 Score 组，或重启后目标解析成功时清除。 |
| `pname_routing` | 规则使用 `pname()`，但进程名支持只有缩减版、仅 Host 版或不可用。 | 每次应用配置 |
| `iface_watch` | 真实后端无法订阅 rtnetlink 事件或注册轮询。 | 重启 |
| `interface_binding` | 某个已配置的 `lan_interface` 或 `wan_interface` 条目尚未完全绑定。 | 所有条目绑定后自动清除。 |
| `udp_trace` | 记录流时，内核 UDP 接收追踪不可用。 | 每次启动 UDP listener |

`quic_probe` 的目标或客户端故障包括：

- 第一个 `tcp_check_url` 不是 HTTPS URL。
- 目标主机无法解析。
- 无法创建 QUIC 客户端。

重载新增第一个 Score 组后，会启用已配置目标的探测；移除最后一个 Score 组后，会清除该降级项。重载被拒绝时，两者均保持不变。

就 `pname_routing` 而言，`pname_routing_reduced`（原因 `comm_fallback`）表示条件改用线程名而非 argv；`pname_routing_disabled`（原因 `cgroup_unavailable`）表示进程名不可用，因为缺少 cgroup hook 或未开启 XDP Host capture。此时 `pname()` 条件拿不到进程名，肯定条件永远不匹配，否定条件总是匹配。

已准入的 packet Host 来源仅提供 Host 范围进程支持，并非全局能力；代码 `pname_routing_host_only` 的原因为 `host_only`，仅线程名可用时为 `host_only_comm_fallback`。plain 记录及缺少可用名称的 Host 记录仍遵循相同 Missing/否定语义。

进入 `iface_watch` 降级后，接口协调改为每 60 秒执行一次，不再接收事件通知。错误码是 `interface_watcher_disabled`，原因是 `subscribe_failed` 或 `poll_setup_failed`。

`interface_binding` 的错误码为 `interface_binding_incomplete`，消息为 `A configured network interface is not fully bound; traffic interception may be incomplete.`

| `details.reason` | 含义，按优先级降序排列 |
| --- | --- |
| `attach_failed` | TCX 链接创建、更新或校验失败。有效 hook 仍可能拦截部分流量。 |
| `unsupported_type` | 条目被[拒绝](./global.md#网卡语义)，包括不支持的嵌套或自身即主接口。 |
| `pending` | 接口不存在，或 `auto` 条目没有 IPv4 默认路由。 |

多个原因同时存在时，取表里靠前的一个。消息里不含接口名，名称只出现在日志中。拓扑读取失败不会改变这个条目。

`udp_trace` 的错误码固定为 `udp_trace_unavailable`。失败只影响 IPv4 或 IPv6 其中一个 listener 地址族时，`details.reason` 为 `ipv4_unavailable` 或 `ipv6_unavailable`；两个都受影响时为 `unavailable`。仍然可用的地址族会继续记录内核路由证据。

挂接失败的 warning 用 `family` 字段指出缺的是哪个地址族。listener 的 warning 带 `ipv4_unavailable` 和 `ipv6_unavailable` 字段。listener 启动时会重新判定，但不会重试回退 hook 的挂接：每个真实后端只尝试一次，改了内核或 BTF 支持后要重启。

所有认证模式都公开 `GET /api`，首次设置密码和登录的 POST 也公开。version、capabilities 和其他 API 资源要求已配置的静态 Bearer 或有效的密码 session；显式启用匿名 loopback 访问时例外。

这些例外只适用于不带凭据的请求。带凭据的请求无论接口是否公开都会校验；凭据错误或重复时直接拒绝，不回退成匿名。查询字符串里的 token 一律拒绝。没有 `secret` 的开发模式要求显式开启匿名 loopback 授权，并拒绝 `Sec-Fetch-Site: cross-site`。

Host 和 Origin 校验先于这些认证例外执行，公共静态文件也不例外。OPTIONS preflight 不需要 Bearer，但要通过 Host、Origin、方法和 header 白名单。响应不返回 cookie credentials，也不返回通配 CORS。

预检只允许 `Authorization`、`Last-Event-ID`、`Content-Type`、`If-Match`、`Idempotency-Key` 和 `Accept` 这些 header。预检成功返回 204。方法不支持返回 404，header 不允许返回 403，格式错误返回 400。对允许的 Origin，响应会暴露 `Location`、`Retry-After` 和 `ETag`。401 响应带 `WWW-Authenticate: Bearer`。

### HTTP 错误与上限

错误信封为 `{error:{code,message,details},request_id}`。

| 条件 | JSON 响应 |
| --- | --- |
| 已知但不可用的操作 | `404 capability_not_supported` |
| 未知路径 | `404 resource_not_found` |
| 已知资源不支持的方法 | `405 method_not_allowed`，附带 `Allow`；GET 资源包含 HEAD |
| 配置来源可读但未授权写入 | PUT 返回 `403 permission_denied` |

HEAD 沿用 GET 的状态码和响应头，但不返回正文。API 响应带 `Cache-Control: no-store` 和 `X-Content-Type-Options: nosniff`。

| 应用层限制 | 字节数 |
| --- | --- |
| 规范化请求目标 | 4096 |
| 规范化 header 名称与值合计 | 16384 |
| 请求体，包括分块传输 | 65536（`POST /config/validate` 为 1048576） |

已认证的 GET/HEAD 请求如果带非空请求体，会被拒绝。普通的观测读取不会触发探测或选择变化；`/dns/query` 是会联网的显式诊断请求。

错误的 `details` 只指出被拒绝的对象，不回显提交的值或配置里的值。请求边界错误会给出 `header`，或请求的部分（`field` 为 `query`、`body` 或 `target`），以及 `kind`。JSON 请求体无法解析或不符合模式时，该 endpoint 返回 `400 invalid_request`，`details` 为 `{field,kind}`。这里的 `field` 可以是出错成员的点分路径，例如 `sources[0].content`；也可以是含未知 key 的对象，或 `body`。

`kind` 的取值为 `invalid_json`、`missing`、`wrong_type`、`unknown_field`、`duplicate`、`invalid_value` 或 `too_large`。422 的 `unsupported_value` 会给出被拒绝的 `field` 或 `fields`，并按情况附带受管条目的 `resource` 路径、`allowed` 可选值或路径、没通过的 `check`，或能放行该请求的 `settings`。

原生服务器最多同时接受 64 条 HTTP/1.1 连接，同一个规范化 socket 对端 IP 最多 16 条。达到全局上限时暂停 accept。超过单个对端上限的连接在 accept 后立刻关闭，不返回 HTTP 响应，并记一条 DEBUG 日志。

Forwarded header 不改变对端地址，所以同一个反向代理后面的客户端共用该代理的额度。header 读取的 deadline 是五秒。关闭时所有连接共享五秒的 graceful drain，然后 abort，并逐一等待结束。

30 秒的读空闲 deadline 只在连接没有进行中的请求时计时，从请求正文结束算到响应完成；写入停滞另受 30 秒 deadline 约束。SSE heartbeat 写成功会让健康的长连接保持活跃，读取不能延长阻塞 writer 的 deadline。TLS 和 HTTP/2 可以交给可信的反向代理终止。

Forwarded header 不改写固定的发现接口路径，也不授予 Host/Origin 权限。

密码模式下，先关闭凭据 admission，再走上面说的 HTTP 宽限期，最后等待真实正在执行的阻塞凭据任务结束。五秒的 HTTP 预算不限制最后这段 KDF 或数据库等待。

HTTP 传输边界：Hyper 可能在应用处理之前就用 400/414/431 或断连拒绝畸形或硬超限的 HTTP。这类传输层拒绝不保证返回 JSON 信封或应用 header。

应用层的 target/header 上限针对的是 Hyper 解析并规范化之后的表示，不是原始 wire 字节。Hyper 可能先去掉 request-target 里的片段，或合并相同的 `Content-Length` 字段，再交给应用计量。因此这类原始文本即使超过应用上限，也可能得到正常响应而不是 413。

原始输入仍然受 Hyper 的传输处理约束。这是一个已接受的边界差异：honk 不另写 HTTP 解析器，也不承诺原始 wire 大小上的限制。正文限制仍然覆盖实际交付的全部正文字节。

配置 `ui` 后，`/` 和 `/ui` 都重定向到 `/ui/`。外部 UI 目录托管会保留无扩展名的 SPA 回退。静态资产、fonts/icons、manifest 或 service worker 缺失时返回 404，不返回 HTML。

构建时加上 `--features native-ui`，完整发布产物已经包含这个 feature。再设置 `ui: embedded`，就能直接提供固定的 doona 正式发行版，不解压到磁盘，也不联网。`ui: embedded-lite` 选用更轻的 doona lite 预览版，同样需要 `native-ui`。两个版本都连接与页面同源的原生 API。

内嵌 UI 的 hash router 用 `/ui/#/...`。其他合法的内嵌导航路径都重定向回 `/ui/`，这样相对资产和 service worker 的路径才正确。内嵌 UI 以预压缩形式存储，浏览器接受时用 brotli 或 gzip 传输。

外部 UI 目录托管也按同样方式提供管理员放好的同名 `.br`/`.gz` 文件。`assets/` 下文件名带内容 hash 的按 immutable 缓存一年，其他静态响应用 `no-cache`。静态响应带 `nosniff`，但不带 framing header，方便 LuCI 之类的面板嵌入 UI。

要防 clickjacking，请在反向代理上加 `X-Frame-Options` 或 `Content-Security-Policy: frame-ancestors`。公开资产仍要经过 Host/Origin 校验。发现接口和密码 setup/login 走上面说的公共例外；其他 API 请求要求静态 Bearer 或 session Bearer，显式启用匿名 loopback 访问时例外。

不向 UI 注入凭据。

### 认证发现与密码 session

发现接口返回 `auth: {mode, setup_required, anonymous_loopback}`。配置了非空 `secret`，或使用匿名 loopback 开发模式时，`mode` 为 `token`。`secret` 为空且启用 `password_auth` 时，`mode` 为 `password`。

只有密码模式还没有管理员记录时，`setup_required` 才为 true。只有实际绑定在 loopback 上并显式开启开发模式时，`anonymous_loopback` 才为 true。密码模式下，`links.auth_setup`、`links.auth_login`、`links.auth_logout` 给出对应 endpoint 的路径。

其他模式下这三个链接均为 null。

无凭据又未获放行的请求只获得 `name`、`api_major`、`links.auth_setup`、`links.auth_login`、`auth.mode` 和 `auth.setup_required`，其余字段都省略。通过 Bearer、session 或显式匿名 loopback 放行的请求获得完整响应。

下面是已放行的 token 模式发现响应，`links` 有删减：

```json
{"name":"daeuniverse/native","status":"draft","api_major":1,"base_path":"/api/v1",
 "links":{"version":"/api/v1/version","capabilities":"/api/v1/capabilities","runtime":"/api/v1/runtime","operations":"/api/v1/operations/{operation_id}","auth_login":null,"x-honk":{"config_export":"/api/v1/x-honk/config/export"}},
 "auth":{"mode":"token","setup_required":false,"anonymous_loopback":false}}
```

`links` 还包含 `config`、`config_validate`、`runtime_outbounds`、`traffic_history`、`memory_history`、`logs`、`providers`、`rules`、`geodata`、`auth_setup` 和 `auth_logout`。`links.x-honk` 包含 `config_export`、`config_import`、`config_revisions`、`config_revision`、`config_section_edit`、`node_share_link`、`node_link_preview`、`provider_edit`、`runtime_usage`、`runtime_mode`、`dns_stats`、`dns_upstreams`、`exit_ip`。token 模式下 `auth_*` 链接为 `null`。

`GET /version` 返回：

```json
{"api":{"name":"daeuniverse/native","major":1,"status":"draft"},"engine":{"name":"honk","version":"<build-version>"},"build":{"revision":null,"target":null,"built_at":null}}
```

构建没有设置 `build.revision` 和 `build.target` 时，两者为 `null`；`built_at` 始终为 `null`。

`GET /capabilities` 返回 `observed_at`、`profiles: ["base"]`、`limits` 和 `resources`。`limits` 含 `max_request_target_bytes` 4096、`max_header_bytes` 16384、`max_json_body_bytes` 65536。`resources` 按资源名索引，并含 `x-honk` 扩展。使用某个资源之前，先看它的 `available` 和声明的字段。

Token 模式不提供三个密码 endpoint，返回 `404 capability_not_supported`。密码模式使用以下契约：

| endpoint | 请求与成功响应 | 模式特定失败 |
| --- | --- | --- |
| `POST /api/v1/auth/setup` | `{"username":"admin","password":"..."}` → `201 {"token":"hnk1_…","expires_at":"..."}` | 对端地址不符合要求时返回 `403 permission_denied`；首个管理员发布后返回 `409 setup_already_completed`。 |
| `POST /api/v1/auth/login` | 相同正文 → `200 {"token":"hnk1_…","expires_at":"..."}` | 首次设置前返回 `409 setup_required`；用户名或密码错误均返回 `401 invalid_credentials`。 |
| `POST /api/v1/auth/logout` | `Authorization: Bearer <session>` → `204` | 无效或过期 session 按普通 Bearer 认证失败。 |

`expires_at` 是 RFC 3339 UTC 时间戳。首次设置与登录使用以下限制：

| 输入 | 要求 |
| --- | --- |
| `Content-Type` | `application/json` |
| 查询字符串 | 不允许 |
| 未知 JSON 字段 | 不允许 |
| 请求体 | 最多 4096 字节 |
| 用户名 | 区分大小写的 ASCII，匹配 `[A-Za-z0-9_.-]{1,64}` |
| 密码 | 8–128 个 Unicode 标量值，UTF-8 编码最多 512 字节 |

无效 JSON 或字段返回 `400 invalid_request`。缺少媒体类型或使用其他媒体类型时返回 `415 unsupported_media_type`。

Media type 不区分大小写。`Content-Type` 重复或不是文本时返回 `400 invalid_request`。配置、认证、探测和路由诊断共用同一套 JSON/header 解析边界。

首次设置只看已接受 socket 的对端地址，不读 `Forwarded`、`X-Forwarded-For` 或其他 header。允许的地址范围是 `127.0.0.0/8`、`::1`、RFC 1918、`fc00::/7`、`169.254.0.0/16` 和 `fe80::/10`。IPv4-mapped IPv6 按 IPv4 归类。

其他对端在读取账户状态或处理凭据之前，就会收到 `403 permission_denied`。

首次设置和登录每分钟按规范化对端 IP 最多接受 5 次尝试，全局最多 10 次。同一个对端连续 5 次凭据校验失败时，只锁它 60 秒，从最后一次失败算起。其他对端的失败或成功登录都不会延长或清除这把锁。

成功的 setup/login 只清除该对端的失败状态，这次尝试仍然计入尝试窗口。被拒绝时返回 `429 rate_limited` 和 `Retry-After`。计数器和锁定状态只保存在进程内存里。

对端状态是有界的：尝试窗口和锁定都过期之后，honk 丢弃这份状态。所以不活跃的对端即使连续失败还没到阈值，它的记录也会过期。全局尝试窗口对所有对端仍然共同生效。

凭据任务最多同时跑一个，放在 Tokio worker 之外执行；重叠的请求返回 429 和 `Retry-After: 1`。HTTP 请求取消不会释放这个名额，也不会丢掉它已经算出的凭据处理结果。发现接口只读一份短时持有的凭据状态，不会去等跨越 KDF 或数据库 I/O 的锁。

session token 是 `hnk1_…` 形式的不透明值，用 `Authorization: Bearer <session>` 提交。每个 session 默认有效 12 小时。[运行时设置](#原生日志与运行时设置)的 `auth.session_lifetime_seconds` 可调整之后签发的 session 的有效期，已签发的 session 仍按原来的 `expires_at` 到期。进程只保存 token 的 SHA-256 摘要，最多保留 32 个有效 session。

签发新 session 时会淘汰最早的 session，重启则结束全部 session。session 因注销、过期或被淘汰而结束时，它打开的 `/events` 和 `/logs` 流也随之关闭，客户端要重新认证后再连。

通过配置的 `secret` 或密码登录发起的操作属于管理员，不属于某个 token，所以注销不会删除操作。

密码模式把唯一的凭据记录保存在状态数据库 `<data_dir>/state/honk.db` 的 `admin` 行里，文件权限 0600、目录 0700，见[配置数据库](#配置数据库--store-db)。记录格式不对时 honk 拒绝启动；状态数据库损坏时同样拒绝启动，密码模式不会把它挪走。

记录用 PBKDF2-HMAC-SHA256、100,000 次迭代和新生成的 16 字节随机盐。密码模式直接使用配置的 `global.data_dir`：该目录不可用时启动失败，不会退回其他目录，以免在别处把首次设置重新打开。首次设置只插入这一行，不替换已有记录，所以两个进程在同一个状态数据库上同时做首次设置时，只有一个会成功。

如果写入开始前数据库正忙，或者插入失败但已回滚，首次设置就算失败，可以重试。如果提交或这次回滚本身失败，就无法确定该行有没有落盘，进程在重启之前会拒绝登录和再次设置。

首次设置一旦占用凭据状态，发现接口就返回 `setup_required:false`，即使持久化结果还没确认也一样。无法确认写入时返回 503 和 `durability_confirmed:false`，不带 `Retry-After`，也不会声称 `written:true`；要重启才能重新确认数据库里的账户状态。

honk 不提供 HTTP 密码重置。需要恢复访问时，先停掉 honk，执行 `honk-core admin reset`，重启后重新设置管理员。把 `<data_dir>/state` 整个移走也能恢复，但会丢掉其他所有持久化状态。

重置命令在检查数据库是否存在之前，先取得状态目录的排他锁，所以不会和正在创建数据库的首次启动发生 race。

### 用户态记录流

已放行的匿名 loopback 请求和 Bearer 认证请求读到同一份流数据。

客户端通过 GET 建立并已放行的 `/events` 或 `/logs` SSE 流，在连接期间持有通用 attachment。最后一条流关闭之后，或成功 GET `/flows`、`/flows/{id}`、`/dns/log` 之后，通用 attachment 再保留 60 秒。它只开启普通事件捕获，不会启动任何 Auto 诊断记录器；诊断需求是另一套：

| 已放行请求 | Auto 诊断需求 |
| --- | --- |
| `/events` 显式流 kinds 或有效流事件 `flow_id` 过滤器 | 仅流 |
| 成功 GET `/flows` 或 `/flows/{id}` | 仅流 |
| GET `/logs` SSE | 仅日志 |
| 成功 GET `/dns/log` | 仅 DNS 日志 |
| 无过滤/非流 `/events`、普通 API、validation、失败 GET 或 HEAD | 无 |

流事件需求指的是：显式 `kinds` 里包含 `flow.updated` 或 `flow.gap`，或者 `flow_id` 非空白、有效 kinds 里含流事件。既没有这个过滤器又省略 `kinds` 时，不会请求流记录。每条已放行的流各自持有一份本次请求需要的 lease。

admission 失败时不会取得 lease；关闭或 Drop 时就释放，即使从未 poll 过。流、日志、DNS 日志三类需求各自在最后一条对应流关闭后，或对应 GET 成功后，单独保留 60 秒宽限期。通用活动和其他需求都不能延长这个期限。

DNS 日志没有 SSE 类型。记录从需求建立时开始，所以第一次读到的历史是空的。

嵌入式引擎没有每秒运行的后台采样器。宽限期结束后，下次 `sample_traffic_now()` 或 GET `/runtime/settings`、`/dns/log` 会在读取前清理过期状态。DNS 日志 GET 成功后才为后续查询续期。该需求跨配置重载保留，而 `record_dns_log: "on"` 运行时覆盖会重置为 `auto`。

`record_flows` 默认是 true，流诊断需求有效时允许记录。把运行时设置显式改成 `record_flows: "on"`，就能在没有客户端时持续记录。运行时设成 `"off"` 强制关闭；配置里写 `record_flows: false` 则禁止记录，改了要重启。

记录实际停止时会释放流记录和快照。进程内最多保留 1024 条流，每条 64 个步骤；含快照和内核字典预留在内，总预算 8 MiB。终态最多保留 300 秒，内存紧张时可能提前淘汰，重启后清空。

清理复用既有的采样器，没有新增定时器。

内核 witness 的产出走既有的组合 datapath 标志，跟随实际的流记录状态。既有采样器会在之后的 tick 同步这个变化。调度、遥测和发布锁竞争都可能让收敛变慢，honk 不承诺一秒内完成。

记录开启之前就已经路由的流量，会明确报告内核证据缺失。关掉需求不会丢弃已经保留的 witness 和字典，不改变路由或 NFQUEUE 的 authority，也不撤销操作已经取得的捕获资格。没有录制的操作会跳过 witness 解码。

流 ID 标识的是 incarnation，不是五元组。TCP/UDP 流记录会捕获实际执行的路由谓词和短路、嗅探与校验、组选择、DNS 子查询、物理尝试、session 复用与重试，以及终态边界。拨号失败或阻断时，即使没有实时 connection，记录也会保留。

名称、ID 和 generation 都取自实际使用它们的操作，不会按当前配置或路由模拟重建。DNS lookup 与 parent ID、outbound attempt 与 parent ID 之间保留因果关系。复用 carrier 时记录为 attachment，不会伪造一次新的物理拨号。

协议的请求、确认阶段标志必须有真实协议证据；DNS 子步骤就绪不能当作业务目标已确认的证据。TCP/UDP 的终态跟随所属的清理边界。内核 offload 的观察以 unknown 结束，不会伪造成 closed。

只有该流范围内、截至当前进度已执行的决策全部被捕获，`trace_status` 和 `trace.status` 才是 `complete`。active、failed、closed 状态都可以完整。它既不证明该流成功，也不证明全局覆盖。

来源缺失或歧义、listener secret 值被遮蔽、捕获预算耗尽时，状态保持 `partial`，并在 `missing` 里列出原因。达到追踪上限不会停止转发。用户态 TCP/UDP 和截获 DNS 的总体覆盖仍是 `partial`，只由内核处理的 direct/block/bypass 仍是 `none`，honk 不开放 `full_transparency`。

每条流的条件表达式用配置源里的写法，缓存在编译 generation 上；GeoIP 保留引用，不展开成网段列表。这样不会仅仅因为展开就发生截断，但真实的上限仍然存在：原始配置文本超限、遮蔽、来源缺失、步骤或字节预算耗尽，仍会报告为 partial 追踪。

交接流量的内核规则结果来自编译程序实际执行到的分支 witness，用户态不重算。UDP 还必须用收到报文里带的 capture ID。五元组、decision token、路由 generation 和动作都要与保留的 witness 匹配；同一个五元组后来的 incarnation 不能给旧报文提供证据。

Capture ID 不会回绕。冻结字典最多 16 份，每份 128 KiB，合计 2 MiB，计入记录器的预留。字典被拒绝或淘汰、witness 缺失、TCP 对应关系有歧义，以及实际执行超过 256 个规则或条件值，都会让证据不完整。

未执行的规则超过这个上限，本身并不会造成执行证据丢失。

如果策略的内核追踪字典会超过 128 KiB，这个策略在启动和 reload 时都会以关闭内核路由追踪的方式发布，并记一条 warning。它的流会报告 `kernel_trace_not_captured`，不再产生无法解码的 witness。检查时按最长的 generation 编号估算规则 ID，所以刚好卡在上限附近的策略，也可能已经按关闭追踪发布。

原生扩展字段保留来源细节，不虚构身份：路由输入可以带 `ingress`、`domain_fact_bitmap`、`domain_fact_state`，但不会伪造域名 rule ID。DNS association 的 outbound/connection step 带 `lookup_id`，已知物理对端带 `server_addr`。选择事实保留健康的地址族，以及这个决策是实际应用还是只 peek。

Score 的 `previous_leaf_node_id` 和 `previous_member_id` 分开记录：仅有叶节点历史，重建不出过去经过的子组路径。

流分页结果是 `{instance_id,observed_at,coverage,dropped_records,flows,next_cursor}`。`dropped_records` 是十进制字符串，最后一页的 `next_cursor` 为 `null`。`coverage` 对 `userspace_tcp`、`userspace_udp`、`dns_intercept`、`kernel_direct`、`kernel_block` 和 `kernel_bypass` 分别报告 `partial` 或 `none`。

`GET /flows/{flow_id}` 返回带 `input` 与 `trace` 的单条记录。列表行只在 `detail=full` 时带 `input`，从不带 `trace`：

```json
{"id":"flow-id","instance_id":"instance","revision":1,"network":"tcp","state":"observed","pname":null,"connection_id":null,"outbound":null,"chain":[],"chain_source":"unknown","rule_id":null,"rule_generation_id":null,"rule_expression":null,"rule_source":"unknown","ingress":null,"domain_source":null,"observed_by":"userspace","started_at":"2026-11-13T00:00:00Z","ended_at":null,"trace_status":"partial","input":{"src":"192.0.2.1:50000","dst":"198.51.100.1:443","domain":null,"domain_source":null,"pid":null,"uid":null,"process_path":null,"src_mac":null,"ingress":null,"domain_rule_ids":null,"dscp":null,"mark":null},"trace":{"status":"partial","missing":["not_instrumented"],"steps":[]}}
```

`trace.missing` 的原因是 `not_instrumented`、`started_late`、`buffer_overflow` 和 `redacted`。每个步骤含 `seq`、`observed_at`、可空的 `elapsed_us` 与 `generation_id`、`evidence`、`stage` 和 `data`。`stage` 取 `input`、`route`、`dns`、`datapath`、`dial_mode`、`reroute`、`outbound` 或 `connection`，决定 `data` 里有哪些字段。

流列表接受 `network/state/connection_id/detail/limit/cursor`。最多保留八份有界、不可变的快照，TTL 30 秒；游标绑定 instance 和原来的过滤器与 detail。可识别的游标如果带着不同的过滤器、详情或 limit，返回 `400 invalid_request`。

| 参数 | 默认值 | 取值 |
| --- | --- | --- |
| `network` | `all` | `all`、`tcp`、`udp` |
| `state` | `all` | `all`、`observed`、`routing`、`dialing`、`active`、`closed`、`blocked`、`failed`、`unknown` |
| `detail` | `summary` | `summary`、`full` |
| `limit` | 100 | 1–1000 |
| `connection_id` | 省略 | 非空字符串 |
| `cursor` | 省略 | 非空不透明游标 |

表满时淘汰最旧的快照。只有保留字节预算耗尽，才返回 `503 snapshot_unavailable` 和 Retry-After。过期或已被淘汰的列表返回 `410 snapshot_expired`；已淘汰的已知 ID 由有界 tombstone 返回 `410 flow_expired`；未知 ID 返回 `404 resource_not_found`。

详情接口不接受查询参数，始终返回保留下来的完整 input 和 trace。计数是十进制字符串，revision、seq、elapsed_us 是 safe JSON number。显示字段在 512 字节的 `MAX_TEXT` 上限内保留路径、`@` 和 URL。

标识符单独校验。无法表示或超限的文本、步骤或字节预算溢出，都会明确报告为证据不完整，不会丢掉因果 ID 或结果。保留下来的规则展示属于捕获时的 generation，不从当前配置重建。

### 节点与代理组

`resources.groups.can_create` 为真时，`POST /groups` 接受 `name`、`policy`（`kind` 与 `native` 相同）及非空的 `member_ids` 数组，成员须为互不重复的节点或子组 ID。可选的 `exit`、`default_member_id`、`final_outbound`、`tolerance`、`idle_timeout`、`interrupt_connections` 和 `check_url` 与组配置编辑使用相同的值。空列表返回 `400`；与任何源中已有组同名返回 `409`。禁写或请求内容含受保护密钥返回 `403`，主源不可用返回 `404`。创建是同步操作，不使用幂等键，无须轮询。

最简请求：`{"name":"Work","policy":{"kind":"selector","native":"selector"},"member_ids":["<node-id>"]}`。

`Node.stream_transport` 是可选、可为 null 的字符串，反映已接受的 Trojan/VMess/VLESS 配置：`tcp`、`ws`、`grpc` 或 `xhttp`，包括 `splithttp` 别名。无法识别或不适用时，honk 返回 null。这个字段表示配置的传输方式，不表示协商结果或健康状态。

`protocol` 和 TCP/UDP 健康传输字段的含义不变。`stream_transport` 不暴露凭据、host、路径、extra 选项或链接。测试 fixture 来自 doona 契约包，并包含 `tcp_udp_affinity`、`read_only_reason`、geodata cron 计划等本地扩展；本地文件的 SHA-256 是 `b880e6ce9496d5b7e3552e4c52713e7a794099f3d8afb06e09a55e9eb3b2bb0d`。

这个固定版本无法确定对应的已发布前端版本。

节点读取接受 `group_id`、`limit`（1–1000）和 `cursor`。筛选只作用于直接成员，不展开叶节点。节点分页最多用八份快照、30 秒和 4 MiB，分页期间冻结观测。

`limit` 默认 100。分页结果是 `{observed_at,nodes,next_cursor}`，不含 `total`；最后一页的 `next_cursor` 为 `null`。节点行含 `id`（UUID）、`name`、`protocol`、可空的 `stream_transport`、可空的 `subscription_tag`、`provider_id`、`group_ids`（直接所属的组）和 `health`。`provider_id` 是订阅 ID；配置文件里的节点为 `"inline"`，`direct` 与 `block` 为 `null`。

节点列表与详情都返回可空的 `server`（主机）、`port`（数字）和 `tls`（布尔值）。Hysteria2、TUIC、Juicity、AnyTLS 的 `tls` 为 `true`，Trojan、VMess、VLESS 取决于 TLS 或 REALITY，Shadowsocks、SOCKS5、WireGuard 为 `false`。内置和链式节点的这三个字段均为 `null`。仅链式节点的 `hops` 返回按入口到出口排列的跳点名称，其余为 `null`。显示的主机和跳点名称会遮蔽监听密钥。

容量不足时返回 `503 snapshot_unavailable`，带 `Retry-After`。无法识别的游标返回 `410 snapshot_expired`；可识别但过滤器或 `limit` 不同的游标返回 `400 invalid_request`。组返回摘要数组。

组详情含 `config_revision`，但不带 `ETag`。`GET /groups/{groupId}/config` 返回 `{name, policy, config}`，并以该修订作为带引号的 `ETag`。组 ID 是进程生命周期内的随机身份：同名 reload 或重排会保留 ID，删除后重新添加会获得新 ID，重启后则要重新发现。它不用位置 UUID，也不用名称 hash。

| 组视图 | 字段 |
| --- | --- |
| 列表行 | `id`、`name`、可空的 `icon` 和 `exit`、`config_revision`、`policy`（`kind`、`native`）、`member_count`、`selection`（`tcp_member_id`、`udp_member_id`，均可空） |
| 详情 | `id`、`name`、`icon`、`config_revision`、`policy`、`members`、`config`、`runtime`、`capabilities` |
| `members[]` | `id`、`name`、`kind`（`node` 或 `group`）；Score 详情另有 `coverage` 和下列五项叶节点指标 |
| `config` | `member_ids`、`default_member_id`、可空的 `exit`、`final_outbound`、`check_url`、`check_interval`、`tolerance`、`idle_timeout`、`interrupt_connections`、`tcp_udp_affinity` |
| `runtime` | `selection`（`tcp`、`udp`）与 `health`，Score 组另有 `score` |
| 运行时选择 | `null` 或 `{member_id,resolved_leaf_node_id,source}`；`source` 为 `runtime`、`override`、`health` 或 `policy` |
| `capabilities` | `can_select`、`can_override`、`supports_nested_groups`、`mutable_config`、`probe_transports` |

`config.check_interval` 是只读的：周期检查用全局间隔，值为 0 时读出来是 `null`。

列表行返回 `exit`，详情和配置文档返回 `config.exit`。PATCH `/config/exit` 可设置或清除出口。[组出口规则](./groups.md#出口)

Score 组的 `runtime.score` 把 TCP 和 UDP 的计数相加，`connections_started`、`trials_succeeded`、`trials_failed`、`trials_cancelled` 均为 UInt64 十进制字符串。其中 `coverage` 的 `candidates`、`evaluated`、`unevaluated`、`pending` 为 SafeUInt 数字，取 TCP 验证快照，缺少时取 UDP。每个直接成员的 `coverage` 是 `{state,usable,question}`，状态为 `evaluated`、`pending`、`unevaluated` 或 `excluded`。

仅 Score 组的 `GET /api/v1/groups/{id}` 详情新增以下只读字段。列表、其他策略及配置/PATCH 文档均不含这些字段。

| 字段 | 含义 |
| --- | --- |
| `runtime.score.last_switch_reason`、`last_switch_at` | 同一次实际切换的原因和 UTC RFC3339 时间。原因限 `initial`、`failover`、`wave_promotion`、`dial_promotion`、`slow_escape`、`canary_rollback`、`reload_eviction`。首次切换前两者均为 `null`；按单调时刻取最近事件，同刻取 TCP。保留胜者的重载不算切换。 |
| `runtime.score.canary_rollbacks` | TCP 和 UDP 的回退次数饱和相加，以 UInt64 十进制字符串表示。排名为空也不清除次数或最近事件。 |
| `members[].probe_rtt_ms`、`fail_streak` | 实测探测 RTT 的整数毫秒（不使用拨号 RTT）与连续失败数，均为可空 SafeUInt。 |
| `members[].sustained_tx_bps`、`sustained_rx_bps` | 发送和接收分别以 **bit/s** 表示，内部 byte/s 乘 8 后饱和转换为 UInt64 十进制字符串。某方向无样本或样本已满 120 秒，该方向为 `null`。 |
| `members[].avoided_targets` | 对该叶节点，至少发生两次目标故障且最后一次距今不足 600 秒的条目数。已知集合为空时为 `0`。 |

这五项与 `coverage` 同级，采用其报告网络。两个网络都没有排名快照时，已登记叶节点仍读取 TCP 分片。未登记叶节点和子组的五项均为 `null`，子组原有的覆盖聚合不变。不导出业务域名、IP、端口、键、哈希或探测源地址；原有配置检查 URL 和健康观测不受影响。

节点名、订阅标签、组名和成员名、icon、检查 URL、final 出站标签以及出站计数名称，
都按与源内容、流显示相同的规则遮蔽 listener secret。节点快照在有界序列化之前就遮
蔽凭据，续页沿用同一份已遮蔽的字节；不透明 ID、修订 hash、成员身份和游标绑定都不
受影响。遮蔽阈值没有变：不足八字节的 listener secret 值不遮蔽，启动时会发一条
warning。

健康数据来自生产者已经完成、且符合资格要求的测量。乐观的存活标志、跨 IPv4/IPv6 复制过来的排名信号、合成出来的失败、缓存恢复出来的延迟，都不算真实测量。

健康行含 `transport`（`tcp`、`udp`）、`purpose`（`data`、`dns`）、`ip_version`（`ipv4`、`ipv6`）、`warmth`（`cold`、`warm`、`unknown`）、`measurement`（`tcp_connect`、`http_headers`、`dns_round_trip`、`quic_handshake`、`mixed`）、`sample_source: "probe"`、`state`（`healthy`、`unavailable`）、可空的 `latency_ms`、`moving_avg_ms` 与 `avg10_ms`、`observed_at` 以及可空的 `error`。组健康行另含 `member_id`、`resolved_leaf_node_id`，以及为 `null` 的 `sorting_latency_ms` 与 `ranking`。

只有 `GET /api/v1/nodes/{node_id}` 返回 `health[].history`：每个健康键最多保留最近 10 次成功探测，从旧到新列出 `observed_at` 和 `latency_ms`。失败不会写入或清空历史。节点列表和组响应不含此字段。

节点和组的健康行从首轮完成后开始返回 `stability`。`window` 固定为 10，`attempts` 是窗口内已完成的轮数，`successes` 是其中的成功轮数。`jitter_ms` 是窗口内最近两次成功 RTT 之差的绝对值，不足两次时为 null。全部失败仍报告零次成功。自定义组探测更换实际叶节点或替换记录时重新计数。

HTTP 尝试多个地址时，节点按地址族每轮计一次，自定义组检查每轮计一次。网络预热失败报告 `error: "warm_failed"`；UDP 拨号失败按选定的 DNS 或 QUIC 测量类型报告，延迟为 null。取消和本地拒绝不产生失败样本。

原始 TCP、HTTP 响应头、DNS 交换和 QUIC 握手测量会保留实际的目标地址族和完成时间。节点行还带每个测量维度的两个平均值；它们只累计成功的原生探测，重启后清零：

| 字段 | 计算方式 |
| --- | --- |
| `moving_avg_ms` | URLTest 排名使用的减半平均 `(previous + sample) / 2` |
| `avg10_ms` | 最近十次成功探测的算术平均；预热期不足十次时按已有次数计算 |

测量行不可用时两者为 null；针对特定组的测量里，两者恒为 null。未知的排名和冷热状态保持 null 或 unknown。针对特定组的测量保留测量当时的成员和叶节点，不绑定到后来的选择。

GET 不会推进 URLTest、轮询或 Score 状态。`icon` 返回通过配置校验、并已遮蔽 listener secret 的 HTTP(S) URL 或 data URI；没配置时为 null，honk 不去猜，也不抓取图标。

节点和组的稳定性窗口与延迟均值对每个测量键使用同一时序规则。同一时间戳的重放只更新该行，不重复计数。较早完成的样本会被丢弃，除非系统时钟回拨后，已保留的时间戳晚于当前时间。新接受的探测轮次推进窗口；成功的 RTT 也更新延迟均值。组专用样本最多保留 4096 个测量键。

容量满时用第二次机会替换，而不是严格淘汰最久未更新的 key：扫描器自上次经过之后刷新过的 key 会被跳过，所以一直有刷新的 key 比长期没更新的 key 留得更久。

`PUT /groups/{groupId}/selection` 的请求体是 `{"member_id":"<direct-member-id>","network":"tcp"}`，`network` 必填，也可以填 `udp` 或 `both`。写入 Selector 会替换它的选择，报告 `source: runtime`。TCP 和 UDP 的选择分开保存，只写 TCP 不改变 UDP 固定项，但未固定的自动 UDP 选择可以跟随 TCP；`both` 在发布前一次校验两个网络，然后原子发布选择。

写入自动代理组（`can_override: true`）会把该成员固定住，报告 `source: override`。固定成员不可用时，honk 不会改选同组的其他成员。固定只存在于运行时，不持久化，每次配置激活都会清除，包括改了节点的订阅刷新。

内容没变或为空的刷新不会激活配置，固定保留，健康检查照常执行。`DELETE /groups/{groupId}/selection?network=` 清除 `tcp`、`udp` 或 `both`（默认）上的固定，返回 `GroupOverrideCleared` 和各网络当前的选择。没有固定的网络保持原选择；对 Selector 调用 DELETE 返回 `409 state_conflict`。

原生和 Clash 的写入都由同一个 `control/reload` owner 串行处理，并沿用既有的持久化和预热逻辑。Clash 的写入等价于 `both`，读 `now` 得到的是 TCP 投影。响应返回独立的 `selection_revision` 和实际的 `connections_interrupted`，不要把选择修订当作配置 ETag。启用 `interrupt_connections` 时，honk 按流量建立时捕获的组身份和路径、以及发生变更的网络关闭旧 owner，而不是按当前可达的叶名称删记录。

重复写入当前选择不会触发中断。关闭确认失败时，报错可能发生在选择已经发布之后，honk 不承诺回滚。

`member_id` 为 1–256 字节。PUT 返回 `{group_id,member_id,network,source,selection_revision,connections_interrupted}`。DELETE 返回 `{group_id,network,selection_revision,connections_interrupted,selection}`，其中 `selection` 的 `tcp` 和 `udp` 采用上面说的运行时选择结构。`selection_revision` 与配置修订互相独立。

选择接口会返回这些错误：组或成员不存在返回 `404 resource_not_found`；成员或操作不受支持返回 `422 unsupported_value`；状态冲突，例如清除 Selector 的覆盖，返回 `409 state_conflict`；无法确认切换结果返回 `503 temporarily_unavailable`。

#### 代理组配置补丁

`PATCH /groups/{groupId}/config` 有三个要求：

- `Content-Type: application/json-patch+json`。
- 非空的 RFC 6902 数组，最多 32 项操作。
- RFC 9110 `If-Match`，按 `GET /groups/{groupId}/config` ETag 里的已接受修订求值。

`If-Match` 的列表和多个 header 字段行按合并处理。弱标签永远不匹配；`*` 匹配已存在的组。条件不匹配时返回 412。

如果检测到并发源或依赖变化、但条件仍然匹配，返回 409。

多源替换若在修改文件后中断，会返回 `503 temporarily_unavailable`，`error.details` 为 `stage: "partial_replace", written: true, committed: false`，不带 `Retry-After`。请先检查文件再重试。

操作对象里 `op`、`path`、`from`、`value` 以外的成员一律忽略。请求体错误（400、413）先于过期的 `If-Match`（412）上报。`add`、`replace`、`remove`、`test`、`copy`、`move` 都限于下面这些路径：

| 路径 | 接受的值 |
| --- | --- |
| `/policy` | 只能包含 `kind` 与 `native` 两个字符串 key，值必须相同，接受 `selector`、`urltest`、`loadbalance`、`fallback` 或 `score` |
| `/config/default_member_id` | 直接成员 ID |
| `/config/final_outbound` | 已配置的出站名称 |
| `/config/tolerance` | 非负安全整数，单位毫秒，或 `null`；只有 URLTest 接受非 `null` 值 |
| `/config/idle_timeout` | 非负安全整数，单位秒，或 `null`（1800 秒） |
| `/config/interrupt_connections` | 布尔值或 null |
| `/config/tcp_udp_affinity` | 布尔值或 null |
| `/config/check_url` | null 或满足以下要求的 URL |
| `/name` | 可用于声明和引用的非空新组名。保留名或已占用的名称会被拒绝。 |
| `/config/exit` | 出口节点名称，或用 `null` 清除。 |
| `/config/member_ids` | 非空且无重复的直接成员列表，每项为节点 UUID 或子组 ID。 |

`check_url` 必须满足：

- 以小写 `http://` 或 `https://` 开头，且包含主机。
- 不含 userinfo、空白、控制字符或逗号。
- 不同时含单引号和双引号。
- 规范化后不超过 2048 字节。

PATCH 保存的是规范化之后的 URL，GET 显示的和探测实际发送的也是这个形式：去掉片段，空路径补成 `/`，主机转小写，默认端口省略。`test` 按这个形式比较。Selector 组也会保存 `check_url`，但不用它探测。

只有 URLTest 组会报告并接受 `tolerance`。其他策略报告 null，`mutable_config` 里也没有这个字段。把它设成非 null 值返回 `422 unsupported_value`；`remove` 是允许的。

在同一个补丁里把策略改成 URLTest 时，可以顺便设置这个字段。

删除可空的标量或设为 `null` 会恢复 dae 默认值。`/name` 和 `/config/member_ids` 拒绝删除或 `null`。源里没有设置 `tolerance` 或 `interrupt_connections` 时，GET 报告 null，但引擎仍会应用 `global.check_tolerance` 或默认的 `interrupt_connections: false`。GET 总是返回 `config.tcp_udp_affinity`，省略时为 null，实际值为 `true`。PATCH 可写布尔值，写 null 或删除恢复省略状态。显式 `true` 和省略对应不同的配置修订。

| 失败原因 | HTTP 状态 |
| --- | --- |
| 不支持的路径或值 | 422 |
| 补丁格式错误 | 400 |
| `test` 失败 | 409 |
| 缺少前置条件 | 428 |
| 修订已过期 | 412 |

改名会重写所有已接受来源中解析到的组声明和引用，包括路由、DNS 上游绕行设置和其他组中的引用。含 listener secret 的来源也会改写，但 secret 保持不变。改名会改变受保护、需重启的绕行设置，或会让被引用的来源多出 listener secret 值时，在写入前返回 `422 unsupported_value`。操作完成后使用结果中的新 `group_id`。

写入 `/config/member_ids` 会用请求成员的显式过滤器替换全部旧 `filter:` 行，包括 `subtag` 和正则。写入前会核对组装后的直接成员集合与请求完全相同，并校验默认成员仍有效。图标和动态过滤表达式需编辑源文件。

配置写入不可用时 `mutable_config` 为空，PATCH 返回 `404 capability_not_supported`。声明该组的源可以含 listener secret，写入前按[条目编辑的检查](#配置来源校验与操作)处理。PATCH 只改解析器定位到的源片段，其他原文字节、注释和 include 结构都保留。权限、完整离线校验、耐久替换和操作幂等复用配置源协调器。

这里的 `If-Match` 是已接受的组或配置修订，不是文件 SHA-256。写入前会校验修订，同时独立检查源字节 hash 和依赖拓扑；真正激活之前，还会在 reload lock 下再检查一次已接受修订。并发的 provider 发布可以让写入之后的激活被拒绝，这时返回 `written:true,committed:false`，磁盘不回滚。自动策略的 pin 和 clear 可用（`can_override: true`）。

### 原生事件

接口需要 Bearer 认证时，请用流式 fetch，带上 Bearer 和 `Accept: text/event-stream`。浏览器的 EventSource 不能设置 Authorization header。可选的 `kinds/flow_id` 会绑定到续传游标。

`kinds` 是逗号分隔的列表，取值来自 capability 里 `events.kinds` 列出的名称，不能重复；省略就选全部。不管过滤条件是什么，每条流都以 `stream.ready` 开始。`flow_id` 必须是 1–256 字节，且不含控制字符。过滤条件无效时返回 `400 invalid_request`。

恢复时，把最后收到的事件 `id` 作为 `Last-Event-ID` 发送：

```http
GET /api/v1/events?kinds=flow.updated,flow.gap&flow_id=flow-id HTTP/1.1
Authorization: Bearer <secret>
Accept: text/event-stream
Last-Event-ID: <previous-opaque-cursor>
```

最多保留 512 个事件、60 秒；同时支持 16 个客户端，每个客户端的实时队列最多 64 条。队列满时直接断开流，不会悄悄跳过事件。16 个名额用满后，新连接返回 `503 temporarily_unavailable`，带 `Retry-After`。

每 15 秒发一次 heartbeat。每个连接都先发 ready。有效续传的顺序是 ready、重放、实时：ready 保留请求里的游标，之后由重放推进，原子挂接，不留空档。

游标过期、未知、属于旧实例或对应不同过滤器时，在 HTTP 200 之前返回 `409 event_cursor_expired`。

每条事件或日志记录最多为它的第一个精确过滤绑定缓存一份完整帧，其他绑定仍然各自签名。既有 2 MiB 的留存 ring 预算会在发布前预留载荷、一份可能的缓存帧以及缓存 cell，所以接近单条上限的载荷可能在达到条数上限之前就过期。这个 ring 预算不是所有排队数据或 HTTP 持有引用的进程级内存上限。

新连接获得的 ready 游标是一个不透明检查点，不是保留下来的事件记录。旧历史已经过期时，新签发的检查点仍能立即续传；它不会恢复已淘汰的记录游标，也不能越过更新事件的丢失。时间、过滤器、instance 和记录重置的检查照旧有效。

这里的顺序指投递和重放的位置，不是游标字节的排序。

发布的事件有 `stream.ready`、`runtime.updated`、`flow.updated`、`flow.gap`、`generation.changed`、`operation.updated` 和 `x-honk.socket_error`。操作事件反映实际接纳的工作，不依赖可写的 `.dae` 来源。代次事件只在配置发布后产生，收到重载请求不会触发。

`x-honk.socket_error` 事件报告 `instance_id`、`observed_at`、`dialed_ip` 和 `os_error`，无需开启流或日志记录。每个引擎在任意 10 秒内最多发送 8 条，同一 IP 和错误的组合最多一条。普通事件订阅即可接收；没有订阅且事件记录关闭时不保证回放。地址分类和系统权限提示由客户端决定。

事件里只有有界的安全 ID 和状态，不含报文正文或原始配置。flow 和 event 记录只存在内存里，不是持久化日志。

每个事件的 JSON 数据都含 `instance_id` 和 UTC 的 `observed_at`：

| 事件 | 其他数据字段 |
| --- | --- |
| `runtime.updated` | `href` |
| `flow.updated` | `resource_id`、安全整数 `revision`、`href` |
| `flow.gap` | 可空的 `resource_id`、`reason`（`buffer_overflow`、`evicted` 或 `recording_changed`）、可空的十进制字符串 `dropped_records` |
| `operation.updated` | 操作的 `resource_id`、`status`（`queued`、`running`、`succeeded` 或 `failed`）和 `href`；订阅刷新另用 `target_id` 标识订阅 |
| `generation.changed` | `previous_generation_id`、`generation_id` |
| `x-honk.socket_error` | 发生首跳物理套接字错误时的 `dialed_ip` 和 `os_error` |

`flow.updated` 是一条失效通知：要用它的 `href` 去读最新的保留修订。每个客户端的实时队列只留同一流还没发出的最新通知，并按新事件的序号追加到队尾。修订号可以跳，但发送游标保持有序。

发布仍然是即时的，终态更新也一样，没有增加批量定时器。事件捕获开启时，重放环记录每一次发布，重放时不做合并。其他事件类型和日志不合并。

不同流的事件、以及其他不可替换的事件，仍然会在实时队列满时断流。流数据、修订和捕获到的追踪 steps 不变。

客户端连接着，或者已放行的记录器通过显式运行时设置持续开启时，事件捕获就是开启的。空闲的事件中心仍接受新流；停止捕获后，旧事件游标失效。事件捕获开启时，手动或自动切换记录状态会用 `flow.gap` 的 `reason=recording_changed` 表示记录连续性中断，它不表示丢包，也不表示没捕获到的流数量。

空闲的事件中心不会重放关闭期间的 gap；重新连接会建立新的记录边界。

### 出站、内存与历史

`runtime/outbounds` 复用逐出站的账本，不按 HTTP 客户端建计数器。`kind` 区分 `builtin`、`node`、`group`，名称可能相同，所以不能只按 name 合并。累计连接数、upload/download 字节和错误都用完整的 UInt64 十进制字符串表示。

`active_connections` 是 safe JSON number。计数和 `counter_since` 属于共用的 StatsManager 生命周期，reload 不会清零。

`GET /runtime/outbounds` 返回 `{observed_at,counter_since,outbounds}`。每行含 `name`、`kind`、数字 `active_connections`，以及十进制字符串 `total_connections`、`upload_bytes`、`download_bytes` 和 `errors`。

`GET /runtime/memory` 返回 `observed_at`、`process`（`rss_bytes`）、`cgroup` 和 `kernel`。`cgroup` 为 `null`，或含 `scope`（`service`、`shared` 或 `unknown`）、`current_bytes`、`limit_bytes` 与 `events`（`high`、`oom`、`oom_kill`）。`kernel` 为 `null`，或 `{ebpf_bytes, sampled_at}`。所有字节值和事件计数都是十进制字符串或 `null`。

两个历史接口都返回 `{observed_at,window_seconds,sampled_every_seconds,samples}`。流量样本含 `sampled_at`、`upload_bytes_per_second`、`download_bytes_per_second` 和可空的数字 `connections`。内存样本含 `sampled_at`、`rss_bytes`、`cgroup_current_bytes` 和 `kernel_ebpf_bytes`。其余样本值是十进制字符串或 `null`。

流量历史响应顶层另有 `peak_upload_bytes_per_second` 和 `peak_download_bytes_per_second`，分别取抽稀前整个窗口内该方向的最大非空速率，以 UInt64 十进制字符串返回。该方向没有有效速率时为 `null`。

`/runtime` 的 `process.cpu_percent` 用进程 CPU 时间（`CLOCK_PROCESS_CPUTIME_ID`）的增量，除以采样器实际经过的墙钟间隔，以单个 CPU 为 100% 计：一个核心满载是 100，多线程负载可以超过 100。名义采样周期为一秒。在获得两次可用样本之前，或者读数不可用、时间或计数倒退、墙钟间隔为零时，返回 null。

RSS 来自 `/proc/self/status`。cgroup v2 按实际的 membership 和 mountinfo 定位，读取 `memory.current`、`memory.max` 和 `memory.events`。无法读取或未知的值一律为 null，不伪造成零。

`memory.max=max` 时 `limit_bytes` 为 `null`。honk 是某个叶 cgroup 中唯一的进程，且该 cgroup 没有子 cgroup 时，`scope` 为 `service`；cgroup 中还有其他进程或子 cgroup 时为 `shared`；无法读取成员信息时为 `unknown`。进程与 cgroup 用量相互重叠，不能相加。

capability 里的 `runtime_memory.metrics` 列出已经读到的指标：初始是启动时可读的那些，之后的采样只会增加名称，不会删除。自己的 BPF 对象都没有可读的 fdinfo memlock 时，`kernel` 为 `null`；可以读出之后，`metrics` 会出现 `kernel.ebpf_bytes`，它对每个内核对象各计一次 memlock 再求和，不是进程或 cgroup 内存。

`record_traffic` 和 `record_memory` 默认开启。共用的一秒采样器跳过错过的采样，即使没有客户端也会记录。流量历史最多保留 3600 点、3600 秒，内存历史最多 600 点、600 秒。各自的默认查询窗口等于保留时长，两者的 `max_points` 默认 600。重启会清空历史环。

没有原生内存采样器的嵌入引擎按需读取当前内存，即使配置了 `record_memory: true` 也不提供内存历史。

设成 false 并重启后，对应的缓冲会释放，history 返回 `404 capability_not_supported`，即时的 runtime、outbounds、memory 仍可读。`max_points` 从最新点往前，按能满足上限的最小 stride 抽取，再按时间从旧到新返回。`sampled_every_seconds` 是这个名义 stride，不保证没有缺口。

原始时间戳、null 和采样缺口都保留，不做插值，也不补零。

### 配置来源、校验与操作

只有从真实 `.dae` 启动、加载时捕获到的源集合，才会启用配置管理。在程序里构造的 Config，或用 serde 格式加载的配置，都不是无损来源，它们的配置 capability 不可用。GET 返回最后已接受的快照，不会临时重新扫磁盘。

源 ID 不含路径。源的 `path` 和规则的 `file` 保留规范化后的、相对入口目录的名称，例如 `config.d/routing.dae`；源的 `absolute_path` 另外给出规范化绝对路径。原文 SHA-256、字节数、加载时间和每个源的 `writable` 分别提供。源集合和校验最多 32 个来源、8 MiB 原始字节；依赖每加载一次，也各计一份来源数量和字节预算。

`GET /config` 返回 `{generation_id,revision,sources,diagnostics,secrets_redacted,x-honk:{store}}`。每个来源含 `id`、`path`、`kind`（`main` 或 `include`）、`content_sha256`、`content`、`bytes`、`line_count`、`writable` 与 `loaded_at`。列表项的 `parent_source_id` 指向直接包含该源的来源，主文件为 `null`。只读来源另含 `read_only_reason`；文件模式另含 `absolute_path`。`GET /config/sources/{source_id}` 返回单个来源对象，不含 `parent_source_id`、`writable`、`read_only_reason` 与 `loaded_at`。

geodata 文件是引擎整体加载的运行时资产，只参与 hash 冲突检测，不计入前面说的来源预算。HTTP JSON 正文的上限独立生效，超限返回 413：`POST /config/validate` 为 1 MiB（`config_validate.x-honk.max_body_bytes`），其他请求为 64 KiB。所以 capabilities 里的 `config.max_bytes` 是 61440：从 65536 字节的正文上限里扣掉 4096 字节的创建信封，就是单次请求能携带的最大替换或新建内容。

`config_validate.max_bytes` 是 8 MiB 预算，因为完整校验还要算上从磁盘读到的依赖。`resources.config` 里没有 `content` 字段。替换或新建的正文超过 `config.max_bytes` 时，返回 `413 request_too_large`。

reload 会刷新之前捕获的依赖指纹；来源和指纹都没变时，保留原来的配置修订。

已放行的匿名 loopback 请求和 Bearer 认证请求读到同一份配置数据。已接受的正文里会有普通凭据、分享链接和路径。honk 只遮蔽声明的原生或 Clash listener secret 值，包括重复的声明、被覆盖的声明，以及这些值出现在源里其他位置的情况。

honk 用解析器给出的范围来识别凭据值，非凭据文本和行结构保持不变。声明或含有 listener secret 的源不能整源写入，hash 仍然对应原始字节。整源写入的内容里含有被遮蔽的值时，无论原文还是 JSON 转义写法，都返回 `403 permission_denied`。

这样的源可以做条目编辑，因为 honk 会读取原始字节，只改写这次编辑涉及的部分。条目编辑包括：创建、修改、改名或删除组；创建或删除节点；创建、修改或删除 provider；替换单个段。组改名还会改写引用该组的地方。写入前，honk 会拒绝以下编辑：改变 listener secret 声明或 listener 设置；让被编辑的源多出被遮蔽的值；其他声明 listener secret 的源已有变化。`writable` 与 `read_only_reason` 只描述整源写入。

`PUT /api/v1/x-honk/config/sources/{source_id}/sections/{section}` 只替换 `routing` 或 `dns` 段，其他段名返回 404。请求体是 `{"content":"routing { ... }"}`，内容必须恰好是一个完整的同名段，段外只能有空白，否则返回 `422 unsupported_value`。源中没有该段时，honk 把它追加到末尾；同一个源多次声明该段时，返回 `409 state_conflict`。原有段含有被遮蔽的值时返回 403，原因是 `listener_secret_in_content`。`If-Match`、`Idempotency-Key`、大小限制和操作响应与源 PUT 相同。`resources.config.x-honk.section_edit` 列出可替换的段，仅在配置可编辑时出现。

不足八字节的值既不遮蔽，也不拒绝写入，可以写进普通源，读出来是原样。`secrets_redacted` 是必有字段，布尔值，表示这次有没有遮蔽 listener secret 值。遮蔽之后的正文不能拿去编辑再回写。

启用 `config_write`、并配置了非空 secret 或 `password_auth` 时，已接受的、不含凭据的主文件和所有不含凭据的 include 都可以整源写入。只有已接受的源 ID 才能授权替换；新建只接受由 include 模式加载的新 `.dae` 路径，调用方给的路径不能用来授权写任意文件。generated 和 subscription 来源不可写。

普通 include 仍然沿用原来的语义：入口相对 glob、排序、无匹配以及重复或越界检查。API 不允许修改原生设置，也不允许改变或移动 API 凭据。要通过 API 整源替换含凭据的主文件，先在本地把凭据迁到专门的 include，然后重启；这个迁移没法通过 API 完成。条目编辑不需要迁移。

配置写入被拒绝时，`details.reason` 给出原因，并和 `stage` 等其他 details 字段合并。details 不是对象时，原值放在 `value` 里。`code`、`message` 和 HTTP 状态都不变。

每个响应只报告首个未通过的检查：

| 原因 | 首个未通过的检查 |
| --- | --- |
| `writes_disabled` | 未启用 `config_write`，或既未配置 secret 也未启用 `password_auth` |
| `configuration_unavailable` | 配置协调器未运行 |
| `listener_secret_source` | 该源声明了原生或 Clash listener secret，写入后会声明，或条目编辑会改变其声明 |
| `listener_secret_in_content` | 该源或写入内容含有 listener secret 值，或条目编辑提交、移动、复制、测试或增加了一处该值；数据库模式下也包括源路径含有该值 |
| `listener_settings_changed` | 候选配置相对当前运行配置修改了 `experimental.native_api`（geodata 下载 URL 和出口除外）、`clash_api.secret`，或在数据库模式下修改了 `global.data_dir` |
| `credential_sources_changed` | 本次写入，或上次 reload 后的磁盘编辑，改变了声明 listener secret 的源；reload honk 后重试 |
| `import_entry_changed` | `-c` 入口不是数据库当前修订的入口 |
| `unsafe_path` | 存储拒绝目标路径 |

这些原因会出现在这些响应里：源 PUT、新建、import 和修订激活返回的 `403 permission_denied`；写入禁用或不可用时，组 PATCH、组删除以及节点、provider 写入/删除返回的 `404 capability_not_supported`（`POST /groups` 在 `writes_disabled` 时返回 `403 permission_denied`）；条目写入或删除遇到不安全目标路径（`unsafe_path`）时返回的 `503 temporarily_unavailable`；条目编辑被安全检查拒绝时返回的 `403 permission_denied`；组改名触及受保护设置或在另一来源中增加 listener secret 出现次数时返回的 `422 unsupported_value`（原因为 `listener_settings_changed` 或 `listener_secret_in_content`）；存储拒绝新建源时返回的 `400 invalid_request`。数据库 import 如果在凭据字段之外还有 listener secret 值，返回 `422 unsupported_value`，原因是 `listener_secret_in_content`。源写入和管理写入都先检查 `writes_disabled`，再检查 `configuration_unavailable`。

候选配置按顺序检查：凭据声明、正文里的凭据值、凭据源变化、listener 设置变化。其他拒绝不带 `reason`。带原因的拒绝会以 INFO 级别写进请求日志行，附带 `reason`，不记录路径和内容。

原生 `/logs` 会显示这一行的 `reason` 和 `status`，其他请求行仍然不输出。

在 `GET /config` 里，`writable: false` 的源用 `read_only_reason` 报出第一个没通过的检查。可写的源省略这个字段。这两个字段只描述整源写入。这里的原因只反映已接受的快照：

| 原因 | 含义 |
| --- | --- |
| `writes_disabled` | 配置写入已禁用，含义同上。 |
| `store_blocked` | 数据库模式下记录失败，在重新激活当前 head 修订前拒绝写入。 |
| `listener_secret_source` | 源声明了 listener secret。 |
| `listener_secret_in_content` | 源包含 listener secret 值。 |

源里含 listener secret 值时不能整源写入，honk 照常运行。启动时以及每次 reload 被接受之后，honk 都会为每个这样的源记一条 WARN 日志，内容没变的 reload 也一样。声明凭据的源、以及禁用配置写入的情况，同样照此处理。

warning 里有源 ID 和按列表方式遮蔽的路径。换成任何源里都没有的凭据之后，这个源就恢复可写。

校验请求用 `Content-Type: application/json`，例如 `{"mode":"syntax","sources":[{"id":"candidate","content":"..."}]}`。`mode` 可以是 `syntax` 或 `full`，每个来源的 `id` 和 `path` 都可以省略。`syntax` 只解析提交的文档；路径只作来源标签，不授权文件访问，也不会去跟随磁盘上的 include。

当 `resources.config_validate.x-honk.diff` 为真时，发送 `"mode":"full","include_diff":true` 可比较语义变化。省略或关闭此选项时，响应不含 `diff`；在 `syntax` 模式下请求比较会返回 `422 unsupported_value`。候选配置无效或处于没有运行代次的恢复模式时，返回 `diff:null`。

`diff.base_generation_id` 和 `base_revision` 标识比较基线；没有已接受的源时，修订号为 `null`。`changed` 仅涵盖列出的部分。节点排除订阅拉取的节点，组比较配置选项（含 `tcp_udp_affinity`）与静态成员，订阅和生效的具名 DNS 上游只显示遮蔽后的名称。流量、DNS 请求和响应规则按出现次数与顺序比较，单独报告兜底变化，条目只含从 0 开始的位置。全局配置、数据路径、资源、`dns`（bind、hosts、client_subnet、扁平路由、strategy、cache、fixed_domain_ttl、resolver、node_host）和 `experimental` 只报告是否变化。各部分的计数不截断，最多列出 64 项，超出时 `truncated` 为真。名称最多 128 个 UTF-8 字节，不安全的名称不显示。比较不会应用候选配置。

`GET /api/v1/config` 和通过 `full` 验证的响应在 `x-honk.compatibility` 中报告已接受或候选源树的兼容情况。范围仅限守护进程或嵌入式裸 TUN 下已登记的配置键和已核实的场景，不检查任意键名。生效的显式声明可标为 `skipped` 或 `partially_applied`；省略的默认值和未引用的文件不计入。条目给出源 ID 和 UTF-8 字节范围，不返回原始值、路径或凭据。总数和 `by_source` 包含全部匹配，`items` 按源码顺序最多显示 128 项。`requires_restart_to_change` 表示修改有效设置是否需要重启；`null` 表示取决于具体改动。仅检查语法或验证失败时不返回报告。恢复模式没有活动代次或差异。两个资源都在能力声明中提供 `x-honk.compatibility` 和 `max_compatibility_items`。

`Selector` 组只在注册自动探测时跳过 `group.check_url`；显式发起的原生 HTTP 组探测仍会使用它。`tcp+udp://` 仅在 `dns.upstream` 中折叠为 UDP；在 `dns.bind` 中仍同时启用 TCP 和 UDP。

省略的 `sources[].id` 依次默认为 `source-1`、`source-2`，以此类推。ID 是 1–128 字节的 ASCII 字母、数字、`-`、`_` 或 `.`，在请求内唯一，用于标注诊断和兼容项。提供的路径必须非空且唯一。ID 或路径无效、`sources` 是空数组时返回 400；来源超过 32 个返回 413；`mode` 未知返回 422。

诊断对象是 `{level,source_id,line,column,span,code,message}`，静态配置字段路径可用时附加可选 `field`（整文件错误或含下标路径省略）。`level` 为 `error`、`warning` 或 `info`。解析器能定位源码范围时，`span` 为 `{start_line,start_column,end_line,end_column}`。行号和 UTF-8 字节列均从 1 开始，终点不包含在范围内。无法定位的位置为 `null`。

对于未提交的被引入文件，`full` 验证在已接受的 ID 未被占用时使用该 ID。否则使用 `included-N`。响应中如有兼容性报告，报告使用相同的 ID。

`full` 模式下，第一份文档对应入口主文件，额外的路径必须落在入口根目录之内。完整离线 admission 会用到 overlay、已放行的本地 include、只读订阅缓存，以及实际的本地 geodata/hosts/ECH 依赖。从未拉取过的订阅按 warning 级别 admission，不会产生缓存节点。

已经有相同拉取配置的活动节点仍然可以 rebase。其他缺失或无效的依赖都算错误。`full` 模式下，如果首份文档的 `path` 不是入口主文件、不是 `.dae`，或者跑到入口根目录之外，返回 `400 invalid_request`。

校验不联网，不创建目录，也不改权限，不启动 worker，不发布 generation。一次完成但无效的 dry-run 返回 `200` 和 `valid:false`。它代替不了之后真实 reload 时的运行时校验，也不保证 reload 一定成功。

`full` 校验先按 include 顺序合并，再判定有效配置的语义。没有进入实际 include 树的提交文档只做结构检查，包括 lexer 恢复之后保留的错误；它的设置和 warning 不影响有效候选。但它的字节和来源数量仍然和每次依赖加载共用同一份预算。

PUT 和校验的请求体里如果有未知字段，包括 `secrets_redacted`，返回 `400 invalid_request`。PUT 的 JSON 正文是 `{"content":"..."}`，`If-Match` 按 RFC 9110 求值。

源的强 ETag 是加了双引号的小写 SHA-256；把读到的 `content_sha256` 加上双引号就能用。它比较的是磁盘上当前的原始字节，不是配置修订，也不是运行时 generation。列表和多个 header 字段行按合并处理，只要有一个 strong 标签匹配，条件就算满足。

weak 标签语法合法，但永远不匹配；`*` 匹配已存在的资源。合法却不匹配的 opaque 标签，包括大小写不同的 hash，返回 412，而不是模式错误。源 GET 返回的仍是已接受快照，所以外部编辑之后可能需要本地处理或显式 reload，而不是拿旧快照去覆盖磁盘。

| 写入条件/结果 | HTTP 语义 |
| --- | --- |
| 缺少 `If-Match`（先于 `Content-Type` 与正文检查） | `428 precondition_required` |
| 畸形 `If-Match` 语法或非文本值 | `400 invalid_request`；列表、weak、`*` 与多个头部 field line 本身合法 |
| 条件不匹配；检测到目标/依赖变化后重新求值仍不匹配 | `412 stale_revision`，检测到的外部内容不覆盖 |
| 检测到目标/依赖变化，但条件仍成立（例如 `*` 或匹配列表） | `409 state_conflict`，不覆盖并发变化 |
| 候选配置或依赖校验失败 | `422 unsupported_value`，不写盘、不 reload |
| 修改当前运行配置中需重启的设置 | `422 unsupported_value`，不写盘、不 reload；每个设置一条 `error` 级 `restart-required` 诊断，消息写明设置名 |
| 未授权源、凭据或原生设置修改 | `403 permission_denied` |
| 操作容量或协调队列繁忙 | `503 temporarily_unavailable` 与 `Retry-After` |

reload 会拒绝那些修改了需重启设置的候选配置，但已经写入的文件不会回滚。于是磁盘上的 hash 和已接受的 hash 不再一致，后续写入都会返回 412。所以协调器在写入之前就拒绝这类修改。组 PATCH、节点与 provider 编辑、数据库模式的 import 和修订激活同样如此；`full` 校验会以 warning 报出这些诊断。需重启的设置请在配置文件里改，然后重启 honk。

完整准入也会在修改磁盘文件或数据库之前检查所选数据面配置。切换后端要求重启。XDP 下，`lan`、`wan`、`host` 接口列表、有效 `xsk` 模式、有效 `workers` 数量和有效 `dns_projection` 变化都要求重启；省略与显式 `zerocopy` 等价。`poll_mode` 和 `busy_poll` 仍可热重载。TUN 的任一项设置变化都要求重启。这里只校验配置策略，不验证物理设备能力。

协调器在产生副作用之前先预留操作，把 API 新写入和 SIGHUP 串行处理。SIGHUP 也要先入队，再去读盘。

单源覆盖通过完整校验后，写入使用目录文件描述符，依次执行：

1. 检查目标为非符号链接的普通文件。
2. 创建独占临时文件并保留文件权限。
3. 对文件执行 fsync。
4. 复查目标与完整依赖集。
5. 原子重命名。
6. 对目录执行 fsync。

外部编辑器不受协调器约束，最后一次检查和 rename 之间仍然有 race 窗口。UI 正在保存时，不要同时手工改同一个文件。rename 之后如果目录 fsync 失败，503 会明确带上 `written:true,durability_confirmed:false`，且不带 `Retry-After`：可见内容已经变了，这不表示没写成功，也不表示回滚了。

写入之后 reload 无法入队时，同样返回 `written:true`，不带 `Retry-After`。

`POST /api/v1/config/sources` 用来新建一个源文件。只有 `config.writable` 为 true 时，capability 里的 `config.create` 才为 true。配置不可用或不可写时，响应与 PUT 相同。

配置可写但 `config.create` 为 false 时返回 `404 capability_not_supported`。请求正文是 `{"path":"config.d/proxies.dae","content":"..."}`。`path` 相对入口目录，只含普通路径段，以 `.dae` 结尾，不超过 1024 字节，不含控制字符。

父目录必须位于入口根目录之内；通过符号链接指向根目录外同样会被拒绝。不满足时返回 `400 invalid_request`。路径已经在磁盘上存在，或属于已接受的源时，返回 `409 state_conflict`，不覆盖。

创建时，子路径已被占用的 `error.details.reason` 为 `already_exists`；候选内容并发变化而入口前置条件仍成立时为 `concurrent_change`。`If-Match` 失配仍返回 `412 stale_revision`。

候选配置要过和 PUT 一样的完整校验、凭据检查和需重启设置检查，而且新文件必须被某个 include 模式加载进来。否则返回 422，并带上 `source-not-included` 错误诊断：归属主文件，位置为 null。文件先写临时文件，再用不覆盖目标的 rename 写入，权限沿用入口文件的 mode。

数据库模式将新源记录为新修订。文件模式下，重载失败不会删除已创建的文件。写入前因前置条件或校验失败而拒绝的请求不含 `written` 或 `committed`。若操作已接纳而激活失败，请查看操作错误详情：`written` 表示是否已写入存储，`committed` 表示是否已激活（`true`、`false`，或无法确认时的 `null`）。

要让入口文件直接包含新源，请加上 `"include_in":{"source_id":"<入口源 ID>"}`，并发送一个 `If-Match` 请求头，值为带双引号的入口源 `content_sha256`，不是配置修订号。只有存储和入口源均可写时，`resources.config.x-honk.create_include_in` 才为 `true`。未知 ID 返回 404，非入口源返回 422，只读入口源返回 403 并说明原因。缺少请求头返回 428，格式错误或重复返回 400，只有弱标签或标签不匹配时返回 412。不用 `include_in` 却发送 `If-Match` 会返回 400。

路径必须是相对入口的 `.dae` 字面路径，不得含空白、通配符 `*?[]`、引号、`#`、花括号或反斜杠。文件模式下，路径中的目录不能是符号链接。入口已有模式匹配新源时，不改入口；否则追加一条带引号的 include。数据库模式将两个源记录在同一修订中。文件模式先同步两个临时文件，再以不覆盖方式写入子文件并同步其目录，最后替换入口并同步其目录。两个文件的更新不具备断电原子性。子文件可见后，双文件写入失败会返回 `503 temporarily_unavailable`，详情为 `stage:"partial_replace", written:true, committed:false`，不带 `Retry-After`。子文件不会自动删除，重试前请检查两个文件。

大小限制、`Idempotency-Key` 以及 413、415、429、503 响应都与 PUT 相同。

只有耐久写入完成并进入真实 reload 队列之后，PUT 才返回 `202`。显式 POST reload 进入协调队列后返回 `202`。响应含 `operation_id`、`href`、同样的 `Location` 和 `Retry-After: 1`，不表示配置已经生效。

admission 的结果是 `{operation_id,kind,status,href}`。轮询 `href` 返回：

```json
{"operation_id":"operation-id","kind":"reload","status":"queued","created_at":"2026-11-13T00:00:00Z","started_at":null,"finished_at":null,"result":null,"error":null}
```

`status` 为 `queued`、`running`、`succeeded` 或 `failed`；还没到终态时，响应带 `Retry-After: 1`。操作结束之前，`result` 和 `error` 都是 `null`。

| `kind` | 成功时的 `result` |
| --- | --- |
| `reload` | `{active_generation_id,datapath_generation_id}`，两个 ID 均可空 |
| `probe` | 有界探测一节中的探测结果 |
| `provider_refresh` | 下文的 provider 结构 |
| `group_update` | `{group_id,config_revision}` |
| `geodata_update` | 下文的 GeoData 结构 |

操作由守护进程持有。HTTP 断连不会取消操作，也不会中断监督器的状态协调。

可选的 `Idempotency-Key` 绑定主体、方法、路径、实例和原始正文。同一个 key、同样正文的并发请求或重试共用结果，不会重复写入或 reload。如果丢了第一个 202，还可以用原来的 If-Match 重试。正文不同则返回 `409 idempotency_conflict`。

`Idempotency-Key` 重复、为空或不是文本时返回 `400 invalid_request`。

预留和保留的操作合计最多 32 个，终态最多保留 300 秒。存储满时，新的 admission 先淘汰最早结束的终态操作，那个 ID 之后返回 404。操作结束后的 300 秒内，它的 `Idempotency-Key` 仍然重放原来的 `202`，正文不同仍然返回 `409`。

被淘汰的 key 最多保留 1024 个，上限由 `resources.operations.max_replay_keys` 给出；超出就丢掉最早的一个。只有当全部名额都落在准备中或执行中的操作上时，才返回 `503 temporarily_unavailable` 和 `Retry-After: 1`。重启后不保留。

真实结果要通过 GET 操作、`runtime.last_reload` 和 `operation.updated` 去读，不能把收到 202 当成 succeeded。reload 被拒绝时，旧的已接受快照和 generation 保留，但已经写入的字节不回滚。提交之后进入 degraded 时，保留新的快照和 generation，并报告 failed，而不是声称旧 generation 还在活动。

管理员应该根据磁盘内容和操作结果去修，然后再显式 reload。磁盘文件加载不了时，失败的操作和 `last_reload` 会返回 `unsupported_value` 错误、`details.diagnostics`（与写入同样内容时的响应相同）和 `committed:false`，并标明已接受的源 ID 与行号。如果全部诊断行超过操作错误 details 的 4 KiB 上限，只保留 error 级别的行。

每次失败的 reload、源写入，以及节点或 provider 写入，都会在 `error.details.committed` 里报告结果（`false`、`true` 或 `null`）。普通 reload 的 details 不带 `written`，只有写入类操作才带。SIGHUP 本身不会创建 API 操作。

只改注释也会更新来源 hash 和配置修订，但有效配置没变时不会新增运行时 generation。有效组成员变化会改变修订，健康测量变化不会。来源 hash、配置修订和运行时 generation 是三种不同的并发 token，不能互相替代。

配置 `secret` 或密码登录保护 listener 时，所有 session 共用一个管理员操作 principal，注销不会删除保留的操作。操作也用于探测、订阅刷新和组更新。探测和订阅刷新不要求源管理 capability。

原生暂停和恢复仍不可用，返回 `404 capability_not_supported`。

### 配置数据库（`--store db`）

`honk-core --store db` 把受管理的 `.dae` 源以修订形式存进状态数据库 `<data_dir>/state/honk.db`。`data_dir` 取自 `--data-dir`（默认 `/var/lib/honk`），必须与 `global.data_dir` 一致，不会退回工作目录。`state` 目录权限 0700，文件 0600；两者都属于守护进程用户，且不能是符号链接。

启动时，或执行 `honk-core admin reset` 时，如果这两者属于守护进程用户、只是多了组或其他用户的读和执行权限，honk 会去掉这些权限并记一条 warning。其他情况一律拒绝，组或其他用户可以写时也一样。`config export` 和其他离线读取遇到 0700 与 0600 以外的权限时一律拒绝，也不改权限。

数据库使用 WAL 模式，同目录下的 `honk.db-wal` 和 `honk.db-shm` 权限与主文件相同。文件系统不支持 WAL 时，例如不支持共享内存，honk 退回回滚日志 `honk.db-journal` 并记一条 warning。配置里只有 `.dae` 源会进数据库。

订阅正文在两种模式下都保存在数据库里。hosts、ECH 和 geodata 仍然在磁盘上，按 `data_dir` 解析。导入源树所在的目录不授权任何依赖。

数据库为空时，启动过程会导入 `-c`。这要求启用 `native_api.enabled` 和 `config_write`，并配置凭据。导入会删掉 `native_api` 和 `clash_api` 里所有的 `secret:`，确认去掉凭据的源树在重新套上凭据后解析出同样的配置，然后以 principal `startup` 记录修订 1。如果凭据值删掉后还有残留，例如留在注释或文件名里，导入就被拒绝。

已经有修订时，启动过程加载当前修订，不读 `-c`。如果启动期间另一个实例移动了 `head`，启动会终止。只有不持实例锁的 mock 模式实例会造成这种情况。

数据库模式不提供 Clash API：不管是导入的源树还是当前修订，只要
`experimental.clash_api.external_controller` 非空，启动就会被拒绝。数据库损坏、
`application_id` 不符，或 schema 版本更高时，也拒绝启动，honk 不会给数据库改名或
重建。启动和 API 重新导入都会恢复剥离掉的凭据，对齐解析器临时生成的组和订阅 ID
以及解析时间戳，再严格比较配置值。节点派生身份、endpoint、组定义和订阅抓取设置仍
然必须一致。

监听密钥与修订分开保存，经认证的 HTTP 归档导出可恢复密钥。写入不能改 listener secret、`native_api` 设置（geodata 下载 URL 和出口除外）或 `global.data_dir`，否则返回 403。写入后源里会含有已保存的凭据值时，也会被拒绝。

普通源读取和 CLI 的 `--without-secrets` 导出都会遮蔽这两个已保存的值。数据库模式下源省略 `absolute_path` 字段，源路径只是标签，不对应任何文件。`If-Match` 比较的是数据库里保存的源字节。

写入先激活，再记录。只有激活提交之后，包括 degraded 和 reconciliation 失败的提交，才写入修订行并移动 `head`。激活被拒绝时不增加记录，并报告 `written:false`。

记录失败时，操作以错误码 `store_unavailable` 失败，`details` 为 `{committed:true,written:false,active_generation_id}`。引擎在确认激活之前就停了，操作错误码是 `activation_unconfirmed`，`details` 为 `{committed:null}`。这两种情况下，`store.recorded` 都会变成 false，capabilities 报告配置不可写，导出文件名不带修订，写入返回 `503 temporarily_unavailable` 和 `details.stage:"store"`。

激活 `head` 所在的修订会重新激活它，不新增记录，并解除这个状态。重启也会解除；重启后加载 `head`。最多保留 50 个修订，按存储的 JSON 算共 16 MiB，从最旧的开始清理，当前修订不删。

JSON 转义会让修订比源文件本身更大。单个修订的 JSON 超过 16 MiB 时拒绝写入。

新的已接受源已经发布、但耐久记录还没完成时，`store.recorded` 为 false，导出文件名是 `honk.dae`；`revision` 和 `parent` 仍然描述耐久的 head。如果读到的旧已接受源本身没变，仍可报告为已记录。协调器要等阻塞的 SQLite promotion 结束，才完成操作、处理下一项修改或确认关闭。

`GET /config` 返回 `x-honk.store {kind,revision,parent,recorded}`，其中 `kind` 为 `file` 或 `db`。能力响应提供 `config.x-honk.store`，并在 `resources.x-honk` 下列出以下字段。

| 资源 | 字段 |
| --- | --- |
| `config_export` | `available` |
| `config_import` | `available, replace_required` |
| `config_revisions` | `available, can_activate, max_revisions` |
| `config_revision` | `available, can_rename` |
| `config_section_edit` | `available` |
| `node_share_link` | `available` |
| `node_link_preview` | `available`, `max_bytes`, `max_lines` |
| `dns_upstreams` | `available` |
| `provider_edit` | `available` |
| `runtime_usage` | `available, retention_days` |
| `runtime_mode` | `available, writable` |
| `dns_stats` | `available` |

已放行的发现响应在 `links.x-honk` 列出这些链接。以下路径均相对于 `/api/v1/x-honk`。

- `GET /config/export?kind=portable`（默认）内联合并已接受的源，移除监听密钥声明并遮蔽受保护的副本。省略密钥声明时，文件以 `# listener secrets omitted` 开头。`kind=archive` 在文件模式保留源声明，在 DB 模式恢复生效的已存监听密钥。归档含生效或曾被覆盖的监听密钥时，需要有效的 Bearer 凭据或密码会话，匿名 loopback 返回 `403 permission_denied`。两种格式均返回 `text/plain; charset=utf-8`、按实际响应字节计算的强 ETag 和 `Cache-Control: no-store`。`Content-Disposition` 附件名在 DB 修订已记录时是 `honk-r<n>.dae`，其他情况是 `honk.dae`。
- `POST /config/import` 用于数据库模式，要求可写。它接受严格 JSON `{"replace":bool}`，必须带 `Idempotency-Key`。它会重新读取 `-c` 源树，通过 reload 操作记录成 origin 为 `import` 的新修订。因为启动过程总会记录修订 1，这里必须提交 `replace:true`，其他请求返回 `409 state_conflict`。凭据副本在删除后还有残留时返回 `422 unsupported_value`。源树必须保持入口路径、listener secret、`native_api` 设置（geodata 下载 URL 和出口除外）和 `data_dir` 不变，否则返回 403。
- `GET /config/revisions` 用于数据库模式，返回 `{active, max_revisions, revisions:[{revision, parent, restored_from, name, created_at, principal, origin, content_sha256, bytes, sources:[{path, sha256}]}]}`，从新到旧排列，不含正文。`active` 和各行来自同一个数据库快照。`parent` 是上一个生效修订，`restored_from` 是恢复时选中的历史修订。清理时先预扣 `active`，再在每档 `max_revisions` 与 16 MiB 存储 JSON 预算内优先保留已命名修订，最后保留未命名修订。各自的目标被清理后，相应字段变为 `null`；旧记录与普通写入没有恢复来源。
- `GET /config/revisions/{number}` 在该修订的元数据上增加 `files:[{path,parent,sha256,content}]`。文件的 `parent` 是父文件从 0 开始的索引，主文件为 `null`。响应遮蔽监听密钥。`PATCH` 接受 `{"name":"备份"}` 或 `{"name":null}`。名称长 1–128 个字符，不含控制字符。成功返回更新后的元数据，修订号与 head 保持不变。
- `POST /config/revisions/{n}/activate` 仅在数据库模式且可写时可用。它接受空正文或 `{}`，`Idempotency-Key` 可选。它会校验并激活修订 `n`，再记录成 origin 为 `activate` 的新修订。在嵌入式 recovery 中，激活只会把 `head` 指向修订 `n`，不会记录新修订。`store.recorded` 为 true 时，激活当前修订不会产生变更。未知的 `n` 返回 `404 resource_not_found`。
  嵌入式 Recovery 会拒绝空值、重复或非文本的 `Idempotency-Key`（400）。配置准入失败返回 `422 unsupported_value`；`error.details.diagnostics[].code` 可为 `unsupported-embedded-tun-setting`，写入配置源时也可能遇到。存储或运行期故障返回 503，仍处于 Recovery，活动修订不变。
  可选的 `If-Match` 使用加双引号的活动数据库修订号（如 `"12"`），不是配置 UUID 或源哈希。列表和多个字段行合并求值，弱标签不匹配；`*` 仅匹配已存在的活动修订。格式错误返回 400，条件不满足返回 `412 stale_revision`。已接纳的请求用相同 key 和正文重试时，即使活动修订改变，也重放原 202。
- `PATCH /providers/{provider_id}` 编辑主源 HTTP(S) 订阅，至少提交 `name`、`user_agent`、`route`、`update_interval`（秒）或 `cache` 中的一项。`user_agent:null` 恢复配置的默认值；`route:null` 移除下载路由覆盖，恢复继承 `assets.route`。拉取身份改变可能更换 provider ID，并清空节点或从缓存恢复。以 `200 {provider,nodes_cleared}` 响应中的 `provider.id` 和 `nodes_cleared` 为准。改名保留其他源中的 `subtag(...)` 引用原文。
- `GET /dns/stats` 返回 `{counter_since,observed_at,counters}`。这 27 个十进制字符串统计当前原生 API 实例创建以来整个进程的 DNS 事件，不依赖 DNS 日志，配置重载不清零。
- `GET /runtime/usage` 读取状态数据库保留 90 天的 UTC 小时流量桶。`granularity` 为 `hour` 或 `day`（默认）。可选 `days`（`1`–`90`，仅接受纯 ASCII 数字，非法或越界返回 `400 invalid_request`）限定查询窗口，响应中的 `retention_days` 仍为 `90`。按日查询时，按小时桶起点在 `tz_offset_minutes`（−840 至 840，默认 0）下的日期归并整桶。每项含 `bucket_start`、`date`（按小时时为 `null`），以及十进制字符串 `upload_bytes`、`download_bytes`。响应含 `observed_at`、`granularity`、`tz_offset_minutes`、`retention_days` 和 `buckets`；桶按时间升序排列，并包含待写入的样本；没有已存储或待写入的用量时，`buckets` 为 `[]`。无可用存储时返回 `404 capability_not_supported`。未启动 `NativeServer` 的嵌入端需定时调用 `sample_usage_now()`，关闭时等待 `flush_usage()` 完成。
  `connections` 以十进制字符串表示用户态出站连接的登记次数，包括零字节连接，按采样时刻归入 UTC 小时桶，并非连接的精确开始时间。升级到 v5 前的旧桶以 `0` 兼容，不表示当时确实没有连接。
- `GET /nodes/{node_id}/share-link` 为可无损表示的单跳代理节点返回 `{link}`。内置节点、链式节点或明文 Trojan 等无法无损往返的配置返回 `422 unsupported_value`。显示名会遮蔽监听密钥。若链接仍包含受保护的监听密钥，返回 `403 permission_denied`。
- `POST /api/v1/x-honk/nodes/preview` 接受 `{text}`（整个 JSON 最多 64 KiB，最多 1,024 个物理行）。空行不产生结果。`importable` 含原行号、安全名称、协议和警告代码；`skipped` 包含行号、错误代码和可选的 `field`。兼容性警告仍计入可导入行数。每行最多保留 8 个警告，每次最多 128 个；有省略时 `warnings_truncated` 为真。不安全的名称替换为“协议-行号”。预览不联网、不写配置，只读、Standby 和 Recovery 模式也可使用。
  `skipped[].code` 的终态码为 `config-parse`、`unknown-protocol`、`invalid-config-value`、`removed-vless-mode`、`unsupported-vless-parameter`、`duplicate-vless-parameter`、`unsupported-wireguard-peers`。`legacy-*` 警告属于可导入的行。
  `skipped[].field` 仅返回静态配置字段路径，例如 `nodes.tls`、`nodes.multiplex.padding` 或 `config.protocol`，不回显提交的键名或值。链接显式写端口 `0` 时返回 `nodes.port`。整条链接的语法错误和含下标的路径均省略此字段。
- `GET` 和 `PUT /runtime/mode` 读写当前模式及目标。[模式与数据面生命周期](#连接关闭模式与数据面生命周期)

文件模式下，import 和修订路由返回 `404 capability_not_supported`。

要恢复文件模式：

1. 执行 `honk-core config export --out /etc/honk/config.dae`。
2. 去掉 `--store db` 后重启。

之后再用数据库模式启动时，从 `head` 继续。对文件的改动只能通过 `replace:true` 的导入进数据库。

恢复损坏的数据库：

1. 执行 `honk-core config export --out exported.dae`。导出只检查应用 ID 与模式版本，因此仍可能读取损坏的文件。
2. 停止 honk。
3. 执行 `mv <data_dir>/state <data_dir>/state.bad`，移走整个目录，确保 `honk.db-wal` 与主文件一起移动。
4. 以 `--store db -c exported.dae` 启动。

### 出口 IP

`POST /api/v1/x-honk/exit-ip` 只接受 JSON，不接受查询参数：`{"target":{"type":"node","node_id":"…"},"ip_version":"auto"}`。查询组时改用 `{"type":"group","group_id":"…"}`。内外层均拒绝未知字段。已获准的 Live 发现响应和 `capabilities.resources["x-honk"].exit_ip` 公布此端点，Recovery 不提供。

`ipv4`、`ipv6` 只查指定地址族。默认 `auto` 先查 IPv4；仅当 IPv4 因 `timeout` 和 `cancelled` 以外的原因失败，且共享的 8 秒期限仍有余量时，才尝试 IPv6。`both` 在同一期限内查询两族。HTTP 200 返回 `observed_at`、`target`、`ip_version`、`ipv4` 和 `ipv6`。未查询的地址族为 null；每个已查询行含 `ip`、本族实际末跳 `resolved_node_id`、固定 `target` URL、可空的静态 `error` 和真实首跳 `socket_error`。允许部分成功；冷启动时有歧义或负载均衡未固定时不猜出口。响应不含原始正文或错误文本。

此显式请求会向 Cloudflare 的 `https://1.1.1.1/cdn-cgi/trace` 或 `https://[2606:4700:4700::1111]/cdn-cgi/trace` 披露出口 IP。客户端验证证书的 IP SAN，不跟随重定向，响应正文上限为 4096 字节。查询不推进选择或写入健康数据；各跳使用临时会话，WireGuard 共享控制平面的隧道注册表，查询不会关闭生产隧道。Standby 不自动查询。未知 ID 返回 404；4 个名额已满、正在排空或引擎不可用时返回 503。限速为每分钟 30 次，超限返回 429 及 `Retry-After`。

### 有界探测

`POST /probes` 要求 JSON，例如 `{"target":{"type":"node","node_id":"<id>"},"kind":"http","transport":["tcp"],"ip_version":"ipv4","warmth":"cold"}`。

`target`、`kind`、`transport`、`ip_version` 和 `warmth` 都必填。`members` 可以省略，但不能为 `null`；成员 ID 列表不能含空 ID 或重复 ID，节点目标不能带 `members`。下面是同时用两种传输的 DNS 探测：

```json
{"target":{"type":"group","group_id":"<id>"},"kind":"dns","transport":["tcp","udp"],"ip_version":"ipv4","warmth":"cold","members":"direct"}
```

| 字段 | 取值 |
| --- | --- |
| 节点目标 | `{"type":"node","node_id":"<id>"}`；不接受 `members` |
| 批量节点 | `{"type":"nodes","node_ids":["<uuid>","<uuid>"]}`；至少一个已配置的节点 ID，不得重复或带 `members` |
| `attempt_timeout_ms` | 可选整数，范围 500–15000，默认 5000。越界返回 `422 unsupported_value`。 |
| 组目标 | `{"type":"group","group_id":"<id>"}` |
| 组 `members` | `"direct"`（默认）、`"leaves"` 或非空直接成员 ID 列表 |
| `kind` | `tcp_connect`、`http` 为数据探测，仅用 TCP；`dns` 为 DNS 探测，可用 TCP、UDP 或两者。 |
| `transport` | `["tcp"]`、`["udp"]` 或 `["tcp","udp"]`；只有 `dns` 接受 UDP |
| `ip_version` | `ipv4`、`ipv6`、`any` |
| `warmth` | `cold`、`warm` |

honk 不接受调用方指定的 URL。探测用途由 `kind` 决定，不用在请求里提交：`tcp_connect` 和 `http` 是数据探测，只用 TCP；`dns` 是 DNS 探测，可以用 TCP、UDP 或两者。

组可以用直接成员、叶节点或显式成员 ID。honk 先固定当前配置、成员和注册的 generation，再去重执行测量，并保留成员到叶节点的 association。TCP 连接探测测的是节点实际配置的端口，不接受调用方指定任意端口。

HTTP 用配置里的检查 URL，不跟随重定向。DNS 执行真实的 UDP 交换或带长度帧的 TCP 交换。探测目标只来自已接受的配置；honk 不对目标或节点服务器施加地址、端口策略。

探测目标和节点服务器名使用接纳探测时的 DNS 配置。若这份配置无法回答（例如使用 `asis` 路由），探测使用同一份配置的 bootstrap DNS，不会改用重载后的解析器。IPv4-mapped IPv6 会规范化成 IPv4；选中的 IP 保持固定，HTTP Host 和 TLS SNI 保留配置里的名称。探测、geodata 和共享下载都使用配置里的目标，不设地址或端口白名单，私网、loopback 地址和非默认端口也无需额外放行。

代理入口指定了 ECH 查询名，但接纳时的 DNS 配置缺少 `ech_upstream` 时，HTTP、DNS 探测和出口 IP 检测返回 `local_refusal`，不解析物理入口或分离下载端，也不写入健康样本。同批其他候选和裸 `tcp_connect` 探测不受影响。

能够写入配置或控制订阅内容的人，决定这些目标是什么。provider 内容属于可信的配置。

对 `direct`、`block` 节点做 `tcp_connect`、以[链式节点](./nodes.md#链式节点)为目标做 `tcp_connect`，或对不支持 UDP 的节点做 UDP 探测，会在这项测量开始之前返回 `422 unsupported_value`。对组做 `tcp_connect` 探测时，其他成员照常测量；链式节点成员结果行的 `state` 为 `unavailable`，`error` 为 `no_node_address`，因为链式节点没有自己的服务端地址。

探测结果行包含 `socket_error`，通常为 `null`。若错误为 `probe_failed`、`timeout` 或 `connection_refused`，该字段可能包含 `dialed_ip`（实际首跳的规范 IP 地址）和 `os_error`（`permission_denied`、`network_unreachable` 或 `host_unreachable`）。订阅和地理数据下载失败时，错误详情也可包含同一对象。使用环境代理时记录的是代理 IP；该诊断不含 URL 主机名、端口或原始系统错误文本。

原生接口的链式 HTTP 探测（`cold` 和 `warm`）及带长度帧的 TCP DNS 探测，每次测量都新建受清理守卫管理的私有链运行时和各实体跳的私有运行时。它们共用该代和进程的拨号额度，以及 VLESS 载体额度。探测不借用业务会话，也不会向业务池写入会话。准备时用任务捕获的 DNS 代分别固定探测目标 IP 和实体入口服务器 IP。后续跳的服务器域名仍交给前一跳解析。

上传或分离下载服务器的 hosts 别名按[别名目标的节点域名规则](./dns.md#节点服务器域名)解析。即使检查 URL 使用相同域名，也仍按探测目的地的 DNS 策略解析，两者不共用别名结果。如果目的地没有所请求 IP 地址族的地址，探测不会查询上传或下载服务器的域名。

HTTP `cold` 从拨号开始计时，包含适用的目标 TLS 握手，以及一次配置指定的 HTTP 请求和响应验证。`warm` 在同一条连接上先发出并验证 HEAD，再对随后按配置发出的请求计时。符合回退条件的传输失败可以报告已验证的 HEAD 样本。无效响应或收到不完整的 HTTP/1 响应头时，测量失败。探测完成、取消或超期后，操作均等待私有运行时清理结束。

| 探测预算 | 上限 |
| --- | --- |
| 每项组探测任务的成员关联数 | 64 |
| 每项任务的结果行 | 256 |
| 每项任务的并发测量 | 最多 32，受当前代拨号上限和文件描述符预算约束 |
| 活动任务 | 4 |
| 排队任务 | 16 |
| 每个目标的任务 | 1 |
| 准备、排队与测量 | 按波次缩放的 30–90 秒任务期限（`clamp(ceil(attempts / 32) × attempt_timeout_ms, 30s, 90s)`，`job_timeout_ms: 90000` 上限） |
| 每个认证主体和全局的每分钟探测请求数 | 守护进程 30 次，进程内嵌入宿主 180 次 |

批量探测按请求顺序返回结果，任务结束前会占用每个节点的探测名额。其他批次或单节点任务只要有重叠就返回 429。结果上限为 256 行，按节点数 × 传输种类数 × 地址族数计算（`any` 算两种）。例如同时使用两种传输和两个地址族的 DNS 探测最多接受 64 个节点。空列表、重复或格式错误的 ID 返回 400，未知 ID 返回 404。直接展开超限返回 413 并附带 `error.details: {"max_members": 64, "max_results": 256}`；若是子组展开超限，`error.details` 给出 `group_id`、脱敏后的 `group_name` 和 `max_results`（256）。

每个叶子节点、传输和地址族的组合从开始尝试时单独计算 `attempt_timeout_ms`，包括等待拨号许可和 HTTP 或 DNS 往返。所有尝试共用该任务的按波次缩放期限（30–90 秒，按 `ceil(attempts / 32) × attempt_timeout_ms` 缩放，上限为 `job_timeout_ms: 90000`）。因 `attempt_timeout_ms` 或任务期限而中断的行，`state` 为 `unknown`，`error` 为 `deadline`，不降低节点健康度。大批量任务可能在所有行开始前就到期；这些行保留 `error: "not_started"`。在尝试的截止时间之前报告的超时返回 `timeout`。套接字连接被拒绝时报告 `connection_refused`。两者与 `probe_failed` 一样属于已完成的失败。代理回复的拒绝仍报告 `probe_failed`。

已完成的测量更新各节点的健康和稳定度。组探测保留各成员的组级观测；使用全局目标时，另为实际测量的叶子节点记录一次。组显式指定 `check_url` 时，即使与全局 URL 相同，HTTP 样本也只用于该组。过期票据不能写回样本。

最终传输 owner 的清理即使超期，也要等到结束，所以一个操作的总耗时可能超过任务期限（最长 90 秒）。限流返回 `429 rate_limited`；容量不足或 owner 不可用返回 503，两者都带正数的 `Retry-After`。

即使已经有四个活动任务，也会立刻返回 202 和一个 `queued` 操作。

202 只表示守护进程接手了任务。在测量开始前就结束的任务，会以 `probe_cancelled`、`probe_deadline`、`unsupported_value` 或 `engine_unavailable` 失败。`unsupported_value` 表示本地解析被拒绝，或者节点没法把 UDP 转发到探测端口。断开 HTTP 连接不会取消任务。

重复使用可选的 `Idempotency-Key` 时，会重放仍然保留的探测 admission 结果。

结果会保留真实的 measurement、地址族、warmth 和时间，以及健康状态更新有没有被当前时期接受。过时的 generation、取消或超期不会伪造成 unhealthy，TCP-connect 也不会冒充 HTTP 排名样本。最终清理失败时，操作以 `probe_cleanup_failed` 失败，`result` 保持 null，已完成的测量放在 `error.details` 里。

探测操作成功时的 `result`：

```json
{"target":{"type":"group","group_id":"group-id"},"selection_changed":{"tcp":false,"udp":false},"selection_before":{"tcp":"member-id","udp":null},"selection_after":{"tcp":"member-id","udp":null},"results":[{"member_id":"member-id","resolved_leaf_node_id":"node-id","kind":"dns","purpose":"dns","transport":"udp","ip_version":"ipv4","warmth":"cold","state":"healthy","latency_ms":12.5,"health_updated":true,"error":null,"observed_at":"2026-11-13T00:00:00Z"}]}
```

`latency_ms`、`resolved_leaf_node_id` 与 `error` 可为 `null`。`health_updated` 表示该样本是否计入健康状态。

直接成员里的子组，会通过它选中的一个叶节点来探测。选这个叶节点可能展开后代；除了没有子组、也没设置 `final` 的 Selector，规划图超过 256 项就拒绝。目标组仍然受 64 个成员和 256 行结果限制，更大的组可以用 `members` 列表分批，每批最多 64 个 ID。`members: "leaves"` 在整组图超过 256 项时也会被拒绝。

### DNS 查询、缓存与结果历史

`POST /dns/query` 要求严格的 JSON 请求体，`Content-Type` 必须是 `application/json`；其他媒体类型返回 415。

嵌入式 `TunnelConfig.disable_ipv6` 仅影响隧道客户端，不影响这个诊断接口。因此，此处的 AAAA 应答可以与隧道中的应答不同。

请求体上限 4096 字节，超出返回 `413 request_too_large`。

| 字段 | 位置 | 要求或默认值 |
| --- | --- | --- |
| `domain` | 请求体 | 必填 |
| `type` | 请求体 | 可选非空数组，最多八个不同记录类型；默认 `["A"]`。超过上限返回 `413 request_too_large`。 |
| `cache_mode` | 请求体 | `normal` 为默认值，或 `bypass` |
| `upstream` | 请求体 | 已配置的上游名称，包括未被规则引用的上游 |
| `resolver` | 请求体 | 配置中的命名解析器，不区分 ASCII 大小写。与 `upstream` 同时提供返回 400；未知目标返回 422，暂停返回 503。 |
| `detail` | 查询字符串 | `summary` 为默认值，或 `full` |

支持 A、AAAA、NS、CNAME、SOA、PTR、MX、TXT、SRV、SVCB、HTTPS 和 CAA。

类型可以写成大写名称、十进制数字，或 `TYPE` 加数字，所以 `"A"`、`"1"` 和 `"TYPE1"` 等价。类型名称区分大小写。类型无效或重复时返回 400；合法但不在上面十二种之内的类型返回 422。缓存和日志的 `type` 过滤接受任意合法类型。

所有类型固定同一个 DNS generation，共享十秒 deadline。唯一认证主体和全局各限每分钟 30 次。

指定 upstream 会替换请求阶段的路由选择，但不改变 hosts 和 strategy 的优先级，也不改变响应侧策略，包括重新查询。命中本地 hosts 记录时，仍然报告默认路由，而且没有 upstream。

`bypass` 不执行以下操作：

- 读取或写入正缓存、负缓存及过期缓存。
- 加入会写入缓存的 singleflight。
- 替换缓存条目或启动刷新。

没有提供 `cache_mode` 时，保留正常的生产语义。完整详情会展示经过校验的答案记录；各类型的超时、拒绝或错误仍按实际结果报告。

`detail=full` 响应如下；摘要省略 `answers`：

```json
{"domain":"example.com.","cache_mode":"normal","query_time":"2026-11-13T00:00:00Z","results":[{"type":"A","question":{"name":"example.com.","type":"A","class":"IN"},"elapsed_ms":12,"cached":false,"cache_entry_id":null,"resolver":"dns1","upstream":"dns1","route":{"source":"default","rule":null},"status":"NOERROR","answers":[{"name":"example.com.","type":"A","class":"IN","ttl":60,"data":"192.0.2.1"}]}]}
```

`route.source` 为 `default`、`dns.routing` 或 `forced`，`route.rule` 可空。缓存结果的 `upstream` 为 `null`。`status` 为响应码；某个类型失败时为 `TIMEOUT`、`REFUSED` 或 `ERROR`。

DNS 查询、缓存响应和 DNS 日志分页都会遮蔽用于显示的 listener secret 值，但不改变不透明 ID 或游标绑定。

字面值 `.` 表示 DNS 根，可以用在实际查询、精确缓存列表和按名称删除里。普通输入名称不区分大小写，末尾的点可以省略；展示名称会保留规范化后的末尾点。合法的根域 wire 问题也走普通严格 DNS 路径；非 UTF-8 标签仍不在这份消费者契约范围内。

名称去掉可选的末尾点之后是 1–253 字节，由 1–63 字节的标签组成，标签只含 ASCII 字母、数字、`-` 或 `_`。实时查询、缓存的 `name` 和路由追踪的 `domain` 都用这条规则。

缓存 GET 只观察运行时精确 key 上的正、负记录（`persistent:false`），不会提升 LRU 优先级，也不计入命中统计。它支持 `name` 精确名称、`domain` 子串、可重复的 `type`、`include_expired=false|true`、`detail`、`limit`（1–1000，默认 100）和 `cursor`。最多保留 8 份绑定过滤器和实例的不可变快照，30 秒，合计 8 MiB；底层记录被淘汰之后，快照占用的空间仍计入预算。

`name` 匹配一个精确名称；`domain` 匹配大小写不敏感的子串。分页结果是 `{observed_at,coverage,entries,total,next_cursor,usage}`，`total` 是匹配的条目数。条目为 `{entry_id,domain,type,class,status,resolver,winning_view,expires_at,stale_until}`，`stale_until` 可空；`detail=full` 时另含 `answers`。 条目保存规范解析器名。`winning_view` 是胜出分支的 `prefer` 与 `project`，不含请求方的覆盖；重载后读取同一快照的下一页也不重算。

超出这份预算时返回 `503 snapshot_unavailable`。游标无法识别时返回 `410 snapshot_expired`；可识别但过滤器或 `limit` 不同的游标返回 `400 invalid_request`。`entry_id` 标识精确的 incarnation，用旧 ID 删不掉替代它的记录。

按 name 删除可以跨精确 key 的各种变体，并用 type 限定范围。删除和 flush 与入库发布串行化，会等已启用的持久化确认失效；确认之后，旧的 foreground 或 refresh 不能把已删的缓存复活。flush 不清空 DNS 路由投影。

DNS 查询、缓存和日志的完整 JSON 响应上限都是 262144 字节。缓存和日志分页如果下一条会超出上限，就提前结束并返回 `next_cursor`，所以 `limit` 只是上限，不保证条数。单条记录本身就超限时，会独占一页完整返回，不受这个上限约束。

原始报文最长 65535 字节，展开后大小有界；拒绝它会让其后的记录都读不出来。查询响应超限或无法保留快照时返回 503 和 `Retry-After`，不会裁剪 RRset 去冒充完整答案。

`DELETE /dns/cache/{entry_id}` 不接受请求体或查询参数，返回 `{deleted}`。`DELETE /dns/cache?name=...&type=A` 不接受请求体，返回 `{matched,deleted}`，省略 `type` 时选择该名称的全部类型。`POST /dns/cache/flush` 接受空请求体或 JSON `{}`，返回 `{matched,deleted}`。

全量清空（`All`）还会在 O(1) 时间内使现役上游池的 bootstrap 地址与在途解析失效，即使答案表为空也生效。这些地址不计入删除条数。按名称或条目 ID 删除不会清除它们。

名称、类型和过期筛选在快照的字节 admission 与复制之前就完成；没选中的缓存记录不占本次快照预算。负应答优先级和过期筛选使用同一个观测时刻。

每页还带 `usage {entries, entry_capacity}`，描述快照那一刻的整个运行时缓存，不受过滤器影响。`entry_capacity` 是配置的缓存容量（`dns.cache.size`，或旧版 `dns.max_cache_size`）钳制到 1–100,000 之后的值。两个值都是十进制字符串，在所有分片同时加锁时读取。

同一快照的后续页会重复同样的值。淘汰按分片处理，也受缓存应答字节数限制，所以某个分片可能已经在淘汰，而合计值看起来还有余量。`usage.entries` 还会计入 `total` 不包含的过期记录和非精确 key 记录。

`record_dns_log` 默认是 `true`，独立 DNS 日志需求有效时允许记录，最多保留 512 条、8 MiB。显式设成 `record_dns_log: "on"` 之后，即使没有客户端也会持续记录。配置里写 `false` 就禁止记录，改了要重启。

记录实际停止时会释放历史，已有的游标随之失效。记录发生在客户端请求实际完成时：记的是普通 DNS 查询结果，以及来源已知的客户端解析结果，包括已知的客户端 socket、入口，还有能解析出结果的拒绝或错误。原生和 Clash 的诊断调用、以及后台刷新产生的重复记录都排除在外。

只存在内存里。完整的原始报文和元数据一起计入预算，淘汰时按整条旧记录算。`GET /dns/log` 按最新优先，支持大小写不敏感的 `name` 子串、`type`、不带端口的 `src`、`limit`（1–500，默认 100），以及和过滤器绑定的 `cursor`。

`name` 匹配大小写不敏感的子串；`src` 是不带端口的 IP 地址。分页结果是 `{observed_at,total,next_cursor,records}`，`total` 是全部保留记录数，不是匹配数。记录含 `id`、`observed_at`、可空的客户端 `src`（地址加端口）、`question`、`status`、`cached`、可空的 `upstream`、`route`、`elapsed_ms` 和 `answers`，结构与 DNS 查询结果相同。

淘汰或缩容会让受影响的游标失效；无法识别的游标返回 `410 snapshot_expired`。可识别但过滤器或 `limit` 不同的游标返回 `400 invalid_request`。停止记录不影响正常的 DNS 服务。

### 路由模拟与规则位置

已放行的匿名 loopback 请求和 Bearer 认证请求，在读取规则和路由模拟上的权限相同。`POST /routing/trace` 接受 `{"input":{"network":"tcp","domain":"example.com","dst_port":443},"resolve":"none"}`。`input` 要求 TCP 或 UDP、非零目标端口，以及至少一个 `domain` 或 `dst_ip`。

其他输入字段都可选：`dst_ip`、`src_ip`、`src_port`（1–65535）、`pname`、`dscp`（0–63）和 `mark`（32 位，接受但不参与求值）。未知字段返回 400。`resolve` 默认是 `none`，返回固定 `instance_id` 和 `generation_id` 的 `simulation` 结果。`live` 要求带 `domain` 且不能带 `dst_ip`，违反这个结构返回 400。

结构合法但暂时不支持的 `live` 请求返回 422。`Content-Type`、JSON 与 schema、`input` 和 `resolve` 的校验先于限流 admission；被校验拒绝的请求不占路由模拟的限流名额。

模拟固定当前已编译的路由器、配置和 generation：不查 DNS，不探测，不推进组选择，也不建立连接。缺失的输入保留 `indeterminate/missing_inputs`，不能当作历史流证据，也不表示实际流量会这样转发。上限是 1 个地址、5 秒；唯一认证主体和全局各限每分钟 30 次。步骤上限通过 `routing_trace.max_rule_steps` 公布，取 4096 和当前策略开销中较大的那个（开销是 1，再加上每条规则的 1 和它的条件数），所以任何已加载的策略都能完成模拟。

`GET /rules` 返回当前完整字典，含回退，从不截断。`max_rules` 取 4096 和当前字典行数中较大的那个；`dns_rules.max_rules` 同样不小于较长的那个 DNS 列表。回退条目的 `expression` 是它的源语句，例如 `fallback: proxy`。

`GET /rules` 返回 `{generation_id,rules,fallback}`。规则含 `rule_id`、`index`、`expression`、`outbound`、`must`、可空的 `source` 与 `kind`；`fallback` 为 `{outbound,source}`。

`rules[]` 的每一行（含最后的 `kind:"fallback"` 行）都有 UInt64 十进制字符串 `upload_bytes` 和 `download_bytes`，归属当前 generation 实际执行的用户态规则。新一代重新计数。顶层 `fallback` 仅含出站和来源。

追踪结果为 `{mode,instance_id,generation_id,observed_at,evaluations,dns}`。每个求值含可空的 `dst_ip`、`decision`、可空的 `outbound`、`missing_inputs` 与 `rules`。规则求值为 `{rule_id,expression,result,missing_inputs,conditions}`，条件为 `{id,expression,result,missing_inputs}`；`result` 为 `matched`、`not_matched`、`indeterminate` 或 `skipped`。

没有保留源文本时，用 `fallback: <outbound>`。路由模拟的求值结果也用 `fallback: <outbound>`。两者在 deadline 内无法固定路由器时，返回 `503 snapshot_unavailable`，带 `Retry-After`。

规则 ID 和用户态捕获证据共用同一个 generation 范围内的身份。有已接受的解析器来源位置时，给出不透明的 `source_id`、从 1 开始的 `line` 和按字节计的 `column`。`file` 与该来源相对入口目录的 `path` 一致；否则 `source` 为 null。

规则、组、DNS 上游和订阅提供者的 `source` 可为空，否则含 `source_id`、`content_sha256` 与完整语句的 `span`。行号与 UTF-8 字节列从 1 开始，终点不包含在范围内。订阅的 `ua_span` 指向本地 UA 值；继承或未设置时为 `null`。旧订阅包装块只标记声明头。隐式回退的 `source` 为 `null`；`fallback_anchor`（DNS 为 `request_fallback_anchor`、`response_fallback_anchor`）指向对应区块 `section_span` 和右花括号前的零宽插入点 `insert_at`。无区块时锚点为 `null`。仅对哈希匹配的源字节使用这些坐标。

历史流不会从当前字典重建；内核 final 的来源仍然可能是 unknown。编辑时请用来源 ID 和对应的内容权限，不要从显示标签推导文件系统路径。

对已接受 `.dae` 配置里的规则，包括含凭据来源的规则，`/rules` 和 `/routing/trace` 的规则 `expression` 保留编写时的条件值，包括 geosite/geoip 名称、否定和带引号参数，同时去掉注释和出站子句。追踪的逐条件表达式按实际编译后的顺序，以 dae 写法显示配置值，不加引号：一个 `domain(...)` 里的普通域名候选和 geosite 会合成一个联集条件，否定作用于整个联集。目标 IP 和 geoip 候选同样共用一个条件。

listener secret 值仍然被遮蔽。普通条件文本不需要写权限就能读到。没有已接受来源元数据的规则，显示编译后的条件值，来源保持 null。

编译后的展示反映的是规范化之后的谓词，不等于原始写法，也不展开 geodata。追踪的展示元数据和决策固定在同一已接受 generation 上。磁盘上的编辑只有在 reload 被接受之后，才会更新这两种响应。

reload 被拒绝时保留旧的表达式。历史流保留各自 generation 捕获到的有界编译后值，包括在程序里构造路由器时的值。

### DNS 路由规则

`GET /dns/rules` 返回 `{generation_id, request, response, request_fallback_anchor, response_fallback_anchor, routing, node_host, resolvers}`。旧 `request` 与 `response` 列表保留 fallback。`routing`、`node_host` 展示扁平声明；`resolvers` 中每项有 `resolver` 名称和独立 `response` 列表。管线表的行含 `index`、`kind`、`expression`、`target` 和可空的 `source`；解析器定位到语句时，`source` 除行列语句 `span` 外还包含 UTF-8 字节半开区间 `byte_span` 与续行 `segments`。这些是配置声明，不代表谓词已经执行。

旧 `request` 与 `response` 列表按求值顺序排列，末尾各恰好有一个 `kind: "fallback"` 条目。旧列表条目含 `rule_id`、从 0 开始的 `index`、`expression`、`action`、`upstream`、`source` 和 `kind`。请求 action 为 `upstream`、`asis`、`reject`；响应 action 为 `accept`、`reject`、`requery`。

当 action 为 `upstream` 或 `requery` 时，`upstream` 是引擎实际使用的小写名称；其他 action 下为 `null`。`expression` 是编写时的整条语句，含 action，去掉行尾注释，例如 `qname(suffix: example.com) -> AliDNS` 或 `fallback: googledns`。

管线表保留声明顺序，只在声明提供 fallback 时包含 `kind: "fallback"` 行。已接受的来源元数据定位到该行时，`expression` 取自配置原文；否则由解析后的条件组成，fallback 行渲染为 `fallback: <target>`，其中 `target` 是序列化后的 JSON 字符串。

在旧列表中，配置没有写的 fallback 仍会列出引擎默认动作：请求侧是 `upstream` `default`，响应侧是 `accept`。它的 `expression` 是 `fallback: <action>`，`source` 为 `null`。解析器以 warning 级别忽略的规则不会列出。

`rule_id` 的格式是 `{instance}:{generation}:dns_request:rule:{index}` 或 `{instance}:{generation}:dns_request:fallback`，响应列表把 `dns_request` 换成 `dns_response`。它在请求与响应两个旧列表间唯一，并随 generation 变化，所以定位一条规则要同时用 `generation_id` 和 `rule_id`。

`source` 与 `/rules` 结构相同：

| 字段 | 含义 |
| --- | --- |
| `source_id` | 不透明的来源标识 |
| `file` | 与该来源相对入口目录的 `path` 一致的显示值 |
| `line` | 语句在该来源中的起始行号，从 1 开始 |
| `column` | 语句在该来源中的起始字节列，从 1 开始 |
| `span` | 整条语句在该来源中的 UTF-8 字节半开区间 |
| `segments` | 语句各段的 UTF-8 字节半开区间，至少一项 |

没有已接受来源元数据的规则，`source` 为 `null`，`expression` 由解析后的条件生成。旧列表完整返回，包含 fallback；管线表返回所有声明的规则和已声明的 fallback。`resources.dns_rules.max_rules` 至少是 4096，也不小于当前最长列表的条数。

5 秒内无法固定当前配置时返回 `503 snapshot_unavailable`，带 `Retry-After`。磁盘上的编辑只有在 reload 被接受之后才会反映到响应里。

### Provider 观测与刷新

已放行的匿名 loopback 请求和 Bearer 认证请求读到同一份 provider 数据。provider 的 GET 不联网。订阅条目把真实的 SubscriptionSupervisor 观测和已接受节点的 `subscription_id` 关联起来；可以用 `Node.provider_id` 去对应。

分页为 `{providers,next_cursor}`。provider 含 `id`、`name`、`kind`（`inline` 或 `subscription`）、可空的 `url_redacted`、`updated_at` 与 `expires_at`、`node_count`、`status`（`ok`、`stale` 或 `error`）、`traffic`（`null`，或十进制字符串组成的 `{upload_bytes,download_bytes,total_bytes}`）、`last_error`（`null` 或 `{code,message,details}`）与 `download`（下述路由对象或 `null`）。

订阅行的 `format` 是上一次接受的正文格式（`clash`、`sing_box`、`sip008`、`uri` 或 `records`），尚未识别时为 `null`。`user_agent` 是实际请求使用的 UA，显示时遮蔽监听密钥。`inline` 的这两个字段均为 `null`。

`update_interval` 是配置的订阅更新间隔，单位为秒。`0` 表示不定期更新，`inline` 返回 `null`。

订阅对象带的是配置里的名称，`url_redacted` 返回完整 URL；字段名是为了兼容客户端才保留的。GET 和成功操作的结果用同一种表示。

`traffic` 和 `expires_at` 来自 provider 的 `subscription-userinfo` 响应 header；没有这个 header 时为 null。配置名称如果和旧的 `provider-<id>` 标签相同，那只是普通名称，不当 ID 别名。从未加载、正在等待加载，或已禁用又没有缓存时，状态为 `stale`，节点数为零，时间和错误都是 null。

只有真的失败、且没有可用节点时，状态才是 `error`；保留了旧节点或缓存节点时是 `stale`。订阅条目还带 `download`，也就是由 `download_detour` 决定的拉取路由，结构和 geodata 路由相同：`route` 为 `routing`、`direct` 或 `group`，`group_id` 是该组在 `GET /groups` 里的 ID，其他路由或组已不存在时为 `null`。内联条目的 `download` 为 `null`。没有文件 provider 这种类型。

拉取失败时，`last_error.code` 为 `fetch_failed`。订阅的下载路由暂时没有可用节点时为 `route_unavailable`，见[订阅参考](./subscription.md#拉取持久化与恢复)。已分类的 `fetch_failed` 错误会用 `details` 给出失败阶段 `stage`，例如 `connection_failed`、`download_timeout`、`tls_failed`、`parse_failed`，以及选中的节点 `node` 和选中该节点的组 `group_id`。无效 URL 或未分类的重定向错误返回 `details: null`。允许 HTTP 订阅。即使起始地址是 HTTP，只要上一步是 HTTPS，就会在访问下一跳 HTTP 地址之前拒绝降级。订阅和刷新操作均返回 `fetch_failed`，`details.stage` 为 `redirect_downgrade`；操作详情不含 URL 或套接字错误。直连下载、选中节点之前就失败，以及解析失败到无法保留下载归属时，`node` 为 null；没有组归属，或对应的组已经不在目录里时，`group_id` 为 null。配置校验拒绝发布时，例如节点和静态节点重复，`last_error.code` 为 `publication_rejected`，诊断代码写在 `details.diagnostic_code` 里，例如 `duplicate-node-id`。

下载成功但无法从正文解析出可用节点时，刷新操作失败，`error.code` 为 `fetch_failed`，`error.details` 仅为 `{"stage":"parse_failed"}`。订阅的 `last_error.details` 仍为 `{"stage":"parse_failed","node":null,"group_id":null}`。当前生效的节点和 `updated_at` 保持不变。`supervisor_stopped` 和 `provider_replaced` 都不会沿用上次拉取的 `parse_failed` 阶段。

订阅服务器返回不接受的 HTTP 状态时，`last_error.details.http_status` 和刷新操作的 `error.details.http_status` 都给出整数状态码（如 403、404、503）。404 的阶段是 `http_not_found`，其他被拒绝的状态对应 `http_status_rejected`。其他失败省略 `http_status`。两处错误都不含 URL、凭据或响应正文。

`Provider.last_error.details.socket_error` 是可选的首跳物理套接字证据，仅保存在内存中，重启后不保留。

发布被拒时，刷新操作返回同样的 `details.diagnostic_code`。拉取失败且有首跳物理套接字证据时，操作错误详情包含 `stage` 和 `socket_error`，不含 `node`、`group_id`、URL 或原始错误。路由归属见订阅的 `last_error`。列表的 `limit` 默认 100，范围 1–1000；快照上限是 8 份、30 秒、4 MiB，容量不足时返回 `503 snapshot_unavailable`，带 `Retry-After`。游标无法识别时返回 `410 snapshot_expired`；可识别但过滤器或 `limit` 不同的游标返回 `400 invalid_request`。

订阅已启用、且 supervisor 正在运行时，才能向 refresh endpoint 发 POST。订阅已禁用，或没有挂接 supervisor（`can_refresh: false`）时，返回 `404 capability_not_supported`。同一个 provider 上不同的并发 refresh 返回 409；保留的幂等重放先于冲突检查。

刷新在排队、下载或等待发布时，`refreshing` 均为 `true`。手动刷新的 `refresh_operation_id` 是操作 ID，自动刷新或空闲时为 `null`。`inline` 始终空闲。只有同一订阅修订正在手动刷新时，`409` 才包含 `details.operation_id`。已有游标仍读取原快照。

`POST /providers/{id}/refresh` 要求空请求体，可以带 `Idempotency-Key`，返回 202 操作响应。

刷新成功的要求是真实的 revision-fenced 发布被接受；拉取成功或写了缓存都不算成功，HTTP 断连也不会丢结果。虚拟的内联 provider 不能刷新，也不能删除。它关联的是 `provider_id: inline` 的静态、非内置节点；内置归属保持 null，订阅 ID 仍是 UUID。

### 原生日志与运行时设置

`record_logs` 默认是 `true`，独立 `/logs` SSE 需求有效时允许捕获日志，最多保留 512 条、60 秒。日志 capability 用 `max_buffered_records` 和 `retention_seconds` 声明这两个上限，并列出了 `filters: [level, target]`。显式把运行时设置改成 `record_logs: "on"` 后，即使没有客户端也会持续捕获。配置里写 `false` 就禁止捕获，改了要重启。

记录实际停止时会释放日志，续传游标随之失效。真实的 `ts`、`level`、`target` 会保留。只有审查过的静态消息，以及有界、类型明确的安全字段可以输出；其他 `message` 和 `fields` 明确标记为不输出。honk 不靠正则去猜所有秘密，也不转发控制台或 Clash 的格式化输出。

`GET /logs` 以 SSE 向认证调用方和已放行的匿名 loopback 调用方返回 `stream.ready` 和日志，可选最低 `level` 和 `target` 前缀作为过滤。续传用 `Last-Event-ID`，游标绑定流、实例和过滤器。续传顺序和 `/events` 一样，是 ready、重放、实时：ready 保留请求里的游标，之后才由重放推进。

`GET /logs` 接受 `level` 和 `target`。`level` 是小写的 `error`、`warn`、`info`、`debug` 或 `trace`，默认 `trace`；`target` 是 1–256 字节的模块路径前缀。过滤只是从已捕获的记录里挑，不会提高捕获级别。每个 `log` 事件的数据是 `{ts,level,target,message,fields}`，`fields` 可空。不会输出的消息显示为 `[message withheld: not audited for native disclosure]`。

`Outbound dial failed` 是 debug 记录，包含 `protocol`、`reason`，有物理套接字错误时还包含 `os_error`。所有线程的 TCP 和 UDP 共用 500 ms 冷却期，这不是失败计数器。订阅刷新告警报告 `code`，并在已知时附上 `stage` 和 `os_error`。Geo 告警报告 `reason` 或 `diagnostic_code`。TUN 所有者因故障关闭与嵌入隧道状态转换（`phase`、`reason`）分别记录。这些审计记录的 JSON 均小于 512 字节，不含对端地址、URL、订阅名或原始错误。

`Routing reload stage failed` 的 `stage` 标明失败阶段（如 `build_router`、`compile_plan` 或 `publish_plan`）。`Packet endpoint worker failed` 用 `reason` 标明原因（如 `tcp_task_panic`）；`Embedded engine operation failed` 用 `stage` 标明阶段（如 `runtime_shutdown`）。标签只取固定枚举值，原生日志不含规则原文、路径或原始错误。已放行的事件若另带未经审核的字段，原生日志会省略这些字段并标记 `native_withheld_fields: true`。

嵌入宿主可在打开引擎前将 `EmbedOptions.logging.extra_layer`（`EmbedLogging::extra_layer`）设为 `Some(Box::new(layer))`，例如接入平台日志。此层按宿主日志级别接收普通引擎事件，不继承原生 SSE 的披露规则。

每条流最多 16 个客户端，每个客户端最多排队 64 个事件，每 15 秒发一次心跳注释。名额全满时，新连接收到带 `Retry-After` 的 `503 temporarily_unavailable`。游标过期、属于别的流或实例、或过滤器不同时，在 HTTP 200 之前返回 `409 event_cursor_expired`；队列已满或重放记录丢失时直接断流。

与 Clash `/logs` 相同，捕获排除 `boringtun`：其握手重试和会话过期日志不带节点名，WireGuard 驱动会报告带节点名的事件。

缩容会让被淘汰记录的游标失效。

`PATCH /runtime/settings` 使用 JSON 合并语义，只接受 capability 声明列出的字段：

完整合并请求示例：`{"log":{"level":"debug","buffered_records":128},"flows":{"retention_seconds":60}}`。

| 字段 | 允许的值 | 配置值 |
| --- | --- | --- |
| `record_flows`、`record_logs`、`record_dns_log` | `"on"`、`"off"`、`"auto"` | `"auto"` |
| `log.level` | `trace`、`debug`、`info`、`warn`、`error` | 配置的 `global.log_level` |
| `log.buffered_records` | 64–512 | 512 |
| `dns_log.max_records` | 64–512 | 512 |
| `flows.max_flows` | 64–1024 | 1024 |
| `flows.retention_seconds` | 1–300 | 300 |
| `geodata` | 见 [Geodata 来源与自动更新](#geodata-来源与自动更新) | 单独存储，激活时只替换配置文件里改动过的 URL 和出口 |
| `subscriptions.auto_update` | 布尔值 | `true`；保存在状态数据库中，不因重启或激活重置 |
| `auth.session_lifetime_seconds` | 3600–7776000（1 小时到 90 天） | 43200；保存在状态数据库中，不因重启或激活重置 |

未知字段、null、空对象和越界值都算结构或边界错误，返回 `400 invalid_request`。`geodata: null` 是例外，它表示清除已存储的 geodata 设置。匿名请求包含 `geodata`、`subscriptions` 或 `auth` 时，在解析这些设置之前返回 `403 permission_denied`。以下字段在未声明支持时返回 `422 unsupported_value`，包括配置禁止了对应记录器时的 `log.*`、`dns_log.*`、`flows.*`，没有状态数据库和 geodata owner 时的 `geodata`，以及非密码模式下的 `auth`。

有状态数据库时，`resources.runtime_settings.fields` 包含 `subscriptions.auto_update`。提交 `{"subscriptions":{"auto_update":false}}` 可暂停自动拉取，订阅管理器仍恢复缓存节点、接受手动刷新，各订阅的间隔保留。有凭据但没有状态数据库时，写入返回 `404 capability_not_supported`。

密码模式支持 `auth.session_lifetime_seconds`。提交 `{"auth":{"session_lifetime_seconds":2592000}}` 后，下次首次设置或登录签发的 session 有效 30 天。重启后设置保留，session 不保留。

GET 和成功的 PATCH 返回内部一致的记录器设置快照，含 `source: "config"|"runtime"`。持久化的 geodata、订阅与 session 设置单独读取，可能已经反映了并发更新。

整个合并结果通过校验后，记录器设置由同一个 owner 原子发布，`source` 为 `runtime`。只改 geodata 或订阅设置时，顶层 `source` 保持不变。缩容会淘汰旧记录，并让受影响的游标失效。

capability 声明的是取值范围，不是当前值：`logs.min_buffered_records`、`dns_log.min_records` 和 `flows.min_flows` 都是 64；`flows` capability 声明返回 `max_flows` 和 `retention_seconds` 的上限，即 1024 和 300。修改 `log.level` 会同时替换控制台和日志文件的过滤器，包括由 `RUST_LOG` 或 `--debug` 设下的过滤器。Clash `/logs` 仍按各请求的级别过滤。

这些记录器覆盖值不会写进 `.dae` 或缓存数据库。每次显式配置激活被接受时，包括 no-op 或提交后 degraded 的激活，都会恢复配置里的级别、启动时的控制台与日志文件过滤器、初始留存上限，并把记录模式重置成 `"auto"`。激活被拒绝、provider 刷新或网络刷新时，运行时设置保留。

`resources.runtime_settings.log_level_if_match` 为真时，客户端可以恢复临时日志级别而不覆盖更新的设置。每次成功写入 `log.level`，即使级别相同，也返回新的 `log.level_version` UUID。修改其他字段不影响版本，配置激活后版本为 `null`。如需条件更新，请将 UUID 加双引号作为 `If-Match`，并在 PATCH 中包含 `log.level`，不含 `geodata`、`subscriptions` 或 `auth`。仅强标签匹配；`*` 要求当前存在覆盖值。版本过期或弱标签返回 `412 stale_revision`，语法错误或不适用的条件返回 `400 invalid_request`。设置响应不发送 `ETag`。

在顶层记录字段里，`"on"` 让已放行的记录器一直开着，`"off"` 强制关闭。初始的 `"auto"` 让流、日志、DNS 日志各自按对应的独立诊断需求决定。省略的字段保持不变。

null 会被拒绝。配置里写了 `false` 就禁止记录；运行时请求开启这个记录器，会让整次 PATCH 以 `422 unsupported_value` 被拒绝。哪些级别和留存控制可用，由配置权限决定，和记录器是不是暂时停着无关。

GET 和成功的 PATCH 响应里有只读的 `recording`：`flows`、`logs`、`dns_log` 各含 `{allowed, mode, active}`，其中 `mode` 为 `"auto"`、`"on"` 或 `"off"`。`events.active` 表示事件捕获是否开启；`grace_remaining_seconds` 表示通用连接的宽限期还剩几秒，不是任何独立流、日志或 DNS 日志诊断需求的倒计时。还有通用流连接时，这个字段为零。

读取设置不会延长任何期限。

### 主文件条目与 geodata 管理

`POST /api/v1/nodes` 接受 `{name,link}`（链接长 1–8192 个字符）或 `{name,hops}`（按入口到出口排列的 2–4 个跳点名称）。更长的声明要通过编辑配置源写入，例如接近 16 KiB header 上限的 XHTTP `extra`。引擎拒绝的链接返回 `422 unsupported_value`，`error.message` 是解析器给出的静态原因，例如 `XHTTP xPaddingBytes must stay within 1-8192`，`details.fields` 为 `["name","link"]`。

响应不会回显提交的名称、链接或选项值，也不会写入任何内容。`POST /api/v1/providers` 用同样方式报告被拒绝的订阅条目。其他拒绝仍然用通用消息。

`resources.nodes.can_manage` 和 `resources.providers.can_manage` 要求源协调器正在运行，且配置写入已启用。已接受的主文件可以含 listener secret，写入前按[条目编辑的检查](#配置来源校验与操作)处理。创建节点提交 `{"name":"edge","link":"socks5://192.0.2.2:1080"}`。创建 provider 提交 `{"name":"feed","kind":"subscription","url":"https://example.net/sub"}`。

`resources.providers.create_options` 列出省略 provider 字段时实际生效的默认值：

| 字段 | 限制 | 内置默认值 |
| --- | --- | --- |
| `update_interval` | 秒，最多一年；`0` 表示仅按请求刷新 | `86400` |
| `user_agent` | 1–256 个可打印 ASCII 字符 | `honk/<version>` |
| `route` | `direct`、`routing` 或已配置的策略组名（1–64 个字符，不含控制字符）；默认继承 `assets.route` | `routing` |
| `cache` | 仅在 `global.store_subscribe` 打开订阅存储时可用 | `true` |

如果 `assets.subscription` 设置了对应的默认值，`create_options` 返回那个值，而不是内置的回退值。

`resources.providers` 还会声明 `create_unfetched: true`，表示先创建、暂不拉取。显式选项写在 `tag: 'url' { ... }` 块内；编辑 `route` 时会移除旧的 `download_detour`。路由无效时返回 `400 invalid_request`，并标明 `details.field: "route"`。

未声明的选项返回 `422 unsupported_value`，例如没有 store 时的 `cache`。严格 JSON 和 64 KiB 正文限制不变。这里复用引擎解析器、完整离线 admission、FD 相对的耐久写入和真实 reload。

只有激活和订阅协调都完成之后，才以 `201` 返回当前的 Node 或 Provider 和 `Location`。HTTP 断连不会取消已经入队的工作。使用 `--store db` 时，这些操作记录新修订，不重写主文件。

节点名 1–64 字符，链接最多 8192 字符。provider 名是 1–64 个字符，不含控制字符；`[A-Za-z0-9_.-]` 以外的名称加引号写入，配置无法加引号的名称返回 `422 unsupported_value`。HTTP(S) URL 最多 4096 字符。违反结构定义里的长度、匹配模式、枚举或边界要求时，返回 `400 invalid_request`。

重名返回 409。结构合法但不支持的链接、身份、provider URL scheme 或选项返回 422。新 provider 即使有旧的缓存正文，也从零节点、`stale`、没有更新时间的状态开始。

同一个源定义上的延迟拉取状态，会在无关编辑和 reload 中保留，直到显式 refresh。修改这份 specification 或重启之后，恢复普通的订阅启动行为。API 不会创建相同拉取配置的别名。

删除时如果归属有歧义，直接拒绝，不会转移 ID 或节点。

DELETE 不接受请求体和查询参数：带了任意一个就返回 `400 invalid_request`；正文超限返回 `413 request_too_large`。两种都不带 `Retry-After`。未知 ID 返回 `{"deleted":0}`，不写入。成功删除则在激活之后返回 `{"deleted":1}`。

主源内联或链式节点可以删除。内置节点、订阅派生节点、非主文件条目，以及不支持或有歧义的归属，都返回 `404 capability_not_supported`。静态 include 仍然在内联视图里可见。固定的客户端契约没有逐节点的 `writable` 字段，所以界面上的删除按钮仍可能被拒绝。

节点被组的 `final`、`exit` 或链式跳点引用时，删除返回 `409 state_conflict`。`details.groups` 列出组 ID，有链引用时 `details.chains` 列出链 ID。其他仍被引用的条目要先改掉引用，否则写入前的校验会失败。主文件读取之后又在磁盘上被改动时，返回 `409 state_conflict`。

`DELETE /api/v1/groups/{groupId}` 对请求体、查询参数和未知 ID 的处理与节点相同。它要求 `resources.groups.can_delete`，该字段的条件与 `resources.nodes.can_manage` 一致；声明可以在任意来源里，删除时改写声明它的那个来源。没有任何来源声明该组时返回 `403 permission_denied`，`details.reason` 为 `not_source_owned`。声明它的来源可以含 listener secret，删除时 secret 保持不变。同名组声明了多次时返回 `409 state_conflict`，`details.reason` 为 `declared_more_than_once`，`details.sources` 列出声明它的来源路径，因为只删一处声明会让另一处生效。路由规则、路由 fallback、DNS 上游、其他组（`group('<name>')`、`final` 或 `default`）、下载路由（`assets.route`、`assets.geodata.route`、`assets.ui.route`，或 `/api/v1/runtime/settings` 中保存的 geodata 路由 `geodata.download`）或订阅的 `route` 仍引用该组时，返回 `409 state_conflict`，不删除任何内容。`details.routing_fallback` 总会给出；其余列表只在非空时出现：`details.routing_rules` 列出从 1 开始的规则序号，`details.dns_upstreams` 列出上游名称，其中的 listener secret 值会被遮蔽，`details.groups` 列出组 ID，`details.download_routes` 列出设置路径，`details.providers` 列出 provider ID。没有设置的 `assets.geodata.route`、`assets.ui.route` 或订阅 `route` 继承 `assets.route`，会和它一起列出。

已有节点和订阅 URL 通过源 PUT 编辑。可用 `PATCH /api/v1/x-honk/providers/{provider_id}` 修改主源订阅的其他受支持字段。

这些同步动作和源 PUT、组 PATCH、SIGHUP 共用协调器，会检查已接受修订、磁盘字节和依赖，但拦不住任意的外部编辑器。失败时的 `details` 含 `stage`、`written`、`durability_confirmed` 和 `committed`；这类同步写入始终带 `stage`，`durability_confirmed` 只在 `written` 为 true 时出现。无法确认时是 null，不伪造成 false。

生命周期和运行失败返回带 `Retry-After` 的 503；POST 重名冲突返回 409；写入期间磁盘上的源被改动时返回 `409 state_conflict`，这类请求没有前置条件。DELETE 的其他校验失败仍然映射成 503。已经耐久写入、但激活被拒绝时，报告 `written:true` 和 `committed:false`。

`--store db` 在激活之前不写入，被拒绝时报告 `written:false`。提交后 degraded 时报告 `committed:true`，并带上 `active_generation_id`；无法确认时为 null，不承诺回滚。源 PUT 仍然使用独立的磁盘 hash If-Match，旧编辑器在管理修改之后会收到冲突。

已放行的匿名 loopback 请求和 Bearer 认证请求读到同一份 geodata。geodata 的 GET 按既有的 router-before-config 锁序读取流量与 DNS 的保留元数据，不扫磁盘，也不联网。这里的 hash 和大小属于已加载的字节，不是之后在磁盘上做的外部编辑。

`GET /geodata` 返回 `{observed_at,updating,assets}`。存在进行中的 geodata 更新操作时 `updating` 为 `true`。按操作 ID 查询最终结果。资产为 `{kind,sha256,size_bytes,modified_at,source_redacted}`：`kind` 为 `geosite` 或 `geoip`，`size_bytes` 是十进制字符串，`modified_at` 和 `source_redacted` 可空。存在已初始化的 geodata owner 时，每个资产还含 `fetched_url_redacted`、`verified` 和 `download_route`，响应也含下文的更新状态字段。

没有记录或前后不一致的修改时间为 null。`source_redacted` 保留了字段名，在 GET 和成功操作的结果里返回第一个下载 URL：去掉 userinfo、查询和片段，可能含凭据的路径段替换成 `[redacted]`，再遮蔽 listener secret。没有 URL 的资产，或无法安全显示的 URL，为 null。

没有用到的资产不会列出。已加载快照互相冲突时报告不可用，不会随便挑一个。

更新需要 `config_write`、源写入权限，且每个已加载资产都要有下载 URL：来自配置文件的 `assets.geodata.geosite`/`assets.geodata.geoip`，或在来源可配置时来自已存储或内置的 URL，见下节。URL 不作为请求参数。只接受最终直达的 HTTP(S) URL，拒绝 userinfo、片段和 redirect。传输正文和解压后的正文分别受大小限制。

HTTPS 会验证证书。直连请求只用配置里那个数字地址的 `global.bootstrap_resolver` 解析域名，不回退到系统 DNS。`routing` 按路由规则匹配时，先用这个解析器查域名；没配置或查询失败时，再查 `/etc/hosts` 和系统域名服务器。

请求走下一节说的下载路由，默认是 `routing`。一次更新最多两个资产，各 256 MiB。每个 URL 对应的文件必须在请求发出后 30 秒内返回响应 header；正文每次停顿不得超过 30 秒，整个下载最长 10 分钟。

文件下载完成后，校验文件请求另有 10 秒 deadline，覆盖路由决策、域名解析、隧道和 TLS 在内的整个请求。校验、磁盘操作和必须完成的等待，都不构成硬性的总时限保证。

要等全部下载完成、解析并编译出完整候选之后，才会替换任何文件。新文件缺少当前配置用到的分类时，更新以 `asset_validation_failed` 失败，已加载的文件保持不变。已加载文件位于 `global.data_dir` 或 `$DAE_LOCATION_ASSET` 时，就地替换。

已加载文件来自优先级更低的位置时，例如软件包安装的 `/usr/share/honk`，honk 不会覆写它，而是改在 `global.data_dir/<file>` 新建文件；如果这期间该路径已经出现了文件，就拒绝替换。此后查找时会优先用新文件。文件通过不跟随符号链接的父目录 FD 和文件 FD 打开；别名、字节、来源或依赖冲突，以及不安全的路径，都拒绝。

父目录分量只在安全打开之后才做身份规范化。各文件独立原子替换，并确认耐久，这不是跨多个文件的原子事务。第一个 rename 之后失败时，会保留逐资产的 written 和 durability 信息，不会自动撤回。

真实 reload 在 no-op 和重建两条路径上都使用不可变的、已验证的 geo 快照，之后磁盘上的改动替换不了激活的字节。成功结果来自实际发布的 GeoData。被拒绝或降级时仍然失败，并报告提交信息。

重试之前，先修掉磁盘上的冲突。缓存订阅仍然参与 admission 的依赖检查，但它的指纹
标签指向数据库行，不是文件路径。geodata 更新会在 rename 之前做最后一次重新捕获，
检查正文有没有变；只有真实的文件依赖才会取得 inode guard。

`POST /geodata/update` 不带正文。同 key 的幂等重放先于互斥检查；不同的在途请求返回 409；操作容量满返回 503。`202` 只证明守护进程接手了任务；文件或路由仍可能尚未改变。

下载内容和已加载文件相同的资产不会写入。所有资产都相同时，更新直接成功：不激活，不产生 generation 事件，也不改 `runtime.last_reload`。更新一旦进入激活阶段，之后就会写 `runtime.last_reload`。

激活之前失败时，这个字段不变。

### Geodata 来源与自动更新

有状态数据库、且 geodata owner 已初始化时，`resources.geodata.configurable_sources` 为 true，`runtime_settings.fields` 里会列出 `geodata`。capability 还会报告 `max_urls: 4`、`interval_hours: {min: 6, max: 168, default: 24}` 和 `lifecycle: {file_values: activation, overrides_persist: true}`。cron 计划下，`interval_hours` 读出来就是这个默认值。`lifecycle` 说明配置文件的值何时生效：启动时全部读取，之后的激活只读取改动过的 URL 和出口。API 覆盖在重启后仍然保留。不管有没有状态数据库，`checksum` 都是 `sha256sum`。启用原生 API 时，honk 总会尝试打开 `<data_dir>/state/honk.db`。

数据库模式、启用了 `password_auth`、数据库里是外来的 application ID 或更新的 schema、或者数据库被另一个 honk 实例占用时，打开失败会中止启动。其他打开失败时，honk 可能以无持久化的模式继续运行。打开成功时，设置会存在其中一张严格表 `geodata_settings` 里，重启和激活之后都保留。

如果这张表打不开，listener 仍会启动，记一条 warning，不宣告 geodata capability。没有状态数据库或 geodata owner 时，只用配置文件里的 URL，下面这些字段都不会出现。

这种情况下，`GET /runtime/settings` 里会含 `geodata`：`source`、`geosite.urls`、`geoip.urls`、`auto_update`（`enabled`、`interval_hours`、`cron`）、`download`（`route`、`group_id`）和 `verify_checksum`。只有已存储的设置生效。启动时，honk 会把 `assets.geodata` 里设置的下载 URL、出口、`auto_update`、`cron` 或 `checksum` 写进已存储的设置，覆盖通过 API 改过的值。

如果配置文件没有给某个资产设置 URL，那之前由配置文件写入的列表会被删掉，改用内置 URL；通过 API 改过的列表则保留。更新计划和 `verify_checksum` 同理：配置文件不再设置时，之前由配置文件写入的值会被删掉，恢复默认值；API 改过的值保留。

reload 对每个下载 URL 和出口也按这个规则处理，但只处理配置文件里生效值有变化的那几项。其他激活不会动已存储的设置，所以通过 API 改过的值会保留到配置文件修改该项或下次启动为止。更新计划和校验开关由启动阶段持有，reload 如果改变它们，会因为需要重启而被拒绝。

| `source` | 含义 |
| --- | --- |
| `config` | 已存储的列表全部来自配置文件。 |
| `override` | 至少一个已存储列表来自 API URL 修改。 |
| `default` | 没有已存储列表。使用内置 MetaCubeX `meta-rules-dat` 发布文件，先尝试 raw.githubusercontent.com，再尝试 fastly.jsdelivr.net。 |

`download.route` 决定每个 geodata 请求的出口，校验文件请求也算。`routing` 是默认值，和用户流量一样遵循路由规则。`group` 始终走 `group_id` 指定的那个组，这个 ID 就是 `GET /groups` 返回的 ID。

`direct` 用引导解析器解析主机，并以 bypass mark 直连。走规则或组的请求，和外部 UI 下载共用路由决策和隧道。路由不可用时，这个 URL 会按连接错误失败：

| `last_error.code` | 条件 |
| --- | --- |
| `group_unavailable` | 组不存在或没有可选成员 |
| `route_blocked` | 路由规则选择 `block` |
| `connection_failed` | 隧道无法建立 |

之后 honk 会改试下一个 URL，不会退回直连。启动后不久，如果路由或规则选中的组还没有可达节点，更新也按连接错误处理。经节点下载时，域名由节点出口解析。

启动时，以及 reload 改变了生效的出口时，`assets.geodata.route` 优先于 `assets.route`，生效的出口会写进已存储的设置，覆盖 API 改过的值。配置文件没有设置出口时，保留通过 API 改过的出口；否则遵循路由规则，并删掉之前由配置文件写入的出口。

出口不影响 `source`。见 [Assets 参考](./assets.md)。

`PATCH /runtime/settings` 会合并并存储 `geodata`，不触发下载。`urls` 列表含 1–4 个互不相同的 HTTP(S) URL，每个最长 4096 字节，不含 userinfo 或片段，按回退顺序整体替换原列表。修改一个资产时只存这个资产的列表，`source` 不管原来是什么都会变成 `override`，另一个资产仍然取配置文件或内置 URL。

`auto_update` 单独存储。带 `interval_hours`（6–168）就切换成间隔计划，带 `cron` 就切换成 cron 计划；同一个请求里两个都带返回 400，只带 `enabled` 时保留当前计划。cron 计划读出来是 `interval_hours: 24`，`cron` 为表达式；间隔计划的 `cron` 是 null。`assets.geodata.auto_update` 和 `cron` 会在启动时写进这里，见 [Assets 参考](./assets.md)。`download` 也单独存储。`group` 路由必须带 `group_id`，其他路由不能带。

以下 `PATCH /runtime/settings` 请求体分别只替换 geosite URL 列表，以及启用经组下载的 cron 计划：

```json
{"geodata":{"geosite":{"urls":["https://example.net/geosite.dat"]}}}
```

```json
{"geodata":{"auto_update":{"enabled":true,"cron":"0 3 * * *"},"download":{"route":"group","group_id":"<id-from-GET-groups>"}}}
```

cron 语法和日历解析不依赖时区。geodata owner 启动和 PATCH 还会拒绝一种显式 cron：在实际本地时区里没有未来的触发时间，即使 `enabled: false` 也拒绝。已保留的计划要到启用时才做这个检查：不可用的计划仍然可以通过 PATCH 禁用或修好，有效的文件覆盖值也能在启动时修好旧的已存储计划。不可用的计划不会被换成默认值。

ID 不对应当前任何组时返回 `409 state_conflict`。已存储的组被后续激活删掉后，`group_id` 读出来是 null，下载以 `group_unavailable` 失败，直到改动路由为止。`verify_checksum` 单独存储，`assets.geodata.checksum` 在启动时写进它。

`"geodata": null` 删除已存储的设置。配置文件里的值会在下次启动时重新写入；reload 只写入配置文件里改动过的 URL 或出口。顶层 `source` 不受影响。

`geodata` 和其他字段在同一个请求里一起校验，任何一部分校验失败，全部都不改。匿名
loopback 主体不能修改 `geodata`，会收到 `403 permission_denied`。所有已放行的调
用方都能读到原始 URL，只有 listener secret 被遮蔽。如果 geodata 已经存下，而关闭
过程让记录器设置无法生效，PATCH 返回 `503 temporarily_unavailable`，并带
`details.geodata_stored: true`；已存储的 geodata 不会回滚。

更新会按顺序尝试资产的各个 URL；遇到连接错误、非 200 状态、超时或校验失败，就改试下一个。校验文件的 URL 是在原 URL 路径末尾加上 `.sha256sum`，查询部分保留。返回 200 时，它的第一个字段必须等于文件的 SHA-256。

返回 404 视为没有发布校验文件，文件按未校验处理。其他状态或失败，都会让这个 URL 失败。某个资产的所有 URL 都失败时，失败详情描述最后尝试的那个 URL，给出 `stage` 和失败的资产 `asset`（`geosite` 或 `geoip`）。

如果这个 URL 是因为服务器响应而失败，还会给出该响应的 `http_status`，也就是文件返回非 200，或校验文件返回非 200 且非 404 的那个状态。`asset: geoip, stage: checksum_unavailable, http_status: 403` 表示服务器拒绝的是 `.sha256sum`，不是文件本身。

`stage` 取以下值之一：

| Stage | 含义 |
| --- | --- |
| `invalid_source` | URL 无法解析，或缺少 host、端口。 |
| `download_timeout` | 30 秒内没有响应头，响应正文连续 30 秒没有进展，整个下载超过 10 分钟，或校验请求超过 10 秒期限。 |
| `connection_failed` | 连接或隧道无法建立。 |
| `tls_failed` | TLS 建立或证书校验失败。 |
| `http_failed` | 连接建立后 HTTP 交换失败，例如响应格式错误或读取响应正文出错。 |
| `http_not_found` | 文件 URL 返回 404。 |
| `http_status_rejected` | 文件 URL 返回 200 以外的状态，或校验 URL 返回 200、404 以外的状态；`http_status` 给出状态码。 |
| `content_encoding_rejected` | 服务器返回不支持或叠加的编码。可不编码或使用 `identity`、`gzip`、`x-gzip`、`br` 中的一种。 |
| `asset_too_large` | 响应正文超过 256 MiB，或校验响应正文超过 1 KiB。 |
| `route_blocked` | 下载路由把请求交给 `block`。 |
| `group_unavailable` | 路由或其代理组没有可用的出站或节点。 |
| `checksum_unavailable` | 校验请求返回 404 以外的状态，或出现其他失败。 |
| `checksum_mismatch` | 发布的摘要与文件的 SHA-256 不一致。 |
| `asset_validation_failed` | 下载的文件无法满足当前配置的 geodata 要求，例如缺少需要的分类。 |
| `candidate_validation_failed` | 换上新资产的候选配置未通过校验。 |
| `staging_failed` | 已验证的字节无法暂存为替换文件。 |
| `replacement_failed` | 替换在写入前被拒绝或失败；该资产在磁盘上的字节未改变。 |
| `directory_sync_failed` | 字节已写入磁盘，但无法确认目录项已持久化。 |
| `written_asset_conflict` | 最终检查前，已写入的文件发生变化。 |

配置文件、已存储和内置的 geodata URL，包括校验文件请求，都不设地址或端口白名单。

`verify_checksum` 默认是 `true`。设成 `false` 后，手动和自动更新都不再请求 `.sha256sum`，下载的文件一律按未校验处理：`verified` 为 `false`，`sha256` 照常报告。这个设置用于那些缺少校验文件时会返回非 404 状态、或返回非校验内容页面的镜像站。

以 `checksum_unavailable` 或 `checksum_mismatch` 失败时，日志里的 warning 会指出这个设置。校验不会被自动关掉。

geodata owner 存在时，`GET /geodata` 还会报告下面这些字段：

| 范围 | 字段 | 含义 |
| --- | --- | --- |
| 每个资产 | `fetched_url_redacted` | 已加载文件的下载 URL，显示方式与 `source_redacted` 相同 |
| 每个资产 | `verified` | 下载是否经过校验 |
| 每个资产 | `download_route.route` | 该次下载使用的路由设置 |
| 每个资产 | `download_route.group_id` | 请求经过的组，包括规则选中的组；否则为 null |
| 顶层 | `last_checked_at`、`last_updated_at`、`next_check_at`、`last_error` | 更新状态与计划 |
| 顶层 | `required_codes` | 当前配置为每个已加载资产引用的分类，按顺序排列 |

`last_error.code` 表示失败阶段，例如 `http_status_rejected`、`checksum_mismatch` 或 `asset_validation_failed`。

`last_checked_at`、`last_updated_at`、`last_error` 和连续失败次数都存在状态数据库的严格表 `geodata_status` 里。每次启动会根据这些状态重新计算 `next_check_at`，并重新抽一次随机延迟；这个字段本身不存储。

每个资产的字段只存在内存里。重启后、下一次尝试之前，这些字段为 null，`verified` 为 false。

自动更新默认开启，每天本地时间 03:00（`0 3 * * *`）。把 `auto_update.enabled` 设成 `false` 就关掉了。cron 计划在上次记录的检查之后、表达式按系统本地时区给出的第一个时间执行；间隔计划则在上次检查之后过了一个间隔时执行，这种计划可能由 API 设置，也可能是沿用 cron 计划出现之前存下的记录。启动后从上次记录的检查时间继续计时。

不存在的本地时间会跳过；重复的时间只在第一次出现时触发。如果之后的时区变化让计划变得不可用，honk 在进入该状态时发一条 warning，不再安排未来的计划下载。失败退避仍然单独生效，所以 `next_check_at` 仍可能表示重试时间。`last_error` 继续描述最后一次实际的更新尝试。

满足以下任一条件时，第一次检查在启动后五分钟再加随机延迟执行：

- 上次检查距今已超过等待时间，或此后已经错过了 cron 表达式给出的时间。
- 上次检查时间晚于当前时间，也就是时钟曾经超前。
- 没有上次检查记录。

所以重启不会立刻触发下载；重启间隔比更新计划还短的主机，也仍会更新。`POST /geodata/update` 可以立即更新。

自动更新使用同一个 `geodata_update` 操作。自动更新执行期间，手动更新返回 `409 state_conflict`。

自动更新到期时如果已经有更新在执行，下次时间由那次更新的结果决定。每次计划检查都加 0–60 分钟的随机延迟。连续失败后先等 1 小时，之后每次失败加倍，但不会晚于下一次计划检查；失败次数在重启后保留。

成功后恢复正常计划。

### 内嵌 doona 来源

默认关闭的 `native-ui` 隐含启用 `native-api`。构建时内嵌以下两个版本：

| 版本 | 资产绝对目录 |
| --- | --- |
| 标准版 doona | `HONK_DOONA_DIR` |
| doona lite | `${HONK_DOONA_DIR}-lite`，忽略 `HONK_DOONA_DIR` 的末尾斜杠 |

两个目录都必须含 `index.html`。只需设置 `HONK_DOONA_DIR` 这一个环境变量。

| `.github/ci/pins.env` 中的固定项 | 值 |
| --- | --- |
| doona 版本 | `0.1.0-rc.10` |
| 提交 | `d620618db166a72e99c071fe06d8bedcf2bca705` |
| 压缩包校验和 | `DOONA_SHA256`、`DOONA_LITE_SHA256` |

在仓库根目录执行 `export HONK_DOONA_DIR=$(ci/fetch-doona.sh)`。脚本依次执行：

1. 从固定发布版本下载两种程序包。
2. 分别核对压缩包的校验和。
3. 将各压缩包解压到临时目录，并删除 `fonts/`。
4. 检查 `LICENSE`、`NOTICE`、`THIRD-PARTY-NOTICES.txt` 及 `NOTICE` 引用的全部 `LICENSES/` 文件。
5. 将标准版移入指定目录、将 lite 移入其 `-lite` 同级目录，然后只输出标准版目录。

未设置该变量时，`just lint` 与 `just test-ci` 自动执行脚本。

完整发布产物包含内嵌 UI，精简的 `-clash-api` 和 `-native-api` 产物不包含。二进制里内嵌两个版本各自的许可证（AGPL-3.0-only）和声明；每个完整发布压缩包也会在 `doona/` 和 `doona-lite/` 目录里附带这些文件。lite 版使用系统字体。

两个版本共用的 AGPL-3.0-only 源码，是 doona 标签 [`v0.1.0-rc.10`](https://github.com/Zakkaus/doona/tree/v0.1.0-rc.10)。发布流程会把 `doona-source-0.1.0-rc.10.tar.gz` 附加到正式标签发布和滚动 Debug 发布上。这个包由 `ci/fetch-doona.sh --source` 生成：先确认标签仍指向固定的提交，再执行 `git archive --format=tar --prefix=doona/ v0.1.0-rc.10 | gzip -n`，用 GNU gzip。

再分发 `native-ui` 二进制时，要保留声明，并按 AGPL-3.0 第 6 条允许的方式提供对应的源码。

复现时，把源码包解压到独立目录，用符合 `^22.13.0 || ^24.0.0 || >=26.0.0` 的 Node 和 `pnpm@11.15.1`。在解压后的源码目录里依次执行：

1. `pnpm install --frozen-lockfile`。
2. `pnpm build`。
3. `pnpm -C apps/lite build`。
4. `SOURCE_DATE_EPOCH=1793194168 pnpm package`。

这个时间戳是固定上游提交的时间。源码包里没有 Git 历史。需要安装 brotli，`PATH` 里必须是 GNU tar 和 GNU gzip；已验证的是 tar 1.35 和 gzip 1.15。

换成别的 gzip 实现，即使压缩的是同样的 tar 字节，也可能得到不同的包摘要。Cargo 构建只内嵌 `HONK_DOONA_DIR` 和它 `-lite` 同级目录里的文件，既不构建也不下载前端。这份源码的检查器是 `tools/conformance.mjs`。

实时 walk 是只读的，会跳过控制、诊断和缺少已观测 ID 的资源。基础契约和管理契约要分别核对，浏览器操作另外验收。模式检查通过，不等于完整的 UI、内核或部署矩阵都通过了。

字体、UI 安装与打包见 [doona 手册](https://daeuniverse.org/doona/)。

### 连接关闭、模式与数据面生命周期

单项 DELETE 的 `204` 表示已经确认对应的 owner 完成关闭，而不只是删掉了连接追踪记录：

| owner | 完成条件 |
| --- | --- |
| 精确 TCP UUID | 转发任务结束 |
| 精确 UDP token/generation/source view | 完成退役、后端确认，以及已通过 admission 的发送和回复的排空 |

共享 XUDP 只关闭当前视图，不关闭其他视图共用的 carrier，也不重放报文。

同一个 owner 还在连接追踪记录里时，并发或重复的关闭会共用同一个真实完成信号，也就是 `Pending`，并继承成功或 `Failed` 的结果。处于 `Closing` 或 `Failed` 状态的 owner 不会被报告成 `Gone` 或 404。ID 不存在，或捕获的 owner 已被别的 incarnation 替换时，仍然返回 `Gone` 或 404；不可关闭的非用户态 owner 返回 409；无法确认退役返回 503。

批量关闭只选取一次 `type=tcp|udp|all`、`src` 和 `mac` 的交集。单独指定 `mac` 就够；未指定 `type=tcp`、`type=udp`、`src` 或 `mac` 时必须带 `all=true`。它不会覆盖过滤条件，也不会放行畸形 MAC。不接受 `detail` 和 `limit`。匹配超过 1000 条（含不可关闭的记录）时先返回 413，一条连接都不关。

成功时返回实际的 `closed/skipped`。关闭选定集合之后新出现的连接不受影响。批量关闭里只要有一项退役无法确认，就等所有选定的连接处理完，再返回 503，`error.details` 带上 `closed/skipped` 计数；这些连接不会回滚。

DELETE 请求体必须为空。重复 `Idempotency-Key` 仍检查当前连接状态，不重放旧结果。

`GET /api/v1/x-honk/runtime/mode` 返回 `{mode,source,revision,writable,target}`。`source` 为 `config` 或 `runtime`。`target` 为 `null` 或 `{kind,id,name,available}`，显示名会遮蔽监听密钥。`resources.x-honk.runtime_mode.available` 表示可以读取，`writable` 表示引擎当前可接受写入。

`PUT` 接受 `mode`（`rule`、`direct` 或 `global`）和可选的 `target`，例如 `{"mode":"global","target":{"kind":"group","id":"<group_id>"}}`。选节点时用 `kind:"node"` 和节点 UUID。省略 `target` 或设为 `null` 时，Global 沿用有效的固定目标。此前没有固定目标时选第一个组，无组则选第一个节点。模式和目标经一次后端写入发布。写入失败时两者及修订号均保留。

| 状态码 | 含义 |
| --- | --- |
| 200 | GET 或 PUT 成功。HEAD 只返回 GET 的响应头。 |
| 404 `capability_not_supported` | 尚未安装模式控制器。 |
| 409 `state_conflict` | 引擎正在启动、排空、关停或已进入失败阶段，写入发生冲突。 |
| 422 `unsupported_value` | 模式或目标无效，或 Global 没有可用目标。 |
| 503 `temporarily_unavailable` | 命令通道已满或关闭、flags 未初始化、数据面不健康，或后端写入失败。 |

启用原生 API 时，模式和类型化目标由同一内存控制器维护，单独编入 `native-api` 即可使用。编入 Clash 时两种 API 共用该状态。启动时使用 `mode: "rule"`、`source: "config"` 与 `target: null`。显式配置激活（含 no-op）保留当前模式，按 ID 重新绑定 Global 目标。如果目标 ID 已不存在，则清除目标、回退至 Rule、递增版本并发送 `runtime.updated`。

provider 或网络刷新保留当前模式。如果刷新后 Global 目标消失，新流量按 fail-closed 处理，也就是拒绝转发，不会退回普通路由，也不会改投同名的替代者。原生 API 未启用时，保留原来的 Clash 缓存行为。

显式配置激活时，配置提交和模式发布是两个独立的结果。路由和配置已经提交、但后端写入模式失败时，记录器设置已经恢复成配置值，模式及其来源还保留着之前的值。控制面关闭 admission，报告 `committed-degraded`，操作失败。

可通过 `GET /api/v1/x-honk/runtime/mode` 和配置操作结果核对实际状态。`must` 和 `block` 始终为终局。

XDP 另以 `x-honk.xdp` 返回 capture owner 最新观测。摘要视图省略 `queues` 和 `truncated`；`detail=full` 包含全部 XDP 字段。Clash `GET /stats` 的 `xdp` 使用同一完整投影。尚未安装 XDP owner（包括 TC/TUN）时为 null；生产者不依赖任一 HTTP feature。每个 XDP 投影至多 64 KiB；`truncated: true` 表示只容纳了按准入设备/队列顺序排列的前若干项，`queue_count` 仍为全部已准入队列数。

`cross_worker_handoffs` 统计成功入队到其他 worker 的封装，不保证送达。`handoffs[目标][种类]` 按目标 worker（`0 <= 目标 < W`，不记录来源）和种类（0：需继续分类的入向包；1：Endpoint）拆分。为兼容旧格式，单 worker 仍返回目标 1 的全零行。`packets`、`l3_bytes` 是入队成功的包数与 L3 字节；`refused`、`refused_l3_bytes` 是共享 cell 用尽或目标队列未接纳的包数与 L3 字节。均不含 L2、设备元数据或本地处理的包；统计的是交接次数，不是 TCP 应用字节或去重包数。只在同一次捕获内比较差值。`dispatch_dropped` 统计归属选择因内存不足而失败的包；目标队列已满的情况计入 `handoffs`。

`handoff_edges[目标][种类]` 按实际目标将拒绝拆为 `no_cell`、`mailbox_full` 和 `mailbox_closed`。`received` 只表示正常出队，不代表处理成功；`close_drained` 表示关闭时排空丢弃。实时计数与各 worker 采样并不同步，等生产者停止且队列排空后再对账。

`worker_edges[worker]` 返回十进制字符串累计值。采样沿用就绪、服务轮次内每秒至多一次和正常关闭前的时点，GET 不触发刷新。

- `ingress` 按 IP 协议区分本地尝试、跨 worker 尝试和入队成功。分片在重组前单独统计。RX 和邮箱的 `WouldBlock`、`OutOfMemory` 可与尝试次数重叠。
- `tx.control` 和 `tx.bulk` 区分首次产出、生产者发布、缺少对端、端口压力和作用域预留失败。`idle` 表示已有预留但单包拉取无输出。`burst_empty_or_short_cancelled` 统计退回的未用预留帧数，不是批次数。
- `epoll` 统计睡眠中止和按最早截止时间分类的实际等待，不含非阻塞探测。`driver_due` 表示已到期。若同时返回多个就绪描述符，优先记为 eventfd 唤醒。
- `direct_udp` 汇总本地反应器，无此反应器时为 null。`send_batches` 和 `submitted_packets` 分别统计套接字接受的批次和数据报数。epoll 在系统调用返回时计数，`io_uring` 在成功完成时计数。尚未完成或失败的发送不计入。`gso_batches` 和 `gso_packets` 只统计成功的多数据报 `UDP_SEGMENT` 发送。GSO 被拒后回退的普通发送只计入发送总数。

完整视图的 `queues[].port` 在首次采样前为 null。`counters` 区分 TX 描述符与已发布包数。`port.counters.rx_oversize_drops` 以十进制字符串表示因长度超过物理 MTU 加 22 字节而丢弃的完整有效 RX 包数，按包而非描述符计数。`wakeups` 按调用点和 RX/TX 区分检查、标志置位、系统调用、门控抑制和暂态错误。

`ownership_dir_full`、`udp_reply_queue_full`、`remote_backpressure` 分别反映 TCP 归属登记、UDP 回包准入和远端 TCP 缓冲的压力，不能当成丢包数。`direct_attach_fallback` 统计 Direct 未接入后尝试改用 Remote 的次数，其中未能绑定 Remote 的计入 `direct_attach_fallback_failed`。摘要与完整视图均使用十进制字符串；交接和 Direct 回退计数到上限后不再增长。

`dns_projection_state` 区分 `disabled_by_config`、`inactive_no_domain_rules`、`staged_closed`、`active_tcp_udp`、`degraded_fallback`（原因见 `dns_projection_reason`）和 `closed`。`would_pass_dns` 统计影子判定，不是原生流量。`dns_projection_counters` 含采样 bank 的 `bank_id`、`inserted`、`memory_bytes`、`reclaim_errors`、`reclaimed`、`renewals`、`revocations`、`saturated`、`saturation_rotations`、`scanned` 和 `skipped`；`revocations` 仅统计策略撤销，`renewals` 和 `saturation_rotations` 分别统计续期和满表压力轮转。不导出域名或 IP。

摘要和完整视图的 `notrack_observed` 都是布尔值。它表示本次捕获曾观测到规则，不表示流量命中或投影已回退；一旦为 `true`，重载也不会清除。

`dns_decisions` 是本次捕获累计计数的低频采样。`pass_dns_d1` 计首次原生授权；`pass_dns_d1_pending_retry` 计命中 conntrack 前仍获授权的包。两者都不含 CT 命中，也不证明已送达。`drop_native_pending_conflict` 计已有 pending 但无法重新授权而丢弃的包；`dns_native_pending_capped` 是原生名额已满，不等于丢包。`drop_hold_contention`、`drop_hold_unavailable`、`hold_guard_release_failed` 分别表示同键竞争未决、归属保护资源不可用、已持有的 guard 释放失败。`hold_insert_failed` 统计 pending hold 表插入失败后丢弃的包；Host TCP 的 `host_direct_tcp_insert_failed` 统计 TCP 归属登记插入失败的次数。计数以十进制字符串表示，null 表示未取得读数，不是零。
`hold_retire_failed` 独立记录 pending 清理或计费失败；已确认的 CT 放行不是原生名额已归还的证据。

对 XDP Host，`host_meta_insert_failed` 计 Endpoint 元数据发布被拒的次数。`host_direct_unrecorded` 计当前策略已明确判为 Direct、但因表满不能记录新 UDP 归属的包，不是建连成功数。`host_late_packet` 计私有 TUN 因准入时间戳缺失、无效、来自未来或已超过 30 秒而拒绝的输入，不表示 TCP 空闲超时或网卡丢包。

每队列保留真实 `namespace_cookie`、`attachment_generation`、`ifindex`、`queue_id`、实际 `mode`（`copy` 或 `zerocopy`）、`ring_capacity` 以及 RX/control/bulk frame 容量。一个物理队列可服务多个逻辑 realm。`sequence`、`attempted_at_unix_ms` 和 `last_success_at_unix_ms` 分别标识采样次数、最近尝试与最近成功的 socket 读取；时间为十进制 Unix 毫秒字符串，所有完整宽度整数均为十进制字符串，序列和错误计数饱和。`socket` 保存六项原始累计 XDP_STATISTICS：`rx_dropped`、`rx_invalid_descs`、`tx_invalid_descs`、`rx_ring_full`、`rx_fill_ring_empty_descs`、`tx_ring_empty_descs`。`rings` 保存 `rx`、`tx`、`fill`、`cq` 的原始 u32 `producer`/`consumer` 索引；索引会回绕，单位为 descriptor，不是包数。

采样不受 DEBUG 过滤影响，只在既有 owner turn 中至多每秒执行一次，正常 socket 关闭前另取最终样本。不增加空闲 timer，安静队列可能保留较旧样本。Socket、ring、各队列均顺序读取，不是跨计数器/ring/队列的原子快照。`socket_available: false` 且 `socket: null` 表示尚未观测或不可用，不表示零丢包；尝试失败后 `socket_error` 为 `statistics_unavailable`，`socket_errno` 有值时保留数字 errno，即使错误无 errno 也增加 `socket_read_errors`。失败可保留旧 `last_success_at_unix_ms`，但不会将旧成功计数冒充本次数据。统计读取失败不终止 capture。`rx_fill_ring_empty_descs` 是内核空 FILL 事件，不是丢包率；当前 FILL 有内容不能否定历史饥饿。不会相加为总丢包，也不推导速率或增量。

生命周期从真实激活前的 `starting` 进入 `active`；关闭 capture admission 后为 `closing`，完成 socket 拆除后为 `closed`，失败且保留 capture 所有权/UMEM 时为终态 `failed_retained`。终态不再改变生命周期；策略重载保留同一 attachment 身份和计数。HTTP 只读保留值，不读取 socket、不推进序列、不重置计数，也不改变 polling/admission。诊断读者在持有观测期间保留其内存计费，不持有 Port、FD 或包 lease。

`GET /datapath` 和运行时里的数据面摘要都使用后端的程序、挂接、路由和 admission 观测，不按配置的接口去猜。Mock 报告 `disabled` 和 `none`。真实观测是 `partial`，没有验证过的事实保留未知值或 `null`，路由 generation 的身份独立于运行时 generation。知道映射容量不等于知道占用量。hook 已挂接也不说明 admission 已经开启，也不声明 `full_transparency`。

`GET /datapath` 返回 `{observed_at,kind,state,visibility,ebpf,errors,x-honk}`。`kind` 不是 `ebpf` 时 `ebpf` 为 `null`；只有 `kind:"userspace"` 才有 `x-honk.routing`。`detail=full` 增加 `ebpf.attachments` 与 `ebpf.maps`，默认的 `summary` 省略二者。

`kind:"userspace"`（PacketUserspace）在数据面不健康或观测出错时报告 `degraded`；否则准入关闭为 `disabled`，准入开放且已验证路由代次为 `active`，证据不足为 `unknown`。`GET /datapath` 另有 `x-honk.routing.{state,generation_id}`。

Linux 普通 TUN 运行时，`GET /api/v1/datapath` 的两种视图都包含 `x-honk.tun.queues`。每个队列各占一行，包含 `queue_id`（从 0 到 `queues - 1`）、`udp_io_backend`（默认 `epoll`，显式设置 `HONK_UDP_IO_BACKEND=io_uring` 时可为 `io_uring`）、`epoll` 等待计数和 `direct_udp` 提交与重试计数（可为 null）。计数均为十进制字符串。各线程在启动和退出时采样，运行期间每秒最多采样一次，不设置空闲定时器。停止后移除 `x-honk.tun`；TUN 和裸 TUN 的 `x-honk.tun_write_pressure_drops` 仍是独立的十进制计数。

仅嵌入式裸 TUN 的 `GET /api/v1/datapath` 返回 `x-honk.tcp_admission`（默认、`summary` 和 `full` 一致）。`pre_accept_capacity_drops` 统计因容量不足在 SYN-ACK 前静默丢弃的新 SYN；`post_accept_budget_aborts` 统计准入后因本地必要资源预留失败而中止的连接。两项均为累计的 `UInt64` 十进制字符串，不含地址或 UID，降级成功不计数。`EmbeddedEngine::tcp_admission()` 读取同源计数，同一控制面重启隧道不清零。当 TUN 或嵌入式裸 TUN 处于活跃状态且 `kind:"userspace"` 时，`x-honk.tun_write_pressure_drops` 同样以 `UInt64` 十进制字符串报告累计的 `ENOBUFS`/`ENOMEM` TUN 写入丢包。

| 字段 | 取值 |
| --- | --- |
| `kind` | `ebpf`、`userspace`、`mock`、`unknown` |
| `state` | `active`、`degraded`、`detached`、`disabled`、`unknown` |
| `visibility` | `ebpf` 和 `userspace` 为 `partial`，其他为 `none` |
| `ebpf` | `backend: "real"`、`programs`、`hooks`、`routing`、`health`、可空的 `last_error`、`checked_at` |
| `ebpf.programs` | `loaded`、`not_loaded`、`error`、`unknown` |
| `ebpf.hooks` | `attached`、`detached`、`partially_attached`、`unknown` |
| `ebpf.routing` | `state`（`published`、`not_published`、`error`、`unknown`）、形如 `<instance>:datapath:<n>` 的可空 `generation_id`、为 `null` 的 `epoch` |
| `ebpf.health` | `healthy`、`degraded`、`unknown` |
| `ebpf.attachments[]` | `name`、`kind: "interface"`、`interface`、`direction`（`ingress` 或 `egress`）、`state`（`attached`、`detached`、`error`、`unknown`） |
| `ebpf.maps` | `state`（`partial`、`error`、`unknown`）与 `conn_state`：`null` 或 `{occupancy,capacity,occupancy_known}` |

`errors[]` 为 `{code,message}`，`code` 取 `program_observation_failed`、`hook_observation_incomplete`、`routing_observation_failed`、`admission_observation_failed`、`map_observation_failed` 或 `observation_limit_reached`。

关闭时间没有硬上限。abort async 的外层不会取消已经开始执行的 blocking 工作。StateTick 维护的 owner 超过名义停止期限后，honk 会记一条 warning，然后继续等真实的 SQLite 工作结束。

凭据的 KDF 和数据库工作、以及已经开始的系统解析和 NSS，同样会等到真实结束。可选的[业务连接宽限等待](./global.md#关闭)不允许在清理阶段超期时丢掉 owner，来声称关闭成功。

原生 HTTP 自己另有五秒的 graceful drain；上面这些阻塞等待结束之前，总退出时间还可能被拉长。见[终止所有权](../design/control-plane.md#终止所有权)。

## 启用与认证

只有 `experimental.clash_api.external_controller` 非空，且二进制包含默认启用的 `clash-api` feature 时，API 服务才会启动。控制器地址必须是 `127.0.0.1:9090` 或 `[::1]:9090` 这样的数字 socket 地址，不能写 DNS 主机名。写成 `:port` 会绑定到 `0.0.0.0:port`。

无效地址只会写入日志，不会停止引擎。

当 `experimental.clash_api.secret` 非空时，API 请求必须携带：

```http
Authorization: Bearer <secret>
```

WebSocket 升级也可以改用 `?token=<percent-encoded-secret>`。honk 会先对 token 做百分号解码，再精确比较。查询参数里的 token 认证只适用于 WebSocket 升级；普通 HTTP 请求要用 Bearer header。

header 必须精确是 `Bearer ` 加凭据，大小写一致，中间只有一个空格。WebSocket 升级带了非空 `token` 时只检查 `token`，不检查 header，所以 `token` 写错时，即使 header 是对的也会失败。失败返回 `401 {"message":"Unauthorized"}`。

`secret` 为空时关闭认证。`/ui` 静态目录不经过 API 认证层。

API 自身不提供 TLS。请把它绑定到 localhost，或在前面放一个 TLS 反向代理；如果有不可信的客户端能访问 listener，必须设置足够强的 `secret`。

Clash listener 允许任意 CORS 来源，没有原生 API 那样的 Host 和 Origin 检查。

随附的 `config.dae` 绑定的是 `127.0.0.1:9090`。如果控制器地址不是 loopback、`secret` 又为空，启动会发一条 warning，但仍然允许监听；这时不管有没有配防火墙，通配地址和已分配的接口地址都适用。

## endpoint 表

下表与 `crates/honk-core/src/clash_api.rs` 中的 router 一致。

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| GET | `/` | 返回 Clash hello 文档；启用外部 UI 托管时，将非 JSON 客户端重定向到 `/ui/`。 |
| GET | `/version` | 返回 `honk <build-version>`（包含发布标签，与 CLI 共用构建版本）及 Clash premium/meta capability 标志。 |
| GET | `/configs` | 返回当前模式、已实现的 Clash 兼容配置快照，以及 `honk-diagnostics` 下当前配置的安全诊断。 |
| PUT | `/configs` | 兼容性 no-op；接受请求并返回 `204 No Content`。 |
| PATCH | `/configs` | 将 `mode` 设为 `Rule`、`Global` 或 `Direct`；匹配不区分大小写。 |
| GET | `/proxies` | 返回所有节点和组，以及合成的 `GLOBAL` Selector。 |
| GET | `/proxies/{name}` | 返回一个节点、组或 `GLOBAL` Selector。 |
| PUT | `/proxies/{name}` | 用 `{"name":"member"}` 选择 Selector 组的直接成员；也可修改合成的 `GLOBAL` Selector。包括 Score 在内的自动组会拒绝写入。 |
| GET | `/proxies/{name}/delay` | 使用调用方的 `?url=`，对节点或组执行按需代理延迟测试。已预热的传输会复用；每个尚未预热的可复用 session 或 QUIC 客户端都会先在临时运行时中预热，再开始计时。 |
| GET | `/group/{name}/delay` | 使用调用方的 `?url=` 测试全部组成员，最多并发 `URLTEST_MAX_CONCURRENT`（32）次代理拨号，受当前代拨号上限约束，并以相同计时语义返回成功成员的延迟。 |
| GET | `/rules` | 每条路由返回一行。简单 matcher 使用原生 Clash rule type；组合、取反和 `must` 规则使用 `complex`，并保留完整 dae 语句。 |
| GET | `/connections` | 返回连接快照；WebSocket 升级后改为推送快照。 |
| DELETE | `/connections` | 关闭所有已追踪连接。 |
| DELETE | `/connections/{id}` | 关闭一个已追踪连接。 |
| GET | `/traffic` | 通过 WebSocket 或分块 JSON 行推送每秒流量。 |
| GET | `/memory` | 通过 WebSocket 或分块 JSON 行推送进程 RSS。 |
| GET | `/stats` | 返回下文所述的用户态出站、ready 池、热资源、Score 选路原因和 UDP 快照。 |
| GET | `/logs` | 通过 WebSocket 或分块 JSON 行推送 tracing 事件；所有订阅者共用一个 256 槽位的广播队列，`?level=` 默认为 `info`。 |
| GET | `/dns/query` | 经 honk DNS 解析 `?name=` 并返回 DoH 风格 JSON；`?type=` 默认为 `A`。 |
| POST | `/cache/fakeip/flush` | 兼容性 no-op，返回 204；没有持久化 FakeIP 映射可清除。 |
| POST | `/cache/dns/flush` | 清除存活 DNS 缓存及其持久化 DNS 状态。 |
| GET | `/providers/proxies` | 将非空组暴露为 Clash proxy provider。每个 provider 是一个代理组，不是订阅；订阅状态见 [Provider 观测与刷新](#provider-观测与刷新)。 |
| GET | `/providers/rules` | 返回当前空桩文档 `{"providers":[]}`。 |
| GET | `/ui`, `/ui/*` | 将 `/ui` 重定向到 `/ui/`，并提供已配置的外部 UI 目录。 |

普通 HTTP GET 下，`/traffic`、`/memory` 和 `/logs` 每行发一个 JSON 文档。`/logs` 只在有订阅者时才开启动态的 `tracing` 事件过滤；没有订阅者时，Clash 日志层不格式化事件。每个订阅者的级别过滤发生在共享队列之后。

订阅者落后时会跳过被覆盖的事件，且不会收到事件丢失标记。

`GET /` 返回 `{"hello":"clash"}`；启用外部 UI 且 `Accept` 不含 `application/json` 时，返回指向 `/ui/` 的 302。`/ui` 以 301 重定向。`GET /version` 返回：

```json
{"version":"honk <build-version>","premium":true,"meta":true}
```

`GET /configs` 还返回 `mode-list: ["Rule","Global","Direct"]`、值为 0 的 `port`、`socks-port` 与 `mixed-port`、`allow-lan: false`、`bind-address: "*"` 和配置的 `log-level`。未配置 `datapath.tun` 时，`ipv6` 为 true，`tun` 为 `{"enable":false}`。配置了 TUN 时，只有设置了 `address6` 才令 `ipv6` 为 true，`tun` 为 `{"enable":true,"device":"<name>","mtu":<mtu>,"stack":"honk"}`；这些字段报告已接受的配置，不是运行时健康状态。

`GET /proxies` 返回 `{"proxies":{"<name>":<document>}}`；`GET /proxies/{name}` 返回单个文档。节点文档含 `name`、`type`、`udp: true`、`alive` 与 `history`。组文档含 `name`、`type`、成员名列表 `all`、TCP 选择 `now` 与 `history`；Score 另含 `scoreVerification`。`GLOBAL` 含 `type: "selector"`、`all` 与 `now`，没有 `history`。

节点 `type` 为 `Shadowsocks`、`Trojan`、`Vmess`、`Vless`、`Socks5`、`Hysteria2`、`Tuic`、`Juicity`、`AnyTLS`、`WireGuard`、`Chain`、`Direct` 或 `Reject`，其中 `Reject` 对应 `block`。组 `type` 为 `selector`、`url_test`、`load_balance` 或 `fallback`；Score 报告为 `url_test`。`history` 条目为 `{time,delay}`，取最近一次真实 TCP IPv4 测量。

`alive` 表示已测的 TCP 地址族中至少一个存活，或两个地址族都还没有结果。未测的地址族不能掩盖失败。死亡节点仍可能保留 `history`。`Chain` 按链自身的 ID 判断，不汇总各跳。`Direct` 和 `Reject` 同样按自身 ID 判断，内建 direct 和 block 不因失败被判死。提供者条目取代表叶节点的状态，组和 `GLOBAL` 不含 `alive`。

`GET /rules` 返回 `{"rules":[{"type","payload","proxy"}]}`，由配置的路由规则生成，不含原生规则 ID，也没有 fallback 行。

`GET /connections` 返回 `{downloadTotal,uploadTotal,connections,memory}`。两个总量是当前各行之和，`memory` 是进程 RSS 字节数。每行为 `{id,metadata,upload,download,start,chains,rule,rulePayload}`。`metadata` 含 `network`、`type`、字符串形式的 `sourceIP`、`destinationIP`、`sourcePort` 与 `destinationPort`、`host`、`dnsMode: "normal"`、`process` 与 `processPath`；未知值为 `""`。`chains` 从拨号的节点倒推到规则的目标：先是节点，再是选中它的各层组。[链式节点](./nodes.md#链式节点)前面先列出它的各跳，出口在前。经组 [`exit`](./groups.md#出口) 的路由同样列出各跳，从最外层出口一直到叶节点。

WebSocket 连接上，`?interval=` 设置推送间隔，单位毫秒，默认 1000。它会向上取整到 100、200、500、1000、2000、5000、10000、30000 或 60000，最大 60000。

`DELETE /connections/{id}` 在连接已关闭或 ID 未知时返回 204，无法关闭时返回 409，关闭失败时返回 503。`DELETE /connections` 返回 204，任一关闭失败时返回 503。两者都没有响应体。

`/traffic` 帧为 `{"up":<bytes>,"down":<bytes>}`，即上一帧以来的字节数。`/memory` 帧为 `{"inuse":<rss-bytes>,"oslimit":0}`；无法读取 RSS 时 `inuse` 为 0。

`/logs?level=` 接受 `trace`、`debug`、`info`、`warn`、`warning` 或 `error`，不区分大小写；其他值返回 `400 {"message":"invalid log level"}`。帧为 `{"type":"<level>","payload":"<text>"}`。

`GET /dns/query` 接受 `name` 和 `type`。`type` 可以是 `A`、`NS`、`CNAME`、`SOA`、`PTR`、`MX`、`TXT`、`AAAA`、`SRV`、`SVCB`、`HTTPS`、`CAA` 这些名称，不区分大小写，也可以是数字。缺少名称或类型无效时返回 400。响应是数字类型的 DoH JSON：

```json
{"Status":0,"Question":[{"name":"example.com","type":1}],"Answer":[{"name":"example.com.","type":1,"TTL":60,"data":"192.0.2.1"}]}
```

解析失败时仍返回 200，`Status` 为 2，`Answer` 为空。

`GET /providers/proxies` 返回 `{"providers":{"<group>":{"name","type":"Proxy","vehicleType":"Compatible","updatedAt":null,"proxies":[...]}}}`，每个代理为节点文档。

### `/configs` 中的诊断信息

`GET /configs` 保留现有的 Clash 字段，另外新增 `honk-diagnostics`。配置项和诊断信息来自同一份已提交的配置快照。启动时只发布通过 admission 的文件诊断和订阅诊断。reload 失败或订阅刷新被拒绝时，当前诊断列表保持不变；接口不缓存最近一次失败的尝试。

有效配置没变的成功 reload，可以替换诊断信息而不递增 `generation`。订阅刷新通过授权和 admission 检查之后，只替换这个订阅的诊断，即使节点没变也一样；静态文件和其他订阅的诊断保持不变。

库调用方要传给 `ControlPlane::reload_runtime_config(config, diagnostics)` 一个 `DiagnosticBuckets`，分别保存静态配置和订阅正文的诊断。程序里构造、没有诊断的输入用 `DiagnosticBuckets::default()`。`merge_subscription_nodes(provider, nodes, diagnostics)` 接收这个订阅的诊断向量，也支持已通过 admission 但没有 worker 声明的订阅。

完整配置替换会移入候选配置的全部诊断来源信息；订阅替换只影响对应的订阅。SIGHUP 只保留重建候选配置时实际沿用的那些订阅正文的诊断。自动生成的拓扑和 ECS 更新保留原输入的来源。

所有修改都沿用配置写锁的发布屏障：先拿配置锁，再拿诊断锁。

完整替换的载荷里，provider bucket 必须用唯一的 UUID。出现重复 UUID 时，整个 reload 会在发布前被拒绝，即使有效配置没变也一样；当前配置和诊断都保持不变。

| 字段 | 含义 |
| --- | --- |
| `honk-diagnostics.generation` | 当前配置的 `generation`；启动时为 `0`。 |
| `honk-diagnostics.sources` | 保留的诊断所引用的来源及这些来源的祖先，仅包含元数据。 |
| `sources[].id` | 本次快照内的不透明数字来源标识，供 `diagnostics[].source` 引用。 |
| `sources[].ordinal` | 来源在单次解析尝试的来源表中的原始序号，从 `0` 开始。 |
| `sources[].parent` | 父来源的 `id`；根来源为 `null`。 |
| `honk-diagnostics.diagnostics` | 当前配置和已通过 admission 的订阅保留的安全诊断。 |
| `diagnostics[].code` | 稳定的诊断代码。 |
| `diagnostics[].severity` | 小写严重级别：`info`、`warning` 或 `error`。 |
| `diagnostics[].source` | 对应的 `sources[].id`。 |
| `diagnostics[].span` | 从 `0` 开始的字节范围 `{start, end}`，不含 `end`；未知时为 `null`。 |
| `diagnostics[].line` | 原始文本中的行号；未知时为 `null`。 |
| `diagnostics[].byte_column` | 按字节计数的列号；未知时为 `null`。 |
| `diagnostics[].setting` | 含原始条目序号的固定配置字段路径，不含用户提供的名称。 |
| `diagnostics[].value` | 安全值表示；私有值经过遮蔽。 |
| `diagnostics[].message` | 静态诊断消息。 |
| `diagnostics[].entry_index` | 原始条目序号；未知时为 `null`。 |
| `diagnostics[].related_indices` | 相关原始条目的序号。 |
| `diagnostics[].terminal` | 该诊断是否表示本次尝试的终止错误。 |

配置的 `generation` 与当前 DNS 运行时一致。来源标识只在本次快照内有效，不是文件
系统标识。来源的排列顺序是：先静态文件，再按配置里的订阅声明顺序，最后按保留
bucket 的顺序列出已通过 admission 的非 worker 订阅；各来源表内部保留原始顺序。只
列出诊断引用到的来源及其祖先，不导出文件路径、原始输入、凭据、订阅名称或订阅 ID。

### 延迟测量

两个接口使用上表所列的 URL 参数与并发上限。

两个延迟接口都接受以毫秒计的 `timeout`；省略或为 0 时为 15000。示例：`GET /proxies/edge/delay?url=https%3A%2F%2Fexample.com%2Fgenerate_204&timeout=5000`。

延迟测试用规范的 HTTP 检查目标解码器。HEAD 保留原始路径和查询串，点段和只有查询串的 `/?query` 也算在内；authority 会去掉凭据和默认端口；片段不会发送。它和周期健康检查共用 HTTP 实现，报告第二轮请求的热路径 RTT，不含代理拨号、目标 TLS 和第一轮请求。HTTPS 会验证证书，协商 HTTP/2 或 HTTP/1.1，并禁用服务器 push。

两轮最终响应的解码状态都必须是有效的 200–499。第二轮传输失败或超时时，可以退回已经验证过的第一轮样本。HTTP/1 的部分响应即使超时也不回退；正常的 HTTP/2 GOAWAY 则可以回退。

每轮 HTTP/1 的临时响应 header 和最终响应 header 累计上限是 16 KiB，HTTP/2 的响应 header 列表上限也是 16 KiB。会话预热、拨号、目标 TLS、HTTP/2 启动和每轮请求各自使用阶段预算。普通可复用节点尚未预热时，使用带清理守卫的临时运行时，结束后关闭。Clash 延迟测试、旧版 URLTest 和周期 HTTP 健康检查借用当前代中已准入的链，因而可能复用实体入口的现有会话。原生接口使用自己的私有运行时，见[有界探测](#有界探测)。

链式节点的 TCP IPv4 健康状态已判为失活时，Clash 延迟测试可在连续两次探测成功后恢复该地址族的健康状态。

HTTP/2 驱动任务在完成或取消后释放，因此组扫描不会为每个已测试节点留下新的常驻可复用运行时。

重载前已接纳的测量仍可返回结果。已登记节点只有在健康登记和实际拨号路径都未变时才更新健康历史。对未登记的普通节点，`/proxies/{name}/delay` 成功后只更新 Clash 显示的历史，不改变健康状态或 Score。只要同一物理节点始终未登记，无关重载会保留它的样本，进行中的手测仍可写入结果。单节点失败返回 `503`；组测量省略失败成员。手动测试失败不会增加真实拨号的连续失败次数。

`/proxies/{name}/delay` 返回 `{"delay":12}`；`/group/{name}/delay` 返回 `{"<member>":12,...}`。延迟以毫秒计，上限 65535。只有原组管理器仍在使用时，这两个接口才可能根据测量结果重新选择 URLTest 成员。

按需延迟测试既不是业务结果，也不是可参与比较的 Score 探测轮次。

两个延迟接口都会一直持有已接纳的任务，直到测量清理结束，即使 HTTP 客户端已经断开。owner 接纳失败时返回 `503`，这个响应会区分容量耗尽、检查已停止和 worker 失败。

QUIC 探测超时或等待正常关闭都属于测量结果，不是健康检查任务失败。探测在调用方任务内驱动握手和限时关闭，关闭宽限期不计入延迟。

真正的受管 worker 失败，仍然会关闭健康检查的接纳。

### Score 代理组表示

Clash 将 Score 显示为自动的 `type: "url_test"`。`all` 仅列直接成员标签，`now` 取聚合 TCP 选择；拒绝 `PUT /proxies/{name}`。此视图和 `/stats` 不增加原生 Score 详情字段；`/connections` 保留既有目的地元数据。

## 模式与 Selector 修改

`PATCH /configs` 不看 `Content-Type`，直接按 JSON 解析请求体，只处理字符串 `mode`。没有该字段时返回 204，不做修改。JSON 无效或模式未知时返回 400，模式切换失败时返回 500 或 503。例如：

```json
{"mode":"Global"}
```

模式更新走 `DatapathFlagsHandle`。它是 shared mode 和 `DATAPATH_FLAGS_MAP` 唯一的串行化 writer，所以模式修改会和 reload 的 NFQUEUE fence、reopen、disable 操作原子地组合，不会重新发布过期的就绪状态 bit。

由规则派生的 feature bit 属于不可变的路由 policy descriptor。原生 API 未启用时，启用缓存数据库会保存规范化的模式。原生 API 启用后，两种 API 共用一种临时模式：不恢复，不持久化，显式配置激活时仅在 Global 目标 ID 消失后回退至 Rule。

`PUT /proxies/{name}` 不要求特定的 `Content-Type`。对已配置的 Selector，目标必须是直接成员的标签；只能通过嵌套组到达的叶节点不是直接成员。

写入会同时原子地设置 TCP 和 UDP，Clash 的 `now` 只显示 TCP。原生 API 可以分别设置两种网络。有效变更通过共用的 `control/reload` owner 发布；状态缓存可用时，默认分别持久化网络选择。

只有显式设置 `experimental.cache_file.enabled: false` 才会关闭；省略这个设置仍然保留持久化。`interrupt_connections` 会按建立时捕获的组路径和发生变化的网络，关闭对应的精确 TCP/UDP owner，并等待确认，不再只是删掉 tracker。选择没有变化时不会触发中断。

URLTest、LoadBalance、Fallback 和 Score 都拒绝手动选择。

`GLOBAL` 是合成的 Selector，但它的 `all` 里每个成员都是具体的已配置组或节点，也都有对应的顶层 proxy 文档。`PUT /proxies/GLOBAL` 只接受这些名称，并通过同一个 `DatapathFlagsHandle` 更新。原生 API 未启用时，缓存数据库以 `GLOBAL` 为 key 保存选择；空值、已移除、未知和旧的虚拟选择都会退回第一个具体成员。

原生 API 启用时，保留共用的稳定目标身份，不持久化；目标消失时，不会自动改投同名对象或其他成员。

## 外部 UI hosting

设置 `experimental.clash_api.external_ui` 可以提供一个静态控制面板目录。目录缺失或为空时，honk 会在后台下载 ZIP；启动不会等它，文件可用之前静态路由返回 `404`。`assets.ui.url` 会替换内置的 zashboard URL，`HONK_UI_DOWNLOAD_URL` 则保持最高的覆盖优先级。

每次下载请求连同重定向在内只接受 HTTP(S)，最多跟随五次重定向，下载的 ZIP 正文上限 128 MiB；解压上限同样是 128 MiB 和 10,000 项。允许从 HTTPS 降级到 HTTP，也允许 URL 直接写 IP 地址；每一跳都遵循路由或 `assets.ui.route`、`assets.route` 里生效的出口。

`assets.ui.route` 优先于 `assets.route`，对初始请求和每次重定向都适用。`direct` 走直连的 HTTP 客户端，组名则强制经过选中的出站叶节点。没有配置出口时，每个 URL 都遵循 honk 当前的流量路由决策：`direct` 走直连客户端，`block` 中止下载，代理结果则经过选中的出站叶节点。

凡是直连或经代理、且实际经过 Score 组的 HTTP 请求，都会向路径上经过的 Score 组报告真实的 host 或 IP、端口、建立、首响应、字节和终态。其他路径不会创建评分 reporter 或 cell。建立的记录点在连接和 TLS 准备完成之后、发出 HTTP 请求之前。

首响应仍然由实际响应触发。共享 HTTP 错误会保留原始的 typed cause：目标故障归因于目标，typed carrier 故障即使在建立之后也仍然归因于 node。下载或解压失败只写日志，不会停掉引擎。

## `GET /stats`

`GET /stats` 是用户态快照，而不是 eBPF `OUTBOUND_STATS` map，也不暴露该 map 的报文计数器。固定 DNS、TCP、UDP 和 NFQUEUE 模式不创建动态的逐节点标签。

```text
{
  outbounds: [{ name, totalConns, activeConns, upload, download, errors }],
  xdp: null | { state, state_changed_at_unix_ms, queue_count, cross_worker_handoffs, handoffs, handoff_edges, worker_edges, dispatch_dropped, notrack_observed, ownership_dir_full, udp_reply_queue_full, remote_backpressure, direct_attach_fallback, direct_attach_fallback_failed, dns_projection_state, dns_projection_reason, would_pass_dns, dns_decisions, dns_projection_counters, truncated, queues },
  pool: { readyHits, readyMisses, entries },
  dns: {
    exchange_budget_exceeded, parallel_loser_cancelled, fallback_hedged,
    persistence_oversize_dropped, swr_refresh_dropped, swr_refresh_failed,
    node_host_lookup_failed, cache_bypassed, projection_suppressed,
    socketAdmission: { refused, timeouts },
    proxyAdmission: { timeouts },
    pressure: { retiredUdpPools, retiredTransports }
  },
  quic: {
    activeConnections, srttUs, cwndBytes, flowReceivedBytes, flowSentBytes,
    receiveWindowBytes, receiveWindowAvailableBytes, streamReceiveWindowBytes,
    sendWindowBytes, sendWindowAvailableBytes, lossRatePpm, sentPackets,
    ackFrames, lostPackets,
    sentPlpmtudProbes, lostPlpmtudProbes, currentMtu, blackHoles,
    congestionEvents, txBytes, rxBytes, txDatagrams, rxDatagrams, txIos, rxIos,
    transportTxWouldBlock, transportTxDrops, transportRxDrops, sessionRxDrops,
    sendTimeouts, pathStalls
  },
  warm: {
    nodes: { preconnect, health, udp, selector, traffic },
    sessions: { anytls, vless, tuic, juicity, hysteria2 }
  },
  tcp: {
    activeFlows, limit, capacity: { rejected }
  },
  score: {
    groups: [{ name, tcp: R, udp: R, verification: { tcp: V, udp: V }, budget: { tcp: B, udp: B } }],
    businessStarts,
    cache: {
      exactCells, aggregateCells, exactEvictions, aggregateEvictions,
      comparisonCells, comparisonLogicalBytes, comparisonLogicalCapacity,
      comparisonEvictions, comparisonExpired, comparisonRejected
    }
  },
  udp: {
    endpoint: { hits, misses },
    latency: {
      route: H, dial: H, replyReady: H, firstSend: H, firstReply: H
    },
    capacity: { rejected },
    slowPermit: { accepted, rejected, closed },
    queue: { accepted, full, flowFull, globalPayloadFull, closed },
    firstSend: { failures },
    stagger: { attempts, winners, cancellations },
    warm: { attempts, successes, failures },
    nfqueue: {
      received, activeFlows, kernelQueueDepth, kernelStatsAvailable,
      kernelStatsReadErrors, kernelDropped, kernelUserDropped, heldPackets,
      heldPeak, socketReceiveBufferBytes, actorQueueFull, correlatorFull,
      actorQueueDepth, actorQueuedBytes, actorOldestAgeNanos, directAccepted,
      proxyCopied, proxyDropped, block, cancel, drop, tokenMismatch,
      tokenExhaustion, tokenRollovers, verdictErrors, receiptToVerdict: H
    }
  }
}
H = { count, sumNanos, buckets }  // buckets has 64 fixed log2 slots
R = {
  coldExplore, periodicExplore, reliabilityWinner, performanceWinner,
  incumbentHeld, insufficientEvidenceHeld, directionalTradeoffHeld, incumbentIneligible,
  freshFailureBypass, deadFiltered, ordinarySwitch, switchFlap,
  failStreakExcluded, exploreBackedOff, carrierPressure, carrierRttPressure,
  carrierLossPressure, carrierValidation
} // every R value is a u64 count
V = { provisionalSelections, usableSelections, validationSelections }
B = { businessStarts, sources: { cold, periodic, recovery }, trialStarts,
      reserved, spent, budgetBlocked, inFlightBlocked, refunded, expired,
      coldAllowance, coldAvailable, earnedAvailable, earningPeriod, scopes,
      trialSuccess, trialFailure, trialCancelled, trialSetupHistogram,
      trialSetupMillis, trialElapsedMillis }
```

### DNS 字段

全部 `dns` 字段均为进程生命周期 `u64` 事件计数器，由活跃与退役 generation 共用，reload 不清零。各字段独立采样，单次快照不保证跨计数器一致性。Clash `/stats` 提供进程总数；原生 `GET /api/v1/x-honk/dns/stats` 提供当前实例创建以来的增量。

| 字段 | 含义 |
| --- | --- |
| `socketAdmission.refused` | Endpoint 网络 bootstrap 需要两个额度，而整个 DNS socket 分区不足两个时被拒绝的次数。 |
| `socketAdmission.timeouts` | 因 admission 期限耗尽而返回的必要物理 socket admission 调用。 |
| `proxyAdmission.timeouts` | 因 admission 期限耗尽而返回的必要代理 stream 或非原始 packet 准备 admission 调用。 |
| `pressure.retiredUdpPools` | 因压力而选中退役的空闲 UDP socket pool，每个被摘除的 pool 只计一次。 |
| `pressure.retiredTransports` | 首次因压力而选中退役的空闲 TCP/TLS/H2/QUIC transport pool；恢复已保留的 teardown 不重复计数。 |
| `exchange_budget_exceeded` | 共享的 12 次交换预算耗尽，拒绝新的尝试。 |
| `parallel_loser_cancelled` | 已启动且仍在运行的并行败者被取消。 |
| `fallback_hedged` | 实际发出的备用对冲，不含未获准入的候选。 |
| `persistence_oversize_dropped` | 一条持久化记录在编码前或编码后超过 4 KiB。 |
| `swr_refresh_dropped` | 刷新未获准入。 |
| `swr_refresh_failed` | 已启动的刷新失败。 |
| `node_host_lookup_failed` | 已接管的节点域名发生权威解析失败。 |
| `cache_bypassed` | 解析绕过应答缓存。 |
| `projection_suppressed` | 原本有效的路由投影被关闭；普通的保留不计。 |

`socketAdmission.refused` 和 `socketAdmission.timeouts` 互不重叠。初次竞争、可选 UDP shard 扩容失败和调用方取消，都不算 admission 失败。计数在 admission 处加，不按 singleflight follower 或客户端应答重复加。压力计数表示被选中的资源，不是查询数、丢包数，也不是已经释放的描述符数；一个 transport pool 可能持有多个 socket。DNS admission 失败可能表现为 `SERVFAIL`，和 singleflight 的 `REFUSED` 各自独立。既有的节流失败日志保持不变。

### TCP 字段

| 字段 | 含义 |
| --- | --- |
| `activeFlows` | 当前持有 TCP admission permit 的透明 TCP 流。 |
| `limit` | 当前进程级 TCP 流 admission 上限；从描述符导出的下限开始，并随空闲描述符余量动态扩缩。 |
| `capacity.rejected` | 因 TCP 预算已满而等待 permit 的 accept-loop 单调计数；已接受 socket 保留在内核 backlog 中，不会被丢弃。 |

### QUIC 字段

| QUIC 字段 | 含义 |
| --- | --- |
| `srttUs`、`cwndBytes`、`currentMtu` | 活动连接的平均值；没有活动连接时为零 |
| `receiveWindowBytes`、`receiveWindowAvailableBytes`、`streamReceiveWindowBytes` | 活动连接的平均值；没有活动连接时为零 |
| `sendWindowBytes`、`sendWindowAvailableBytes` | 分别为对端通告的累计连接额度和剩余额度。两者均取活动连接的平均值；无活动连接时为零。 |
| `flowReceivedBytes` | 解除接收流控占用的流字节数，包含丢弃的数据，不只统计应用读取量。 |
| `flowSentBytes` | 计入待发送的流字节数，不是对端已确认的字节数。取消尚未发送的数据可能减少此计数。 |

字节计数包含已完成的池化连接。报文、UDP 字节、I/O、丢包、黑洞和拥塞计数同样包含这些连接。

池中的 TUIC、Juicity 与 Hysteria2 连接每秒采样一次流量控制状态。只有连接和流的接收下限会自适应调整。接收速率 EWMA 使用连接的接收字节计数变化估算 BDP，初始化后每个新样本的权重为 10%。

| 窗口增长依据 | 效果 |
| --- | --- |
| 接收有进展、RTT 至少为 80 ms，且估算的 BDP 接近当前连接接收窗口 | 计入一个合格的连接样本。升档目标约为 `2 × BDP`，需要累计三个合格样本。 |
| 对端的 `DATA_BLOCKED` | 绕过 RTT 门限计入一个合格的连接样本。升档目标取常规 BDP 目标和当前连接接收窗口两倍中的较大值，因为受限窗口可能压低估算的速率。 |
| 对端的 `STREAM_DATA_BLOCKED` | 目标为当前流接收窗口的两倍，无需三个样本。连接的聚合吞吐量无法反映单条流的需求。 |
| 接收无进展且没有新的 `DATA_BLOCKED` | 只有 RTT 和 BDP 仍符合条件且接收额度仍受限，才保留而不增加已有的连接级连续样本计数。 |

两个接收下限各有五分钟的升档冷却期。自动升档上限为 32 MiB，但不会降低更大的显式配置。下限适用于当前连接及其现有和后续的流，无需重连。

honk 不会因为应用需求低就缩小已经学到的窗口，也不会在活动连接上切换拥塞控制。

| 计数器 | 含义 |
| --- | --- |
| `ackFrames` | 收到的 ACK 帧，表示路径进展；重复帧可能重复计数。 |
| `lossRatePpm` | 排除 PLPMTUD 探测的丢包率；分母为 `sentPackets - sentPlpmtudProbes` |
| `lostPackets` | 排除 PLPMTUD 探测的丢包数 |
| `sentPlpmtudProbes`、`lostPlpmtudProbes` | 独立的 PLPMTUD 探测计数 |
| `txIos`、`rxIos` | 反映批处理效率的 I/O 次数 |
| `transportTxWouldBlock` | 保留的兼容字段；发送路径不再经过中间队列 |
| `transportTxDrops` | 代理传输报告拥塞或超时后主动丢弃的报文数 |
| `transportRxDrops` | 保留的兼容字段；驱动直接从传输层接收 |
| `sessionRxDrops` | 因 TUIC/Hysteria2 会话接收队列已满而丢弃的数据报数 |
| `sendTimeouts` | 启用指标的连接上，仍计入当前 no-ACK 等待、但发送期限已到的 UDP 发送次数 |
| `pathStalls` | 路径监视器在完整 no-ACK 宽限期后退役的共享 QUIC 连接数 |

`sendTimeouts` 是拥塞诊断，不是全部超时、节点故障或恢复次数。`pathStalls` 不是丢包数、受影响流数或恢复次数。两者均为进程生命周期内的累计值。

### Score 选路原因字段

`/stats.score.groups` 按组报告 TCP、UDP 两套计数。`ordinarySwitch` 表示模型离开既有胜者，首次选出不计；`switchFlap` 是兼容计数，不是切换规则。`deadFiltered` 与 `failStreakExcluded` 计候选，不是独立业务故障数。载体压力可加快探测比较，不产生失败流。读取不改变计数。

### Score 验证信息

`/proxies` 和 `/proxies/{name}` 的 `scoreVerification` 是只读兼容视图，保留 `objective`、`scope` 和独立的 TCP/UDP 结果。`selected` 为常规聚合选择或 `null`；`state` 表示所选叶是否记录过回复。`coverage` 为 `{scope, candidates, evaluated, unevaluated, pending}`，其中 `scope` 为 `bounded` 或 `all`。`network` 为 `tcp` 或 `udp`，`healthFamily` 固定为 `ipv4`，`targetFamily` 固定为 `null`，`targetSpecific` 固定为 `false`。`challengers` 为空。

所有已评估的热候选都处于熔断退避期时，`selected` 为 `null`，`coverage` 保留 `candidates` 和 `evaluated` 的实际计数。此时 `nextAction` 为 `backoff`，`question` 为 `recovery`，`waitReason` 为 `backoff`；其他情况下这三个字段均为 `none`。读取不派发工作，也不证明该路径最优。

### Score 工作预算与观测成本

兼容键保留。根级 `businessStarts` 统计去重的原始业务准入，组内按网络计数；后续尝试计入相应分片的 `sources.recovery`。不能把嵌套组相加当成唯一流数。v2 的可选试用额度、花费、比较存储与成本字段保持为零，不按预算派发流量。精确缓存计数反映有界的目标避让，不显示目标身份。

### 出站与 ready pool 字段

| 字段 | 含义 |
| --- | --- |
| `outbounds[].name` | 出站名称。 |
| `outbounds[].totalConns` | 经该出站启动的连接数。 |
| `outbounds[].activeConns` | 当前经该出站打开的连接数。 |
| `outbounds[].upload` | 用户态中从客户端到 proxy 的字节数。 |
| `outbounds[].download` | 用户态中从 proxy 到客户端的字节数。 |
| `outbounds[].errors` | 归因于该出站的连接尝试失败数。 |
| `pool.readyHits` | ready 裸连接池命中数。 |
| `pool.readyMisses` | ready 裸连接池未命中数。 |
| `pool.entries` | 当前 ready 裸连接条目数。 |

### Histogram 格式

每个 `H` 都是 `{count, sumNanos, buckets}`。`count` 是观测数，`sumNanos` 是以纳秒计的总和。`buckets` 是包含 64 个非累积计数的数组：槽位 $n$ 覆盖 $2^n$ 到 $2^{n+1}-1$ ns，槽位 0 还包含零，最后一个槽位在 `u64::MAX` 饱和。

### UDP 字段

| 字段 | 含义 |
| --- | --- |
| `endpoint.hits` | 已建立 UDP endpoint fast 路径处理的报文数。 |
| `endpoint.misses` | 冷启动流的 endpoint lookup miss 数。 |
| `latency.route` | 冷启动 route selection 延迟。 |
| `latency.dial` | 冷启动 UDP dial attempt 延迟。 |
| `latency.replyReady` | endpoint 驱动任务 commit 前同步准备 reply socket 的延迟。 |
| `latency.firstSend` | 首次发送尝试延迟。 |
| `latency.firstReply` | 首个应答成功重新注入客户端之前的时间。 |
| `capacity.rejected` | 精确 endpoint capacity reservation 被拒次数。 |
| `slowPermit.accepted` | 进入活动 UDP slow 路径的 admission 数。 |
| `slowPermit.rejected` | 因 shared connection semaphore 已满而拒绝的 slow-path admission 数。 |
| `slowPermit.closed` | generation draining 期间拒绝的 slow-path admission 数。 |
| `queue.accepted` | 进入有界 endpoint-driver 队列的报文数。 |
| `queue.full` | retained 队列的 drop-newest 事件总数。 |
| `queue.flowFull` | 单流 packet 槽位上限导致的 drop-newest 数。 |
| `queue.globalPayloadFull` | 全局 retained 载荷 byte 上限导致的 drop-newest 数。 |
| `queue.closed` | 对正在关闭或已关闭 endpoint 驱动任务发起的队列尝试数。 |
| `firstSend.failures` | 首次发送错误或超时数；两者都按 ambiguous send 处理。 |
| `stagger.attempts` | 已启动的冷启动 URLTest speculative preparation 尝试数。 |
| `stagger.winners` | 首个满足条件且成功的 staggered preparation 数。 |
| `stagger.cancellations` | 其他 candidate 获胜后取消的已启动 speculative preparation 数。 |
| `warm.attempts` | 已启动的 generation-owned UDP 预热 dispatch 数。 |
| `warm.successes` | 返回 `Ready` 的预热 dispatch 数。 |
| `warm.failures` | generation 仍存活时的真实预热 failure 数。`NotApplicable` 保持中性。 |

`queue` 衡量 endpoint-driver 队列；它不同于衡量 UDP slow 路径 admission 的 `slowPermit`。

### NFQUEUE 字段

| 字段 | 含义 |
| --- | --- |
| `received` | NFQUEUE listener 投递的报文数。 |
| `activeFlows` | 当前由 pending-verdict correlator 持有的流 cell 数。 |
| `kernelQueueDepth` | 当前活动 kernel 队列实例中的排队报文数。 |
| `kernelStatsAvailable` | 最近一次 kernel 队列 statistics 读取是否成功。 |
| `kernelStatsReadErrors` | 累计 kernel 队列 statistics 读取失败数。 |
| `kernelDropped` | 因 kernel NFQUEUE 达到队列上限而丢弃的报文数；跨队列 hard rebind 累加为进程生命周期计数器。 |
| `kernelUserDropped` | kernel 向用户态投递 NFQUEUE message 时丢弃的报文数；跨队列 hard rebind 累加为进程生命周期计数器。 |
| `heldPackets` | 当前已投递但 verdict guard 仍被持有的报文数。 |
| `heldPeak` | 队列 service 报告的同时持有 verdict guard 峰值。 |
| `socketReceiveBufferBytes` | netlink socket 的有效接收缓冲区大小。 |
| `actorQueueFull` | 因有界 ingest 执行单元队列已满而失败时拒绝转发丢弃的报文数。 |
| `correlatorFull` | 达到任一 correlator 硬上限时丢弃的报文数：4,096 个流 cell 或每流 64 个 retained verdict。 |
| `actorQueueDepth` | 当前 ingest 执行单元队列条目数。 |
| `actorQueuedBytes` | 当前 ingest 执行单元队列保留的载荷字节数。 |
| `actorOldestAgeNanos` | 当前最老 ingest 执行单元条目的年龄，单位为纳秒。 |
| `directAccepted` | direct 决策成功执行 marked `NF_ACCEPT` verdict 的次数。 |
| `proxyCopied` | 载荷所有权转交给规范 UDP 初始化器的次数。 |
| `proxyDropped` | proxy 决策成功对原始报文执行 `NF_DROP` verdict 的次数。 |
| `block` | policy block 成功执行 drop verdict 的次数。 |
| `cancel` | cancellation 成功执行 drop verdict 的次数。 |
| `drop` | 其他成功执行的失败时拒绝转发 drop verdict 数。 |
| `tokenMismatch` | 过期或不匹配的 decision token/流 identity 事件数。 |
| `tokenExhaustion` | 观测到持久化 decision-token allocator 耗尽的次数。 |
| `tokenRollovers` | token 耗尽后成功完成 generation rotation 的次数。 |
| `verdictErrors` | `NF_ACCEPT` 或 `NF_DROP` 操作失败数。 |
| `receiptToVerdict` | 从 listener 收包到成功 terminal verdict 的 histogram；它不是 kernel 队列 residence time。 |

独立的一秒采样器读取自己的 kernel 队列，不依赖报文 dispatch。读取失败之后，之前的 `kernelQueueDepth`、`kernelDropped` 和 `kernelUserDropped` 仍然可见，而本地的 held-packet 和 receive-buffer 瞬时值会继续刷新。

### 热资源字段

| 字段 | 含义 |
| --- | --- |
| `warm.nodes.preconnect` | 归因于启动时裸 TCP 预连接的热节点。 |
| `warm.nodes.health` | 健康状态 probing 期间观测到的热节点。 |
| `warm.nodes.udp` | 归因于 UDP 预热 coordinator 的热节点。 |
| `warm.nodes.selector` | 作为已配置 Selector 叶节点而保留的热节点。 |
| `warm.nodes.traffic` | 没有显式 attribution mark、因而归因于 traffic 的热节点。 |
| `warm.sessions.anytls` | 保留的 AnyTLS 池 session 数。 |
| `warm.sessions.vless` | 保留的 VLESS 池 session 数。 |
| `warm.sessions.tuic` | 已占用的 TUIC 客户端槽位数。 |
| `warm.sessions.juicity` | 已占用的 Juicity 客户端槽位数。 |
| `warm.sessions.hysteria2` | 已占用的 Hysteria2 客户端槽位数。 |

一个节点可以同时计入多个显式原因。瞬时值跟随当前运行时 generation；已排干资源会从下一次快照中消失。

## 相关文档

- [Experimental 配置](./experimental.md)
- [NFQUEUE 设计](../design/nfqueue.md)
- [控制面设计](../design/control-plane.md)
