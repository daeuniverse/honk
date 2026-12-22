# 代理组参考

`group { ... }` 配置代理组及其成员选择规则。每份配置最多可定义 250 个顶层用户组；更高的路由序号由 ABI 保留。

## 快速开始

```dae
group {
    hk {
        filter: subtag('airport') && name(keyword: 'HK')
        policy: score
    }

    jp {
        filter: subtag('airport') && name(keyword: 'JP')
        policy: score
    }

    proxy {
        filter: group('hk', 'jp')
        policy: selector
        default: 'hk'
    }
}
```

自动组推荐使用 `policy: score`（[Score v2](#score-策略)）：无需调参，按真实 TCP/UDP 流健康、慢流与目标故障动态选路；手动切换子组使用 `policy: selector` 搭配 `default:`。从 `dae` 或旧版 `honk` 迁移：`policy: honk` 会被拒绝（改用 `score`）；`min` 与 `random` 不受支持（告警并回落到 `selector`），`min_moving_avg` 等同于 `urltest`（建议改用 `score`）；`fixed(0)` 映射为 `selector` 且忽略下标（改用 `selector` + `default:`）。

## 完整选项示例

下例展示可选的按组字段以及旧版 `dae` 策略别名（`min_moving_avg`、`select`）：

```dae
group {
    hk {
        filter: subtag('airport') && name(keyword: 'HK')
        filter: name(regex: '^Hong Kong ')
        policy: min_moving_avg
        check_url: 'https://probe.example:8443/check,192.0.2.10,2001:db8::10'
        icon: 'https://example.com/icon.svg'
        tolerance: 50
        idle_timeout: 1800
        interrupt_connections: true
        final: direct
    }

    proxy {
        filter: group('hk')
        filter: name('backup')
        policy: select
        default: 'hk'
        final: direct
    }
}
```

## 字段

| Key | 默认值 | 含义 |
| --- | --- | --- |
| （子节名） | 必填 | 在路由和 API 中用作出站的组 tag；内部字段为 `name`。 |
| `policy` | `selector` | 成员选择策略；接受的拼写见[策略](#策略)。 |
| `filter: name(...)` | `[]` | 按节点名选择节点；结果存入 `filters` 和 `nodes`，匹配项由解析器解析为节点 UUID。 |
| `filter: subtag(...)` | `[]` | 按产生节点的订阅的当前 tag 选择节点；结果存入 `filters` 和 `nodes`，tag 来自订阅条目，见[内部模型](./subscription.md#内部模型)。 |
| `filter: group(...)` | `[]` | 把嵌套组 tag 加入 `groups`；接受逗号分隔的参数和竖线分隔的 tag。 |
| `default` | `null` | `selector` 的初始或回退成员 tag。 |
| `final` | `null` | 组策略没有合格选择时使用的目标，见 [`final`](#final)。 |
| `exit` | `null` | 实验性。在选中的路径末尾追加一个[支持隧道拨号的代理节点](./nodes.md#链式节点)。该跳不支持 VLESS 的 TCP 多路复用或按域名发现 ECH 配置。见[多跳 UDP 路径要求](#经出口的-udp)。显式 `block` 仍是终止动作。 |
| `check_url` | `null` | 给非 Selector 策略用的按组 TCP 健康检查目标，见 [`check_url`](#check_url)。 |
| `tolerance` | `50` | URLTest 切换阈值，单位为毫秒，见 [`tolerance`](#tolerance)。 |
| `idle_timeout` | `null` | 组连续多少秒没有被选用后暂停成员探测，见 [`idle_timeout`](#idle_timeout)。 |
| `interrupt_connections` | `false` | 选择变化时关闭受影响的用户态传输，见 [`interrupt_connections`](#interrupt_connections)。 |
| `tcp_udp_affinity` | `true` | UDP 优先使用本组符合条件的 TCP 选择，见 [`tcp_udp_affinity`](#tcp_udp_affinity)。 |
| `icon` | `null` | 原生组读取返回的组图标，见 [`icon`](#icon)。 |
| —（`check_interval`，dae 中不可配置） | `null` | 按组间隔字段，单位为秒。当前运行时不读取该字段，而使用全局间隔。 |
| —（`id`，dae 中不可配置） | 随机 UUID | 字段缺失时生成的内部组标识。 |

本文区分三个词：健康检查是代理组周期性执行的检查；延迟测试是通过 API 或界面按需触发的测试；探测是一次测量，前两者都由探测组成。

### final

组策略没有合格选择时使用的目标；嵌套时同样生效。

取值是节点、组、`direct` 或 `block`。默认 `null`，即没有配置 final 目标；内部字段为 `final_outbound`。

未知目标会使配置在启动或 reload 时以 `invalid-group-final-target` 被拒绝。`final` 节点仍受健康检查约束。绕回自身的 `final` 路径不选择任何节点，也不会退回 `direct`。

```dae
group {
    hk {
        filter: name('HK')
        final: direct
    }
}
```

### check_url

给非 Selector 策略用的按组 TCP 健康检查目标。

该值取 HTTP(S) URL；不写协议的目标按 HTTP 处理。URL 后面可以接逗号分隔的 IPv4 或 IPv6 字面地址，这些地址使用 URL 的端口，并先于 DNS 返回的地址尝试；无效条目会被忽略。

默认 `null`。

不要在 Selector 上设置：honk 只记一条 warning，从不探测这个 URL。但 Selector 的 TCP 选择仍会读该 URL 的健康状态，未探测即视为健康，于是 TCP 健康检查不再约束该组。该 key 不影响 UDP。

```dae
group {
    hk {
        filter: name('HK')
        policy: urltest
        check_url: 'https://probe.example:8443/check,192.0.2.10,2001:db8::10'
    }
}
```

### tolerance

另一个 URLTest 成员的延迟要低出多少毫秒，组才切换过去。

只接受纯整数，例如 `tolerance: 50`；`50ms` 无效。有效下限为 1 ms。

默认 `50`；dae URLTest 组未显式设置时继承 `global.check_tolerance`。

URLTest 组会保留当前成员，直到另一个成员的延迟比它低出 `max(tolerance, 1 ms)`。当前成员没有新测量值，或近期有失败时，不享受这份保留。

```dae
group {
    hk {
        filter: name('HK')
        policy: urltest
        tolerance: 50
    }
}
```

### idle_timeout

组连续多少秒没有被选用后暂停成员探测；作用类似 Clash 的 `lazy`。

只接受纯秒整数，例如 `idle_timeout: 1800`；`30m` 无效。`idle_timeout: 0` 让组在两次选择之间保持空闲且不会触发逐次选路唤醒探测，它不是连接超时。

默认 `null`，此时使用 1800 秒。

自动策略组在第一次被选中之前保持空闲，之后只要连续 `idle_timeout` 秒没有流量选中它，就再次转入空闲。空闲期间暂停直接成员的周期探测，下一次未固定选择时恢复（实际遍历到的自动子组按需唤醒）。

活跃的 `Selector` 或对应网络已手动固定的自动组绝不唤醒未选中的直接成员或未选中的子组。组空闲时仍保持周期探测的只有三类：Selector 当前选中的节点（TCP 和 UDP 选择）、自动组中手动固定的成员（含该组的自定义 `check_url`），以及非内置 `final` 节点。选择或固定切换到被暂停的节点时，会立即探测该节点。当节点所属的全部自动组均空闲且没有任何组固定持有该节点时，其周期探测暂停。完整周期之间，只有所属空闲自动组在 TCP、数据 UDP 或自定义 `check_url` 上已无任何存活成员时，才对被暂停节点执行恢复探测。

```dae
group {
    hk {
        filter: name('HK')
        policy: urltest
        idle_timeout: 1800
    }
}
```

### interrupt_connections

选择变化时，按捕获的组身份和网络关闭受影响的用户态传输。

该值接受 `true`/`false`、`yes`/`no`、`on`/`off` 或 `1`/`0`，不区分 ASCII 大小写。上述取值以外的值会使配置被拒绝。

默认 `false`。

这会退役传输，而不只是移除追踪记录；共享 UDP carrier 保留未受影响的视图。LoadBalance 轮换从不关闭连接。只有真正发生选择变化的网络受影响，并按既有流量捕获的组路径匹配，不用当前叶节点列表倒推。

```dae
group {
    hk {
        filter: name('HK')
        interrupt_connections: true
    }
}
```

### tcp_udp_affinity

URLTest、Fallback 和 Score 为新 UDP 流优先选择当前 TCP 成员，即使其他成员的 UDP 延迟更低。只固定 TCP 时可跟随该成员；手动固定 UDP 始终优先。Selector 和 LoadBalance 忽略此项，嵌套组各用自己的设置。这不保证公网 IP 相同，也不迁移已有流。

该成员必须支持完整的 UDP 路径并通过健康检查。URLTest 跳过因失败降级的成员，命中时不进行冷启动竞速。Score 仍遵守熔断、目标规避、重试和慢流冷却限制。无法跟随时按原有 UDP 策略选择。预热也优先考虑符合条件的成员。

在组内设置 `tcp_udp_affinity: false` 可恢复原有行为：Fallback 和 Score 各自维护 TCP 与 UDP 胜者，URLTest 仅在没有 UDP 排名依据时沿用 TCP。默认值为 `true`，严格布尔值写法与 `interrupt_connections` 相同。

### icon

原生组读取返回的组图标。

该值取带主机名且不含凭据的绝对 HTTP(S) URL，或 data URI；最多 2048 个字符，不能含空白。

默认 `null`。

不符合上述格式的值会使配置被拒绝。原生组读取会遮蔽至少 8 字节长的 listener secret 值，不推测图标。

```dae
group {
    hk {
        filter: name('HK')
        icon: 'https://example.com/icon.svg'
    }
}
```

## 策略

| 规范名 | 接受的 dae 拼写 | 行为 |
| ------ | --------------- | ---- |
| `selector` | `selector`、`select`、`fixed`、`fixed(0)` | TCP 和 UDP 各自维护运行时选择：先看对应网络的选择，再看 `default`，最后取第一个现存成员，全部在健康过滤之前决定。健康状态不会把有效选择换成兄弟成员；选择可以是直接节点，也可以是嵌套组 tag。 |
| `urltest` | `urltest`、`min_moving_avg`、`min_avg10`、`min_last_delay` | 选择减半移动平均 `(prev + sample) / 2` 最低的存活成员；近期失败尚未恢复的成员排在其他成员之后。`tolerance` 限制切换。UDP 优先使用本组符合条件的 TCP 选择。 |
| `loadbalance` | `loadbalance`、`roundrobin`、`round_robin`、`balance` | 对存活成员轮询；每个组以及 TCP/UDP 网络各有独立计数器。连向同一目标的相邻连接会从不同节点出去，TCP 与 UDP 也各自轮换，因此把 session 绑定到客户端地址的服务会断线：登录状态失效，Cloudflare 会重新质询其放行记录。需要稳定出口时改用 `urltest` 或 `score`。 |
| `fallback` | `fallback` | 固定第一个存活成员，直到它失效或 UDP 改随另一个合格的 TCP 成员。 |
| `score` | `score` | TCP 和 UDP 分别从热池选一个合格叶节点；同一目标反复失败可绕开现任。 |

策略名不区分 ASCII 大小写。解析器匹配前会去掉可选的括号后缀，因此 `fixed(0)` 也可以用。无法识别的策略会当作 `selector` 处理，诊断信息里会注明组名；旧策略名 `honk` 明确无效，必须改用 `score`。

直接成员的顺序来自节点列表，跟过滤器行和参数顺序无关：`filter: name(backup, primary)` 不会把 `backup` 排到前面。嵌套组排在全部直接成员之后，按 tag 的书写顺序排列。这个顺序决定 Selector 的首个成员、Fallback 优先级和 LoadBalance 轮换顺序。

要显式指定 Fallback 优先级，把每个节点放进单独的子组，再按顺序列出这些子组：

```dae
group {
    primary-only {
        filter: name('primary')
    }
    backup-only {
        filter: name('backup')
    }
    preferred {
        filter: group('primary-only', 'backup-only')
        policy: fallback
    }
}
```

未命中亲和选择时，TCP 按 TCP 探测延迟排序；设置了 `check_url` 时，按该组的 `check_url` 探测排序。UDP 先按数据 UDP 探测延迟排序，其次按 DNS UDP；没有 UDP 测量值的成员排在最后，不会借用它的 TCP 延迟。`check_url` 不提供 UDP 测量值。

选择缺失，或者选中的成员已不属于该组时，才回落到 `default` 或声明顺序里的第一个成员。选中的成员没有合格叶节点时，TCP 和 UDP 都不会改选兄弟成员：只能继续执行显式配置的 `final`，或下述针对同一叶节点的 TCP 最后尝试。选中的嵌套组仍执行自己的策略，因此 URLTest 可以在该子组内部挑另一个叶节点。

选中的子组会先解析自己的显式 `final`，然后向父组返回空结果。父组不会改选其他 Selector 兄弟成员，也不会重试终态的协议拒绝。IPv6 目标仍会先尝试经 IPv4 代理健康状态可达的普通已选叶节点，之后才走 final 路径。

UDP 选择及 Score 比较要求路径合格且健康状态匹配。仅启用 TCP 的节点（如未开启 UoT v2 的 VMess）只要符合路径对 TCP 跳点的要求，且出口能封装 UDP，就可以成为[多跳 UDP 路径](#经出口的-udp)的一部分。开启 UoT v2 且网络允许 UDP 的 VMess 也可作为符合这些条件的出口。Selector 的已选路径不可用时只能走配置的 `final`。内置 `block` 和针对特定目标的 UDP 策略拒绝仍是终止动作。

不同节点共用同一个显示 tag 时，按名称指定的默认选择和 Clash 写入会在健康过滤之前，绑定组内声明顺序里第一个匹配成员的 `NodeId`。原生成员 ID 可以直接选中某个直接成员。健康状态不会把任何一个选择改到同名的健康节点上。按名称指定的 `final` 节点同样绑定配置里第一个匹配的声明，不会被健康的同名节点替换；选择和 `final` 节点的健康注册使用同一个身份。

组只有一个叶节点、没有配置 `final`，而 TCP 健康状态排除了这个节点时，honk 仍可把它作为最后尝试，但当前 Selector 的选择路径必须能到达它。这不能绕过选中的空子组，也不表示回退到 `direct`。节点保持失活，直到真实流量或探测让它恢复；UDP 仍按正常规则排除失活成员。走到这种最后尝试时，honk 会记录限流 warning，每组每 60 秒一条。

每个已配置 Selector 的代理叶节点都保持热态。解析嵌套选择后，honk 会按叶节点协议保留可复用的多路复用 session、QUIC client 或一条到服务端的裸 TCP 连接；`direct` 与 `block` 不需要热资源。Selector 的固定预热跟随 TCP 选择，UDP 预热集使用 UDP 选择。

原生 `PUT /api/v1/groups/{groupId}/selection` 用直接成员的 `member_id` 更新选择，`network: "tcp"|"udp"|"both"` 必填。`both` 会一起校验、原子发布，只写 TCP 不改变 UDP 固定项，但可影响自动 UDP 选择。Clash 写入映射为 `both`，`now` 明确显示 TCP 选择。两者共用 `control/reload` owner、按网络分开的持久化和预热回调。按网络的选择在 reload 和持久化后仍然保留，中断只在真正关闭后确认。自动代理组可以在运行时固定成员；下次配置激活，或通过 DELETE 请求清除固定成员时，固定失效。

组 PATCH 按解析器记录的来源位置，改写可写 `.dae` 文件里的 `policy`、`name`（跨源改名）、静态直接成员（`member_ids`）、`default`、`final`、`exit`、`tolerance`、`idle_timeout`、`interrupt_connections`、`tcp_udp_affinity` 和 `check_url`。其他原文字节保持不变。改动仍会经过完整校验、持久写入和真实 reload；写入完成不等于激活成功。

请求必须带针对组 ETag 的强 `If-Match`，并独立于源文件 hash 校验。写入后激活被拒绝时，磁盘内容不回滚。`icon` 与动态 `filter` 表达式仍需在配置或源编辑器里修改。详见[原生组控制](./api.md#节点与代理组)。

### URLTest 冷启动

未命中亲和选择时，在任何成员有延迟测量值之前，路由到 URLTest 组的连接会让多个成员 race，采用最先连通的一个。TCP 最多启动三个成员，间隔 200 ms。UDP 在 0、30、80、160 ms 依次启动成员，之后每隔 80 ms 再启动一个，同时最多三个，并在胜出者确定前不发送应用数据。嵌套在其他组中的冷启动 URLTest 组只贡献一个成员，不参与 race。

### Score 策略

`policy: score` 启用 Score v2，无需 feature 或调参；省略策略仍选择 `selector`。TCP 与 UDP 分别维护胜者。实际流量可在熔断前触发切换。同一目标反复失败可使该目标改走其他成员，不表示整条线路已死。

少量新 TCP 中继连接可能选择其他直接成员进行校准。UDP 不主动校准。即使 `tcp_udp_affinity: true`，TCP 与 UDP 也可能暂时使用不同出口地址；分流比例不固定，不保证会话绑定。

常规探测比较 RTT；`idle_timeout: 0` 时 TCP 改用实际新建连接的 RTT。晋升后进入短期 Canary 观察，硬故障可回退到仍合格的前任。手动固定成员不会制造切换记录。阈值、恢复和热池上限见[生命周期](../design/groups.md#score-评分与生命周期)。

[原生组详情](./api.md#节点与代理组)返回真实切换、回退次数，以及叶节点的探测 RTT、连续失败数、分方向速率和避让目标数，不列出业务目的地。Clash 保留自动 `url_test` 类型及只读 `scoreVerification`。

## 声明

每个组都是 `group { ... }` 中的命名子节。同名声明不会合并，以最后一份为准。不要在包含文件里重复声明同一个组来扩展它。

`filter:` 条目累加。其他 key 都以最后一次出现的值为准，较早的无效值不会被检查。

## 过滤解析

1. 单独的 `group('tag')` 行把嵌套 tag 加入 `groups`，不作为节点谓词求值。嵌套 tag 可以贡献该组当前策略选出的叶节点。包含其他谓词或尾随文本的 `group(...)` 行会被忽略并报告诊断信息；如果组内只有这一条过滤器，该组的成员为空。
2. `name(...)` 匹配 `Node.name`。`subtag(...)` 把 `Node.subscription_id` 映射到当前订阅 tag 并匹配该 tag。普通参数是精确匹配，`keyword:` 是子串匹配，`regex:` 使用 [Rust regex 语法](https://docs.rs/regex/latest/regex/#syntax)。匹配区分大小写；同一谓词中的多个参数互为候选。正则表达式无效时，honk 忽略该过滤器行；其他过滤器行仍可提供成员。
3. 同一行中由 `&&` 连接的谓词按 AND 求值。在谓词前加 `!` 会对其取反。不同的 `name(...)` 与 `subtag(...)` `filter:` 行之间按 OR 求值；单独的 `group(...)` 行只加入嵌套候选。
4. 每次订阅刷新后都会重建过滤后的成员关系。因此订阅来源变化后，即使节点 UUID 没变，旧的成员关系也不会留下。
5. 既没有节点过滤器也没有嵌套组的组会接收当前全部节点。显式 `group()`、空过滤器、空嵌套组或订阅刷新后变空的过滤器均不选择节点。这些空结果在 JSON/YAML/TOML 序列化、重新解析和刷新后仍然保留；有效的同级过滤器继续按 OR 提供候选，`final` 保持独立。

honk 会忽略无法解析的过滤器，并在诊断中注明它在组内节点过滤器中的序号；只有非空的独立 `group(...)` 行不参与计数，混合谓词行仍参与计数。`group()` 会产生 `empty-subgroup` warning。需要全部节点时请删除过滤器；显式 `group()` 现在不选择任何节点。注入的 `direct` 与 `block` 是出站，不是节点池成员：无过滤器的组、`keyword:`、`regex:` 和 `subtag(...)` 都不会选中它们，只有按名字写出的过滤器才会收入，例如 `filter: name(direct)`。

```dae
group {
    paid-nodes {
        filter: subtag(paid, regex: '^premium-') && !name(keyword: 'Expired')
    }
    named-nodes {
        filter: name('primary', 'backup')
    }
    literal-names {
        filter: name('a&&b', 'a,b', 'keyword: HK')
    }
    provider-only {
        filter: subtag('paid') && !subtag('expired-provider')
    }
}
```

值含 `&&` 或 `,` 时应加引号，例如 `name('a&&b')`。`name(keyword: 'HK')` 匹配子串，`name('keyword: HK')` 则只匹配名字恰好为 `keyword: HK` 的节点。

内联节点等没有当前订阅 tag 的节点永远不匹配 `subtag(...)`，因此会匹配 `!subtag(...)`。只允许订阅节点时，再加一个正向 `subtag(...)`。

嵌套组建议写成 `group('hk', 'jp')`，也可以写 `group(hk|jp)`。引号在这里不保护 `|` 和 `,`：`group('hk|jp')` 仍会加入两个组，并产生 `legacy-quoted-list`。重复的 tag 会被去掉。

## 嵌套代理组

嵌套 tag 必须指向已声明的组；未知 tag 会使配置在启动或 reload 时以 `invalid-nested-group-reference` 被拒绝。组管理器构图时删除每条构成环的边并记录 warning。嵌套选择深度上限为 8。每个嵌套组贡献其自身策略选出的单个叶节点，因此每次拨号最终都会解析到一个节点。

面向 Clash 的组输出保留成员 tag：`all` 字段列出直接节点名和嵌套组 tag，而不展开嵌套组。面向叶节点的健康状态与连通性遍历会展开这些 tag 下的实际节点。

## 出口

带 `exit: E` 的组把选中的叶节点作为一条路由拨号：先是叶节点，再从最内层的组往外，依次经过选中路径上每个组的出口。

- 普通路由要求叶节点可选、各出口可达，且节点之间的路径可用。即使子组返回 `final`，父组也检查整条路径。Selector 不会切到未选中的同级成员。没有可用路径时才走配置的 `final`；`block` 是终止动作，不会拨出口。根组只有一个 TCP 叶节点且没有 `final` 时，仍可在已选路径上做原有的最后一次尝试。
- [出口存活](#出口存活)区分节点故障和到该节点的路径故障。新建 TCP 连接经确认后，建立连接的耗时只记给最外层出口，覆盖应用交换开始前的各跳。
- 共享下载（订阅、geodata、外部 UI）以及使用 TCP、DoT、DoH 或代理 UDP 的 DNS 上游走路由的 TCP 流。DoQ 和 DoH3 要求有合格的节点目标，见 [DNS 出站选择](./dns.md#出站选择)。
- 探测、延迟测试和组上显示的延迟只测量叶节点。flow 和 DNS flow 报告选中路由时捕获的叶节点；Clash 连接链还列出路由的各跳。
- `final: direct` 合并为单个出口时，原生 TCP 和 DNS 拨号记录的 `selection_path` 以内置 `direct` 成员结尾，`leaf_node_id` 和 `leaf_node_name` 标识实际拨号的出口。健康状态和 Score 重试排除仍使用该出口。Clash 连接链依次列出出口、`direct` 和各组。
- 若追加的出口与前一跳相同，不会重复拨号。不相邻的同名出口仍是单独的一跳；叶节点自身的配置链保持不变。
- 校验拒绝超过四跳的路由。它沿用选路的上限：嵌套最多八层，同一路径上每个组只进入一次，`final` 只取第一个同名节点。校验比选路更严格：它遍历未切断循环的组图，从每个声明的组出发，包括被后面同名声明取代的组。组内没有叶节点时，也计入它经过的各个出口；因此它可能拒绝选路永远不会拨出的路由。

### 经出口的 UDP

- 多跳 UDP 路由遵循[链的载体和出口要求](./nodes.md#链式节点)。折叠为单个节点时保留其原生 UDP 和源共享能力；显式 `block` 仍为终止成员，不建立载体。
- UDP 选择检查所选叶节点和封装数据包的出口、前序实体跳的 TCP 健康，以及匹配的 UDP 跳点和前缀健康。代理可以在未经独立直连探测时担任出口，既有健康状态和已确认的路由故障仍会限制其资格。自动策略可选择其他合格成员，Selector 的已选路径不可用时只能走配置的 `final`。
- 由组出口组成的多跳路由为每条流打开独立的 UDP 传输。honk 在绑定流时检查所选路径。传输接管首个数据报前，若所选路径发生变化，honk 会取消这次发送，折叠成单节点的路由也遵循这一规则。写入器一旦接受了部分字节或接管了数据报，就可以在原有期限内完成这次发送。UDP 预热面向可复用的节点传输。
- 能定位到实体代理的故障，按该跳执行的操作记账，分别统计承载字节流和封装 UDP。下一跳连接被明确拒绝时，故障记入到该跳为止的有序前缀。同一范围和健康地址族累计 50 次符合条件的独立 `DataUdp` 失败后，该范围不可用。共享故障在同一范围只计一次。原因不明的断连会终止受影响的流。最终目标拒绝、本地拒绝和取消对路由 UDP 健康记账保持中性。
- 实际交付的回复为经过的路径提供成功证据。准备或提交载体、发出数据报、收到 TCP 响应都不会更新 UDP 恢复证据。`A → E` 的前缀故障与 `B → E` 和直拨 `E` 相互独立。资格按实际使用的代理健康地址族判断，包括对 IPv6 目标常规回退到 IPv4 健康状态的情况。

### 路由数量

只有选中候选时才组装路由，每个 generation 最多缓存 4096 条路由；超过上限时，拨号仍会组装路由，只是不缓存。一个配置能产生的路由数量不随配置规模线性增长：嵌套的出口组会相乘。三层各 n 个组，相邻两层全部互连，最底层共用一个叶节点，就会产生 n³ 条不同的路由。

运行时缓存不是健康记录的数量上限。honk 按实体路径前缀、健康域和地址族记录响应顺序，防止迟到的失败覆盖较新的成功证据。发布新配置或替换组管理器时清除只有成功证据的记录。仍获准使用的路径若已确认失效，则保留其故障状态。

### 出口存活

出口不必能由 honk 直接连接。如果前置节点 `A` 反复明确拒绝连接出口 `E`，同一健康检查地址族上累计 10 次符合条件的 TCP 失败，就会关闭以 `A → E` 开头的路由。`B → E` 和直拨 `E` 不受此影响。能归因到物理代理的故障记在该代理上；配置链内部的故障记在逻辑链上。最终目标拒绝、原因不明的下游断流、本地准入失败或取消都不会把物理代理标为失效。

TCP 恢复检查经获准路由访问已有的 HTTP 健康检查目标。同一健康地址族上的有效响应，可以恢复该路由实际依次经过的故障前缀。仅写出请求、取得流但没有响应、换用其他前置节点或使用旧配置的结果都不符合条件。没有获准的检查时，前缀保持关闭，直到符合条件的业务提供上述证据。

主动 UDP 恢复要求显式配置 [`global.udp_check_dns`](./global.md#udp_check_dns)。省略该项或提供空列表时，不会发出路由恢复探测流量。恢复探测经同一条获准的链或路由发送 UDP DNS 查询，目标必须已配置且与失败的健康地址族相同。

有效响应必须来自预期的对端地址和端口，且 DNS 事务 ID 和问题相符。授权本次检查的配置和 Selector 选择必须仍然有效。响应只能恢复已验证的故障范围。普通节点探测继续使用其生效的默认值。

移除原有链或路由时，该路径的主动 UDP 恢复结束。经过其他前置节点的响应不计为该路径的恢复证据。

### 出口校验

配置、重载或订阅刷新未通过以下任一检查时会被拒绝，正在运行的配置保持不变：

| 检查 | 诊断代码 |
| --- | --- |
| `exit` 恰好对应一个已组装的节点 | 没有匹配时为 `invalid-group-exit-target`，匹配多个时为 `ambiguous-group-exit-target` |
| 出口不是组、`direct`、`block` 或链式节点，并且支持隧道拨号 | `unsupported-group-exit-target` |
| 每个成员的路由都不超过四跳 | `group-exit-route-too-long` |

## 相关文档

- [节点参考](./nodes.md)
- [路由参考](./routing.md)
- [组设计](../design/groups.md)
