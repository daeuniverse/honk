# 代理组选择、健康检查与预热设计

honk 将代理组解析为叶子出站，追踪其健康状态，并限制预热资源的保留量。

## 范围

组运行时由这几部分组成：`GroupManager`、`AliveDialerSet`、始终编译的 Score 评分器、冷启动 URLTest 准备流程，以及预热资源协调器。组字段和策略语法见[组参考](../reference/groups.md)。进程级的健康检查、预热和拨号配置 key 见[全局参考](../reference/global.md)。

## 代理组管理器与选择流水线

`SharedGroupManager` 是稳定、可热切换的 handle：

`SharedGroupManager = Arc<parking_lot::RwLock<Arc<GroupManager>>>`

普通 reload 会构建一个完整的替代 `GroupManager`。它先通过 `migrate_selector_choices_from`，把 TCP 和 UDP Selector 里仍然存在的成员身份分别迁过去，再安装连接中断、预热和持久化回调，最后切换内部 `Arc`。已删除节点的选择不会转到同名的新节点上。原生 API 和 Clash API 的选择写入、以及管理器替换，都由同一个 `control/reload` owner 串行处理；写向已被替换的管理器无法确认。因此读取方看到的只会是完整的旧管理器或新管理器。

共用 reload 的规范化在 `control/reload/fingerprint.rs` 里做。它按名字保留配置组的 UUID 和 `created_at`，插入、删除、重排都不影响。改名就算新组，不继承旧身份；程序化改名如果还带着旧 UUID，也会重新生成。SIGHUP、显式激活，以及 provider/runtime reload，包括 no-op 比较，都按这条规则处理，与原生观测是否启用无关。

`src/group/` 对外接口与内部实现按职责拆分：

| 模块 | 职责 |
| --- | --- |
| `mod.rs` | `GroupManager` 类型、共享 handle 与选择计划入口 |
| `resolver.rs` | 嵌套组展开、成员/叶节点内省、环切断与 Selector 选择迁移 |
| `filter.rs` | 按网络和地址族过滤存活性 |
| `policy.rs` | Selector、URLTest、LoadBalance、Fallback 选择与延迟排名 |
| `score.rs`、`score/selection.rs` | 发布组的所有权，选择合格叶节点，读取当前分片 |
| `score/model.rs`、`score/flow.rs` | 热池、熔断、胜者切换与已准入流的结果 |
| `score/wave.rs`、`score/pressure.rs` | 比较同轮探测样本，接收载体压力提示 |
| `score/verification.rs` | Native 和 Clash 的只读报告类型 |
| `state.rs` | URLTest/Fallback 缓存、Selector 选择与回调 |

选择遵循一条不变量：解析和存活性过滤完成后，拨号路径只用策略选出的结果。Selector 返回有效的手动选择，URLTest 返回当前胜者，LoadBalance 返回下一个成员，Fallback 返回固定成员，Score 返回热池中的合格叶节点。失败后的重试 race 由 `connection/` 负责，其他地方不再加并行 race。

唯一的多候选例外是没有测量值的顶层 URLTest 组。已有测量值的 URLTest，以及所有非 URLTest 计划，都是权威的单叶节点计划。未配置 `final` 的组如果只剩一个唯一叶节点，而 TCP 存活性过滤把它排除了，那么只有当当前 Selector 选择路径能到达该节点时，才会把它作为权威的最后尝试。此时健康状态仍是 dead，但真实拨号可以证明恢复，而且不会泄漏到其他成员或 `direct`。UDP 仍执行正常的存活性排除。最后尝试服务会记一条限流 warning，每组 60 秒一条；预热 peek 保持静默。

UDP 在常规策略排序和 Score 比较前检查组合后的路径。普通节点和单跳折叠使用节点自身的承载能力。配置链和经组出口的多跳路由要求前缀的每个实体跳（包括入口）都支持隧道 TCP，且出口支持隧道内的 UDP。`block` 仍可被选为终止动作。Selector 的已选路径不可用时只能走配置的 `final`。VLESS UDP/443 拒绝等针对目标的策略仍在准入时终止。见[经出口的 UDP](../reference/groups.md#经出口的-udp)。

## 策略语义

| 策略 | 运行时行为 |
| --- | --- |
| Selector | TCP 和 UDP 各维护一份选择。健康过滤之前，按顺序找对应网络的运行时选择、`group.default`，然后是第一个成员；只有 tag 缺失或不是成员时才继续往后找。没有合格叶节点时，只执行显式 `final` 或同叶 TCP 最后尝试。原生 API 可写 tcp、udp 或 both；Clash 写 both，读的是 TCP 投影。写 both 时一次校验、原子发布。有效选择按网络持久化。启用 `interrupt_connections` 时，会关闭捕获了该组路径的旧 transport owner，不只是删掉 tracker。 |
| URLTest | 选择最小减半递推移动平均，TCP 和 UDP 各存一份选择，应用 tolerance 滞后，并在拨号和选择查询时 lazy 重算。真实选择变化时可以调用 `InterruptCallback`。 |
| LoadBalance | 按声明顺序轮询合格成员。每个组的 TCP 和 UDP 各有一个独立的 `AtomicUsize` 游标。轮转从不调用 `InterruptCallback`。 |
| Fallback | TCP 和 UDP 各自固定为声明顺序里的第一个合格成员。 UDP 优先使用本组符合条件的 TCP 选择。 |
| Score | TCP 和 UDP 分别从热池选一个合格叶节点；同一目标反复失败可绕开现任。 |

组中断靠连接建立时捕获的已选组身份或路径，加上网络选择，精确匹配 TCP/UDP owner。它不按当前组成员或叶名称重建匹配，也不依赖流 recorder 是否启用。显式选择在发布前捕获旧集合；回调在同步 guard 之外运行，然后等待选中的网络确认关闭。选择没变就不会重拨。TCP 绑定 UUID、cancel 和 completion；UDP 绑定 token、generation 和 source view，并确认 backend 和 driver 已经退役。共享 XUDP 不会关闭其他 view 的 carrier，也不重放数据。选择已经发布、但关闭确认失败时可以返回错误，这不表示回滚。

同一已捕获 owner 的并发 close 共用实际完成结果。退役失败也由所有等待者继承；不会仅因为已经处于 Closing 或 Failed 就报告 `Gone`。不存在或已被替换的 owner 仍是 `Gone`。自动中断回调只发起退役，需要确认的调用者等待该 owner 的 completion。

组配置和运行时选择是分开的。受限的原生 JSON Patch 按解析器记录的来源位置，经既有协调器写入 `.dae`，完整校验后才执行真正的 reload。已接受的配置 revision 和磁盘文件的 SHA-256 分别校验，激活前还会再查一次 revision。配置里的 `icon` 只以校验通过的 HTTP(S) URL 或 data URI 展示；至少 8 字节长的 listener secret 值会被遮蔽。honk 不推测图标，也不下载图标。自动策略的固定成员只存在于当前 GroupManager 中，配置一激活就失效。节点和 provider 的创建、删除走另一套主文件源事务；修改已有条目仍用源 PUT，见[API 参考](../reference/api.md#主文件条目与-geodata-管理)。

`tcp_udp_affinity` 默认开启。URLTest 和 Fallback 在竞速或排序前，从过滤后的 UDP 候选中查找 TCP 固定项或缓存选择。各组独立解析，UDP 固定项优先。预热在截断列表前把合格的首选节点提前，不提交切换。

### Score 评分与生命周期

Score 在锁定 UDP 前读取 TCP 固定项或胜者。前台选择可对齐 UDP 胜者，不计为晋升。预览不安装投影池。UDP 探测轮次仍采样 RTT 并允许故障转移，但 TCP 选择可用时抑制晋升。熔断、目标规避、重试和慢流限制仍然生效。

每个 Score 组分别维护 TCP 和 UDP 分片。路径与健康过滤后，只从热池选一个叶节点。登记叶节点数为 `n` 时，容量为 `min(n, clamp(ceil(sqrt(n)) + 1, 4, 12))`。嵌套组只贡献当前代表。同一叶节点、地址族和目标在十分钟内发生两次目标故障后，后续请求降低该路径的优先级，不必更换整个分片的胜者。每个分片最多保留 256 个目标键。

三个独立的硬故障触发熔断，退避从五分钟倍增至最多六小时。到期后，TCP 只放行一个持有 60 秒租约的恢复尝试；UDP 使用来自同一来源的不同轮探测恢复。恢复需要两次成功。共享载体的同一故障不重复计数；目标拒绝不熔断整条线路，客户端断开也不计为节点失败。已准入的流保留实际路径和成员身份。TCP 建立失败可在原截止时间内改试另一个合格叶节点一次，不推断 `final`，不重放负载。

常规探测只比较同轮、同来源、同地址、同 authority 和同方法的 RTT。挑战者通常需连续两轮比现任快至少 15 ms 或现任 RTT 的 20%，取两者较大值。现任的有效载体压力提示可将要求缩为一轮，但不降低门槛。满池常规替换有测量值的节点、`idle_timeout: 0` 时比较已测 TCP 拨号 RTT 也用同一门槛。首圈每轮最多探测两个不同的直连冷节点，之后每五分钟轮测一次。补空位、UDP 对齐、故障转移和回退不要求延迟优势。

Score 按首个物理跳点的主机划分集群，忽略端口。代理链归入入口节点的集群。Direct、Block 和主机未知的节点没有集群。慢流逃逸、启动时延试验、故障转移或丢包逃逸时，如果其他集群的最快合格备选比同集群最快备选多出的 RTT 不超过后者的 50% 与 40 ms 中的较大值，Score 优先选其他集群。拨号晋升不受此偏好影响。

热池满时，子组代表和受 Canary 保护的槽位不参与替换。优先替换允许驱逐的熔断或 UDP 数据探测失败节点，即使它是现任或首选；其他情况下保护现任和首选节点。未降级的冷节点在 RTT 不更高时可优先替换降级节点，也可替换占用至少三个槽位的集群中的节点，引入热池中尚无的集群。后一种情况要求双方集群已知。每次替换后重新统计，其他情况仍按常规速度门槛处理。

子组因特定目标临时绕行时，父组保留原槽位。准入时复查原槽位和两个节点的熔断状态，按实际使用的叶节点记录反馈。

租约到期允许下一次尝试。长连接只有在租约未被取代时才能结算，首次确认成功即释放租约。已熔断的 TCP 节点连续三次试探无结论（取消、拒绝、目标或路径失败、未确认成功或放弃结算），或建立后发生一次 I/O 故障，便重新退避。这只限制恢复流量，不增加节点故障或目标规避计数。多组准入回滚、丢弃和显式关停不计入。

热池中的叶节点全部熔断时，TCP 的 `TrippedFallback` 按 `avoid`、待恢复状态和上次尝试的时间戳轮转叶节点。只有标记为 `fresh` 且已确认成功的尝试才计入恢复。同一叶节点累计两次后即解除熔断并晋升为胜者。失败时，Score 设置 `recovered = 0`，轮转到下一个叶节点，不推进退避。

没有可用热节点时，每轮都可立即探测冷节点。一个合格直连冷节点成功即可恢复替换。UDP 可以替换熔断的直连槽位；只要还有热节点可用，TCP 就保留这些槽位供真实连接试探。两次复位之间的替换上限为热池容量加二。仅靠拨号测量的 TCP 在两条独立慢流后可以改试未测节点，常规拨号晋升仍须实测。

Score 优先使用实际 QUIC 结果，包括明确的失败。没有 QUIC 测量时才采用 DNS。若同轮有可用节点，可立即故障转移；若 QUIC 全部失败，则不新增相对惩罚。这不关闭普通 UDP 通路。通用控制命令分发器在切网时重置 Score 临时状态，定时 ECS 重试不触发重置。独立的数据包端点维护和嵌入式刷新处理不在此范围内。

只有活跃、未固定且使用探测的现任能请求比较。开启亲和时，UDP 与 TCP 首选节点一致或 TCP 固定到子组时，UDP 不重复请求。唤醒、换主、固定项变更或重载前的旧压力不计入。每个网络的两个地址族合计每 15 秒最多触发一次请求。

载体采样要求流量活跃且 ACK 有进展。发送有效载荷的样本最多累计 30 秒，不计纯接收期间的 ACK。每个窗口至少发送 32 个包，且发送量达到 4 KiB 或 32 个数据报。连续三个窗口各丢包至少三个、丢失字节数非零且丢包率至少 5% 时报告压力。Linux TCP 连续三个活跃样本的发送 MSS 大于零、小于 536 字节且不超过通告 MSS（至少 1024 字节）的一半时，也报告丢包压力。间隔超过 10 秒会打断连续计数；没有活跃且获确认的流量时，RTT 基线最多保留 120 秒，保活包不延长有效期。

每个方向需在 1 至 8 秒的持续传输中累计至少 64 KiB。长时间停顿、孤立突发和保活包不能证明持续吞吐。两个方向独立上报完整窗口。Score 在连接结束时或经过 2 秒后的决策中确认慢流。引擎关闭或放弃观察时撤销该流的计票。空数据报和连接结束不会产生速率样本。两条独立慢流可触发一次带冷却期的切换，即使没有备选也会清除这次计数。晋升后进入 30 秒、最多五次准入的 Canary 观察期；符合条件的硬故障触发回退，仅目标失败不回退。

Score 可在熔断前切换。最近 32 个已结算业务结果中，至少有 8 个样本且失败占比达到八分之一时，可触发故障转移。120 秒内若 3 个不同 IPv6 主机无回复，可仅避让 IPv6；若 4 个不同 IPv4 主机无回复且近期没有有效回复（TCP 为 10 秒），可切换胜者。仅 DataUdp 业务回复恢复数据路径信心。只有已接受上传、没有任何下行且上游先正常关闭才计入静默关闭。多个站点被静默拦截也可能被误判为出口故障。

分方向峰值每 30 分钟衰减一半。慢流门槛从 512 KiB/s 起，峰值达到 4 MiB/s 后取峰值的四分之一，最高 4 MiB/s。快速窗口清除本方向不晚于该窗口的慢流票，并撤销同一条流在两个方向尚未确认的慢流票。若 2 秒宽限期届满或连接结束后已经切换，迟到的报告不会撤销这次切换。Remote 和 Direct 每条流各保留最近 8 个已完成窗口，Direct 的两个方向共用这段历史。备选也慢或时延试验未决时，暂停试验 10、20 或 40 分钟。同源探测的共同 RTT 上涨最多抑制活流纠偏 120 秒。除常规延迟晋升外，新鲜丢包证据可触发逃逸；同轮实测备选 RTT 不得超过现任的 1.5 倍与现任加 40 ms 两者中较大的值。

速率达到 512 KiB/s 但低于抬升后的门槛时，若同方向在过去 30 秒内有快速样本，则不累计慢流。在此区间，仅同一已知主机的两条慢流不会触发逃逸，第二个主机的慢流仍可触发。低于 512 KiB/s 时两项限制均不适用。

可比的 TCP 中继采用开流耗时加首次接受发送至首次接受回复的时长，不计首次发送前的空闲，不使用预建成品连接或经组出口的开流耗时。两个端点退化，或至少四个端点的下四分位数过高，可启动 30 秒、最多五个样本的时延试验。仅在此试验中，UDP 亲和暂时跟随仍可用的前任。未决退回计一次真实回退，不因源站慢惩罚备选。

只有前台 TCP 中继的首次选路能在未设置 `exit` 的 Score 组中主动校准。根 Score 组可设置 `check_url`。嵌套 Score 组不能设置 `check_url`，所选路径上的祖先必须都是未设置 `exit` 和 `check_url` 的 Selector。未选中的兄弟分支配置出口不影响校准。固定到某个成员的自动组不算 Selector。重试和回退不能复用校准票据。只从直接成员中选取前两名普通热备和至多一名恢复候选。同目标地址族、主机和端口有近期基线时，最早第 32 次选择可校准；有近期持续速率时，最早第 64 次可校准。单次占位两秒，提交间隔至少 15 秒。换主使未决比较失效。三对时延样本或明显的方向速率优势可证明备选更好；恢复必须验证原问题，包括每个受限方向。

Native 和 Clash 报告试验成功、失败和取消次数。每条校准流只在首次有效比较时计一次；前两对有效时延样本计成功，第三对按判定结果计。尚无结论时，当前任期内的有效错误或无应答计失败，未得出结论的关闭、丢弃或任期失效计取消。时延试验在判定或发生符合条件的故障时计一次，未决即被丢弃则计取消，回退不重复计数。校准已计入业务连接，因此 `trial_starts` 保持为零。

#### 有条件的验证结论

读取不会初始化热池或占用恢复租约。覆盖数反映不同的合格叶节点及其热池成员身份，不是全组两两比较。已评估的热候选全部处于熔断退避时，`score_verification` 报告 `selected: null`、`next_action: Backoff`、`question: Recovery` 和 `wait_reason: Backoff`，并保留 `candidate_count` 和 `evaluated_count` 的实际计数。排名为空时仍保留最近的真实切换和 Canary 回退次数。保留胜者的重载只拦截旧轮次，不生成切换事件。详见[组 API](../reference/api.md#节点与代理组)与 [Clash 兼容视图](../reference/api.md#score-验证信息)。

### URLTest 排名与滞后

延迟用减半递推移动平均：

`next = (previous + sample) / 2`

第一个样本直接把平均值初始化。这个算法沿用 dae 的 `min_moving_avg` 语义：近期变化能较快体现，单次抖动不会成为既定值。

`SelectionNetwork::Tcp` 和 `SelectionNetwork::Udp` 各自保留胜者。TCP 用 TCP 探测的平均值；组配置了自定义目标时，改用 `(member tag, check_url)` 的平均值。未命中亲和选择时，UDP 先用 `DataUdp`，再用 `DnsUdp`。仅当 `tcp_udp_affinity: false` 时，如果在当前地址族下，所有合格候选在这两个域保留的移动平均值里都没有真实的 UDP 排名依据，就沿用 TCP 的选择。仅由拨号失败产生的合成样本不会让这个回退失效；真实样本被历史环形缓冲区淘汰后，保留下来的排名依据仍然有效。所以有效的回退顺序是 `DataUdp → DnsUdp → TCP`。

有效 tolerance 是 `max(configured tolerance, 1 ms)`，即 `group.tolerance.max(1)`。满足下式时保留当前选择：

`best latency + tolerance >= incumbent current measured latency`

当前选择的基线在每次选择时重新读取，不保留胜出时的旧值，所以已经退化的现任可以被替换；这与 sing-box 的 `Select()` 行为一致。现任如果带着未清除的失败标记，即 strike，就跳过滞后，立即替换这个刚失败的节点。

探测失败只更新活性和冷却，不产生合成延迟样本，也不记排名 strike。只有连续两次真实拨号失败，才会追加一个不显示的 10 秒合成占位样本，并记一次失败 strike。单次瞬时失败，也就是这条流量被重试 race 救回的那种，不留下任何选路状态。连续计数只在真实拨号成功时清零，所以探测活着但拨号失败的节点仍会继续累积失败。真实历史和移动平均都保留，但带有未清除拨号失败 strike 的候选会排在所有未降级候选之后。strike 只有连续 `max(strikes, 2)` 次真实成功后才会清除，避免不稳定节点靠一次探测成功就重新排到第一。

真实流量也会直接回馈排名，但只对 TCP 生效。每个节点为自己新鲜的拨号延迟维护一个自引用 EMA，α=1/8，前 3 次拨号算预热期。命中就绪连接池的拨号没有网络往返，不计入。连续 3 次拨号慢于 `max(min(2×EMA, EMA+500 ms), 250 ms)`，在 `report_dial_latency` 里写作 `max(min(2×ema, ema+500ms), 250ms)`，就记一次失败 strike 并触发紧急探测。250 ms 的下限是为了避免当前选中的低延迟节点因正常负载抖动误判，例如从 60 ms 变成 120 ms。探测的移动平均不受影响。误报，也就是目标分布变化而非节点变差，会自行恢复：紧急探测成功后，连续的探测成功会清除 strike。渐进式劣化仍由探测周期负责；UDP 劣化还是按探测周期加 `DataUdp` 流量阈值处理。

权威 URLTest 建立失败保留既有的一轮前三候选重赛。重赛的新 deadline 不会创建另一份原始 Score 业务，即使首轮在自己的 deadline 之后才结束。Score 所属建立失败则至多顺序尝试一个不同叶节点，在排名前排除失败 `NodeId`，不要求普通评分先改选。只有首次选择就是 `TrippedFallback` 时，`score_retry_dial_plan` 才允许重试使用 `TrippedFallback`。Score 两次尝试共享一个绝对建立 deadline 和物理拨号预算；规范解析保留 Selector 选择，只允许首选真正经过的 final 组边，显示名称不授权兜底。类型化本地拒绝、未通过 admission 时容量耗尽、取消和 generation 关闭均为终态；应用负载写入后不重试。

组的 `check_url` 会建立独立的 TCP-only 存活性和延迟状态，key 为 `(member tag, check_url)`。失败只会从使用该目标的组中排除该成员。Selector 组忽略 `check_url` 并打印 warning。任何策略的组在超过 `idle_timeout` 后都会暂停周期探测；未设置时使用健康层默认的 30 分钟，`idle_timeout: 0` 让组在两次选择之间保持空闲且不会触发逐次选路唤醒探测。经由未固定自动组的真实选择会立即唤醒其直接成员及实际遍历到的自动子组，而活跃的 `Selector`（或对应网络已手动固定的自动组）绝不唤醒未选中的直接成员或未选中的子组。Selector 当前选中的节点（TCP 和 UDP 选择）、自动组中手动固定的节点（含该组的自定义 `check_url`）以及非内置 `final` 节点在所属组空闲时仍持续探测。在两次完整周期之间，空闲恢复仅在所属空闲自动组在 IPv4 TCP 或可承载 UDP 的数据 UDP 上已没有任何存活的非内置可达叶节点时才探测被暂停节点（跳过 `DnsUdp` 与未选中的 `Selector` 成员），并在自定义 `check_url` 组全员失效或固定成员失效时执行恢复。

## 嵌套代理组与成员身份

`Group.groups` 指定子组。每个子组只贡献一个候选：该子组策略针对当前网络和地址族选出的叶节点。父组将其作为一个成员排名或固定，不把所有后代合并进父策略。

解析受 `MAX_GROUP_DEPTH = 8` 和每次遍历的 visited set 限制。构造阶段还会对组边执行 DFS，切断每条形成环的边并打印 warning，防止异常组图阻塞选择或内省。分配 eBPF outbound ID 和登记健康检查时，都遍历配置自身的组图（`honk_config::group_graph`），深度上限相同，也按路径防环，但不切边，所以被切掉的边不会把叶节点挪到另一个 outbound 槽位；组的空闲探测表则只记录各组的直接节点成员与直接节点 `final` 边，使嵌套子组仅在实际遍历到时才被激活。

成员边与显式 `final` 边使用同一个有界递归解析器。子组策略没有合格选择时，
只沿自己的配置 final 继续；父组仍把该子组视为已选成员。Final 链保留选择链和
Score 归属。普通成员/展示列表不包含 final 边；健康注册、预热发现、Score 成员
和 datapath 连通性使用包含 final 的可达集合。叶节点健康转换会重算所有受影响
祖先的 alive slot，而不只更新首次映射到的一个组。IPv6 健康地址族重试会先选
可用的普通 IPv4 代理路径，再执行 final，业务目标地址族不变。缺失或成环的
final 仍然拒绝；这里不重试传输错误或终态 packet rejection。

Selector 在候选展开和健康过滤前绑定具体节点或子组成员；按名称配置的默认选择和 Clash 写入在节点 tag 重复时，按声明顺序绑定第一个匹配的 `NodeId`；原生成员 ID 可选择特定直接成员。服务选择只对已选子组执行 Apply，再检查父组健康条件；不预览未选兄弟，也不要求子组已提交的 Peek 必须先成功。TCP 与 UDP 的已选路径不可用时，都只能通过其显式配置的 final 继续选择。候选保留来源子组的引用，不再根据显示 tag 反查身份。选中的自动策略子组仍可在自己的成员范围内选择其他叶节点。唯一 TCP 叶节点的最后尝试遍历也遵守每一级 Selector 选择，而显式延迟测试仍可检查全部成员以发现恢复。

展示和 API 输出仍使用成员 tag；即使物理拨号落到更深的叶节点，实际选择也会单独保留具体节点或子组身份：

| API | 返回内容 |
| --- | --- |
| `node_names_in_group` | 直接节点 tag 加子组 tag |
| `leaf_node_names_in_group` | 该组下可达且去重的真实叶节点 |
| `delay_test_members` | 每个有效成员一个 `(member tag, current leaf)` 对 |
| `selection_chain` | 从组经已选子组到叶节点的当前链 |

自定义 URL 探测会在每个周期重新解析 `delay_test_members`。子组通过其当前选择接受探测，但结果记录在子组 tag 下。因此父组把子组视为一个稳定成员，符合 sing-box RealTag 语义。

## 冷启动 URLTest UDP 准备

只有没有可用测量值的顶层 URLTest 计划，才能准备多个 UDP transport。候选按绝对偏移 `0 ms`、`30 ms`、`80 ms` 启动，之后每隔 `80 ms` 启动一个，同时最多三个准备任务。绝对调度可以避免较早的慢任务把后面所有启动时间一起推后。

第一个成功且仍然合格的候选获胜。出现胜者或到达 deadline 时，honk 会在 scheduler 返回之前中止并排空所有已启动的 loser。随后它再次检查胜者资格，并在 endpoint 发布或发送第一个应用报文之前提交协议状态。只有已经观察到的准备 `Err` 会影响流量健康。未启动的任务、取消、已经变为不合格的成功结果，以及成功排空的 loser，都是中性的；排空时发现的已完成错误仍算已观察错误，会计数。AnyTLS 用调用者自己的 provisional pool slot，所以 loser 不会发布 session。QUIC 协议构建 detached client，只发布最终胜者；loser client 连同它的推测任务一起关闭。

权威单节点计划和冷启动 URLTest 共用一个绝对的 transport preparation deadline：`max(10s, 4 × connect_timeout)`。它在前面的准备开始前就建立，覆盖代理主机名解析、物理拨号 admission、协议／控制协商、stagger 等待、满三个任务时的容量等待，以及最终胜者的 commit；到期后不再启动新候选。此前的嗅探／路由，以及之后的 reply socket 创建、endpoint driver ready 和报文发送，不在这段 deadline 之内，继续按各自的生命周期或 I/O 上限处理。

## 健康状态与探测

`AliveDialerSet` 使用节点 `NodeId` UUID 作为节点健康状态、注册、历史、紧急触发器与延迟集合的 key。显示名只用于日志和探测查找，不是身份。每个节点有六个独立状态：三个域分别覆盖 IPv4 与 IPv6。

| 失败来源 | `Tcp` | `DnsUdp` | `DataUdp` |
| --- | ---: | ---: | ---: |
| 周期探测 | 3 | 3 | 3 |
| 真实流量 | 10 | 3 | 50 |

探测失败和流量失败各有独立的计数器。探测失败用 5 秒到 300 秒的指数冷却。另有一个 `min(5s, check_interval)` 的恢复调度器，只检查冷却已到期的死亡域和地址族；深度退避的状态仍按 300 秒节奏继续探测，不会永久停掉。

周期检查用 `Tcp`/IPv4 和 `DataUdp`/IPv4 的冷却分别决定 TCP 探测和共享 UDP 探测的 admission。TCP 还在冷却，不会阻止已经到期的 UDP 探测。派发时两个条件都还没出冷却的节点不会创建 worker，留到后续周期再查。只做 TCP 的紧急探测只清除节点的 TCP IPv4/IPv6 冷却，两个 UDP 域的冷却保留。

作为对比，Go 版 dae 用 TCP=1，一次短暂的探测丢包就会在 URLTest 选择前把当前节点从候选集里移出，绕过 tolerance 滞后。

死亡状态通常需要连续两次探测成功才能恢复。相关链路、地址或路由变化后，`notify_network_change` 会清除旧冷却，把已死亡状态的连续成功计数设为恢复阈值减一，并触发探测，使一次新的成功即可验证恢复。新注册节点有 60 秒宽限期；其间非强制失败会写入记录，但不计入死亡。健康状态为每个节点、域和地址族保留连续的探测与流量失败计数。

| 探测路径 | 行为 |
| --- | --- |
| TCP | 通过节点向 `tcp_check_url` 发送配置的 HTTP 方法；HTTP 探测不适用时，改成裸 TCP 连接。`ProxyHttpProber` 把 HTTP 执行交给 outbound 的共享测量路径。只有 `NodeRuntime::is_warm_or_stateless_for(WarmRequirement::Session)` 成立时才复用 runtime，否则探测结束后关闭 guarded cold runtime。只有成功的 warm-path RTT 会进入对应 TCP 地址族的状态；setup 和目标交换失败只更新 liveness/cooldown，不贡献 latency，也不记 ranking strike。 |
| UDP 健康 | 通过节点的 packet path，向第一个 `udp_check_dns` 目标发一个最小的 DNS query。它单独检查 `NodeRuntime::is_warm_or_stateless_for(WarmRequirement::Udp)`；这个 requirement 没有预热时，探测结束后关闭 guarded cold runtime。DNS 成功给两个域各记一次成功，即使 HTTPS 目标不支持 H3。两项都成功时各取自己的 RTT。DNS 失败给两个域各记一次失败；若 QUIC 握手成功，则只有 `DnsUdp` 失败。死亡的域通常要连续两次成功才恢复。第一次只解除冷却，不发复活通知，也不写入排名 RTT。真实流量收到回复仍可立即恢复。UDP 探测不改变 TCP 健康状态。 |
| Score QUIC 质量 | 调度选中的 UDP 探测可对配置的 HTTPS 目标发起 ALPN 为 `h3` 的 TLS-in-QUIC 握手。其 `DataUdp` RTT 不计为业务成功或吞吐样本。 DNS 失败时，成功的握手计入 `DataUdp` 的恢复进度。 |
| 按组 URL | 用和全局 TCP 探测相同的临时暖路径计时，探测动态解析出的 `(member tag, current leaf)` 对。状态是 TCP-only，连续三次失败即死亡，冷却和恢复规则同上，连续两次成功才恢复。reload 时 `sync_group_check_urls` 替换有效的组/URL 注册表。 |

`has_udp_state(node)` 用来区分两种情况：节点从没观察过 UDP，以及节点已被明确观察为死亡。对普通 endpoint，终止性的 send/receive error，以及从未收到 reply 时的 idle expiry，会在 driver 捕获到 terminal 的 per-flow Score outcome 之后上报 `DataUdp` failure。对来源共享协议，transport health 由 source owner 报告，每个绑定 endpoint 仍保留并结算自己的 Score reporter；匹配的 reply 属于对应 endpoint，外来的 reply 没有 flow Score owner。source 的 terminal event 会退役它的 endpoints，并把 terminal outcome 分发给这些流。

类型化 policy、size，以及 `PacketRejection::Capacity` 拒绝，对候选都是 terminal，但不影响 health 或 Score；CLI 调用方收到的是 capacity error，不是 `NotApplicable`。单包拥塞、已有 reply 之后的 idle expiry、主动退役、节点死亡取消和进程关闭，也都不影响健康。alive→dead 转换会调用带 `(NodeId, name)` 的控制面回调，清除 pool connection 和 UDP endpoint。同族的另一个 UDP 域已经明确存活时，就跳过这个 UDP 域的死亡清理，避免被阻断的 `:53` 探测把正常流一起清除。

每个节点最近一次真实 TCP 延迟样本每 60 秒写入状态数据库；启动时只恢复不超过 24 小时的样本。存活性不从缓存恢复。合成的 10 秒占位样本带标记，不出现在历史里，不进入移动平均，也不会当作最近真实样本持久化。选择降级由失败 strike 计数负责，与占位样本无关。

- `src/alive/` API 包括 `register_node`、`notify_check_tcp`、`notify_check_dns_udp`、`record_dial_failure`、`report_dial_latency`、`notify_network_change`，以及应用 `HealthSignal` 类型流量与探测结果的 `apply_signal`。组表和 `(member tag, check_url)` 状态仍以名称为 key，因为组没有 NodeId、成员可能是子组，即 sing-box RealTag。
  `mod.rs` 负责 registry、阈值、探测退避和紧急触发队列。`store.rs` 负责逐节点健康状态、集合和失败计数。`health.rs` 负责信号应用、恢复、回调和连通性发布。`probe.rs` 负责 HTTP/raw-connect 的 `probe_node`，以及经 `dial_udp_transport` 的 DNS `probe_node_udp` 测量。`runner.rs` 负责健康检查的 admission、取消和排空，并发探测周期，以及周期、恢复、紧急三种探测循环。`urltest.rs` 负责按组的 `(member tag, check_url)` 探测 registry。`collection.rs` 负责 `DialerCollection` 的延迟、移动平均和拨号失败追踪。`latencies.rs` 用操作复杂度 O(1)、容量 10 的环形缓冲区，测量的 `SystemTime` 提供真实 Clash 历史时间。`last_real_sample()` 排除合成条目，避免仪表盘显示错误的 10000ms。

`honk-outbound/src/urltest.rs` 负责 HTTP 请求构造和测量，URL 解释委托给
`honk-config::check` 的规范解码器。core 和 generation URLTest 还共享显式的冷
session 预热，并在创建资源或反馈之前保留一个可以失败的节点 admission；独立工具调
用保留 handler 内部的 setup 和 CLI 外层的 deadline。请求使用不含凭据的 authority，
只保留非默认端口，去掉 fragment，原始路径、查询串和点段照旧；只有查询串的 URL 写
成 `/?query`。HTTPS 会验证证书并协商 `h2,http/1.1`，禁用 server push。第一轮用
HEAD，第二轮用配置的方法，delay 测试是 HEAD；两轮最终响应的解码状态都必须是有效
的 200–499。HTTP/1 会在同一轮内先消费临时响应头再读最终响应，但不支持协议切换；
每轮响应头累计上限 16 KiB。HTTP/2 的响应头列表用同样的上限。

HTTP/2 探测连接遇到第一个本地检测到的协议错误就终止，避免后面的远端 reset 盖掉已
经拒绝的响应头错误、误触发首轮样本回退。已取消流的记录保留窗口是每轮超时的两倍，
覆盖两轮请求的预算，迟到的合法 warm 流帧仍可忽略。每次探测最多保留两条流记录；完
成或取消时随连接释放，不等记录过期。

报告值是第二轮热路径的 RTT，不含代理拨号、目标 TLS 和 session 准备。第二轮传输失
败时可以返回已验证的第一轮样本；HTTP/1 要求没有部分响应，HTTP/2 接受正常的
GOAWAY 或远端 `REFUSED_STREAM`，畸形或部分响应仍然算失败。冷可复用探测会关闭
guarded runtime，HTTP/2 driver 在完成或取消后停止。准备、拨号、TLS、HTTP/2 启动
和每轮请求各有阶段预算，core 保留连接超时。delay URL 留空时用
`https://www.gstatic.com/generate_204`。健康调度由 `alive` 负责，只有真实流量会
增加拨号失败 strike；组 delay 的并发上限仍是 10。API 返回的首轮预热回退值不会作
为配置方法的 Score 证据发布；只有成功测得的第二轮才更新该方法的质量 cohort。

## UDP 候选资格

普通数据 UDP 候选确认承载能力后，按以下规则判断健康状态：

- `DataUdp` 存活或 `DnsUdp` 存活：可选择。
- 两个 UDP 域都明确死亡：排除，即使 TCP 存活。
- 从未记录过 UDP 状态：继承 TCP 存活性。

路由 UDP 还会检查匹配健康域和代理健康地址族的实体跳故障及有序前缀故障。前序各跳的 TCP 必须健康。交付的回复提供新的 UDP 路径证据。主动恢复需要显式配置同族 DNS 目标，移除原有路径后结束。见[出口存活](../reference/groups.md#出口存活)。

## eBPF 连通性发布

eBPF 存活槽归组所有。普通组按槽的健康域和地址族，对合格的可达叶节点状态取 OR，并保留单叶节点 TCP 准入例外。带出口的组通过组管理器预览路径资格。能到达支持 UDP 的配置链的组也用该预览计算 UDP 槽。相关跳点、前缀及 Selector 变化会按已提交的槽编号重新计算受影响的路由 UDP 槽。预览保留策略计数及试用预留。见[出站存活状态](./datapath.md#出站存活状态)。

reload 先把旧组或新组布局需要的所有 slot 置为存活，让转换期 fail-open。发布新路由 generation 后，honk 再写入精确的新组快照。这样组重排不会继承过时的 ordinal 状态；精确发布中途失败时，还没填的转换 slot 保持 fail-open，不会错误地把某个组标成失活。

## 预热与所有权

预热有三个相互独立的机制：

| 机制 | 候选与生命周期 | 保留资源 | 边界 |
| --- | --- | --- | --- |
| 启动预连接 | 仅在启动时运行一轮；先取各组当前选择，再按配置顺序。只有可池化裸 TCP 的代理节点合格。 | 向池中存入一条服务端裸 TCP 连接 | `'auto'` 最多选择 8 个节点；`0` 关闭。它不持有策略 retention bit。 |
| Selector 固定 | 追踪每个 Selector 的 TCP 配置选择叶，包括不健康的显式选择；共享叶按 UUID 去重。UDP 预热另按 UDP 选择。 | TCP path 选择的可复用 session（AnyTLS 或 VLESS H2/shared Mux.Cool）、一个 QUIC client/connection，否则一条服务端裸 TCP | 有效选择变化会立即唤醒；10 秒周期修复丢失、已消费或已过期状态。 |
| UDP 预热集 | 需显式启用；每轮对每个地址族重新选择各组 top `min(N, 3)` 的可复用 UDP 叶节点，再按 UUID 全局去重。 | UDP path 选择的可复用状态，包括 VLESS H2/shared/separate Mux.Cool pool，或一个 QUIC client | 最多并发 4 个预热尝试；进程保留集会重新排名并封顶 `4 × N`。 |

Selector 和 UDP ownership 是 reusable node runtime 上两个互相独立的 bit。
`WarmRequirement::Session` 跟随 TCP path，`WarmRequirement::Udp` 跟随 UDP path。
所以只有 UDP 的 VLESS pool 不会改变 direct-TCP warming 或 bare-TCP eligibility。
移除一个 owner 时，另一个 owner 仍可保留共享 pool；最后一个适用的 owner 释放后，
才停止后续复用并排空资源。active 流不会被切断，启动预连接只往池里放初始连接。

reload 时，配置没变的节点把现有 `NodeRuntime` 转给 replacement，包括 AnyTLS、
VLESS pool/source key 和 QUIC 状态；配置变了的节点得到 fresh runtime。现有
outbound maintenance pass 会和其他 idle resource 一起回收未受 retention 的 idle
VLESS carrier，不创建新的 protocol timer。

原生探测固定成员到叶节点的 association 以及 generation owner，不推进策略状态。实际的 TCP-connect、HTTP 和 TCP/UDP DNS 测量保留传输协议、用途、地址族和冷热状态；过期或取消的结果不发布新的健康状态。探测、geodata 和共享下载使用配置的目标，不设地址或端口白名单。谁能写配置、谁控制订阅内容，谁就决定这些目标；provider 内容属于可信的配置。探测仍然固定解析出来的 IP。参见[有界探测](../reference/api.md#有界探测)。

## 拨号 admission 预算

`max_concurrent_dials` 默认为 64，并为物理代理连接和协议握手各创建一个 generation-local semaphore。配置值会被启动时算出的不可变进程级描述符 gate 限制。reload 可以改动替代 generation 的本地上限，但重叠的新旧 generation 仍共享同一个进程 gate。

Ready 池命中和已预热 generation 传输上的逻辑流不占额度。`block` 不会拨号；`DirectHandler::dial` 和其他物理连接一样经过 `admit_physical_dial`。已经卸载到数据路径的直连流量，以及通过标记 HTTP 客户端直连的 UI 下载，不使用这个 handler 的 admission gate。裸 TCP 池命中仍要执行协议握手，所以仍受拨号预算 admission。

每条 VLESS 物理 carrier 还要从启动时确定的进程 carrier gate 取得 permit，reload
generation 和 DNS fork 共用这个 gate。permit 跨越 provisional、active、draining
和 idle carrier I/O，一直持有到 task teardown。这个全局 gate 就是权威边界；
Mux.Cool 不再叠加逐节点两 carrier 的限制。

## 相关文档

- [出站设计](./outbound.md)
- [控制面设计](./control-plane.md)
- [组参考](../reference/groups.md)
- [全局参考](../reference/global.md)
