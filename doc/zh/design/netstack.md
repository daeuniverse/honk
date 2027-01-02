# 用户态网络栈与 WireGuard 隧道

`embedded` 构建支持调用方移交的单队列裸 IP TUN。调用方提供捕获预算（通过 `PacketScope::bare_tun` 适配 24–32 MiB 预算档位），单个栈获得其中一半并启用 15 秒 `FIN_WAIT_2` 孤儿超时；所有计账栈（`Stack::new_accounted`，涵盖 XDP、独立 TUN 与裸 TUN）在槽位压力下均会按 O(1) 淘汰最旧的未耗尽 `TIME_WAIT` 墓碑。Linux 守护进程则为所有 XDP/TUN scope 推导一份根捕获预算；有效内存未知时回退 `CAPTURE_MEMORY`（384 MiB），大内存主机会放大至最高 4 GiB。裸帧不含 virtio 头，始终校验和，不启用分段卸载。发往已配置虚拟 TUN DNS IP 的 `AppDirect` UDP/53 与 TCP/53 查询直接转发到物理后备 DNS（非 53 端口流量在本地拒绝）。必须关闭 NFQUEUE，不支持接口捕获、流量标记、Host 身份以及进程或 MAC 规则。该配置不会创建 VPN 服务。

裸 TUN 按活跃流数预留 Direct TCP 槽位，`TIME_WAIT` 别名不占这些槽位。24 MiB 预算下有 256 个槽位。每个队列最多容纳 64 条、合计 512 KiB 的 UDP 回复，以及 64 条待处理的 ICMP 拒绝请求。回复缓冲区和流分块的缓存上限分别是 128 KiB 和 256 KiB。本地 TCP 直接嗅探接收缓冲区，每条流为下载预读预留 4,144 字节。

队列线程在提交 SYN 前核对网络代次和 UID 决策。延迟确认的 Direct 连接从原始 SYN 开始计时，收到最终 ACK 后才挂接套接字。正常 EOF 且接收数据全部读完后，应用槽位可先释放。原流仍负责未完成的输出和协议退休。

嵌入式启动忽略守护进程监听器的密码和 UI 设置。裸 TUN 读取线程意外退出时，引擎先撤销套接字保护，再报告 `failed`。停止隧道仍会等待该线程退出并返回其错误。

`honk-netstack` 是 sans-I/O IPv4/IPv6 TCP/UDP 栈。`Mode::Endpoint` 仍是 WireGuard 默认客户端行为；`Mode::Transparent` 提供被动 TCP、无状态 UDP、有界重组和 ICMP。core packet 嵌入及显式配置的 [XDP](./datapath.md#full-xdp-启动)/[TUN Endpoint](./datapath.md#linux-tun-endpoint) 使用它，Stack API 本身不授予抓包权威。除非另有说明，本页描述未改变的 Endpoint 行为。与其他用户态子系统一样，代码主要由 AI 编写，仍须维护者审查。

出站侧的行为（注册表、流、失败归因）在下文从栈的角度概述，规范见[出站设计](./outbound.md#wireguard-隧道)。节点字段和分享链接见[节点参考](../reference/nodes.md)。

## Crate 边界

```mermaid
flowchart LR
  OUT[honk-outbound<br/>proxy/wireguard] --> NS[honk-netstack]
  OUT --> BT[boringtun 0.7.1]
  NS --> B3[blake3]
  NS --> ERR[thiserror]
  NS --> Q[honk-quota]
  OUT --> Q
  OUT --> IO[honk-io] --> Q
  DP[honk-datapath] --> Q
```

- `honk-netstack` 只依赖 `blake3`、`thiserror` 和 `honk-quota`，`publish = false`，禁止 `unsafe`。outbound、xsk 和 core 依赖它；它不知道节点、Tokio 或 socket。固定版本 `smoltcp` 仅作为开发测试基线。
- 它从不读取时钟、环境变量或配置文件。调用方提供 `Instant`、接口地址和 MTU、32 字节私有 secret 以及内存上限（`Config`）。默认值：MTU 1420、4096 个流、256 MiB 内存、每流 8 MiB 接收缓冲和 6 MiB 发送缓冲、`Mode::Endpoint`；透明模式的字段见[配置与计数器](#配置与计数器)。
- `honk-io` 和 `honk-datapath` 直接使用 `honk-quota`，不依赖协议栈。`honk-io` 选择可合并发送的 UDP 前缀，协议栈独立校验分段数和报文长度。
- `wire` 公开 IPv4/IPv6/TCP/UDP/ICMP 编解码和校验和。

Linux 上，非物理 TUN 队列可以直接驱动 Shadowsocks 和 SOCKS5 的原生 UDP 源，也能将 TUIC 和 Hysteria2 数据报桥接到相应的 QUIC 会话。仅 epoll TUN 路径还会在建连后将符合条件的内置 Shadowsocks、Trojan、VLESS（含 Vision）和 VMess 流交给 `DirectReactor`。物理 XDP 和 `io_uring` 队列不接管这些 TCP 代理流。`honk-quota` 计入额外的编解码器与缓冲区开销。

## 编程模型

栈由唯一的 owner 通过 `&mut Stack` 驱动，没有锁或无界队列。TCP 待发义务一直保留在流上，直到被拉取；有界的控制回复和分片队列遵守下文所列限制。只有 owner 拉取时才物化为报文。

| 调用 | 约定 |
| --- | --- |
| `receive(now, packet) -> Rx` | 借用一个完整 IP 包并验证校验和（`RxMeta::VERIFY`）。需要保留的 TCP 字节会复制进栈自有的环。UDP 返回 `Rx::Datagram`（Endpoint）或 `Rx::Transparent`（透明模式）：**返回的范围只在调用方复用或回收输入 buffer 之前有效**。`Rx::TransparentOwned` 自带重组后的包。`Rx::Dropped(reason)` 会被计数。 |
| `receive_reported(packet, options, on_source) -> (Rx, ReceiveReport)` | `ReceiveOptions::new(ingress_at, meta)` 提供入站时间和设备元数据。校验通过后、协议状态变更前调用来源回调。报告区分已验证来源和协议接收结果，并给出新被动 TCP 流的确切 `FlowId`。`with_context` 要求预先准备来源存储。`with_realm` 还提供半开连接的准入回调，并在接收后切换到服务时钟。 |
| `try_receive_realm_tcp(ingress_at, service_at, packet, on_source)` | 未配置来源存储时，来源回调可推迟处理已验证的完整 TCP 包。返回 `Err` 时保留原时钟、收包计数和丢包计数。 |
| `reassemble_for_dispatch(ingress_at, service_at, packet)` | 由 0 号所有者先重组分片，再选择传输层所有者。完整报文继续占用原有内存预算。 |
| `poll_transmit(now, out) -> Option<usize>` | 把一个完整 IP 包写入 `out[..n]`。`out` 过小时返回 `None` 且不丢包。`None` 也表示 cwnd、rwnd 或 pacing 当前不允许发送。 |
| `poll_transmit_with(now, out, TxCaps) -> Option<Transmit>` | 同一调度器，在透明模式下可选用 TCP 分段卸载；返回 `len`、`gso`、`csum`、`source` 和已知 TCP 输出的原始 `flow` 句柄。`None` 表示没有输出；无状态或未知流输出的 `flow` 为 `None`。Endpoint 模式忽略卸载能力。`poll_transmit` 是使用 `TxCaps::NONE` 的普通包封装，会丢弃这些元数据。 |
| `poll_control_transmit(now, out)` | 复用 TCP emitter，但不发送 TCP/UDP 载荷；保留普通 readiness、DRR 和载荷 TLP 义务，允许符合协议条件的 ACK/RST/SYN/FIN/探测、TIME_WAIT ACK 和 ICMP。调用前须取得控制 frame/descriptor credit。 |
| `poll_transmit_iov` | 同步借出一个 IP/传输头及最多 18 个载荷切片。回调接受整包后提交。拒写保留原队位、协议状态和预算。`Progress` 单独完成有界的准备或清理，调用方随后重新轮询。 |
| `poll_timeout()` / `handle_timeout(now)` | 所有流或重组中最早的 deadline；条目可能已过期，因此提前唤醒是合法的。 |
| `poll_event()` | 合并后的 `Ready` 位（`CONNECTED`、`READABLE`、`WRITABLE`、`READ_CLOSED`、`ERROR`）；每个流在事件链表上最多出现一次。 |
| `tcp_retained(id)` | 原始 TCP 句柄仍在本 Stack 持有应用/协议状态、紧凑 TIME_WAIT 或排队控制回复时为 true；不包含已经交给 driver 的输出包。 |
| `take_tx_wakeup()` | 由 `tcp_write`、`tcp_write_chunk`、`tcp_shutdown`、`tcp_close`、`tcp_abort`、`tcp_connect`、`tcp_accept`、`tcp_complete`、`tcp_refuse`、产生 ACK 义务的 `tcp_read`，以及留下待发分片的 `udp_send_from` 置位。返回 true 时调用方必须唤醒 owner。 |
| `tcp_*`、`udp_*` | 语义同 `write(2)`：用 `WouldBlock` 代替阻塞，`tcp_read` 返回 `Ok(0)` 为 EOF，终止错误具有粘性，并在缓冲数据读完之后才返回。`FlowId` 带 generation，过期 id 返回 `Stale`，绝不会命中新占用者。 |

同一个接收批次（最多 64 个包）内的所有 `receive` 必须传入同一个入口时间戳，避免 RTT、RACK 和自动调优把处理延迟当作网络延迟。

### 输出调度

`poll_transmit` 按五个类别轮转服务，并跨调用记住轮转位置，因此没有哪一类会饿死其他类：

1. **控制回复**：对未知流的包回复 RST。队列容量 128，满了就丢弃并计数（`control_dropped`），语义上等同链路丢包。透明模式下，被拒绝 SYN 的 ICMP 错误也走这个队列。
2. **TIME_WAIT 回复**（对重传 FIN 或旧的重复数据的 ACK），按位合并在条目上，不会丢失。
3. **就绪的 TCP 流**，按 deficit round robin 调度，quantum 为一个 MTU。同一个流内 ACK 和重传先于新数据。
4. **排队的 UDP 分片**：`udp_send_from` 发送超长数据报时剩余的分片（透明模式），按 FIFO 输出。
5. **ICMP Time Exceeded**：重组超时产生（透明模式）。

物理 XDP 可按队首 TCP 流的需求预留 UMEM，无需等待其他流清空。有流竞争时，每批只为队首流发送最多 8 个满段的新数据包，随后轮转。恢复、控制、短数据或只剩一个可用帧时，沿用普通调度。

流的回复义务是位（`DATA`、`OOO`、`WINDOW_UPDATE`、`PROBE_RESPONSE`、`CHALLENGE`、`FIN_ACK`），而不是通过“`rcv_nxt` 是否前移”推断，因为窗口更新、零窗口探测响应和 challenge ACK 都不推进 `rcv_nxt`。所以调用方停止拉取不会丢失任何义务，这本身就是背压。

仅控制拉取使用独立、惰性分配的 ready 队列和类别游标，不能轮转普通 readiness 或消耗其 DRR credit。适配器还须提供普通拉取，才能推进载荷。显式 core packet runtime 轮换优先输出类别，每次拉取前先预留该类别的 frame 和 descriptor。从不使用仅控制拉取的调用方（包括 WireGuard）不会分配该队列。

RACK 记账扩容无法获得预算时，只延后该流：保留待重传义务和原有 DRR credit，其他已有预算的 TCP 流及排队 UDP 分片仍可发送。输出 buffer 太小仍是独立的 blocked-output 结果。已计费的分片 owner 会尝试能放进当前帧的其他输出，再报告 `BufferTooSmall`。ICMP 重试遇到短帧时保留原始引用包及共享限速额度。被全局限速拒绝的错误不会刷新目标的最近使用时间。

### 定时器

每个流给出 RTO/persist、延迟 ACK、tail loss probe、RACK reorder、pacing 和关闭 deadline 的最小值。全局最小堆中每个流最多一个有效条目：只有 deadline 提前时才 push；推迟则沿用旧条目，弹出时重新检查。改变流状态的调用把堆刷新请求合并到标记列表（至多 64 个不同槽位），在处理定时器前或向已满列表加入另一槽位前刷新。`poll_timeout` 同时直接计算被标记流的 deadline，因此延后刷新不会导致晚醒。堆超过流 slab 大小的两倍（至少 32 项）时整体重建；上限跟随 slab，因为重建要遍历每个槽位。TIME_WAIT 过期使用同一个堆。

## 报文处理

- 解析带选项的 IPv4 头；IPv6 扩展头（hop-by-hop、routing、destination options，最多八个）会被跳过，带剩余段的 routing 头为 `Unsupported`。巨型载荷、ESP/AH 和未知协议为 `Unsupported`。Endpoint 模式下，IPv4 和 IPv6 分片在头校验和之后被丢弃（`Fragment`）：**没有重组，也没有分片**；透明模式会重组分片并对超长 UDP 回复做分片（见[重组](#重组)）。IP 长度之外的链路层填充被忽略。
- 普通出站 IPv4 包设置 DF、TTL/hop limit 为 64，不带选项；透明模式的 `udp_send_from`/`udp_send_gso_from` 不设置 DF，IPv6 UDP 分片会添加 Fragment 头。
- Endpoint 模式下，目的地址不是本族已配置本地地址的包为 `NotForUs`。没有本地地址的地址族完全不可用（`NoLocalAddress`）。透明模式改为接受任意单播目的地址（见[范围与寻址](#范围与寻址)）。
- `StackStats` 按原因计数丢包：`Malformed`、`Checksum`、`Fragment`、`NotForUs`、`NoFlow`、`Unsupported`，透明模式下还有 `HalfOpen` 和 `Capacity`。（`Stale` 已定义但从未产生。）
- **普通接收在两种模式下都验证校验和**（IPv4 头、TCP、UDP、ICMP），且发生在流状态变化之前。IPv4 UDP 校验和为 0 表示没有；IPv6 UDP 为 0 在验证路径上无效。只有透明模式的 `receive_reported` 才能信任 driver 的 TCP/UDP `Csum::Valid`/`Partial`；IPv4 头、ICMP 和重组后的数据报仍然验证。Endpoint 模式拒绝此类元数据，所以 WireGuard 总会验证内层包：它认证的是隧道对端，而不是发送方的 inner 校验和。完整发送输出先复制载荷，再使用本机字节序的并行累加道计算校验和；卸载输出改为携带部分校验和（见[校验和信任](#校验和信任)）。
- UDP 按其声明长度校验，该长度可以小于 IP payload；尾随的 IP 字节不属于 UDP 数据或校验和。连续与 scatter/gather 输入使用同一边界。
- **ICMP 在两种模式下都会被消费，只有透明模式才发送。** packet-too-big（RFC 1191/8201）或 destination-unreachable 仅在报文地址族与流一致、且被引用的 TCP 序号落在未确认窗口内时才生效：PTB 降低该流的路径 MTU（只减不增），并让所有变得过大的段重新可发，包括已按旧尺寸重传过的段；`SYN_SENT` 流收到 unreachable 时 connect 以 `Unreachable` 失败。不带 MTU 的旧式 PTB 使用 RFC 1191 plateau 表。ICMP echo 和其他 ICMP 一律忽略。Endpoint 模式下栈从不生成 ICMP；生成见 [ICMP 生成](#icmp-生成)。
- **Endpoint 模式的 UDP** 没有接收队列，也没有发送队列。发往未绑定端口的数据报为 `NoFlow`（不发 ICMP 错误）。`udp_send` 直接把一个 IP 包序列化进调用方的 buffer；超过 MTU 的数据报返回 `TooLarge`。透明 UDP 是无状态的，见[透明 UDP](#透明-udp)。

## TCP

### 连接模型

Endpoint 模式只支持主动打开：`tcp_connect` 用 RFC 6056 算法 3 选择源端口（对本地/远端地址和远端端口做 keyed hash，再加每个 bucket 的计数器，范围 32768..65535），ISN 取 keyed hash（RFC 6528）加 4 µs 时钟，并为每个地址对使用稳定的时间戳偏移（RFC 6191）。secret 来自 `Config::secret`（blake3 keyed hash）。Endpoint 模式**没有 listen API**；未知四元组的 SYN 会得到 RST；同时打开（simultaneous open）已处理。被动打开只存在于透明模式（[TCP 接纳](#tcp-接纳)）。

每个 SYN 都提供 MSS（MTU − 40/60）、窗口缩放（shift 根据 `tcp_rcv_buf_max` 一次选定，最大 14）、SACK-permitted 和时间戳；只有对端回显的选项才会启用。缺失对端 MSS 时默认 536（IPv4）或 1220（IPv6），并至少提升到 48（Linux `tcp_min_snd_mss`），恶意服务器无法换取逐字节发包。每个线上数据段的载荷不超过 `min(对端 MSS, PMTU − IP 头 − 该段的 TCP 头)`，按包计算，因为时间戳加 SACK block 会让 TCP 头增长到 60 字节；TSO super-packet 在一个头部之后聚合多个这样的段。

校验：RFC 5961（RST 只在恰好等于 `rcv_nxt` 时生效，否则回 challenge ACK；已同步状态下收到 SYN 回 challenge ACK；challenge ACK 每流每 100 ms 至多一个）、24 天截止的 PAWS、可接受 ACK 的窗口检查。

### 关闭与生命周期

- `tcp_shutdown` 只关闭写半边。`tcp_close` 立即释放应用句柄，由协议继续完成（排队数据之后发 FIN）；**带未读数据关闭，或处于 `SYN_RECEIVED` 时关闭，会发 RST**，与 Linux 一致。处于 `FIN_WAIT_2` 的孤儿流使用 `Config::fin_wait2_timeout`（默认 60 秒；嵌入式裸 TUN 在 `PacketScope::bare_tun` 中设为 15 秒）。
- TIME_WAIT 与应用句柄分离。流保留 slab 槽（环、就绪位），直到应用读完所有数据并关闭句柄、最后一个 ACK 已发出；之后才压缩为不占 chunk 的小表项 `{tuple, snd_nxt, rcv_nxt, ts_recent, expiry, ack_due}`，持续 60 秒。收到合法的重传 FIN 时回 ACK 并重启计时；旧的重复数据段只回 ACK（[关闭语义](#关闭语义)）。到同一四元组的新连接只有在 RFC 6191 的时间戳与序号比较证明对端能区分两个化身时才可复用该表项，否则继续搜索端口（最多 32768 个候选，之后 `AddrInUse`）。哪一方保留 TIME_WAIT，以及透明模式的 SYN 如何重开四元组，见[关闭语义](#关闭语义)。
- 终止错误：`Reset`、`TimedOut`（6 次 SYN 重传、15 次连续 RTO 退避、连续 15 次无 ACK 应答的零窗口探测、孤儿超时，或对启用了 keepalive 的透明模式已接受流，keepalive 探测无应答）和 `Unreachable`。TCP keepalive 默认关闭，只有 `AcceptOpts::keepalive` 设置后才启用（[Keepalive](#keepalive)）。

`tcp_state(id) == None` 只表示应用不可见，不表示已经退休。只读的 `tcp_retained(id)` 使用压缩前的原始句柄，TCB 消失后排队的 RST/ICMP 拒绝回复也继续算作保留义务。driver 先保存每个返回包的 `Transmit::flow`，再检查保留状态，避免把最后一个包归给复用该四元组的新流。查询为 false 后，适配层仍须完成设备 buffer、producer、任务及 scoped incarnation 的回收证明，才能删除投递状态。其他 Stack 的 `FlowId` 或一次 CQ 完成都不能替代该证明。generation 耗尽后槽位永久停止复用，不回绕。

### 接收侧

- **SACK/DSACK。** 乱序数据直接写到接收环内对应偏移。区间表最多记录 32 段；若某个段会产生第 33 段，则丢弃并计数（`ooo_drops`）。ACK 带时间戳时最多 3 个 SACK block（不带时 4 个），最近变化的 block 排第一，其余轮转；收到重复数据时第一个 block 是 DSACK。未协商 SACK 时，每个乱序段各回一个重复 ACK。
- **ACK 策略。** 连接开始后或空闲超过一个 RTO 之后的前 16 个段立即确认（quickack）；之后在两个满尺寸段未确认、乱序或填洞、窗口更新、FIN 时发送 ACK。否则运行 40 ms 延迟 ACK 定时器。读取使零窗口重开，或使右沿前移至少 2 MSS 时发送窗口更新。TCP GRO run 按其代表的帧数推进这套节奏，但只产生累计 ACK 义务，不会逐段重放 ACK（[分段卸载](#分段卸载)）。
- **窗口自动调优（DRS）。** 每经过一个测得的接收 RTT，每条流就按 `2 × 应用读走的字节数 + 16 × MSS` 更新目标窗口。目标只增不减，上限为 `tcp_rcv_buf_max`。栈先从内存池预留空间，再通告更大的窗口。
- **共享 GRO 接收额度。** `Config::tcp_gro_flight_cap` 默认为 `None`，不登记流，也不设跨流上限。只要内存池允许，单条流就能扩窗到 `tcp_rcv_buf_max`（默认 8 MiB）。设为 `Some(bytes)` 后，透明模式的 TCP 流只有在按序接收的有效载荷跨越多个 [GSO 分段](#分段卸载)时才参与分配。每次读取后，栈按均分份额与扣除其他活跃流已承诺空间后剩余额度中的较小值限制扩窗。即使设为 `Some(0)`，也保留 1 个接收块的保底空间、DRS 目标和已通告的窗口右沿。
- **Linux TUN。** 对于启用分段卸载的 TUN，`honk-core` 为每个队列设置 6 MiB 的额度，包括 XDP Host 和辅助 L3 接口的私有 TUN。此时即使只有一条 GRO 流，也只能扩窗到 6 MiB。按每个聚合包 16 KiB 计算，500 个槽位中用掉 384 个，余下 116 个供尾包和小包使用。物理 XDP、裸 TUN 和 WireGuard 保持 `None`。
- **活跃期。** 栈只统计当前和上一个 200 ms 时段。流加入后，即使只从普通包中读走少量数据，也会续期。按序收到对端 FIN 或进入 `Closed` 时立即归还额度，无须等待 RST 发出。关闭后读完缓冲数据不会重新扩窗。Endpoint 流不参与分配。

### 发送侧

- **丢包检测：** SACK 对端使用 RACK-TLP（RFC 8985）：按发送时间排序检测，对从未重传的描述符用序号游标，对重传使用惰性 FIFO；自适应 reorder 窗口从 min RTT/4 起，随乱序增长并衰减；reorder 定时器；约 2·SRTT 的 tail loss probe（只有一个段在途时再加 200 ms）。不支持 SACK 的对端使用 NewReno（RFC 6582）。恢复期间新发送、恢复结束时仍丢失的数据会开启新的拥塞事件（Linux `tcp_time_to_recover`）。
- **减窗与撤销：** PRR（RFC 6937，SSRB 变体）；伪恢复通过 DSACK、时间戳回显（Eifel）或 F-RTO 撤销。
- **RTO：** RFC 6298 估计器，以微秒计，下限 200 ms（与 Linux 相同的有意偏离），上限 120 s，初始 1 s，指数退避，SYN 重传的退避不会带入第一个数据超时。超时保留已 SACK 的数据为已交付，只把其余标记为丢失；仅当队首本身已被 SACK（reneging）时才丢弃全部 SACK 状态，因此 F-RTO 只会撤销“从未 SACK、从未重传的数据被确认”的超时，并在无新数据可发时回退到常规恢复。零窗口下仍有在途数据时，超时重传队首；只有无在途数据时才发送 persist 探测。
- **拥塞控制：** 全程定点运算、不使用浮点，通过 `Config::congestion_control`（`CongestionControl::{Cubic, Bbr}`）按栈选择；默认使用 `CongestionControl::Bbr`（BBRv3，`draft-ietf-ccwg-bbr-07`，不含 ECN：Startup、Drain、ProbeBW DOWN/CRUISE/REFILL/UP、ProbeRTT、inflight/带宽丢包边界与 app-limited 门控），可选 `CongestionControl::Cubic`（RFC 9438 配合 HyStart++，RFC 9406）。初始窗口 `min(10·MSS, max(2·MSS, 14600))`；从最后一个数据段起空闲超过一个 RTO 后恢复写入时重置为初始值。控制器位于静态 `Cc` 枚举之后（`Cc::Cubic(Cubic)` 内联、`Cc::Bbr(Box<Bbr>)` 装箱，保持 `Tcb` 大小受控且可选 CUBIC 无额外堆分配）；Reno 变体只用于参照测试。
- **pacing：** 令牌桶由当前控制器提供速率——CUBIC 为慢启动 2.0 × cwnd/SRTT、之后 1.2 × cwnd/SRTT，BBRv3 为带宽估计 × pacing gain；通常突发 10 个段，但不超过 2 ms 的流量，且至少 1 个段。TSO 可以增大桶的段数。XDP 发送完整 MSS 的 TCP 新数据时，按约 1 ms 的速率额度选择最多 32 个独立校验的包。两条路径均受 2 ms 上限约束。下一次放行时刻是流的 deadline 之一。
- **计分板与速率采样：** 每个已发送段一个描述符（结束序号、发送时间、SACKED/LOST/RETRANS 标志、速率采样字段）。`packets_out`、`sacked`、`lost`、`retrans` 字节计数增量维护，debug 构建下每个 ACK 之后与从头重算的结果断言相等。统一的每 ACK 交付速率采样器（`tcp/delivery.rs`，draft-cheng-iccrg）跟踪 app-limited，同时向 BBRv3 与 `TcpStats`（`delivery_rate`、`pacing_rate`、`estimated_bw`、`ssthresh`）提供观测。
- **发送缓冲。** `tcp_write` 将数据复制到发送环。`tcp_write_chunk` 仅在环尾对齐、缓冲区大小匹配且全部写入时才可交换缓冲区。短写保留未写入的后缀。已接受的字节由栈负责，直到被累计 ACK（SACK 过的数据不会释放，因为对端可能 renege）。记 `chunk = Config::chunk()`，缓冲上限随窗口变化：`min(max(2 × cwnd, 4 × chunk), 限制后的 tcp_snd_buf_max)`，剩余空间至少为 `min(chunk, 上限的一半)` 且池或环尾有空间时报告 `WRITABLE`。Endpoint 默认 16 KiB chunk 下，仍是原来的 64 KiB 下限和 16 KiB 就绪阈值。

零窗口处理（persist 探测）、窗口更新恢复和 `snd_wl1/snd_wl2` 窗口跟踪遵循 RFC 9293。探测间隔翻倍直至 120 s，只在窗口打开时复位；使窗口保持关闭的 ACK 只复位重试计数（连续 15 次无应答的探测仍会使流失败），不复位间隔。与接收窗口有重叠的段即被接受，已记录的 FIN 之后的数据不被接受。

ACK 取得进展时，同时撤销旧 PTO deadline 与已到期但尚未物化的 probe。后续 flight 从自己的 PTO 开始；没有 ACK 进展的 control-only pull 仍保留当前应发送的载荷 probe。这不会撤回已经交给 driver 的包：其不可变字节、metadata 与原始 `FlowId` 仍保留到实际提交或处置。

## 内存模型

载荷存储是 chunk 池，每个 TCP 流有两个环（发送、接收），另加发送描述符。`Config::tcp_chunk` 默认为 `None`：Endpoint 模式 16 KiB，透明模式 4 KiB。显式大小限制在 4..=64 KiB；`Config::chunk()` 返回实际大小。

- **进展保底。** 每个已接纳的 TCP 流无论全局压力如何，都有权持有 1 个发送 chunk、1 个接收 chunk 和 16 个描述符槽。保底预先预留：`floor_flows = min(max_flows, memory_limit / 保底大小)`，`memory_limit` 扣除保底后的余量是共享池。没有剩余保底时 `tcp_connect` 返回 `Memory`，达到 `max_flows` 时返回 `FlowLimit`；`max_flows` 同时统计 UDP 关联。保底防止这样的死锁：窗口占满整个池，使 `tcp_write` 没有空间，而对端恰恰在等这个请求。
- **承诺。** 保底之外的接收窗口空间在通告之前先从共享池*承诺*，而 chunk 在数据到达时惰性分配。因此窗口内的数据不会因缺少内存被丢弃。栈记住曾通告的最大右沿且从不收回；窗口缩放取整只会把线上值向下取整，绝不超过承诺。初始接收目标是 `min(65535, 限制后的 tcp_rcv_buf_max)`，而不是一个 chunk：共享空间足够时，通告窗口会承诺多于保底的空间，即使流已空闲且没有驻留的载荷 chunk。
- **诚实计账。** 预算按 chunk 容量（和描述符存储）计费，而非逻辑字节。`StackStats.memory_committed` 为已用保底加共享 TCP 承诺；`memory_allocated` 是实际驻留的 chunk 和描述符存储，加上池缓存的空闲 chunk。Endpoint 最多缓存 256 个 chunk，全部归还后最多保留 1 个。透明模式最多缓存 1 MiB（256 × 4 KiB 或 64 × 16 KiB）。最后一条 TCP 流退出或连续 100 ms 没有 chunk 在用时，最多保留 1 个。`poll_timeout` 和 `handle_timeout` 驱动该定时器。描述符扩容时可提前释放缓存，以免超出 `memory_limit`。这两个值只覆盖 TCP 池，不含重组或排队的 UDP；配置共享预算时，`MemoryBudget::used()` 还包括重组、排队的超时引用报文和待发 UDP 数据报的容量计费。
- **空闲流。** 保底只承诺记账额度；实际驻留内存按需分配。环变空（接收环已读完且没有乱序数据，发送环的数据已全部确认）就把所有 chunk 还给池；没有在途数据时，描述符存储（包括保底部分）也被释放。下一次写入或到达的段再从池缓存取，所以保底总能兑现。乱序区间表、chunk 列表桩和定时器堆在变空或变稀疏时同样收缩。空闲的已建立流保留 `Tcb`（有大小断言，不超过 1 KiB）、slab 槽、流表桶、定时器项和 chunk 列表桩；默认 BBR 为每条 TCP 流额外分配一份固定大小的 `Box<Bbr>`（计账栈通过 `Tcb::overhead_bound(cfg.congestion_control)` 计入），而可选 CUBIC 保持内联且无额外分配。`tests/idle_footprint.rs` 同时测量 CUBIC 与 BBR 下 1000 条已建立流重复请求/响应后的堆占用，要求最多保留一个共享缓存 chunk 且 CUBIC 无回退。紧凑 TIME_WAIT 表项不占 chunk。
- **进程共享预算。** `Config::shared_budget`（`Option<Arc<MemoryBudget>>`，`MemoryBudget::new(limit_bytes)`、`limit()`、`used()`）让多个栈在各自 `memory_limit` 之外共用字节上限。发送环写入或借用空间时，将新增共享块和索引扩容合并计费；额度不足时仍接受能支付的前缀。ACK 或借用回滚时合并退还释放的容量。预算耗尽不影响已接纳流的保底；流退休时退还保底，丢弃 `Stack` 时退还剩余额度。预算无锁，不做 I/O。
- 每流缓冲上限被限制在一个 chunk 到 1 GiB 之间，使序号运算保持模运算安全。

### 计账构造与保留报文

`Stack::new_accounted(cfg, now, max_slots)` 要求 `cfg.shared_budget`，并在构造前预留保守的容量上界。缺预算、算术溢出和容量不足分别返回 `ConstructionError`。`max_slots` 限制活动、空闲、TIME_WAIT 和代际耗尽的槽位总数；当 slab 已满（`!can_insert`）时，新接纳会通过侵入式双向链表在 O(1) 时间内淘汰最旧的未耗尽 TIME_WAIT 墓碑，而不会突破 `max_slots`。`set_accepting(false)` 只关闭新的被动接纳，包括重组后出现的 SYN；既有流和协议输出继续推进。

`overhead_reserved()` 表示预留容量，不是实测驻留字节或 RSS。它覆盖元数据、集合扩容/rehash 峰值及保留缓存/临时容量；动态载荷、ring 索引和 RACK 承诺使用同一预算。计账 scope 需要同时容纳该预留量和已接纳载荷承诺；普通 `Stack::new` 与 WireGuard 默认值不变。

`MemoryBudget::reserve` 返回不可 Clone 的 `MemoryReservation`。完整/atomic 重组在源存储仍计费时预留目标副本；`OwnedPacket` 让字节及其计费一起保留到消费者释放，即使 Stack 已销毁。容量不足只丢弃该数据报，不删除已建立流的所有权证据。借用的 UDP 范围仍须在输入回收前消费或复制。

## Core packet-endpoint 嵌入

`honk-datapath` 提供不回绕的 `ScopeId` 和固定 frame/descriptor 账本，不授予抓包或路由权威。`control::netstack::PacketScope` 持有一个计账 Stack、一把互斥锁、有界 frame/waiter 和须由外层 join 的 owner。输出 owner 保留原始 TCP `FlowId` 和 credit，直到真实消费者释放；公开 `OutputLease` 始终代表真实 CPU 包，crate-private `OutputOwner` 则可在没有 CPU 字节时保留直接生成输出。本地归还不是 NIC CQ，CQ 地址也没有虚构的 generation；控制与 bulk 各有预留。

普通嵌入运行 `PacketOwner`；XDP/TUN 将每个 scope 的驱动权交给设备 runtime 内唯一且不可 Clone 的 `PacketDriver`。原已计费 owner task 保持停放，随后执行并 join 真实 finish 或 abandoned-driver cleanup。应用/输出变更唤醒 active driver，自身扫描和导出不自通知。共享 mutex 与锁外 retirement callback 不变；归还驱动权不是完成或 CQ，等待 ready/joined cleanup 期间仍须服务 driver。

TCP 读写就绪通知在释放 scope 锁后交付，每批最多 64 个注册。生成输出的轮次可以把设备唤醒推迟到最后一次检查；若之后有新输出或轮次被中断，仍须唤醒 driver。scope 优雅关闭时保留这次唤醒，最后一次检查之后已接受的输出无需等待新入包就能排空。

在共享包作用域内，每条已接纳的 TCP 流都为首个退役观察者预留位置，即使 UDP 发送者正在等待额度也不受影响。只有同一条流的额外观察者才与 UDP 共用有界等待表。原始 `FlowId` 的应用、协议和输出引用全部释放，且回调已返回或因 panic 退出后，才唤醒该流的观察者。取消主等待不会唤醒驱动；辅助绑定暂停期间释放溢出等待格会唤醒排空操作。等待额度的 UDP 发送者和阻塞的 TCP 写入者仍可启动 100 毫秒的就绪重试定时器。

只有任务计费成功后才从原列表取走 scope owner。接纳失败时，已计费 supervisor 保留所有未启动 owner，在 producer、应用和退休工作结束后完成其真实清理；任何已导出输出尚未归还时，就绪等待都不能结束。panic payload 保留到全部原 owner 和已接纳任务 join 完成。

对于已准入的 XDP realm，仅当经过溢出检查的完整长度 `14 + 4 * vlan_count + logical_mtu.max(1280)` 不超过 `FRAME_SIZE` 时，Endpoint 才在最终单个 UMEM frame 内生成输出；既有物理端口最大长度限制继续生效。Stack 使用完整 scope L3 容量和启动时协商的单包能力，不能缩短容量以强行满足资格。符合资格的 driver 只禁用 CPU 拉取：timer、pending close、event、唤醒注册、退休和真实 finish 继续运行。有界直接输出轮次结束后才刷新最终 deadline/event/reap/finish 状态，包括无输出和本地处置的结果。普通 owner、显式时钟 CPU drive 及不符合资格/jumbo realm 继续 CPU 物化，包括控制输出和 SG 提交。

物理 XDP 只在启动时协商 TX 校验和元数据。同一 realm 的所有出口队列都必须实际绑定 ZeroCopy、通告 netdev XSK TX 校验和位并注册 32 字节前缀，物理和带标签逻辑 MTU 也都必须能放入单个块。否则由栈计算完整校验和。每个队列和 realm 的 `XDP queue bound` 日志记录通告位、注册长度、有效状态和回退原因。前缀使所有 TX 地址后移；即使是 Full 报文也会显式清零标志。只有未分片的 TCP 数据和 UDP 数据报请求 L4 校验和补全，IPv4 首部校验和仍由软件计算。Linux 6.12.0 和 7.2.5 的 veth Copy 仅在测试中验证此 ABI；上游 i40e X710 不通告此位，走软件路径。Copy 测试不能认证通告此位的网卡或固件。

即使 TCP/DNS 入口槽已满，已就绪的非 53 端口 UDP 流仍使用自身队列；新流和 53 端口数据报仍需入口槽。关闭准入先阻止后续入队，再排空端点池。

每个物理本地 owner 有 256 个可复用 UDP 回复槽，在途载荷上限为 2 MiB。取消尚未领取的发送立即退还额度；领取后取消不会重放。有确切回程路径的 Direct 和代理回复（包括空载荷）可直接写入单个 UMEM 帧。驱动先检查暂存队头、较早的 bulk 帧和待发 UDP 分片。超 MTU 数据报仍在已计费的 CPU 帧中生成首片。只有发布 TX 生产者索引后才确认直写发送；此后的 kick 错误不能撤回确认，也不能提前归还由 CQ 持有的资源。

Stack 发包前，Port 与 scope 均先预留 frame 和 descriptor credit；无输出、错误或 unwind 时取消未发布预留。driver 在 scope 锁内安装原始 `Transmit::flow`、peer 和 slot 所有权，并从已持有的 peer 取得物理回程路径快照与报文地址族。随后由同一回调在锁外校验设备、VLAN 并填写以太网头，中间不 await 或处理 RX。没有 peer 所有权则处置输出，不重放；头部或长度不符是错误。后续 QoS 变更不能改动已发布字节。

CPU 与直接生成输出共用 `Retained`（`OutputOwner` 的别名），在同一 CQ batch 内按精确 scope 混合归还。TCP 重传 ring 和 ACK 生命周期仍与 UMEM/CQ 分离：ACK 不能释放在途 DMA owner，CQ 不能确认 TCP。既有 CPU backing 与进程生命周期 UMEM 仍完整计费。符合资格的直接生成输出只移除一次中间 Endpoint CPU-IP-frame 到 UMEM 的复制；TCP payload 复制/校验和及 socket/relay 复制仍存在。这不是免 payload 复制的 TCP、通用 UDP zero-copy、更低常驻内存或已测性能收益；既有 E3.1 driver handoff 不变。

物理 XDP 关停时，driver 可丢弃仍在 CPU 队列、尚未发布的输出，不再向设备补包。已发布的描述符保留原 owner，只有真实 CQ 才能归还；停止 worker 不能代替完成。

物理 XDP 的每个逻辑入口在同一 `PacketRealm` 下使用 1–4 个独立 Stack owner。
队列固定归 `queue_id % workers`。物理 realm 有多个 owner 时，新 TCP 流优先归收包 worker 编号对 owner 数量取余后的分片；成员队列数不同的 bond 也遵循此规则。同时到达的 SYN 共用有界归属记录。目录保存实际 owner，直到 `TIME_WAIT` 结束；收包队列变化时交给原 owner，已导出的回包保留原成员接口。UDP 按客户端 IP 和源端口分片，与目的地无关。peer、DNS 和 UDP source 身份仍归逻辑 realm，应用、退休与 CQ 保留精确 owner 和 FlowId。
跨 worker 交接共用 512 个 cell，每个目的队列最多 256 项。`dispatch_dropped` 只计归属选择因内存不足而丢弃的包，不计邮箱已满。借用的 RX 缓冲区不会逃出回调。Host 协调运行在共享运行时，不占用包线程；
drain 确认绑定该轮开始前观察到的 epoch，不能借用后来发布的 barrier。

物理 Endpoint RX 可在同一个 scope 锁下处理队列本轮剩余额度内的报文，上限为 32 个。每个已建立连接的 TCP 报文仍须通过报头、校验和、来源准入及 Stack 对原始 FlowId 的判定。对于已持有的同一 peer，完整返回路径和 ingress 时间相同时，首个通过校验的报文执行 `last_seen = max(last_seen, ingress_at)`。同时间的后续报文重复更新会得到相同结果，因此每包在来源校验后读取 peer 权威的版本，版本相同即可复用。路径或冲突变化后必须加锁复查，版本饱和后始终加锁。批末不写回路径，因而保留其他 worker 更新的成员设备和 VLAN 优先级。

单 owner 和分片物理 realm 都可在输出已导出时沿当前已学习的回程路径批量接收已建立连接的 TCP 报文。输出在实际归还前仍持有原流和路径。CPU 队列非空时走逐包接收。若另一 shard 已更新权威路径，加锁复查会把报文和路径原样保留。释放批次并重新定位 owner 后，逐包接收即使发现来包路径和本地快照相同，也会检查待处理输出。

所有 worker 都保留报文的原始 ingress 时间。所有物理 worker 的普通 RX 都使用同一个本轮时间作为 ingress 和服务时间。跨线程交接保留原始 ingress 时间，在接收方的服务轮处理。定时器到期则结束前一批次，在处理下一包之前推进定时器。每个候选报文在 scope 锁内检查准入是否正在关闭，以及已完成的 UDP 任务是否仍占用共享预算。命中任一条件就解锁并走逐包接收。已完成的 UDP 任务在报文准入前以及 TCP supervisor 为新流任务预留预算前回收。即使没有后续流量，定期维护及关停也会回收已完成的工作。

重组通过本地不回绕 incarnation 将身份保留到完成包及 timeout 输出。最早输入
时间控制原 fragment deadline 和返回快照；最晚实际分片输入时间才是完整报文
开始协议处理的时间；排队服务不重启分片期限。
realm 的半开、UDP 与 ICMP 限额仍共享；各 owner 分摊流槽、Stack 内存和 waiter。control 与 bulk 输出窗口另按下述捕获预算准入。

XDP owner 先注册 readiness，再重查设备与输出状态，按本轮服务后计算的最早实际义务等待。未归还 CQ、TX consumer 可见性延迟及未读/不完整 RX 保留有条件的 1ms 重试；仅已投递 FILL 不产生该重试。需要 metadata 的设备保留每秒故障检查。阻塞 scope 保留原有 100ms 共享预算后备，已设期限直到服务才重置，不被无关轮询延后。shutdown intent 在阻塞的控制命令完成前即可唤醒 capture；不承诺整个进程零唤醒。

每个原生 XDP 工作线程创建只能在本线程使用的 `honk_io::epoll::Poller`。本地 Direct 反应器先预留监听容量，再绑定到工作线程的 epoll，无需创建临时 epoll。只有休眠期间的唤醒才写入 `eventfd`，运行期间的唤醒在内存中合并。工作线程决定何时轮询、处理哪些队列。

XDP worker 以纳秒精度将剩余等待时间传给 `epoll_pwait2`。若内核返回 `ENOSYS`，则改用 `epoll_wait`，将正的等待时间向上取整到毫秒。回退只计一次等待。

每个物理端口在 RX 批次结束时检查 FILL 的 `NEED_WAKEUP`，空批次也检查。输出阶段可处理稍后出现的请求，但同一轮不会重复唤醒 RX。若 RX 唤醒遇到暂时性错误，端口会保留 1 ms 的条件重试，直到唤醒成功或标志清除。

AF_XDP TX 在同步批次内暂存完整报文的描述符，在批末检查 NEED_WAKEUP 前发布完整前缀。读取 ring 或归属、显式 kick 和处理 CQ 也会先发布前缀。独立发送立即发布并 kick。工作错误与唤醒错误独立返回。panic 时发布已完成前缀并关闭准入，真实 CQ 完成后才释放相应 owner。

按类别导出输出时，最多填充调用者提供的 64 个空 lease 槽，保持类别内 FIFO 顺序，不复制载荷。XDP daemon 每轮每 realm 每类别最多考虑 32 个输出，暂存/已导出的 CPU 输出、直接生成包及已生成但被处置的包共用该上限。实际端口 MTU、类别 credit 和 TX ring 空间继续决定容量；CPU 批量保留短包 singleton 后备。一个类别阻塞不妨碍另一个类别；无输出或容量探测失败不算进展，也不能据此 busy-poll。CQ 每轮最多验证 64 个 descriptor，只借出全部 descriptor 已完成的包 owner，按真实 scope 分组归还。后续 CQ 非法也不阻止已验证完成前缀的释放；未完整归还的 SG owner 继续保留。退休回调和非 Endpoint sidecar 析构在解锁后执行，TCP ACK 持有与设备完成相互独立。

`control::packet_endpoint::PacketEndpoints` 消费未启动的控制面及共享同一预算的显式 scopes。supervisor 会 join scope、TCP、UDP 和退休工作；取消 shutdown 等待者不会取消已接纳清理。TCP 复用既有路由/dial/Score 路径，采用 copy relay，不伪造内核接纳或 splice。UDP 复用同一个 endpoint/source pool 和捕获的 packet reply sender，不占 reply FD。endpoint/source/foreign-reply/sniffer 键均包含 scope；packet 退休不能修改碰巧相同的内核状态。DNS 仍先执行流量策略，must/Block 保持终端性。

物理 XDP Endpoint 在单设备且每个 worker 恰有一个队列（1–4 个 worker）时，由各队列 owner 驱动自己的 Stack。路由、拨号、Score 和记账继续使用共享 runtime。队列可接管没有代理路由的内建 Direct 连接，也可在没有路由证据的内建单跳 SOCKS5 完成 CONNECT 后接管原 socket。代理链、折叠的 SOCKS5 出口及自定义代理处理器不满足条件。reactor 只发送一次嗅探前缀。读 socket 仅将实收字节提交给 Stack 的发送环，写 socket 仅消费对端已接受的接收前缀。

Remote TCP 每个方向各有一个单生产者、单消费者环，最多容纳 32 个块。每个分片的所有流共享一个缓存，只接纳已足额扣账的 16 KiB 或 64 KiB 块。每个分片最多保留 64 个块，所有分片共同分配捕获根预算的十六分之一用于缓存载荷。普通 4 KiB 小块消费完即归还额度，但用于接替借出预读块的那一块仍按实际容量计费。预留失败时，owner 先归还缓存，再重试一次。分片关闭时清空缓存，晚到的归还也释放额度。

Worker Remote TCP 借用上传块直到出站接受。下行直接读入已计费的 4 KiB 或 16 KiB 环形队列块。持续读满批量块且额度充足时，可升至 64 KiB。Worker 准入和 Direct 回退都预留一个 4 KiB 预读块及其元数据、句柄，避免写环满时看不到首回包或 EOF。块一直计费到消费完毕；仅 TCP 栈实际接受的字节计为交付。

worker 的 epoll 同时等待队列、socket 和唤醒描述符。Direct 软件句柄同时核验槽位和代际。旧代仍有输出在途时，同一 TCP 槽位可以接纳新流。旧流的退役回调须等应用关闭、协议退出（包括 TIME_WAIT）及原代际最后一份输出归还后才执行。

协调线程在开放捕获准入前持有全部 relay owner 的 fence。故障时所有 owner 都停止接纳 relay，并保持 runtime 运行到实际任务 join 完成。这不释放网卡尚未归还的描述符，也不把被保留的 worker 线程视为已经退出。

在共享 runtime 接纳可选的 relay 父任务前，supervisor 先为原 packet flow 的退役回调预留额度。如果预算不能同时容纳回调和可选任务，占用更小的普通任务仍可接手同一条流。回调安装后持有这份额度，直到该流实际退役。

可信入口新建的数值目标 TCP/UDP 流使用共享[路由投影](./dns.md#路由投影)，物理 WAN 不读取。

Capture 退役以 `PacketEndpoints::retains` 为准，包括控制器 DNS 查询/output 尾部释放前真实持有的 `SourceWork`。执行排他仍由既有 driver、source pool 和 output/CQ owner 保持。

正常关闭先关闭准入并发布同一个控制面 shutdown signal，再启动协议 abort，随后等待正在执行的 selector 精确退休。应用关闭以及已导出/CQ 持有输出的实际释放仍必须完成；命令完成或空 scope owner 退出都不能伪造这些释放。

plain TUN scope 仍用于队列和输出缓冲区布局。单队列 HostFacts 保留独立的执行域，不另设 DNS 表。

`control::netstack` 的捕获构造函数与 `ControlPlane::capture_budget` 使 XDP 或 TUN 的 scope 和设备/runtime 存储共用一个 capture 内存预算。单队列 TUN 使用 `capture_scope_with_output`，嵌入式裸 TUN 使用 `PacketScope::bare_tun`（`max_slots = live * 7 / 2`，`mtu > 4096` 时 `bulk_frames = 16` 否则 `64`，`fin_wait2_timeout = 15 s`），多队列 TUN 使用 `capture_tun_realm`，XDP 使用 `capture_realm_for_workers`。有效内存未知时回退 `CAPTURE_MEMORY`（`384 MiB`）；否则启动时按 `(effective / 8).clamp(384 MiB, 4 GiB)` 计算根预算，并受 `min(effective, max(64 MiB, effective / 2))` 约束，其中 `effective` 取 `/proc/meminfo` `MemTotal` 与进程所在可见 cgroup v2 挂载边界内各层有限 `memory.max` 的较小值。

准入 `R` 个 realm 时，每个 realm 的 Stack 共用一份 `root_limit / 2 / R` 额度；一个 realm 有多个 worker 时再按 worker 分摊。不超过 `384 MiB` 时，总槽位随根预算按每 `96 KiB` 增加 1；每个 realm 得到 `min(total / R, 1024)` 个槽位和 `max(total / 16, slots / 4)` 个 waiter。超过 `384 MiB` 后，总槽位按每 `256 KiB` 增 1，至多 `16,384`；单域上限为 `min(total / R, max(1024, total / 4))`，至多 `4,096`，waiter 为 `max(total / 16, slots / 4)`，至多 `1,024`。每个默认 XDP scope 从 32 个 control frame 开始，bulk 容量由调用方选择。`ScopeFrameLayout` 将控制帧上限固定为 `MAX_CONTROL_FRAME = 1500` 字节，因此 CPU backing 在分配前按每 scope `control_frames * frame_size.min(1500) + bulk_frames * frame_size` 字节计费（默认 `frame_size` 为 `mtu.max(1280)`）：拥有 32 个 control frame 的 scope 在 bulk 128 时计 160 个 frame，bulk 256 时计 288 个 frame；三个或四个物理 worker 的 realm 每个 owner 初始使用 8 个 control frame。独立 TUN 则使用下文所述的 65,535 字节 bulk 输出容量；嵌入式裸 TUN 使用 `mtu.max(1280)`。内部 `capture_scope_with_output` 可以选择单独计费的输出容量和能力，不改变逻辑 MTU。metadata 和 Stack 存储仍在同一共享预算内计费。捕获构造函数都选择 `Mode::Transparent { exclude: Default::default() }`；Direct 的 **Endpoint 执行 profile** 不等于 WireGuard 的 `Mode::Endpoint`。原手工嵌入及 WireGuard 默认值不变，进展 floor 也不是 accepted-flow 的总承诺。

Packet UDP 池按配置资源上限与静态 map 额度 `min(capture_limit / 16, remaining / 4)` 确定容量：在默认 `24 MiB` 额度（`<= 384 MiB` 根预算）以内保持 1,024 上限，超过 `24 MiB` 按 `static_bytes_for` 放大至 `MAX_ENDPOINTS`（`32,768`）；连一个槽也付不起则启动失败。计费包含哈希表扩容峰值（`map_shards(<=256) = 2`，其余为 `8`）和任务注册表（两张主 DashMap 初始容量为 0，任务注册表预留有界元数据）。池内活跃端点、任务与接收缓冲另受捕获上限四分之一的总约束（384 MiB 对应 96 MiB，2 GiB 对应 512 MiB，4 GiB 对应 1 GiB）；裸模式下 `ReceiveSlots` 在连续 2 次满载积压读取后最多扩至 4 槽，空闲 10 秒后缩回 1 槽。闲置额度不预扣。已排队的负载（8 MiB）和 Packet 入口仍有独立上限；TCP 上限不是可与满额 UDP 同时兑现的保底。

XDP 在启动时为每个物理 Port 选择容量。`physical_mtu + 22` 不溢出且不超过 4096 字节时，TX 可用单帧（Ethernet 加最多两层 VLAN 标签）。这不保证 RX 也是单帧；仍须校验分散聚集（SG）能力和实际绑定。

| 可发送队列 | RX / control / bulk 帧数 | 环项数 | UMEM | 每个 realm 的基础 bulk 帧数 |
|---|---:|---:|---:|---:|
| 单帧，较大 RX 档 | 512 / 32 / 480 | 1024 | 4 MiB | 256 |
| 其他单帧设备 | 256 / 32 / 480 | 512 | 3 MiB | 256 |
| 巨帧，宽档 | 512 / 32 / 224 | 512 | 3 MiB | 128 |
| 巨帧，窄档 | 256 / 32 / 224 | 256 | 2 MiB | 128 |

单帧 realm 只有一个物理成员、独占该设备，且启动时从 `/sys/class/net/<name>/speed` 读到的链路速率不低于 2500 Mbps 时，每个 owner 才能超过 256 个 bulk 帧。无标签 realm 和 VLAN realm 共用一个端口时，各自的上限仍为 256。独占且报告 10000 Mbps 的 `veth` 也符合条件。该门槛依据 10 GbE 实测结果设定，未在 2.5 GbE 或 5 GbE 上逐档测试。文件缺失、读取失败、格式无效、数值非正或 Linux 返回 `SPEED_UNKNOWN`（`4294967295`）均视为速率未知。速率变化不影响捕获复核。上限 448 为 Port 的 480 个 bulk 帧留出一个 TX 批次（32 帧）。多成员 realm 保留基础额度，巨帧和 TUN 的定容不变。

honk 先绑定 Port，再尝试扩窗，不会为此降低 RX 档位。单个 owner 从 32 个 control 帧和 256 个 bulk 帧开始。两个 owner 每人从 16/128 开始，三个或四个则每人从 8/64 开始。每个请求直接生成 UDP 输出的本地 worker 都必须已持有自己的 Direct UDP 后端（`io_uring` 或 epoll）。三个或四个共享 owner 不扩窗。

开放准入前，honk 在适用上限内依次尝试每人 448、384、256 个 bulk 帧。每次尝试超过 256 的档位时，整个 realm 只为协议栈预留一次 `root_limit / 2`，不按 owner 重复预留。预留覆盖所有窗口、本地元数据和 TCP 归属目录的整个替换峰值。256 档无需这笔额外预留，两个 owner 的初始目录已能容纳该档。全组一起切换到每人 32 个 control 帧和选定档位的 bulk 帧。每次失败都保持目录不变，退还全部临时预留后再试。缺少后端或预算不足时保留原窗口，不影响启动。启动日志记录实际 `scope_bulk_frames`、owner 数、是否扩窗和链路速率。协议栈上限不变，窗口大小不保证硬件吞吐。

每个 worker 在每个物理成员上仅用自己的第一个队列发送。其余队列保留相同的 RX/FILL 容量和 64 项完成环，不分配 TX 帧或 TX 环，也不参与 TX 校验和卸载协商。MTU 9000 始终使用软件校验和。

较大的单帧档要求单成员、单逻辑 realm 的网关，1–8 个队列，显式或由 Auto 选中 ZeroCopy，且为协议栈留出一半预算后每队列仍有至少 8 MiB。扣除 Host、辅助接口和物理 scope 的预留后，honk 在首次映射 UMEM 前为全部成员统一定容。若剩余非协议栈预算能支付全部队列，所有巨帧成员一起选宽档；否则一起选窄档，仍不足则拒绝启动。计费包括按页对齐的 UMEM、实际环映射及各队列的所有权记录。运行期间不切换档位，也不改变网卡硬件环。

优化后的 Port 与 scope 预留更大，因此在当前捕获预算（默认 384 MiB，大内存主机按有效内存放大至最高 4 GiB）下，大量所选 queue/realm 的启动余量会降低。成功映射的 UMEM 会持续计费直到进程退出，即使后续启动步骤失败也不归还，并继续占用原有进程级 512 MiB retained-UMEM 上限。在同一进程中重启 capture 不会回收它。

`datapath.xdp.lan` 中的辅助裸 IP 接口和 Host 出口接口各自从同一捕获预算预留 `(root_limit / 96).clamp(4 MiB, 32 MiB)` 份额，等待设备时也保留。份额每满 32 KiB 配置一个 TCP 槽和两个等待者。压缩后的 `TIME_WAIT` 条目保留槽位 60 秒，但不需要活跃连接的 TCP 缓冲保底额度或专用 TUN 帧。`resume_auxiliary` 重建时保持总槽位和活跃连接两项上限不变。

| 捕获预算 | 总槽位 | 活跃 TCP 连接 | TCP 池 | control / bulk CPU 帧 |
| --- | ---: | ---: | ---: | ---: |
| 不超过 384 MiB | 128 | 32 | 512 KiB | 2 / 6 |
| 512 MiB | 170 | 45 | 928 KiB | 2 / 7 |
| 3 GiB 及以上 | 1,024 | 272 | 8 MiB | 9 / 36 |

完整 TUN 接收记录与待写输出数组也在该份额内。设备 map、TUN guard、回程 link 与程序各代另计入共享根预算。这些是容量界限，不是吞吐或内核 RSS 的实测值。

独立 TUN 的工作线程默认使用 4 KiB 的 `tcp_chunk`。仅当 IPv4 和 IPv6 均启用 TSO、捕获预算至少为 384 MiB，且该线程的 TCP 池按配置的流数均摊后每流至少有 96 KiB 时，才改用 16 KiB。

单队列 TUN 预留 32 个 control 帧（每帧 1,500 字节）与 128 个 bulk 帧（每帧 65,535 字节），使用配置的逻辑 MTU（默认 1500）和一个 plain realm。启用 HostFacts 时另设独立 Host realm。每个 scope 的 CPU 帧存储计费 `32 * 1,500 + 128 * 65,535 = 8,436,480` 字节。2–8 个队列共用一个非物理 realm，各自驱动 Stack 分片，每队列预留 64 个 bulk 帧（总计 `64 * queues`）。半开 TCP、待处理 UDP 和 ICMP 限额在 realm 内共享。每个任务的 RX buffer 与有界 FIFO 均向同一个捕获预算预先计费。FIFO 槽按最大 IP 记录加元数据计费。MSS/PMTU 和普通 UDP MTU 保持原值。

未启用 HostFacts 时，TUN 可从共享捕获预算为每个队列分配一个 Direct TCP reactor，容量等于该队列配置的 TCP 槽数。嗅探缓冲区为空且无需上报路由流量时，内建 Direct 和上述单跳 SOCKS5 均可交给队列。注册被拒时，共享中继继续使用同一 socket，不重新发送 CONNECT。预算不足以覆盖全部队列时，整个设备使用共享中继。启用 HostFacts 时，两个 scope 都使用共享中继。

Linux 上的 `honk-io` 环形队列核心分别跟踪目标操作的完成事件和 `ASYNC_CANCEL` 回执。仅收到回执不会释放目标操作的缓冲区。UDP 层持有预注册的缓冲池和发送消息。

普通 TUN 开启 `udp_csum4` 和 `udp_csum6`：未分片 UDP 回复的校验字段（偏移 6）携带伪首部和，不请求分段。分片、HostFacts 的两个 scope、WireGuard 和 `udp_send_from` 仍使用完整校验和。物理 XDP 仅在 realm 已协商 TX 校验和元数据且报文符合条件时请求补全。每个普通 TUN 队列的本地线程处理 RX 元数据、TCP 定时器和分散写入。Direct UDP 在同一线程发布回复并等待 Bulk 帧额度。同一流的代理回复可将连续前缀合并到一个已预留的 USO 帧，短段只能放在末尾。未设置或设为 `auto` 时，Linux 普通 TUN（1 到 8 个队列）的 Direct UDP 默认使用 epoll。仅在显式设置 `HONK_UDP_IO_BACKEND=io_uring` 时，协调器才会先为所有队列预留 TCP 最低内存，再统一确定环大小。如果每队列 8 个接收缓冲区仍超出预算，协调器只告警一次，所有队列都使用 epoll。初始化回退不会重放在途发送。

能直接生成输出的原生 XDP Endpoint 工作线程为自己持有的每个域分片尝试一个 `io_uring`。当共享接收缓冲区数 `B` 为 8、16、32 或 64 时，每流最多持有 4、8、16 或 32 块，即 `(B / 2).clamp(4, 32)`。每轮最多接纳同样多的缓冲区，后续完成项留在环内供下一轮读取。所有流合计最多跨轮保留 `B - max(B / 4, 4)` 块；没有积压的流可在本轮借用预留区交付，超额未消费的缓冲区从队尾丢弃。注册被拒时，普通驱动接手同一个带标记的未连接 socket，不重发已接受的数据报。

XDP 和 TUN 的 UDP 端点池容量受配置的 `ResourceBudget.udp_endpoints` 限制，也受静态额度 `min(capture_limit / 16, remaining / 4)` 按 `static_bytes_for` 计价能容纳的端点数限制。静态额度不超过 24 MiB 时，搜索上限为 1,024，超过时为 32,768。裸 TUN 则在资源上限内请求确切数量，启动时必须全额支付，否则启动失败。例如，24 MiB 的捕获预算可以满足裸 TUN 对 256 个端点的请求。端点数与接收缓冲区或物理回复槽的数量无关。

队列接管的 Direct socket 每轮最多处理 32 个逻辑数据报或 256 KiB。Linux socket GRO 是可选能力：各段保留原对端，分别交付，末段可以较短。连续发往同一对端的等长数据报可使用 socket GSO。内核拒绝分段时，同一个 socket 立即改用普通批量发送，只提交尚未接受的数据报。普通 TUN 协商成功后，Direct 回复可把同一流已经就绪的报文前缀直接装入一个已计费帧，不等待凑批。较短的非空末段结束该批，空报文和超长报文仍走原路径。按实际接受的逻辑报文计账，不改变 XDP 完成归属。

队列按先进先出的顺序处理就绪流。只有用掉每轮 32 个包额度中的至少 24 个，且已为至少两条已建立的流提交发送（就绪流数的八分之一向上取整后更大时取该值），才会为扩大同流批次而把队尾留到下一轮。只要还有就绪工作，队列就立即调度下一轮，不等新包到达。

[TUN owner](./datapath.md#fd-报文管线) 在每个类别内先写出已排队的 CPU 帧，再通过 `poll_transmit_iov` 获取新报文。启动时在每个队列 FD 上回读 10 字节小端 vnet 头，要求 `TUN_F_CSUM|TUN_F_TSO4|TUN_F_TSO6`；仅普通独立 TUN 协商成对的 USO4/6，基础掩码不受支持则拒绝启动。每个队列为 RX 预留 65,586 字节：10 字节 vnet 头、普通 IPv6 最大 65,575 字节以及一个截断 sentinel。读满 buffer、不完整/带填充 IP record、未知 flag、不支持的 GSO 类型/地址族及非法首部/校验和范围，均在组合 metadata/source/admission 路径之前拒绝。GSO `hdr_len` 是 Linux 线性头部范围提示，可包含载荷，必须覆盖解析后的 TCP 头且不超过 IP record。普通 UDP `CHECKSUM_PARTIAL` 无需 USO 也能接收。在回收唯一 RX buffer 前接纳/复制借用 UDP。

每个 scope/class 每轮最多处理 32 次发送或维护。应用可并发读写时，设备接管报文即提交协议状态，不等待 `writev`。驱动用预付费的快照固定 TCP 载荷，收到 ACK、追加数据或关闭流都不会改变待写记录。同步借用则在完整写入后才提交。EAGAIN 保留待发报文并重新注册可写唤醒，EINTR 在本轮预算内重试。短写或零写立即终止该设备。就绪和 joined close 期间服务所有 driver。DNS 事实独立于执行域共享。Socket HostFacts 保留原始来源有效期与所有权；plain 不提供进程权威。Direct 新建 dial，不保留原 socket operation 或 pre-NAT/TTL 行为。

每个 [Host 出口](./datapath.md#host-来源托管) 使用与辅助 LAN 相同的 `(root_limit / 96).clamp(4 MiB, 32 MiB)` 私有 TUN/Stack 份额，不创建 Copy Port。元数据、设备对象、程序以及重载时两代并存的开销计入同一捕获根预算。两张 socket storage 的动态元素由内核按活动 socket 分配；它们及未来外部创建的 cgroup 的增量不属于 honk 的内存硬上限。流的 PID 和规范化进程名来自其精确 Endpoint 归属记录，不是最近一个发送者或 TUN HostFacts 收据。

每个 Host 接口在重绑期间保留独立的 FIFO 预算。捕获池的十六分之一（384 MiB 时为 24 MiB）按已配置的 Host 接口数均分，用来确定各私有 TUN 队列和读环的容量。实际只预留选中槽数及其元数据开销，不占满整份预算。每个队列最多容纳 32 个包；根预算不足时告警并降低槽数，连两个槽位都无法分配则拒绝启动。`Host egress active` 日志中的 `fifo_slots` 给出实际槽数。接口原有的辅助份额仍供包缓冲、协议栈重建和运行期流量使用。

`PacketScope::receive_with_source` 在既有输出互斥锁内调用 source callback；callback
不得重入该 scope 或阻塞 I/O。设备可先安装当前包的 reverse L2 关联，再让输出
消费者继续；关联冲突则在协议状态变更前拒绝。source-aware scope 与 `PacketEndpoints`
返回 `PacketReceive { source, qualified_rx }`（scope 另返回 `Rx`）。receipt 即使被拒绝
也仍只是有效性事实。TCP qualification 在同一把锁内对照精确的原始 FlowSlot 完成。
仅真正成功的非 Block winning stream 调用 `FlowIo::mark_rx_admitted`；pending routing、
嗅探、任务排队、拨号失败及 controller DNS 都不置位。只有后续协议已接受输入才可能
qualify；过期或正在关闭的 marker 不会接纳后继 incarnation。捕获的路由元数据仍绑定
精确 `TcpNew` id，绝不借用更早的 `poll_accept` occupant。异步新 SYN 一律不 qualify：
`accept_ready` 仅排队工作，不增加 deferred token，也不补记历史 credit。

UDP 仅在既有 Ready owner 快路径返回 `Enqueued` 时 qualify，零长度 datagram 同样适用。
Initializing/慢路径排队、逐查询 DNS 的未知结果以及成功返回的拒绝/no-op 均为 false；
`Some(QueueFull/Closed/CapacityRejected/IdentityMismatch)` 不等于入队成功。普通、拥有
重组包及 split 载荷保留原有分发与压力语义；split 输入仅在每块都 Ready-enqueued 时
qualify。既有 queue/memory 错误仍原样返回。普通 receive API 使用编译期禁用 reporting
的路径，没有 reporting 分配、额外 parser、读时钟或跨调用的“上一个包”状态。

`PacketEndpoints` 在既有 scope 互斥锁内检查被动 accept 队列，再预留 TCP/channel permit。空探测不扫描 flow slot，也不通知 owner。排队 SYN 仍进入既有的逐次 receive 后立即接纳循环，容量恢复后的无关入站包仍可触发重试；不会推迟到批尾接纳。该查询只提供否定提示：队列中可能只有过期句柄，随后仍不返回有效流。

启动先开 scope 准入再报告 Endpoint supervisor ready；普通嵌入仍在此提交 native `Running`。配置 XDP/TUN 只有真实 capture gate 激活后才调用 `PacketEndpoints::capture_ready()`，同一个 supervisor 等通知后才发布 native `Running`。启动失败须等待 supervisor 清理再返回；关闭保留第一次 UDP drain 结果，强制取消不能报优雅成功。五秒告警不释放所有权，也不设硬期限。条目元数据计费保留到精确 retirement，task/buffer credit 保留到 join；下一次入口复制前回收已完成 UDP task。Health callback 只观察 UDP pool，不延长其生命周期。

单个连接任务 panic 只终止该 TCP 流，不停止其他 packet 服务。TCP 任务接纳先回收已完成工作，确实无法接纳时显式 reset 该流。周期 UDP 维护也会在空闲期间 join 已完成任务并返还 credit。关闭入口后仍须等待此前预留的 producer permit，处置其迟到消息，再 join scope owner；只关闭 receiver 不能证明此后不会再收到 `FlowIo`。

就绪提交与取消使用原子竞争；关闭先于该提交时不能激活 native `Running`，scope 闸门也不能在关闭后重新打开。任务账本按弹性准入上界预留，而不只按初始保底。账本异常析构会将子任务和计费转交给原 runtime 上预先计费的 reaper；即使析构阻塞或错误载荷析构 panic，也不能提前退还另一个存活任务的 credit。嵌入方须让该 runtime 存活到清理完成。

Packet TCP 写半关闭会等待握手完成，不把暂时的 `WouldBlock` 变成 reset。flush 仍是本地 no-op，不承诺 ACK 或交付，但 scope 显式 abort 后会失败。raw/非 DNS UDP/53 的 endpoint 身份包含初始 outbound/mark 和最终性：改变判决不能复用旧 transport，而非最终 fallback 仍保留配置允许的嗅探。有效的非 must DNS 继续走控制器，must 保持固定 raw 路径。

所给预算统计 packet 存储/预留，不是全进程 RSS，也不包含既有 outbound runtime 的全部分配；内核 socket buffer 另算。该入口是显式 Endpoint 路径，不等于内核转发、抓包 metadata 校验或性能结果。

### 实验性 AF_XDP 消费端

`honk-xsk` 提供 Linux XDP link/program 与 AF_XDP ring 原语；`honk-core`
的 `xsk_endpoint` example 将其接入 `PacketEndpoints`，不是 daemon 后端或生产配置项。
固定 fixture 只覆盖一个 IPv4 TCP 或 UDP tuple、一个实测发现的队列、无 VLAN 的以太网及 MTU 1500。
DISCOVER 丢弃测试流量，DATA 的 redirect 失败动作也是 DROP。分片及 IPv4 options
在声明的地址/protocol 域内统一丢弃，因此该域必须由实验独占。
Direct 仍是实际 socket relay，新建 dial，不保留原 operation 或 pre-NAT/TTL 行为。PF0 强制 zero-copy；显式 copy 模式
仅允许 virtme guest 中的 `dut0` 虚拟接口 fixture，绝不自动回退。

设备 owner 先观察 FILL 消费再接纳 RX，消费借用的 IP 字节后才回收 frame，
并将每个 core output lease 保留到实际 CQ 归还。
`PacketScope::poll_output_class` 在只有控制 credit 时允许控制输出越过排队的 bulk，
保留各类别内部顺序。RX 的 IP slice 排除以太网 padding，TX padding 单独计入 frame。
core 关闭与设备排空并行进行；CQ 是资源归还，不证明对端收到。
supervisor 必须保留 native link，并在 detach 前停止独立上游，消费者失败时也一样。

UMEM 映射和预算计费一直保留到进程退出。socket close 或 ring 为空均不能证明
延迟 pool 释放或 DMA 静止；这不是生产释放栅栏，也不承诺进程内关闭后零常驻。
硬件 zero-copy、完整 X0 验收、TC A/B、多队列及 SG/offload 仍须分别提供执行证据。

## 透明终结

`Config::mode = Mode::Transparent { exclude }` 让栈成为客户端目的地的 TCP/UDP 端点，供报文脚本、模拟器、fuzz、core 嵌入与配置 XDP/TUN 使用；WireGuard 保持默认 `Mode::Endpoint`。相同内存、拥塞、恢复和单 owner 规则适用，不声称透明模式性能门禁或吞吐实测。

### 范围与寻址

- 流的本地端是报文的原始目的地址，因此所有回复（SYN-ACK、数据、RST、ICMP 错误、UDP）都以它为源。入站包不与 `local_v4`/`local_v6` 比对，栈会把 MTU 至少提升到 1280。
- `ExcludeSet`（`insert(addr, prefix_len)`）列出栈以 `NotForUs` 拒绝的目的前缀。它只是兜底：driver 前面的分类/抓包后端才是真正的闸门，在这里被丢弃的包对该客户端是黑洞。
- 组播、受限广播和未指定目的地址（tun 设备自身的路由器请求、MLD 和 DAD）以 `Unsupported` 静默丢弃。
- IPv4-mapped IPv6 源或目的地址不是合法的透明线上端点；完整包和重组准入前都以 `Unsupported` 拒绝，不能借此挤掉有效分片状态。
- 源地址不是单播、源与目的地址相同，或端口为 0 的 SYN 不会开流，像其他游离段一样回 RST。

### TCP 接纳

未知四元组的普通 SYN 会创建一个处于 `SYN_RECEIVED` 的待定流，且不发送任何内容；流在未决定或处于延迟接纳期间忽略所有输入，所以重传的 SYN 被吸收，不会产生第二个流或第二次上报。待定流已持有内存保底，但尚未承诺接收窗口；窗口由 `tcp_accept` 承诺。

| 调用 | 约定 |
| --- | --- |
| `poll_accept() -> Option<SynInfo>` | 每个新流上报一次：`id`、`client`、`original_dst`、`dscp`、客户端的 `mss`（缺失时 536 或 1220，至少 48）、`wscale`、`sack`、`timestamps`。 |
| `tcp_accept(id, AcceptOpts)` | `when: AcceptWhen::Now` 排队发送 SYN-ACK；`AcceptWhen::Deferred { deadline }` 持有 SYN-ACK 直到 `tcp_complete`（上游拨号之后）；若 `deadline` 先到，流以 `TimedOut` 失败且不发送任何内容。`max_mss` 在两个方向上限制 MSS（下限 48）；应使用客户端真实的出口 MTU，tun 的 MTU 不能说明它。`keepalive` 启用 [Keepalive](#keepalive)。默认值（`AcceptOpts::default()`）：`Now`、不限制、无 keepalive。流已死亡时返回该流的错误（例如 `TimedOut`），已决定过则返回 `Closed`，旧句柄返回 `Stale`。 |
| `tcp_complete(id)` | 放行处于延迟接纳的流的 SYN-ACK。流不在被持有状态时返回 `Closed`。 |
| `tcp_refuse(id, Refuse)` | 在 `poll_transmit` 真正输出被动 SYN-ACK 之前有效，包括 `tcp_accept(Now)` 或 `tcp_complete` 之后，以及因 buffer 过小而未能输出之后（输出后和主动打开的流上被忽略，改用 `tcp_abort`）。遗忘该流并释放句柄。`Refuse::Rst` 回 RST\|ACK，`Drop` 什么也不回，`IcmpUnreachable` 回 host unreachable，`IcmpAdminProhibited` 回 administratively prohibited（见 [ICMP 生成](#icmp-生成)）。RST 和 ICMP 回复经过容量 128 的控制队列。 |

`MAX_DEFERRED` 为 25 秒，使栈在边缘 classifier 自身 30 秒的交接过期之前放弃。`poll_accept` 从未上报的 SYN 在到达 25 秒后被静默遗忘（客户端会重试）；已上报或处于延迟接纳、但到截止时间（不晚于 SYN 之后 25 秒）仍未被接受或完成的流，以 `TimedOut` 失败且不发送任何内容，并产生 `ERROR`，应用仍须关闭自己的句柄。

接纳限制：

- **半开上限。** 流从 SYN 起到握手完成或流死亡为止是半开的。`Config::half_open_max`（默认 1024）限制总数，`Config::half_open_per_source`（默认 128）限制每个客户端地址。超出上限的 SYN 被丢弃并计数（`DropReason::HalfOpen`）：从不回 RST 或 ICMP，也没有 SYN cookie。由于每个待定流已持有保底，这些上限同时也限制了 SYN 洪泛能钉住的内存。
- **流与内存限制。** 流表（`max_flows`）、保底上限，或内存保底与共享预算无法接纳的 SYN 被丢弃并计数（`DropReason::Capacity`），不予应答，客户端会重试。

### 关闭语义

- 先关闭的一方（主动关闭，含同时关闭）经 `FIN_WAIT_1`/`FIN_WAIT_2`/`CLOSING` 进入 TIME_WAIT，保留 60 秒的紧凑墓碑表项（RFC 9293）。后关闭的一方走 `LAST_ACK` 到 `CLOSED`，不保留任何状态。由于先关闭者总会保留 TIME_WAIT，服务端的 TIME_WAIT 绝不会被跳过。
- 墓碑对合法的重传 FIN 回 ACK 并重启 60 秒计时。完全位于已消费 FIN 之前的数据段（带 ACK，允许 PSH，无 SYN/RST/FIN，ACK 号与时间戳通过与 FIN 相同的检查）可能是对端在我方最终 ACK 丢失后重传其未确认的尾部：它只换来一个合并的 ACK，使对端离开 `CLOSING`。接收该数据不重置过期时间，也不更新 `ts_recent`。既有的待发送义务仍有效：处理过期时若 ACK 尚未输出，计时器会重新延后 60 秒而非丢弃待发输出，因此 driver 必须继续拉取。其他段被忽略。同一四元组的新 SYN 只有在 RFC 6191 检查通过时才会取代墓碑：其时间戳比最后一次见到的更新，或在没有可用时间戳时，其序号超出旧的 `rcv_nxt`；时间戳更旧的 SYN 被视为游离的重复包并被忽略。新流的 ISS 被强制置于旧 `snd_nxt` 之后。
- **Driver 约定。** 该表项在最后一次 FIN 交换之后至少在栈内存活 60 秒。这段时间内 driver 必须继续把该四元组的包送给 `receive`：栈前面的任何投递状态（eBPF redirect 表项、流表）都必须比流活得更久，否则客户端重传的 FIN 会到达真实服务器而不是墓碑，并被回以 RST。`StackStats::timewait_entries` 统计存活的墓碑。

TUN smoke 通过原始客户端 socket 成功 `SHUT_WR`、完整保留尾部的精确长度与摘要、EOF 及零 `SO_ERROR` 证明关闭，并用原始 tuple 与载荷关联独立远端 socket 的请求 EOF、成功尾部发送及 `SHUT_WR`。后续 `echo-closed` 事件只记录清理；成功的 `close-tail` 事件才提供远端关闭证据。外部 Linux TIME_WAIT 的持续存在不属于 honk 保证：`tcp_rfc1337=0` 时，延迟重复段可能在被动关闭端退休后换来 ACK，随后该端按 CLOSED 规则回复的 RST 会移除 Linux 对端的 TIME_WAIT（[RFC 1337 图 1](https://www.rfc-editor.org/rfc/rfc1337.html)、[RFC 9293 §3.10.7.1](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.10.7.1)）。可选的 `ss`/`TCP_INFO` snapshot 与抓包仍作为诊断证据。smoke 不宣称消除了所有合法迟到重复段/RST，也不以 socket EOF 证明设备输出退休；IPv4/IPv6 core 回归另行在原 FIN 已被确认后保留物化的尾部+FIN probe，直到实际输出释放才允许退休。


### 透明 UDP

- `receive` 对数据报返回 `Rx::Transparent { src, dst, payload }`：没有流、没有 bind，两端地址都在其中。`payload` 是输入包中的范围。
- `Rx::TransparentOwned { src, dst, packet, payload }` 对应由分片重组出的数据报：返回值拥有 `packet`，`payload` 索引它。
- `receive_reported` 对包含多个数据报的 UDP super-packet 返回 `Rx::TransparentSplit { src, dst, payload, size }`。遍历 `packet[payload].chunks(usize::from(size))`：每个 chunk 是一个数据报，最后一个可较短，必须保留这些边界。最多接受 128 个数据报（`MAX_USO_RX`），超出为 `Malformed`。至多包含一个数据报的 run 改为返回 `Rx::Transparent`。
- **借用载荷寿命。** `Rx::Datagram`、`Rx::Transparent`、`Rx::TransparentSplit` 范围仅在输入回收/复用前有效。TUN read buffer 与 AF_XDP UMEM frame 中每份载荷都须在下一次 read 或归还 FILL 前消费/复制；`TransparentOwned` 自带字节所有权。
- `udp_send_from(src, dst, payload, out)` 无状态，可使用任意源地址（回复以数据报的原始目的地址为源）。不超过 MTU 的数据报作为一个包写入 `out`（无 DF，设置 identification）。更大的数据报，UDP 长度至多 65535 字节（IPv4 总长度同理，超出返回 `TooLarge`），会被分片：第一个分片写入 `out`，其余是栈内状态（已算好校验和的数据报，只复制一次），通过 `poll_transmit` 每次调用输出一个分片，按 FIFO；存在待发分片时 `take_tx_wakeup()` 置位。待发数据报容量上限 512 KiB，并计入 `Config::shared_budget`，第一个排队的数据报也不例外。发送若会超出任一上限，在写出首分片之前返回 `Busy`。输出 buffer 过小时费用继续保留，直到最后一个分片输出或栈被丢弃；初次调用的 `out` 过小则返回 `BufferTooSmall`，不产生费用。地址族不一致为 `FamilyMismatch`。
- `udp_send_gso_from((src, dst), payload, size, caps, out)` 以 UDP 分段卸载发送一组数据报，而不是做 IP 分片。它返回 `Transmit`；上限和 driver 约定见[分段卸载](#分段卸载)。
- `udp_refuse(now, UdpRefuse, original, out)` 用 ICMP 回应被拒绝的数据报（`PortUnreachable`、`HostUnreachable`、`AdminProhibited`）；`original` 是该数据报的 IP 包。`Ok(None)` 表示错误被抑制或被限速。

### 重组

透明模式重组任意协议的 IPv4 和 IPv6 分片；Endpoint 模式仍然丢弃分片。任何分片占用条目或预算之前，都会先检查目的地址排除集和特殊地址，因此被排除的分片不会产生超时回复。重组完成的数据报重新进入常规接收路径，因此目的地址过滤和校验和对它同样生效。完成后的 IPv6 数据报若仍含 Fragment 头（包括藏在其他扩展头之后），则以 `Fragment` 丢弃，绝不再次重组。

- `FragmentLimits`（`Config::fragment_limits`）默认值：`max_entries` 64，`max_bytes` 4 MiB（载荷存储、分片 0 保存的头部、区间表和排队的超时引用报文的实际保留容量，另加每个数据报 256 B 的固定簿记开销），`max_holes` 32，`timeout` 30 秒，从数据报的第一个分片起算。
- 重叠分片（包括完全相同的重复分片）会终结该数据报（RFC 5722、RFC 8200 第 4.5 节）：buffer 立即释放，一个无 buffer 的墓碑吸收其余分片（`Fragment`）直到超时。空洞多于 `max_holes`，或长度不一致，同样终结数据报。空分片、长度不是 8 的倍数的非末尾分片，以及超过 64 KiB 的数据报为 `Malformed`。原子分片作为完整数据报交付（RFC 6946）。
- 重组保留任意分片上的 CE；Not-ECT 与具备 ECN 能力的分片混合时，按普通终结路径留下墓碑。DSCP 及没有 CE 时的 ECN codepoint 取自分片零，IPv6 flow label 不变；原子 IPv6 分片独立保留自己的首部。
- `Transit::reassemble` 在接收时也执行原始重组 deadline，即使调用者尚未轮询 timer。恰在或超过 deadline 的片不能完成旧数据报；已保留的超时 quote 独立持有其资源。
- 表或 `max_bytes` 耗尽时，最旧的数据报被静默驱逐，因此洪泛的首分片无法饿死能够完成的突发。
- 超时仅当分片 0 已到达时才回 ICMP Time Exceeded（IPv4 type 11 code 1，IPv6 type 3 code 1）；引用内容是保存的头部加至多 8 字节，在入队前截断到 548 字节（IPv4）或 1232 字节（IPv6）。最多 16 个这样的错误等待 `poll_transmit`；`poll_timeout` 和 `handle_timeout` 覆盖重组 deadline。
- **共享预算。** 重组字节计入 `Config::shared_budget`（不计入栈自己的 `memory_limit`；没有预算时只受 `FragmentLimits` 限制）。计费被拒绝时驱逐最旧的数据报并重试；没有可驱逐的数据报时丢弃该分片：若它会开启新数据报，丢弃为 `DropReason::Capacity`；若是唯一剩下的现有数据报无法增长，则终结该数据报（`Fragment`）。完成、驱逐、终结和栈被丢弃时退还存储费用；超时则将保留引用报文的实际容量费用转移给待发队列，直到发出、被抑制、被限速或丢弃。输出 buffer 过小时费用继续保留。因此，分片洪泛最多可占用共享预算中的 `FragmentLimits::max_bytes`，而新流也是按同一个预算接纳的：请为此留出余量，否则洪泛期间 SYN 会以 `Capacity` 被丢弃。

### ICMP 生成

只有透明模式的路径会生成错误：`Refuse::IcmpUnreachable`/`IcmpAdminProhibited`、`udp_refuse`、`packet_too_big(now, mtu, original, out)` 以及重组超时。Endpoint 模式下栈自己从不生成 ICMP。（`udp_refuse` 和 `packet_too_big` 不检查模式，它们是为透明 driver 准备的。）错误以原始目的地址为源，发往原始源地址。

| 拒绝类型 | IPv4（type/code） | IPv6（type/code） |
| --- | --- | --- |
| `UdpRefuse::PortUnreachable` | 3/3 | 1/4 |
| host unreachable（`Refuse::IcmpUnreachable`、`UdpRefuse::HostUnreachable`） | 3/1 | 1/3 |
| administratively prohibited（`Refuse::IcmpAdminProhibited`、`UdpRefuse::AdminProhibited`） | 3/13 | 1/1（RFC 4443 第 3.1 节） |
| 重组超时 | 11/1 | 3/1 |
| `packet_too_big` | 3/4（MTU 在低 16 位，上限 65535） | 2/0 |

- **抑制**（不发错误，也不消耗限速额度）：原始包是非首分片、源或目的地址为未指定/组播/广播、本身就是 ICMP 错误（IPv4 type 3、4、5、11、12 以及大于 18；IPv6 type 小于 128）或不带 type 字节的 ICMP 包，或引用内容无法解析。IPv6 检查会继续遍历首个 Fragment 头之后的扩展头；若再次出现 Fragment 头，或截断导致无法检查上层协议/type，同样抑制错误。
- **大小。** 整个错误包不超过 576 字节（IPv4）或 1280 字节（IPv6）；对原始包的引用被截断以适应。
- **限速**（`IcmpLimits`，Linux 风格）：全局桶每秒 `per_sec` 1000 条、`burst` 50；按目标（原始源地址）的桶每 `target_interval`（1 秒）一条，突发 `target_burst` 6 个间隔，记住 `max_targets` 128 个目标（替换最久未用者）。两者都同意才扣费。Packet-too-big 豁免，与 Linux 一致。
- 输出 buffer 过小时所有限速器保持不变，调用可以重试。

### Keepalive

`Keepalive { idle, interval, probes }` 通过 `AcceptOpts::keepalive` 按流设置，默认关闭；主动打开的流没有相应 API。它在握手完成时启动。对端每一个被接受的段都会重启空闲计时和探测计数。静默 `idle` 之后，栈每隔 `interval` 发送一个序号为 `snd_una - 1` 的空 ACK；连续 `probes`（至少 1）个探测无应答、并再过一个 `interval` 之后，流以 `TimedOut` 失败。它在 `SYN_RECEIVED`、`TIME_WAIT`、`CLOSED` 状态下不启用，失败或 abort 后停止。

库的 `AcceptOpts::default()` 不启用保活。守护进程接受透明 XDP/TUN 连接时使用与 Linux TPROXY 相同的设置：客户端静默 3600 秒后开始探测，每 15 秒一次，共 4 次。若均无应答且定时器按时运行，连接在第 3660 秒超时。这是客户端超时，不计为出站错误。

`tcp.activeFlows` 从中继成功准入计到退休，只有一种例外。独立运行且未启用 HostFacts 的 Linux TUN 上，未取消的内建 Direct 中继在工作线程确认双向 EOF、释放上游套接字并关闭应用端后归还许可，停止计数。半关闭超时不符合条件。收尾任务在双向 EOF 后检查时，如果原运行时代已关闭，或连接跟踪器已接手关闭请求，中继仍保留许可。收尾任务保留内存预留和排空守卫，直到原流结束 `TIME_WAIT` 并收齐输出回执，完成退休。每个有待接受连接的队列在一次持续饱和期间只计一次容量拒绝，不按包累加。Packet UDP 只在首次查找端点时记录命中或未命中，端点已关闭或身份不符均不计。共享 UDP 源成功投递陌生对端的回包后，只给最近发送的活跃路由记一次下行；超过 16 个不同的路由计数器时仍然投递，但不分摊该字节数，直到溢出的绑定退出。收到业务回复后的连接重置不计出站错误；首个回复前的重置和真实上游超时仍计错。

### 校验和信任

`receive(now, packet)` 在所有模式下都是仅验证的入口。`receive_reported` 只在 `Mode::Transparent` 下接受拥有本地设备的 driver 提供的 `RxMeta { csum, gso }`。在 `Mode::Endpoint` 下，`RxMeta::VERIFY` 以外的元数据在处理报文之前就以 `Unsupported` 丢弃：WireGuard 无法选择受信任的校验和或 super-packet，因为它的内层包来自网络。

- `Csum::Verify` 正常验证 TCP/UDP 校验和。`Csum::Valid` 信任设备已经验证过它。`Csum::Partial { start, offset }` 接受本地 `CHECKSUM_PARTIAL` 报文，其字段只有伪首部和，没有可供验证的最终校验和；`start` 必须是 L4 头偏移，`offset` 必须指向其中的校验和字段（TCP 16，UDP 6），否则报文为 `Malformed`。
- IPv4 头校验和和每个 ICMP 校验和总会被验证。分片元数据不为重组后的数据报担保：完成后以 `RxMeta::VERIFY` 重新进入接收路径。分片或 ICMP 包上的 GSO 元数据为 `Malformed`。
- `gso: Some(GsoRx { kind, size })` 描述一个头部之后每段 `size` 字节的载荷（最后一段可较短）。`size` 必须非零，`GsoKind::Tcp`/`UdpL4` 必须与报文协议一致，否则为 `Malformed`。

### 分段卸载

- **TCP RX（GRO）。** `receive_reported` 把 TCP super-packet 作为一个连续段接收。延迟 ACK 和 quickack 节奏按 `ceil(被接受的载荷长度 / size)` 个帧计数，不会把头部当成多个 TCP 输入重放。该 run 只产生一个受正常 ACK 时序约束的累计 ACK 义务，而不是一串可能触发伪丢包恢复的重复 ACK。多段输入还可参与[接收额度分配](#接收侧)。UDP RX 改为通过 `Rx::TransparentSplit` 暴露数据报边界（[透明 UDP](#透明-udp)）。
- **TCP TX（TSO）。** `poll_transmit_with(now, out, caps)` 只在透明模式下使用按地址族的 `tso4`/`tso6` 能力。TCP 数据可作为 `GsoKind::Tcp` super-packet 输出，分段大小按 MSS/PMTU，最后一段可较短。当前 emitter 把含头部的聚合包限制在 65535 字节和 `out.len()` 内；拥塞与接收窗口、描述符空间、pacing 令牌和约 1 ms pacing 速率的自动定长进一步限制它。pacing 突发仍不超过 2 ms 流量（至少一个段）。每个被代表的段保留自己的发送描述符；连续丢失的段可以作为一个 TSO 包重传。输出 buffer 较小时退化为普通包；SYN、纯 ACK、控制回复、TIME_WAIT 回复、ICMP 和排队的 UDP IP 分片仍是普通包。Endpoint 模式忽略所有 `TxCaps`；`TxCaps::NONE`（也是默认值）与 `poll_transmit` 输出相同。
- **UDP TX（USO）。** `udp_send_gso_from((src, dst), payload, size, caps, out)` 把 `payload` 当作连续数据报，在透明模式下使用该地址族的 `uso4`/`uso6` 能力。每个 super-packet 至多 64 个数据报（`MAX_USO_TX`）；每个 `size` 字节数据报加 IP/UDP 头必须装进 MTU，聚合 UDP 长度（IPv4 总长度同理）必须装进 65535。大小为零或超出大小/数量上限为 `TooLarge`；地址族不一致为 `FamilyMismatch`；多数据报 run 缺少透明模式或对应能力时为 `Offload`。载荷至多 `size` 字节时，即使无对应能力也使用普通 `udp_send_from`，包括其分片与唤醒行为。整个 super-packet 直接写入 `out`，不排队；buffer 过小为 `BufferTooSmall`，所有错误都不消耗任何状态。
- **TX 描述符与 driver 合同。** `Transmit { len, gso, csum, flow, source }` 描述 `out[..len]`，`flow` 具有上文 Stack 局部寿命，`source` 携带由协议或输出 owner 保留的原始来源快照。单包的 `gso` 为 `None`。TCP 默认使用 `TxCsum::Full`。透明驱动可以独立启用 `csum4` 或 `csum6`，接收对应地址族的 TCP 部分校验和。卸载包带 `GsoTx { kind, size, hdr_len }` 与 `TxCsum::Partial { start, offset }`，字段保存聚合 L4 长度的未取反伪首部和。Linux TUN 接收 TCPv4/TCPv6 GSO，并通过保留的描述符输出 TSO；内核负责分段并完成首部/校验和。TUN 不宣告 UFO 或 `TUN_F_TSO_ECN`；UDP L4 分段仅用于协商成功的普通独立 TUN；栈的 UDP offload API 仍供明确具备能力的嵌入使用。AF_XDP 生成普通输出，不执行软件 GRO。aggregate 不能当普通 wire packet 发送。

### 内存与 chunk 大小

`Config::tcp_chunk: Option<usize>` 选择 TCP 池的 chunk 大小。`None` 表示 `Mode::Endpoint` 下 16 KiB，`Mode::Transparent` 下 4 KiB；显式值经 `Config::chunk()` 限制在 4096..=65536 字节。保底是 `2 × chunk + 16 × size_of::<Descriptor>()`（Endpoint 默认约 33 KiB，透明默认约 9 KiB）。chunk 粒度的承诺、从不后退的通告右沿和空闲释放，其余均遵循[内存模型](#内存模型)。

**保底不是空闲流的总承诺。** 只收到 SYN 的待定流仅预留保底；`tcp_accept`（包括延迟接纳）随后承诺初始接收窗口。目标起始为 `min(65535, 限制后的 tcp_rcv_buf_max)`，在可用共享空间内，按保底 RX chunk 之外的整 chunk 计费。例如接收缓冲上限为 1 MiB 时，初始目标仍是 65535 字节，而不是 4 KiB。已接受的空闲流即使没有驻留载荷 chunk，其保留的预算承诺也可能显著多于约 9 KiB 的接纳保底。不要仅用预算除以保底来决定进程预算或承诺流数：还要计入接收窗口承诺、TX/描述符和重组，并观察 `StackStats` 与 `MemoryBudget::used()`。

### 配置与计数器

| `Config` 字段 | 默认值 | 含义 |
| --- | --- | --- |
| `congestion_control` | `CongestionControl::Bbr` | 发送端 TCP 拥塞控制（默认 `Bbr`，不含 ECN 的 BBRv3；可选 `Cubic`）。 |
| `mode` | `Mode::Endpoint` | 栈为谁应答。 |
| `half_open_max` | 1024 | 透明：半开流总数。 |
| `half_open_per_source` | 128 | 透明：每个客户端地址的半开流数。 |
| `icmp_limits` | `IcmpLimits::default()` | 透明：ICMP 生成限制。 |
| `fragment_limits` | `FragmentLimits::default()` | 透明：重组限制。 |
| `shared_budget` | `None` | 所有模式；透明模式的重组也计入其中。 |
| `tcp_chunk` | `None` | 两种模式：默认 Endpoint 16 KiB / 透明 4 KiB；显式值 4..=64 KiB；`Config::chunk()` 返回实际大小。 |
| `fin_wait2_timeout` | `Duration::from_secs(60)` | 从 `FIN_WAIT_2` 关闭后的孤儿超时（`PacketScope::bare_tun` 设为 15 秒）。 |

`StackStats` 包含 `drops`（按 `DropReason`，现含 `HalfOpen` 和 `Capacity`）、`half_open`（SYN 到握手结束之间的流数）、`timewait_entries`、`control_dropped`、`rx_packets`、`tx_packets`、`flows`、`memory_committed` 和 `memory_allocated`。RX/TX 包计数统计传入/输出的包，一个 super-packet 算一个，而不是它代表的线上段数。重组和 ICMP 的计数器是内部的，不导出。

## 尚未实现

- Netmap、Windows 和原 operation custody 仍未实现。TUN 可选提供 socket HostFacts；Direct 新建 dial，不具备原 operation 或 pre-NAT/TTL 等价性。实现不等于 VM 实测、生产或硬件验收。
- eBPF/TC 一侧：classifier 的投递位、把流导向栈的 steering、必须比 TIME_WAIT 活得更久的投递状态（[关闭语义](#关闭语义)），以及在 TC 层代理非首分片。
- ICMP 代理：在客户端与真实上游之间转发 echo 或错误。栈只会针对未确认的 TCP 序号消费 ICMP，并生成上文列出的错误。
- 透明模式的任何性能门槛或实测数字。

## Driver 约定（WireGuard）

driver 位于 `honk-outbound/src/proxy/wireguard/`；规范在[出站设计](./outbound.md#wireguard-隧道)，此处只写对栈有约束的部分。

- **所有权。** 每条隧道一把 `Mutex<Inner { Stack, Tunn, .. }>`。应用流（TCP 的 `FlowIo`、UDP 的 `WgUdpTransport`）直接加锁调用 `tcp_read`/`tcp_write`/`udp_send`。隧道驱动负责外层收发、解密、`receive`、`poll_transmit_scratch`、加密拉取的包和定时器。每次应用调用都在锁内检查 `take_tx_wakeup()`。Linux 和 Android 由共享的 `honk_io::reactor::Reactor`（`honk-wg-io`）驱动各隧道，共用一组 16 槽的 `ReceiveBatch`。`ReactorWake` 通知就绪，`honk-wg-drop` 在反应器线程外释放租约。其他平台仍为每条隧道分配任务和 `Notify`。没有数据的读者在 owner 发布就绪状态时持有的同一把锁内登记 waker，所以两者之间不存在丢失唤醒的窗口。
- **批处理。** owner 每次持锁期间，所有 `receive` 共用一个 `Instant`。接收段、拉取的发送包、回复和定时器产生的包合计不超过 64 个。Linux 和 Android 通过 `honk-io` 批量接收（`recvmmsg`，可选 GRO），把等长密文组成 GSO 批次发送。
- **输出。** owner 交换两个密文缓冲区（每个最多 256 KiB），解锁后发送。每个缓冲区中应用 UDP 最多使用 256 个槽位，为控制包预留 2 个槽位和 2 × 148 字节。续期后仍有待排空的输出时，还要从应用额度中留出 1 个槽位和 `MTU + 32` 字节。字节限制可能先于槽位限制生效。
- **拷贝。** 满尺寸段在每个方向上被复制三次（应用 ↔ 环、环 ↔ 明文 buffer、boringtun 自己的 `src → dst`）。稳态每包不分配（`tests/alloc_free.rs` 在批量收发期间统计分配）；scratch、输出和接收 buffer 都被复用。在途数据完全排空的流会释放描述符存储，下一次突发需要重新增长，每次突发几次分配，而不是每包一次。
- **注册表与空闲回收。** 隧道注册表对每个（本地私钥，peer 公钥，端点主机，端点端口）恰好保留一条活动隧道，因为同密钥、同 peer 的两个会话会使彼此的握手失效；不同端点共用的密钥对各有隧道。注册表归一个 control plane 的 runtime 各代所有（重载后继代、DNS fork 与冷探测继承它），所以同一进程中的两个 plane 绝不共享或关闭对方的隧道；不带 runtime 的拨号共用一个无人关闭的进程级注册表。设置相同的 runtime 共享活动隧道；同一密钥与端点的不同设置会替换它，并以 `RuntimeClosed` 关闭其流（不是节点失败）。隧道驱动属于注册表而不是节点的 task owner，在失败、被替换、该 plane 的 `shutdown_wireguard_tunnels`（其终止流程 join 它）、最后一个使用它的 runtime 关闭且没有可承载数据的流时（立即），或 120 秒无流且无 warm 持有者时结束。warm 保留持有隧道（计数，因此重新装入同一隧道不丢失钉住），最后一次释放会撤销持有但不切断流。所有隧道的栈共享一份进程预算，约束的是栈承诺的内存，不是 RSS。各注册表另行限制活动隧道数（见规模）。
- **DNS fork 共享（偏离）。** DNS fork runtime 通常拥有全新的协议状态；WireGuard 则与业务 runtime 共用隧道（该 plane 的注册表），因为第二个会话会把它顶掉。runtime 关闭只终止它自己打开的流（`RuntimeClosed`）。
- **Reserved 字节。** WARP 风格的 reserved 字节在加密之后写入每个出站数据报的第 1–3 字节，并在解密之前对每个入站数据报清零；Noise MAC 从不覆盖它们。
- **Allowed IPs（单 peer）。** 拨号或 UDP 关联的目标若在 `wg_allowed_ips` 之外（或所在地址族没有隧道地址），会在发出任何包之前被拒绝；之后对其他不被允许目的地的 UDP 发送是 `Policy` 拒绝；源地址在其之外的入站 inner 包在进入栈之前被丢弃。列表被聚合为有序、不相交的网络并用二分查找。目标始终是数字地址，目标域名不会在远端解析。Allowed IPs 不用于在多个 peer 之间选择，因为 peer 只有一个。
- **Endpoint。** 所有解析出的地址都是候选（地址族交替；双栈 IPv6 socket 以映射地址承载 IPv4 peer）。会话建立之前 initiation 在 1 秒与再过 2 秒后重发（刻意偏离 boringtun 首次重试在 5 秒，使一个丢失的数据报不会让 3 秒拨号失败），每次发往下一个候选，之后沿用 boringtun 的 5 秒节奏。握手尝试超时会让下一次获取重新解析域名。来自新源地址并通过认证的数据报会移动 outer endpoint（roaming）；cookie reply 不算认证。
- **UDP。** 每个已准备的 source 一个栈 socket，服务所有目的地（`MultiTargetTransport`）；收到的数据报复制进容量 256 的有界队列，溢出按 socket 缓冲区语义丢弃。confirmed 发送只有在 owner 把数据报交给 socket 之后才完成。
- **错误归因。** 对 SYN 的 inner RST 或 ICMP unreachable，以及 allowed IPs 之外或所属 IP 族没有隧道地址的目标（TCP 拨号或打开 UDP 关联，在任何握手之前拒绝），是目标失败。SYN 超时仅当对端在拨号期间送达过其他 inner 包时才是目标失败，否则保持为无类型超时，Score 按节点保守处理。握手预算耗尽的等待者得到节点失败，同一次尝试上的等待者共享它，但隧道本身不失败；存在流时 boringtun 会话过期以及 隧道驱动意外结束，会让隧道对所有等待者失败一次（同一个共享节点失败事件）。认证失败的数据报被静默丢弃（没有失败阈值：源地址可伪造）。本地耗尽（`FlowLimit`、`Memory`、`AddrInUse`）是 `Capacity` 拒绝。所有者关闭隧道（runtime 关闭、设置替换、进程关闭）时，流以 `RuntimeClosed` 失败，它不是节点失败。handler 自身不报告 Score 或健康。

## 验证

- 单元测试位于 `honk-netstack/src/` 各模块旁。`tests/protocol/tcp_receive.rs`、`protocol/tcp_send.rs`、`protocol/tcp_recovery.rs` 是确定性报文脚本：只通过公开 API 驱动脚本化对端，并精确比对输出段。
- `tests/sim/` 是确定性链路模拟器（种子化的延迟、iid 与 Gilbert-Elliott 丢包、乱序、重复、限速和 drop-tail 队列），连接 honk↔honk 或 honk↔固定版本 smoltcp 0.14.0。`simulation/sim_honk.rs` 检查 1% 丢包、IPv6 与多流下字节恰好一次按序交付并完成，每次只拉 1 个包与不限量拉取交付相同的流，撤销由链路乱序引起的伪恢复，以及修复既无 SACK 也无重组的对端；`simulation/sim_baseline.rs` 刻画 smoltcp，并测试模拟器本身（包括拉取预算恢复）。debug 构建下计分板在每次修改后重算（计数、描述符顺序、游标和被记住的 SACK 区间），且每次调用后 `Tcb::check` 会把它与 `snd_una`/`snd_nxt` 对账。两个 `#[ignore]` 网格会打印对比表（`cargo test -p honk-netstack --test simulation sim_honk:: -- --ignored --nocapture`）。
  Honk 适配器按 Stack 合并后的逐流就绪事件分派应用工作，并继续处理新入队的事件，包括共享内存释放后的写入唤醒。Smoltcp 与直接调用应用 driver 的检查保留全流轮询。
- 透明模式：`tests/protocol/transparent_tcp.rs` 是报文脚本套件（接纳、延迟接纳及其 25 秒过期、重传 SYN、拒绝及其 ICMP code、半开与容量丢弃、MSS 限制、keepalive、主动对被动关闭、墓碑处的迟到 FIN、RFC 6191 重开、范围与排除、UDP 与分片）。`tests/simulation/sim_transparent.rs` 在虚拟时间里让 honk 和 smoltcp 客户端对接 honk 终结器（`tests/sim/honk_server.rs`），覆盖丢包、IPv6、多流以及延迟接纳期间的 SYN 重传。`tests/simulation/sim_termination.rs` 增加 honk 对 honk 的端到端用例：关闭顺序矩阵、墓碑处的迟到 FIN，以及在较小共享预算下的多流与 soak；透明模拟器测试断言所有流、墓碑、半开计数与内存计费最终归零。`benches/stack.rs` 的透明用例在 endpoint 用例旁报告逐包开销。
- Offload：`tests/offload/offload_rx.rs` 覆盖校验和来源、Endpoint 隔离、TCP GRO ACK 节奏/OOO/SACK/PAWS 与 UDP 分割；`offload/offload_tx.rs` 对照独立内核模型检查 TSO/USO 分段与部分校验和、窗口/pacing/描述符边界、重传及普通输出等价性；`offload/offload_memory.rs` 覆盖按模式的 chunk、保底、承诺、空闲释放，以及可选上限、包长突变、单段输入、普通包读取与连接重置下的 [GRO 接收额度](#接收侧)；`offload/offload_e2e.rs` 在有无丢包下连接 TX 与 RX 卸载路径。`benches/stack.rs` 有用于透明 TCP GRO/TSO 的 `OFFLOAD` 开关（默认 false）；吞吐单位仍统计被代表的线上段，而不是 super-packet。这些是进程内测试与微基准，不是设备或实验室证据。
- `honk-outbound/src/proxy/wireguard/tests/` 对独立的进程内 peer 运行 driver（回环 UDP 上的 boringtun `Tunn`，后面是 smoltcp 接口）。
- `fuzz/` 有三个 libFuzzer 目标：`netstack_packet`（任意字节，可选修复长度和校验和，送入有七种状态流的栈的 `receive`）、`netstack_schedule`（按字节解码的操作序列：构造的对端段、应用调用、时间推进、拉取预算 0/1/N 和 ICMP）和 `netstack_transparent`（透明栈上的 SYN 与重传 SYN、立即与延迟接纳、拒绝、握手 ACK、数据、FIN/RST、keepalive、时间推进以及原始/UDP 包）。三者都来自 `honk-netstack` 的 `fuzz-checks` feature，也作为 `tests/fuzz_replay.rs` 在 stable 上回放已提交的种子和已保存的崩溃产物。断言：不 panic、输出有界且格式正确、每次操作后整栈重算（`Stack::check`）、定时器不会遗留已过期 deadline、全部关闭后归还所有池占用且所有流结束。`cargo bench -p honk-netstack --bench stack` 报告接收+ACK、批量发送、SACK 处理和透明用例的每包纳秒数。
- 真实网络的实验室工具和结果只放在 `bench` 分支。截至目前 `main` 上没有 honk 臂的结果记录，所以本页没有任何吞吐、丢包恢复或 CPU 结论属于实测。

## 已知限制与缺口

| 范围 | 限制 |
| --- | --- |
| IP | Endpoint 模式：无分片与重组（分片被丢弃，超长 UDP 为 `TooLarge`），不生成 ICMP。透明模式在 `FragmentLimits` 内重组并保留 IP ECN，对 UDP 回复分片，至多 64 KiB。发送不带 IPv4 选项。 |
| TCP | listen/accept 仅在透明模式，供配置 XDP/TUN 使用；accepted-flow keepalive 可选。默认 BBRv3（`draft-ietf-ccwg-bbr-07`，不含 ECN），可选启用 CUBIC；无 urgent-data API、TCP Fast Open、ECN 协商或 PLPMTUD；忽略未知 option，畸形长度终止解析。 |
| 接收 | 每流最多 32 个乱序区间；WireGuard 的 owner 每轮最多接收 4 批 `recvmmsg`，多次持锁期间产生的 ACK 可以合并。 |
| 规模 | 空闲的已建立流约占 1.4 KiB 堆（无 chunk）。每条隧道允许 4096 个流，每条被接纳的 TCP 流从进程预算预留约 33 KiB 的 floor。预算份额默认 256 MiB；在 honk 中取内存的八分之一，并限制在 64 MiB..4 GiB。所有隧道的栈共同使用这份预算。64 MiB / 256 MiB / 1 GiB 下仅 floor 约可容纳 2,000 / 8,000 / 32,000 条流。活动隧道数受固定开销限制，为 `share / 4 MiB`，夹在 1..128。`max_flows` 统计 UDP 关联。每条隧道一把锁、一个 隧道驱动，因此单条隧道受限于一个核。 |
| WireGuard | 每条隧道恰好一个 peer；无入站连接；IPv4 与 IPv6 各自需要配置隧道地址。endpoint 域名只在握手尝试超时后的下一次获取时重新解析，已有会话时端点集合不变。每个 control plane 每个（密钥对，端点）只有一条隧道；不带 runtime 的拨号共用一个单独的进程级 registry。每个 registry 的活动隧道最多 `share / 4 MiB` 条（1..128，见规模）。共享密钥对与端点的节点必须所有隧道设置一致，否则互相替换。主机名与 IP 字面量写法的同一端点是不同的隧道。内层 MTU 至多 65472，使外层数据报能装进一个 UDP 载荷。 |
| 透明 | core packet 嵌入与 Linux XDP/TUN Endpoint 后端。暂不支持 netmap、Windows 或 Android/VpnService。TUN 支持 1–8 个队列及 checksum/TCP offload，socket HostFacts 只支持单队列。仅使用守护进程自建的非持久化 FD。Direct 新建出站 socket，使用新的操作与路由语义。第二阶段需要一次性 VM 验证 Linux 设备行为及 1/2/4/8 队列扩展性。 |
| 验证 | 没有针对非 Linux TCP 实现的互通测试，没有 ARM 实测，也没有运行 `test-routing`/`test-netns` 虚拟机门槛。设计阈值在一台 x86-64 4-vCPU 虚拟机上以内核 WireGuard + 内核 TCP 为对照实测（不是设计里的同一外层引擎 + TUN 对照臂，且 honk 一侧多一跳本地中继）：G1–G4 通过，G5 下行公平性按中位数通过，G5 空闲内存（含驱动与中继状态约每流 4 KiB）未达到 1 KiB 目标；证据在 `bench` 分支的 `bench/netstack/results/` 下。 |

## 设计验证（P1）

`tests/simulation/sim_termination.rs` 有九个顶层用例：honk 对 honk 的关闭顺序矩阵（客户端先、服务端先、同时关闭，各含 IPv4/IPv6，共六种组合），smoltcp 客户端的同样六种组合，三条流各方向发送 2 MiB 并经过 1% 丢包 / 3% 乱序 / 0.5% 重复，两个半关闭方向，最终 ACK 丢失后经审计确认迟到 FIN 到达紧凑 TIME_WAIT 墓碑，400 条延迟接纳 1500 ms 的流，以及下列三个接纳/soak 用例。driver 逐字节比对，检查恰好一次按序交付，并核对回复是否来自已接受流的原始目的地址。

下表是**当前透明默认 4 KiB** 在这些确定性模拟器配置中的已报告观察值（耗时是虚拟时间，不是真实网络性能或接纳保证）：

| 接纳/soak 场景 | 共享预算 | 已报告观察值 |
| --- | --- | --- |
| 320 条流，40 个 source 各 8 条，source 间隔 60 ms 到达 | 1.5 MiB | 峰值计费 1,572,864 B；338 个 SYN 因容量被丢弃；全部在 8.465667209 s 完成；单 source 最长耗时 7.145667209 s。 |
| 120 条流同时到达，15 个 source 各 8 条 | 3 MiB | 峰值计费 3,145,728 B；105 个 SYN 因容量被丢弃；全部在 3.224096304 s 完成。 |
| 一个贪婪 source 开 120 条流，二十个温和 source 各开 4 条，全部同时到达 | 3 MiB | 350 个 SYN 因容量被丢弃；全部在 15.489163696 s 完成；每个温和 source 均在到达后 2.406434511 s 内完成。 |

丢弃数统计的是 SYN 包（含重试），不是丢失的应用字节或永久拒绝的流数。间隔到达用例断言每个 source 在 10 s 内完成；贪婪 source 用例断言每个温和 source 在 10 s 内且先于贪婪 source 完成。这些特定负载下的检查不是 Jain 指数、性能公平性或通用接纳门槛。微基准测量另行报告；此处不声称任何实验室性能门槛或数字。

**历史 16 KiB 观察值，发生于导入 4 KiB 之前：** 另一组同时到达的 320 条流在 3 MiB 共享预算下，仅通过初始 SYN 和六轮重试接纳了 266 条流（每轮 38 条）；剩余 54 个客户端约在 127 s 超时，尽管轮次之间预算处于空闲状态。这不是当前默认 4 KiB 的结果。它揭示的是接纳问题，而不是已接纳流进展保底的失败：仅静默丢弃 SYN 不能保证有界接纳。后端/driver 的接纳、背压与按 source 策略必须考虑突发；更小的保底不是通用接纳保证（[内存与 chunk 大小](#内存与-chunk-大小)）。

句柄关闭且 TIME_WAIT 排空后，测试断言流、TIME_WAIT 条目、半开流和已承诺 TCP 内存均归零；soak 还断言 `MemoryBudget::used() == 0`。栈仍可能缓存一个**未承诺**的备用载荷 chunk（默认透明 4 KiB / Endpoint 16 KiB），直到 `Stack` 被丢弃；零承诺不等于零驻留缓存。重组另按保留的数据/头部/区间容量和每条目固定簿记开销计费（[重组](#重组)）。

## 相关文档

- [出站设计：WireGuard 隧道](./outbound.md#wireguard-隧道)
- [节点参考：WireGuard 字段与分享链接](../reference/nodes.md)
- [架构总览](./overview.md)
