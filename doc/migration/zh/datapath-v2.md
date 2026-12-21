# 迁移到 datapath 后端子块

> **使用默认 TC 且未写 `datapath {}`？** 无需任何改动——省略 `datapath` 仍使用 TC。全模块迁移速查见[快速迁移指南](./quick-migration.md)。

在 `datapath` 下只选一个后端。省略整段时守护进程仍使用 TC；`datapath {}` 和 `datapath { tc {} }` 显式选择 TC。XDP 和 TUN 的中继流使用 Endpoint。旧的平铺字段会报 `removed-datapath-setting`，加载时不会自动改写。

| `datapath` 下的旧字段 | 新写法 |
| --- | --- |
| `backend: tc`、`xdp` 或 `tun` | 改用对应的 `tc {}`、`xdp { ... }` 或 `tun { ... }` 子块。原 TUN 参数仍放在 `tun` 内。 |
| `direct: endpoint` | 删除。使用 `direct: core`、`firewall` 或 `nat` 的配置见 [XDP 路由器迁移](./xdp-core.md)；Endpoint 不能代替路由器或原安全策略。 |
| `interface` / 结构化格式的 `interfaces` | 按角色将物理接口名移至 `xdp.lan` 或 `xdp.wan`。原 `l3_lan` 接口名也移至 `xdp.lan`。 |
| `host.interface` | 将接口名移至 `xdp.host`。删除 `host.xsk_mode`（`removed-host-xsk-mode`）；Host 没有 AF_XDP 队列。见 [Host 迁移](./gateway-host.md)。 |
| `xsk_mode` | 物理捕获改用 `xdp.xsk`：`copy`、`zerocopy`（默认）或 `auto`。 |
| `workers`、`dns_projection`、`poll_mode`、`busy_poll` | 将字段或子块原名移至 `xdp` 内。 |

迁移前（会被拒绝）：

```dae
datapath {
    backend: xdp
    direct: endpoint
    interface {
        eth1: lan
        wg0: l3_lan
    }
}
```

迁移后，如需在启动时继续等待 `wg0`：

```dae
datapath {
    xdp { lan: eth1, wg0? }
}
```

只有裸 IP LAN 可以等待尚不存在的链路。若启动时必须存在，则写 `wg0`。以太网 LAN 带 `?` 会被拒绝；`wan` 和 `host` 均不接受 `?`。辅助 LAN 仍需要至少一个物理 XDP 根接口。就绪后，`wg0` 和 `wg0?` 都支持删除重建后热重绑，不会挂载不合规的替代设备。

在 TC 上，`global.nfqueue_enable` 仍默认开启。在 XDP/TUN 上，省略时自动关闭并产生一条 `datapath-nfqueue-auto-disabled` Info；显式 `false` 不产生这条提示。全局键或已弃用的实验键只要有一处显式为 `true`，即使另一处为 `false`，也会拒绝准入。

## 重载与轮询校准

`same_device_setup` 比较 LAN、WAN 和 Host 各自的有序列表（包括 LAN 的 `?`），以及 `xsk`、`workers`、`dns_projection` 的生效值。这些值、后端或 TUN 配置变更均需重启。`poll_mode` 和 `busy_poll`（含校准）可热重载，不重新打开设备。现在先枚举物理 LAN，再枚举 WAN。若旧列表把某个 WAN 排在 LAN 前面，接口名相同也不能沿用原轮询上下文摘要：须按新顺序及可执行文件重新校准。没有匹配证据时，自适应轮询保持 Event。

## 恢复 `--store db` 中的版本

1. 使用带 `native-api` 的构建，对**现有**数据目录执行 `honk-core --data-dir /var/lib/honk config export --out recovered.dae`。目标文件不能已存在。导出会校验存储的摘要，将活动版本的源文件展开为一个文件，不要求它符合新配置语法。文件权限为 0600，默认恢复监听密钥；需要脱敏副本时用 `--without-secrets`。
2. 按上表手动修改导出文件。旧配置不符合新语法是 `InvalidConfig`，不是 `Corrupt`。完整性校验失败不属于迁移问题，不要丢弃数据库。
3. 可用迁移后的入口文件以文件模式启动，或导入空的配置库（保留旧库和备份）。若已有运行中且可写的数据库实例，通过[配置导入 API](../../zh/reference/api.md#配置数据库--store-db) 从同一个 `-c` 入口导入。仅修改 `-c` 不会覆盖库中已有的活动版本。

[后端配置参考](../../zh/reference/global.md#捕获后端选择) · [English](../en/datapath-v2.md)
