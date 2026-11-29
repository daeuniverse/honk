# 迁移 XDP 路由器配置

代理分支拒绝 `datapath.direct: core` 以及任何 `datapath.firewall` 或 `datapath.nat` 键，包括空块、`{}` 和 JSON `null`。不会静默忽略策略；被拒绝的热更新保留现有配置。

使用用户态三层路由器的部署应先保留 `feat/xdp-core` 分支的 `5127e1a0b62e186f9bc0dece502d6f577a3cbf3a`，直到转发与安全策略已有替代方案。`direct: endpoint` 终止连接后重新中继，并不等效于原包转发、防火墙或 NAT。

重新导入旧版结构化序列化器生成的 Endpoint 或默认 TC 配置前，删除中性的 `firewall: null` 和空 `nat`。不含这些字段的 dae Endpoint 配置不需迁移。
