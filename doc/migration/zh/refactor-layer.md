# 升级到 Datapath v2、DNS v2 与 Score v2

> 需要涵盖上游 `dae` 与各旧版 `honk` 的一页速查表？请先看[快速迁移指南](./quick-migration.md)。

**State DB 保持 schema v4，已有 v4 数据库无需迁移。** 升级前备份配置和状态。若从 v3 升级，honk 首次以可写方式打开数据库时会自动升级到 v4，无需手动执行 SQL。已保存的配置仍可能含有已移除的字段。使用 `--store db` 时，请[导出并修改配置版本](./datapath-v2.md#恢复---store-db-中的版本)，不要删除 `honk.db`。

## 选择一个数据路径后端

省略 `datapath` 时仍使用 TC。显式配置时，从 `datapath { tc {} }`、`datapath { xdp { ... } }` 和 `datapath { tun { ... } }` 中选一个。`backend` 等旧的平铺字段会被拒绝。请[把字段迁入相应的后端子块](./datapath-v2.md)，更换后端或接口后重启。

- 使用 [Gateway Host](./gateway-host.md) 时，把出口接口名移到 `datapath.xdp.host`，删除 `host.xsk_mode`。
- 以前用过 `direct: core`、防火墙或 NAT 时，请[先替换路由器策略](./xdp-core.md)。Endpoint 只中继连接，不承担过境路由。

## 分阶段迁移 DNS

DNS v2 支持三种配置，可以停在任一层。

| 层级 | 配置改动 |
| --- | --- |
| 0 | 保留 `dns.routing.request` 和 `dns.routing.response` 两张表。 |
| 1 | 在 `dns.resolver` 中定义命名解析器，从 `dns.routing.request` 或其他解析器引用（旧版 `dns.routing.response` 仅接受叶子上游）。 |
| 2 | 用 `dns.routing` 下的扁平客户端规则替换两张表。把节点域名规则单独写入 `dns.node_host`。 |

迁往 Tier 2 前请确认以下规则（含 `include` 引入的文件）：

- **不要混用层级**：不要混写平铺路由与旧 `request`/`response`、`node_host` 与旧请求规则中的 `subtag()`，或 `cache {}` 与旧缓存标量（`optimistic_cache*`、`max_cache_size`）。
- **`ip(...)` → `resp_ip(...)`**：Tier 2 的 `response {}` 表和 `accept:` 条件拒绝旧谓词 `ip(...)`，须改用 `resp_ip(...)`。
- **`cache {}` 默认 TTL 由 `600` 改为 `0`**：新增 `cache {}` 会把正应答默认 TTL 从旧版固定 600 秒改为 `0`（沿用上游报文 TTL），并拒绝 `size: 0`。需要固定 TTL 时须在 `cache {}` 内显式写 `ttl: 600`。
- **`default:` → `fallback:`**：Tier 2 平铺 `routing`、`node_host` 和解析器 `response` 须写 `fallback:`；`node_host` 可达的每个上游都须显式声明 `-> direct`。

迁移前（Tier 0 `request` / `response`）：

```dae
dns {
    use_host: true
    ipversion_prefer: 4
    optimistic_cache_ttl: 600
    max_cache_size: 10000

    upstream {
        alidns: 'udp://223.5.5.5:53' -> direct
        googledns: 'https://dns.google/dns-query' -> proxy
    }

    routing {
        request {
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

迁移后（Tier 2 管线）：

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

    routing {
        qname(geosite: cn) -> alidns
        qname(geosite: geolocation-!cn) -> googledns
        fallback: smart_cn
    }
}
```

参见[解析器示例](../../zh/reference/dns.md#解析器管线)和 [DNS 灰度与回滚步骤](../../zh/operations/dns-rollout.md)。

独立的 `honk-dns` crate 执行策略并缓存应答。`honk-core` 中每个 `UpstreamPool` 另有独立的 bootstrap 地址缓存，只缓存成功结果，不持久化。每个池最多缓存 128 个主机名，每个主机名最多 8 个 IP，TTL 限制在 5–300 秒。上游交换和 bootstrap 发包在**一次执行中合计最多尝试 12 次**，并非每个上游各有 12 次。缓存命中和等待同一次查询的调用方不额外消耗次数。设计[解析链](../../zh/design/dns.md)时要为重试留出余量。

## 检查代理组选择

把旧的 `policy: honk` 改为 `policy: score`。[Score v2](../../zh/reference/groups.md#score-策略) 根据探测结果和实际流量在可用成员中选择，无需开启额外特性。省略策略时仍使用 `selector`。

`group.<name>.tcp_udp_affinity` 默认为 `true`。URLTest、Fallback 和 Score 为新 UDP 流选择成员时，优先沿用符合条件的 TCP 成员。这不会迁移已有连接，也不保证出口公网 IP 相同。要恢复原来的选择行为，在相应组内设置 [`tcp_udp_affinity: false`](../../zh/reference/groups.md#tcp_udp_affinity)。

[快速迁移](./quick-migration.md) · [English](../en/refactor-layer.md)
