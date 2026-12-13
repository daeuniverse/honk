# Upgrade to the V2.3 configuration (PR #483)

**State DB stays at schema v4. Existing v4 databases need no migration.** Back up the configuration and state before upgrading. If you start from v3, honk upgrades the database automatically on the first writable open. No manual SQL is needed. A stored revision can still contain removed settings. For `--store db`, [export and edit the revision](./datapath-v2.md#recover-a---store-db-revision) rather than deleting `honk.db`.

## Select one datapath backend

Omitting `datapath` keeps TC. Otherwise use one block: `datapath { tc {} }`, `datapath { xdp { ... } }` or `datapath { tun { ... } }`. Flat fields such as `backend` are rejected. [Move the fields into the backend block](./datapath-v2.md) and restart when changing backends or interfaces.

- For [Gateway Host](./gateway-host.md), move egress names to `datapath.xdp.host` and remove `host.xsk_mode`.
- If you used `direct: core`, firewall or NAT, [replace the router policies first](./xdp-core.md). Endpoint relays connections; it does not provide transit routing.

## Migrate DNS in stages

DNS v2 (D14) supports three configurations. You can stop at any tier.

| Tier | What to change |
| --- | --- |
| 0 | Keep `dns.routing.request` and `dns.routing.response` as they are. |
| 1 | Add named pipelines in `dns.resolver` and use them from the existing tables. |
| 2 | Replace both tables with flat client rules in `dns.routing`. Put node hostname rules in `dns.node_host`, separate from client traffic. |

Check included files too. Do not mix flat and legacy routing, `node_host` and legacy request `subtag()`, or `cache {}` and legacy cache scalars. Adding `cache {}` changes the default TTL from 600 seconds to the wire TTL. See the [resolver example](../../en/reference/dns.md#resolver-pipelines) and [DNS rollout and rollback steps](../../en/operations/dns-rollout.md).

The separate `honk-dns` crate runs policy and caches answers. In `honk-core`, each `UpstreamPool` separately caches positive bootstrap addresses (up to 128 hosts, eight IPs each, TTL 5–300 seconds). The cache is not persisted. Upstream exchanges and bootstrap sends share **12 wire attempts per execution**, not 12 per upstream. Cache hits and callers waiting on the same lookup spend no extra attempts. Account for retries when sizing [resolver chains](../../en/design/dns.md).

## Check group selection

Replace `policy: honk` with `policy: score`. [Score v2](../../en/reference/groups.md#score-policy) uses probe and live traffic results to choose among eligible members. No feature flag is required. Omitting the policy still selects `selector`.

`group.<name>.tcp_udp_affinity` defaults to `true`. URLTest, Fallback and Score prefer the eligible TCP choice for new UDP flows. This does not move existing flows or guarantee the same public IP. Set [`tcp_udp_affinity: false`](../../en/reference/groups.md#tcp_udp_affinity) in a group to restore its previous selection behavior.

## Android embedding

PR #483 does not include `feat/embed-v2`. Android `embedded` changes for `0711` and Standby are deferred to the `native_api`/`embed` extraction RFC after PR #483 merges.

[简体中文](../zh/refactor-layer.md)
