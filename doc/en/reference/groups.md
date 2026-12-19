# Group reference

`group { ... }` configures group members and selection policies. A configuration may define at most 250 top-level user groups; higher routing ordinals are reserved by the ABI.

## Quick start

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

Use `policy: score` ([Score v2](#score-policy)) for automatic groups — it needs no tuning knobs and adapts to live TCP/UDP flow health, stalls, and target faults — and `policy: selector` with `default:` for manual switching over subgroups. Migrating from `dae` or older `honk`: `policy: honk` is rejected (use `score`); `min` and `random` are unsupported and warn back to `selector`, while `min_moving_avg` aliases `urltest` (prefer `score`); `fixed(0)` maps to `selector` without using the index (use `selector` + `default:`).

## Full options example

The example below illustrates optional per-group keys alongside legacy `dae` policy aliases (`min_moving_avg`, `select`):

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

## Fields

| Key | Default | Meaning |
| --- | --- | --- |
| (section name) | required | Group tag used as an outbound in routing and APIs; the internal field is `name`. |
| `policy` | `selector` | Member-selection policy; accepted spellings are in [Policies](#policies). |
| `filter: name(...)` | `[]` | Select nodes by node name; stored in `filters` and `nodes`, with matches resolved to node UUIDs. |
| `filter: subtag(...)` | `[]` | Select nodes by the current tag of the subscription that produced them; stored in `filters` and `nodes`. The tag comes from the subscription entry; see [Internal model](./subscription.md#internal-model). |
| `filter: group(...)` | `[]` | Add nested group tags to `groups`; comma-separated arguments and pipe-separated tags are accepted. |
| `default` | `null` | Initial or fallback member tag for `selector`. |
| `final` | `null` | Target used when the policy has no eligible selection; see [`final`](#final). |
| `exit` | `null` | Experimental. Append one [supported proxy hop](./nodes.md#proxy-chains) to the selected path. VLESS TCP multiplexing and hostname-based ECH discovery are unavailable on that hop. See [UDP path requirements](#udp-through-an-exit). An explicit `block` remains terminal. |
| `check_url` | `null` | Per-group TCP health-check target for non-Selector policies; see [`check_url`](#check_url). |
| `tolerance` | `50` | URLTest switch threshold in milliseconds; see [`tolerance`](#tolerance). |
| `idle_timeout` | `null` | Seconds without a selection after which a group pauses member probes; see [`idle_timeout`](#idle_timeout). |
| `interrupt_connections` | `false` | Closes affected live transports when the selection changes; see [`interrupt_connections`](#interrupt_connections). |
| `tcp_udp_affinity` | `true` | When eligible, UDP prefers the group’s TCP choice. See [`tcp_udp_affinity`](#tcp_udp_affinity). |
| `icon` | `null` | Group icon served by native group reads; see [`icon`](#icon). |
| — (`check_interval`, not in dae) | `null` | Per-group interval field in seconds. The current runtime does not consult it and uses the global interval. |
| — (`id`, not in dae) | random UUID | Internal group identity generated when the field is absent. |

This page distinguishes three terms: a health check is the check a proxy group performs periodically; a delay test is triggered on demand through an API or the UI; a probe is a single measurement, and health checks and delay tests both consist of probes.

### final

Target used when the group's policy has no eligible selection, including when the group is nested.

The value is a node, a group, `direct`, or `block`. The default is `null`: no final target is configured. The internal field is `final_outbound`.

An unknown target rejects the configuration at startup or reload with `invalid-group-final-target`. Final nodes remain health-gated. A final path that loops back selects nothing and never falls back to `direct`.

```dae
group {
    hk {
        filter: name('HK')
        final: direct
    }
}
```

### check_url

Per-group TCP health-check target for non-Selector policies.

The value is an HTTP(S) URL; a target without a scheme uses HTTP. Comma-separated entries after the URL are literal IPv4 or IPv6 addresses on the URL's port, tried before the addresses DNS returns, and invalid entries are ignored.

The default is `null`.

Do not set it on a Selector: honk logs a warning and never probes the URL. The Selector still reads that URL's health for TCP, and an unprobed URL counts as healthy, so TCP health stops gating the group. The key does not affect UDP.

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

Milliseconds by which another URLTest member must be faster before the group switches to it.

The value is a plain integer: write `tolerance: 50`, not `50ms`. The effective minimum is 1 ms.

The default is `50`: without an explicit value, a dae URLTest group inherits `global.check_tolerance`.

A URLTest group keeps its current member until another member is faster by more than `max(tolerance, 1 ms)`. A current member without a fresh measurement or with recent failures gets no such hold.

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

Seconds without a selection after which a group pauses member probes. The behavior corresponds to Clash's `lazy`.

Write it as whole seconds: `idle_timeout: 1800`, not `30m`. `idle_timeout: 0` keeps the group idle between selections without triggering per-selection wake-up probes; it does not time out connections.

The default is `null`, and honk then uses 1800 seconds.

An automatic group is idle until its first selection and again after `idle_timeout` seconds without one. Periodic probes of its direct members pause while it is idle and resume on the next unpinned selection (traversed automatic subgroups wake on use).

An active `Selector` or a manually pinned automatic group (on its pinned network) never wakes unselected direct members or unselected subgroups. While groups are idle, a Selector's current TCP and UDP picks keep periodic probes. The only other nodes probed are a manually pinned automatic-group member (including its custom `check_url`) and a non-builtin `final` node. Changing a selection or pin onto a suspended node probes it immediately. A node pauses periodic probes whenever every automatic group owning it is idle and no group holds it fixed. Between full cycles, honk recovers suspended nodes only when an owning idle automatic group has no alive member left on TCP, data UDP, or its custom `check_url`.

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

Selection changes close affected live userspace transports, using captured group identities and network.

The value accepts `true`/`false`, `yes`/`no`, `on`/`off` or `1`/`0` in any ASCII case. A value outside this set rejects the configuration.

The default is `false`.

Interruption retires transports rather than removing tracking, and shared UDP carriers keep unaffected views. LoadBalance rotation never closes connections. Only networks whose selection actually changed are interrupted, matched by the group path captured from existing traffic rather than inferred from the current leaf list.

```dae
group {
    hk {
        filter: name('HK')
        interrupt_connections: true
    }
}
```

### tcp_udp_affinity

URLTest, Fallback and Score prefer the current TCP choice for **new UDP selections**, even if a different UDP member is faster. A TCP-only pin can supply the preference; a UDP pin always wins. Selector and LoadBalance ignore this setting. Nested groups apply their own settings. This does not guarantee the same public IP or migrate existing flows.

The member must support the complete UDP path and pass health checks. URLTest skips a failure-demoted choice and bypasses the cold race on a hit. Score respects open circuits, destination avoidance, retries and slow-flow cooldown. When the preference cannot be used, normal UDP selection continues. Eligible warm-up candidates follow the same preference.

Set `tcp_udp_affinity: false` inside a group for the previous behavior: separate Fallback and Score winners, and URLTest mirroring TCP only without UDP ranking evidence. The default is `true`. Use the same strict boolean spellings as `interrupt_connections`.

### icon

Group icon served by native group reads.

The value is an absolute HTTP(S) URL with a host and no credentials, or a data URI. It is at most 2048 characters and contains no whitespace.

The default is `null`.

A value outside this form rejects the configuration. Native group reads mask listener-secret values of at least 8 bytes and never guess an icon.

```dae
group {
    hk {
        filter: name('HK')
        icon: 'https://example.com/icon.svg'
    }
}
```

## Policies

| Canonical name | Accepted dae spellings | Behavior |
| -------------- | ---------------------- | -------- |
| `selector` | `selector`, `select`, `fixed`, `fixed(0)` | For TCP and UDP independently, the group uses that network's runtime choice, then `default`, then the first existing member before health filtering. Health never replaces a valid choice with a sibling. The choice may be a direct node or nested group. |
| `urltest` | `urltest`, `min_moving_avg`, `min_avg10`, `min_last_delay` | Selects the alive member with the lowest halving moving average `(prev + sample) / 2`; members with recent unrecovered failures rank after all others. `tolerance` limits switching. When eligible, UDP prefers the group’s TCP choice. |
| `loadbalance` | `loadbalance`, `roundrobin`, `round_robin`, `balance` | Round-robins over alive members, with independent counters per group and TCP/UDP network. Consecutive connections to one destination leave through different nodes, and TCP and UDP rotate separately. A service that ties a session to the client address loses the session: sign-ins end, and Cloudflare clearances are challenged again. Use `urltest` or `score` when sessions must persist. |
| `fallback` | `fallback` | Keeps the first alive member until it fails or UDP follows a different eligible TCP choice. |
| `score` | `score` | Selects one eligible hot-pool leaf per network; repeated target failures can steer a request away from the incumbent. |

Policy matching is ASCII case-insensitive. Before matching, the parser removes any parenthesized suffix, so it accepts `fixed(0)`. honk maps an unrecognized policy to `selector` and emits a diagnostic naming the group. Legacy `honk` is invalid; use `score`.

Direct members keep the order of the node list, not the order of filter lines or arguments: `filter: name(backup, primary)` does not put `backup` first. Nested groups follow all direct members, in the order their tags were written. This order decides the Selector's first member, Fallback preference and LoadBalance rotation.

To set a Fallback preference explicitly, put each node in its own subgroup and list the subgroups in order:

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

TCP ranks by TCP probe latency, or by the group's `check_url` probes when set. Without an affinity hit, UDP ranks by data UDP probe latency, then DNS UDP; a member without UDP measurements ranks last instead of borrowing its TCP latency. `check_url` does not supply UDP measurements.

Only missing or no-longer-member choices fall through to `default` or the first declared member. An existing chosen member without an eligible leaf does not fall back to a sibling, on either TCP or UDP: the only continuations are an explicit `final` or the same-leaf TCP last-resort rule below. A chosen nested group still applies its own policy, so URLTest may select another leaf inside that group.

Each selected subgroup resolves its own explicit `final` before returning an empty result to its parent. This does not allow the parent to choose a different Selector sibling or to retry a terminal protocol refusal. For IPv6 targets, an ordinary selected leaf reachable through IPv4 proxy health is tried before a final route.

UDP selection and Score comparison require an eligible path and matching health. A TCP-only node, including VMess with UoT v2 off, can be part of a [multi-hop UDP path](#udp-through-an-exit) if it meets the path's TCP-hop requirements and the exit frames UDP. VMess can itself be that exit when UoT v2 is enabled and its network permits UDP. A Selector can proceed from an unavailable choice only through its configured `final`. Built-in `block` and target-specific UDP policy refusals remain terminal.

When distinct nodes share a display tag, name-based defaults and Clash writes bind the first matching member's `NodeId` in declaration order before health filtering. Native member IDs can select a particular direct member. Health cannot retarget either choice to a healthy same-name sibling.
Named `final` nodes likewise resolve the first matching configuration declaration; a healthy duplicate cannot replace it. Selection and final-node health registration use that same identity.

If a group has exactly one unique leaf, no `final`, and that leaf is excluded by TCP health, honk can still dial the same leaf as a last resort. It does so only when the current Selector choices lead to that leaf. This cannot bypass a chosen empty sub-group or imply a `direct` fallback. The node remains marked dead until real traffic or probes recover it; UDP keeps normal dead-member exclusion. honk logs a rate-limited warning when it serves a last resort (60s per group).

Every configured Selector TCP proxy leaf stays warm. After resolving its TCP choice, honk retains a reusable multiplexed session, a QUIC client, or one bare server TCP connection according to the leaf protocol. `direct` and `block` need no warm resource. The separate UDP warm set follows UDP selection.

Native `PUT /api/v1/groups/{groupId}/selection` accepts a direct `member_id` and a required `network: "tcp"|"udp"|"both"`. A both-network change validates and publishes in one step, and a TCP write leaves UDP pins intact but may steer automatic UDP selection. A Clash selection writes both networks and displays TCP. Both writers share the `control/reload` owner, per-network persistence and warm-up callbacks. Per-network choices survive reload and persistence, and interruption is acknowledged only after the actual closes. On an automatic group, the same write pins the member until DELETE selection or the next configuration activation clears it.

Restricted native Group PATCH edits parser-owned source spans, but only when the group's accepted source is writable. It supports policy, name (cross-source rename), static direct membership (`member_ids`), default member, final, exit, tolerance, idle timeout, interruption, `tcp_udp_affinity` and check URL. It does not support icon or dynamic filters. Other source bytes stay unchanged.

It uses the quoted accepted group/config revision, which honk checks independently of source disk hashes; a request must carry a strong `If-Match` for the group ETag. Full validation, durable write and reload still apply, and a write is not activation success. If honk rejects activation after the write, it does not roll back the disk contents. See the [group API contract](./api.md#nodes-and-groups).

### URLTest cold start

If URLTest has neither an affinity hit nor a measured latency, a connection races members and keeps the first that connects. TCP starts at most three members, 200 ms apart. UDP starts members at 0, 30, 80 and 160 ms, then every further 80 ms, with at most three attempts at once, and sends no application data until one wins. A cold URLTest group nested in another group contributes one member and does not race.

### Score policy

Set `policy: score` to use Score v2. It needs no feature flag or tuning fields; omitting the policy still selects `selector`. TCP and UDP keep separate state. Live traffic can move the winner before a circuit opens. A repeated failure for one destination can steer that destination elsewhere without declaring the leaf dead.

A small share of new TCP relay connections may use a different direct member for comparison. UDP never runs these comparisons. Even with `tcp_udp_affinity: true`, TCP and UDP may temporarily use different exit addresses. This is not a fixed percentage or a guarantee of session affinity.

Regular waves compare probe RTTs. With `idle_timeout: 0`, TCP compares fresh dial RTTs instead. Promotions have a short canary period; a hard failure can restore the previous eligible winner. A pin overrides automatic choice without manufacturing switch evidence. See the [lifecycle](../design/groups.md#score-scoring-and-lifecycle) for thresholds, recovery and pool limits.

[Native group detail](./api.md#nodes-and-groups) reports the actual switch and rollback history, per-leaf probe RTT, failure streak, directional rates and the number of avoided targets. It never lists business destinations. Clash keeps its automatic `url_test` representation and read-only `scoreVerification` projection.

## Declarations

Each group is a named subsection of `group { ... }`. Declarations with the same name do not merge: the last one wins. Do not repeat a group name to extend a definition from an included file.

`filter:` entries accumulate. Every other key keeps its last occurrence, and honk does not validate earlier occurrences.

## Filter resolution

1. A standalone `group('tag')` line adds nested tags to `groups`. It is not evaluated as a node predicate. A nested tag may contribute the leaf selected by that group's current policy. A `group(...)` line containing another predicate or trailing text is reported as a diagnostic and ignored. A group whose only filter is such a line remains empty.
2. `name(...)` matches `Node.name`. `subtag(...)` maps `Node.subscription_id` to the current subscription tag and matches that tag. Plain arguments are exact matches, `keyword:` is a substring match, and `regex:` uses [Rust regex syntax](https://docs.rs/regex/latest/regex/#syntax). Matching is case-sensitive; multiple arguments in one predicate are alternatives. An invalid regex makes honk ignore that filter line; other filter lines still contribute members.
3. `&&` combines predicates on one line with AND. Prefixing a predicate with `!` negates it. Separate `name(...)` and `subtag(...)` `filter:` lines combine with OR; standalone `group(...)` lines add nested candidates.
4. Filter-derived membership is rebuilt after every subscription refresh. Stable node UUIDs therefore do not retain stale membership after their subscription provenance changes.
5. A group with neither node filters nor nested groups selects all current nodes. Explicit `group()`, an empty filter, an empty nested group, or a filter emptied by subscription refresh selects nothing. Empty contributions remain explicit through JSON/YAML/TOML round-trips and refresh; valid sibling filters still contribute by OR, and `final` remains independent.

A filter honk cannot parse is ignored. Its diagnostic reports the ordinal among the group's node filters, counting mixed lines but excluding nonempty standalone `group(...)` lines. `group()` emits `empty-subgroup`. To include all nodes, remove the filter, because an explicit `group()` now selects none. The injected `direct` and `block` are outbounds, not pool members. An unfiltered group, `keyword:`, `regex:` and `subtag(...)` never select them, and only a filter that spells the name exactly (`filter: name(direct)`) admits one.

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

Quote values that contain `&&` or `,`, as in `name('a&&b')`. `name(keyword: 'HK')` matches a substring, but `name('keyword: HK')` matches a node named exactly `keyword: HK`.

A node without a current subscription tag, such as an inline node, never matches `subtag(...)`, so it does match `!subtag(...)`. Add a positive `subtag(...)` when only subscription nodes should qualify.

For nested groups, prefer `group('hk', 'jp')`; `group(hk|jp)` also works. Quotes do not protect `|` or `,` here: `group('hk|jp')` still adds two groups and emits `legacy-quoted-list`. Repeated tags are dropped.

## Nested groups

Nested tags must name declared groups. An unknown tag rejects the configuration at startup or reload with `invalid-nested-group-reference`. When the group manager builds the graph, it removes each cycle-closing edge and logs a warning. Nested selection is capped at depth 8. Each nested group contributes the single leaf selected by its own policy, so every dial ends at one node.

Clash-facing group output preserves member tags: the `all` field lists direct node names and nested group tags rather than expanding nested groups. Leaf-facing health and connectivity traversal expands the real nodes below those tags.

## Exit

A group with `exit: E` dials its selected leaf as a route: the leaf, then the exit of each group it was selected through, from the innermost group out.

- A regular route needs an eligible leaf, reachable exits and a usable path between them. A parent checks the whole path, even when a child returns its `final`. Selector never switches to an unchosen sibling. If no regular path remains, the configured `final` applies; `block` is terminal and never dials an exit. A root with one TCP leaf and no `final` retains its existing last-resort attempt on that selected path.
- [Exit liveness](#exit-liveness) distinguishes a failed proxy from a failed path to it. Only the outermost exit receives a confirmed fresh TCP dial's setup latency, which covers all hops up to the application exchange.
- Shared downloads (subscriptions, geodata and the external UI) and DNS upstreams using TCP, DoT, DoH or proxied UDP use the route's TCP stream. DoQ and DoH3 require an eligible node target. See [DNS outbound selection](./dns.md#outbound-selection).
- Probes, delay tests and the latency shown for the group measure the leaf alone. Flows and DNS flows report the leaf captured when the route was selected; the Clash connection chain also lists the route's hops.
- When `final: direct` collapses to a single exit, the Native TCP and DNS attempt's `selection_path` ends at the built-in `direct` member, and `leaf_node_id` and `leaf_node_name` identify the exit dialed. Health and Score retry exclusion use the exit. The Clash connection chain lists the exit, then `direct`, then the groups.
- An appended exit equal to the preceding hop is not dialed twice. A later, nonadjacent occurrence is a separate hop; the leaf's own chain is unchanged.
- Validation rejects a route longer than four hops. It reuses selection's limits (at most eight nested groups, each group once on a path, only the first node a `final` names). Validation checks more strictly. It walks the groups before cycles are cut and starts from every declared group, shadowed namesakes included. It also counts a group's exit stack even when the group has no leaf. This can therefore reject a route selection never dials.

### UDP through an exit

- A multi-hop UDP route follows the [chain carrier and exit requirements](./nodes.md#proxy-chains). A one-node collapse keeps native UDP and source sharing. Explicit `block` remains terminal and opens no carrier.
- UDP selection checks the selected leaf, the framing exit, the TCP health of preceding physical hops, and matching UDP hop and prefix health. A proxy needs no independent direct probe to serve as an exit. Existing health and confirmed routed faults still gate its eligibility. Automatic policies can choose another eligible member. A Selector's unavailable choice can proceed only through a configured `final`.
- A synthesized multi-hop route opens one UDP transport per flow. Honk checks the selected path at bind. If the path changes before the transport accepts the first datagram, honk cancels that send, including on a one-node collapse. Once the writer has accepted bytes or taken ownership of the datagram, it can finish the same send within its original deadline. UDP warm-up targets reusable node transports.
- A typed hop failure counts against the operation that failed on the physical proxy, either carrying the stream or framing UDP. A refusal to reach the next hop counts against the ordered prefix through that hop. Fifty independent qualifying `DataUdp` failures in the same scope and health address family make it unavailable. A shared fault counts once per scope. An ambiguous disconnect ends the affected flow. Final-target refusals, local refusals and cancellation are neutral for routed UDP health.
- A delivered reply provides positive evidence for the path it traversed. Preparing or committing a carrier, sending a datagram and receiving a TCP response leave UDP recovery evidence unchanged. A failure scoped to `A → E` leaves `B → E` and bare `E` independent. Eligibility is evaluated for the proxy-health family in use, including the ordinary IPv4 health fallback for IPv6 targets.

### How many routes

A route is composed only when a candidate is selected, and each runtime generation caches at most 4096 of them; a dial past that limit builds its route without caching it. The number of routes a configuration can produce is not linear in its size: nested exit groups multiply. Three levels of n groups, each group connected to every group of the next level and the lowest level sharing one leaf, give n³ distinct routes.

The runtime cache is not a health-state limit. honk keeps response ordering by physical path prefix, health domain and address family so late failures cannot erase newer proof. Positive-only records expire when a new configuration or group manager is published. Confirmed failures on still-admitted paths are retained.

### Exit liveness

An exit does not need to accept a direct connection from honk. If front `A` repeatedly refuses to reach exit `E`, ten qualifying TCP failures on the same health address family close routes starting with `A → E`. This does not close `B → E` or a direct dial to `E`. A fault identified at a physical proxy counts against that proxy; inside a configured chain it counts against the logical chain. A final destination's refusal, an ambiguous downstream disconnect, local admission failure or cancellation does not mark a proxy down.

TCP recovery checks use an existing HTTP health target through the authorized route. A valid response on the same health address family can reopen a failed prefix if the route traversed that prefix in order. Writes, a stream without a response, a different front and checks from a retired configuration do not qualify. Without an authorized check, the prefix stays closed until eligible traffic supplies that evidence.

Active UDP recovery requires explicitly configured [`global.udp_check_dns`](./global.md#udp_check_dns). An omitted or empty list authorizes no routed recovery traffic. Recovery sends a UDP DNS query through the same admitted chain or route to a configured destination in the failed health address family.

A valid answer must come from the expected peer address and port and match the DNS transaction ID and question. The configuration and any Selector choice used to authorize the check must still be current. The answer can reopen only the witnessed fault scope. Ordinary node checks continue to use their effective defaults.

Removing the original chain or route ends its active UDP recovery. A reply through a different front provides no recovery evidence for that path.

### Exit validation

A configuration, reload, or subscription refresh that fails one of these checks is rejected and the running configuration stays:

| Check | Diagnostic code |
| --- | --- |
| `exit` names exactly one assembled node | `invalid-group-exit-target` when none matches, `ambiguous-group-exit-target` when several do |
| The exit is not a group, `direct`, `block` or a chain, and supports tunneled dial | `unsupported-group-exit-target` |
| No member's route is longer than four hops | `group-exit-route-too-long` |

## Related docs

- [Node reference](./nodes.md)
- [Routing reference](./routing.md)
- [Group design](../design/groups.md)
