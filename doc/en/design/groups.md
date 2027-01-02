# Group Selection, Health, and Warm-up Design

honk resolves groups to leaf outbounds, tracks their health, and retains bounded warm resources.

## Scope

The scope is `GroupManager`, `AliveDialerSet`, the always-compiled Score scorer, cold URLTest preparation, and the warm-resource coordinators. Group fields and policy syntax belong in the [group reference](../reference/groups.md); process-wide health, warm-up, and dial keys belong in the [global reference](../reference/global.md).

## Group manager and selection pipeline

`SharedGroupManager` is a stable, hot-swappable handle:

`SharedGroupManager = Arc<parking_lot::RwLock<Arc<GroupManager>>>`

A reload builds a complete replacement `GroupManager`, migrates surviving per-network Selector member identities via `migrate_selector_choices_from`, installs interrupt, warm-up and persistence callbacks before publication, and swaps the inner `Arc`. A removed node is not retargeted to a same-named replacement. Native/Clash selection writes serialize with this publication, so they cannot acknowledge a write to an already-replaced manager. Readers see either complete manager.

Shared reload normalization in `control/reload/fingerprint.rs` preserves each configured group's UUID and `created_at` when its name is unchanged. Insertion, deletion and reordering do not affect this identity. A rename creates a new group rather than transferring the old identity; a programmatic rename carrying the old UUID receives a fresh one. This applies to SIGHUP, explicit activation and provider/runtime reloads, including no-op comparison, with or without native observation.

The `src/group/` facade and its internals are split by responsibility:

| Module | Responsibility |
| --- | --- |
| `mod.rs` | `GroupManager` types, shared handle, and selection-plan entry points |
| `resolver.rs` | Nested-group expansion, member/leaf introspection, cycle cutting, and Selector-choice migration |
| `filter.rs` | Network- and family-specific liveness filtering |
| `policy.rs` | Selector, URLTest, LoadBalance, and Fallback picks and latency ranking |
| `score.rs`, `score/selection.rs` | Publish group ownership, select eligible leaves and read the current shards |
| `score/model.rs`, `score/flow.rs` | Hot pool, circuit breaker, winner changes and admitted flow outcomes |
| `score/wave.rs`, `score/pressure.rs` | Compare samples from the same probe wave; admit carrier pressure hints |
| `score/verification.rs` | Read-only report types for Native and Clash |
| `state.rs` | URLTest/Fallback caches, Selector choices, and callbacks |

Selection obeys one invariant, inherited from sing-box: after resolution and liveness filtering, the dial path uses exactly the policy pick. Selector returns its effective manual choice, URLTest its current winner, LoadBalance its next member, Fallback its pin, and Score its eligible hot-pool leaf. The only multi-candidate exception at selection time is an unmeasured top-level URLTest group; all warm URLTest and non-URLTest plans are authoritative single-leaf plans. Post-failure retry racing belongs to `connection/`, not here, and parallel racing is added nowhere else. If a group with no `final` has exactly one unique leaf and TCP liveness excludes it, that same leaf remains an authoritative last resort only when the current Selector choices reach it. Its health stays dead, but a real dial can prove recovery without leaking to another member or `direct`. UDP keeps normal liveness exclusion. Last-resort serving logs a rate-limited warning (60s per group); warm-up peeks stay silent.

UDP selection checks the composed path before ordinary policy ranking and Score comparison. An ordinary node or a one-hop collapse uses its own capability. A configured chain or multi-hop group route requires every physical prefix hop, including the entry, to qualify for tunneled TCP, and the exit to support tunneled UDP. `block` remains selectable as a terminal action. An unavailable Selector choice can proceed only through its configured `final`. Target-specific refusals such as VLESS UDP/443 rejection are terminal at admission. See [UDP through an exit](../reference/groups.md#udp-through-an-exit).

## Policy semantics

| Policy | Runtime behavior |
| --- | --- |
| Selector | TCP and UDP resolve their separate concrete runtime member choices, then `group.default`, then the first declared member independently of health. Only missing/non-member choices fall through. An ineligible chosen member invokes only explicit `final` or the same-leaf TCP last resort; otherwise the plan is empty. Native writes choose TCP, UDP or atomic both; Clash writes both and displays TCP. `PersistCallback` stores each changed network's identity in the cache. |
| URLTest | Chooses the lowest halving moving average, keeps separate TCP and UDP caches, applies tolerance hysteresis, and re-evaluates lazily on dial and selection queries. A real selection change may invoke `InterruptCallback`. |
| LoadBalance | Round-robins eligible members in declaration order. Every group owns independent `AtomicUsize` cursors for TCP and UDP. Rotation never invokes `InterruptCallback`. |
| Fallback | Pins the first eligible member in declaration order for TCP and UDP. When eligible, UDP prefers the group’s TCP choice. |
| Score | Selects one eligible hot-pool leaf per network; repeated target failures can steer a request away from the incumbent. |

Selector validation/publication is one shared transition; callbacks run after synchronous guards are released. `interrupt_connections` captures the pre-transition transport owners by their actual selected group path and network, then closes them outside manager/entry locks. The response reports interruption only after confirmed completion. TCP closes its exact UUID owner; UDP retires its token/generation-bound view and waits for backend/driver/reply fences. Shared XUDP siblings and the carrier remain alive. This path is independent of optional native flow recording, not a deletion of tracking metadata.

Concurrent closes of the same captured owner share its real completion and inherit a failed retirement; they do not report `Gone` merely because it is already Closing or Failed. A missing or replaced owner remains `Gone`. Automatic interrupt callbacks only start retirement; callers that require confirmation wait on that owner's completion.

Native group observations are read-only, and icons are configured validated values. Restricted configuration PATCH belongs to the accepted source owner: parser spans, full offline admission, disk/dependency fences and reload. It does not create a second in-memory Group configuration. Its accepted revision is distinct from disk SHA-256 and is checked again before activation. An automatic-policy pin lives only in the running GroupManager, so an activation drops it; endpoint details are in the [group API contract](../reference/api.md#nodes-and-groups).

With `tcp_udp_affinity` (default `true`), URLTest and Fallback look up the TCP pin or cached choice in the filtered UDP candidates before racing or ranking. Each group resolves its own preference. A UDP pin takes precedence. Warm-up moves an eligible preferred leaf ahead of truncation without committing a switch.

### Score scoring and lifecycle

Score reads the TCP pin or winner before locking UDP. A foreground selection can align the UDP winner without recording a promotion. Previews cannot install a projected pool. UDP waves keep sampling RTT and allow failover, but suppress promotions while the TCP choice is usable. Circuit, target, retry and slow-flow exclusions still apply.

Each Score group has separate TCP and UDP shards. After route and health filtering, a shard chooses one eligible leaf from its hot pool. For `n` registered leaves the capacity is `min(n, clamp(ceil(sqrt(n)) + 1, 4, 12))`. Nested groups contribute their selected representative, not every descendant. A target can change a request’s choice without replacing the shard winner: two faults for the same leaf, address family and destination within ten minutes deprioritize that path. Each shard retains at most 256 such keys.

Three distinct hard failures open a leaf’s circuit. Backoff starts at five minutes and doubles to six hours. A due TCP leaf admits one 60-second recovery lease; UDP recovery uses independent probe waves from the same source. Two successful recovery observations are required. A repeated shared-carrier episode is not another hard failure. A target refusal does not trip the whole leaf; client disconnects remain neutral. An admitted flow keeps its actual route and incarnation. A TCP setup retry may use one other eligible leaf under the original deadline, never an inferred `final` or replayed payload.

A regular wave compares RTTs from the same probe source, address, authority and method. A challenger must improve on the incumbent by at least 15 ms or 20% of its RTT, whichever is greater, in two consecutive waves. Fresh carrier pressure can reduce this to one wave, not lower the margin. The same margin applies for ordinary replacement of a measured leaf in a full pool and when comparing measured TCP dial RTTs with `idle_timeout: 0`. Cold rotation samples up to two distinct direct leaves per comparison on the first pass, then every five minutes. Filling a vacancy, aligning UDP, failing over and rolling back do not require a latency win.

Score groups proxies by the host of their first physical hop, ignoring ports. A chain belongs to its entry hop. Direct, Block and unknown hosts have no cluster. When escaping slow traffic, starting a timing trial, failing over or escaping loss, Score prefers another cluster if its fastest eligible alternative adds no more than 50% or 40 ms, whichever is greater, to the best same-cluster RTT. This preference does not affect dial promotions.

In a full pool, subgroup representatives and protected canary slots stay in place. Eligible tripped or UDP data-failed slots are replaced first, even if selected or preferred. Otherwise the winner and preferred leaf are protected. At equal or lower RTT, an undemoted cold leaf can replace a demoted leaf first. It can also introduce a missing cluster by replacing a leaf from a cluster with at least three slots. Both clusters must be known. Score recounts after each replacement and applies the ordinary speed margin to other cases.

A temporary child detour for a particular target leaves its parent slot in place. Admission checks the original slot and both circuits again, and feedback belongs to the leaf actually used.

Lease expiry allows another attempt. Only the current token may settle, even for a long connection. The first confirmed win releases it immediately. On an already open circuit, three inconclusive attempts (cancellation, rejection, target or route failure, unconfirmed completion or abandonment) or one post-setup I/O failure restart backoff. This limits recovery traffic without adding node failures or target strikes. Failed multi-group admission, discard and explicit shutdown are neutral.

When all hot leaves have tripped, TCP `TrippedFallback` rotates among them by `avoid`, pending recovery and the time of each leaf’s last attempt. Only `fresh` confirmed successes count toward recovery. Two on the same leaf close its circuit and promote it to winner. On failure, Score sets `recovered = 0` and rotates to the next leaf without advancing backoff.

When no hot leaf is active, each comparison can sample cold leaves immediately. One eligible direct success suffices to resume replacement. UDP can replace tripped direct slots, but TCP retains them for live recovery while any hot leaf still serves. The rotation limit is capacity plus two replacements between resets. TCP in dial-only mode can escape to an unmeasured alternative after two distinct slow flows; a dial promotion still requires a measurement.

Score prefers actual QUIC results to DNS, including explicit failures. Without a QUIC measurement, DNS may supply evidence. A working peer permits immediate failover; if all QUIC measurements fail, Score adds no relative penalty. This does not close generic UDP connectivity. The generic control dispatcher resets transient Score state on network changes, not on scheduled ECS retries. This reset does not cover the separate packet endpoint maintenance or embedded flush handlers.

Only an active, unpinned incumbent using probes can request a comparison. UDP does not duplicate a matching TCP preference or a TCP subgroup pin when affinity is on. Pressure predating a wake, winner change, pin change or reload does not count. The two address families share one request per network every 15 seconds.

The carrier sampler requires traffic and ACK progress. It combines outgoing payload samples for up to 30 seconds, excluding receive-only ACKs. A window needs at least 32 transmissions and either 4 KiB or 32 datagrams sent. Three consecutive windows with at least three losses, nonzero lost bytes and at least 5% loss signal pressure. Linux TCP also signals loss after three active samples with a positive send MSS below 536 bytes and at most half the advertised MSS (at least 1024 bytes). Gaps over 10 seconds break streaks. The RTT baseline survives up to 120 seconds without acknowledged activity; keepalives do not extend it.

Each direction needs at least 64 KiB over 1–8 seconds of sustained progress. Long pauses, isolated bursts and keepalives do not establish throughput. Each direction reports completed windows independently. Score confirms slow evidence when the flow closes or on a decision after two seconds. Shutdown and abandonment withdraw the vote. Empty datagrams and closure never create rate samples. Two distinct slow flows can trigger one escape with cooldown; the pair is consumed even without an alternative. A promoted candidate is watched for 30 seconds and up to five admissions; a qualifying hard failure rolls it back, but target trouble alone does not.

Score can switch before the circuit opens. It checks the last 32 settled business results after at least eight samples and looks for a failure share of at least one eighth. In 120 seconds, unanswered requests to three distinct IPv6 hosts can steer IPv6 away without moving the IPv4 winner. Four IPv4 hosts can trigger failover if there has been no recent good reply (10 seconds for TCP). Only DataUdp traffic restores data-path confidence. A clean upstream-first EOF counts only after accepted upload and with no download. Silent filtering at several sites can look like a broken exit.

The directional peak halves every 30 minutes. The slow threshold starts at 512 KiB/s. From a peak of 4 MiB/s it uses a quarter of the peak, capped at 4 MiB/s. A fast window clears slow votes in its direction up to its timestamp and cancels unconfirmed votes from the same flow in either direction. A late report cannot undo a switch already made after the two-second grace period or flow closure. Remote and Direct each retain the last eight completed windows per flow. Direct shares that history across directions. A slow replacement or an inconclusive timing comparison pauses further trials for 10, 20 or 40 minutes. A common RTT increase in a matching probe cohort suppresses live corrections for up to 120 seconds. Separately from latency promotion, fresh loss can justify a measured alternative up to the greater of 1.5 times the incumbent RTT and its RTT plus 40 ms.

Between 512 KiB/s and the raised threshold, a fast sample in the same direction suppresses slow counting for 30 seconds. Two slow flows to the same known host cannot by themselves trigger an escape in this band. A second host can. Below 512 KiB/s neither guard applies.

For comparable TCP relays, Score adds opening time to the delay from first accepted send to first accepted reply. It excludes idle time before that send, ready-pool hits and routed opens. Two deteriorating endpoints or a high lower quartile across at least four endpoints can start a timing trial. It compares up to five samples over 30 seconds. UDP affinity follows the eligible previous winner only during this trial. Returning to it counts as a rollback without penalizing a slow origin.

Only the first foreground TCP relay plan can calibrate a Score group without `exit`. A root Score group may use `check_url`. A nested Score group must omit it, and every ancestor on the selected path must be a Selector without `exit` or `check_url`. An unselected sibling with an exit does not interfere. Pinning an automatic group does not qualify it. Retries and fallback cannot reuse a calibration ticket. It samples at most two ordinary hot alternatives and one recovery candidate, all direct group members. A recent baseline for the same target family, host and port permits sampling from the 32nd selection; recent sustained throughput permits it from the 64th. One reservation lasts two seconds, with at least 15 seconds between commits. A change of winner invalidates pending comparisons. Three paired timings or a decisive directional throughput advantage can establish a better path. Recovery checks the original problem, including every slow direction.

Native and Clash report successful, failed and cancelled trials. Each calibration flow counts once at the first usable comparison. The first two valid timing pairs count as successes; the third reflects the decision. Without a verdict, a current failure or unanswered request counts as failure; an inconclusive close, abandonment or invalidated tenure counts as cancellation. A timing trial counts once on decision or qualifying fault, or as cancelled if discarded. Rollback does not count again. Calibration already counts as business, so `trial_starts` remains zero.

#### Conditional verification

Reads neither initialize the pool nor grant recovery leases. Coverage describes distinct eligible candidates and their hot-pool membership; it does not compare every pair. When all evaluated hot candidates are in circuit-breaker backoff, `score_verification` reports `selected: null`, `next_action: Backoff`, `question: Recovery` and `wait_reason: Backoff` while retaining the actual `candidate_count` and `evaluated_count` values. The most recent actual winner change and canary rollback count survive an empty ranking. A reload that retains the winner fences old waves without creating a switch event. See the [group API](../reference/api.md#nodes-and-groups) for per-leaf evidence and [Clash compatibility](../reference/api.md#score-verification).

### URLTest ranking and hysteresis

Latency uses a halving moving average:

`next = (previous + sample) / 2`

The first sample initializes the average. This is dae `min_moving_avg` behavior: recent changes matter quickly without making one jitter sample authoritative.

`SelectionNetwork::Tcp` and `SelectionNetwork::Udp` retain separate winners. TCP uses the TCP probe average, or the `(member tag, check_url)` average when the group has a custom target. Without an affinity hit, UDP first uses `DataUdp`, then `DnsUdp`; only with `tcp_udp_affinity: false`, if no eligible candidate has real UDP ranking evidence in either domain's retained moving average for the selected address family, it mirrors the TCP selection. Synthetic dial-failure samples alone do not disable this mirror; evicting real samples from the history ring does not erase retained ranking evidence. This gives the effective fallback order `DataUdp → DnsUdp → TCP`.

The effective tolerance is `max(configured tolerance, 1 ms)` (`group.tolerance.max(1)`). The incumbent stays selected while:

`best latency + tolerance >= incumbent current measured latency`

The incumbent baseline is read again at selection time, not retained from the moment it won. A degraded incumbent can therefore be replaced; this matches sing-box `Select()` behavior. Hysteresis is skipped for an incumbent carrying failure strikes: a just-failed incumbent is replaced immediately.

Probe failures update only liveness and cooldown; they never create synthetic latency samples or ranking strikes. Two consecutive real dial failures append a display-excluded synthetic 10-second placeholder plus one failure strike. A lone transient failure rescued by the retry race leaves no selection state. Only a real dial success resets the streak, so a probe-alive but dial-dead node still accumulates failures. Real history and moving average are retained, but a candidate with pending dial-failure strikes ranks below every non-demoted candidate. Strikes clear only after `max(strikes, 2)` consecutive real successes. This flap guard stops a fast-but-flaky node from reclaiming first place with one lucky probe.

Real traffic also feeds ranking directly (TCP only). Each node keeps a self-referential EMA (α=1/8, after 3 warmup dials) of fresh dial latencies; pool-ready hits are excluded because they perform no network round trip. Three consecutive dials slower than `max(min(2×EMA, EMA+500 ms), 250 ms)` (`max(min(2×ema, ema+500ms), 250ms)` in `report_dial_latency`) append one failure strike and fire an emergency probe; the 250 ms floor keeps a fast incumbent's normal load jitter (e.g. 60→120 ms) from tripping the detector. The probe moving average is never touched, and a false positive (a shifted target mix rather than node decay) self-heals when the emergency probe succeeds and consecutive probe successes clear the strike. Gradual drift stays owned by the probe cycle; UDP degradation keeps the probe-cycle plus `DataUdp` traffic-threshold path.

An authoritative URLTest setup failure retains its existing one retry round over the latency-ordered top three. Its fresh retry deadline never creates another original Score business, even when the primary round finishes after its deadline. A Score-owned setup instead permits one sequential different leaf, excluding the failed `NodeId` before ranking even when it remains the ordinary winner. `score_retry_dial_plan` permits `TrippedFallback` only if the original pick was `TrippedFallback`. Both Score attempts share one absolute establishment deadline and physical admission budget. Canonical resolution preserves Selector choices and only final-group edges actually traversed by the primary; display names never authorize fallback. Local typed refusal, pre-admission capacity exhaustion, cancellation and generation shutdown are terminal. No retry occurs after application payload is written.

A group `check_url` creates independent TCP-only liveness and latency state keyed by `(member tag, check_url)`. A failure removes that member only from groups using that target. Selector groups ignore `check_url` and emit a warning. Periodic probing sleeps for an idle group of any policy after `idle_timeout`; an unset timeout uses the 30-minute health-layer default, and `idle_timeout: 0` keeps the group idle between selections without triggering per-selection wake-up probes. Selecting through an unpinned automatic group wakes its own direct members and any traversed automatic subgroup immediately, whereas an active `Selector` (or a manually pinned automatic group on its pinned network) never wakes unselected direct members or unselected subgroups. A Selector's selected node (TCP and UDP), a node manually pinned in an automatic group (including its custom `check_url` target), and a non-builtin `final` node keep probing while their groups are idle. Between full cycles, idle recovery probes suspended nodes only when an owning idle automatic group has no alive non-builtin reachable leaf left on IPv4 TCP or UDP-capable data UDP (ignoring `DnsUdp` and unselected `Selector` leaves), and recovers idle custom-`check_url` groups when all members are dead or a pinned member is dead.

## Nested groups and member identity

`Group.groups` names sub-groups. Each sub-group contributes exactly one candidate: the leaf selected by that sub-group's own policy for the current network and address family. The parent ranks or pins that candidate as one member rather than merging every descendant into its policy.

Resolution is bounded by `MAX_GROUP_DEPTH = 8` and a per-walk visited set. Construction also runs DFS over group edges and cuts every cycle-closing edge with a warning. These checks prevent a malformed graph from hanging selection or introspection. The eBPF outbound ids and health registrations walk the configuration's own graph (`honk_config::group_graph`) with the same depth cap and a path guard but without the cut, so a cut edge never moves a leaf to another outbound slot; the group idle-probe table records each group's direct node and direct-node `final` membership so nested subgroups activate only when traversed.

Membership and explicit `final` edges share the bounded recursive resolver. A
subgroup with no eligible policy pick follows only its configured final; the
parent still sees that subgroup as the selected member. Final chains preserve
selection chains and Score attribution. Ordinary member/display lists exclude
final edges, while health registration, warm discovery, Score membership and
datapath connectivity use the reachable-final closure. A leaf health transition
recomputes every affected ancestor's alive slot, not only its first mapped group.
IPv6 health-family retries prefer a usable ordinary IPv4 proxy path before a
final, without changing the business target family. Missing or cyclic finals
remain refusals; no transport error or terminal packet rejection is retried here.

Selector captures a concrete node or sub-group member before candidate expansion and health filtering. Name-based defaults and Clash writes bind the first matching declared member; native IDs can select a particular direct member even when display tags collide. Serving resolves only the chosen subgroup with Apply and then applies the parent health gate; it neither peeks at unchosen siblings nor requires a committed child Peek to succeed before Apply. For both TCP and UDP, an unavailable chosen path can continue only through its configured final. Candidates retain their originating subgroup reference rather than rediscovering it from a display tag. A chosen automatic sub-group may select another leaf within its own membership. The sole TCP leaf's last-resort walk also respects every nested Selector choice, while explicit delay tests may still inspect all members for recovery.

Display and API output retain member tags even when the physical dial reaches a deeper leaf; serving selection retains concrete node or subgroup identity separately:

| API | Output |
| --- | --- |
| `node_names_in_group` | Direct node tags plus sub-group tags |
| `leaf_node_names_in_group` | Deduplicated real leaf nodes reachable below the group |
| `delay_test_members` | One `(member tag, current leaf)` pair (`(tag, leaf)`) per effective member |
| `selection_chain` | Current chain from group through selected sub-groups to the leaf |

Custom-URL probes resolve `delay_test_members` again on every cycle. A sub-group is probed through its current pick, but the result is recorded under the sub-group tag. The parent therefore treats the sub-group as one stable member, matching sing-box RealTag semantics.

## Cold URLTest UDP preparation

Only a top-level URLTest plan with no usable measurement may prepare several UDP transports. Candidate starts use absolute offsets `0 ms`, `30 ms`, `80 ms`, then one every `80 ms`; at most three preparations are in flight. Absolute scheduling prevents an earlier slow attempt from shifting all later starts.

The first successful candidate that is still eligible wins. On a winner or deadline, honk aborts and drains every started loser before the scheduler returns; it then rechecks winner eligibility and commits protocol state before endpoint publication or the first application send. Only an observed preparation `Err` affects traffic health. Never-started work, cancellation, an ineligible successful result, and successfully drained losers are neutral; a completed error discovered while draining is still an observed error and counts. AnyTLS uses caller-owned provisional pool slots so losers never publish sessions. QUIC protocols build detached clients and publish only the finalized winner; losing clients are closed with their speculative work.

Authoritative single-node and cold URLTest plans share one absolute transport-preparation deadline of `max(10s, 4 × connect_timeout)`. It begins immediately before preparation and covers proxy-host resolution, physical-dial admission, protocol/control negotiation, stagger and full-capacity waits, plus the finalized winner's commit. Expiry starts no new candidate. Earlier sniffing/routing and later reply-socket creation, endpoint-driver readiness, and packet sends remain outside this deadline and retain their own lifecycle or I/O bounds.

## Health state and probes

`AliveDialerSet` keys node health, registrations, histories, emergency triggers, and latency collections by the node's `NodeId` UUID (`Uuid`). Display names are metadata for logs and probe lookup, not identity. Every node has six independent states: three domains across IPv4 and IPv6.

| Failure source | `Tcp` | `DnsUdp` | `DataUdp` |
| --- | ---: | ---: | ---: |
| Periodic probe | 3 | 3 | 3 |
| Real traffic | 10 | 3 | 50 |

In Go dae, a TCP failure threshold of 1 let transient probe loss eject URLTest incumbents before selection, bypassing tolerance hysteresis.

Probe and traffic failures have separate counters. Probe failures apply exponential cooldown from 5 seconds to 300 seconds. A separate `min(5s, check_interval)` recovery scheduler considers only dead domain/family states whose cooldown is due; deep-backoff states continue at the 300-second cadence rather than stopping permanently.

Periodic checks gate TCP on `Tcp`/IPv4 and the shared UDP probe on `DataUdp`/IPv4; TCP cooldown does not suppress a due UDP probe. Nodes with both gates cooling at dispatch do not create a worker and are reconsidered by later cycles. TCP-only emergency probes clear only the node's TCP IPv4/IPv6 cooldowns, preserving both UDP domains' cooldowns.

A dead state normally needs two consecutive probe successes to recover. `notify_network_change` clears stale cooldowns after a relevant link, address, or route change and sets each dead state's consecutive-success count one below the recovery threshold. It then triggers probes so one fresh success can verify recovery. Newly registered nodes receive a 60-second grace period during which non-forced failures are recorded but do not count toward death. Health state keeps consecutive probe and traffic failure counters per node, domain, and address family.

| Probe path | Behavior |
| --- | --- |
| TCP | Sends the configured HTTP method to `tcp_check_url` through the node, or performs a raw TCP connect when no HTTP probe applies. `ProxyHttpProber` delegates HTTP execution to the shared outbound measurement path below and reuses a runtime only when `NodeRuntime::is_warm_or_stateless_for(WarmRequirement::Session)`; otherwise it closes a guarded cold runtime after the probe. Only a successful warm-path RTT enters the matching TCP family state; setup and target-exchange failures update liveness/cooldown without contributing latency or ranking strikes. |
| UDP health | Sends one minimal DNS query to the first `udp_check_dns` target through the node's packet path. It independently checks `NodeRuntime::is_warm_or_stateless_for(WarmRequirement::Udp)` and closes a guarded cold runtime when that requirement is not warm. DNS success counts once for both domains even if HTTPS lacks H3. If both checks succeed, each domain keeps its own RTT. DNS failure counts against both domains unless the QUIC handshake succeeds, in which case only `DnsUdp` fails. A dead domain normally needs two consecutive successes. The first clears its cooldown without announcing recovery or recording a ranking RTT. A successful traffic reply can still revive it immediately. UDP probes never change TCP health. |
| Score QUIC evidence | Eligible scheduled UDP probes may measure a real TLS-in-QUIC handshake with ALPN `h3` against a configured HTTPS target. Its `DataUdp` RTT is not a business success or a transfer measurement. When DNS fails, a successful handshake counts toward `DataUdp` recovery. |
| Per-group URL | Probes the dynamically resolved `(member tag, current leaf)` pairs with the same throwaway warm-path timing as the global TCP probe. State is TCP-only, dies after three consecutive failures, and uses the same cooldown and two-success recovery. `sync_group_check_urls` replaces the active group/URL registry on reload. |

`has_udp_state(node)` distinguishes a node with no UDP observations from one explicitly observed dead. For an ordinary endpoint, terminal send/receive errors and reply-idle expiry without any reply report `DataUdp` failure. The driver captures its terminal per-flow Score outcome first. For source-shared protocols, the source owner reports transport health while every bound endpoint retains and settles its own Score reporter; matched replies belong to their endpoint, while foreign replies have no flow Score owner. A source terminal event retires its endpoints and fans the terminal outcome to those flows.

Typed policy, size, and `PacketRejection::Capacity` refusals are terminal for the candidate but health- and Score-neutral; CLI callers receive the capacity error rather than `NotApplicable`. Packet-local congestion, idle expiry after a reply, intentional retirement, node-death cancellation, and shutdown are also health-neutral. An alive-to-dead transition invokes the control-plane callback with `(NodeId, name)`, purging pooled connections and UDP endpoints. Skip UDP-domain death while its sibling UDP domain is explicitly alive, so a blocked `:53` probe does not purge working flows.

honk writes the last real TCP delay sample per node to the state db every 60 seconds, and restores it at startup only when it is at most 24 hours old. Liveness is never restored from the cache. Synthetic 10-second placeholders are flagged, excluded from display history and the moving average, and never persisted as the last real sample; selection demotion lives on the failure-strike counters, not on the placeholder.

- `src/alive/` APIs include `register_node`, `notify_check_tcp`, `notify_check_dns_udp`, `record_dial_failure`, `report_dial_latency`, `notify_network_change`, and `apply_signal` with typed `HealthSignal` traffic and probe outcomes. Group tables and `(member tag, check_url)` state remain name-keyed: groups have no NodeId; members may be sub-groups (sing-box RealTag).
  `mod.rs`: registries, thresholds, probe backoff and the emergency trigger queue. `store.rs`: per-node health state, collections, and failure counters. `health.rs`: signal application, recovery, callbacks, and connectivity publication. `probe.rs`: HTTP/raw-connect `probe_node` and DNS-through-`dial_udp_transport` `probe_node_udp` measurements. `runner.rs`: health admission/cancellation/drain, concurrent cycles, and the periodic/recovery/emergency loop. `urltest.rs`: per-group `(member tag, check_url)` probe registry. `collection.rs`: `DialerCollection` latencies, moving averages, and dial-failure tracking. `latencies.rs`: O(1), cap-10 ring; measurement `SystemTime` gives real Clash history times. `last_real_sample()` excludes synthetic entries, preventing bogus dashboard 10000ms.
- `src/urltest.rs` owns shared HTTP request construction and measurement; URL interpretation delegates to the canonical `honk-config::check` decoders. Core and generation URLTest also share explicit cold-session preparation, retaining fallible node admission before resources or feedback; standalone tool calls retain handler-owned setup and their outer CLI deadline. Requests use credential-free authority with non-default ports, omit fragments, and preserve raw path/query including dot segments; query-only URLs use `/?query`. HTTPS verifies certificates and negotiates `h2,http/1.1`, with server push disabled. A HEAD warm-up precedes the configured method (HEAD for delay tests), and both final responses must have valid decoded 200–499 statuses. HTTP/1 informational heads are consumed before the final response, except unsupported protocol switching; their cumulative size per round is capped at 16 KiB. HTTP/2 response header lists use the same size cap.
  Locally detected HTTP/2 protocol errors terminate the disposable probe connection on the first rejection; a later remote reset cannot turn rejected response headers into a warm-sample success.
  Cancelled-stream records use twice the per-round timeout, covering both request budgets so valid late warm-stream frames remain ignorable. At most two streams are retained, and completion or cancellation drops the connection without waiting for expiry.
  Every protocol reports the second request's warm-path RTT, excluding proxy dial, target TLS and session preparation. A second-round transport failure may return the validated first sample; HTTP/1 requires no partial response, and HTTP/2 accepts graceful GOAWAY or remote `REFUSED_STREAM`. Invalid/partial heads still fail. Cold reusable probes close their guarded runtime, and HTTP/2 drivers stop on completion/cancellation. Preparation, dial, TLS, HTTP/2 startup and each request have separate phase budgets; core retains its connection timeout. Empty delay URLs use `https://www.gstatic.com/generate_204`. `alive` owns health scheduling; only actual traffic feeds dial-failure strikes. Group delay concurrency remains capped at 10.
  The API's warm-up fallback is not published as Score evidence for the configured method: only a successfully measured second round updates that method's quality cohort.

## UDP candidate eligibility

For ordinary data UDP candidate health, once capability is established:

- `DataUdp` alive or `DnsUdp` alive: selectable.
- Both UDP domains explicitly dead: excluded, even if TCP is alive.
- No UDP state has ever been recorded: inherit TCP liveness.

Routed UDP also checks confirmed physical-hop and ordered-prefix faults for the matching domain and proxy-health family. Preceding stream hops must be healthy for TCP. A reply supplies new UDP route evidence. Active recovery requires an explicitly configured same-family DNS target and ends when the original path is removed. See [Exit liveness](../reference/groups.md#exit-liveness).

## eBPF connectivity publication

The eBPF alive slot belongs to a group. Ordinary groups publish the OR of eligible reachable leaf states for the slot's domain and family, with the existing sole-leaf TCP admission exception. Groups with exits use the group manager's path eligibility preview. So do UDP slots of groups with a reachable UDP-capable chain. Relevant hop, prefix and Selector changes recalculate affected routed UDP slots in the committed slot numbering. Preview preserves policy counters and trial reservations. See [Outbound liveness](./datapath.md#outbound-liveness).

Reload first sets every slot needed by the old or new group layout to alive, making the transition fail-open. After the new routing generation is published, honk writes the exact new group snapshot. Reordered groups therefore cannot inherit stale ordinal state; if exact publication fails partway, unfilled transition slots remain fail-open rather than falsely killing a group.

## Warm-up and ownership

Warm-up has three independent mechanisms:

| Mechanism | Candidate and lifetime | Retained resource | Bounds |
| --- | --- | --- | --- |
| Startup preconnect | One startup-only pass; current group picks first, then config order. Only bare-TCP-poolable proxy nodes qualify. | One bare server TCP connection deposited in the pool | `'auto'` selects at most 8 nodes; `0` disables it. It owns no policy-retention bit. |
| Selector pin | Tracks every Selector's TCP choice, including an unhealthy explicit choice; shared leaves are UUID-deduplicated. | The reusable session selected by the TCP path (AnyTLS or VLESS H2/shared Mux.Cool), one QUIC client/connection, or otherwise one bare server TCP | Effective-choice changes wake immediately; a 10-second pass repairs lost, consumed, or expired state. |
| UDP warm set | Opt-in; re-ranks each group's top `min(N, 3)` reusable UDP leaves for each address family on every pass, then UUID-deduplicates globally. | The reusable state selected by the UDP path, including a VLESS H2/shared/separate Mux.Cool pool, or a QUIC client | At most 4 warm attempts run concurrently; the retained process set is re-ranked and capped at `4 × N`. |

Selector and UDP ownership are independent bits on reusable node runtimes.
`WarmRequirement::Session` follows the TCP path and `WarmRequirement::Udp`
follows the UDP path, so a VLESS UDP-only pool does not change direct-TCP
warming or bare-TCP eligibility. Removing one owner leaves a shared pool retained
for the other; only the final applicable owner release drains future reuse.
Active flows are not cut. Startup preconnect remains only a pool seed.

On reload, unchanged node configurations transfer their existing `NodeRuntime`,
including AnyTLS, VLESS pools/source key, and QUIC state. Changed configuration
gets a fresh runtime. The existing outbound maintenance pass reaps unretained
idle VLESS carriers together with its other idle resources; no new protocol
timer is created.

Native probes capture member-to-leaf associations and generation owners without advancing policy state. Real raw-TCP, HTTP and TCP/UDP DNS measurements retain transport/purpose/family/warmth; obsolete or cancelled results do not publish fresh health. Probes, geodata and shared downloads use configured targets without an address or port allowlist. Whoever can write the configuration or control subscription content decides those targets; provider content is trusted configuration. Probe resolution remains pinned. See [bounded probes](../reference/api.md#bounded-probes).

## Dial admission budget

`max_concurrent_dials` defaults to 64 and creates a generation-local semaphore for physical proxied connects and protocol handshakes. The configured value is clamped to the immutable process-wide descriptor gate computed at startup. Reload may change the replacement generation's local limit, but overlapping old and new generations still share that same process gate.

Ready-pool hits and logical streams opened on an already warm generation transport are exempt. `block` never dials; `DirectHandler::dial` goes through `admit_physical_dial` like other physical connects. Datapath-offloaded direct flows and direct UI downloads through the marked HTTP client do not use this handler's gate. A bare-TCP pool hit still runs its protocol handshake and therefore remains admitted by the dial budget.

Each VLESS physical carrier also takes a permit from the startup-sized process
carrier gate shared by reload generations and DNS forks. The permit remains
held through provisional, active, draining, and idle carrier I/O until task
teardown. This global gate is authoritative; Mux.Cool does not impose a
second per-node two-carrier limit.

## Related docs

- [Outbound design](./outbound.md)
- [Control-plane design](./control-plane.md)
- [Group reference](../reference/groups.md)
- [Global reference](../reference/global.md)
