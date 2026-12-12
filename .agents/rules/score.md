## Score group policy

Read with: `AGENTS.md` (focused Score gates), `configuration.md` (group settings) and `outbound.md` (protocol failure ownership). Score v2 is always compiled. `policy: score` has no tuning fields; the default policy is Selector.

### Module ownership

`group/score.rs` publishes per-group TCP/UDP shards and their authority. `score/model.rs` owns the hot pool, circuit, winner, canary, transfer rates and 256-entry target-avoidance LRU. `score/selection.rs` resolves candidates, retry provenance and read-only reports; `score/flow.rs` owns admitted flow identity and half-open leases. `score/wave.rs` compares matching probe cohorts, `score/pressure.rs` accepts carrier hints, and `score/verification.rs` defines reporting types. Scenario tests live in `group/score/tests/`.

### Serving pool

Pool capacity is `min(n, clamp(ceil(sqrt(n)) + 1, 4, 12))` for `n` registered leaves. Keep direct slots distinct from subgroup representatives. Only an authoritative resolution can withdraw a missing subgroup; retry omissions cannot. A read uses the committed pool or a temporary projection, never installs it. Explicit finals exempt only their own group; a pending pool-bound route rechecks every captured membership at admission. Do not reroute expired or excluded work through an unearned fallback.

Read a TCP pin or winner before locking UDP. Keep one slot per leaf and per subgroup, preserving the pinned route even for a direct alias. Prove a missing V4 representative outside the shard; defer only for a usable alternative. With `tcp_udp_affinity` enabled, align only a foreground eligible winner, never on preview, retry, target avoidance or slow-flow cooldown. A restricted warm packet may align only a committed, borrowed member. Preserve projected scope through speculative admission.

### Business evidence and attempts

A route admits once. Retries and continuations share the original start, not a second business success. Preserve deadlines, physical admission and the actual selected final edge; never replay application bytes. The author's network and member incarnation gate late observations. Confirmed business replies, setup and directional rates have separate owners. A one-second window requires at least 64 KiB in each reported direction; it does not imply physical link capacity.

Three hard failures trip the leaf; repeated shared episodes count once. Back off from five minutes to six hours. TCP uses one expiring half-open lease; UDP needs two successful recovery observations from the same probe source in distinct waves. A target fault instead deprioritizes only the same leaf/family/destination after two faults within ten minutes. Neither target failures nor probes manufacture business success.

The pool snapshots the group flag on reload. Preserve UDP affinity RTT samples and stale-wave fences even without a comparison. Protect the preferred member in cohort and cold admission, suppress promotions (not failover) while eligible. A regular wave compares actually measured members of the same cohort; a repeated faster challenger or a fresh incumbent pressure hint may promote. `idle_timeout: 0` uses fresh TCP dial RTT instead. Two distinct slow flows may trigger one escape with cooldown. Canary rollback applies only to qualifying faults within the first five admissions and 30 seconds. Reload/reset invalidates stale work without manufacturing a switch.

### Fault attribution

QUIC node provenance belongs to actual proxy-carrier owners, not every `quic::ConnectionError`; packet-backed DNS carries the terminal transport cause in `ConnectionError::CarrierLost`, separately from end-to-end DNS errors. Project it only onto typed endpoint loss, not buffered reset/EOF, remote close or malformed H3 responses; address retry aggregation must retain the cause. H2 stream/user errors and active-session AnyTLS TCP SYNACK timeouts are target/flow-scoped; silent-session/UoT service faults remain node-scoped. VMess zero-byte response-header EOF is ambiguous. A truncated header retains carrier provenance for ordinary and configured-chain dials, but EOF on a group route's supplied stream cannot identify which hop cut it short. Complete malformed headers retain codec provenance. XUDP END|ERROR closes a shared multi-target source and has no single-target attribution.

Shared-source replies may precede sender-task TX bookkeeping. Only the first successfully accepted positive send may reconcile that reporter's already delivered RX at or after its serialized send start and setup completion; capture start after source-gate waits, preserve actual RX time and all cell fences, and never turn queued/failed/retired sends or ordinary TX-only callbacks into receive evidence.

TCP copy/splice relay errors retain socket-side provenance and their original I/O cause. Only client-side disconnects (`ConnectionReset`, `ConnectionAborted`, `BrokenPipe`, `NotConnected`, `UnexpectedEof`, `TimedOut`, `HostUnreachable`, `NetworkUnreachable`) settle Score as cancellation: preserve factual RX and prior failures, never grant success or clear backoff. The same upstream errors, protocol errors, and unclassified local failures keep their existing failure treatment; connection-error telemetry remains unchanged. Score neutrality comes from this disconnect classification, not from log severity or error kind alone.

For TCP group `exit` routes, Score owns the selected leaf. A failed dial updates UUID-scoped traffic health only for an attributable hop. Hops inside a configured chain leaf count against that chain. A refusal to reach the next hop identifies the failed prefix. Final-target refusal, unlocalized downstream I/O, and a deadline with no identified hop do not demote a routed node. Only the outermost exit owns dial latency.
When a member is its own exit, its attributed carrier fault is hard evidence for that member. When `direct` collapses onto the exit, the same fault counts as a failed business attempt, not a hard failure of `direct`. A write-only open supplies no positive evidence until a response arrives.

For multi-hop UDP, group Score retains the selected leaf and its physical-hop boundary. A typed hop or prefix failure inside that boundary can charge the leaf. Routed traffic health independently tracks the physical operation (carrier or framing) or ordered prefix in its UDP domain and health family. Source views retain their own Score settlement. A delivered reply supplies positive UDP evidence.

### Carrier pressure

Accept node-to-proxy pressure only from current runtime owners and fresh episodes after publication. TCP samples its actual socket; QUIC uses the confirmed carrier monitor. Shared children do not multiply hints. A hint may request a comparison, not establish business failure, end-to-end loss, bandwidth or recovery. Preserve carrier-family boundaries, including native UDP exclusions.

### Read-only projections

Record a switch reason, monotonic ordering stamp and wall time together only when the winner changes. Keep the reload wave fence separate. Count a canary rollback once at rollback, not once per failing reporter. Native Score detail combines genuine events across networks (TCP wins a tie), even when no candidate ranks. Member metrics follow TCP verification, else UDP, else registered TCP state. Iterate the bounded avoidance table once without touching recency; expose counts, never target keys, hashes or probe sources. Missing metrics and subgroup metrics are null. Keep `ScoreVerificationSnapshot` and the Clash `scoreVerification`, `ordinarySwitch` and `switchFlap` wire keys compatible; they do not fund trials or implement a second scorer.
