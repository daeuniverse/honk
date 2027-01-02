# Userspace control plane

The `honk-core` userspace engine connects the kernel datapath to the outbound stack.

## Scope

The control plane owns transparent ingress, kernel handoff consumption, userspace routing, sniffing, outbound selection, relay, resource admission, and runtime publication. [Datapath design](./datapath.md) describes kernel flow delivery, [Group design](./groups.md) describes group policy and health-driven selection, and [DNS design](./dns.md) describes DNS runtime behavior.

The opt-in `embedded` feature exposes this control plane without an HTTP listener. `EmbeddedEngine` serves an in-process management router and keeps stored configuration and recovery available while capture is off. It also starts or stops one caller-supplied bare-IP TUN without closing the control plane. [Netstack design](./netstack.md) defines the bare TUN capture profile; the [API reference](../reference/api.md) defines the management router.

The main implementation is `crates/honk-core/src/control/`. It shares one `PolicyBackend` publication cell and hands TCP streams or the `PacketTransport` UDP contract to `honk-outbound`. TC-specific operations borrow an `EbpfBackend` capability from that same cell while retaining the original backend guard.

Module map:

- `src/control/`:
    - `mod.rs`: `ControlPlane` [startup and shutdown](#startup-and-shutdown).
    - `connection/`: canonical [flow initializer](#sniffing-and-flow-initialization).
    - `nfqueue/`: `PendingUdpVerdicts` correlator; [held-packet protocol](./nfqueue.md).
    - `sockets.rs`: [transparent ingress](#transparent-ingress), anyfrom replies; `udp_ingress.rs` owns `udp_fast_path`.
    - `dns_control.rs`: `DnsController`; [query admission and projection](./dns.md#resolution-pipeline).
    - `dns_listener.rs`: `DnsListener`; [standalone ingress lifecycle](./dns.md#ingress-paths).
    - `reload/`: `apply_runtime_config`; [runtime publication](#reload-and-runtime-generations).
    - `routing_matcher.rs`: [atomic routing publication](./routing.md#synchronous-slots-and-atomic-publication) and [kernel rule lowering](./routing.md#restricted-native-backend).
    - `quic.rs`, `packet_sniffer.rs`, `tcp_sniff.rs`: QUIC decryption/reassembly, per-flow sniff sessions, and TCP negative cache, respectively.
    - `udp_endpoint/mod.rs`: `UdpEndpointPool`; [endpoint transactions](#udp-endpoint-pipeline).
    - `probers.rs`: `ProxyUdpProber`; `probers/http.rs`: `ProxyHttpProber`; [health probes](./groups.md#health-state-and-probes).
    - `janitor.rs`: `BpfJanitor` scheduling and pressure policy; `janitor/sweep.rs` owns bounded scans and fenced retirement for [map maintenance](./datapath.md#userspace-maintenance-and-accounting); `janitor/health.rs` owns map-pressure and BPF failure-counter warnings.
    - `retirement_worker.rs`: joined TCP/UDP/hint retirement ownership; `drain.rs` owns `DrainTracker` and [accepted-flow drain](#reload-and-runtime-generations).

## Startup and shutdown

- `src/lib.rs`: `run()`, `Cli`/`ClashCommand`, resource limits, backend selection, fixed-queue startup preflight ([Configuration](../configuration.md)). Real instances hold `/run/honk-core.lock` and publish the `reload` PID. `src/daens.rs` owns FD-owned `daens`/`dae0` setup and scoped namespace switches; `src/sysctl.rs` owns sysctl writes and hardening verification. Load/reuse the persistent allocator pin, then start NFQUEUE before datapath admission.

honk collects configuration diagnostics before it sets up tracing. If loading or operator validation fails early, honk writes the diagnostics collected before the failure to stderr once, then returns the redacted terminal cause. Successful loading defers diagnostics to the configured tracing subscriber. Later runtime fatal errors keep their existing log-file mirror.

The startup sequence below describes TC. Configured XDP/TUN instead use the packet supervisor below and their [capture setup](./datapath.md); when the build lacks `legacy-tc` (`ebpf`), XDP/TUN capture takes the real instance lock after configuration selects the packet backend. Startup keeps admission closed until the selected consumer can receive every captured flow:

1. Real mode takes `/run/honk-core.lock`, waiting up to 240 seconds for a previous instance to exit, and publishes the process PID in the locked file; `honk-core reload` reads that PID and sends `SIGHUP`. A successor that cannot take the lock exits before it reads the configuration or opens the state db. Mock mode does not take the process-global lock.
2. Load and validate the configuration, select `global.data_dir`, initialize the process bypass mark before any network I/O, raise `RLIMIT_NOFILE`, and take one immutable descriptor-budget snapshot.
3. Restore persisted subscriptions before network refresh. Only subscriptions without a valid restored body participate in the five-second first-fetch grace period.
4. After the real-instance lock handoff, probe the fixed NFQUEUE queue prerequisites. Mock/no-`ebpf` mode or a failed preflight logs a warning and disables NFQUEUE for this process; the preflight does not reject the reserved nftables table because installation reclaims stale owned state.
5. In real mode, `src/daens.rs` creates the FD-owned `daens` namespace and the `dae0`/`dae0peer` link through rtnetlink. The engine tries an L2 netkit pair first and falls back to veth only when the kernel reports netkit unsupported. The process stays in the host namespace; only synchronous socket, link, and attachment operations enter `daens` through `daens::with_daens_netns`.
6. Load the BPF object and bind the real datapath hooks. The default object is embedded with `include_bytes!`; `--bpf-object` supplies a runtime override. With the `ebpf` feature, `build.rs` locates the object, rejects stale or BTF-less output, rebuilds it with nightly after removing inherited `RUSTFLAGS` and `CARGO_ENCODED_RUSTFLAGS`, verifies `.BTF`, and copies it into `OUT_DIR` for embedding. After `dae0` exists, startup follows [interface reconciliation](./datapath.md#interface-reconciliation); that section owns the binding order and failure conditions. `local_ip` follows the [local-routing invariant](./overview.md#runtime-invariants).
7. Reuse or create the pinned `UDP_DECISION_SEQUENCE` allocator and validate its map ABI, BTF, locked value, token range, and exhaustion state. NFQUEUE startup rechecks the locked allocator status and leaves staging fenced if no rollback-safe generation is available.
8. Build the userspace router, outbound runtime registry, DNS runtime, group manager, cache DB, optional Clash API, and control-plane supervisors.
9. Bind the transparent TCP/UDP listeners, publish the complete listener FD set, start the standalone DNS and UDP receive loops, then start the NFQUEUE service and its ingest actor, correlator, watchdog, and independent one-second queue-pressure sampler when the effective flag remains enabled.
10. Check NFQUEUE health, publish its ready state, open pending verdict admission, and set `DATAPATH_STATE_MAP[0]` ready last. The TCP accept loop then runs in the control-plane supervisor.

`RealEbpfBackend` owns aya programs, maps, links, persistent allocator handling, and real NFQUEUE integration. `MockEbpfBackend` provides the same control-plane interface without privileged kernel resources. A requested NFQUEUE path that cannot pass the post-lock fixed-queue preflight or later pre-admission queue/rules/health checks is disabled with a warning; that startup downgrade remains effective across reloads ([global reference](../reference/global.md)). Persistent token-generation recovery failures and failures after the service is admitted remain fatal.

Compiled routing, learned-domain maps, connectivity, mode flags, admission and cleanup use the common interface. The software backend rejects TC capability with `Unsupported`; shared policy publication grants no HostFacts. The TUN owner optionally supplies authenticated application-socket facts, only after real source readiness.

The configured XDP and TUN daemons share the packet supervisor, mode/flags coordinator, subscription authorizations and complete control-command dispatch. Software flags initialize with NFQUEUE disabled before scope admission; restored mode is preserved, and publication failure enters joined startup cleanup. These paths create no TC listeners or NFQUEUE helpers. The original `PacketEndpoints::new()` embedding lifecycle remains unchanged.

TUN and XDP with Host prepare configured DNS bind candidates before capture. XDP without Host needs no prepared bind address. Both device runtimes keep the unique `PacketDriver` servicing while `owner.poll_ready` or failed-startup cleanup is pending. Supervisor readiness alone is not capture readiness: `capture_ready()` follows the real device/topology commit and only then permits lifecycle Running. TUN's setup/FD owner and [guarded stop ordering](./datapath.md#stop-and-failure-custody) remain outside the shared policy backend.

Startup refuses foreign physical XDP and does not adopt old objects or readers; physical links are owned by FDs. Host egress uses FD-owned TCX links and a private TUN per live binding; persistent setup receipts belong to the standalone TUN backend.

Physical XDP Endpoint policy reload prepares candidates and replaces each member link before software Router/config publication. Existing retained flows keep their owners, and reload targets new flows; publication is not atomic across devices or with software. Concurrent first packets of one new tuple during policy update can split between kernel and Endpoint. Rollback does not undo holds or CT created in the window. UDP without CT (including NOTRACK or unconfirmed CT) can change executor as DSCP/MAC or policy changes even without reload. The hold collector can also reread an idle unretained entry, race with a new XDP hit, then delete it: that new flow's first packet enters Endpoint and later packets may go to the kernel. An RX owner or worker stalled for about 29 seconds before Endpoint retention can likewise lose a hold. These are accepted limits.

For TUN, the effective process mark is required: initialization stores one consistent `(mark, required)` pair, probes actual TCP/UDP mark readback, and propagates later mark failures. Standalone DNS and both management API listeners set/read back M before bind/listen, so handshake-time accepted children inherit it; transparent TC accepted-socket mark clearing does not apply to these ordinary TUN service sockets. Clash bind/mark failure reports API unavailable; native API failure rejects startup. Authorization is unchanged. The `/configs` object's `tun` field reports the accepted device, MTU, and stack, and top-level `ipv6` follows `address6`; neither reports runtime health. `PacketUserspace` native datapath summary reports `kind: "userspace"`, `visibility: "partial"`, `ebpf: null`, and `x-honk.routing` (`active`/`disabled`/`degraded`/`unknown`).

XDP optional polling has a distinct process-start resource beside immutable `ResourceBudget` sizing. Its one non-Clone publisher derives shared participant handles; public embedding constructors create no quota. The process slot cannot be reinitialized by reload, owner replacement or dropping every handle. The finite mutex ledger permits one outstanding synchronous Busy interval across the process; no lock spans device/policy work or await. Whole BOOTTIME elapsed is charged, including useful work and stalls; unknown settlement disables Busy rather than refunding it. Crossed active refill frontiers are forfeited, while debt remains.

Polling publication follows the existing local configuration commit. The sole publisher advances an idle ledger through publication time under its old/already-staged policy **before** staging new W/B; it preserves the resulting future frontier and never grants a reload bonus. An active interval is not advanced/refilled by publication. A participant known to mismatch may reject before commit; if a publisher races after preparation, the participant's local commit remains accepted but actual state is Event/mismatch, without ledger mutation. Local revision, independent process revision and publisher closure are rechecked at reserve and every bounded Busy segment. These revisions govern optional scheduling, not scoped flow/fact authority. Parameter publication clears qualification without migrating flows or restarting TCP.

Object admission rejects implicit `ByName` map pinning before the process-name probe or any Aya loader runs. External objects must declare unpinned maps; core supplies all pin paths explicitly, including the persistent allocators, so no loader-created alias can escape startup rollback.

If real-backend startup fails after pinning maps, a startup guard removes only the transient pins this attempt successfully created. Pins it could not replace and unrelated pre-existing pins are not claimed. `UDP_DECISION_SEQUENCE` and `ROUTING_GENERATION_SEQUENCE` survive failed startup as well as ordinary cleanup; a successful start transfers the transient pin ownership to backend cleanup.

Shutdown reverses ownership before resources disappear: fence NFQUEUE, close datapath admission, reject new userspace work, cancel and drain held verdicts and UDP initializers, stop UDP drivers and removal processing, stop and join the interface watcher (including any in-flight blocking batch), detach TC-backend BPF hooks, apply the optional [business-connection grace](../reference/global.md#shutdown), close remaining connections, retire the outbound runtime, stop NFQUEUE, stop the DNS controller and persistence, and clean up generation-owned BPF state. Ordinary TC-backend cleanup preserves the pinned allocator. Listener and `daens`/link-pair ownership then falls out of scope.

When UDP receive-priority ancillary metadata is unavailable, the real backend owns the receive-trace fallback's links and maps. Each family requires its complete enter/exit pair: failure detaches that pair without disabling the other family. Both require the shared hook on `__skb_recv_udp`; failure there disables both. Registration checks the socket family, so a listener without its pair reports unavailable instead of silently registering without evidence. The fallback is attempted once per backend, including failed or partial attachment. Listener reload re-evaluates native ancillary support and registrations but does not retry attachment. Restart honk after changing kernel or BTF support. Missing tracing affects recorded kernel route evidence, not routing or UDP delivery. `cleanup()` detaches ingress hooks, joins its ring consumers and drops `receive_trace` before dropping the BPF object, even if the backend itself stays alive; ordinary cleanup still preserves both persistent sequence pins.

## Transparent ingress

Real TCP and UDP listeners are created inside `daens` with transparent socket options and the effective `global.so_mark_from_dae` (zero selects `0x100`). The mark lets the datapath recognize honk's own listeners rather than treating them as ordinary local services. Accepted TCP sockets inherit the mark, so each accept loop clears it before handling the flow. Mock listeners are ordinary host-namespace sockets without privileged transparent options.

Original destinations are recovered as follows:

| Ingress | Primary source | Fallback |
| --- | --- | --- |
| TCP/IPv4 | `SO_ORIGINAL_DST` | Transparent socket `local_addr()` |
| TCP/IPv6 | `IP6T_SO_ORIGINAL_DST` | Transparent socket `local_addr()` |
| UDP | `IP_RECVORIGDSTADDR` / IPv6 original-destination cmsg | Guarded provenance rules described below |

Real TCP first validates accepted-FD ownership and uses that socket's immutable SYN handoff; missing or superseded proof closes the socket instead of selecting current tuple metadata. Ordinary UDP reads handoff metadata non-destructively against its captured incarnation and decision token. An owned `ControlPlaneRouting` result, or an eligible token-zero UDP flow without a handoff, can still use `Router::route_action`. Final `must` and `block` results cannot be overridden by Clash mode. Transparent DNS keeps its separate ownership boundary.

Port-53 controller versus raw-transport ownership follows the [ordered traffic-rule contract](../reference/routing.md#outbound-targets-and-must), including the malformed non-`must` UDP fallback.

Real transparent UDP53 requires valid per-packet `SO_RCVMARK` / `SOL_SOCKET` `SO_MARK` provenance and the current committed routing generation for both controller and raw ownership; a tuple handoff cannot substitute. Transparent TCP53 requires a SYN handoff. Only raw-`must` TCP additionally requires the current routing generation and pins the config, semantic group, and outbound runtime before raw I/O; non-`must` TCP retains controller query admission without that generation check. Missing required metadata or a failed required generation check rejects admission before I/O. Physical compatibility belongs to the [handoff ABI and UDP carrier](./datapath.md#map-inventory).

## Sniffing and flow initialization

TCP sniffing reads at most 4096 bytes and extracts TLS SNI or HTTP `Host`. The returned buffer is part of the flow state and is written to the selected outbound before relay starts, so sniffing consumes no application bytes. TCP sniffing is skipped for `dial_mode: ip`, a final direct/block or `must` handoff, or a TCP negative-cache hit. Three consecutive failures suppress the same destination/outbound signature for ten minutes; a successful sniff removes the negative entry.

UDP domain discovery decrypts QUIC v1/v2 Initial packets, reassembles CRYPTO fragments, and parses the TLS ClientHello SNI. Per-flow sessions expire after five seconds, inspect at most eight Initial packets, and cap the CRYPTO stream at 64 KiB. When the first ClientHello is fragmented, the initializer retains up to eight FIFO followers for at most 250 ms. Failed-DCID caches bound repeated non-QUIC or undecryptable work.

`dial_mode: domain` applies a DNS reality check to a sniffed TCP or QUIC name. An exact answer for the destination family is accepted; an answer only in the other family is retained for dual-stack compatibility. A same-family mismatch, lookup failure, or timeout discards the sniffed name and continues by IP.

The sniffers feed the canonical initializer and may resolve a staged decision, but they do not own verdicts or a separate offload path.

`connection/` is the canonical per-flow boundary for routing, sniffing, mode, and selection. Socket UDP ingress and NFQUEUE-owned payloads both reserve the same `UdpInitLease` in the same `UdpEndpointPool`; NFQUEUE has no second router, dialer, cloned packet, replay, or deliberate retransmission path. A staged flow computes one final outbound and mark before its token-checked terminal transition.

`TuplesKey` has an explicit three-byte `padding` field in its 40-byte `#[repr(C)]` layout. Every constructor must keep that field zero because the kernel hashes all 40 bytes; `build_tuples_key` zero-initializes the canonical key, and retirement rejects nonzero padding.

An authoritative URLTest setup failure retains one retry round over its latency-ordered top three. A Score-owned failure can try one different permitted leaf sequentially, excluding the failed identity before ranking even if its ordinary score remains highest. Score attempts share one absolute deadline; request-local recovery preserves the pinned generation, Selector choices and actual primary final-edge provenance. Typed refusal, local admission-capacity exhaustion, cancellation and shutdown remain terminal, including completed refusals found while draining a race. Application writes and established relays are never replayed.

- `src/sniffing.rs` handles TCP only: TLS SNI and HTTP Host (≤4096 bytes, with buffered bytes returned for forwarding). `parse_client_hello_body` is shared with the QUIC sniffer in `control/quic.rs`.

## UDP endpoint pipeline

### Destination provenance

`udp_ingress.rs` owns destination validation and bounded admission; `sockets.rs` owns syscall/cmsg decoding. Real transparent listeners require authoritative ORIGDST. Plain/mock listeners retain the following fallback rules; every path rejects invalid metadata before endpoint reservation:

1. A present, valid, specified ORIGDST cmsg is authoritative. An unspecified ORIGDST is invalid and cannot fall through to another source.
2. Without ORIGDST, an exact DNS query plus a specified `PKTINFO` destination forms `IP:53`.
3. Otherwise, only a non-wildcard listener bind can supply the destination.
4. Missing, malformed, duplicate, truncated, or unspecified metadata is dropped before slow-path reservation or payload retention.

UDP ingress captures the initializer epoch before any awaited validation. Raw UDP53 admission holds the `Config` read lock followed by the backend read lock; marked-direct admission first holds the Router read lock. It validates the committed routing generation and snapshots either the semantic group or the packet's immutable direct-mark table entry. Reservation and enqueue remain under the existing epoch gates. An incompatible ordinary/raw/group/direct-mark owner on the same tuple is rejected, not silently borrowed. Valid non-`must` DNS instead enters its separate query budgets. UDP53 never allocates ordinary conn-state or NFQUEUE decision tokens.

Reassembled [LAN DNS fragments](./nfqueue.md#fragmented-lan-dns) share this admission through NFQUEUE; work publication follows confirmed removal of the original queued packet.

Malformed controller-owned UDP53 retains compatible controller handoff facts for generic routing, but discards an incompatible terminal raw handoff together with its stale packet facts.

### Transport and transaction

Ordinary transports use `PacketTransport`; native handlers wrap a real socket
and tunnels frame packets directly. Source-shared protocols (`MultiTargetTransport`, including VLESS XUDP/Mux.Cool, Hysteria2 and TUIC) commit typed source attachments whose endpoint views share
one transport receiver. The control plane creates no loopback bridge.

Endpoint creation is transactional:

1. Reserve `(client, original destination)` as `Initializing`; the lease owns the first datagram, queue permits, slow-path permit, token, generation, and cancellation epoch.
2. Route, sniff, select, and prepare eligible transports. Create the transparent anyfrom reply socket before publication.
3. Select one candidate and commit only its `PreparedUdpTransport<T>` or source preparation; the fallible commit returns the selected `Arc<T>`/attachment while dropped losers roll back.
4. Spawn the endpoint driver and wait for its ready barrier.
5. Atomically replace the exact `Initializing` identity with `Ready` under the shared epoch fence.
6. Transfer the retained first packet, send it through the committed transport, and wait for acknowledgement.
7. Send sniff-retained fragments and untouched queue followers in FIFO order, then run steady send and receive paths.

Transparent UDP preparation starts after routing and selection and ends only
when the selected transport's protocol-state commit completes. Authoritative
and cold URLTest paths share one absolute `max(10s, 4 × connect_timeout)`
deadline across resolution, physical-dial admission, control negotiation,
stagger/full-capacity waits, and commit. Expiry starts no later candidate and
drains every started preparation before returning. Sniffing/routing precede
this boundary; reply-socket creation, publication, and packet I/O follow under
their existing transaction and I/O bounds. There is no automatic packet replay.

For source-shared protocols, `udp_endpoint/source.rs` indexes one
owner by reused runtime identity, normalized client, protocol/UDP path, and
`ActualPeer` or `RewriteTo(original destination)`. It owns one protocol
association, one receiver and multiple endpoint send views. The full `(client, destination)` endpoint map is
still canonical for routing, token, generation, and per-flow Score. Reply
classification never treats an occupied wrong-owner, `Initializing`, or
`Retiring` entry as foreign; only an absent `ActualPeer` key is eligible for
foreign delivery, without per-flow Score. Domain routes remain scoped to their
original destination. Late send/reply/removal callbacks revalidate owner,
token, generation, and endpoint identity before acting.
Source sharing does not merge kernel/NFQUEUE flow ownership: every canonical
endpoint keeps its own decision token, generation, terminal transition, and
five-tuple retirement fence.

Common source admission and joined shutdown remain enabled without `rprx`;
only the VLESS and VMess alternatives are feature-gated. Hy2/TUIC preserve the real reply
peer through bounded reassembly. Their QUIC send guard starts after source-gate
admission and stays with the driver until the final I/O outcome is classified.

Each transparent socket consumes at most eight datagrams per readiness turn with `recvmmsg`. Every slot retains independent ORIGDST, PKTINFO, and per-packet `SO_MARK` metadata, packets remain in kernel order, and malformed metadata drops only that slot. After a drained queue, the next wake starts with one slot. Any datagram received by that one-slot probe, or a batch of more than one datagram, reopens the eight-slot batch, avoiding setup cost on sparse traffic. The cap bounds scheduler fairness and payload storage to 512 KiB per socket, or 4 MiB across the eight sockets of both families (four per family) when both families are active. The listener loop only validates, reserves, and enqueues; it never awaits `PacketTransport` I/O. The endpoint driver owns all transport calls. First and steady sends use the transport's deadline: five seconds by default, or the QUIC path's SRTT-derived deadline. Timeout or failure may follow partial acceptance, so no datagram is replayed; packet-local congestion can drop that packet and continue, while terminal failures stop the affected flow/source.

SOCKS5 UDP keeps its TCP `UDP ASSOCIATE` control stream alive for the source association's lifetime and treats control EOF or unexpected control data as association failure. Its connected UDP socket sends to the physical server `BND.ADDR` relay, resolving a domain reply and replacing an unspecified address with the control peer IP. Each request header names its destination and each reply returns the real source from its header, with a domain source projected only to the captured name and port. `PacketTransport::relay_addr()` is the first destination, so the relay itself is never mistaken for the remote peer.

Replies use anyfrom sockets created inside `daens` and bound transparently to the packet's original destination. After transport peer validation, domain-target endpoints always reply from that original IP, port, and address family, even when remote DNS selects a different address. IP-target endpoints retain their original-destination socket. Ordinary flows and shared-source receivers share one process-wide cache of full-cone reply sockets, keyed by peer address, capped at seven sockets per endpoint of capacity, and pruned after a NAT timeout of idleness. A new peer past that cap closes the least recently used socket, and a primary socket that finds the descriptor budget full does the same, so foreign replies yield to new flows. Port-53 replies additionally share a per-family transparent socket and choose the exact source IP with `IP_PKTINFO` or `IPV6_PKTINFO`. Replying from the TPROXY listener would use the internal `dae0` source and is not valid. A reply from an alternate source has no exact `REDIRECT_TRACK` entry; `dae0_ingress` returns it to the client through the client-only `CLIENT_REPLY_TRACK` framing instead of host forwarding, so a restrictive forward policy does not drop it. Receiving such a reply never authorizes the client's own next packet to that source: `lan_egress` does not learn a reverse direction from packets arriving from `dae0`, and that packet takes the normal routing path.

Reload advances a cancellation epoch before waiting. Initializers capture that epoch and an incarnation generation; a cancellation that linearizes before `commit_ready` prevents publication. Reload drains `Initializing` leases and their retained resources. A successful compiled traffic-plan change retires direct `Ready` endpoints only when the old or new policy includes direct marks, so later traffic cannot reuse their old socket marks. No-op/unrelated reloads and routing changes with no direct marks in either policy preserve them. Every retirement, including its `Retiring` tombstone and acknowledgement, names the token and generation, so delayed work cannot remove a replacement mapping. Explicitly userspace-owned WAN UDP decisions, including marked `direct(must)`, retire their token-zero conn state, handoff and redirect track together under the tuple/reader fence; native LAN direct/offloaded decisions and newer nonzero tokens survive.

A compatible same-name raw-group `Ready` session may persist across reload. This does not extend initializer lifetime: `Initializing` never survives reload, and stale queued route metadata still fails admission after a compiled-policy publication.

For NFQUEUE ingress, `PendingUdpVerdicts` owns token/generation, phase, FIFO verdict guards and final direct mark. Admission takes owned `Bytes` for the one retained payload; direct/block completion hands the initializer to the kernel, while proxy transfers its identity into `Ready`. Commit ordering, deadlines and lifecycle belong to the [NFQUEUE protocol](./nfqueue.md#terminal-transitions).

## Queue and descriptor budgets

Each UDP flow retains at most 64 datagrams including its first packet. All flows share an exact 8 MiB payload-permit budget. Admission obtains per-flow slots and global byte permits before copying; FIFO saturation drops the newest datagram. NFQUEUE has a separate ingest actor bounded to 256 entries and 8 MiB of queued payload.

At startup, `honk-core` tries to raise the soft `RLIMIT_NOFILE`, snapshots the
active value once, and caps the budgeting input at 1,048,576. DNS sockets receive
a separate `min(transient_dials, 256)` partition, also bounded by the remaining
descriptors. VLESS capacity then uses `min(after_dns / 8, 8192)` before the
remaining budget determines UDP endpoint count. At the cap the fixed partition is:

| Owner | Capacity | Descriptor accounting |
| --- | ---: | ---: |
| Fixed/runtime reserve | 256 | 256 |
| Accepted TCP flows | 16,384 | 6 each = 98,304 |
| Retained TCP pool | 2048 | 1 each = 2048 |
| Transient outbound dials | 1024 | 1 each = 1024 |
| DNS-owned sockets | 256 | 1 credit per socket; endpoint network bootstrap reserves 2 (raw proxy-node resolver sockets are uncharged, see [DNS admission](./dns.md#resolution-pipeline)) |
| VLESS physical carriers | 8192 | 1 each = 8192 |
| UDP endpoints | 32,768 | 10 each = 327,680 |
| **Total** |  | **437,760** |

One UDP endpoint budgets a relay socket, a possible SOCKS5 control stream, and
eight reply sockets per endpoint of capacity: its eager primary plus up to seven
cached foreign peers shared across the pool. One TCP flow budgets the accepted
and outbound sockets plus two two-FD splice pipes. Smaller limits use the same
saturating partition; a zero VLESS-carrier result stays zero.

Startup also caps UDP endpoints at a quarter of effective memory (`min(MemTotal, visible cgroup v2 memory.max)` from the process leaf up to its matched cgroup2 mount point), budgeting 64 KiB per
endpoint: 8,192 at 2 GiB and the 32,768 hard cap from 8 GiB. A Shadowsocks shared
source measured about 35 KiB and each further destination about 11 KiB, so the
budget leaves room for transports with more per-flow state. The same effective
memory input also drives `dns_udp_queries`, `wireguard_memory`, and the XDP/TUN
capture memory budget: `(effective / 8).clamp(384 MiB, 4 GiB)`, capped by
`max(effective / 2, 64 MiB)` and by `effective`, with `384 MiB` when memory is
unreadable.

The process VLESS-carrier semaphore is shared by traffic generations and DNS
runtime forks. A carrier holds its permit during actual I/O through provisional,
active, draining, and idle lifecycle states, releasing it only when its task
tears down. This process gate, not a sum of per-node pool limits, is the
authoritative physical-FD bound. Exhaustion is a typed local capacity rejection
and is neutral to node health and Score.

The remaining headroom is deliberately unassigned: a high `RLIMIT_NOFILE` is
not proof of equivalent memory or scheduler capacity. TCP starts with a
descriptor-derived floor capped at 16,384 flows and may borrow idle non-TCP
headroom while retaining half the non-TCP budget as burst reserve, never
exceeding twice its floor. Existing flows are never cut, and the fixed reserve
protects control-plane descriptors.

Admission ceilings are distinct:

| Admission | Ceiling |
| --- | ---: |
| TCP flow permits | Descriptor-derived floor plus bounded borrowing of observed idle non-TCP headroom |
| VLESS physical carriers | Startup `min(after_dns / 8, 8192)` process gate |
| Cold non-DNS UDP slow path | `min(udp_endpoints, 256)` |
| UDP DNS client lifecycles | `min(1536, effective memory / 4 / 256 KiB)` process-wide, shared across reload |
| All controller DNS query lifecycles | 2,048 per generation, shared by TCP and UDP |
| DNS-owned sockets / endpoint network bootstrap | Separately backed process gate, at most 256 credits, shared across reload |
| DNS proxy stream / non-raw packet preparation | Conservative process-wide logical leases, at most the DNS socket limit; not an aggregate proxy FD bound |
| NFQUEUE ingest actor | 256 entries and 8 MiB |

Proxy carrier ownership remains separate; see [DNS admission](./dns.md#resolution-pipeline) for the query and socket admission contracts.

TCP accepts use the descriptor-derived flow budget, not a separate 256-entry ceiling. The [joined removal worker](./datapath.md#userspace-maintenance-and-accounting) serves TCP, UDP and expiry hints; UDP retains its 1024-message channel and deduplicating `removal_dirty` compensation. Exact tombstones are acknowledged only after owned I/O and backend retirement finish.

Transparent TCP waits for either IP-family listener to become readable before reserving a shared flow permit, then completes the accept with a nonblocking syscall. An idle listener therefore consumes no flow capacity, while connections that arrive at the limit remain in the kernel listen backlog. The `tcp` object in `/stats` exposes `activeFlows`, `limit`, and `capacity.rejected`; the latter counts accept-loop waits for a permit rather than drops after accept. Startup warns when the elastic ceiling is below 256; raise the service `RLIMIT_NOFILE` limit for gateway deployments.

## TCP relay and conn-state ownership

When both sides are plain `TcpStream`, `relay_splice` runs two concurrent `splice(2)` pumps. Each direction owns one nonblocking pipe of at most 64 KiB, so a full-duplex relay requests at most four pipe FDs and 128 KiB of pipe pages. EOF half-closes the opposite write side and lets the reverse direction drain.

The first splice in each direction is also a capability probe. `EINVAL`, `ENOSYS`, `EXDEV`, or policy denial (`EPERM`) before any byte has been staged permits a lossless userspace-copy fallback and sets a process-wide latch; later connections skip the probe. Pipe creation failure also happens before any byte moves, so only that connection copies and nothing is latched. Other errors, or an unsupported result after bytes have been staged, fail the relay rather than risk loss. Wrapped TLS or protocol streams use `relay_auto`, which always uses the select-based copy loop.

Unencrypted Vision TLS/REALITY carriers start in the copy loop. Once both directions are Direct and the connection has moved 256 KiB, the relay hands over where neither direction holds unwritten bytes: one direction at its read boundary, the other suspended in a read. It lends the carrier's TCP socket to the same bidirectional splice engine while still owning the Vision/TLS stack, and carrier pressure sampling continues on the lent socket. An unsupported probe or failed pipe creation moves no bytes, so the relay resumes the same Vision stream in the copy loop; each connection attempts the handover once. Both phases count into the connection counters, so statistics cover the whole connection and the first-response callback fires once.

The copy pumps flush bytes buffered by sniffing or protocol setup before reading
new input, and flush pending writes whenever input becomes idle. Each direction
starts with an 8 KiB buffer. The first read that fills it marks a bulk flow, and
that direction then uses a 65,535-byte buffer. Saturated reads therefore fit one
maximum AnyTLS frame instead of fragmenting into 8 KiB writes or leaving a
one-byte tail; only the first frame is small. Expanded directions shrink in place to 8 KiB
after 60–120 s with no reads and writes flushed (re-expanding on a full read) and drop the
buffer on EOF before drain; idle and chatty flows settle at 16 KiB, not 128 KiB. Embedded bare TUN
pre-reserves `COPY_BUFFER_BASE = 24 KiB` upfront and funds `Buffer` (8 KiB → 65,535 B) and `TlsBatch`
(per-chunk beyond 2 base slots) upgrades incrementally from `MemoryBudget`, staying at 8 KiB or
already-funded slots on OOM and refunding on idle shrink. Buffering never
requires the application to send another request or close before its current request leaves.

The copy relay starts a 30-second idle window at the first source EOF, before the final flush and write-side shutdown. It samples copy progress every 100 ms but measures idle time with a monotonic clock. If polling is delayed past the deadline, the next poll ends the drain unless it observes a nonempty read or a destination-accepted write. Either renews the window; activity inside a pending transport flush does not. On expiry the totals include only destination-accepted bytes, and cleanup does not wait again for graceful shutdown. Native splice uses the same clock after half-close. Only new bytes accepted by the surviving direction's destination socket renew its window.

A client that disappears without FIN or RST is bounded separately: the TPROXY TCP listeners enable TCP keepalive (3600 s idle, 15 s interval, 4 probes) and accepted sockets inherit it. A silent client ends its relay after about an hour; a live idle client answers the probes, so long idle connections stay open. Its error is a client-side `TimedOut`, or `HostUnreachable`/`NetworkUnreachable` when the kernel had a pending ICMP/ARP soft error; all settle Score as cancellation.

An accepted TCP FD must carry a proven original SYN binding, written by `honk_tcp_passive` when the handshake completed, before tuple routing, pinning or cleanup authority. Its immutable handoff and incarnation must agree with current conn/handoff/redirect ownership. Missing or superseded proof closes the socket without deleting current tuple state. Admission retains both its tuple-local `TcpFlowPins` reference and an exact `TCP_LIVE_PINS` incarnation under the same backend read guard as validation. Kernel Closing/redirect age checks consult only that incarnation's native pin; a live idle or half-closed owner can resume without timer-synthesized timestamps. A newer SYN does not inherit the old pin.

Janitor collection excludes pinned TCP before spending its candidate budget and rechecks current pins under backend write ownership. The child's socket storage retains its own proof independently of janitor state. Retirement uses the guard's captured incarnation, never the tuple's later occupant.

After I/O completes, the joined retirement worker owns admitted TCP retirement, its socket, tracker/close completion and outbound statistics guard even if the waiter is cancelled. Its `FlowPin` releases both local and exact native pins under the same backend write guard before checking external owners; a release failure cannot acknowledge cleanup. A flow that is already closing keeps its conn, redirect and handoff entries, so the peer's final ACK still reaches the closing socket; the worker retires it again 12 seconds later if it has expired by then, and the janitor covers the rest. Cancellation before admission drops the native pin synchronously and leaves physical tuple reclamation to the atomic janitor, without claiming confirmation. The control plane's `RetirementPort` routes native Drop errors to the current worker epoch's critical channel and receives the hint receiver back through the joined worker handle. Worker and janitor shutdown join admitted work beyond warnings rather than aborting it.

Ordinary UDP captures validated `UdpFlowOwner` (token and optional nonzero kernel incarnation) only at cold admission, before async preparation, and retains it through initializer, endpoint and tombstone; Ready enqueue adds no backend lookup. Token-zero UDP with either port 53 and malformed destination-53 fallback stay stateless; source-port-53 transport is not controller DNS, and model execution claims no native proof. A hint/janitor request that actually deletes the conn retires only its matching client/destination/incarnation endpoint through tombstone and acknowledgement, including partial deletion before a batch error. Auxiliary-only, `Missing` or `Superseded` results, foreign incarnations, stateless endpoints and identity-less owners do not authorize retirement.

Cold NFQUEUE cell reconstruction retains its conn-state snapshot and invokes backend-owned UDP admission validation under the same read guard. Unresolved retirement ownership or an invalid allocator-domain identity cannot reconstruct an ActiveDirect acceptance; already admitted fast followers keep their existing no-lookup path.

After a real relay completes, the TCP owner settles its actual Score outcome and relay-error statistics once before propagating any retirement failure. Successful relay evidence is not changed to cancellation by failed retirement. TCP pool replenishment still requires both relay success and confirmed retirement; intentional cancellation retains its separate neutral path.

`splice.rs`: `relay_splice` uses bidirectional zero-copy `splice(2)` and half-close propagation between plain `TcpStream`s. The first splice in each direction probes capability. EINVAL/ENOSYS/EXDEV/EPERM before any bytes are staged trigger lossless copy fallback and set the process-wide latch. Pipe creation failure falls back to copying without setting the latch. **Never restore unidirectional splice**, which caused timeouts.

`relay_auto` copies TLS or protocol-wrapped streams in userspace. A Direct Vision carrier can lend its socket to the same bidirectional splice engine. UDP uses `UdpEndpointPool`.

## Reload and runtime generations

`NetworkChanged` cuts the captured pool's bootstrap epoch before ECS discovery and the current pool's epoch under the reload lock, including retries and rejected changes, resets Score v2 backoff, and invalidates host `NetworkResolver` 30 s TTL entries. It does not flush client answers. Embedded network flush cuts the epoch before awaiting outbound retirement. Transport drain cuts it again before joining builders or waiting for idle. The O(1) increment detaches both cached addresses and in-flight loads; the data path reclaims the old table. A new pool never inherits results from an old lease.

SIGHUP uses an attempt-local diagnostic list. Load and operator-validation warnings are reported once on either outcome; a rejected attempt reports one redacted cause and never reaches runtime publication. Attempt reporting does not replace active runtime state or introduce a last-failed-attempt cache.

The common reload transaction normalizes the candidate's effective NFQUEUE value before fingerprint/no-op and restart checks, preserving any recorded early or late pre-admission startup downgrade. Native pre-write checks and full validation share that restart policy without rewriting requested source intent; see the [startup exception](../reference/global.md) and [native configuration API](../reference/api.md).

`apply_runtime_config` first builds the replacement router, group manager, outbound registry, DNS runtime, and routing plan without mutating live state. Commit ordering is:

1. Fence NFQUEUE readiness and complete the synchronous kernel grace barrier.
2. Reject new transparent admission.
3. Cancel correlator cells and token-bound originals, advance the UDP initializer epoch, drain `Initializing` leases, wait for the correlator and admitted commit-pump work to become empty, and drain exact endpoint retirements.
4. Under the publication guards below, call `EbpfBackend::publish_routing_plan(&plan, learned_domains)` when the compiled plan or learned facts changed, or datapath health requires recovery. The backend stages the inactive slot's generation-owned facts and generated functions and switches `ROUTING_POLICY_ROOT` last. A native explicit activation then rebinds the runtime mode by target ID using the already-owned backend, before publishing the replacement registry, DNS pointer, router, config, groups and projection. A post-root mode publication failure commits the new generation as degraded and leaves admission fenced.
   Node health registrations, the group idle-probe table, and custom group check URLs are published under the publication guards with the runtime registry. After releasing those guards, wake newly fixed probe targets, retire the old generation, and replace its UDP and Selector warm coordinators. A committed-degraded generation still completes these steps; only admission remains fenced.
   Stopping a warm coordinator cancels retention-reconciliation waits that could depend on the other coordinator; dispatched child work is still aborted and joined before the coordinator exits. QUIC warm release and terminal close serialize on the client slot, including with native task ownership disabled; cancellation leaves the client available to terminal close.
5. Reopen pending admission and NFQUEUE last. Rule-derived feature bits live in the policy descriptor, not a separately published static-flags map.

`control/reload/transaction.rs` holds `reload_lock` around candidate preparation and commit. The changed-generation publication takes `router` → `config` → `datapath_flags.publication()` (native explicit source activation only) → `ebpf`, then the DNS projection-publication guard → `group_manager` → `outbound_id_map` → `active_routing_plan` → `runtime_registry`. Within those guards, the provider's DNS publication guard is acquired after backend staging and immediately before registry authority replacement, and remains held through the existing DNS pointer commit. Backend staging therefore does not hold provider admission, while registry transfer, callback installation and Score authority publication remain fenced from new old-generation DNS admissions. Native no-op activation takes `config` → flags publication → `ebpf`, without a router replacement. `mode.rs` standalone mode/fence updates take the flags mutex → `ebpf`; `rebind_for_activation` takes neither again and performs no await. NFQUEUE fence/reopen runs outside the router/config publication guards. This records existing lock edges, not permission to add new ones; changes remain subject to CONTRIBUTING §2/§11 and human review.

The Rust `reload_group_manager()` API refuses a partial rebuild if either the published or requested groups contain an `exit`. Pass the candidate directly to `reload_runtime_config` or use SIGHUP; do not overwrite the active config first. The full transaction publishes group health and DNS together, while admitted DNS queries keep their original generation.

Full reload takes the registration write lock under the runtime registry and provider publication guards. A standalone group rebuild takes it under the group manager write lock, after releasing the registry read lock. Clash delay completion checks the physical runtime and registration in that order; it releases both locks before notifying health listeners and rechecks authority before feedback. URLTest reselection also requires the original manager to remain published.

`RoutingPushPlan::compile` is the only userspace lowering path; there is no caller-selected slot or separate domain-publication handshake. The `routing_policy.rs` ABI is `RoutingInput` 128 bytes, `RoutingDecision` 24 bytes, and `RoutingPolicyDescriptor` 24 bytes. Real eBPF requires Linux 6.12+; generated process-name matching checks `pname_len` before fixed-offset reads for the 6.12 verifier. Loaded routing slots must expose the current output layout in BTF.

Pre-commit failures leave the active code and facts intact. After a fenced publication rejection, the controller restores group connectivity and reopens the old generation. A failed connectivity restoration keeps admission rejected. Once the root has switched, the new generation is committed; a subsequent NFQUEUE-reopen failure keeps that generation published but admission fenced until a later successful reload repairs it.

Candidate construction reuses the immutable userspace `Router` and compiled DNS router only when their routing inputs and content fingerprints are unchanged. Hosts and referenced geo assets are fingerprinted before parsing; changed content forces a replacement. Native routing publication is skipped only when the complete `RoutingPushPlan` and learned-domain projection bytes are unchanged; datapath health still forces recovery publication.

`control/reload/dns.rs` owns hosts/policy preparation, DNS router/hosts reuse, and candidate forwarder construction; `transaction.rs` retains generation binding, publication locks, fences, and retirement ordering.

Compiled-routing publication has a [process-lifetime ceiling](./routing.md#synchronous-slots-and-atomic-publication), separate from DNS runtime generations. Publication can reject queued UDP53 and raw-`must` TCP53 metadata under the admission rules above; already admitted DNS queries retain their generation leases.

`DnsServiceProvider` is the coherent DNS-generation pointer. A request lease retains its generation's forwarder, projection, transport pools, and outbound runtime until retirement. The outbound registry is also generation-owned: unchanged node runtimes transfer only at the commit point, the old registry marks those runtimes as moved, and then begins graceful retirement. Existing streams and `Ready` UDP endpoints keep their references while old reusable pools stop accepting new work and drain.

Selector and UDP warm ownership stay generation-bound; see [warm-up ownership](./groups.md#warm-up-and-ownership).

`DrainTracker` is the process-wide accepted-flow gate. Reload and shutdown set reject-new; the shutdown-only [business-connection grace](../reference/global.md#shutdown) does not change reload retirement.

- `src/mode.rs`: `DatapathFlagsHandle` serializes `ModeState` and `DATAPATH_FLAGS_MAP` under one async mutex. Initialize/mode/GLOBAL/static updates compose with NFQUEUE fence/reopen/disable so an API update cannot republish ready during reload. Fence completion follows READY=false, successful synchronous kernel grace, and fenced removal of undelivered Preparing/Pending/Aborted state.

### Restart-required changes

The current process-scoped consumers reject a SIGHUP reload when any of these values changes:

| Area | Restart-required fields |
| --- | --- |
| Listener/datapath | `global.tproxy_port`, `global.tproxy_mark`, `global.tproxy_port_protect`, `global.pprof_port`, `global.so_mark_from_dae`, `global.lan_interface`, `global.wan_interface`, `global.auto_config_kernel_parameter` |
| Capture device | Backend, canonical TUN setup (all `tun` values), XDP interface/zone setup, effective XSK mode, effective worker count, and effective DNS projection; polling policy/calibration retain their separate reloadable contract |
| Process state | `global.log_level`, `global.log_file` (resolved destination), `global.data_dir`, `global.store_subscribe`, `global.syslog_addr`, `global.syslog_dns_enabled`, `global.syslog_cee_enabled`, `global.syslog_hostname`, `global.syslog_app_name` |
| DNS listener | Semantic `dns.bind` endpoint or transport change, or effective `dns.cache.size` |
| Clash API | `experimental.clash_api.external_controller`, `external_ui`, `secret`, `default_mode`; effective `assets.ui.url` and `assets.ui.route` |
| Native API | Any `experimental.native_api` change except the geodata download URLs and route; `assets.geodata.auto_update`, `assets.geodata.cron`, `assets.geodata.checksum` |
| Persistence | `experimental.cache_file.enabled`, `store_dns` |
| NFQUEUE | `global.nfqueue_enable`, except after a recorded pre-admission startup downgrade ([exception](../reference/global.md)) |
| Health probes and TLS | `global.check_interval`, the effective first `global.tcp_check_url`, `global.tcp_check_http_method` when HTTP probing is enabled, the selected `global.udp_check_dns` target, or a native TLS/uTLS mode change ([health-check reload semantics](../reference/global.md#reloading-health-checks-and-tls-mode)) |

The effective UI and geodata settings include the fallback from `assets.route`; changing that fallback requires restart when it changes the startup-owned UI download route. A changed geodata URL or route applies on reload: publication updates the stored geodata settings in memory, and a blocking task then writes them to the state db. `assets.subscription` defaults and individual subscription options are handled by subscription reconciliation.

TUN startup, SIGHUP and native offline/save use the same runtime-policy validator. `same_device_setup` compares the backend, the whole canonical `TunConfig` (including `host_facts` and `queues`), and XDP's effective setup; effective changes require restart. Omitted and explicit false are equal, as are omitted MTU and 1500. Policy updates retain the FD and scopes; rejected candidates preserve the active generation. Semantic `dns.bind` changes remain restart-required.

Semantic comparison of `dns.bind` uses the parsed bind endpoint when both old and new values parse, so spelling-only changes that describe the same endpoint do not force a restart.

`EbpfBackend`: token/state inspection, `commit_udp_decision(key, token, transition)`, token-checked abort/removal, kernel staging quiescence, rollback-compatible persistent allocator validation/status/reset, routing/map operations. The 12-byte pin stores full raw token in `next`: two-bit generation + 28-bit sequence; startup never rewrites it. Reset only after fencing/draining staging, with the candidate, and every higher generation through 3, absent from live conn-state/handoff/redirect/retirement-fence maps. This suffix must be empty because rolled-back legacy allocators advance monotonically from reset.

## Subscription orchestration

With `global.store_subscribe`, validated raw responses live in the fixed state db's `subscription_body` table (`<data_dir>/state/honk.db`), keyed by the request URL, configured user-agent override and ordered headers. Writes replace the complete body in one SQLite transaction, bounded to 8 MiB per body and 32 MiB total. Startup imports enabled bodies once from the first private legacy `.sub` directory found under `<data_dir>`, `/var/share/honk` or CWD; existing rows win, copied files and temporary files are removed, and unimported bodies remain for a later eligible start. Detailed migration and failure rules are in the [subscription reference](../reference/subscription.md#fetch-persistence-and-recovery).

Startup parses stored bodies before starting network refresh. A valid non-empty restore immediately supplies nodes and removes that subscription from the five-second first-fetch wait. Only direct subscriptions without a valid restore enter this shared grace; routed fetches wait for routing readiness, not for startup. Network refresh continues in the background afterward.

`ControlPlane::run` takes ownership of the control-command receiver on its first poll, before awaiting startup work. Returning or dropping that started future closes the channel even if listener startup fails, so subscription deliveries blocked on a full queue are released before the caller waits for supervisor shutdown.

On `SIGHUP`, subscription IDs are stabilized by fetch identity (URL + configured User-Agent + headers) and active subscription nodes are carried into the candidate config; SIGHUP does not restore cached bodies. Network, parse, or no-usable-node failures keep active nodes and do not replace the last valid body. A persistence failure is non-fatal: validated nodes may still be merged, while the previous stored body remains available. Periodic and immediate refreshes use the same serialized runtime-publication path, and subscription nodes are never written back to the config file.

Body acceptance and runtime publication are reported separately. A collection-admission rejection emits one redacted diagnostic and retains the active generation; it does not roll back an already stored body.

- `src/subscription.rs` owns fetching and parsing; `subscription/store.rs` owns SQLite raw-body persistence and the FD-relative legacy import. `subscription/supervisor.rs` owns authorization and in-flight work; `supervisor/schedule.rs` owns provider timing, and `supervisor/startup.rs` restores cached bodies with the direct-only shared five-second startup grace. Startup and steady-state share one supervisor state. In-flight work retains its captured revision and publication acknowledgement independently of replacement scheduling; pause/shutdown joins it, rather than reconciliation discarding a possibly committed reply.
- Daemon fetch/restore and `honk-tool sub` local files share body detection. Simple/Custom accept BOM, wrapped standard/URL-safe Base64, raw share links, Clash YAML/JSON, SIP008, sing-box JSON, Surge/Surfboard/Loon/Quantumult X records. `src/subscription/json.rs` and `records.rs` normalize foreign records; `clash.rs` constructs/validates typed nodes. Never import full-profile routing/DNS/groups. Native JSON preserves Unicode surrogate-pair names. Skip unsupported nodes, retain first usable duplicate identity, preserve active subscriptions on empty results. Imported Trojan/AnyTLS/QUIC require TLS, never silent plaintext.
  Clash and sing-box TCP ALPN normalize to the shared TLS model, not TUIC's QUIC field. Shared-builder skip warnings expose only a one-based proxy index and static rejection reason, never raw node records or credentials.

## Native observation API

The independent, opt-in `native-api` feature supplies a default-off listener that binds before control-plane admission when enabled. Build it with `--features native-api` or `native-ui`; the full and `-native-api` release artifacts include it. Its optional phase watch reports running only after admission opens, and draining before shutdown fencing. The existing health handle can refine running to degraded. Reads hold the config publication barrier through generation and health observation without changing publication lock order. HTTP availability is not datapath health.

`native_api/server.rs` owns its listener, 64-connection JoinSet, one 1-second sampler and native tracker consumer through joined shutdown. The header budget is five seconds. The 30-second read-idle deadline applies only while no request is in flight on that connection; a request is in flight from the end of its body until its response resolves. Stalled writes have an independent 30-second deadline. Healthy SSE and slow handlers can therefore outlive 30 seconds. Accept errors are logged and retried, backing off 100 ms on EMFILE/ENFILE/ENOBUFS/ENOMEM; a failed connection task is logged, never fatal to the server. Shutdown has one five-second HTTP connection grace budget, followed by the actual join of any admitted blocking credential job. `crate::observe` (`observe.rs` `Observation`, flows, rules, catalog identity, `DnsRecorder`) retains process identity and bounded engine-side stores independently of clients; `native_api` holds only the HTTP projection. Observation hooks compile in every build; recording depends on an attached recorder, not on the `native-api` feature. Actual TCP/UDP/DNS producer hooks capture immutable source evidence; accepted publication emits generation events under existing barriers. Per-flow completeness describes the captured execution frontier, independently of lifecycle and global coverage. Native-only final handoffs still avoid legacy rule recomputation. Traffic/memory histories share the sampler and skip missed ticks, retaining at most 3600 points/3600 seconds for traffic and 600 points/600 seconds for memory; unreadable RSS/cgroup fields remain null. Backend-owned datapath observations are partial, never full kernel transparency or kernel-memory accounting.

`native_api/handlers.rs` registers each resource's methods once; the shared security boundary still precedes method and resource validation. `observe/flows/record.rs` owns typed summaries, inputs and evidence steps; retention counts owned heap capacity, snapshots and the bounded kernel-dictionary reservation, and JSON projection stays at the wire boundary. Core lifecycle and mode commands return typed outcomes rather than HTTP errors or JSON.

`observe/flows/producer.rs` owns FlowGuard updates and generic selection evidence shared by TCP/UDP and DNS. DNS wire input models live with the other records; `observe/flows/dns.rs` retains only its lookup/catalog scopes and DNS-specific capture. `auth.rs` owns sessions, bounded admission and one tracked blocking job; its storage child publishes short-lived credential state without holding that state lock across KDF or SQL.

`native_api/events/http.rs` owns event query/cursor parsing, Accept negotiation and HTTP stream responses shared with logs; replay, signing, subscriptions and frame-budget accounting remain in `native_api/events.rs`.

`control/connection/observation.rs` owns TCP/UDP evidence assembly from captured handoff, route, selection and transport facts. Connection orchestration does not construct wire records or re-evaluate current configuration for historical evidence; disabled recording avoids capture allocation, and exact connection closure remains independent of recording.

`DnsRecorder` owns the concrete client DNS history in `observe/dns/history.rs`; recording epochs, ingress admission and byte/count eviction stay in the engine. `native_api/dns/log.rs` reads one lock-held view for cursor-bound filtering, listener-secret masking and whole-record JSON pages.

`observe/flows/dns.rs` and the outbound flow observer bind actual lookup, attempt and generation identities across scoped and retained work. Session attachment and logical-open/readiness retries remain distinct from new physical connections and protocol confirmation. Optional async scopes borrow caller-pinned operations rather than copying large future states; pins stay within the operation's ownership/drop boundary. Kernel evidence uses immutable compiled dictionaries and packet-bound witnesses; UDP receive priority uses native ancillary metadata or a receiver-owned fallback with exact syscall/batch alignment. Loss changes evidence, never routing or packet delivery.

TCP copy reads and successful splice writes increment the existing per-outbound atomics live; accepted sniff-prefix writes are counted once, including partial failures. Closing or cancelling a relay never adds its totals again. The same counters serve existing statistics and native sampling; UDP's per-packet accounting remains unchanged. Wire contract, limits and unknown fields: [API reference](../reference/api.md#native-api).

For a captured `.dae` startup, `configuration/accepted.rs` owns the accepted source snapshot and publication fences; `native_api/config.rs` supplies permission and HTTP projections. The native coordinator serializes source writes and API/SIGHUP loading before disk parsing, while `configuration::Activation` owns the common reload/reply/subscription-reconciliation sequence for both native and nonnative callers. The daemon, not HTTP, owns admitted work; the shared operation store also serves probes, provider refresh, group updates and lifecycle requests. Offline validation reads authorized local dependencies without network, filesystem mutation, workers or publication. Source PUT validates the overlay, rechecks disk hashes/dependencies, then replaces and syncs before 202. Restricted Group PATCH checks accepted revision before writing and again under the reload lock before activation. A racing publication can reject activation after replacement (`written:true,committed:false`); neither this nor post-rename sync failure rolls back files. No-op may accept comments without a new generation; committed-degraded retains the new generation while reporting failure. Native file settings/credentials still require local edits and restart.

`native_api/config/http.rs` owns the source HTTP adapters. Database recording stays with the coordinator through an awaited blocking promotion, including HTTP cancellation and shutdown; pending accepted sources are not falsely labeled as the old durable revision.

Selector publication captures its revision, selection and exact connection owners
under the reload guard, then releases that guard before awaiting transport/driver
close completion. The control command remains serialized and reports its captured
outcome; a CQ-held close must not retain a publication lock needed by shutdown.

Main-source create/delete uses the same coordinator, parser spans, revision fence and reload reply, but waits for actual activation before returning 201/200. The subscription supervisor owns identity-bound initial deferrals, and all offline admission carries those exclusions plus the effective runtime data directory. Geodata work stages and validates all assets before FD-relative replacement; a transient immutable `SourceUpdate.geo_sources` feeds both reload paths and is dropped from accepted source metadata afterward. Retained Router/DnsRouter metadata describes actual loaded bytes; observation takes router before config and never rereads disk. Partial file replacement and committed degradation remain explicit, not rollback.

The staged writer returns the retained installed-file descriptor and its durability outcome. Geodata advances from pending staged files to installed guards without reopening files to reconstruct ownership; namespace, inode and content rechecks still fence external edits, and a visible but undurable replacement remains explicitly reported.

Activation execution returns one typed completion for separate operation, management and SIGHUP projections. Creation replies retain the committed resource representation before the coordinator accepts another mutation. Source metadata is prepared before the config writer and checked against its captured revision/generation at publication. Pre-rename dependency recapture binds each logical reader to its canonical target and bytes: ordered hosts/ECH references, subscription declaration positions and geodata kinds. It rediscovers source/glob and dependency selection without recompiling an unchanged admitted candidate; swapping two readers' targets is still a conflict.

Typed probes pin config/group/registry ownership, resolved addresses and measurement dimensions before network attempts, within fixed job/member/rate/deadline bounds. Provider status is supplied by the subscription supervisor, and refresh success waits for authorized runtime publication. Rule dictionaries and resolve-none simulations pin router/config/generation together; parser source spans provide editor locations with entry-relative display paths, which grant no filesystem authority. Native logs capture audited structured fields rather than formatted console/Clash text. Logs and native events resume with ready → replay → live. One settings owner validates a full merge before changing any recorder; accepted explicit activation resets overrides, whereas provider/network refresh preserves them.

Automatic diagnostic recording uses independent demands owned by `native_api/settings.rs`: a successful flow GET or explicit flow-event kind/`flow_id` enables flows; a logs stream enables logs; a successful DNS-log GET enables DNS logging. Ordinary events retain their own attachment but enable none of these three recorders. Admission failure and ordinary API/validation requests add no diagnostic demand. Each stream lease releases exactly the set it acquired; each recorder has its own 60-second last-demand grace, so unrelated reads/streams do not renew it. Configuration permission and explicit runtime On/Off remain authoritative, and explicit activation resets overrides while provider/network refresh preserves them.

The existing native sampler reconciles effective flow demand through `DatapathFlagsHandle`, which preserves mode/NFQUEUE bits and commits trace admission only after the backend write succeeds. It rechecks demand after waiting for backend ownership and reconciles once more after sampler shutdown; there is no new writer, timer or routing recompilation. The kernel uses one invocation-local flags snapshot for optional witness production, while retained captures and the actual routing decision remain independent of later demand changes.

Probe preparation consumes a captured plan into concrete-address attempts or explicit unavailable-family results. Its DNS-owned resolver retains the generation and canonical accepted-positive answer eligibility; a terminal packet refusal rejects the whole preparation even if a sibling family has an address. Health tickets are captured under the same publication guards as the probe configuration.

Native cold/warm HTTP probes share dial/TLS/ALPN and H1/H2 exchanges with URLTest. Native retains one outer deadline and no Score feedback; legacy callers retain per-phase budgets. Joined ephemeral cleanup returns a typed result: a private child panic fails the operation and future pause acknowledgement while retaining completed measurement evidence; intentional cancellation does not fabricate unhealthy samples.

### Runtime teardown

`control/lifecycle/teardown.rs` owns shared network cleanup with or without a listener epoch, including partial startup. Standalone DNS supervisors retain failures from already-reaped children and propagate them through joined teardown; intentional shutdown cancellation is neutral, but an owner panic fails teardown.

Network maintenance belongs to `RuntimeEpoch`. The cache delay writer is process-owned and is joined only at terminal shutdown.

TUN retains the FD, driver, watcher and blackhole containment until its original packet supervisor returns the real joined plane/result. It withdraws capture routes before abort/drain; ordinary confirmed stop removes P+4, then remaining owned routing resources and receipt. Failure or ambiguous cleanup preserves guards/rules/receipt and reports failure. Driver Drop only returns driving rights, never acknowledges join or netlink deletion; cancellation must keep the original runtime alive for cleanup. See [TUN stop and failure custody](./datapath.md#stop-and-failure-custody).

Shutdown's optional [business-connection grace](../reference/global.md#shutdown) precedes joined teardown. Cleanup/fence ambiguity is fatal. Generic cleanup/join stages use the 10-second `STAGE_TIMEOUT`; timed-out joined async tasks are aborted and teardown reports failure. `control/cache.rs::StateTick` is an exception: after ten seconds it warns and continues joining the actual maintenance task, including its in-flight blocking SQLite write, without aborting it. A cancelled join leaves the handle with the owner for another wait; dropping the owner signals stop while the outer task retains its blocking write. Total shutdown can therefore exceed ten seconds. A panicking TCP connection task is logged and reaped; it does not stop the engine. Mock operation success does not establish real-kernel forwarding correctness.

The health-check owner also waits for its real drain, including health-owned blocking resolver jobs, after its five-second deadline, then returns the deadline error. A child failure observed during that late cleanup takes precedence over the deadline error.

When native is enabled, the engine and Clash share one transient mode/target/origin owner: startup selects Rule; accepted explicit activation (including no-op) resets settings but preserves the mode unless the Global target ID no longer exists. A missing ID clears the target and restores Rule. Provider/network refresh preserves both mode and settings. A backend mode publication failure retains previous mode/source: before commit it rejects activation; after routing commit it reports committed-degraded and fences admission. Settings still reset at accepted commit. A provider refresh that removes the Global target fails closed. With native disabled, existing Clash cached/default mode behavior is unchanged. `GET/PUT /api/v1/x-honk/runtime/mode` exposes this shared typed mode and target directly.

## Clash API and cache DB

The optional Clash-compatible axum server is a userspace view and mutation surface over shared engine handles; endpoint details are in the [API reference](../reference/api.md). Connection tracking starts when an API binds or any group enables `interrupt_connections`; exact transport closure also works without a dashboard. Selector writes serialize with accepted manager replacement, write both networks from Clash and display TCP. Runtime cache tables live in the fixed state db `<data_dir>/state/honk.db`; old `cache_file.path` and `cache_id` only select a one-time legacy `cache.db` import, not the live database location. On upgrade, omitting `cache_file.enabled` retains Selector choices and delay samples by default; `true` additionally enables mode/GLOBAL and, with `store_dns`, DNS answers, while `false` disables that cache persistence. Mode persists only with native disabled. The directory lock remains held for the lifetime of every owned SQLite connection, including the cache writer's connection through thread exit. See the [experimental reference](../reference/experimental.md).

- `src/stats.rs`: `StatsManager` owns the fixed allocation-free `GET /stats` UDP schema. `udp.nfqueue` includes listener/correlator counts, actor depth/queued bytes/oldest age, current queue depth, process-lifetime kernel drops accumulated across hard rebinds, explicit latest-read availability and cumulative read errors, held/peak guard gauges, effective receive-buffer size, terminal verdicts, token exhaustion/rotation, verdict errors, and `receiptToVerdict`. The latency is listener receipt-to-successful-verdict, not kernel queue residence. Top-level `warm.sessions` reports retained `anytls` and `vless` pool sessions plus per-protocol QUIC clients.
- `src/clash_api.rs` + `clash_api/{logs,doh,ui}.rs`: Clash REST/WS API and external UI. Missing/empty UI directories trigger background downloads; URL/detour precedence is in [Configuration](../configuration.md). `GET /stats` returns userspace, not eBPF `OUTBOUND_STATS`, including authenticated `/stats.score.groups[]` entries with `name`, TCP/UDP reason counters, `verification`, and `budget`. Mode/GLOBAL mutations use `DatapathFlagsHandle`, atomically composing reload fencing with latest mode/static bits; Selector mutations use the group manager. Score groups retain `type: "url_test"`, show the current aggregate TCP winner in `now`, and reject `PUT /proxies/{name}`. Score cells and private target data are never returned.
- Lazy connection metadata tracking starts on successful Clash API bind or any `interrupt_connections` group. API shutdown removes only its consumer; group-driven interruption continues.


## Related docs

- [Datapath design](./datapath.md)
- [Routing design](./routing.md)
- [NFQUEUE design](./nfqueue.md)
- [Outbound design](./outbound.md)
- [Group design](./groups.md)
