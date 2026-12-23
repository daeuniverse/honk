# Changelog

This changelog follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Entries live in [changes/](changes/) until release.

## [0.1.0-beta.8] - 2026-12-24

### Added

- Embedded packet endpoints support configuration reloads and runtime controls. The Native API reports userspace datapath admission and routing status and can switch between rule, direct and global modes with a pinned group or node. (#483)
- Native clients can manage chain nodes, edit group names, exits and direct membership, update subscriptions and export share links for supported proxy nodes. (#483)
- Configuration exports support a credential-bearing archive, and stored revisions expose their source files and an editable name. (#483)
- Traffic history extends to one hour with per-window peaks and the state database retains 90 days of hourly usage. Native clients can also read per-rule byte counts, connection owner UIDs when available and Score group verification coverage. (#483)
- Embedded bare TUN fits 24–32 MiB memory budgets with 15-second orphan `FIN_WAIT_2` expiry, incrementally funded copy and receive-batch buffers (with 10-second idle shrink and GRO slab release), output-only `ENOBUFS` write-pressure backoff exposed via `x-honk.tun_write_pressure_drops`, hot per-app routing swaps, and 0 Hz idle maintenance loops. All accounted netstack instances (`Stack::new_accounted`: XDP, standalone TUN, and bare TUN) now evict the oldest non-exhausted `TIME_WAIT` tombstone in O(1) under slot pressure. (#641)
- Embedded engines support symlinked configuration directories, standby/recovery activation distinguishing missing revisions from diagnostics and runtime failures, AAAA suppression for tunnel clients, `AppDirect` UDP/53 and TCP/53 forwarding to physical fallback DNS (refusing non-53 virtual-DNS traffic locally), non-blocking usage flushes across tunnel stops, and geodata cancellation on stop. (#641)
- Host `NetworkResolver` supplies a 30-second minimum TTL via `bootstrap::resolve_records` for `UpstreamPool::AddrCache`, network changes reset Score v2 backoff and fence stale UDP dials, and socket-protection refusals classify as health-neutral `LocalRefusal::SocketProtection` while preserving IPv4 fallback under `disable_ipv6`. (#641)
- Native API v2 adds main-source group creation (`POST /groups`), conditional source creation with `include_in` (`POST /config/sources`), read-only share-link preview (`POST /api/v1/x-honk/nodes/preview`), explicit egress IP lookup (`POST /api/v1/x-honk/exit-ip` over hardcoded Cloudflare HTTPS endpoints), DNS stats and effective upstream listings (`dns/stats`, `dns/upstreams`), `usage?days=1..=90` with userspace connection counts, and exhaustive full validation with candidate diff and compatibility diagnostics. (#641)
- Native configuration management preserves named revisions and restored active heads during pruning, streams `GET /config/revisions` metadata without copying stored content, tracks `restored_from` provenance (state DB schema v5), supports conditional revision activation and conditional temporary log-level restore, and preserves the active runtime mode across explicit activation (rebinding `Global` targets by ID). (#641)
- Native telemetry and observability expose source locations and hashes for rules/groups/providers/upstreams, ten-round node probe history and stability stats, first-hop physical socket failure details and throttled dial/TUN audit logs, per-subscription download routes and rejected HTTP statuses, HTTPS-to-HTTP redirect downgrade classification, batch probe deadlines scaled across 30–90 seconds with 413 limit details, and direct geo-file validation without mutating global `data_dir`. (#641)
- Subscription and geodata HTTP downloads now support streaming `gzip` and `br` decompression under the existing size caps, Clash `/group/{name}/delay` probe concurrency increases from 10 to 32, and `install/honk-core.service` uses `Restart=on-failure`. (#641)
- Physical XDP Endpoint LANs can report which new flows would qualify for native direct routing from their own DNS answers. Shadow mode does not change packet delivery; set `datapath.dns_projection: false` to disable it. (#483)
- Fix musl build errors in the TUN filter and XDP Host interface queries without changing their runtime requirements. (#483)
- An XDP Endpoint gateway can use `l3_lan` for up to eight auxiliary raw-IP LANs alongside physical capture. Each auxiliary interface has independent packet and DNS ownership; no capture route or policy-routing rule is installed for its private TUN. (#483)
- Native API `DELETE /api/v1/groups/{group_id}` removes a group's declaration from the source that declares it once nothing still names the group; `resources.groups.can_delete` advertises it on the same terms as `resources.nodes.can_manage`. (#597)
- Add single-peer WireGuard outbounds backed by a bounded sans-I/O IPv4/IPv6 TCP/UDP stack. (#483)
- Add opt-in Linux XDP packet termination, while keeping TC as the default when datapath configuration is omitted. (#483)
- Apply scope-local learned DNS rules to new numeric packet TCP/UDP flows while preserving existing transports and terminal routing decisions. (#483)
- Abort packet protocol state before normal shutdown waits for selector retirement, without releasing outstanding output ownership early. (#483)
- Avoid a redundant XDP daemon RX refill while preserving receive-owned replenishment and explicit RX/TX wakeup checks. (#483)
- Default explicit XDP capture to forced AF_XDP ZeroCopy without fallback; keep TC as the default backend and support explicit `xsk_mode: copy` for existing Copy deployments. (#483)
- Batch complete AF_XDP TX descriptor prefixes and wakeup checks within synchronous device turns while preserving in-batch observations and real completion ownership. (#483)
- Keep packet-scope statistics and quiescence reads passive, and skip retirement locking when no application has closed. (#483)
- Separate shared policy publication from borrowed TC-only authority, rejecting software-backend kernel operations without fabricating kernel state. (#483)
- Sleep the XDP owner on actual readiness and deadlines, retaining bounded fallbacks for unresolved device visibility, completion and budget obligations. (#483)
- Batch scoped packet output and completed-owner returns while preserving class order, bounded device credit and last-descriptor CQ ownership. (#483)
- Drive XDP packet-scope timers and output from the device owner with joined accounted cleanup and failed-startup owner cleanup; keep DNS resolver hooks from retaining packet-scope registration budgets. (#483)
- Skip empty passive-accept work before reserving packet TCP/channel capacity, without delaying queued SYN admission behind the receive batch. (#483)
- Generate eligible single-frame XDP Endpoint output directly in reserved UMEM, removing one intermediate CPU-IP-frame copy while preserving CPU UDP/DNS, jumbo SG, original flow retention and real CQ ownership; this is not universal zero-copy or a measured performance gain. (#483)
- Add opt-in daemon-owned Linux TUN Endpoint capture with explicit resource admission, exact bypass/return routing, blackhole guards and setup receipts; Direct TCP/UDP is a real outbound relay, without HostFacts or Native/captured-return claims. (#483)
- Require exact socket marks before TUN service listeners bind/listen, learn standalone DNS facts in the actual packet realm, and preserve joined shutdown with guards retained on failure; device changes require restart while policy updates retain the live FD and scope. (#483)
- Preserve ordinary TUN shutdown across concurrent UDP admission and finalize early setup errors; await owned IPv6 local-route readiness before diversion. IPv4 TUN startup reads `net.ipv4.conf.all.rp_filter` before resource creation and accepts only 0/2, rejecting strict 1, unknown values and read failures: reverse-source lookup for unmarked physical carrier replies reaches the TUN capture route instead of real ingress, and per-device 0 cannot lower the effective global value. honk never writes the global setting; IPv6-only TUN does not read it, and later operator changes to strict are not detected at runtime. (#483)
- Dispatch simulator application work by actual per-flow readiness, retaining shared-budget writer wakeups, deferred acceptance and complete byte/FIN checks without sweeping unrelated flows. (#483)
- Use BoringSSL SHA-256 for the process executable identity while retaining the full-image digest. In a native dev opt0/debug0 diagnostic on a 182,685,912-byte VM daemon image, measured hash work was 2.9553/2.9556 s with sha2 and 0.0996/0.0995 s with boring; this does not measure VM 9p or production throughput. (#483)
- Add a separate ignored recent-kernel igb adaptive-ZeroCopy entry that reuses the complete Copy owner/clock/fairness/accounting/live-feature fixture under the same 180-second deadline, with actual driver and per-queue bind receipts for every owner reconstruction and the existing joined-cleanup frontier. (#483)
- Keep loopback UDP reply ports reserved across shared-source endpoint retirement and recreation in the control tests. (#483)
- Wait up to one shared 10-second deadline for captured Ethernet carrier recovery after initial XDP attachment, preserving strict admission, immediate structural/uplink refusal and terminal runtime topology notifications. (#483)
- Recognize the kernel's sole LINKDOWN flag on native IPv6 multicast routes only while their captured physical output is awaiting XDP-attach carrier recovery; keep final admission and other route facts strict. (#483)
- Wait for the owned adaptive-test capture link to regain carrier before reconstructing its owner, retaining the original fixture deadline and strict production admission. (#483)
- Re-arm XDP queue and topology read readiness after clearing a stale event, so a packet arriving after an empty owner pass wakes the owner instead of waiting for an unrelated deadline. (#483)
- Compile honk-netstack, honk-xsk, honk-datapath and honk-io at optimization level 3 in release-derived profiles while retaining the size-oriented default for other crates. (#483)
- Add `honk-io` for budgeted UDP batches with optional ECN and packet information; socket readiness and routing remain with the caller. On Linux, native thread owners can stage multiple sockets on one budgeted `io_uring`; cancellation does not release storage before the original operation completes. (#483)
- Retain staged UDP sends on temporary ring submission pressure and retry on the same worker. UDP drop observations report `truncated_udp_datagram` for truncated data or control and `malformed_udp_peer` for invalid sender addresses. (#483)
- Publish bounded, timestamped XDP socket and ring observations through native datapath details and Clash stats independently of DEBUG logging, preserving idle scheduling, explicit unavailable samples and capture lifecycle. (#483)
- AF_XDP receive and completion errors identify the worker, interface, ifindex and queue. Frame ownership errors retain the operation, address, phase and cursors; an RX ownership conflict also reports up to 32 unpublished descriptors ending at the fault, without packet data. A pre-detach timeout distinguishes worker acknowledgements from outstanding coordinator TX descriptors; neither diagnostic releases an owner. (#483)
- Negotiate verified 10-byte little-endian TUN vnet headers for TCP receive aggregation and transmit segmentation, preserving logical MTU, checksum provenance, source admission, funded output capacity and whole-record lease retries; WireGuard and XDP offload behavior remain unchanged. (#483)
- Cancel expired unmaterialized TCP tail probes on ACK progress, preserve original output ownership across FIN acknowledgement, and prove TUN smoke close with correlated original-socket and independent-peer byte/EOF/shutdown evidence rather than persistent external Linux TIME_WAIT. (#483)
- Support one to four physical XDP workers (default one; changing the count requires restart). Multi-worker capture requires enough bidirectional queues on a single member and enough CPUs in the inherited affinity. Existing flows stay on their original owner; no four-queue hardware or scaling claim. (#483)
- Preserve legitimate fragment reassembly lifetimes without consuming the complete packet's routing/protocol wait window, including reordered cross-worker input. (#483)
- Support XDP Endpoint home gateways with ordered static-direct D1, FD-owned physical links, per-member Auto binding, bond realms and zone-0 conntrack admission. UDP without confirmed CT, concurrent first packets and reload publication retain documented executor windows; legacy zone and uplink changes require operator coordination. (#483)
- Keep a physical UDP datagram refused by closing Endpoint admission from failing XDP shutdown; device errors and completion-queue failures remain fatal. (#483)
- Stop waking physical AF_XDP queues after link detach; give pending TX and worker quiescence one bounded wait before returning forwarding to the kernel. (#483)
- Use 512 AF_XDP RX frames per queue on eligible single-member, single-realm forced-ZeroCopy Endpoint gateways with sufficient capture memory; other devices retain their existing capacities. (#483)
- Charge recorded packet connection and route payloads to the capture budget through queueing, sniff-based rerouting and task completion. Idle observation slots carry no payload allocation. (#483)
- Add per-family checksum completion for single TCP packets emitted by transparent netstack devices. (#483)
- Standalone TUN writes borrowed packet slices directly and commits transmission after the device accepts a complete record. (#483)
- Narrow DNS projection and control-plane backend capabilities while retaining generation-fenced publication and TC ownership. (#483)
- Build the mock daemon and `honk-tool` without Aya's userspace loader. Real eBPF builds enable the shared ABI's `aya-pod` feature. (#483)
- Share geosite selector expansions between traffic and DNS rules and intern domain predicates by a compact content digest during routing compilation. (#483)
- Add `packet-ebpf` for XDP/TUN without traditional TC or NFQUEUE. `ebpf` continues to enable all three datapaths via `legacy-tc`. Packet-only daemons reject TC configurations and external TC objects before datapath setup. (#483)
- Drive eligible physical XDP Endpoint flows on their queue owner, share bounded Remote TCP buffers per shard, and retain outstanding output across TCP slot reuse. (#483)
- Borrow worker Remote TCP upload chunks directly and halve the per-flow copy buffer reservation. (#483)
- Consolidate reported packet input in `Stack::receive_reported` and expose TCP retention through the lineage-aware query. (#483)
- Add restart-only `datapath.tun.queues` for standalone Linux TUN Endpoint capture, from 1 to 8 queues with a default of 1. Startup requires one plain DNS realm with one owner per configured queue. Multi-queue capture uses bounded handoff and device-wide readiness and failure handling. HostFacts requires one queue. Real-device and scaling measurements are separate from the native tests. (#483)
- Emit one equality jump per singleton source or destination port so longer port lists fit the native routing branch range. (#483)
- Keep gateway and Host routing bytecode independent of the TC flow-recording setting. (#483)
- Distribute UDP from one client IP across XDP and TUN workers by source port. Traffic from one client socket and its replies use the same worker across destinations. (#483)
- Apply current gateway policy to opening TCP connections whose previous conntrack generation has ended. (#483)
- Report TUN dispatch locality, inbox and shared pool refusals, and peak occupancy per queue and device at shutdown. (#483)
- Relay eligible plain TUN Direct TCP connections on their owning queues and retain the connected socket on registration refusal. (#483)
- Build release versions of `honk-core` with `opt-level = 2` and stripped symbols. (#483)
- Reuse bounded UDP reply slots on physical XDP and encode eligible single-frame replies directly in UMEM. Confirm these sends only after publishing their TX descriptors; return frame credit on completion. (#483)
- Eligible plain TUN queues drive private Direct UDP on epoll. Native physical XDP workers batch these sockets on one `io_uring` watch per worker-owned realm shard, with startup epoll fallback. A slow receiver can hold at most four shared slabs; a send timeout cancels only the send, not the receive socket. Selection follows the final unsniffed route; registration refusal returns the original socket. TUN credits funded output, XDP credits published descriptors, and shared or proxied flows keep their own drivers. (#483)
- Direct sockets batch ready datagrams with Linux GRO and per-message GSO. If segmentation is refused, only the unsent suffix is retried on the same socket. Separately, plain TUN can offload single UDP checksums or coalesce compatible replies when the device negotiated USO. (#483)
- Let embedders protect physical outbound sockets before use, supply bootstrap resolvers, and invalidate connections across network changes. (#483)
- Add a bare-IP TUN packet pump with budget-proportional stack reservations and explicit embedded configuration admission. (#483)
- Embed the engine without an HTTP listener. Manage and recover stored configurations while capture is off; stop and restart a bare TUN without closing the control plane. (#483)
- Keep QUIC warm attribution while protected client setup is still in flight. (#483)
- Fix musl datagram batch flags and Android IPv6 packet information; Android HTTPS downloads now use bundled roots without JNI initialization. (#483)
- Keep shared UDP reply admission available during batch sends, reuse idle TCP buffers across size tiers, and report truncated Shadowsocks stream EOF without waiting for another wakeup. (#483)
- Report fatal embedded TUN exits, release socket protection before flushing network state, and discard stale QUIC setup without blocking cache release. (#483)
- Charge and refund TCP send-ring payload and index storage in batches without blocking writes that can still accept a prefix. (#483)
- Let ordinary packet-stream flush check stack liveness without waiting for the scope mutex; auxiliary rebinds and physical stream drains keep their existing fences. (#483)
- Encode TUN offload headers directly for validated TCP send-ring slices; other output retains the general wire validator. (#483)
- Relay eligible single-hop built-in SOCKS5 TCP connections on their packet queue after CONNECT, preserving the original socket on capacity refusal and replenishing hot targets only after successful retirement. (#483)
- Serve the first staged Shadowsocks record in place and move its incomplete tail only after the plaintext drains. (#483)
- Compute the cumulative ACK RTT once per ACK instead of once per eligible TCP segment. (#483)
- Relay authenticated Shadowsocks downlink slices directly to plain standalone TUN and legacy TC clients without a second relay download buffer. (#483)
- Support point-to-point PPP interfaces such as `pppoe0` for XDP Host egress, including rebinding after redial. (#483)
- Support RAWIP and fixed point-to-point IPIP, IPv6 tunnel, SIT and IPv4 GRE interfaces for XDP Host egress; tunnel endpoint or carrier changes retire the old binding. (#483)
- Preserve the full RAWIP record limit for verified Ethernet headers, reject unverified or overlapping Host carriers, and finish pending control requests on packet startup failure without reporting success. (#483)
- Opt-in fixed-point BBRv3 (`draft-ietf-ccwg-bbr-07`, excluding ECN) sender-side TCP congestion control for `honk-netstack`, keeping CUBIC as the default with zero `Tcb` size or idle memory regression. (#648)
- Per-backend `tcp_congestion_control` (`cubic` | `bbr`) option for `datapath.xdp` (primary realms and auxiliary L3 LAN / Host scopes) and `datapath.tun` (plain and `host_facts` scopes), rejected on `datapath.tc`. (#648)
- Per-node `wg_tcp_congestion_control` (`cubic` | `bbr`) option and `tcp_congestion_control` / `tcp-congestion-control` share-link query support for WireGuard outbounds. (#648)
- Opt in to authenticated application-socket process routing on the TUN Endpoint with `datapath.tun.host_facts: true`; the default retains plain TUN behavior. Native bypass and captured return remain unavailable. (#483)
- Add strict XDP Event/adaptive polling settings with exact executable/device/counting/parameter calibration, sustained directional packet qualification and one bounded process-wide time ledger. (#483)
- Preserve spent credit and overspend debt through reload, cancellation and owner changes; keep unproven embeddings and missing or mismatched calibration in Event without idle quota wakeups. (#483)
- Report real validated/admitted receive outcomes and complete TX producer publications, including SG/generated packets, and expose reproducible Event calibration identities with explicit clock/offload observability limits. (#483)
- Add bounded owned-VM regressions through the same production owner iteration for real clock/reader contention, same-executor fairness, shared-ledger reload/reconstruction, Endpoint-only notification and live retained-feature transitions; injected clock observations do not stand in for actual suspend or platform qualification. (#483)
- Native Score group detail reports the last winner change, canary rollbacks, and per-leaf probe latency, failure streak, directional bit rates and avoided-target count without exposing destinations. Group lists, configuration and Clash responses are unchanged. (#483)
- Proxy chains and group exits can reach Hysteria2, TUIC and Juicity through a preceding UDP proxy. Application proxies resolve the QUIC server name, including with Hysteria2 port hopping and Salamander obfuscation. A WireGuard entry requires a numeric or explicitly pinned server address. Neither path falls back to a direct connection. (#483)
- Configuration tools can parse and validate DNS resolver chains, flat routing and cache policies, and direct-only node-host rules. The daemon rejects these policies until it can execute them. (#483)
- DNS rejects upstream declarations that differ only in ASCII case, including across included files, instead of silently selecting the last endpoint. (#483)
- Choose a named resolver in native DNS diagnostics, inspect frozen cache identities and winning views, and read flat routing, node-host and resolver response rules with source locations. (#483)
- Clash DNS statistics report budget exhaustion, branch cancellation, hedging, persistence and refresh drops, refresh and node-host failures, cache bypasses and suppressed projections. Recorded flows retain bounded DNS branch and node-host decisions. (#483)
- Score groups use live failure rates, family-specific exit faults, sustained throughput and reply times to correct probe-based choices. (#483)
- Eligible foreground TCP connections occasionally compare hot alternatives. UDP does not participate in calibration and may temporarily use a different exit. (#483)
- VMess nodes can opt into UoT v2 for UDP, including eligible chain exits. Existing TCP-only nodes keep their IDs. Exhausted shared associations rotate without penalizing the node. (#483)
- WebSocket upgrades now bracket IPv6 addresses in the URI and Host header and add a missing leading slash to the request path. (#483)
- The English and Simplified Chinese upgrade guides cover datapath backend blocks, DNS resolver pipelines, Score v2 and how to restore the previous UDP selection behavior. (#483)
- Add explicit XDP Host TCP/UDP Endpoint capture with mandatory private Copy mode, authenticated process/source ownership, strict plain-namespace and active BPF LSM/cgroup admission, setup receipts and retained guards. Direct creates a new marked outbound and replies use ordinary Linux demultiplexing; Native continuation and TUN HostFacts/Native/captured return remain unavailable. (#483)
- Keep guest-only private Host XSK carrier checks separate from production admission: ordinary operator veths are currently refused by source-namespace custody, and primitive checks do not establish production business-scenario or full V7 acceptance. (#483)
- Support active AppArmor without disabling its ordinary security processing: admit only native kernel-reported built-in IPv4/IPv6 POSTROUTING hooks at the exact AppArmor priority, retain observed hook records, and keep unknown hooks, transforms, QUEUE and reinjection paths refused. This compatibility does not provide Native equivalence. (#483)
- Raise the shared XDP/TUN capture memory budget from 256 MiB to 384 MiB (per-realm Stack limit `192 MiB / R`) so Host's fixed 96 MiB reservation, its private Copy Port and scope, and the bounded UDP endpoint pool fit together; the 512 MiB retained-UMEM ceiling is unchanged. (#483)
- Take one initial XDP queue observation at readiness so a Host-only capture publishes socket and ring diagnostics before any traffic, without an idle sampling timer. (#483)

### Changed

- Modernize `config.dae`, `config.min.dae`, and `example.dae` to clean, zero-diagnostic configurations using Tier 2 DNS, Score v2 (`policy: score`), modern `subscription` blocks, and documented TC/XDP/TUN datapath layouts. (#640)
- Refresh the English, Simplified Chinese, and Traditional Chinese startup, configuration, and reference documentation with copy-pasteable starter blocks, backend selection guidance, and up-to-date defaults. (#640)
- Add paired English and Simplified Chinese Quick Migration Guides (`doc/migration/{en,zh}/quick-migration.md`) and align existing migration guides, example-config tests, and the conformance manifest. (#640)
- Eligible TCP connections on physical XDP Endpoint LANs can use native kernel routing based on DNS answers learned on that LAN. UDP remains shadow-only; observing `notrack` disables DNS-derived forwarding for the rest of the capture. (#483)
- Eligible complete UDP datagrams on physical XDP Endpoint LANs can use native kernel routing from that LAN’s DNS answers. Port 53 and UDP fragments requiring reassembly cannot obtain or renew a DNS-native flow. (#483)
- XDP Host capture uses TCX on 1–4 explicit egress interfaces. Proved Direct stays on the original socket; Endpoint traffic uses a private TUN on the original egress. Remove `host.xsk_mode` when upgrading. The `backend: tun` HostFacts setting is unchanged. (#483)
- Withdrawing an offline Host binding no longer holds the locks used by physical queue maintenance while the kernel removes its gate and device map entries. (#483)
- Fix Host binding initialization on Linux 6.12, which rejects program-access flags on the broadcast map's outer FD array. (#483)
- Build static musl binaries natively in Alpine 3.24 (`ci/build-musl.sh`), replacing the Zig wrappers and enabling native `aarch64` release builds and startup checks. (#547)
- Shrink expanded TCP copy-relay buffers to 8 KiB after 60–120 seconds idle with writes flushed, and drop them on EOF before draining. (#547)
- Share BoringSSL contexts across DoT/DoH DNS and HTTP probes, cap the ECH discovery cache at 256 entries, shrink oversized TCP sniff negative-cache storage on prune, and add the opt-in `jemalloc-stats` Cargo feature. (#547)
- Plain standalone TUN negotiates IPv4/IPv6 UDP segmentation at startup; kernels that reject the pair retain checksum and TCP segmentation. HostFacts and auxiliary devices keep their existing mask. (#483)
- Direct UDP replies on negotiated TUNs share a funded output frame when the ready datagrams have compatible lengths. Each logical datagram retains its own accounting. (#483)
- TUN queues drain ready Direct UDP replies within the turn budget without waking their own worker. Multiqueue TUN reserves 64 bulk output frames per queue. (#483)
- Direct TCP relays can move up to 256 KiB per direction per turn. (#483)
- TUN and XDP batch consecutive same-peer UDP proxy replies while preserving datagram boundaries and delivery receipts. Trojan returns complete buffered frames without waiting for more input. (#483)
- XDP Endpoint batches new TCP data for competing flows on their original return paths. Explicit Event mode skips adaptive polling checks; `xsk_mode: auto` uses larger RX rings when it selects ZeroCopy on an eligible gateway. (#483)
- Established packet UDP flows can enqueue while TCP/DNS work slots are full. UDP proxy sends and replies retain their deadlines without rearming a timer on every packet. (#483)
- Worker Remote TCP reads downloads into funded ring chunks instead of a separate relay buffer. Two short initial probes no longer cap a bulk download at 16 KiB for life; record-sized streams receive at most six 64 KiB offers. (#483)
- Physical XDP endpoints negotiate per-packet TCP/UDP checksum completion at startup and report when they keep software checksums. (#483)
- The native API can create, edit and delete groups and providers, and create and delete nodes, in a configuration file that holds a listener secret, such as a single `config.dae`. Replacing such a file as a whole stays refused, and an edit that would change a secret declaration or copy a secret value is refused before anything is written. (#652)
- TCP domain sniffing forwards unrecognized prefixes immediately. Its negative cache retains at most 4,096 destinations and expires suppressions after ten minutes. (#483)
- Ready stream reuse binds the runtime generation, node and wire destination. A per-pool retirement watermark also rejects late work from skipped generations. (#483)
- Packet endpoints skip repeated TCP retirement scans while ownership is unchanged. XDP peer reclamation skips unused trailing slots without changing when a peer can be released. (#483)
- Match packet MAC addresses in binary form. (#483)
- Live flow updates use stable UUID-indexed slots. Retention accounts for index and slot capacity and cached step bytes while preserving ordered snapshots. (#483)
- On a single physical member, two-worker XDP Endpoint keeps new TCP flows on the receiving queue and routes later packets to the retained owner if the queue changes. Both output windows can grow within the existing capture budget. (#483)
- On supported single-member i40e Endpoint gateways, each worker can relay its own established Direct TCP sockets. Shutdown waits for those relay tasks without releasing uncompleted device output. (#483)
- Native datapath diagnostics and Clash `/stats` report how many packet envelopes were handed to another XDP worker during the current capture. (#483)
- Initialize IPv4 transport pseudo-header checksums directly from the two IPv4 addresses without changing wire checksums. (#483)
- Packet scope owners track blocked stream writers without walking all flow slots to schedule a readiness check. (#483)
- Outbound statistics share one aligned counter block. Live connection tracking retains UUIDs and socket addresses until an API snapshot needs their text. (#483)
- Shared SOCKS5 and Shadowsocks UDP batch ready datagrams without waiting to fill a batch. Receive buffers grow only with backlog and memory credit; an oversized Ready datagram does not retire the view when burst credit is unavailable. Shadowsocks authenticates in place; SS-2022 preserves per-association replay state and refuses packet-counter wrap. (#483)
- VLESS native UDP and UDP-over-TCP read into bounded decoder storage and release drained jumbo buffers. VLESS and Trojan reuse small send buffers; Trojan reads coalesced replies through one 8 KiB buffer per association. (#483)
- Hysteria2 and TUIC avoid a transmit list for single QUIC datagrams. Their receivers reassemble under one association lock without pinning socket batches or allocating a whole-packet temporary; a short caller buffer receives no partial reply. (#483)
- Shadowsocks TCP copies an incomplete encrypted tail only once when reading directly into the caller's buffer. (#483)
- Score can calibrate hot peers through plain Selector groups. It prefers a different first hop on failover when latency is close and avoids switching away from a fast proxy just because one site limits throughput. (#639)
- Score detects sustained send loss across multiple samples and severe TCP MSS reductions. Native and Clash trial counters now report calibration and timing outcomes without counting extra connections. (#639)
- Transparent mode reuses TCP buffers across bursts. (#636)
- Standalone TUN uses 16 KiB TCP chunks when memory permits and both IPv4 and IPv6 support TCP segmentation offload. (#636)
- Plain TUN with UDP segmentation offload can combine up to 64 compatible UDP replies across multiple reads without waiting for more traffic. (#636)
- TUN reduces copying and wakeups during large TCP transfers. (#637)
- Slow UDP readers share one wait limit per AnyTLS session and can use at most 2 MiB of each VLESS Mux.Cool carrier's receive budget. (#637)
- Eligible single-worker i40e XDP Endpoint connections can relay established plain Direct TCP sockets on the capture runtime. Other outbounds and capture modes keep their existing runtime. (#483)
- Keep an optional relay task from resetting a packet TCP connection by taking the memory needed for its retirement callback. (#483)
- On single-member XDP links reporting at least 2.5 Gbps, honk can raise the single-frame output window from 256 to 384 or 448 bulk frames per owner while keeping half the capture budget available for the network stack. Startup logs show the effective window for each physical realm. (#628)
- XDP devices whose physical MTU plus the maximum Ethernet/VLAN header fits one 4096-byte TX frame use 480 Port bulk frames, 512-entry rings and 256 bulk frames per capture scope. Devices above that bound retain the previous explicit capacities, and TUN retains 128 scope bulk frames. The shared capture budget and per-class service limits are unchanged by this sizing. (#483)
- The userspace stack computes common TCP/IP checksums from header fields and uses a smaller scatter list for single-chunk sends. Software TCP bursts follow the pacing rate within the existing two-millisecond ceiling. (#483)
- XDP Endpoint batches funded output and completion accounting, reuses validated flow, peer and header information, recycles sidecars in allocation order, and avoids redundant single-queue wakeups. Reassembly timeout output stays funded until completion. (#483)
- Native datapath and Clash stats report XDP handoff, worker, Direct UDP, and queue wakeup edge counters without polling sockets on request. (#627)
- Physical XDP soft-drops valid over-MTU RX chains without closing the port, eliminates redundant per-turn ZeroCopy RX wakeups, uses `epoll_pwait2` sub-millisecond waits with `ENOSYS` fallback, and optimizes uplink/downlink UDP and multi-flow Direct UDP hot paths. (#627)
- `ProtocolCore` uses unified O(1) `SlotIndex` lookup across shared XDP, TUN, and auxiliary scopes instead of linear scans. (#627)
- Recorded connections and their flow timelines share one UUID. Rust callers constructing `ConnectionEntry` now set `has_flow` instead of `native_flow_id`; unrecorded connections still return a null `flow_id` over HTTP. (#483)
- Retired session pools close when the last stream releases its permit. Uncached proxy QUIC connections close as soon as their last flow releases them, without a separate polling task. (#483)
- Outbound flow traces record `target_request_sent` when the final hop writes and flushes its request to its stream. This does not confirm UDP submission or peer receipt; target confirmation still requires a positive protocol response. (#483)
- Flow traces distinguish a new WireGuard handshake from tunnel reuse, identify the selected XHTTP upload peer, and attribute shared UDP sends to the flow that actually sent the datagram, including empty TUIC datagrams. (#483)
- Select `tc`, `xdp` or `tun` in a `datapath` block. XDP takes ordered `lan`, `wan` and `host` name lists; only an optional raw-IP LAN (`wg0?`) may wait for a missing interface at startup. Legacy keys report migration errors. (#483)
- XDP and TUN disable omitted NFQUEUE and refuse explicit enablement. (#483)
- Trusted LAN, auxiliary LAN, Host, TUN, TC and standalone DNS inputs now share routing facts within a control plane. Physical XDP WAN still answers DNS without learning or using those facts. Closing one auxiliary link does not withdraw facts learned elsewhere. (#483)
- Gateway DNS permission expiry and revocation are isolated by destination shard. The API reports policy revocations, renewals and saturation rotations separately instead of per-realm counts. (#483)
- Physical XDP queues that only receive no longer allocate transmit buffers. Jumbo-frame members use the same 512- or 256-entry RX tier, selected against the whole fleet’s startup budget. Queue diagnostics report each queue’s actual capacities. (#483)
- All physical XDP queues now use dedicated packet workers, including worker 0. Host-only capture no longer reserves a physical worker or handoff pool. Gateway checks run outside the packet loop. (#483)
- Shutdown fences admission before awaiting maintenance. Live workers and returned startup queues share one drain deadline; socket wakeups cannot cross detachment. (#483)
- DNS now executes named resolvers, node-host rules and flat routing policies. Changing the effective DNS cache capacity requires a restart. (#483)
- Persisted answers use a new exact-key format; older saved answers are ignored. (#483)
- URLTest, Fallback and Score groups now prefer the TCP choice for UDP when eligible. Set `tcp_udp_affinity: false` in a group to restore its previous selection behavior. (#483)
- A dead UDP health domain normally needs two consecutive successful probes to recover. A network change still allows one fresh success to confirm recovery. (#483)
- Clash proxy nodes report `alive` based on measured TCP address families. (#483)
- The Native API can filter live connections by source MAC when listing or closing them. Only full detail includes `src_mac`. (#483)
- Routing now ignores malformed MAC values such as mixed separators. Check negated rules: if no valid values remain, the negated condition matches everything. (#483)
- Hysteria2 reuses Salamander password state and writes UDP destinations without a 2 KiB address buffer. (#483)
- TUIC and Juicity now accept the same path MTU discovery switch as Hysteria2, including in subscriptions and exported share links. (#483)
- Clash and sing-box imports support ECH. Invalid explicit ECH lists reject the affected node; malformed discovery replies are cached as misses for five minutes. (#483)
- Named DNS upstreams share positive bootstrap addresses within one pool. Network changes and a full DNS cache flush invalidate them. Bootstrap retries share the execution's 12-attempt limit. (#483)
- Bracketed DNS upstream hosts must be IPv6 literals. Bootstrap accepts only matching replies and addresses owned by the requested name or its CNAME target. (#483)
- Full builds embed doona 0.1.0-rc.10. (#657)

### Fixed

- Non-Linux builds of `honk-core` no longer compile `libsystemd` for daemon notifications. (#532)
- Keep unrelated QUIC streams and routed DNS connections usable after a packet-local refusal, an oversized datagram or a cancelled HTTP/3 request. Preserve the HTTP status, stream reset reason and actual request-submission outcome. (#483)
- Use current Hysteria2 datagram limits, honor the DNS TLS profile, and exclude connection cleanup from QUIC probe latency. (#483)
- Fall back from unsupported UDP segmentation and allow IPv4 peers on mixed-family WireGuard sockets without changing host settings. (#483)
- Keep paced Hysteria2 uploads moving during simultaneous downloads, and batch Cubic and NewReno UDP sends with segmentation when enabled. (#483)
- Separate auxiliary L3 LAN and Host egress TCP slab slots from live flow limits so 384–512 MiB capture budgets retain 128–170 TIME_WAIT slots instead of stalling new connections after 16–29 short flows. (#610)
- Report datapath startup errors before stopping services, and stop without hanging on subscription or control requests that never ran. (#483)
- Direct UDP DNS can recover without a restart when a WAN address change leaves the upstream socket unable to send. (#633)
- Hysteria2 now honors `Hysteria-CC-RX: auto` and server limits on the base upload rate. Brutal can send up to 25% faster to compensate for packet loss. (#598)
- QUIC pauses data instead of closing the connection when delayed acknowledgments fill the packet budget. (#598)
- Clash subscriptions coalesce equivalent Hysteria2 `ports`, `mport`, `port-hopping`, and `port_hopping` port-hopping aliases instead of dropping nodes that supply multiple aliases. (#544)
- Import Hysteria2 share links with empty certificate pin placeholders. (#604)
- TCP writers resume when send credit returns, and short output frames allow smaller packets to proceed. Fragment reassembly and retransmission queues can grow within tighter memory budgets. Global ICMP refusals leave per-target eviction order unchanged. (#483)
- Keep NFQUEUE `DirectArmed` activation (`ArmDirect`, FIFO `NF_ACCEPT`, and grace-free `ActivateDirect`) inside a single backend write lock hold so competing backend writers, continuous UDP followers, or crossing the 3-second hold wall clock after arming no longer trigger fatal exits or livelock. (#638)
- Register NFQUEUE `Notify` waiters before checking state in `wait_armed`, `AdmissionGate::close_and_wait`, and `PendingUdpVerdicts::wait_empty`, batch pending flow and token retirements with blocking cleanup drain in `cancel_all`, and remove duplicate formatting from `NfqueueRuntimeFatal::Pending`. (#638)
- Keep XDP bulk windows at or below 256 frames per owner when multiple logical realms share a physical port. (#629)
- Show oversized RX packet drops in XDP queue statistics and count Direct UDP sends only after the socket accepts them, without counting plain retries as GSO. (#629)
- Reject incompatible routing input layouts and report an empty TC routing target set before preparing the replacement program. (#483)
- Routing parenthesis errors point to the start of the unfinished statement or to the line with the extra closing parenthesis. (#646)
- A share link with a malformed TLS certificate pin is dropped with a warning at parse time instead of stopping every node from being published; the link is never loaded without its pin. (#619)
- Registry admission and TLS preflight errors name the rejected node and the setting or TLS input class, without the value or file path. (#619)
- TUN uploads no longer stall when the upstream socket becomes writable just before honk asks to be told about it. (#653)
- `POST /api/v1/config/validate` accepts JSON bodies up to 1 MiB instead of 64 KiB, so a configuration spread over several files can be checked in one request. (#647)
- Avoid rejecting XDP Host process-name capture solely because many removed cgroups still exist when few or no cgroup BPF programs are loaded. (#483)
- XDP gateways still check all conntrack zones after nftables notification loss (`ENOBUFS`). They retry interrupted dumps and lookups of sets lost across ruleset changes, but still reject nonzero or unverified zones. (#642)
- Packet Endpoint TCP retirement waits wake when the original flow finishes. Unrelated traffic and send-credit retries no longer wake these observers. (#483)
- DNS refreshes preserve usable cached answers after transient failures. Resolver redirects keep their own TTL, cache and address-family policy, and failed replies no longer win fallback races or reward an upstream. (#483)
- UDP DNS replies respect advertised limits and retain EDNS metadata on truncation. Private-address matching handles IPv4-mapped replies without publishing loopback or unspecified addresses to routing. (#483)
- Flat DNS rules accept a condition and target on consecutive lines and reject missing fallback targets during configuration validation. (#483)
- DNS cache invalidation now finishes even when its caller disconnects; persistence backs off on database errors and no longer restores error replies. (#483)
- Network changes retire old DNS transports, while unrelated configuration reloads reuse discovered client subnets. (#483)
- Proxied DNS retries no longer double-count failures or repeat a TCP-truncated reply. Node aliases and TCP connect probes respect the configured address family and physical server name. (#483)
- Packet routing after domain sniffing rejects a replaced routing snapshot but still accepts updates that only change diagnostics. (#483)
- Legacy datapath settings report their migration paths even with complex YAML keys; structured node errors identify known XHTTP, WireGuard and chain fields without exposing unknown keys. (#483)
- Auxiliary LAN admission errors name the unsupported link rather than suggesting a removed configuration key. (#483)
- Standalone UDP DNS flow records now report a short response write as a delivery failure, not a delivered answer. (#483)
- Score rotates UDP recovery probes past silent nodes and honors an explicit `final` when every ordinary UDP member is tripped. Rejected routes no longer spend canary slots, pre-setup hard failures roll back a canary, and a slow-source cooldown cannot leave a healthy replacement unselected. (#483)
- Admitted flows still settle against retained members during reload. Score and bare-node health distinguish recent out-of-order carrier failures from duplicates; invalid VLESS Encryption peer records count against the node, not the target. Clash `sources.recovery` counts half-open admissions rather than ordinary retries. (#483)
- Rust API: removed `GroupManager::selection_plan_for_target_with_health_fallback` and `GroupManager::urltest_retry_plan_for_target`. Use `dial_plan_for_target(...).0` and `urltest_retry_dial_plan(...).0`, respectively. (#483)
- A staggered TCP or UDP dial no longer starts an unpolled candidate after the race stops. A rejection from an already-started candidate can still veto the winner. (#483)
- A diagnostics-only update no longer drops a packet flow. UDP group checks, probe identities and connection interruptions use their published routing state rather than combining different revisions. (#483)
- DNS source rules accept IPv4-mapped IPv6 prefixes for IPv4 clients. Retiring DNS reply work no longer records a spurious client-send failure. (#483)
- Directory walks reject relative paths. Netlink device discovery handles invalid kernel error codes without overflowing. (#483)
- After a TCP half-close, a stalled splice relay now expires on its first poll after 30 idle seconds, even if the task was not scheduled regularly. Bytes transferred before the half-close no longer extend that deadline. (#483)
- Hysteria2 chains accept replies naming the dialed server on a configured hop port and reject replies from other ports, including for pinned servers. A local address or MTU refusal no longer penalizes the node. Pressure from a chained QUIC connection stays off the direct node's Score. (#483)
- An old group manager cannot interrupt a replacement manager's connections. Private probes report failed QUIC prefix tasks at cleanup, and running generations reap finished prefix tasks. (#483)
- Offline configuration export can recover an intact database revision even if its settings are no longer accepted. Startup reports the rejected setting instead of treating the revision as corrupt. (#483)
- XDP reloads fence configured auxiliary LANs even before gateway publication, without treating Host-only capture as an auxiliary LAN. (#483)
- Closing a TCP connection on a shared packet endpoint no longer fails because blocked UDP senders or other TCP connections have filled the waiter table. (#483)
- Host egress can now buffer up to 32 packets in its private TUN queue and read ring. The FIFO draws from the capture pool instead of competing with the interface's Stack during rebind. (#483)
- XDP gateways keep DNS projection enabled when they observe `notrack`, warn once per capture and expose `notrack_observed` in the Clash and Native APIs. Runtime checks still reject nonzero conntrack zones. (#483)
- DNS-derived ordinary unmarked `direct` in Rule mode can use the kernel route in all four dial modes. DNS-derived forwarding still excludes port 53. (#483)
- XDP and TUN now detect silent TCP clients after four unanswered keepalive probes, using the same timing as Linux TPROXY. (#483)
- Active TCP flows, capacity refusals, UDP endpoint lookups and shared UDP reply traffic are attributed to the relay or route that owns them. Client disconnects and local refusals no longer inflate outbound errors. (#483)
- Clash reports IPv6 support on non-TUN backends, and an unchanged XDP calibration error no longer repeats the calibration log. (#483)
- Packet UDP on XDP, TUN and embedded devices admits up to 1,024 endpoints when memory permits. Live UDP work has a separate ceiling and leaves unused credit available to other traffic. (#483)
- Physical XDP bonds retain the original TCP owner across member changes, including unequal queue counts. Cross-worker bursts can now queue up to 256 packets per destination, with 512 cells shared across workers. (#483)
- Physical XDP workers wake promptly on activation and capture failure, preserve fatal receive errors, and stop explicit deferred and drain TX wakeups before detachment. Queue diagnostics no longer depend on traffic at startup or shutdown. (#483)
- Single-worker XDP adaptive polling uses the same device and queue context format as multi-worker polling. Recalibrate existing single-worker `context_sha256` records. (#483)
- Score keeps later probe batches, admits a TCP fallback only after ordinary and final routes are exhausted, and no longer treats a fast asymmetric transfer or an expired, unreplaced recovery lease as a failure. (#483)
- Shared UDP associations no longer claim their opener's target milestones. Local protocol refusals stay distinct from carrier faults, and direct Hysteria2 port hopping validates the wire source before rewriting it. (#483)
- Cancelling a DNS query no longer cancels a shared connection attempt needed by another query. DNS shutdown and network resets reclaim abandoned attempts. (#483)
- Automatic client-subnet discovery no longer holds up other reloads. DNS alias resolution and persisted-answer restoration respect their configuration generation, and oversized persistence drops are counted. (#483)
- QUIC clients can receive larger datagrams without increasing their default initial send size. TUIC limits concurrent UDP-over-stream reads and releases stalled readers. (#483)
- Verify sniffed domains against eligible configured DNS fallback answers without filling shared caches or trusting a different address family after a retry. (#483)
- Preserve the proved source MAC for ordinary TC UDP routing and observation, request separate DNS and per-flow reply buffer sizes, and distinguish UDP policy blocks from connection failures in debug logs. (#483)
- XDP and Host gateways isolate routing verification from packet parsing and use bounded process-name comparisons. Gateway loads no longer report unrelated verifier errors as a DNS projection budget limit. (#483)
- XDP gateways retry late Host and auxiliary interface binds with static routing when the optional DNS program exceeds the kernel verifier budget. (#483)
- Score groups resist small latency fluctuations and ignore stale carrier pressure after waking or changing winners or pins. (#483)
- Score no longer averages bursts over idle time or keeps unavailable slow-flow alternatives excluded indefinitely. (#483)
- Score limits inconclusive TCP recovery attempts and ignores superseded leases. (#483)
- Score can recover a stalled hot pool from a working cold node and prefer working QUIC paths without disabling ordinary UDP. (#483)
- Temporary target detours in nested Score groups preserve their parent slots. Network changes in the main control loop rearm recovery. (#483)
- Concurrent health checks no longer borrow another caller’s timeout or hide measurements from Score groups. Waking a group checks its custom URL in parallel within the probe limit. (#483)
- Unsent burst tails no longer fail a shared UDP connection. Score recognizes empty UDP requests and replies and accounts for started dials that time out. (#483)
- AnyTLS sessions finish draining when a reservation races retirement. Proxy chains preserve the failing hop, avoid repeated REALITY retries and respect the VLESS datagram limit. (#483)
- Short bursts of link and address updates no longer stop packet capture just because one notification batch filled up. Host capture can rebind after a reload even with DNS projection disabled. (#483)
- Group configuration reads now return the revision of the document they describe. Interrupted reloads force a full recovery on the next reload. (#483)
- Kernel TCP connections pick up changes during sniffing and domain verification without redirecting an existing group decision to a different group. (#483)
- XDP can renew expired DNS entries after a routing bitmap change and use coarse monotonic clocks. A widened zero-copy queue plan falls back to smaller rings when needed. (#483)
- The connection pool discards idle TLS tunnels closed by the peer even when unread TLS records precede the TCP FIN on Linux and Android. (#483)
- QUIC clients verify IP addresses against `iPAddress` subject alternative names without sending them as SNI, including bracketed IPv6 addresses from share links. (#483)
- REALITY reports client version 1.8.2 so servers requiring that minimum version accept the connection. (#483)
- Adding the first Score group by reload enables its configured QUIC probes without a restart. A shared proxy carrier loss counts once for bare-node health and dial ranking, even when several flows report it. Target refusals and ambiguous post-setup I/O do not demote the proxy. (#483)
- Keep enough memory to reopen XDP Host egress after an MTU or link change by reserving the private TUN FIFO's share at startup. (#483)
- Retry interrupted XDP and TUN topology snapshots when concurrent interface changes interrupt a kernel dump, preserving healthy Host bindings during transient changes. (#483)

### Removed

- Retire userspace XDP Core forwarding, firewall and NAT from the proxy branch. Reject the removed profile and keys instead of bypassing policy. XDP and TUN retain explicit Endpoint execution; omitted datapath still selects TC. (#483)

### Internal

- Bring the English and Chinese README up to date with the TUN and XDP backends, link doona for Android, and drop the macOS and Windows roadmap item. (#625)
- Update the English, Simplified Chinese and Traditional Chinese docs to match the new datapath: TUN and XDP inputs, netstack and capture budgets, DNS pipeline semantics, the Native API and the CLI. (#624)
- Keep the real-kernel gate details in the `honk-real-ebpf-tests` skill only, and list the code changes that start the `ebpf` lane. (#624)
- Separate Gateway instruction generation from Linux resource checks. Compare complete XDP, auxiliary and Host streams against Linux x86_64 and aarch64 fixtures and report the first differing slot with its PC and reference region. (#609)
- Read the adaptive clock events with the owner snapshot in the driven-kernel clock tests, so a stale snapshot cannot satisfy the wait. (#622)
- Wait for transmit publication before checking adaptive qualification. (#622)
- Log "XDP admission closed; UMEM retained until process exit" again when the XDP datapath finishes shutting down, as the daemon smoke gate expects. (#622)
- Build the optimized real-kernel test binaries in their own CI step and reuse them in the gate steps, which now get 120 minutes. (#622)
- Run every real-kernel gate even after one fails, run each TUN case as its own gate, and list each gate's result and time in the job summary. (#622)
- List the ignored tests that no real-kernel gate runs, as a report that does not fail the job. (#622)
- Write the XDP, TUN and Host smoke artifacts on guest tmpfs and copy them to the workspace without ownership when the gate ends, as the shared workspace refuses chown and reads of files still being appended. A failed copy warns and keeps the smoke result. (#622)
- Stop the TUN daemon before quiescing the source link in the TUN smoke, skip fdinfo entries that close during the identity scan, and run five more kernel tests in the XDP daemon smoke. (#622)
- Wait until the kernel has finished sending MLD reports on the TUN before the TUN smoke starts counting its packets. (#622)
- The Android check in CI can configure BoringSSL and passes again. (#651)
- The CI report accepts test inventories up to 2 MiB and names the reason when it rejects a report artifact. (#626)
- The XDP DNS shadow rollback test counts the gateway DNS query table that stays charged after the first held query. (#616)
- Two flaky tests no longer fail on default UDP health probes or on an AF_XDP queue still being released. (#621)
- The XDP Host shadow verifier budget test uses 2400 process-name rules, enough to exceed the Linux 6.12 verifier budget, and reports the verified instruction count when the program still loads. (#618)
- Reuse each TCP payload candidate's pacing-rate calculation for TSO sizing without changing pacing, recovery, or memory limits. (#483)
- Look up a received TCP packet's flow slot once when determining Endpoint ownership and RX qualification; the admission rules are unchanged. (#483)
- Avoid repeated topology queries on quiet XDP service turns while retaining link-loss detection. (#483)
- Reserve AF_XDP TX owner slots without a linear scan; partial frame completions cannot release a packet owner. (#483)
- Publish borrowed RX packets once per batch without allocating retained slots, preserving frame custody on a callback panic. (#483)
- Share a bounded scope lock across eligible physical Endpoint TCP input and deliver stream readiness after unlocking; mixed packets still follow per-packet admission. (#483)
- Generate physical Endpoint replies from the retained return path without reacquiring the scope lock; queued CPU output keeps priority. (#483)
- Drain already accepted output on graceful packet-scope shutdown without waiting for unrelated ingress. (#483)
- Let a single XDP realm owner batch established TCP packets on an unchanged return path while older output is still held by its consumer. (#483)
- Outbound flow tracing and task ownership no longer require separate Cargo features. Group decisions retain each member’s evidence when multiple members select the same node. (#483)
- Core routing and DNS share the same observation code with or without the native API. Recording still requires an attached recorder; Clash-only mode keeps its name-based selection. (#483)
- Rust callers constructing `ConnectionEntry` without `native-api` supply `routed_outbound` and `rule_traffic` (both optional), and set `has_flow` only for a recorded flow. (#483)
- TCP and UDP dial races keep the selected route and its feedback together; DNS still owns only its chosen route. (#483)
- The `udp` and `udp_io` benchmarks both require `udp-bench`. Production builds use `url` without pulling in the `reqwest` test client. (#483)
- Routing fault injection is available only in unit tests. Linux XDP and TUN share the reader-grace implementation while keeping separate kernel maps and memory accounting. (#483)
- Use fixed protocol slots and one shared UDP source interface while keeping stream admission attached to its I/O. (#483)
- Drive UDP packet operations inline, preserve pending frames and send only accepted prefixes without replaying datagrams. (#483)
- Remove obsolete outbound probe examples; retain the REALITY lab driver and address-race benchmark. (#483)
- XDP retention tests use the daemon's `PeerAuthority` instead of the test-only `Peer` and `PeerPolicy`. Completion batches without a local driver or peer pin go directly to batch release. (#483)
- Split `honk-xsk` topology into shared RTNL, physical capture and TUN modules. The XDP workers and auxiliary TUN I/O loops stay separate: merging them cost cycles in hardware PMU measurements. (#483)
- Separate reload preparation, fencing, publication and recovery; share execution-profile validation and remove production-only overhead from DNS projection test counters. No configuration or API changes. (#483)
- Separate packet protocol ownership from device custody and share Direct relay admission across packet ingress paths. No configuration or API changes. (#483)
- Group packet-device, Linux gateway and TC backend selection at their owning module boundaries. Configuration and APIs are unchanged. (#483)
- `honk-xsk` can classify LAN and WAN declarations and build their physical layout from one topology snapshot, reporting device-specific refusals together. (#483)
- Traffic and DNS routing share a standalone matcher crate that can be tested without a daemon or geodata files. (#483)
- Add a transport-independent DNS policy executor and test it separately from the daemon. The running daemon still uses its existing DNS path. (#483)
- Split XDP admission, queue service, forwarding and output retention into source modules. (#483)

## [0.1.0-beta.7] - 2026-11-24

### Added

- Define a TCP proxy chain of two to four supported nodes with `via: front -> mid -> land` in `node {}`. Later hops must support an existing stream and cannot use hostname-based TLS ECH discovery. Groups can select a chain, and the native API reports it as `chain` with its own health and Score. Its ID stays stable across display-name changes and changes when a hop's physical identity or order changes. (#510)
- Hysteria2 chain entries keep the opener and first payload in one scatter write when observation is enabled. Only submitted payload bytes count toward the final request's send milestone. (#510)
- A completed VMess exchange no longer counts as a relay failure when its physical WebSocket peer closes normally before the empty upload terminator. (#510)
- Queued native probes keep their admitted DNS and bootstrap configuration across reload, including separate XHTTP download peers. They skip physical peer lookups when the destination has no eligible address. (#510)
- A successful Clash delay test of an unregistered ordinary node updates its display history without changing health or Score. (#510)
- `honk-outbound` builds with `rprx` and `owned-tasks` enabled together without `flow-observation`. (#510)
- Groups accept `exit`: TCP dials the selected leaf, then each nested exit from the innermost group out, up to four physical hops. A failed path to a shared exit does not mark other paths to that exit down. Recovery uses an existing configured HTTP check through the affected path. A group exit does not forward UDP; an explicit `block` remains terminal. (#511)
- Chains and group exits can carry UDP when every hop supports tunneled TCP and the last hop supports Trojan or native VLESS UDP. Configured Trojan chains may share an association across a client’s destinations. Multi-hop group exits open one association per flow. Group exits, including one-node collapses, cancel a pending first datagram if its selected path is withdrawn before the transport accepts it. (#512)
- Routed UDP failures affect the identified carrier, framing operation or ordered prefix in the matching UDP domain and address family. Active recovery uses an explicitly configured `udp_check_dns` target on the original path. Removing that path ends its active checks. (#512)
- A reload that reassigns a group slot or changes its composed UDP capability can raise its minimum routing generation. Cached flows that need a new endpoint on that slot are dropped before dialing if their generation is missing or too old. (#512)
- `use_host` rule files support domain aliases: A/AAAA replies include the CNAME chain and target records, and bootstrap-hook lookups such as node server and download URL hosts follow matching aliases. (#485)

### Changed

- Automatic geodata updates run daily at 03:00 local time, plus the existing random delay of up to an hour, instead of every 24 hours. A schedule stored with `interval_hours` keeps its interval. (#484)
- `assets.geodata` takes `auto_update`, `cron` and `checksum`, written into the stored geodata settings at startup like the download URLs and route. (#484)
- The native API's geodata `auto_update` accepts a `cron` expression in place of `interval_hours` and reports it in `cron`. (#484)
- Cron schedules skip nonexistent local times and use the first occurrence of a repeated time. Startup and API changes reject a schedule with no future occurrence in the local time zone; a later time-zone change is reported without dropping pending failure retries. (#484)
- `docker-compose.yml` mounts the host's `/etc/localtime` read-only, so the container uses the host's time zone for log timestamps and the geodata schedule instead of UTC. (#484)
- Full builds embed doona 0.1.0-rc.7 with both editions. (#536)
- Health checks pause for every idle group policy after `idle_timeout` (default 1800 seconds) without traffic. Automatic groups resume probing their direct members on the next selection while keeping unselected Selector branches suspended; a Selector's current TCP and UDP picks, manually pinned automatic-group members (including custom `check_url`), and non-builtin `final` nodes keep being probed and wake immediately on change, and idle automatic groups still recover when all members fail TCP, data UDP, or a custom `check_url`. (#527)

### Fixed

- honk-core loads its eBPF programs on Linux 7.4 again; the 7.4 verifier rejected how packet headers were copied. (#488)
- Held-first-packet UDP is no longer disabled at startup when the `nfnetlink_queue` module is built but not loaded, as on Debian 13: honk binds the queue and the kernel loads the module. When the module cannot be loaded, the startup warning says so. (#520)
- A `routing` line holding only a vertical tab is ignored with a warning instead of crashing the parser. (#535)
- The native API accepts provider names outside `[A-Za-z0-9_.-]`, such as `机场`, and writes them quoted. (#518)
- After a userspace TCP relay reads EOF, its 30-second idle timeout covers the final flush and write-side shutdown. Delayed polling no longer extends an idle drain. On timeout, the returned byte totals count only bytes accepted by the destination. (#526)
- Kernel route trace keeps decoding rule hits on large policies: the per-policy and retained rule-text dictionary budgets grow from 64 KiB / 1 MiB to 128 KiB / 2 MiB; an oversized dictionary previously turned kernel route tracing off, with a warning at startup and reload. (#502)
- Routing traces from the native API (`POST /api/v1/routing/trace`) no longer fail with `413 request_too_large` on larger policies; the step limit now covers the whole loaded policy. (#504)
- WebSocket TLS nodes without an explicit `sni` offer the WebSocket `Host` name as SNI, so CDN-fronted nodes addressed by edge IP connect instead of failing certificate verification. (#514)

### Security

- Update `url` to 2.5.9 for RUSTSEC-2026-0592, a stack overflow in `Url::origin()` on nested `blob:` URLs. (#534)

### Internal

- SOCKS5, Shadowsocks, Trojan, VMess and VLESS outbounds can run their handshake over an already connected stream, in preparation for proxy chains. XHTTP, TLS that discovers its ECH configuration through DNS, and VLESS with Vision, encryption or TCP multiplexing are refused. Nothing changes for users yet. (#509)
- Build with Rust 1.100. (#533)
- Parser conformance cases follow the reordered reference examples. (#506)
- Parser conformance cases point at the start guide fences after the guide gained new examples. (#522)
- Tests that free an ephemeral port and rebind it, or open TCP and UDP on one port number, now use a loopback address of their own, which keeps them off the shared 127.0.0.1 port pool and narrows the AddrInUse race with parallel tests; a wildcard bind elsewhere can still take a freed port. (#498)
- The UDP endpoint closure tests check that the endpoint released its socket through a weak handle instead of rebinding the freed port. (#498)
- Janitor tests that count candidates per tick no longer trip the wall-clock scan budget on a loaded debug build, and password-mode API tests give the PBKDF2 derivation its own request timeout. (#486)

## [0.1.0-beta.6] - 2026-11-09

### Added

- DNS request rules accept `subtag(...)`, which resolves the server hosts of nodes from matching subscriptions through a chosen `-> direct` upstream (for example a provider's own DoH) instead of the bootstrap resolver. Each DNS generation precomputes host policy outcomes; native flow traces explicitly mark consumption of these decisions as incomplete evidence (`not_instrumented`). (#463)
- Add default-off `dns-syslog` Cargo support to send client DNS outcomes to a configured TCP syslog receiver with `global.syslog_dns_enabled` and `global.syslog_addr`, independently of native API history. (#462)
- Preserve complete DNS answers and include deduplicated IP, CNAME and record-type arrays for search. (#462)
- Include monotonic processing time as numeric `duration_ms` and final upstream name as `upstream` in DNS audit events; cache responses use `cache`, and results without upstream metadata use null. (#462)
- Configure sender hostname and application name only in syslog headers using `global.syslog_hostname` and `global.syslog_app_name`, avoiding duplicate fields when receivers parse the JSON body. (#462)
- Reuse one TCP connection with octet-counted whole events, bounded batching and reconnect backoff. (#462)
- Emit a fixed RFC 5424 header and JSON schema; optionally prefix CEE with `global.syslog_cee_enabled` (default false), and reject obsolete format-template settings. (#462)
- Preserve final-upstream and response-source metadata when a concurrent DNS query reuses an in-flight result without a cache hit, including stale-cache fallback. (#462)
- Include a readable `message` in DNS audit JSON so CEE syslog receivers can display each event; VictoriaLogs maps it to `_msg` instead of using its missing-message placeholder. (#462)
- Keep the DNS audit event when a delivered response's answers cannot be rendered, with `answers: null` and the reason in `answers_omitted`. (#462)

### Changed

- The shipped `honk-core` binary now allocates through jemalloc instead of mimalloc; `-stock` archives still use the system allocator. (#455)
- The `honk-core` Cargo feature formerly named `mimalloc` is now `jemalloc`; builds with `--no-default-features` keep the system allocator. (#455)
- Release downloads label the default allocator `jemalloc-*` instead of `mimalloc-*`. (#455)
- Removed the mimalloc-only `HONK_MI_COLLECT_SECS` and `MIMALLOC_PURGE_DELAY` environment variables and the worker idle-collection machinery they controlled. (#455)
- Runtime jemalloc options use `_RJEM_MALLOC_CONF`, not `MALLOC_CONF`: the crate prefixes jemalloc symbols and the environment variable with `_rjem_`. (#455)
- Startup verifies only the TC programs the configured interfaces bind (plus one routing target when they bind none), so a WAN-only Ethernet host no longer loads the LAN or L3 variants. Later variants are verified outside the shared backend lock and become bindable only after receiving the current routing generation; a failed variant does not block independent variants. Logging and event-consumer cancellation preserve the original map FDs required by deferred loads. (#450)
- Full builds embed doona 0.1.0-rc.6 with both editions. (#472)

### Fixed

- Bound each DNS cache shard's answer bytes to `max(entry capacity × 1 KiB, 65,535 bytes)`, evicting LRU entries when large answers fill the budget. (#454)
- Inline DNS cache insert/remove accounting in size-optimized builds. (#454)
- Group probes measure up to 10 members at once, so a slow member no longer leaves later members at `deadline`. (#459)
- Probe target resolution failures are logged with the host and DNS error instead of appearing only as `address_unavailable`. (#459)
- Probe targets fall back to bootstrap DNS when the running DNS configuration cannot answer, so `asis` routing no longer reports every probe as `address_unavailable`. (#459)
- A refused `--store db` start no longer leaves an empty state database, or its data directory, behind. (#467)
- Subscription connection and HTTP status failures name the selected node and group in the log. Classified fetch failures report their stage and available outbound attribution in native API provider `last_error.details`, including completed failures retained during shutdown; unusable subscription content reports `parse_failed`. (#451)

### Internal

- Move the aya family to userspace `aya` 0.16, `aya-obj` 0.6, `aya-log` 0.4 and kernel-side `aya-ebpf` 0.3, adapting call sites to the new map, loader and TC context APIs while preserving programs, map names and shared binary layouts. (#436)
- Make shared payload padding explicit and restrict locked-value `Pod` implementations to the three audited payloads; reject stale BTF schemas without changing existing field offsets or map-value sizes. (#436)

## [0.1.0-beta.5] - 2026-11-03

### Added

- Formal releases attach `.deb`, `.rpm` and Arch Linux packages for `x86_64` and `aarch64`, which install `honk-core`, `honk-core.service` and an example configuration. (#417)

### Changed

- Full builds embed doona 0.1.0-rc.5 with both editions.
- Add reloadable `global.shutdown_wait_connections` (default `false`). Set `true` to retain the previous five-second connection grace; mandatory cleanup and native HTTP shutdown are unchanged. (#410)

### Fixed

- AnyTLS nodes with `min_idle_session` above one now keep that many idle sessions open. The pool janitor previously reused the idle session it already had and never dialed the rest ([#260](https://github.com/daeuniverse/honk/issues/260)). (#405)
- Clash subscriptions that pin a server certificate with `fingerprint` now import it as `tls_pin_sha256` instead of failing the TLS handshake. (#420)
- Clash and Clash-compatible subscriptions keep VMess nodes whose `udp: true` claim honk cannot honor; the node now imports for TCP instead of being dropped. (#443)
- Clash and sing-box subscriptions import WebSocket upgrade headers other than `Host`, so nodes that require `ws-opts.headers.User-Agent` are no longer dropped. The headers participate in node identity and are sent on the upgrade. (#421)
- Direct and supplied-TCP WebSocket dials enforce the same header limits and reserved-name rules as subscription admission, before network I/O. (#421)
- sing-box keeps empty WebSocket header strings and rejects invalid or conflicting claims instead of silently dropping them. (#421)
- Structured node errors retain the actual transport or header field instead of being mislabeled as XHTTP errors. (#421)
- Clash WebSocket Host extraction retains its first-usable scalar and lazy fallback behavior while additional headers remain strictly checked. (#421)
- Subscription stream-normalization failures retain their canonical field alongside the original entry index, preserving transport context without exposing supplied header names or values. (#421)
- A TCP health-check cooldown no longer skips a node's due UDP probe, and an emergency TCP probe no longer clears UDP cooldowns. (#408)
- Health-check cycles skip worker creation when both TCP and UDP probes are cooling down. (#408)
- When NFQUEUE is unavailable at startup, configuration writes and reloads are no longer refused because `global.nfqueue_enable` needs a restart; the reloaded configuration keeps NFQUEUE disabled. (#407)
- A subscription that shares a node with another subscription now loads its other nodes; the shared node stays with the subscription that published it first. (#406)
- Retry failed subscription fetches with exponential backoff instead of waiting for the full refresh interval. (#412)
- Traffic on L3-typed interfaces whose driver still sends Ethernet frames (for example RAWIP cellular modems) is intercepted again. (#427)

### Security

- AES-GCM no longer uses a `ctutils` release whose mask generation and `u128` comparisons are not constant-time (RUSTSEC-2026-0385); `ctutils` is now 0.4.7. (#441)

## [0.1.0-beta.4] - 2026-10-30

### Added

- `ui: 'embedded-lite'` serves doona lite from the binary, and full builds embed doona 0.1.0-rc.4 with both editions. (#363)

### Changed

- Negative cache-hit outcome expiry uses the stored deadline, excluding preferred-family waits without reconstructing the deadline from a rounded TTL. Wire TTLs and routing behavior are unchanged. (#390)
- Clash `/stats.dns` reports DNS socket admission refusals and timeouts, proxy admission timeouts, and idle resources selected for pressure retirement, without per-query warnings. (#390)
- DNS UDP client admission now shares one process-wide budget across reloads; requests in retiring generations keep their permits until they finish instead of receiving a fresh quota each generation. (#390)
- Tests that replace the process-global bootstrap resolver run in an isolated child process. (#390)
- The lint gates compile the DNS benchmarks. (#390)

### Fixed

- WebSocket and gRPC nodes whose path or service name contains a space now connect instead of failing with "invalid uri character"; non-ASCII text is now normalized to percent-encoded UTF-8 ([#378](https://github.com/daeuniverse/honk/issues/378)). (#382)
- The standalone `dns.bind` UDP listener handles much higher concurrent query load. Up to four supervisors, bounded by the Tokio worker count, receive datagrams in batches of up to eight, and an answer that is ready on its first poll is sent without spawning a task. A recent cache hit with an unchanged address set skips the route-projection locks for up to one second, so its route may expire up to one second later than the cache entry. (#381)
- Sockets owned by upstream DNS use one bounded budget that persists across reloads. Under pressure, idle transports are reclaimed and a busy direct UDP upstream spreads over up to four sockets per address. A query whose upstream cannot obtain a socket is answered with `SERVFAIL`. (#381)
- Concurrent UDP DNS client queries per DNS generation are capped at `min(1536, MemTotal / 4 / 256 KiB)`, replacing the previous cap of at most 256, with a fallback of 1536 when `MemTotal` is unreadable. Above the cap, `dns.bind` answers `REFUSED` and transparent port-53 UDP drops the query. (#381)
- The startup descriptor-budget log replaces `dns_slow` with `dns_sockets` and `dns_udp_queries`. (#381)

### Internal

- Changelog entries come from per-PR fragments in `changes/`, and release notes list the released CHANGELOG section with the embedded doona version. (#364)
- The README follows the doona README layout, with a table of release builds and both kinds of web UI. (#364)
- CI path filters list only the files each lane reads, the release-script tests run on every PR, and the CI report shows unfinished runs as pending. (#364)

## [0.1.0-beta.3] - 2026-10-27

Summarised from the [release notes](https://github.com/daeuniverse/honk/releases/tag/v0.1.0-beta.3), which list every change. Interface and VLAN handling changed for existing configurations: see the [migration guide](doc/migration/en/v0.1.0-beta.3.md).

### Changed

- honk plans and owns interface hooks per interface index, with type-aware framing and lazy reconciliation. (#352, #353)
- A missing or late interface no longer aborts startup, and TCX links follow device deletion and recreation. (#353)
- Per-device sysctl paths and the `interface_binding` degradation report interface setup failures explicitly.

### Fixed

- Bond interception and replies stay on the logical master, so active-backup failover keeps working while LAN bridge ports remain covered. (#354)
- VLAN-tagged and unsupported frames go to their own upper device. To manage a VLAN subnet, list the VLAN subinterface (for example `eth1.20`); a parent-only configuration no longer black-holes that subnet. (#355)

## [0.1.0-beta.2] - 2026-10-25

Summarised from the [release notes](https://github.com/daeuniverse/honk/releases/tag/v0.1.0-beta.2), which list every change.

### Changed

- The per-source UDP new-flow budget is 1024/s per CPU.
- The UDP endpoint pool scales with RAM: a quarter of `MemTotal` at 64 KiB per endpoint, capped at 32,768.
- The 64 KiB UDP receive buffers moved out of endpoint and source task futures, cutting per-source and per-destination memory.
- BBRv3 is the default BBR for QUIC, and direct QUIC dials bind fresh sockets to recover from carrier loss.

### Fixed

- All client sources share one reply-socket pool per peer, so more than seven foreign peers no longer kill an ordinary full-cone endpoint or drop replies; flows that end by themselves are no longer fenced.

## [0.1.0-beta.1] - 2026-10-23

Summarised from the [release notes](https://github.com/daeuniverse/honk/releases/tag/v0.1.0-beta.1), which list every change. Configuration moved since `v0.0.1.beta.84`: see the [migration guide](doc/migration/en/v0.1.0-beta.1.md).

### Added

- The opt-in native API (`native-api`) serves authenticated HTTP and SSE over runtime, sources, DNS, probes and lifecycle, and `native-ui` embeds the web UI. The Clash API remains the default.

### Changed

- AnyTLS uses eight carriers per node, a 1 MiB per-session write budget and single-copy frame serialization, raising upload throughput and lowering CPU and new-stream latency.
- Release archives are split by API (`full`, `clash-api`, `native-api`) and ship with `SHA256SUMS` and build provenance.
- Runtime state lives in `<data_dir>/state/honk.db`, `cache_file.enabled` changed meaning, and download defaults moved to the new `assets` block.

### Fixed

- A cancelled AnyTLS write no longer sends a payload the caller never accepted, and a spread re-election no longer fails a healthy pool or trips its dial breaker.
- OpenWrt kernels start from their external BTF.
- Shared UDP sources survive malformed SOCKS5, Trojan and Juicity datagrams.
- QUIC session tickets honour `skip_cert_verify`, and a reload restores warm carriers and probes.

[Unreleased]: https://github.com/daeuniverse/honk/compare/v0.1.0-beta.8...HEAD
[0.1.0-beta.8]: https://github.com/daeuniverse/honk/compare/v0.1.0-beta.7...v0.1.0-beta.8
[0.1.0-beta.7]: https://github.com/daeuniverse/honk/compare/v0.1.0-beta.6...v0.1.0-beta.7
[0.1.0-beta.6]: https://github.com/daeuniverse/honk/compare/v0.1.0-beta.5...v0.1.0-beta.6
[0.1.0-beta.5]: https://github.com/daeuniverse/honk/compare/v0.1.0-beta.4...v0.1.0-beta.5
[0.1.0-beta.4]: https://github.com/daeuniverse/honk/compare/v0.1.0-beta.3...v0.1.0-beta.4
[0.1.0-beta.3]: https://github.com/daeuniverse/honk/compare/v0.1.0-beta.2...v0.1.0-beta.3
[0.1.0-beta.2]: https://github.com/daeuniverse/honk/compare/v0.1.0-beta.1...v0.1.0-beta.2
[0.1.0-beta.1]: https://github.com/daeuniverse/honk/compare/v0.0.1.beta.84...v0.1.0-beta.1
