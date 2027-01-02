# Outbound and proxy stack

The outbound stack connects a selected leaf node to the proxy server or target and handles the protocol bytes between them.

## Scope

With the opt-in `socket-protect` feature, an embedder can require permission for each physical outbound socket before bind or connect. Refusal closes the socket. Only a known loopback peer is exempt; shared and roaming sockets are always protected. Network changes retire cached transports and old preconnects. The Linux daemon retains its existing socket-mark policy by default.

The stack starts after routing and group selection have produced one leaf
`Node`. It owns capability dispatch, reusable protocol state, transport setup,
TLS and REALITY, proxy framing, and the TCP or UDP-facing object returned to the
control plane.

It does not define the node configuration surface; see
[Node reference](../reference/nodes.md). It also does not choose a group
member or define health policy; see [Group design](./groups.md).

An ordinary caller receives one of:

- `ProxyStream`, an established target-bound TCP byte stream; or
- `Arc<dyn PacketTransport>`, an established framed packet path for one UDP target.

Speculative UDP dialing first returns `PreparedUdpTransport<T>`. A commit is fallible and returns the selected `Arc<T>`; dropping an unselected preparation rolls it back. A source-shared protocol commits its transport into a core-owned source attachment, so several five-tuple endpoints can share one receiver. Every shared association uses `MultiTargetTransport`, including VLESS XUDP/Mux.Cool, Hysteria2 and TUIC.

The sole receiver polls the same inline operation across waits. A full receive batch grows from one to four to sixteen slots only when the transport reports a backlog and the memory budget grants the next tier. An atomic send commits a nonempty prefix of complete application datagrams, not QUIC fragments. Hysteria2 and TUIC batch payloads that each fit one QUIC frame. A fragmented head resumes at its first unsent fragment; reliable writers retain their progress through flush. This avoids heap-allocated packet futures, not protocol buffer allocations.

`direct` reaches the target without a proxy protocol. `block` terminates the
request. Every other handler turns the selected node into bytes understood by
its proxy server.

`honk-core` re-exports outbound dialing, groups, and health checking as `honk_core::{proxy, group, outbound}`.

## Implementation ownership

Public transport types live in `proxy` and `quic`; the `quic_boring` facade has been removed.
Implementations are split into ordinary Rust modules:

| Area | Implementation owners |
| --- | --- |
| Proxy contracts | `proxy/{error,packet,outbound,registered,registry}.rs` |
| Protocol families | `proxy/shadowsocks/{mod,aead2022,stream,datagram}.rs`; `proxy/vless/{mod,handler,mux,cool,encryption}.rs` |
| QUIC | `quic/{path_health,flow_control,metrics,client,stream}.rs`; `quic/engine/` |
| AnyTLS | `proxy/anytls/{padding,writer,overflow}.rs` |
| Score and health | `group/score/{model,selection,flow,wave,pressure,verification}.rs`; `alive/{health,urltest,route_health}.rs` |
| Session pool | `session/{maintenance,speculative}.rs` |
| Stream transports | `proxy/transport/{grpc,h2_io}.rs`; `proxy/transport/xhttp/{browser,preparation,request,response,runtime,session,stream,upload}.rs` |
| Pooled runtime lifecycle | `runtime/pooled.rs` |

Shared state lives in the common parent module; child implementations do not
make its fields public. REALITY, TLS, stream transport, and UoT stay shared
rather than VLESS-owned. Existing test topic names stay intact within their
owning family. Physical file/line and defining-module metadata change with
ownership: public re-exports do not preserve `type_name` or default tracing
targets. Filters for `vless_mux` and `shadowsocks_2022` now use
`honk_outbound::proxy::vless::mux` and `honk_outbound::proxy::shadowsocks::aead2022`.

## Registry and capability model

```mermaid
flowchart LR
    G[Selected leaf Node] --> R[OutboundRuntimeRegistry]
    G --> P[ProxyRegistry / RegisteredProtocol]
    R --> N[NodeRuntime / ProtocolRuntime]
    P --> T[TcpOutbound]
    P --> U[PacketOutbound]
    P --> W[WarmableOutbound]
    P --> Q[ProbeableOutbound]
    T --> S[Shared transport and protocol codec]
    U --> K[PacketTransport]
    S --> B[Proxy server bytes]
    K --> B
```

`ProxyRegistry` selects the first registered protocol in a fixed slot. Built-ins dispatch directly; only custom handlers supply capability objects. Unsupported operations are refused.

- `src/proxy/mod.rs`: `ProxyStream::into_tcp_stream` preserves the zero-copy splice downcast invariant. The `ProxyStream::into_vision_splice` method in `proxy/vless/handler/stream.rs` follows the same vtable-dispatch rule for the unwrapped Vision TLS/REALITY carrier type. A new wrapper around that carrier therefore disables its splice handover. `PreparedUdpTransport<T>` keeps speculative publication behind one consuming commit and returns the exact selected `Arc<T>`. `WarmAttempt` holds the retention lock across establishment; failure or cancellation rolls back only its inserted bit.

### Capability traits

`WarmRequirement::Session|Udp` selects the reusable state to establish. VLESS
resolves the two requirements independently from its TCP and UDP paths. A
UDP-only Xray pool therefore does not make Selector warming open that pool.

| Trait | Operations | Contract |
| --- | --- | --- |
| `TcpOutbound` | `dial`, `dial_with_tcp`, `dial_runtime`, `dial_runtime_marked` | Opens a target-bound `ProxyStream`. `dial_with_tcp` may consume an already connected bare server socket. `dial_runtime` pins session-owning work to the captured generation. `dial_runtime_marked` carries a routed direct flow's `DirectMark`; only Direct applies it, and every other handler refuses it. `ProxyRegistry` runs marked and unmarked dials through the same generation fences. |
| `PacketOutbound` | `dial_udp_transport`, `dial_udp_transport_runtime`, `dial_udp_transport_runtime_marked`, `dial_udp_transport_speculative_runtime` | Opens or prepares the ordinary `PacketTransport` contract. Runtime and speculative variants prevent reload or cold-race work from consulting mutable current state. The marked variant follows `dial_runtime_marked`. |
| `WarmableOutbound` | `warm(runtime, timeout, WarmRequirement)` | Establishes only the reusable state named by the requirement. Hysteria2 uses `Udp` to verify server admission; VLESS may map `Session` and `Udp` to different pools. |
| `ProbeableOutbound` | `test_connectivity` | Tests raw proxy-server reachability. Protocols may override the default marked TCP connect. |

`PacketTransport` exposes the relay target, `send_packet`,
`send_packet_confirmed`, and `recv_packet`. `send_packet_confirmed` is the
stronger first-packet admission point for queue-backed tunnels. Full-cone
protocols can also declare that server metadata authoritatively names the reply
source. For source-shared protocols, core serializes sends from endpoint views
and owns the transport's single receive loop.

No production UDP handler returns a raw socket or a loopback bridge. Direct and
SOCKS5 wrap native sockets behind `PacketTransport`; tunnel protocols implement
framing on their actual transport.

### Protocol descriptors

`src/descriptor.rs` owns `ProtocolDescriptor`, the single per-protocol facts table.
Predicates take the concrete node, because the VLESS `network` and TCP path, and
the Trojan transport, affect capability or pooling. Trojan, AnyTLS, and
WireGuard share `network_allows_udp`. VMess and VLESS use their respective
`udp_enabled()` predicates.

| Protocol | `supports_udp` | `pool_ready_streams` | `pool_bare_tcp` | Generation runtime | Share-link schemes |
| --- | --- | --- | --- | --- | --- |
| Shadowsocks, including 2022 | yes | no | yes | `None` | `ss` |
| Trojan | when `network` is absent or contains `udp` | only `tcp`/empty transport | except XHTTP | `None` | `trojan` |
| VMess | when `udp_over_tcp` is true and `network` allows UDP | no | except XHTTP | `None` | `vmess` |
| VLESS | when `network` allows UDP | no | direct TCP path except XHTTP | `Vless` | `vless` |
| SOCKS5 | yes | yes | yes | `None` | `socks5`, `socks4`, `socks4a` |
| Hysteria2 | yes | no | no | `Quic` | `hysteria2`, `hysteria`, `hy2` |
| TUIC | yes | no | no | `Quic` | `tuic` |
| Juicity | yes | no | no | `Quic` | `juicity` |
| AnyTLS | when `network` is absent or contains `udp` | no | no | `AnyTls` | `anytls` |
| WireGuard | when `network` is absent or contains `udp` | no | no | `WireGuard` | `wireguard`, `wg` |
| Direct | yes | no | no | `None` | none |
| Block | no | no | yes | `None` | none |
| Chain | no for `Own`; see [chain path requirements](#proxy-chains) | no | no | `None` | none |

Ready-stream pooling stores a completed target-bound handshake. Bare-TCP pooling
stores only a connected proxy-server socket; `dial_with_tcp` then performs the
per-target protocol handshake. TCP-multiplexed and QUIC protocols exclude both,
because their generation runtime owns reuse. Direct excludes both because each
flow's socket carries its own rule or global mark. VLESS with direct TCP stays
bare-poolable even when an independent UDP-only Xray pool exists. XHTTP excludes
both preconnect pools because its transport runtime owns physical H2 reuse.

Ready streams are keyed by runtime generation, node identity, and target. Only
flows using the generation that dialed them may acquire them. After a reload
publishes its successor, retiring the old generation removes its ready streams,
target counts, warm claims, and hotness under the pool lock. The pool then
refuses late ready deposits, hotness updates, and warm claims for that
generation. The successor starts with an empty ready namespace. A rejected
reload keeps the active pool state.

Bare-TCP keys remain proxy-server addresses. A health purge removes that
address's bare entries, and only the ready entries of the current generation's
matching identity.

A bare entry has completed only the proxy-server TCP connect. Before reuse, the
pool rejects any queued inbound byte, including a fatal TLS alert. Protocol and
TLS setup have not started, so no server byte can be valid yet. There is no SNI
or alert special case and no handshake retry on that socket. A Ready entry has
completed its target-bound protocol handshake, so already buffered target data
remains valid and does not make it stale.

Registry assembly checks that descriptor capabilities, populated slots, and
runtime kinds agree. A node-dependent entry may carry a packet slot even when
the default node lacks UDP. `block` is the explicit exception: its descriptor
says no UDP capability, but dispatch lets its packet slot through so the
selected block decision can reject the flow terminally. A UDP-disabled node
produces an ordinary capability refusal, which allows configured cold-candidate
fallback. Explicit target policy remains a terminal, health-neutral refusal; it
is not interchangeable with missing UDP support.

### Protocol and UDP inventory

| Handler | TCP behavior | `dial_udp_transport` |
| --- | --- | --- |
| `direct` | Native marked target connect | Native marked UDP behind `PacketTransport` |
| `block` | Rejects | Explicit reject-path exemption; carries no UDP |
| `socks5` | SOCKS CONNECT | RFC 1928 UDP association with one control stream and one relay-connected socket per client source, shared by all its destinations. Each request header names its destination, and each reply returns the real wire source (IPv4-mapped IPv6 as IPv4). A domain source is accepted only as the dialed name on its port and projects to the captured target; any other name is dropped without DNS. On send, only the dialed name is written; any other name goes out as the numeric target. A truncated, nonzero-RSV, fragmented (`FRAG != 0`), or non-UTF-8-domain relay datagram is dropped on its own at DEBUG. An unknown ATYP or control EOF ends the association. Greeting/authentication and the ASSOCIATE request/reply, including relay DNS resolution, each have a five-second timeout |
| `ss` / Shadowsocks 2022 | Shadowsocks stream | Shadowsocks packet framing; one connected server socket and crypto state per client source, usable for every destination (see below) |
| `trojan` | Trojan stream over shared transport | Trojan UDP framing when `network` allows UDP; one associate stream per client source, each frame names its peer |
| `vmess` | VMess stream | Non-connect UoT v2 over `CMD_TCP` to `sp.v2.udp-over-tcp.arpa:0` when enabled |
| `vless` | Direct, H2, or Mux.Cool from the independent multiplex policy | Available when `network` allows UDP; encoding and optional UDP multiplexing select the path |
| `hysteria2` | QUIC stream | Hysteria2 QUIC datagrams |
| `anytls` | AnyTLS logical stream | UoT v2 logical stream |
| `tuic` | TUIC v5 QUIC stream | QUIC datagrams or uni-stream fallback |
| `juicity` | Juicity QUIC stream | One length-framed QUIC bi stream per client source, carrying every destination |
| `wireguard` | Inner TCP flow in a userspace WireGuard tunnel | One inner UDP socket per client source, addressing every allowed destination |
| `chain` | Each hop after the entry uses the preceding hop’s stream or datagrams. See [Proxy chains](#proxy-chains) | UDP exits include Shadowsocks, Trojan, VMess UoT v2, native VLESS and QUIC. Configured chains can share a source association with a Shadowsocks, Trojan or VMess UoT v2 exit. |

Shadowsocks (legacy AEAD and 2022) serves every destination of a client source
from one `MultiTargetTransport`: one marked socket connected to the server and
one set of crypto state. For 2022 it also holds one client session ID, one
monotonically increasing packet counter, and one pair of server-session replay
windows that never reset per destination. The default target's address header is
pre-encoded; other destinations are encoded into a stack buffer. `recv_packet`
returns the authenticated inner address as the peer, so a reply from a
never-contacted host reaches the core as that host. IPv4-mapped IPv6 is
normalized to IPv4. A domain source is accepted only as the dialed domain and
port (ASCII case-insensitive) and is projected to the dialed target; any other
domain is dropped without DNS. On send, only the dialed name is written per
datagram; any other name goes out as the numeric target. Short, wrong-key,
replayed, bad-address, or unprojectable datagrams drop only themselves. 2022
replay state is committed only after the address decodes. The outer socket stays
connected to the server, so the server's own NAT behavior decides whether an
unsolicited peer can reach the client.

`honk-core` and `honk-tool` enable `rprx` by default. Without it, VMess and VLESS nodes still parse.
Ordinary UDP group selection skips these leaves. Dialing one directly returns `MissingProtocolHandler`.
Feature-off builds allocate no VLESS runtime pools or carrier semaphores. The backend tests require `rprx`.
The feature-boundary integration test links the normal library.

Unknown transports, invalid pins/REALITY keys, and reserved built-in names/protocols fail closed.

## Runtime ownership and reload

`src/runtime.rs` defines `OutboundRuntimeRegistry`. It is the control plane's
single owner of reusable outbound state for one immutable configuration
generation, and it maps `Node.id` to `NodeRuntime`:

- immutable `Arc<Node>` configuration;
- the node-aware `udp_capable` result;
- one `ProtocolRuntime` selected by the descriptor; and
- optional transport-owned XHTTP state beside, not instead of, the protocol runtime.

`ProtocolRuntime` is `None`, AnyTLS state, `VlessRuntime`, one type-erased QUIC
client slot, a `WireGuardRuntime` slot, or a chain `RouteRuntime`. With `rprx`,
every VLESS node owns a `VlessRuntime`. It contains only the
H2/shared-Cool/separate-Cool pools selected by configuration, plus its configured
TCP/UDP warm selection and the lazy private source-ID key. Handlers stay
stateless with respect to these generation-owned resources.

- Structured or imported raw TCP TLS ALPN lives in `TlsOptions.alpn`, with the flat serde name `tls_alpn`, omitted when empty. `Node::validate_protocol` requires enabled ordinary TLS on AnyTLS or on TCP Trojan/VMess/VLESS. It rejects REALITY, WS, gRPC, and QUIC overrides, and bounds names to 1–255 bytes and the encoded list to 65,533 bytes. Nonempty ALPN derives a child UUID v5: the base ID is the namespace, and the JSON tuple `["tls-alpn", <ordered list>]` is the name. This separates it from arbitrary credential text. Empty lists keep that base ID, including VLESS's re-derived identity. URI/v2rayN ALPN compatibility and TUIC's separate `tuic_alpn` are unchanged.

XHTTP is a separate H2-only profile. Canonical nodes carry `["h2"]`. Ordinary TLS and REALITY configure that offer without changing the raw-TCP, WS, or gRPC profiles. Ordinary TLS rejects a peer that does not negotiate H2, before sending proxy bytes. Authenticated REALITY selects H2 by transport contract: official Xray deliberately omits server ALPN. Explicit cleartext XHTTP requires H2 support at the peer. Its canonical request and TLS or plaintext shape participates in node identity and reload reuse.

Admission-scoped TCP feedback starts once, at the first admitted physical attempt or before a logical open on a reused session or QUIC connection. Feedback stays unstarted while a cold admission waits. A completed path without either boundary keeps the completion fallback.

### Generation lifecycle

Startup builds and validates the full runtime registry before publication.
Reload builds a replacement registry against the previous one. A runtime is
eligible for transfer only when the full node configuration is equal, ignoring
parse-time `created_at` and `updated_at` metadata.

Transfer occurs at the reload commit point. The old generation records moved
`Node.id` values only after the replacement is published. It then skips those
runtimes during drain and shutdown. Unchanged nodes keep:

- TUIC, Juicity, and Hysteria2 QUIC clients and connections;
- AnyTLS physical sessions; and
- the complete VLESS runtime, including H2/Mux.Cool carriers and its source-ID key.

A retiring generation first becomes terminal to new work. Non-transferred AnyTLS
and VLESS pools enter draining: no new logical streams are admitted, but
existing streams keep their carriers until completion. QUIC flows own connection
clones, so terminal generation checks reject new work while current flows finish
naturally. Process shutdown force-closes remaining pools and QUIC clients after
the optional [business-connection grace](../reference/global.md#shutdown).

Generation-free callers such as standalone probes use `EphemeralRuntimeGuard`.
AnyTLS or VLESS streams and packet transports keep the guard for their whole
lifetime. Normal completion can await `close`; drop also starts deterministic
teardown, so a throwaway pool cannot survive an aborted caller. Single XUDP also
uses its VLESS runtime for the per-source key, even though its private carrier
is not in a reusable session pool.

### Dial admission

Physical outbound connects include direct TCP and proxy TCP/QUIC attempts. Such a connect and its protocol handshake acquire two permits:

1. the captured generation's configured dial gate; then
2. the immutable process-wide startup ceiling, shared by overlapping reload
   generations.

Acquiring the generation gate first prevents a low-limit generation from
hoarding process capacity. A replacement can apply a new generation-local
limit immediately, while old in-flight work continues to occupy the shared
process gate. Logical streams on already warm sessions do not perform another
physical dial.

Session pools bind autonomous replacement dials only to the published owner's
admission. Reload publication atomically rebinds transferred pools before
predecessor retirement, so a late speculative commit cannot restore its
predecessor's gate. Retirement clears the stored admission immediately. An
uncommitted `PreparedUdpTransport` retains neither generation nor process
dial-admission permit.

Pool waiters register for capacity changes before checking availability. Every
pool-owned stream permit, including the first detached permit, notifies waiters
when released. Carrier publication wakes all eligible waiters. A non-reserving
warm offer must not take the only notification and leave a stream checkout
stranded.

The initiating caller subscribes before its dial task starts and consumes that
attempt's result directly. A completed local refusal stays terminal even when a
warm session could serve an ordinary failed spread attempt. Pool-owned tasks
recheck terminal state before polling the dial. An in-flight normal dial
reserves a reusable slot. When ordinary offers or in-flight dials fill the cap,
detached winner commits publish excess private carriers as drain-only, including
multi-carrier batches. Their already-admitted streams keep running.

A batch validates every member before publishing any. Dropping a loser or
committing into a retired pool still closes only its private carriers. Releasing
warm retention also wakes capacity waiters as excess live carriers enter
Draining, without waiting for their existing children to finish. Maintenance
likewise publishes capacity released by max-age drains or closed-session
pruning, even when no idle carrier is closed and no prewarm runs. Backend close
and Active-to-Draining transitions notify that same owning pool, including H2
driver termination while child permits remain held. Sessions bind the pool
notification before publication or detached attachment. Manual pruning also
broadcasts when it removes an already-closed carrier.

Each VLESS physical carrier holds one more permit, from the immutable
process-wide VLESS-carrier gate. The startup resource budget deducts the DNS
socket partition, then computes `min(after_dns / 8, 8192)` before sizing UDP
endpoints; zero remains zero. Reloaded traffic and DNS runtime forks share the
same gate. A permit stays with actual carrier I/O through provisional, active,
draining, and idle task teardown. This gate, not a sum of node-local pool caps,
is the authoritative descriptor bound.

## Shared stream, socket, and bootstrap layers

### Stream transport

`src/proxy/transport.rs` is shared by Trojan, VMess, and VLESS. `StreamTransportOptions` fields `transport`/`ws_path`/`ws_host`/`ws_headers`/`grpc_service`/`xhttp` drive it through `node.transport()`. The order is fixed:

```text
TCP -> optional TLS or REALITY -> optional WebSocket, gRPC or XHTTP -> protocol header
```

`maybe_tls_wrap_concrete` preserves the concrete TCP/TLS type needed by VLESS
Vision direct-copy. When REALITY parameters are present, its [bounded
authenticated setup](#server-authentication-and-fingerprint-constraints)
replaces ordinary TLS. Ordinary TLS offers the explicit `sni` as SNI, otherwise
the WebSocket `Host` authority with any port dropped, otherwise the endpoint
hostname: a CDN-fronted node keeps the edge IP as its address and names the
distribution only in that header. The shared path therefore gives Trojan,
VMess, and VLESS consistent TLS, REALITY, WS, gRPC, and XHTTP setup.

VMess and VLESS use `StreamUotTransport` in `src/proxy/uot/stream.rs` for non-connect UoT v2. The first write combines the UoT request with the first addressed datagram. A confirmed VMess send waits for the relay to flush the complete frame to its immediate lower writer. Each flow owns its request observation. On a single-node XHTTP candidate, winner commit admits the relay task and publishes the carrier before releasing the VMess header.

If a physical WebSocket peer closes normally before VMess can send its empty
upload terminator, the relay can finish cleanly only after validating the
complete response and confirming that it forwarded all application bytes.
The omitted terminator is not counted as sent. A writable carrier must still
send and flush it.

Cold and pooled-bare Trojan streams use that same complete transport stack. TLS
batching returns bytes already read before surfacing a later I/O error on the
next non-empty read. It never converts that error into EOF.

Trojan UDP carries every destination of a client source on one UDP-associate
stream. The request header names the first destination, then each frame
(`address | u16 length | CRLF | payload`) names its own peer, in both
directions. `recv_packet` returns the frame's real peer (IPv4-mapped IPv6
canonicalized), so the core can admit a first reply from a never-contacted peer.
A domain-named frame is accepted only when it equals the captured dial domain
and port; it then projects to the captured target. Any other domain frame is
consumed whole (length, CRLF, payload) and dropped without DNS. On send, only
the dialed name is written per frame; any other name goes out as the numeric
target. An unknown ATYP has no derivable length and ends the stream. Frames
share the stream's writer: a stalled partial frame is terminal for the whole
source, not congestion, and all destinations then share its head-of-line
blocking and failure fate. Domain-target scopes stay per original destination.

`transport_quality` owns advisory per-runtime carrier pressure. Common TCP/TLS/REALITY and AnyTLS use a physical-I/O adapter; Shadowsocks borrows its existing socket half. Linux `TCP_INFO` is read at most once per active second, checking each field against the returned ABI length. Missing fields and errors stay unknown and never alter I/O. Vision Direct and ready-pool descriptor probing keep the socket path. Hy2/TUIC/Juicity reuse their existing one-second physical QUIC monitor, which excludes pre-confirmation and pre-publication history and reseeds on peer changes. Logical mux children do not each report the same carrier event. No extra file descriptor or per-TCP sampling task is retained; quiescent TCP has no new event-driven observation. See [Score pressure semantics](./groups.md#score-scoring-and-lifecycle).

`proxy/transport/grpc.rs` implements gRPC gun framing over the existing `h2`
client. HTTP/2 framing, HPACK/Huffman, continuation assembly, and dynamic-table
state belong to `h2`, with a 64 KiB response-header limit and the default 4 KiB
dynamic table. The stream owns its connection driver and socket directly;
dropping it closes the transport without a detached task.

The opening request does not set `END_STREAM`. TLS requests use `:scheme: https`
and negotiate `h2` independently of the fingerprint profile. DATA preserves the
gRPC length prefix and the protobuf single-bytes-field envelope used by gun
peers. One owned application message of at most 16 KiB may wait for
transmission; cancellation never attributes its bytes to a later caller buffer.
`h2` fragments it across positive send windows, including windows smaller than
the envelope. Flush waits for queued DATA and the physical transport flush, not
merely a control-frame flush. Request shutdown sends `END_STREAM` without
discarding the response direction; split readers and writers both receive driver
wakeups.

Non-200 responses, trailers-only refusals, nonzero gRPC status, stream resets,
and an error/excluding GOAWAY are stream errors, not clean EOF. Already buffered
payload precedes terminal read errors, which remain errors on later reads. A
successful receive completion remains EOF even if the write direction later
fails. An admitted stream can finish after graceful GOAWAY; no application bytes
are retried.

VMess records errors returned by its relay before closing the duplex half, so
response-header and body-decoding failures reach the stream owner instead of EOF.
Each direction of a VMess TCP stream or UoT association can use 65,536 AES-GCM record nonces. After the last one, the next record that needs a nonce returns `BrokenPipe`. Open a new session to continue with fresh keys.

Reserve upload nonce 65,535 for one empty terminator; the download can use all 65,536 nonces for data. A frame must fit before handoff. Budget exhaustion retires a shared source without replay or a health penalty. The peer-first WebSocket exception buffers at most 81,902 plaintext bytes.

#### XHTTP carrier and logical-flow ownership

`proxy/transport/xhttp.rs` adapts raw H2 bodies to the existing stream contract. It owns a node-local `SessionPool`, not a second proxy protocol or loopback relay. Download settings add a second peer with its own pool and dial node, which carries only GETs. A caller-supplied socket always belongs to the upload peer. Winner commit validates both peers' private carriers under one lifecycle lock and both pool locks before publishing either, so a dead carrier on either side publishes neither. Each pool keeps at most two reusable physical carriers; draining carriers may overlap replacements under the existing process descriptor and VLESS-carrier gates. Physical drivers retain their socket, observation, and carrier permit; HTTP requests and logical proxy flows hold separate reservations. The peer's advertised concurrent-stream limit remains authoritative, including zero, one, and later reductions.

Each carrier retains up to 2048 locally reset requests (16 admission windows) for h2's default five-second reset-stream duration. It also keeps its bounded default lifetime budget of 1024 protocol-error resets. Steady short-flow churn can cancel several admission windows before old reset state expires, so retention must exceed the active-request bound.

Stream-one uses one POST; stream-up uses a GET and a streaming POST; packet-up uses a GET and ordered finite POSTs. Establishment returns a writable stream without waiting for response headers. Upload-response padding is drained and discarded, never reported as application RX. Packet-up sends the first data after idle immediately, with no additional batch delay. Consecutive POSTs respect `scMinPostsIntervalMs`; bytes accepted while a POST is paced or its body is in flight coalesce into the next POST. The per-flow byte buffer and eight unanswered POSTs bound backpressure. Subsequent POSTs may progress after the previous body was physically written, without waiting for that response.

Legacy upload padding uses a Referer built from the configured base path, with its query replaced by the generated `x_padding` value. The request itself keeps the configured query.

Stream-one and stream-up flush wait for byte ownership release and physical I/O flush under current H2 flow control. For protocol setup and the first application write, packet-up flush waits until the entire accepted byte prefix is physically flushed. That prefix can span multiple POSTs. VLESS Encryption reserves an extra setup barrier, which a resumed 0-RTT connection keeps even when the handshake shares the header flush. Flushes without new bytes do not consume these barriers.

Later packet-up flushes only check retained errors and do not wait for a POST, so a write/flush datagram loop batches across the pacing interval. Dropping a packet-up stream without shutdown discards accepted bytes not yet uploaded; shutdown is its only upload-completion barrier.

Buffered download bytes precede terminal errors. Upload shutdown keeps the response direction; stream-up completes once its request END_STREAM is physically flushed and continues draining its POST response, keeping late upload refusals. Packet-up shutdown waits until every accepted byte's POST response has completed and checks its status, with no fabricated EOF marker. Graceful GOAWAY stops new requests on that carrier while keeping admitted streams; only future new POSTs move to a replacement, with no ambiguous application replay. New logical-flow admission closes on retirement, while already-admitted packet flows keep the request capacity needed to finish.

If a peer stream-limit reduction makes a reserved packet-up upload lane unusable, its carrier begins draining before replacement admission. Existing GETs remain alive while the replacement acquires upload capacity. The old reservation cannot pin the reusable-carrier cap.

A ready stream-up upload-response failure takes precedence over simultaneous request END_STREAM completion, so shutdown reports that refusal rather than successful half-close.

Ephemeral establishment is guarded through cancellation. Pool-owned handshakes have a deadline, and speculative UDP carriers stay unpublished until the winner's fallible commit. Closing or losing a preparation rolls back its reservations. Existing runtime shutdown, retirement, and idle maintenance own cleanup; no protocol-specific janitor or production per-packet telemetry is added.

### Marked sockets and name resolution

`util.rs` centralizes outbound socket creation:

- `connect_marked` resolves then connects TCP with timeout, nodelay,
  keepalive, and optional `SO_MARK`;
- `connect_outbound` applies the bypass mark for proxy-server TCP; and
- `udp_marked_bind` and `marked_udp_socket` create bypass-marked UDP sockets.

Control-plane sockets use the process-scoped `global.so_mark_from_dae`; zero
selects `DAE_BYPASS_MARK` (`0x100`). TC nonzero direct rule marks instead use
`rule_mark | CLASSIFIED_MARK`, without leaking the override into bootstrap or
proxy carriers; WAN egress recognizes both forms. TUN rejects nonzero traffic
marks and initializes `init_dae_socket_mark(mark, required)` with `required=true`.
The original process OnceLock retains that consistent pair; repeated startup/
bootstrap initialization must agree. Required mode propagates every mark error,
including EPERM, and startup verifies real TCP/UDP set/readback before capture.
Later physical TCP/UDP/QUIC/DNS/bootstrap/health/download sockets retain this
requirement through the shared setter. Other backends use `required=false` and
retain existing best-effort EPERM behavior; other errors propagate. TUN DNS and
management listeners also set/read back the exact mark before bind/listen, so
accepted children and remote replies use the bypass route from the handshake.

Subscription and direct UI downloads use the same marked TCP dialer before Hyper
HTTP/1 framing, including the first subscription fetch before eBPF attachment.
Download TLS uses the platform verifier except on Android, where it uses the
bundled Mozilla roots without JNI initialization. TLS setup failures return
download errors rather than panicking. Subscription URL credentials
become sensitive Basic Authorization headers unless explicitly overridden. They
survive same-origin redirects but are permanently removed on a host, port, or
scheme change, even if a later hop returns to the original origin. Redirect
userinfo does not supply new credentials. Body limits and HTTP(S) environment
proxy connections keep their download boundaries.

`bootstrap.rs` keeps proxy-hostname resolution off honk's own intercepted DNS
path. Node dial sites must use `bootstrap::resolve`, through `connect_marked`
(`util::connect_marked`) or the QUIC setup in `quic.rs`. They must never call
bare `lookup_host`; bypassing it can deadlock proxy-hostname resolution against
that path. `crates/honk-outbound/src/bootstrap.rs` provides dae
`bootstrap_resolver` parity with a process-wide resolver and a hand-rolled wire
codec.

`resolve` first offers the host to core's process-wide `NodeHostResolver`, which
claims hosts covered by the current DNS generation's hosts aliases, a
[`node_host` rule or fallback](../reference/dns.md#node-server-hosts), or a
legacy `subtag()` request rule; a hosts alias takes precedence over the node
host rules. Explicit `resolve_with` and endpoint `resolve_records`
bypass that hook. After the configured resolver, try
embedder-supplied fallback resolvers (`set_fallback_resolvers`, available with
the `socket-protect` feature), `/etc/hosts`, then the first numeric nameserver
in `/etc/resolv.conf`. Never use libc NSS or search suffixes. Protection refusal
stops fallback.

Each marked round has at most 3 s within the caller's deadline. UDP sends
on the same socket at 0, 400 and 1200 ms. Ignore mismatches without extending
the deadline. Only a matching truncated reply permits TCP with the remaining
time. Match ID, response bit, opcode and the single question. Accept IN
addresses only for the queried name or its CNAME chain. After the first
nonempty answer, wait up to 500 ms for the secondary family or 1000 ms for
the preferred family. Best-effort HTTPS lookups for ECH use the same bounded exchange.

After resolution, `src/address_race.rs` schedules proxy-server TCP
`connect_marked`, pre-resolved `connect_marked_resolved` (including direct HTTP
downloads), per-family raw TCP health probes, and shared QUIC `QuicClient`
attempts with stable IPv4/IPv6 interleaving and at most six addresses in flight.
The first starts immediately; the first fallback starts after 250 ms, and
further fallbacks while earlier attempts remain in flight start every 150 ms. An
earlier failure advances the fallback while keeping physical attempts at least
10 ms apart. Every in-flight address attempt holds its own generation and
process dial permits. At the configured ceiling, a fallback therefore waits for
an earlier attempt to finish; `max_concurrent_dials: 1` serializes addresses.
The race stays inside the already selected node: socket marks and security
settings are identical. TCP TLS setup and QUIC protocol setup and authentication
run only on the winning transport; QUIC TLS handshakes participate in address
racing. Errors are reported deterministically in original address order.

`crates/honk-outbound/src/util.rs` holds `connect_marked` / `connect_outbound` (TCP `SO_MARK`, keepalive, timeout) and `udp_marked_bind`. `marked_udp_socket` requests 8 MiB `SO_RCVBUF`/`SO_SNDBUF`. Linux clamps each request to `rmem_max`/`wmem_max` respectively and reports twice the accounting value. Real TC-mode honk-core startup attempts to raise `net.core.rmem_max`/`wmem_max` to 16 MiB and only warns on failure: the 208 KiB default caps QUIC at ~2 Gbps/ms RTT. XDP and TUN startup leave both values unchanged. Follow the runtime Bypass mark invariant; otherwise `wan_egress` loops sockets into `daens`.

## TLS, fingerprinting, ECH, and pins

Stock proxy and DNS clients use the in-tree BoringSSL BIO bridge (`src/tls/bridge.rs`) for TCP TLS.
REALITY uses the same bridge. It supports both async I/O and synchronous worker calls through `boring`.
`tokio-boring` remains for compatibility with externally wrapped streams and for tests.
QUIC uses quiche with the same BoringSSL. The trust
store is built from `webpki-root-certs`. Explicit no-verify connectors exist for
configured insecure operation and for REALITY, whose own post-handshake check
replaces PKI.

- `src/tls.rs` holds the BoringSSL TLS client with webpki and no-verify stores.
  Process-wide `set_tls_mode` (`tls_implementation = "utls"`) selects a
  Chrome-oriented ClientHello profile: GREASE, permuted extensions, hybrid then
  classic X25519 shares, Chrome-derived sigalgs/curves/ciphers, brotli
  certificate compression, ALPS-h2, and ECH GREASE. This is protocol emulation,
  not a claim of complete Chrome identity. Per-node ECH uses `ech_config` /
  `ech_config_path`. Dynamic discovery requires ECH when `dns.ech_upstream` is configured. A real ECH rejection fails closed.
  `build_reality_connector(chrome)` replaces PKI with post-handshake ed25519
  authentication in `reality.rs`, permits TLS 1.3 only, and never offers REALITY
  resumption. REALITY necessarily adds ed25519 to the signature list, another
  reason not to describe it as a full browser fingerprint. Explicit structured
  TCP ALPN reaches `build_connector` in both tls and utls modes; empty lists
  keep existing profile defaults. Chrome ALPS follows exact `h2` membership.
  Registry publication and direct connector construction validate nonempty
  overrides. Shared stream dispatch validates before choosing plaintext or
  REALITY, and direct QUIC configuration rejects TCP ALPN rather than ignoring
  it. `build_connector` and `build_reality_connector` return shared BoringSSL
  contexts, one per (REALITY, verification, pin, ALPN override, Chrome mode)
  shape. They are kept in a process-wide cache that restarts empty at 128
  shapes. Each context holds the process-wide webpki store instead of the OS CA
  bundle that `SslConnector::builder` parses by default. A dial therefore parses
  no certificates, and a live connection pins no private CA copy.

### Process-wide TLS profile

`tls_implementation = "utls"` enables the one implemented Chrome-oriented
emulation profile process-wide. It configures:

- GREASE and per-connection extension permutation;
- `X25519MLKEM768` followed by `X25519` key shares;
- Chrome-derived signature algorithms, curves, cipher set, and ALPN;
- brotli certificate compression;
- ALPS for h2 using the historical `0x4469` codepoint; the reviewed
  [uTLS Chrome_133 profile](https://github.com/refraction-networking/utls/blob/aa6edf4b11af/u_parrots.go)
  uses `0x44cd`; and
- ECH GREASE when no supported configuration is selected, including an unknown-version-only list.

Other `utls_imitate` names warn and use this profile. `tls_implementation = "tls"`
keeps the ordinary BoringSSL ClientHello. Neither setting promises complete
browser identity.

### ECH and certificate pins

TCP and QUIC share a structural check of the list and each known entry before BoringSSL selects a configuration. Unknown versions are skipped by length.
QUIC loads explicit material before preparing TLS and discovers keys only after validating the effective server name.
Offline validation captures only files the active handshake uses. An inline list masks the file; REALITY grants no file access.

A node can provide a static ECHConfigList inline or by file. Invalid explicit
configuration fails registry construction. A server-side `ECH_REJECTED` is
fail-closed; offered retry configs are logged but not persisted.

Dynamic [ECH discovery](../reference/dns.md#ech-discovery-ech_upstream) queries the TLS name or `ech_query_server_name` without changing TLS identity. An explicit owner requires `dns.ech_upstream` before endpoint I/O. With this encrypted direct leaf, TCP and QUIC require ECH acceptance; later hops refuse discovery even with an IP TLS name, never querying locally. Only default discovery without the leaf uses best-effort bootstrap DNS. Socket protection refusals always propagate.

`pinSHA256` (`tls_pin_sha256`) compares the SHA-256 digest of the leaf certificate and replaces
both PKI chain validation and hostname validation. An invalid pin fails closed.
The same rule is implemented in TCP `tls.rs` and the QUIC crypto backend.

## REALITY client

`src/reality.rs` implements the specialized TLS-1.3-only REALITY BoringSSL
handshake through `RealityConfig`, `parse_reality_config`, and
`reality_connect`. The workspace's patched `boring-sys` supplies two client
hooks ([Technology stack](../../../AGENTS.md#technology-stack)):

- `SSL_set1_client_x25519_private_key` presets honk's ephemeral private key for
  the standalone X25519 share; and
- `SSL_set_client_hello_fixup_cb` rewrites the serialized ClientHello before it
  enters the handshake transcript.

### ClientHello authentication

The first ClientHello advertises `X25519MLKEM768` first and standalone `X25519`
second. REALITY authentication deliberately derives from the preset classic
X25519 private key/share even when the peer negotiates the hybrid share. The
fixup callback zeros the 32-byte legacy `session_id` slot and computes:

- `authKey = HKDF-SHA256(X25519(eph, pbk), salt=clientRandom[:20], "REALITY")`;
- nonce `clientRandom[20:32]`; and
- `AES-256-GCM(authKey).Seal([ver:3][0][ts:4][shortId:8])`, with unchanged
  version bytes `1,3,3`, reserved byte `0`, a big-endian u32 timestamp, and an
  eight-byte short ID. The AAD is the whole zero-session-ID ClientHello.

The 16-byte encrypted plaintext and 16-byte tag fill the session ID. An empty
short ID is eight zero bytes; a configured value is even-length hex of at most
eight bytes and is right-zero-padded. Parse or fixup failure aborts before an
unauthenticated ClientHello is sent. The callback seals exactly once: a second
invocation, including an HRR second ClientHello, aborts before GCM key/nonce
reuse. The client therefore does not claim HRR support.

### Server authentication and fingerprint constraints

REALITY replaces ordinary certificate verification: the peer leaf must be an
ephemeral ed25519 certificate whose signature is exactly
`HMAC-SHA512(authKey, raw ed25519 public key)`. A mismatch, an ordinary
mask-target certificate, or any other authentication failure is fail-closed;
the client does not infer a unique remote cause. There is no PKI fallback or
session resumption.

The shared VLESS/Trojan/VMess transport permits one compatibility attempt only
when the first completed TLS handshake presents a non-ed25519 leaf. It drops
that connection, then opens a fresh bypass-marked TCP socket to the same peer
address and offers only X25519. SNI, server public key, and short ID are
unchanged. The SSL state, client random, and ephemeral key are new. The
replacement must pass the same REALITY HMAC authentication before any proxy
header or application data is sent. An invalid ed25519 HMAC, missing
certificate, TLS/IO error, or HRR does not trigger this attempt. Every
second-attempt failure is terminal.

This certificate outcome is unauthenticated, not proof of a legacy server: wrong
credentials or an active attacker can induce the classical attempt, but cannot
bypass its authentication. There is no cached profile or new setting. Both
attempts, admission waits, and connections share one setup deadline of
`3 × connect_timeout`; outer caller deadlines can expire sooner. Cold
replacement holds the failed socket's admission credit through authentication.
Supplied or pooled sockets acquire fresh credit rather than borrowing a
sibling's permit. Direct callers of the low-level `reality_connect` helper
remain single-attempt.

The profile prepends ed25519 to the Chrome-derived signature list so BoringSSL
can verify the server's TLS CertificateVerify with that leaf key. This differs
from the reviewed uTLS Chrome_133 profile; no full Chrome-identity or specific
JA4 value is promised.

Target buffering is a server-version constraint, not a universal honk client
certificate limit. The documented sing-box 1.12 / MetaCubeX-uTLS 1.8.0 peer uses
an [8192-byte buffer for target TLS
records](https://github.com/MetaCubeX/utls/blob/v1.8.0/reality.go), including
record framing. The limit is not based on DER certificate length alone. The
reviewed [XTLS/REALITY
implementation](https://github.com/XTLS/REALITY/blob/8cdf7bf9c7f0/tls.go) uses a
17-KiB buffer. Choose a target compatible with the deployed server version.

## VLESS wire contracts

Canonical configuration is `VlessConfig` in `honk-config/src/node/vless.rs`.
UDP permission, protocol packet encoding, and multiplexing are independent axes:

| Axis | Values | Path effect |
| --- | --- | --- |
| `network` | TCP-only or UDP-enabled | Sole UDP capability gate; disabling UDP does not select an encoding. |
| `udp_encoding` | `auto`, `native`, `xudp`, `uot-v2` | Selects the non-multiplexed packet protocol. `auto` uses native command-UDP on 53/443 without Vision and Single XUDP otherwise. |
| `multiplex` | `off`, H2, Xray | Independently selects direct/H2/Mux.Cool TCP and protocol/H2/Mux.Cool UDP paths. H2 alone owns its padding flag. |

Xray TCP concurrency zero means 8, and a negative value disables TCP mux. XUDP
concurrency zero follows the TCP pool; a negative value returns UDP to its
protocol encoding, and a positive value creates a separate UDP pool. Positive
values normalize to `1..=128`. Its UDP/443 policy defaults to `allow`: use the
configured UDP pool, or the protocol encoding when no pool is enabled. An
explicit `reject` remains terminal even with both pools disabled. `skip` selects
the protocol encoding instead of the pool. Vision adds no implicit port-443
restriction.

The client never probes the server for another path, retries with another
framing, or replays a first UDP packet. Native VLESS uses u16-framed connected
command-UDP without the UoT magic destination or setup preamble. Sends accept
1–8190 bytes; received zero-length frames are datagrams, not EOF. The writer is
flush-confirmed, and a cancelled ambiguous write is not replayed.

Explicit `uot-v2` uses non-connect UoT v2. The request carries mode byte `0` and
the first destination. Every datagram in both directions is then
`[ATYP 0/1/2][address][port][u16 length][payload]` (UoT v1 numbering), with up
to 65535 payload bytes. One stream therefore serves every destination of a
client source (the core `Shared` source), and each reply keeps its real peer.
Numeric peers are returned with IPv4-mapped IPv6 canonicalized. The captured
dial domain and port are projected back to the logical target. Any other domain
is dropped without DNS and consumed whole, and an unknown ATYP ends the stream.
Unlike XUDP, there is no empty-first or poisoned-child rule. The request and
first datagram share one write; an interrupted write poisons the stream and is
never replayed. A flow dialed by name sends that name in the request and per
datagram; any other name, and a numeric flow, goes out as the numeric target.
Real sing-box 1.12.4 fixes its direct outbound's form by the first destination.
After a domain request it maps the same name per datagram. After a numeric
request, a per-packet FQDN fails with `invalid AddrPort: missing address` and
ends the whole association. The same rule applies to H2MUX PacketAddr, AnyTLS,
VMess UoT v2, Trojan, SOCKS5, and Shadowsocks (`addr::dialed_name`). Juicity is unchanged and
unverified, as no juicity-server is available.

Typed policy, size, and carrier-capacity refusals are terminal local results,
distinct from congestion or transport failure. They do not demote health or
Score. Candidate admission checks policy before committing protocol state. DNS,
health, and CLI callers preserve the rejection rather than selecting a fallback
or reporting the path as not applicable.

### H2MUX

`src/proxy/uot.rs` and `src/proxy/vless/mux.rs` implement shared UoT v2 framing
and sing-box H2MUX. H2MUX sends the physical VLESS request to
`sp.mux.sing-box.arpa:444`, selects backend `2`, then runs HTTP/2 over that
carrier. Logical streams carry TCP or UDP.

A UDP stream sets sing-mux flags `UDP|Addr` (`3`). After the request naming the
first destination, it carries `[SOCKS5 address][port][u16 length][payload]` in
both directions (SOCKS5 ATYPs, unlike UoT v1 numbering). One stream is the
shared source of a client and returns real peers under the same projection and
drop rules as UoT. A dropped frame still releases its HTTP/2 credit. There is no
loopback bridge.

Optional H2 padding adds the sing-mux v1 randomized preface and record framing
for the first 16 records in each direction. A node has at most two reusable or
dialing H2 carriers, and each carrier admits at most 128 concurrent streams. A
draining carrier may overlap its replacement. The 128 value is a concurrency
limit, not a carrier-lifetime or open-count rollover.

HTTP/2 flow control drives backpressure. GOAWAY makes the carrier draining and
rolls new work to a replacement. Driver failure fans out to its children;
half-close, reset, receive-window release, and lazy response errors remain
per-stream. Receive credit stays 2 MiB per stream. Connection credit remains
large enough for one maximum response frame for each admitted stream: status
byte, the widest address (259 bytes), the length, and 65535 payload bytes.
Credit is released by the full consumed wire length of each frame, delivered or
dropped.

### Mux.Cool and XUDP

`src/proxy/vless/cool.rs` and its `codec`/`child` modules implement the Xray mux
command, child TCP, and XUDP records. One ordered writer serializes every child
frame. Each carrier's effective concurrency is the configured positive limit
capped at 128. Session IDs increase monotonically and are not reused; issuing ID
128 drains the carrier, and a replacement takes new work. There is no per-node
two-carrier cap: the process VLESS-carrier FD gate is authoritative.

Each carrier has 8 MiB of receive credit. UDP can use up to 2 MiB and drops
packets on overflow. TCP waits up to 100 ms for credit or queue space before
resetting only the stalled child. XUDP delivers queued packets before reporting
carrier failure. Packet limits remain 8 KiB for pooled Mux.Cool and 7,526 bytes
for Single XUDP.

### Source/session ownership and capacity

For source-shared protocols, `honk-core` indexes a source owner. The set is
every `MultiTargetTransport`, including Single XUDP, shared and separate Mux.Cool, Hysteria2 and TUIC. The key is the reused `NodeRuntime` identity, normalized
client address, selected protocol/UDP path, and reply projection (`ActualPeer`
or `RewriteTo(original destination)`). One owner holds one protocol association
and one receiver. Canonical five-tuple endpoints expose serialized send views.
Single XUDP uses one private unpooled SID 0 per scope; Mux.Cool gives scopes
separate child SIDs that may share physical pools.

Hysteria2 shares one Session ID and TUIC shares one association ID across the
scope's destinations. Different scopes can share a physical QUIC connection
without sharing their logical association. These QUIC source paths and their
shutdown joins remain available without `rprx`. Both VMess and VLESS require it.

Hysteria2 and both TUIC receive modes keep concrete reply peers through the
existing bounded reassembler. Hysteria2 fragment addresses must agree. TUIC
continuations may omit the address and wait for fragment zero, even if it
arrives last. Peer metadata expires with its packet entry. A known requested
domain and port may use the captured target projection, with ASCII
case-insensitive name comparison. An unknown domain never triggers DNS or
fabricates a foreign IP. TUIC zero-length payloads remain datagrams; Hysteria2
keeps its existing rejection of empty inbound payloads. Source preservation does
not guarantee remote NAT mapping or filtering behavior.

`MultiTargetTransport` is the shared-source contract. Each backend supplies its own first-send, interruption and reuse rules.
Each client source owns one logical association for all destinations. That
association is one Shadowsocks socket and crypto session, one Juicity
bidirectional stream, one SOCKS5 control connection with one relay socket, one
Trojan associate stream, one non-connect UoT v2 stream, or one H2MUX PacketAddr
stream. SS2022 never resets its session ID, packet counter, or replay windows
per destination.

`recv_packet` returns the real peer the server reports. An IPv4-mapped peer is
IPv4. A domain source is accepted only as the captured domain and port; any
other domain, including an empty or non-UTF-8 name, is dropped without DNS.
Stream protocols consume a dropped frame whole before reading the next. An
unknown address type stays terminal. `send_packet` and `send_to` share one
unboxed helper. `confirmed` reaches the transport only on each view's first
datagram, and `admitted` is set when the datagram reached the wire path or the
writer queue.

For reliable-stream carriers (Trojan, Juicity, AnyTLS, UoT, H2MUX), a
partial-frame timeout stays terminal for the whole source. Destinations sharing
a stream also share its head-of-line blocking and failure fate. H2MUX admits a
datagram and starts its poison only when the first chunk is queued to h2. A
flow-control wait before any byte is queued therefore times out as packet-local
congestion and leaves the stream usable. Packet-local congestion lasts only
while the source still admits datagrams. Only non-QUIC sources fail after 30 s
of actual send deadlines without an intervening admission, regardless of the
spacing between deadlines; unattempted burst tails never count. Replies therefore
cannot keep a wedged uplink alive, and an idle source, which sends nothing, is
not blamed.

A frame write cancelled halfway poisons the stream with a typed
`FrameInterrupted`. The next send fails, and the source retires every
destination instead of appending to a torn frame. When a view's own retirement
cancelled that write, the retirement is a neutral cancellation that charges no
health or Score to the node; a timeout-caused tear stays a transport failure. A
native UDP size refusal (`EMSGSIZE`) is a typed local `InvalidSize` rejection
and ends nothing. The last view's endpoint permit stays held until the source
receiver exits or another view binds, which keeps retiring sources inside the
descriptor partition. For a short window, a saturated pool can therefore refuse
a new endpoint. Core's send gate is the only outer lock: backends hold their own
leaf locks beneath it and never call back into core.

The full `(client, destination)` endpoint map remains authoritative for route,
decision token, and per-flow Score. A reply for a Ready entry is delivered only
when that endpoint belongs to the source owner. A wrong owner or an
`Initializing`/`Retiring` entry is dropped, never reclassified as foreign. Only
an absent key in an `ActualPeer` scope is eligible for a foreign full-cone reply,
which updates source transport accounting but has no flow Score owner. Domain
routes use `RewriteTo(original)` and never become foreign replies.

The VLESS runtime lazily creates a private keyed source-ID hash from this scope.
Carrier replacement under a reused runtime preserves the ID; runtime
replacement or process restart creates a new key. This intentionally preserves
honk's per-source behavior, not Xray's source-only global identity and not a
collision-free NAT guarantee. Late callbacks recheck source owner and endpoint
token/generation before acting; ambiguous sends are never automatically replayed.

For comparison, the [reviewed Xray
implementation](https://github.com/XTLS/Xray-core/blob/c412e77a9b712082ac9ebf27fa793951cb5a7d85/common/xudp/xudp.go)
uses a process-wide random base key by default. Keeping `XRAY_XUDP_BASEKEY`
across client restarts is an explicit opt-in, not Xray's default. Honk has no
persistent-base-key option and also separates runtime, path, and reply
projection. Neither stable ID bytes nor a reused carrier guarantee that remote
NAT state survives expiry or server restart.

The source owner reports shared DataUdp transport health. Each bound endpoint
keeps its own Score reporter; matched replies and a shared terminal outcome
settle those flows separately. Foreign replies have no per-flow Score. Source
capacity exhaustion is `PacketRejection::Capacity`, terminal for that candidate
but health- and Score-neutral.

Source admission closure also publishes its neutral or failure settlement. The
common endpoint Score finalizer uses it even if driver cleanup wins the reporter
race. Never-bound views and views retired before that closure keep their local
result; shutdown remains neutral. The last bound view retires its source only
after pending attachments are also gone; an attachment can still commit while a
sibling view retires.

For VLESS, intentional endpoint retirement after queue admission ends the
ambiguous source without replay or negative transport health. Later senders and
the receiver keep the same cancellation cause, so a sibling send cannot
reinterpret it as a carrier failure.

QUIC source send tokens begin only after the source gate admits I/O, but remain
owned by the endpoint driver through success, timeout, and failure
classification. Waiting for that gate consumes the existing send deadline
without creating a QUIC attempt. Datagram congestion and TUIC stream failures
keep their distinct semantics; cancellation or partial acceptance never
authorizes packet replay. Send start and completion and retirement intent share
the source-state critical section. It publishes both endpoint and source-view
retirement flags after the matching sender's intent, before either send or
receive can classify cancellation.

Selector and UDP warm retention resolve independently: the TCP-selected pool
answers `WarmRequirement::Session`, while the UDP-selected pool answers
`WarmRequirement::Udp`. A UDP-only Xray pool therefore remains eligible for UDP
warming while direct TCP remains bare-poolable. The existing outbound
maintenance pass reaps unretained idle VLESS sessions; there is no VLESS-only
timer. Active, provisional, draining, and idle carriers all hold the process
carrier permit until their actual I/O task tears down. Synchronizing unchanged
retention does not drain either pool. Only an actual unpin drains that pool's
excess carriers; existing children continue to finish. Only Active carriers
count toward the reusable warm/standby floor. A Draining carrier with live
children is kept independently and cannot displace the idle replacement; idle
reaping and unpin removal traverse the pool linearly.

The descriptor partition is fixed at process startup and shared across reloads
and DNS forks. After reserving DNS sockets, `rprx` reserves
`min(after_dns / 8, 8192)` carrier slots before sizing UDP endpoints, even when
the initial configuration has no VLESS nodes. Native VLESS UDP, UoT, and Single
XUDP consume this gate too. Without `rprx`, no carrier slots are reserved, and
UDP endpoints keep that headroom. Exhaustion returns an immediate typed Capacity
refusal, not a wait queue.

| Effective `nofile` | UDP endpoints without carrier reserve | UDP endpoints with carrier reserve | Reduction |
| ---: | ---: | ---: | ---: |
| 1,024 | 45 | 39 | 13.33% |
| 4,096 | 192 | 168 | 12.50% |
| 65,536 | 4,563 | 3,992 | 12.51% |
| 1,048,576 | 32,768 | 32,768 | 0% (endpoint cap) |

These are descriptor-derived limits, not preallocated endpoint memory. Startup
further caps endpoints by
[memory](./control-plane.md#queue-and-descriptor-budgets). Reload does not
recompute or enlarge the startup partition.

### Vision and VLESS Encryption

`xtls-rprx-vision` is carried in the VLESS addons. The response header is
stripped lazily on first read because it may arrive with target bytes. Vision
removes response padding. Without VLESS Encryption it requires raw TCP with TLS
1.3 or REALITY. TCP multiplexing is always invalid, even when Encryption is
enabled. UDP-only Xray multiplexing is legal. Vision rejects native, UoT, and H2
UDP paths. Base `xtls-rprx-vision` allows UDP/443 over Single XUDP, including
with `mux=off`; users can block QUIC with routing rules. The input spelling
`xtls-rprx-vision-udp443` normalizes to base Vision before identity and runtime
reuse decisions. An explicit Xray `reject` remains terminal; `skip` uses the
protocol fallback. The wire addon remains the base Vision flow.

Uplink Vision. The dial sends the VLESS request together with Vision's first
frame: the UUID and an empty long-padded Continue frame, as Xray's client does
when no payload is ready. The request therefore stays inside the dial's failure
and deadline scope. Later uploads are padded frame by frame with Xray's default
padding. Recognized application-data termination follows the inner TLS record
boundary, not read/write call boundaries. Non-TLS payload uses End once
classified. A ClientHello keeps padding until the first complete
application-data record ends. That frame carries Direct when the downstream
ServerHello chose TLS 1.3 with a cipher Xray accepts (0x1301–0x1304) and the
codec has a direct writer, otherwise End. A 64 KiB inspection budget per
direction is checked after each frame or read. Early application data without an
observed eligible ServerHello, or inspection budget expiry before an
application-record decision, ends padding with End and keeps the selected outer
transport for the rest of the uplink.

After an uplink Direct frame has left the outer codec and been flushed, uploads
bypass it. On TLS/REALITY the SSL write half is marked closed without sending
anything. A later fatal alert or KeyUpdate acknowledgement is therefore never
written into the raw uplink, and shutdown closes the TCP write side instead of
sending close_notify. A downstream Direct command still switches only reads, and
plaintext the SSL session already decoded is delivered before raw bytes. Each
direction switches independently.

Padding adds bytes to every Vision connection. On a loopback A/B against the
pre-uplink relay, short Vision flows (1 KiB up, 4 KiB down) cost about 2.6% more
relay CPU, nearly all of it padding. The handover bookkeeping is within noise.
Flows long enough to reach Direct and splice use less; non-Vision relays are
unchanged.

`src/proxy/vless/encryption.rs` wraps the selected transport before the VLESS
request. The implemented protocol is `mlkem768x25519plus`, with `native`,
`xorpub`, and `random` wire modes. It accepts X25519 or ML-KEM-768 server keys,
including chained relay keys. New 1-RTT connections combine ML-KEM-768 and
X25519, and authenticated records use the selected AEAD. The optional 0-RTT
cache remains keyed by normalized node identity and invalidates a rejected
ticket path.

Encryption can wrap direct and Xray/Mux.Cool paths, including supported Vision
combinations, but not H2 or UoT framing. Vision Direct in either direction
removes only AEAD framing. The outer transport and random mode's per-record
header XOR remain, following Xray `XorConn` including its skip rule for
TLS-shaped headers. This is not a raw-socket cutover claim for encrypted Vision.

Random-mode Direct acknowledges and copies at most 8 KiB per write. Header XOR
state survives those short writes; native Direct adds no wire-copy buffer. While
traffic flows, the codec reuses one write buffer, shared with random-mode
Direct, and rotates two read buffers, so steady frames allocate nothing. A write
buffer above one maximum frame, such as a large 0-RTT prewrite, is dropped after
use. A completed flush releases the write buffer, and a read that waits at a
frame boundary releases the plaintext buffer. An idle stream therefore keeps
only the five-byte header buffer.

## Packet I/O after setup

On Linux and Android, direct QUIC sockets share the `honk-io` reactor `honk-quic-io`. A QUIC connection over a `PacketTransport` keeps its async driver. The TUN datagram bridge queues budgeted packets and wakes the local owner without taking over the QUIC socket.

Eligible TCP streams keep the same socket. The worker drives the protocol codec and, for TLS or REALITY, the synchronous BoringSSL adapter. A read may need write readiness and vice versa. Refusal before consumption returns the stream to the async relay without replay. Shadowsocks TCP record framing and VMess UoT framing stay intact; in-place sealing avoids a separate ciphertext copy, not all payload copies.

On Linux, a nonphysical TUN queue can drive native Shadowsocks and SOCKS5 UDP sources and bridge TUIC and Hysteria2 datagrams to their QUIC sessions. Only the epoll TUN path also hands eligible built-in Shadowsocks, Trojan, VLESS (including Vision) and VMess streams to `DirectReactor` after setup. This TCP handoff excludes physical XDP and `io_uring` queues. `honk-quota` accounts for the extra codec and buffer storage.

## QUIC stack

TUIC, Juicity, Hysteria2, DoQ and DoH3 use `Glassyiris/quiche` with BoringSSL.
`DirectUdp` runs marked sockets through `honk-io`; a proxy-backed DNS connection uses its selected `PacketTransport`.
DoH3 uses `quiche::h3`. Hysteria2 keeps its own `hysteria2/h3.rs` auth exchange: it omits `SETTINGS_H3_DATAGRAM` for interoperability with official quic-go peers.

`client_config(node, alpn, QuicClientOptions)` prepares ECH, keepalive, congestion, receive windows and path MTU.
`bbr` maps to `Bbr2Gcongestion` with BBRv3 parameters. Setting `HONK_QUIC_BBR=v1` warns once and uses that same controller.
As the 65,536-packet tracking limit approaches, quiche pauses data sends to reserve space for control packets.
See [QUIC socket tuning](../reference/cli.md#honk_quic_gso).

### BoringSSL crypto backend

quiche handles packet protection and TLS 1.3. `QuicConnection::handshake_data()` returns
`QuicHandshakeData { cipher_suite, session_reused, early_data_accepted }` after the handshake.

A process-wide, bounded `TICKETS` cache stores BoringSSL TLS 1.3
sessions by ticket key. Proxy keys include host, port, SNI, and ordered ALPN.
Every key is partitioned by `skip_cert_verify`, so verified and unverified
connections never share a ticket. BoringSSL has no implicit client cache and
requires explicit `SSL_set_session` for resumption. `pinSHA256` nodes neither
resume nor store tickets, because a PSK handshake would bypass the certificate
pin. Rejected cached sessions are evicted without deleting a newer concurrent
ticket.

The fork supports per-connection ECH and the Chrome QUIC ClientHello. Production clients restore TLS tickets for 1-RTT only, without importing prior QUIC transport limits or sending early application data. Real 0-RTT peers are confined to test support.

### Shared client ownership

Each generation-owned `QuicRuntime` has one type-erased protocol client slot
(`QuicRuntimeClient`). `QuicClient<C>` single-flights connection construction,
so concurrent first dials share one handshake. It keeps at most one reusable
active connection.

Rotation overlaps naturally: each flow owns a typed `(Connection, Arc<C>)` pair
that includes its protocol state. When the holder replaces a closed or
invalidated connection, new work uses the replacement while existing flows
finish on their old clones. Dropping final warm ownership removes future reuse
without cutting active flows. The two bounded IPv4/IPv6 flow-control profiles,
including learned connection and stream receive floors and their cooldowns,
belong to the runtime, not the optional client slot. Warm release, rebuild, and
speculative clients therefore reuse the same learned path profile.

Each pooled QUIC connection samples quiche path and UDP I/O counters once per
second for the aggregate `quic` section of `/stats`. Temporary URL and health
probe connections are excluded. See [QUIC fields](../reference/api.md#quic-fields)
for the counters and window policy.

Native TUIC, Hysteria2, and Juicity UDP endpoints use a per-send deadline of
`clamp(4 × SRTT, 1 s, 5 s)`. A deadline alone never closes the connection,
because a send can wait while congestion control holds capacity. The path
watchdog closes the connection, so the next flow redials, only when no newly
acknowledged QUIC packet is observed for `max(8 × SRTT, 10 s)` while at least
three ack-eliciting packets sent since the last acknowledgement are still
unacknowledged. Observed delivery progress resets that clock. Attempted UDP
packets are never replayed. TUIC also enables QUIC PING keepalive, including
its UDP-over-stream fallback where protocol heartbeat datagrams are unavailable.

### Protocol contracts

| Protocol | Authentication and TCP | UDP | Transport policy |
| --- | --- | --- | --- |
| TUIC v5 (`src/proxy/tuic.rs`) | TLS-exporter authentication on a uni stream; one TCP bi stream per flow | QUIC datagrams, fragmentation, and uni-stream fallback when datagrams are unavailable | 10 s heartbeat; default 8 MiB stream and 8 MiB connection receive windows, the latter auto-tuned up to 32 MiB, with node overrides |
| Juicity (`src/proxy/juicity.rs`, verified juicity-rs server interop) | ALPN `h3`; TLS-exporter auth; bi-stream header `[network][trojanc metadata]` | One bi stream per client source; opened once with `[network=3][metadata]`, then `[metadata][u16 length][payload]` records in both directions, each naming its own destination or source | Upstream juicity/juicity-rs default BBR; 8 MiB stream and 8 MiB connection receive windows, the latter auto-tuned up to 32 MiB |
| Hysteria2 (`src/proxy/hysteria2/`, `mod.rs`) | ALPN `h3`; minimal `h3.rs` HTTP/3/QPACK `POST https://hysteria/auth`, success status `233` | Native Hysteria2 QUIC datagrams and fragmentation | Start on BBR. Apply the [negotiated upload rate](../reference/nodes.md#hysteria2) once after authentication, before sharing the connection. In Brutal mode quiche raises pacing by up to 25% to compensate for loss and sets the congestion window to `max(2 × pacing rate × smoothed RTT, 10 × MSS)`. Default 8/8 MiB receive windows with connection auto-tuning. |

The Go `juicity-server` v0.4.3 has an implementation-specific UDP relay limit.
Its 1,500-byte requested buffer is rounded to 2,048 bytes, and the server
truncates oversized framed packets. Interop observed 8,192-byte payloads
returning 2,048 bytes, while 2,048-byte echoes passed. This is not a Juicity
wire limit, so honk does not impose an arbitrary 2,048-byte cap on other
servers.

Juicity UDP uses the deployed trojanc ATYP numbering (IPv4 1, domain 3, IPv6 4),
not the differing numbers illustrated in the Juicity specification, and adds no
session bytes. A client source shares one UDP stream across all destinations, so
a cooperating server can relay them through one socket. `recv_packet` returns
the peer named by each reply frame (IPv4-mapped IPv6 normalized to IPv4). A
domain source is accepted only when it equals, ASCII case-insensitively, the
name the stream was opened with and carries the same port; it projects to that
stream's target. Any other domain frame is consumed and dropped without DNS. An
unknown ATYP is terminal. Destinations dialed by a rewritten domain still get
one scope per original destination. Every destination shares the stream's
head-of-line blocking and failure fate. A write that times out may leave a
partial frame, so it retires the whole source rather than counting as
congestion. The QUIC send-attempt hooks stay on the source path.

Hysteria2's HTTP/3 layer is deliberately local and minimal: control/QPACK
unidirectional streams, static-table QPACK, and enough HEADERS handling for
authentication. It must not advertise `SETTINGS_H3_DATAGRAM`; doing so starts a
competing quic-go datagram reader that deterministically consumes the first Hysteria2 UDP datagram.

Hysteria2 follows sing-quic's lazy TCP setup. Dial returns after opening the bi stream. The first write merges the request and payload, and the first read validates and strips the response, saving one RTT.

The per-filter cipher precomputes complete password blocks. Each send clears the reused output; each receive checks the hop port before restoring the nominal peer.
UDP framing borrows the cached destination or writes the host and port suffix directly into each fragment. Numeric addresses need only 64 bytes of scratch space.

`salamander.rs` implements self-contained Salamander obfuscation: it prefixes
each wire datagram with an 8-byte random salt and XORs the payload with repeated
`BLAKE2b-256(password || salt)`. Client-side port hopping
(`hy2_port_hopping`/`hy2_hop_interval`) selects a configured destination port from
the first send onward.
The server must DNAT the range to its listener. Receive metadata rewrites the
reply source port to the nominal remote port so QUIC sees one stable peer.

The initial connection receive window is 8 MiB. quiche caps its receive-window growth at the larger of the configured window and 32 MiB. Overrides:
`tuic_init_stream_recv_window`/`tuic_init_conn_recv_window`, hy2 `hy2_init_*`.

## AnyTLS session engine

`src/proxy/anytls/mod.rs` implements sing-anytls multiplexing with stateless
handlers. Each generation's `NodeRuntime::AnyTls` owns one
`SessionPool<AnyTlsSession>` and a BoringSSL connector built on the first dial.
The connector is never idle-reaped, because TLS contexts are shared per shape.
Generation-free calls use a guarded ephemeral equivalent.

### Pool and session lifecycle

`src/session.rs` defines the generic node-owned `SessionPool` for AnyTLS, VLESS
H2MUX, VLESS Mux.Cool, and XHTTP (QUIC keeps `quic::QuicClient`). It enforces
`Active`, `Draining`, and `Closed` states, atomic stream permits, event-driven
capacity waits, least-loaded selection, and pool-owned single-flight physical
dials. Draining sessions are excluded from the reusable cap and can overlap
replacements while live streams finish. The pool also owns bounded retry
classification, backoff, retirement, and idempotent force shutdown.

A session already closed when its dial completes counts as a dial failure and is
never published. A caller whose own dial already ran never dials again. In
order, it takes the least-loaded active session with room, waits on another
caller's in-flight dial, fails fast inside the backoff window, or waits for room
on a full active session. With no active session, it fails and counts a dial
failure.

Initialization waiters receive one `SharedError`, which clones the original
`anyhow::Error` through an `Arc` and preserves its source chain. The pool never
flattens a builder failure to display text before broadcasting it.

A dial task refused by its terminal runtime owner clears its own in-flight
registration, wakes waiters, and counts one establishment failure under the
existing redial backoff. A refused janitor leaves no running flag. A refused
drain worker force-closes the retained sessions. Mux.Cool fails the carrier when
its owner refuses END delivery.

AnyTLS configures eight reusable physical sessions and 128 streams per session.
It spreads work: while every session is busy and fewer than eight exist, the
pool establishes another before adding more load. It then schedules
least-loaded, so concurrent streams do not share one TCP carrier's head-of-line
stalls. Consecutive dial failures use bounded backoff instead of one physical
connect per proxied flow. H2MUX and Mux.Cool instead fill the least-loaded
carrier within their caps.

After v2 server-settings negotiation (`CMD_SERVER_SETTINGS`, `v=2`), every
reused logical stream (SID 2 and later) joins a per-SID pending set once its SYN
is on the wire. A SYNACK settles only its own SID. An unrelated acknowledgement
never clears another stream's deadline, and local stream teardown cancels it. An
open is still pending three seconds after its SYN was written. If the session
kept receiving frames during that window, the open is reset at stream level: the
server was alive but never acknowledged that open. A fully silent window does
not prove the carrier is dead. A loss burst silences every stream at once, and
TCP delivers afterwards. In that case, only the pending open is reset and the
session leaves rotation. The session and its streams retire only after another
ten seconds of silence, so the pool redials instead of reusing a dead carrier.
All opens that time out in one silent window, and the session's eventual
retirement, count as one node-failure episode in Score rather than one strike
per affected stream.

Sessions enter age-based drain at 30 minutes with per-session jitter. The
configured `min_idle` floor (`anytls_min_idle_session`) and `anytls_idle_session_timeout` feed one node-local janitor.
Selector or UDP warm ownership independently raises effective retention; the
last owner release drains future reuse without terminating live streams.

### Ordered write path

Every frame crosses one `WriterQueue` and one physical writer task. Data permits
are bounded by 896 frames and 1 MiB of queued or in-flight payload per session,
whichever fills first. A full budget backpressures the writing stream; the byte
cap also bounds how long a new stream's SYN waits behind a saturated upload.
Control frames keep reserved headroom, and the whole queue is capped at 1,024
commands.

The byte budget bounds queued payload. A frame carries up to 65,535 bytes, so
counting frames alone would allow 56 MiB per session, which a line-rate upload
fills. The budget does not count a UoT packet before its permit or the encoded
batch buffer. Exhausting the 1,024-command queue or a push after close makes the
session terminal instead of growing memory.

The relay reads at most 65,535 bytes at a time, so one nonempty read is at most
one AnyTLS frame. A 64 KiB read would produce a 65,535-byte frame and a 1-byte
frame. A stream's SYN and first PSH are inserted as one atomic batch, so another
stream cannot interleave between them. Abandoned mid-open registrations send FIN
rather than killing the session.

Once padding stops, the writer takes up to 63 more queued frames or 256 KiB
after the first frame, without waiting. It sends whole TLS records from frame
storage and combines short tails with the next frame. The writer flushes once
per batch. It releases data permits and notifies waiting senders only after
the batch succeeds or the session fails.

Control-only batches have a 5-second deadline (`writeControlFrame` sing-anytls
parity); expiry fails the session. Data-containing batches have no deadline:
congestion backpressures the cap without killing siblings.

`AnyTlsStream::poll_write` is cancellation-safe because it copies nothing until
it holds a writer-queue permit. It returns `Ok(n)` only after exactly those `n`
bytes have entered the ordered queue, and a retried write enqueues its chunk
once. A write that returned `Pending` accepted nothing. Flush and shutdown drop
its permit wait, so the abandoned bytes are never sent, and return without
waiting for writer capacity.

### Non-blocking demultiplexing

Each TCP child has a bounded delivery queue, demultiplexed by `sid`. When it
fills, the demultiplexer parks frames in a per-SID ordered overflow instead of
waiting. Sibling progress and exact frame and byte accounting are preserved.

No separate timer resets a parked stream: a reader may pause for any length of
time, and queued bytes alone are not evidence of a stall. The emergency hard
limit is 768 parked data frames per session, with at most two terminal events
per SID. At that limit a stream is reset only if it has had no successful
overflow flush for a full 3 seconds. Retained payload bytes are bounded
separately by the pool-wide budgets below. If a stream is already past the
3-second grace, admission at the hard limit reaps that stream immediately.
Otherwise the demultiplexer waits in bounded 100 ms `OVERFLOW_EMERGENCY_WAIT`
rounds, shortened to the nearest grace expiry, and re-evaluates after reader
progress. This covers the measured 12–16 ms reader startup at 9.4 Gbps; a
healthy reader's first flush wakes the wait through `overflow_notify`. Every
removal returns its overflow counters to zero.

A node pool reserves separate 12 MiB budgets for retained TCP and UoT payloads
across active and draining sessions (24 MiB total). A slow UoT reader cannot
exhaust TCP credit. The TCP budget covers delivery queues and overflow.
Saturation waits in the same 100 ms rounds. Once the oldest retained
TCP payload has seen no application-read progress for the full 3-second grace,
only that stream is reset and its retained payloads are discarded. A progressing
reader renews the grace. This prevents one abandoned primary queue from pinning
every sibling session in the pool.

FIN and error events bypass the data-frame quota, so termination cannot be
hidden behind a full queue. At most two terminal events park per SID; extras are
dropped. Ordinary overflow reaps drain admitted data before reset. Pool-budget
recovery is the fail-safe exception and discards only the stalled stream's
retained payloads. A session failure becomes `ConnectionAborted`; a per-stream
refusal or slow-consumer reap becomes `ConnectionReset`, as does
SYNACK-with-data.

Non-empty server ALERTs fail the session; empty ALERTs remain ignored. ALERT and
SYNACK diagnostics keep at most 1 KiB of source bytes before lossy UTF-8
decoding and mark truncation, which bounds each deferred error. TCP streams
release their capacity permit on delivery of a terminal read result, including a
deferred error after buffered data, or on stream drop.

All UoT streams in a session share 100 ms to wait for queue space or byte
credit. Every 20 ms outside these waits restores 1 ms, up to the cap. On
timeout the demultiplexer retires the stalled SID rather than skipping bytes
in a length-delimited stream.

### Lazy UoT creation

Opening an AnyTLS UDP transport through `open_uot_stream` reserves a stream but
defers its UoT request. AnyTLS uses non-connect UoT v2: the request is `0x00`
followed by the SOCKS5 address of the first destination, which only informs
server routing and address-family selection. The request and the first encoded
datagram are emitted together as one ordered PSH.

Every datagram in both directions then carries its own address in the UoT v1
layout `[ATYP][address][port][u16 length][payload]`. Packet ATYPs are IPv4 `0`,
IPv6 `1`, and domain `2`, not the SOCKS5 numbering of the request address.
Payloads are limited to 16 KiB, matching anytls-go 0.0.13's sing v0.5.1 relay
buffer; larger inputs fail before consuming the lazy setup or poisoning the
logical stream. This avoids an otherwise empty setup round trip without
permitting first-packet replay.

One stream therefore serves every destination of a client source (the `Shared`
source transport), and the server can use one unconnected socket for all of
them. `recv_packet` decodes the address before consuming the frame. Numeric
sources are returned (IPv4-mapped IPv6 as IPv4). The captured open-time domain
and port project to the captured target. Any other domain frame is dropped
whole, with its header and payload credit released and no name resolution. An
unknown ATYP is terminal. On send, only the dialed name is written per datagram;
any other name goes out as the numeric target.

The first send of each flow waits for the physical flush (`confirmed`); steady
sends only enqueue, and `admitted` is set when the frame is queued to the
session writer. The queue and credit limits are those of a single transport, so
queue saturation or EOF retires every destination sharing the SID. Domain-target
flows (`RewriteTo`) keep one scope per original destination.

## Proxy chains

A chain node (`OutboundConfig::Chain`) uses the registry's ordinary TCP
handler instances. See the [node reference](../reference/nodes.md#proxy-chains)
for syntax and hop eligibility.

Configuration assembly resolves the hop names after adding subscription nodes,
binds their ordered physical IDs, and derives the chain ID before rebuilding
group membership. Runtime admission verifies the binding against the exact
snapshot. The registry builds or reuses physical node runtimes first, then
rebuilds every chain using the hops in that generation. DNS runtime forks
follow the same path. A plain `dial` without a generation runtime refuses a
chain.

A stream hop runs its handshake on the preceding hop's stream. Hysteria2, TUIC and Juicity instead run QUIC over the preceding hop's UDP association. An application proxy receives the QUIC server name in its protocol frames, including on Hysteria2 port changes. A WireGuard entry can carry only an IP address: without an IP literal or an explicit address pin, the dial fails before entry I/O. Neither path resolves the later server locally or retries directly. Only the exit targets the application destination.

Configured chains and group exits reuse QUIC connections by generation and ordered physical prefix, including the QUIC hop. A different entry or a direct dial never shares that connection. Overflow routes do not populate the cache. Hysteria2 hopping passes the encoded destination port to an addressed sender and decodes the reply before checking its logical peer. Salamander reserves eight bytes; a remaining payload below 1200 bytes is refused before sending a QUIC Initial. Packet carriers disable GSO and wire PMTUD and get up to two seconds to finish a pending write on shutdown.

Only the entry needs physical dial admission; it can reuse a physical session and
record pressure on that node. Later hops open no sockets and inherit the chain's
dial scope. A later QUIC hop records pressure in the `TransportQuality` of its
generation's ordered prefix, up to and including that hop. Neither its bare node
nor a different prefix receives this evidence. The chain's own `TransportQuality`
stays empty, so Score sees no chain-wide transport pressure.

An absolute deadline of `connect_timeout × 3` bounds the whole chain. The
base timeout passed to each hop is the smaller of `connect_timeout` and the
remaining time. Protocol-specific setup limits still apply to that value,
including the tunneled REALITY handshake's `× 3`. If the chain deadline
expires, setup returns a timed-out I/O error.

`dial_over` leaves target milestone filtering to the chain. Intermediate hops
run under `without_target_milestones`, which drops `TargetRequestSent` and
`TargetConfirmed` while forwarding transport events and other milestones.
`TransportAttached` and `TransportReady` describe the physical carrier.
The final hop reports `TargetRequestSent` once its protocol request has been
written and flushed to its stream. A buffered relay may still hold those bytes;
this is neither proof of local UDP submission nor a peer acknowledgement.
Observation never retries the request. Only a positive protocol response
establishes `TargetConfirmed`. Hysteria2 can write its opener alongside the
first payload; a short write counts only accepted payload bytes for the caller.

A reused WireGuard tunnel or selected XHTTP upload carrier reports its physical peer without a new handshake milestone. WireGuard reports target confirmation only for an established inner TCP connection, never for a UDP bind. On a shared UDP source, each flow reports its own first accepted datagram, even if its payload is empty.

A typed refusal to open the next hop counts as a failure of the chain. The
intermediate carrier tags this refusal during setup and when it surfaces on a
later read, write, flush, or shutdown. The tag preserves the cause, I/O kind,
and shared failure episode for attribution. The exit's refusal of the actual
application target stays target-scoped. Local policy, capacity and cancellation
keep their original classifications.

A tunneled `RealityMaskCertificate` error redials the chain once from the entry
with hybrid key shares disabled. The failed attempt drops its carrier and
retained dial credits. The retry owns fresh credits and shares the same
admission limits, pinned entry address, logical dial start and progress, and
absolute deadline. A REALITY entry performs its ordinary retry inside
`dial_runtime`.

A UDP chain of two to four hops can end in one or more Shadowsocks servers. `descriptor::udp_carrier_index` identifies the hop that sends UDP to the first of these servers. In an all-Shadowsocks chain, the entry sends UDP to the second hop. The sending hop checks the next server’s port against its UDP policy.

honk seals the datagram from the exit back toward the sending hop. The innermost layer names the application destination. Each outer layer names the next server, so the preceding hop can resolve an unpinned name. The sending hop’s payload limit includes all headers and padding.

honk opens replies from the outermost layer inward. At each layer it checks the server port, verifies the address for numeric or pinned servers and authenticates the payload. The innermost layer supplies the reply source. Configured chains with a Shadowsocks exit can share a UDP association across destinations for the same client source.

For UDP, a stream exit frames packets over the last stream; a QUIC exit opens its protocol's UDP association on the captured prefix connection.
The framing handler checks the requested UDP port and uses its existing reply
validation. Eligible tunneled VLESS uses native framing even with `auto`.

`descriptor::carries_udp(UdpPath)` checks `Own(node)` for a node or one-hop
collapse and `Tunneled { exit }` for terminal framing in a multi-hop path.
For chains that use streams throughout and end in Trojan, VMess UoT v2 or native VLESS, the entry also needs to support dialing over an existing stream. honk checks that each hop provides the transport the next hop needs and that the required handlers are available.
Configured chains with Trojan or eligible VMess UoT v2 exits expose the `tunneled_shared` slot. Their installed
source association owns one receiver and its original path admission, while
endpoint views settle per-flow Score. Multi-hop group routes and tunneled VLESS
use per-flow transports. A one-hop collapse follows the node's native source
rules and retains the selecting view's route evidence.

UDP health follows the admitted physical path, domain and family. Setup and
send completion publish no positive UDP health. Reply delivery supplies path
evidence, and a typed transport failure can identify a physical hop or ordered
prefix. See [Exit liveness](../reference/groups.md#exit-liveness).

### Routes through group exits

A group [`exit`](../reference/groups.md#exit) turns a selected leaf into a route
(`honk_config::route::Route`). `group_graph::compose` joins the leaf's own hops
(the node itself, or a chain's hops) with the exits of the groups on its
selection path, innermost first. Only adjacent equal hops collapse. A route is a
selection result, not a configured node, so it has no `NodeRuntime`.
`ProxyRegistry::dial_ref` sends `DialRef::Route` to
`ChainHandler::dial_route_tcp`, and `ProxyRegistry::prepare_udp_route` sends UDP to
`ChainHandler::prepare_route_udp`, both over a `RouteRuntime`
(`src/runtime/route.rs`), which borrows the hop runtimes of the generation that dials it. Each generation
caches at most `MAX_ROUTE_RUNTIMES` (4096) of them and dials past that limit
over an uncached one. The hop-by-hop rules above apply unchanged. Routes skip
pool deposit and replenishment.

## WireGuard tunnel

WireGuard (`proxy/wireguard/`) is a layer-3 userspace tunnel: boringtun 0.7.1 provides the Noise transport and
`honk-netstack` the inner TCP/UDP stack. Both live behind one `Mutex<Inner { stack, tunn, .. }>` per tunnel,
where application flows (`FlowIo` for TCP, `WgUdpTransport` for UDP) lock it
directly for `tcp_read`/`tcp_write`/`udp_send`, register their waker under that same lock, and wake the driver
when `take_tx_wakeup()` says they produced something to send.

### Driver

On Linux and Android, the shared `honk_io::reactor::Reactor` (`honk-wg-io`) drives the tunnels with one 16-slot `ReceiveBatch`. `ReactorWake` signals work; `honk-wg-drop` releases leases off the reactor thread. Other platforms use a task and `Notify` per tunnel. The driver handles outer I/O, decryption, transmit pulls and timers:

- The outer UDP socket carries the bypass mark (`util::marked_udp_socket`). On Linux and Android, `honk-io`
  batches receives with `recvmmsg` and uses GRO and GSO where available. GSO can send a run of equal-sized
  ciphertexts with one call. Other platforms receive and send one datagram at a time.
- The receive queue is requested at the process memory share (the most a tunnel's windows can hold), capped at 64 MiB (`SO_RCVBUFFORCE`, so the
  kernel enforces twice that, 128 MiB; without `CAP_NET_ADMIN` the plain option, clamped by `rmem_max`). All flows
  share this one socket and their receive windows together may hold far more than the 8 MiB a marked socket starts
  with: 200 concurrent 16 MiB downloads overflowed it (1.4–2.4 % of the datagrams dropped, each a loss signal to a
  random flow and a lost SYN a one-second stall) and at 64 MiB lose 0–0.6 %. The cap bounds both the kernel memory
  unauthenticated junk can pin (`FORCE` ignores `rmem_max`) and the standing latency of a saturated owner (a full
  128 MiB queue is ~150 ms at 5 Gbit/s; a 256 MiB request never drops but queues 200+ ms). The effective size is
  logged at debug level.
- Each owner lock hold has one `Instant` for `Stack::receive` and one 64-packet budget shared by RX, TX,
  replies and timer output. Before each RX segment the owner reserves budget for an immediate reply, releasing
  and reacquiring the lock if needed. Even a deferred reply counts.
- The owner calls `decapsulate` per datagram and checks the inner source against the peer's allowed IPs before
  delivery. Each association queues up to 256 `Rx::Datagram` payloads, drops overflow and recycles buffers.
- The owner services a retained reply before timers, drains queued boringtun output and uses the remaining
  budget for `poll_transmit_scratch`. It drains `poll_event` and swaps output buffers under the lock, then
  wakes flows and sends outside it. With no work pending, it waits for input, notification or the earliest
  deadline (`poll_timeout()`, the 250 ms boringtun tick or idle expiry).
- WARP reserved bytes are written into header bytes 1..3 of every outgoing datagram after encryption and zeroed on
  every incoming datagram before `decapsulate`; the Noise MACs never see them.
- A datagram from a new source address that authenticates updates the outer endpoint (roaming). A handshake cookie
  reply (sent under load for a merely mac1-valid message) is neither answered nor counted as authentic.
- Before a session exists the owner resends the initiation 1 s after the first send and 2 s after that, then leaves
  retries to boringtun (`REKEY_TIMEOUT` 5 s, 90 s in total). This is a deliberate deviation from boringtun's first
  retry at 5 s, so one lost datagram does not fail the 3 s default dial; the rate stays at most one initiation per
  second and three per attempt before boringtun's cadence resumes. All resolved endpoint addresses are candidates
  (families alternate; a dual-stack IPv6 socket carries IPv4 peers mapped); each resend goes to the next one. A tunnel
  that has no session and whose handshake timed out re-resolves a name on the next acquire. A session is live for
  180 s; after that `is_warm` is false and `warm` handshakes again.
- AllowedIps are aggregated into sorted disjoint networks per family at tunnel creation and looked up by binary
  search, both inbound (under the tunnel lock) and per outbound UDP packet.
- Scratch, output and receive buffers are reused, so the steady path allocates nothing per packet.

### Tunnel registry

Two WireGuard sessions with the same keys to the same peer invalidate each other's handshakes, so a tunnel registry keeps
exactly one live tunnel per (our private key, peer public key, endpoint host, endpoint port). The registry belongs to
the owner of the runtimes: the first `OutboundRuntimeRegistry` of a control plane creates it, and its reload successors
(`build_reusing*`), DNS forks (`fork_for_dns`) and cold-probe runtimes inherit it, so they share tunnels exactly as one
process-wide table would for a single plane. Two planes in one process (an embedder, tests) never see or close each
other's tunnels; dials with no runtime (honk-tool, hand-built nodes) share a separate process-wide registry. The memory
budget below stays process-wide, while the tunnel-count cap applies per registry. Subscription lists
routinely reuse one key pair across many endpoints (WARP-style); those are different peers and each gets its own
tunnel. A runtime acquiring a tunnel gets the live one when the tunnel settings are identical, and otherwise
replaces it: the incumbent is closed and its flows see `RuntimeClosed`, not a `NodeFailure` (a reload that changes
only MTU, keepalive or `wg_tcp_congestion_control` keeps the node ID, so the previous generation's draining flows must not be scored against it).
Settings are everything except `network` (which only gates UDP flows): endpoint, keys, addresses, MTU, keepalive,
reserved bytes, allowed IPs and TCP congestion control.

This deliberately includes reload successors and DNS-fork runtimes, which otherwise own fresh protocol state: a fork
opening its own session would invalidate the handshakes of the business runtime's tunnel. The driver belongs to the registry, not to
any node's task owner (with or without `owned-tasks`): it ends on failure, replacement, the plane's
`shutdown_wireguard_tunnels`, immediately when the last runtime using it closes and nothing that can carry data is
left, or after 120 s with no flow and no warm owner.
A `NodeRuntime` holds a slot caching its tunnel and is recorded as a user of it. Warm retention holds the tunnel (a
counted hold, so installing the same tunnel into the slot again keeps the pin) so an idle warm tunnel does not
expire; the last retention release drops the hold and the slot without cutting flows. Closing the runtime (including
dropping an ephemeral runtime guard) fails only the flows that runtime opened, with `RuntimeClosed`. A tunnel
acquired for a call whose runtime closed meanwhile is released at once.

Terminal teardown of a plane (`ControlPlane::shutdown_runtime`, after the runtime registry is shut down) calls
`OutboundRuntimeRegistry::shutdown_wireguard_tunnels()` on its current runtime registry: every tunnel of that plane's
registry is closed, its flows fail with `RuntimeClosed`, and the drivers are joined, replaced ones included. It is
terminal-only (a candidate epoch's cleanup must not end the running generation's tunnels) and it never closes or
waits for another plane's tunnels. The process-wide standalone registry has no owner and is not closed: its tunnels
end by idling out, and production only reaches it through dials that carry no runtime.

### Flows and failure provenance

- TCP dials connect to the numeric target. A target outside the allowed IPs is refused before any packet as a
  `TargetFailure`; so is an inner RST or ICMP unreachable in answer to the SYN. A SYN that times out is a
  `TargetFailure` only if the peer delivered other inner packets during the dial; otherwise it stays an untyped
  timeout, which Score treats node-conservatively. `dial_with_tcp` is refused: there are no TCP pools.
- UDP uses `with_shared`: one inner socket per prepared source serves every destination, receives report the real
  inner peer, oversize is `InvalidSize`, flow-table exhaustion `Capacity`. A target outside the allowed IPs, or in a
  family without a tunnel address, is a `TargetFailure` (`HostUnreachable`) when the association opens, like TCP; a
  later per-packet send to another disallowed destination is a `Policy` rejection. A `confirmed` send waits until the
  owner has handed the datagram to the socket, and `admitted` is set then (at enqueue for unconfirmed sends). A
  speculative preparation acquires the tunnel but publishes it to its runtime only in `commit`.
- A waiter whose own budget runs out before the handshake completes gets a node failure, but the tunnel is not
  failed: it keeps retrying for waiters with a longer budget. Waiters timing out on the same handshake attempt share
  one `SharedError::fanout` episode (cleared when a new attempt starts or the session is established). So do a
  boringtun session expiry with active flows while data went out and no authentic packet came back since, and any unexpected end of the driver. Datagrams that fail
  authentication are dropped silently, as the kernel does (the source address is spoofable, so a flood of junk must
  not be able to end a tunnel). Local flow exhaustion (`FlowLimit`, `Memory`, `AddrInUse`) is a `Capacity`
  rejection, not a node failure. A tunnel closed by its owner (runtime close, replaced settings, process shutdown)
  fails its flows with `RuntimeClosed` (`ConnectionAborted`, never a node failure). Handlers report no Score or health
  themselves.
- `warm` completes the handshake. `test_connectivity` performs a real handshake rather than a TCP connect.

### Limits

TCP uses the `Stack` defaults: 8 MiB receive and 6 MiB send buffers; an idle flow holds at most one lazily
allocated chunk per direction. TCP and UDP share 4096 slots per tunnel (`max_flows`). Each TCP flow also
needs a floor of about 33 KiB from the process budget.

Application UDP can use at most 256 of the 258 slots in each `OutBuf`, leaving two slots and 2 × 148 bytes for
control: a retained reply and a timer packet or handshake initiation. The next datagram needs `MTU + 32`
bytes beyond that reserve. While a boringtun drain is pending (e.g. after session renewal), the driver sets
aside one more slot (leaving 255) and another `MTU + 32` bytes. Either limit can cause `WouldBlock`.

The process budget covers stack commitments, not RSS. honk-core sets the share once at startup
(`proxy::wireguard::init_memory_share`,
from `ResourceBudget.wireguard_memory`: one eighth of RAM, within 64 MiB..4 GiB, 256 MiB if RAM is unknown). The
share becomes one `honk_quota::MemoryBudget` that every tunnel's stack uses (`Config::shared_budget`), and each
stack's own `memory_limit` is the share too: flows are charged lock-free to the budget wherever they are, so one busy
tunnel may use all of it while many idle ones cost only their floors, and the stacks' commitments together never
exceed the share. A flow admitted under the budget keeps its floor, so it progresses when the budget is exhausted;
a new flow then fails with a local `Capacity` rejection.

Outside that budget, all tunnels on the Linux or Android `honk-io` reactor share one receive batch
(16 × 65,535 bytes), whether or not GRO is enabled. On other platforms, each tunnel's task uses one
65,535-byte receive buffer.

Each tunnel also keeps 65,567 bytes of decapsulation scratch and one inner MTU for outbound plaintext.
Only ciphertext output is double-buffered: each `OutBuf` has `min(64 × (MTU + 48), 256 KiB)` bytes
and a table of 258 `u32` lengths.

Each registry limits live tunnels to `share / 4 MiB`, clamped to 1..128. The 4 MiB estimate leaves room for the
socket, task and tunnel state; it is not a per-tunnel allocation. That is 16 tunnels at the 64 MiB minimum
share, 64 at 256 MiB and 128 from 512 MiB (the cap is there because each tunnel holds a descriptor outside the control
plane's partition). The kernel receive queue is not counted: it is a limit, not an allocation, and what honest peers
have in flight is bounded by the budget. Junk from the network can fill it, up to 128 MiB of kernel memory per
tunnel (the 64 MiB request is enforced at twice that), which is the price of not dropping bursts of legitimate
traffic. At the tunnel bound the oldest unused tunnel (no flow that can still carry data, no warm owner, no runtime
caching it) is retired to make room; when every tunnel is in use the new dial fails with a local `Capacity`
rejection. Without an initialized share (embedders, tests) the share is the stack default of 256 MiB. There is one
lock per tunnel; per-flow staging is the upgrade path if profiles show contention.

## Cold URLTest speculative preparation

Cold URLTest is the only selection path that prepares more than one leaf. The
selection policy and staggering rules live in [Group design](./groups.md);
the outbound layer only makes preparation side-effect safe.

Session pools atomically return either a permit on an existing shared session or
a caller-owned provisional physical-dial slot counted against the pool cap. A
detached AnyTLS or VLESS mux session stays outside the reusable pool until
winner commit publishes it and starts its janitor. Dropping a loser cancels any
physical dial, removes its generation-safe slot and SID, and closes the attached
session synchronously.

QUIC candidates build detached clients. Losers are force-closed. Winner commit
publishes its client only if the generation slot is still empty. If ordinary
traffic populated the slot meanwhile, the incumbent remains; the winning flow
continues using the detached connection and protocol-state clones it already
owns.

Async `PreparedUdpTransport::commit` completes protocol-specific promotion before
the `PacketTransport` is exposed. Commit failure is fail-closed and drops the transport. QUIC slot arbitration performs no await
after mutating the slot, so cancellation cannot leave a published but
uncommitted winner.

## Related docs

- [Group design](./groups.md)
- [Control-plane design](./control-plane.md)
- [Node reference](../reference/nodes.md)


