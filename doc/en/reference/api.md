# Native API, Clash API and `/stats` reference

honk provides a native HTTP API, a Clash-compatible HTTP API and a userspace statistics snapshot. The two APIs are separate: each has its own Cargo features, listener, credentials and HTTP boundary. Both reuse the same engine handles and userspace statistics. The Clash-compatible API starts at [Enablement and authentication](#enablement-and-authentication); its routes are in the [endpoint map](#endpoint-map).

## Native API

Enable the opt-in `native-api` Cargo feature with `--features native-api` (or `native-ui`). `--no-default-features --features native-api` works without Clash. Choose the release artifact by the interfaces you need:

| Release | Native API | Embedded UI | Clash API |
| --- | --- | --- | --- |
| Full | Yes | Yes (`native-ui`) | Yes |
| `-native-api` | Yes | No | No |
| `-clash-api` | No | No | Yes |

The listener stays disabled until you enable [`experimental.native_api`](./experimental.md#native_api). The configuration format is still `.dae`: source administration edits the `-c` files. With `--store db`, source administration records revisions in a SQLite configuration db instead; see [Configuration db](#configuration-db---store-db).

The native contract covers authentication, node and provider management, geodata and automatic-policy overrides. It follows [api-standardize e6b0dbab5599689d965bc18a71be67c809d99d0f](https://github.com/daeuniverse/api-standardize/tree/e6b0dbab5599689d965bc18a71be67c809d99d0f) and adds local extensions such as `read_only_reason` and geodata cron schedules. The locally tested contract is `crates/honk-core/tests/fixtures/native_api_openapi.yaml`. `GET` and `PUT /api/v1/x-honk/runtime/mode` expose runtime mode. The advertised profile is `base`. Full kernel transparency (`full_transparency`) is unavailable.

On Linux and Android, with the `embedded` feature, `EmbeddedEngine::api_router()` serves the same routes in process without binding an HTTP listener or applying listener credentials. While no bare TUN is attached, `GET /api/v1/runtime` reports `lifecycle.state: "standby"`. Rejected standby commands keep that state; the standby loop publishes `failed` only when command dispatch returns `false`, for example when an accepted reload loses its supervisor handoff. If stored configuration admission fails, the router enters recovery and serves only `GET /api/v1/runtime` as `{"lifecycle":"recovery"}`, `GET /api/v1/x-honk/config/revisions`, `POST /api/v1/config/validate`, `POST /api/v1/x-honk/nodes/preview`, and `POST /api/v1/x-honk/config/revisions/{number}/activate`; activating a revision starts live operation.

Over the HTTP listener, source administration needs a captured `.dae` startup. Writes also need `config_write` and either a nonempty secret or `password_auth`. The embedded in-process profile is trusted and uses its stored revisions without those listener credentials. Check current capabilities and source permissions instead of inferring availability from route names.

| Method | Path | Meaning |
| --- | --- | --- |
| GET | `/api` | Public discovery: authentication state and sign-in links for every caller; the fixed `/api/v1` base and all contract links for an admitted caller. |
| POST | `/api/v1/auth/setup` | Create the first password-mode administrator and issue a session. |
| POST | `/api/v1/auth/login` | Verify the password-mode administrator and issue a session. |
| POST | `/api/v1/auth/logout` | Revoke the authenticated password-mode session. |
| GET | `/api/v1/version` | Native contract identity, the engine's build version, and the build's commit and target; the build timestamp is always null. |
| GET | `/api/v1/capabilities` | Implemented resources and request limits. |
| GET | `/api/v1/runtime?detail=summary\|full` | Engine phase, accepted generation, nullable `mode` and independently timestamped userspace traffic. |
| GET | `/api/v1/runtime/outbounds` | Full-width per-kind outbound counters from the shared statistics lifetime. |
| GET | `/api/v1/runtime/memory` | Actual process RSS and available cgroup-v2 readings; unknown values are null. |
| GET | `/api/v1/runtime/traffic/history` | Traffic samples and window peaks. `window_seconds` is 1–3600 (default 3600). `max_points` is 1–600 (default 600). |
| GET | `/api/v1/runtime/memory/history` | Memory samples. Both parameters are 1–600 and default to 600. |
| GET | `/api/v1/connections?type=all\|tcp\|udp&src=192.0.2.1&mac=aa:bb:cc:dd:ee:ff&limit=100&detail=summary\|full` | Visible active userspace connections; `src` is an optional IP literal without port. |
| GET | `/api/v1/flows`, `/api/v1/flows/{flow_id}` | Active and retained terminal userspace decisions; detail includes the source-recorded trace. |
| GET | `/api/v1/nodes` | Stable node IDs, current direct group membership/provenance and qualified measurements. |
| POST | `/api/v1/nodes` | Create a main-source inline node with `{name,link}` or a chain with `{name,hops}`. Returns 201 after activation. |
| GET | `/api/v1/nodes/{id}` | Node detail with recent successful probes in `health[].history`; unknown IDs return 404. |
| DELETE | `/api/v1/nodes/{id}` | Remove a main-source inline node or chain. Returns `{deleted:0\|1}`. |
| GET | `/api/v1/groups`, `/api/v1/groups/{groupId}` | Read-only group observations, direct members, config revision and captured health; the list follows configuration order. |
| POST | `/api/v1/groups` | Create a group in the main source. Returns `201`, its `Location` and the committed group detail. |
| GET | `/api/v1/groups/{groupId}/config` | Read `{name,policy,config}` with the accepted revision as the `ETag`. |
| PUT | `/api/v1/groups/{groupId}/selection` | Select one direct member for `tcp`, `udp` or `both`. |
| DELETE | `/api/v1/groups/{groupId}/selection` | Clear an automatic group's pin for `tcp`, `udp` or `both`. |
| PATCH | `/api/v1/groups/{groupId}/config` | Restricted source-owned JSON Patch with the group's accepted revision. |
| DELETE | `/api/v1/groups/{groupId}` | Remove the group's declaration from its source; return `{deleted:0\|1}` after activation. |
| POST | `/api/v1/probes` | Queue bounded typed measurements of configured nodes/groups. |
| GET | `/api/v1/providers`, `/api/v1/providers/{id}` | Accepted node counts and real subscription-owner status. |
| POST | `/api/v1/providers/{id}/refresh` | Fetch, admit and publish a configured provider through an operation. |
| POST | `/api/v1/providers` | Create an unfetched main-source subscription from `{name,kind:"subscription",url}` plus optional `update_interval`, `user_agent`, `route` and `cache`. |
| DELETE | `/api/v1/providers/{id}` | Remove a main-source HTTP(S) subscription and its loaded nodes. |
| GET | `/api/v1/geodata` | Loaded traffic and DNS assets and the `updating` flag. |
| POST | `/api/v1/geodata/update` | Download configured assets, validate all candidates and activate verified bytes through an operation. |
| DELETE | `/api/v1/connections/{connection_id}`, `/api/v1/connections` | Close exact userspace owners; bulk requires a filter or `all=true`. |
| POST | `/api/v1/dns/query` | Live diagnostic query. |
| GET | `/api/v1/dns/cache`, `/api/v1/dns/log` | Exact cache inspection and retained client outcomes. |
| DELETE | `/api/v1/dns/cache/{entry_id}`, `/api/v1/dns/cache` | Invalidate one exact incarnation, or a name and optional types. |
| POST | `/api/v1/dns/cache/flush` | Invalidate the DNS cache with acknowledged persistence fencing. |
| POST | `/api/v1/routing/trace` | Generation-pinned simulation with `resolve: "none"`. |
| GET | `/api/v1/rules` | Generation-scoped rule dictionary and byte counts, including the fallback row. |
| GET | `/api/v1/dns/rules` | Running generation's DNS rules: legacy request and response lists, flat `routing` and `node_host` tables, and resolver response tables. |
| GET | `/api/v1/x-honk/dns/upstreams` | Effective DNS upstreams and their sources in one generation; no URI paths, credentials or queries. |
| GET | `/api/v1/x-honk/dns/stats` | Process-wide DNS counter deltas since this native API instance started. |
| GET | `/api/v1/logs` | Sanitized structured-log SSE, separate from Clash logs and native events. |
| GET, PATCH | `/api/v1/runtime/settings` | Read or update recorder settings and available persistent geodata and subscription settings. |
| GET, PUT | `/api/v1/x-honk/runtime/mode` | Read or atomically publish the mode and optional typed Global target. |
| GET | `/api/v1/x-honk/config/export` | Download the accepted configuration as `portable` (default) or `archive`. |
| POST | `/api/v1/x-honk/config/import` | Re-read the `-c` tree into a new db revision through a reload operation. |
| GET | `/api/v1/x-honk/config/revisions` | List stored db revisions, newest first, without content. |
| GET, PATCH | `/api/v1/x-honk/config/revisions/{number}` | Read stored revision files or set the revision name. |
| POST | `/api/v1/x-honk/config/revisions/{number}/activate` | Validate and activate a stored revision; normal activation records a new revision, while embedded recovery moves `head` to the existing revision. |
| PATCH | `/api/v1/x-honk/providers/{provider_id}` | Edit a main-source HTTP(S) subscription. |
| GET | `/api/v1/x-honk/runtime/usage` | Read 90 days of hourly or daily userspace byte and connection totals. |
| GET | `/api/v1/x-honk/nodes/{node_id}/share-link` | Export a representable single-hop proxy node. |
| POST | `/api/v1/x-honk/nodes/preview` | Preview newline-separated share links without importing them. |
| GET | `/api/v1/datapath?detail=summary\|full` | Bounded backend-owned observations; default `summary`. |
| GET | `/api/v1/events` | Bounded authenticated SSE invalidations with filter-bound resumable cursors. |
| GET | `/api/v1/config`, `/api/v1/config/sources/{source_id}` | Authenticated accepted source metadata and content, with listener-secret values masked. |
| POST | `/api/v1/config/validate` | Offline `syntax` or `full` candidate validation, without writing or activation. |
| PUT | `/api/v1/config/sources/{source_id}` | Authorized whole-source replacement with RFC 9110 `If-Match`, then a real reload operation. |
| PUT | `/api/v1/x-honk/config/sources/{source_id}/sections/{section}` | Replace only the `routing` or `dns` section of a source with RFC 9110 `If-Match`, then a real reload operation. |
| POST | `/api/v1/config/sources` | Create one new `.dae` file that an include pattern loads, then a real reload operation. |
| POST | `/api/v1/operations/reload` | Queue a reload from disk; accepts an empty body or JSON `{}`. |
| POST | `/api/v1/operations/suspend`, `/api/v1/operations/resume` | Registered but unavailable; return `404 capability_not_supported`. |
| GET | `/api/v1/operations/{id}` | Actual queued/running/succeeded/failed state and safe result/error for admitted operations. |

### Connection observations

The connection routes return the same data to admitted anonymous loopback requests and bearer-authenticated requests. Display fields mask listener-secret values.

| Parameter | Default | Values |
| --- | --- | --- |
| `detail` | `summary` | `summary` omits `src`, `src_mac`, `dst` and `domain`; `full` includes them. Unknown domains are null. |
| `type` | `all` | `all`, `tcp`, `udp` |
| `src` | — | Exact source IP without a port |
| `mac` | — | Exact source MAC, case insensitive: `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`, `aabb.ccdd.eeff` or `aabbccddeeff` |
| `limit` | 100 | 1–1000, shared by TCP and UDP |

Requesting `detail=full` does not grant elevated permissions. The API rejects unknown parameters and repeated single-value parameters.

`GET /connections?detail=full` returns this shape:

```json
{"observed_at":"2026-11-13T00:00:00Z","instance_id":"instance","visibility":"partial","truncated":false,"tcp":[{"id":"connection-id","flow_id":null,"owner_uid":null,"pname":null,"state":"active","src":"192.0.2.1:50000","src_mac":"aa:bb:cc:dd:ee:ff","dst":"198.51.100.1:443","domain":null,"outbound":"proxy","chain":[],"chain_source":"unknown","rule_id":null,"rule_expression":null,"rule_source":"unknown","ingress":null,"domain_source":null,"started_at":"2026-11-12T23:59:59Z","observed_by":"userspace","upload_bytes":"128","download_bytes":"256","upload_bytes_per_second":null,"download_bytes_per_second":null}],"udp":[],"total_tcp":1,"total_udp":0}
```

`total_tcp` and `total_udp` count matching rows before the limit. `src`, `src_mac`, `dst` and `domain` appear only with `detail=full`. Byte counters are decimal strings.

`src_mac` is the lowercase, colon-separated MAC captured at admission, or `null` if the handoff or packet snapshot has no reliable source MAC. A return path alone is not proof. Unknown MACs never match `mac`. The filter works even in summary mode. Mixed separators and malformed values return 400.

`owner_uid` is a nullable SafeUInt (0–4294967294). An embedder can install a blocking OS UID resolver. The engine queries it asynchronously for the original TCP or UDP tuple. `started_at` uses retained flow evidence when available and otherwise the UTC time of connection registration, including when flow recording is off. An in-process router caller must hold the guard returned by `enable_connection_tracking()` for as long as it needs tracking.

Filters apply before totals and the combined limit, so totals include every matching visible row. Rows appear newest registered first, with lexical ID order breaking ties.

IPv4-mapped IPv6 sources compare as IPv4.

`outbound` reports the group or action chosen at routing time. It is not the current leaf, and honk does not rebuild it from later state. With recording enabled, `flow_id`, `chain`, the first-observation UTC time, and rule and domain provenance point to retained evidence. `chain` lists the selected root-first group IDs and leaf ID; `chain_source` is `evaluation` when routing recorded the selection and `unknown` otherwise. Missing or evicted evidence remains unknown.

Captured userspace rule IDs use the same generation identity as `/rules` and the routing trace. honk never reconstructs kernel-final provenance. Per-connection rates stay null.

An empty list reports `visibility: partial`; it does not prove that the device has no connections. An HTTP response also does not prove that the datapath is ready.

TCP accounting advances on a successful copy read or splice destination write, and a successfully written sniff prefix counts once. UDP keeps per-packet accounting. A single one-second sampler derives rates from the actual elapsed interval.

The first sample after a start, reset or overflow reports null rates instead of zeros. `counter_since` marks the start of the shared counter lifetime, `sampled_at` the traffic sample, and `observed_at` the HTTP observation. UInt64 fields are decimal strings.

Counts that have a bound stay JSON numbers. `process.cpu_percent` is null until two usable CPU samples exist. See [telemetry](#outbound-counters-and-telemetry).

`generation.activated_at` records when the active generation was published. For the startup generation, it records when the engine first ran. While a configuration activation runs, `generation.state` is `reloading`, and a running, healthy engine reports `lifecycle.state: reloading`. The configuration revision appears with accepted sources.

`last_reload` reports the outcome of completed API reloads.

`GET /runtime` accepts `detail=summary` (the default) or `full`. The response has `observed_at`, `instance_id`, `mode`, `lifecycle`, `generation`, `datapath`, `traffic`, `process`, `last_reload` and `degradations`:

| Field | Contents |
| --- | --- |
| `lifecycle` | `state`, UTC `started_at`, and `uptime_seconds` as a decimal string. `state` is `starting`, `running`, `reloading`, `degraded`, `draining` or `failed`; embedded builds report `standby` while no bare TUN is attached, or `failed` after a failed standby control command. |
| `mode` | `rule`, `direct` or `global`. Null until a mode owner is installed. |
| `generation` | `active_id`, nullable `config_revision`, `state` (`active` or `reloading`) and nullable `activated_at` |
| `datapath` | `kind`, `state`, `visibility` and `ebpf`, as in [`GET /datapath`](#connection-closing-mode-and-datapath-lifecycle) summary |
| `traffic` | `scope: "visible"`, `observed_by: "userspace"`, `counter_since`, `sampled_at`, `connections` (`tcp`, `udp`, `total`), `bytes` (`upload`, `download`) and `rates` (null, or `window_seconds` with `upload_bytes_per_second` and `download_bytes_per_second`). Before the first sample, `sampled_at`, counts, bytes and `rates` are null. |
| `process` | `cpu_percent`; only `detail=full` adds `pid` |

### Runtime degradations

`degradations` lists components that currently run with reduced functionality. A component appears after a recovered failure, or because a configured interface is not fully bound. Each component has at most one entry.

| Field | Meaning |
| --- | --- |
| `code`, `message`, `details.reason` | Safe error information |
| `component` | Affected component |
| `since` | First degradation time; repeated failures preserve it |

An empty list means honk knows of no degradations. A degradation does not change `lifecycle.state`; the state stays `running` while configured interfaces are unbound. Monitoring must therefore inspect `interface_binding` as well.

Adding, changing or clearing an entry publishes `runtime.updated`.

| Component | Condition | Re-evaluation or recovery |
| --- | --- | --- |
| `persistence` | The state database could not be opened or reset at startup. | Restart |
| `state_cache` | The state database's cache tables could not be opened. | Restart |
| `quic_probe` | A Score group needs QUIC probes, but the startup target or client is unavailable; see below. | Clears when an applied configuration has no Score group, or on restart once the target resolves. |
| `pname_routing` | A rule uses `pname()`, but only reduced, Host-only or no process-name support is available. | Every configuration application |
| `iface_watch` | The real backend could not subscribe to rtnetlink or register polling. | Restart |
| `interface_binding` | A configured `lan_interface` or `wan_interface` entry is not fully bound. | Clears automatically when every entry is bound. |
| `udp_trace` | Kernel UDP receive tracing is unavailable during flow recording. | Every UDP listener start |

For `quic_probe`, the startup target or client failed in one of these ways:

- The first `tcp_check_url` is not an HTTPS URL.
- Its host does not resolve.
- The QUIC client cannot be built.

Adding the first Score group by reload enables probes against the configured target. Removing the last Score group clears its degradation. A rejected reload changes neither.

For `pname_routing`, `pname_routing_reduced` with reason `comm_fallback` means conditions use the thread name instead of argv. `pname_routing_disabled` with reason `cgroup_unavailable` means process names are unavailable because cgroup hooks are missing or XDP Host capture is off. `pname()` conditions then see no process name: positive conditions never match, and negated conditions always match.

For an admitted packet Host source, process support is Host-only, not a global capability: code `pname_routing_host_only` has reason `host_only`, or `host_only_comm_fallback` when only thread names are available. Plain records and Host records missing a usable name retain the same Missing/negation behavior.

With `iface_watch`, reconciliation runs every 60 seconds without event notifications. Its code is `interface_watcher_disabled`; its reason is `subscribe_failed` or `poll_setup_failed`.

`interface_binding` uses code `interface_binding_incomplete` and message "A configured network interface is not fully bound; traffic interception may be incomplete."

| `details.reason` | Meaning, in descending precedence |
| --- | --- |
| `attach_failed` | A TCX link could not be created, updated or verified. Working hooks may still intercept some traffic. |
| `unsupported_type` | The entry is [refused](./global.md#interface-semantics), including unsupported nesting or self-master. |
| `pending` | The interface is absent, or an `auto` entry has no IPv4 default route. |

The first applicable reason wins. The message never names an interface; names appear only in logs. A failed topology read leaves the entry unchanged.

`udp_trace` keeps code `udp_trace_unavailable`. `details.reason` is `ipv4_unavailable` or `ipv6_unavailable` when failures affect only that listener family, and `unavailable` when both are affected. A family whose tracing remains available keeps recording kernel route evidence.

Attach warnings name the missing `family`. The listener warning carries `ipv4_unavailable` and `ipv6_unavailable` fields. Re-evaluating at listener start does not retry fallback hook attachment: honk attempts that once per real backend. If you change kernel or BTF support, restart honk.

`GET /api` is public in every authentication mode. Password setup and login POSTs are also public. Without explicit anonymous loopback access, all other API resources require the configured static bearer or a live password session. This requirement includes the version and capabilities endpoints.

The exceptions cover only requests without credentials. Any request that carries credentials is authenticated, even on a public resource. Invalid or duplicate credentials are rejected, not treated as anonymous. A token in the query string is always rejected. The existing secretless development mode requires explicit anonymous loopback authorization and rejects `Sec-Fetch-Site: cross-site`.

Host and Origin checks apply before these authentication exceptions and also cover public static files. OPTIONS preflight requires a permitted Host, Origin, method and header set but no bearer. No cookie credentials or wildcard CORS is returned.

Preflight permits only `Authorization`, `Last-Event-ID`, `Content-Type`, `If-Match`, `Idempotency-Key` and `Accept` headers. Successful preflight returns 204. An unsupported method returns 404, a disallowed header returns 403, and malformed preflight returns 400. Responses to an allowed Origin expose `Location`, `Retry-After` and `ETag`. A 401 response includes `WWW-Authenticate: Bearer`.

### HTTP errors and limits

Errors from application code use the envelope `{error:{code,message,details},request_id}`.

| Condition | JSON response |
| --- | --- |
| Known unavailable action | `404 capability_not_supported` |
| Unknown path | `404 resource_not_found` |
| Unsupported method on a known resource | `405 method_not_allowed`, with `Allow` including HEAD for GET resources |

HEAD follows GET status and headers without a body. API responses use `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.

| Application budget | Bytes |
| --- | --- |
| Normalized request target | 4096 |
| Normalized header names and values, combined | 16384 |
| Body, including chunked requests | 65536 (`POST /config/validate`: 1048576) |

Authenticated GET/HEAD requests with a nonempty body are invalid. Observation reads never trigger probes or selection changes. `/dns/query` is explicitly a live diagnostic.

Error `details` name what was rejected and never echo a submitted or configured value. A request-boundary error carries a `header`, or a `field` that names the request part (`query`, `body` or `target`), plus a `kind`. A JSON body that fails to parse or match its schema gets the endpoint's `400 invalid_request` with `{field,kind}`. `field` names one of these:

- The dotted member path, such as `sources[0].content`.
- The object holding an unknown key.
- `body`.

`kind` is `invalid_json`, `missing`, `wrong_type`, `unknown_field`, `duplicate`, `invalid_value` or `too_large`. A 422 `unsupported_value` names the rejected `field` or `fields`. Where relevant, it also names the managed `resource` path, the `allowed` values or paths, the failed `check`, or the `settings` that can permit the value.

The native server holds at most 64 HTTP/1.1 connections in total and 16 per canonical socket peer IP. At the global capacity it pauses acceptance. Immediately after accept, it closes a connection that exceeds its peer's limit without an HTTP response and logs the close at DEBUG.

Forwarded headers do not change the peer, so clients behind one reverse proxy share its allowance.

Header reading is bounded to five seconds. Shutdown drains connections for at most five seconds before aborting and joining them. The read-idle deadline is 30 seconds and applies only while no request is in flight on a connection. That window runs from the end of a request body until its response resolves.

A stalled write has its own 30-second deadline. Successful SSE heartbeat writes keep healthy streams alive, while reads cannot extend a blocked writer's deadline.

TLS and HTTP/2 can terminate at a trusted reverse proxy. Forwarded headers neither rewrite fixed discovery paths nor authorize a request that fails the Host/Origin check.

In password mode, honk closes credential admission before this HTTP grace and then joins the blocking credential job. The five-second HTTP budget does not bound that final KDF or database join.

Hyper can reject malformed or hard-limit HTTP with 400/414/431 or a disconnect before application code runs. These transport rejections need not carry the JSON envelope or the application headers.

The application target and header budgets apply to Hyper's parsed, normalized representation, not the original wire bytes. Before application counting, Hyper may drop a request-target fragment or coalesce equal `Content-Length` fields. Oversized original text in those forms can therefore reach a normal response instead of a 413.

Raw input stays subject to Hyper's transport handling. This is an accepted boundary difference; it is not a second HTTP parser or a raw-wire size guarantee. Body limits still cover every delivered body byte.

With `ui` configured, `/` and `/ui` redirect to `/ui/`. Directory hosting retains extensionless SPA fallback. Missing static assets, fonts, icons, the manifest and the service worker return 404, never HTML.

Build with `--features native-ui`, as the full release does, then set `ui: embedded` to serve the pinned doona distribution without filesystem extraction or network access. `ui: embedded-lite` selects the lighter doona lite edition, which is in preview and also requires `native-ui`. Both editions connect to the native API on the page origin.

The hash router uses `/ui/#/...`. Other safe embedded navigation paths redirect to `/ui/` so relative assets and the service worker resolve correctly. The embedded UI is stored precompressed and served as brotli or gzip when the browser accepts it.

Directory hosting serves the administrator's `.br`/`.gz` siblings the same way. Content-hashed files under `assets/` are cached as immutable for a year. Other static responses use `no-cache`.

Static responses use `nosniff` and carry no framing header, so dashboards such as LuCI can embed the UI. A deployment that needs clickjacking protection adds `X-Frame-Options` or `Content-Security-Policy: frame-ancestors` at its reverse proxy. Assets remain public behind Host/Origin admission.

Discovery, password setup and login use the public exceptions above. Other API requests need a static or session bearer unless explicit anonymous loopback access is enabled. honk injects no credentials into the UI.

### Authentication discovery and password sessions

Discovery reports authentication state in `auth: {mode, setup_required, anonymous_loopback}`. `mode` is `token` when a `secret` is configured or anonymous loopback development is active, and `password` when `secret` is empty and `password_auth` is enabled. `setup_required` is true only in password mode, before the administrator record exists.

`anonymous_loopback` is true only for the explicit development mode on an actual loopback bind. `links.auth_setup`, `links.auth_login` and `links.auth_logout` contain their endpoint paths in password mode and are null otherwise.

A request without a credential that the listener does not admit gets only `name`, `api_major`, `links.auth_setup`, `links.auth_login`, `auth.mode` and `auth.setup_required`. Every other field is omitted. A request admitted by bearer, session or explicit anonymous loopback gets the full response.

An admitted token-mode discovery response, with `links` shortened:

```json
{"name":"daeuniverse/native","status":"draft","api_major":1,"base_path":"/api/v1",
 "links":{"version":"/api/v1/version","capabilities":"/api/v1/capabilities","runtime":"/api/v1/runtime","operations":"/api/v1/operations/{operation_id}","auth_login":null,"x-honk":{"config_export":"/api/v1/x-honk/config/export"}},
 "auth":{"mode":"token","setup_required":false,"anonymous_loopback":false}}
```

`links` also contains `config`, `config_validate`, `runtime_outbounds`, `traffic_history`, `memory_history`, `logs`, `providers`, `rules`, `geodata`, `auth_setup` and `auth_logout`. `links.x-honk` contains `config_export`, `config_import`, `config_revisions`, `config_revision`, `config_section_edit`, `node_share_link`, `node_link_preview`, `provider_edit`, `runtime_usage`, `runtime_mode`, `dns_stats`, `dns_upstreams`, `exit_ip`. The `auth_*` links are null in token mode.

`GET /version` returns:

```json
{"api":{"name":"daeuniverse/native","major":1,"status":"draft"},"engine":{"name":"honk","version":"<build-version>"},"build":{"revision":null,"target":null,"built_at":null}}
```

`build.revision` and `build.target` are null when the build does not set them. `built_at` is always null.

`GET /capabilities` returns `observed_at`, `profiles: ["base"]`, `limits` (`max_request_target_bytes` 4096, `max_header_bytes` 16384, `max_json_body_bytes` 65536) and `resources`, an object keyed by resource name with `x-honk` extensions. Check each resource's `available` flag and advertised fields before using it.

In token mode, the three password endpoints are unavailable with `404 capability_not_supported`. Password-mode requests use the following contract:

| Endpoint | Request and success | Mode-specific failures |
| --- | --- | --- |
| `POST /api/v1/auth/setup` | `{"username":"admin","password":"..."}` → `201 {"token":"hnk1_…","expires_at":"..."}` | `403 permission_denied` for an ineligible peer; `409 setup_already_completed` after the first administrator is published. |
| `POST /api/v1/auth/login` | Same body → `200 {"token":"hnk1_…","expires_at":"..."}` | `409 setup_required` before setup; `401 invalid_credentials` for either a wrong username or wrong password. |
| `POST /api/v1/auth/logout` | `Authorization: Bearer <session>` → `204` | Invalid or expired sessions fail normal bearer authentication. |

`expires_at` is an RFC 3339 UTC timestamp. Setup and login use these limits:

| Input | Requirement |
| --- | --- |
| `Content-Type` | `application/json` |
| Query string | Not allowed |
| Unknown JSON fields | Not allowed |
| Body | At most 4096 bytes |
| Username | Case-sensitive ASCII matching `[A-Za-z0-9_.-]{1,64}` |
| Password | 8–128 Unicode scalar values, at most 512 UTF-8 bytes |

Invalid JSON or fields return `400 invalid_request`. A missing or different media type returns `415 unsupported_media_type`.

Media types are case-insensitive. Duplicate or non-text `Content-Type` values return `400 invalid_request`. Configuration, authentication, probes and routing diagnostics all use this JSON and header parser.

Setup trusts only the peer address from the accepted socket, never `Forwarded`, `X-Forwarded-For` or another header. It permits `127.0.0.0/8`, `::1`, RFC 1918, `fc00::/7`, `169.254.0.0/16` and `fe80::/10`. IPv4-mapped IPv6 is classified as IPv4.

Other peers receive `403 permission_denied` before account-state or credential processing.

Setup and login admit at most five attempts per canonical peer IP and ten attempts across all peers in each one-minute window. Five consecutive credential failures from one peer impose a 60-second lock on only that peer, measured from its last failure. Another peer's failures or successful login cannot extend or clear that lock.

A successful setup or login clears only that peer's failure state but still counts in the attempt windows. A rejected attempt returns `429 rate_limited` with `Retry-After`. These counters and locks are process-local.

Peer state is bounded and discarded once both its attempt window and lock have expired, so an inactive peer's partial failure streak also expires. The global attempt window remains in force across all peers.

Only one credential job runs at a time, off Tokio workers. Overlapping attempts return 429 with `Retry-After: 1`. HTTP cancellation neither frees that slot nor discards its credential outcome.

Discovery reads short-lived credential state, not a lock held across KDF or database I/O.

Session tokens are opaque `hnk1_…` values used as `Authorization: Bearer <session>`. Each lasts 12 hours by default. `auth.session_lifetime_seconds` in [runtime settings](#native-logs-and-runtime-settings) changes the lifetime of sessions issued afterwards; a live session keeps its `expires_at`. The process retains only SHA-256 token digests, keeps at most 32 live sessions and evicts the oldest when issuing another.

Restart ends every session. A session that ends by logout, expiry or eviction also closes the `/events` and `/logs` streams it opened. The client then reconnects and must authenticate again.

Operations started through a configured secret or password login belong to the administrator rather than to one token, so logout does not delete them.

Password mode stores one credential record in the `admin` row of the state db, `<data_dir>/state/honk.db`. The file is 0600 in a 0700 directory; see [Configuration db](#configuration-db---store-db). A malformed record prevents startup, and so does a corrupt state db: password mode never moves it aside.

The record uses PBKDF2-HMAC-SHA256 with 100,000 iterations and a fresh 16-byte random salt. Password mode uses the configured `global.data_dir` itself. If that directory is unusable, startup fails rather than falling back to another directory, where setup would reopen. First setup inserts the row without replacing an existing one, so when two processes race setup on one state db, exactly one wins.

Setup fails, and you can retry it, in either of these cases:

- The db is busy before anything is written.
- The insert fails and is rolled back.

If the commit or rollback fails, the row's durability is uncertain. The process refuses login and a second setup until it restarts.

Once setup claims the credential state, discovery reports `setup_required:false`, even while durability is indeterminate. Such a write returns 503 with `durability_confirmed:false` and no `Retry-After`, and does not claim `written:true`. Restart honk to establish the stored account state.

There is no HTTP password reset. To recover access, stop honk, run `honk-core admin reset`, restart, and run setup again. Moving `<data_dir>/state` aside also works but discards every other persisted state.

Reset takes the exclusive state-directory lock before checking whether the database exists, so it cannot race a first startup that is creating it.

### Recorded userspace flows

The flow routes expose recorded userspace decisions. Admitted anonymous loopback requests read the same flow data as bearer-authenticated requests.

General attachment is active while an admitted GET SSE on `/events` or `/logs` is open. It stays active for 60 seconds after the last stream closes or after a successful GET of `/flows`, `/flows/{id}` or `/dns/log`. General attachment enables ordinary event capture only; it does not enable any Auto diagnostic recorder.

Diagnostic demand is separate:

| Admitted request | Auto diagnostic demand |
| --- | --- |
| `/events` with explicit flow kinds or an effective flow-event `flow_id` filter | Flows only |
| Successful GET `/flows` or `/flows/{id}` | Flows only |
| GET `/logs` SSE | Logs only |
| Successful GET `/dns/log` | DNS log only |
| Unfiltered or non-flow `/events`, ordinary API, validation, failed GET or HEAD | None |

Flow-event demand means either explicit `kinds` that contain `flow.updated` or `flow.gap`, or a nonblank `flow_id` whose effective kinds include flow events. Without such a filter, omitting `kinds` requests no flows. Each admitted stream owns an independent lease for exactly the demand it requested.

A failed admission acquires no lease. Closing or dropping a stream releases its lease even if the stream was never polled. Flows, logs and DNS logs each keep their own demand for 60 seconds after their last stream closes or after their corresponding successful GET. General activity and other demand kinds cannot extend that grace.

There is no DNS-log SSE kind. Recording starts on demand, so initially empty history is expected.

An embedded engine has no one-second sampler. An expired grace period takes effect on the next `sample_traffic_now()` or GET of `/runtime/settings` or `/dns/log`, before the read returns. A successful DNS-log GET then renews demand for later queries. This demand survives configuration activation, while a `record_dns_log: "on"` override resets to `auto`.

`record_flows` defaults true and permits recording while flow diagnostic demand is active. An explicit runtime `record_flows: "on"` keeps recording enabled with no clients. Runtime `"off"` forces it off. Configuration `record_flows: false` prohibits recording until you change it and restart.

When effective recording stops, flow records and snapshots are released. One process-local store keeps at most 1024 flows, 64 steps per flow, and 8 MiB of records. That 8 MiB includes snapshots and the kernel-dictionary reservation. Terminal records expire after at most 300 seconds, earlier under pressure.

Restart clears all records. The existing sampler expires records; honk runs no second timer.

Kernel witness production follows effective flow recording through the existing composed datapath flags. The existing sampler reconciles changes on a later tick. Scheduling, telemetry and publication contention can delay convergence, so convergence has no fixed one-second deadline.

Traffic routed before you enable recording can carry explicitly missing kernel evidence. Disabling demand does not discard retained witnesses or dictionaries, change routing or NFQUEUE authority, or revoke an operation's already-admitted capture eligibility. Unrecorded operations skip witness decoding.

A flow ID identifies an incarnation, never a tuple. For TCP and UDP, a flow captures the actual route predicates and short circuits, and the sniffing and verification steps. It also captures group selection, DNS children, physical attempts, session reuse and retries, and terminal boundaries. Failed or blocked setup is retained even without a live connection.

Names, IDs and generations come from the operation that used them, not from today's configuration or a routing simulation. DNS lookup and parent IDs preserve causality, and so do outbound attempt and parent IDs. A reused carrier is an attachment, not a new physical dial.

Protocol request and confirmation milestones require actual protocol evidence; DNS-child readiness never counts as business-target confirmation. Terminal TCP and UDP evidence follows the owning cleanup boundary. When traffic leaves through kernel offload, observation ends as unknown rather than as a fabricated closed connection.

`trace_status` and `trace.status` are `complete` only when honk captured every executed decision up to the current frontier in that flow's scope. Active, failed and closed flows can each be complete. A complete trace does not claim success or global coverage.

A trace stays `partial` and names explicit `missing` reasons when source evidence is missing or ambiguous, listener secrets are withheld, or a capture budget runs out. Reaching a trace limit never stops forwarding. Coverage for userspace TCP, userspace UDP and intercepted DNS remains `partial`.

Coverage for kernel-only direct, block and bypass traffic stays `none`. honk does not advertise `full_transparency`.

Per-flow condition expressions use the configured source spelling cached with the compiled generation, including GeoIP references rather than expanded network lists. That avoids truncating the expanded form, and it does not relax the real capture limits. Oversized authored text, redaction, missing source evidence and exhausted step or byte budgets still report partial traces.

For handed-off traffic, kernel rule outcomes come from the compiled program's own branch witness, not from userspace re-evaluation. UDP also requires the received packet's capture ID. The tuple, decision token, routing generation and action must agree with the retained witness.

A later tuple incarnation cannot supply an older packet's evidence. Capture IDs do not wrap. Frozen dictionaries retain at most 16 policies, 128 KiB each and 2 MiB total within the recorder reservation.

Partial evidence results from dictionary rejection or eviction, missing witnesses, ambiguous TCP association, or executed overflow beyond 256 rule or condition values. Rules beyond that value ceiling that were not executed do not, by themselves, imply lost execution.

If a policy's kernel trace dictionary would exceed 128 KiB, honk publishes it with kernel route tracing off and logs a warning. This applies at startup and on reload. Its flows report `kernel_trace_not_captured` rather than undecodable witnesses. The check sizes rule identifiers for the longest possible generation number, so a policy right at the bound may already be published untraced.

Native extension fields keep source detail without inventing identities. Route input may carry `ingress`, `domain_fact_bitmap` and `domain_fact_state` instead of fabricated domain rule IDs. DNS-related outbound and connection steps carry `lookup_id`, and known physical peers carry `server_addr`. Selection facts include the health family and whether a decision was applied or only peeked.

Score's `previous_leaf_node_id` is distinct from `previous_member_id`: leaf history cannot reconstruct a historical subgroup path.

A flow page is `{instance_id,observed_at,coverage,dropped_records,flows,next_cursor}`. `dropped_records` is a decimal string and `next_cursor` is null on the last page. `coverage` reports `partial` or `none` for each of `userspace_tcp`, `userspace_udp`, `dns_intercept`, `kernel_direct`, `kernel_block` and `kernel_bypass`.

`GET /flows/{flow_id}` returns one row with `input` and `trace`. List rows carry `input` only with `detail=full` and never carry `trace`:

```json
{"id":"flow-id","instance_id":"instance","revision":1,"network":"tcp","state":"observed","pname":null,"connection_id":null,"outbound":null,"chain":[],"chain_source":"unknown","rule_id":null,"rule_generation_id":null,"rule_expression":null,"rule_source":"unknown","ingress":null,"domain_source":null,"observed_by":"userspace","started_at":"2026-11-13T00:00:00Z","ended_at":null,"trace_status":"partial","input":{"src":"192.0.2.1:50000","dst":"198.51.100.1:443","domain":null,"domain_source":null,"pid":null,"uid":null,"process_path":null,"src_mac":null,"ingress":null,"domain_rule_ids":null,"dscp":null,"mark":null},"trace":{"status":"partial","missing":["not_instrumented"],"steps":[]}}
```

`trace.missing` reasons are `not_instrumented`, `started_late`, `buffer_overflow` and `redacted`. Each step has `seq`, `observed_at`, nullable `elapsed_us` and `generation_id`, `evidence`, `stage` and `data`. `stage` is `input`, `route`, `dns`, `datapath`, `dial_mode`, `reroute`, `outbound` or `connection`, and selects the fields of `data`.

Flow list filters are `network`, `state`, `connection_id`, `detail`, `limit` and `cursor`. Eight bounded immutable snapshots live for at most 30 seconds. Cursors bind the instance and the original filters and detail.

| Parameter | Default | Values |
| --- | --- | --- |
| `network` | `all` | `all`, `tcp`, `udp` |
| `state` | `all` | `all`, `observed`, `routing`, `dialing`, `active`, `closed`, `blocked`, `failed`, `unknown` |
| `detail` | `summary` | `summary`, `full` |
| `limit` | 100 | 1–1000 |
| `connection_id` | Absent | Nonempty string |
| `cursor` | Absent | Nonempty opaque cursor |

A recognised cursor sent with different filters, detail or limit returns `400 invalid_request`. A full snapshot table evicts the oldest snapshot. Exhausted retained-byte capacity returns `503 snapshot_unavailable` with Retry-After.

Expired or evicted list snapshots return `410 snapshot_expired`. Known retained tombstones return `410 flow_expired`, and unknown IDs return `404 resource_not_found`. Detail has no query parameters and always includes the full retained input and trace. Counters are decimal strings.

Revisions, sequence and elapsed microseconds are safe JSON integers. Display fields preserve paths, `@` and URLs within the 512-byte `MAX_TEXT` bound. Identifiers keep their separate validation.

Unrepresentable or oversized text, and step or byte overflow, stay explicit partial evidence, without discarding causal IDs or outcomes. Retained rule displays belong to the captured generation and are never rebuilt from current configuration.

### Nodes and groups

When `resources.groups.can_create` is true, `POST /groups` accepts `name`, `policy` (matching `kind` and `native`) and a nonempty `member_ids` array of distinct node or subgroup IDs. Optional `exit`, `default_member_id`, `final_outbound`, `tolerance`, `idle_timeout`, `interrupt_connections` and `check_url` use the same values as group configuration edits. For example: `{"name":"Work","policy":{"kind":"selector","native":"selector"},"member_ids":["<node-id>"]}`. An empty list returns 400; a group name already declared in any source returns 409. Writes disabled or protected content return 403; an unavailable main source returns 404. Creation is synchronous, without an idempotency key or operation to poll.

`Node.stream_transport` is an optional nullable string projected from accepted Trojan, VMess or VLESS configuration. Its values are `tcp`, `ws`, `grpc` or `xhttp`, and `splithttp` is accepted as an alias for `xhttp`. honk returns null when the value is unrecognized or inapplicable. The field describes configured transport, not negotiation or health.

`protocol` and the TCP and UDP health transports keep their existing meanings. `stream_transport` exposes no credentials, host, path, extra options or link. The fixture comes from the doona contract bundle and adds local extensions such as `tcp_udp_affinity`, `read_only_reason` and geodata cron schedules. The local fixture's SHA-256 is `b880e6ce9496d5b7e3552e4c52713e7a794099f3d8afb06e09a55e9eb3b2bb0d`.

The fixture pin does not identify a published frontend release.

Node reads accept `group_id`, `limit` (1–1000) and `cursor`. `group_id` filters by direct membership, not by recursive leaves. Node pages freeze observations in up to eight snapshots; a snapshot lives for 30 seconds and the set is bounded to 4 MiB.

`limit` defaults to 100. The page is `{observed_at,nodes,next_cursor}` with no `total`. `next_cursor` is null on the last page. A node row has `id` (UUID), `name`, `protocol`, nullable `stream_transport`, nullable `subscription_tag`, `provider_id`, `group_ids` (direct containing groups) and `health`. `provider_id` is the subscription ID, `"inline"` for a configured node, or null for `direct` and `block`.

Both list and detail rows expose nullable `server` (host), `port` (number) and `tls` (boolean). `tls` is true for Hysteria2, TUIC, Juicity and AnyTLS, follows TLS or REALITY for Trojan, VMess and VLESS, and is false for Shadowsocks, SOCKS5 and WireGuard. All three fields are null for builtins and chains. Only chains return `hops`, an entry-first array of hop names. Displayed hosts and hop names mask listener secrets.

A page that cannot fit returns `503 snapshot_unavailable` with `Retry-After`. An unrecognised node cursor returns `410 snapshot_expired`. A recognised cursor sent with different filters or a different `limit` returns `400 invalid_request`.

The group list returns summary rows. A group's detail view carries `config_revision` but no `ETag`. `GET /groups/{groupId}/config` returns `{name, policy, config}` with that revision as a quoted `ETag`. Group IDs are random process-lifetime identities. A reload or reorder that keeps the name retains them. Removing and re-adding a group creates new IDs, and a restart requires rediscovery.

Group IDs are not positional configuration UUIDs or name hashes.

| Group view | Fields |
| --- | --- |
| List row | `id`, `name`, nullable `icon` and `exit`, `config_revision`, `policy` (`kind`, `native`), `member_count`, `selection` (`tcp_member_id`, `udp_member_id`, each nullable) |
| Detail | `id`, `name`, `icon`, `config_revision`, `policy`, `members`, `config`, `runtime`, `capabilities` |
| `members[]` | `id`, `name`, `kind` (`node` or `group`); Score detail adds `coverage` and the five leaf fields below |
| `config` | `member_ids`, `default_member_id`, nullable `exit`, `final_outbound`, `check_url`, `check_interval`, `tolerance`, `idle_timeout`, `interrupt_connections`, `tcp_udp_affinity` |
| `runtime` | `selection` (`tcp`, `udp`) and `health`, plus `score` for Score groups |
| Runtime selection | Null or `{member_id,resolved_leaf_node_id,source}`; `source` is `runtime`, `override`, `health` or `policy` |
| `capabilities` | `can_select`, `can_override`, `supports_nested_groups`, `mutable_config`, `probe_transports` |

`config.check_interval` is read-only: periodic checks use the global interval, and zero reads as null.

A group's `exit` appears in list rows and as `config.exit` in detail and config responses. PATCH `/config/exit` sets or clears it. [Group exit semantics](./groups.md#exit)

For Score groups, `runtime.score` contains four UInt64 decimal strings summed across TCP and UDP (`connections_started`, `trials_succeeded`, `trials_failed`, `trials_cancelled`). Its `coverage` contains four SafeUInt numbers (`candidates`, `evaluated`, `unevaluated`, `pending`) from the TCP verification snapshot, using UDP if TCP has none. Each direct member's `coverage` is `{state,usable,question}`. The state is `evaluated`, `pending`, `unevaluated` or `excluded`.

Only `GET /api/v1/groups/{id}` for a Score group adds the fields below. They are absent from lists, other policies and the configuration/PATCH document.

| Field | Meaning |
| --- | --- |
| `runtime.score.last_switch_reason`, `last_switch_at` | Reason and UTC RFC3339 time of the same winner change: `initial`, `failover`, `wave_promotion`, `dial_promotion`, `slow_escape`, `canary_rollback` or `reload_eviction`. Both are null until a change. The latest monotonic event wins; TCP wins a tie. An unchanged reload is not a switch. |
| `runtime.score.canary_rollbacks` | Saturating TCP + UDP count, as a UInt64 decimal string. An empty ranking does not reset it or the last switch. |
| `members[].probe_rtt_ms`, `fail_streak` | Measured probe RTT in whole milliseconds (not dial RTT) and the leaf’s consecutive failures; nullable SafeUInt numbers. |
| `members[].sustained_tx_bps`, `sustained_rx_bps` | Transmit and receive rates separately, in **bits/s** (internal bytes/s × 8, saturated), as UInt64 decimal strings. A direction without a sample or at least 120 seconds old is null. |
| `members[].avoided_targets` | Count of distinct target entries for this leaf with at least two faults and a last fault less than 600 seconds ago. Zero means a known empty set. |

Leaf fields are siblings of `coverage` and follow its network. If both rankings are empty, registered TCP leaves still report their retained data. An unregistered leaf or a subgroup has null leaf fields; subgroup coverage is still aggregated. No business host, IP, port, key, hash or probe source is exported. Existing configured check URLs and health observations are unchanged.

These display values use the same listener-secret mask as source and flow displays:

- Node names and subscription tags.
- Group names, member names and icons.
- Check URLs and final-outbound labels.
- Outbound-counter names.

Node snapshots are masked before bounded serialization. Resumed pages retain those masked bytes.

Opaque IDs, revision hashes, membership and cursor bindings are unchanged.

The existing masking threshold still applies: a listener-secret value shorter than eight bytes is not masked, and startup warns about it.

A health row is a completed, qualified observation from the producer. It is not an optimistic alive flag, a copied IPv4 or IPv6 ranking signal, a synthetic failure or a restored delay. Raw TCP, HTTP response headers, DNS exchanges and QUIC handshakes keep the actual destination family and completion time.

A health row has `transport` (`tcp`, `udp`), `purpose` (`data`, `dns`), `ip_version` (`ipv4`, `ipv6`), `warmth` (`cold`, `warm`, `unknown`), `measurement` (`tcp_connect`, `http_headers`, `dns_round_trip`, `quic_handshake`, `mixed`), `sample_source: "probe"`, `state` (`healthy`, `unavailable`), nullable `latency_ms`, `moving_avg_ms` and `avg10_ms`, `observed_at` and nullable `error`. Group rows add `member_id`, `resolved_leaf_node_id`, and null `sorting_latency_ms` and `ranking`.

Only `GET /api/v1/nodes/{node_id}` adds `health[].history`: up to ten successful probes for that health key, oldest first, each with `observed_at` and `latency_ms`. Failures do not enter or clear this history. Node lists and group responses omit it.

Node and group health rows report `stability` after the first completed round. `window` is 10; `attempts` counts retained rounds and `successes` counts healthy rounds among them. `jitter_ms` is the absolute RTT difference between the two latest successes in that window, or null if there are fewer than two. A window of failures still reports zero successes. Switching the measured leaf or replacing a custom group row starts a new window.

Trying several HTTP addresses counts once per family for a node, or once per custom group check. A network warm-up failure has `error: "warm_failed"`; a UDP dial failure carries the intended DNS or QUIC measurement with null latency. Cancellation and local refusal produce no failure sample.

Node rows carry two averages per measurement key. Only successful native probes update them. A restart clears them.

| Field | Calculation |
| --- | --- |
| `moving_avg_ms` | Halving average `(previous + sample) / 2`, used by URLTest ranking |
| `avg10_ms` | Mean of the newest ten successes, or all available successes during warm-up |

Both are null while the row is unavailable, and always null on group-specific samples. An unknown ranking stays null, and unknown warmth stays `unknown`.

Group-specific samples preserve the measured member and leaf rather than rebinding to a later selection. GET never advances URLTest, round-robin or Score state. Group `icon` is the configured validated HTTP(S) URL or data URI, subject to listener-secret masking.

An absent icon is null; honk never guesses one.

Node and group windows and latency averages use the same rule for each measurement key. A replay at the same timestamp updates the row but counts only once. An older completion is discarded unless the retained timestamp is now in the future after a clock rollback. A newly accepted round advances the window; a successful RTT also updates the latency averages. Group-specific samples keep at most 4096 measurement keys.

When the table is full, replacement is second-chance rather than strict least-recently-updated. A key refreshed since the scan last passed it is skipped, so a continuously refreshed key outlives stale ones.

`PUT /groups/{groupId}/selection` takes `{"member_id":"<direct-member-id>","network":"tcp"}`. `network` is required and also accepts `udp` or `both`. On a Selector the write replaces its choice (`source: runtime`).

On an automatic group (`can_override: true`), the write pins the member and sets `source: override`. A pin acts like a Selector choice, so an unavailable pinned member is not replaced by a sibling. Pins are runtime-only: honk never persists them, and every configuration activation clears them, including a subscription refresh that changes nodes.

An unchanged or empty refresh activates nothing and keeps the pins, and health checks keep running. One owner validates both networks before publishing `both`. A TCP-only write preserves UDP pins. Unpinned automatic UDP selection can follow TCP.

Writes serialize with manager replacement, update existing persistence and warm consumers, and return the committed `selection_revision` and the actual `connections_interrupted`. Clash writes both networks and displays the TCP projection. With `interrupt_connections: true`, affected pre-transition transports are closed by their captured group path and network, not by deleting tracker rows or matching today's leaf names.

`DELETE /groups/{groupId}/selection?network=` clears the pin for `tcp`, `udp` or `both`; `network` defaults to `both`. It returns `GroupOverrideCleared` with the selection per network. A network without a pin keeps its selection, and a Selector returns `409 state_conflict`.

`member_id` must be 1–256 bytes. PUT returns `{group_id,member_id,network,source,selection_revision,connections_interrupted}`. DELETE returns `{group_id,network,selection_revision,connections_interrupted,selection}`, where `selection` holds `tcp` and `udp` in the runtime selection shape above. `selection_revision` is separate from the configuration revision.

Selection errors are `404 resource_not_found` for an unknown group or member. `422 unsupported_value` covers an unsupported member or action, `409 state_conflict` covers a conflicting state such as clearing a Selector, and `503 temporarily_unavailable` means the transition could not be confirmed.

#### Group configuration patch

`PATCH /groups/{groupId}/config` requires:

- `Content-Type: application/json-patch+json`.
- A nonempty RFC 6902 array with at most 32 operations.
- RFC 9110 `If-Match` against the accepted revision from the `GET /groups/{groupId}/config` ETag.

Lists and multiple header field lines are combined. Weak tags never match. `*` matches the existing group.

A nonmatching condition returns 412. A detected concurrent source or dependency change returns 409 if the condition still matches.

If a multi-source replacement stops after changing a file, the response is `503 temporarily_unavailable` with `stage: "partial_replace", written: true, committed: false` in `error.details` and no `Retry-After`. Inspect the files before retrying.

Operation members other than `op`, `path`, `from` and `value` are ignored. A body error returns 400 or 413 before a stale `If-Match` returns 412. The operations `add`, `replace`, `remove`, `test`, `copy` and `move` must stay within these paths:

| Path | Accepted value |
| --- | --- |
| `/policy` | Object with only string `kind` and `native` values, both equal: `selector`, `urltest`, `loadbalance`, `fallback` or `score` |
| `/config/default_member_id` | Direct-member ID |
| `/config/final_outbound` | Configured outbound name |
| `/config/tolerance` | Nonnegative safe integer milliseconds or null; only URLTest accepts non-null values |
| `/config/idle_timeout` | Nonnegative safe integer seconds or null (1800 seconds) |
| `/config/interrupt_connections` | Boolean or null |
| `/config/tcp_udp_affinity` | Boolean or null |
| `/config/check_url` | Null or a URL meeting the requirements below |
| `/name` | New, nonempty group name that can be used in declarations and references. Reserved or conflicting names are rejected. |
| `/config/exit` | Exit node name, or `null` to clear it. |
| `/config/member_ids` | Nonempty list of distinct direct node UUIDs or child group IDs. |

`check_url` must:

- Start with lowercase `http://` or `https://` and contain a host.
- Contain no userinfo, whitespace, control characters or commas.
- Not contain both single and double quote characters.
- Fit within 2048 bytes in normalized form.

PATCH stores the normalized URL that GET displays and the probe sends. The normalized form has no fragment, `/` for an empty path, a lowercase host and no default port. `test` compares that form. Selector groups store `check_url` but do not probe it.

Only URLTest groups report or accept `tolerance`. Other policies report null and omit it from `mutable_config`. Setting it to a non-null value returns `422 unsupported_value`.

`remove` is accepted. A patch that switches the policy to URLTest may set `tolerance`.

Removing a nullable scalar or setting it to null restores its dae default. `/name` and `/config/member_ids` reject removal and null. If the source omits `tolerance` or `interrupt_connections`, GET reports null. The engine still applies `global.check_tolerance` or the default `interrupt_connections: false`. GET always includes `config.tcp_udp_affinity`: null means omitted (effective `true`). PATCH accepts a boolean; null or remove restores omission. Explicit `true` and omission have distinct config revisions.

| Failure | HTTP status |
| --- | --- |
| Unsupported path or value | 422 |
| Malformed patch | 400 |
| Failed `test` | 409 |
| Missing precondition | 428 |
| Stale revision | 412 |

Patch availability and `mutable_config` require configuration writes to be available. Without them, `mutable_config` is empty and PATCH returns `404 capability_not_supported`. The source may hold a listener secret; the [block edit guards](#accepted-configuration-and-reload-operations) apply. PATCH edits parser spans in the declaring source, then performs full offline admission, durable replacement and a 202 reload operation.

It does not edit the group in memory. The accepted group and config revision is checked before writing and again under the reload lock before activation. Source disk hashes and dependency topology are independently fenced.

A provider publication racing after the write can leave `written:true,committed:false`. No rollback is promised. A group ETag is not a source-file SHA-256.

A rename rewrites parsed group declarations and references across accepted sources, including routing, DNS detours and other groups. Sources that hold a listener secret are rewritten too, without touching the secret. A protected detour requiring restart, or a rename that would add a listener-secret value to a referenced source, returns `422 unsupported_value` before any write. Use the new `group_id` from the completed operation.

Writing `/config/member_ids` replaces all previous `filter:` lines, including `subtag` and regular expressions, with explicit filters for the requested members. Before writing, honk checks that the assembled direct membership matches the requested set and that the default is still valid. Edit the source for icons or dynamic filter expressions.

### Native events

When bearer authentication is required, use streaming fetch with Bearer and `Accept: text/event-stream`. Browser EventSource cannot supply an Authorization header. Optional `kinds` and `flow_id` filters bind the resume cursor.

`kinds` is a comma-separated list of the names in capabilities `events.kinds`, without duplicates. When omitted, it selects all of them. `stream.ready` opens every stream whatever the filter. `flow_id` must be 1–256 bytes without control characters. Invalid filters return `400 invalid_request`.

To resume, send the last received event `id` as `Last-Event-ID`:

```http
GET /api/v1/events?kinds=flow.updated,flow.gap&flow_id=flow-id HTTP/1.1
Authorization: Bearer <secret>
Accept: text/event-stream
Last-Event-ID: <previous-opaque-cursor>
```

The store retains 512 events for at most 60 seconds, with 16 clients and 64 queued live events per client. A full client queue disconnects rather than silently skipping. A new stream while all 16 client slots are taken returns `503 temporarily_unavailable` with `Retry-After`.

Heartbeat comments arrive every 15 seconds. Every stream sends ready first. On a valid resume, ready keeps the supplied cursor, retained replay then advances it, and live events follow without an attachment gap.

Expired, unknown, previous-instance or changed-filter cursors return `409 event_cursor_expired` before HTTP 200.

Each event or log record caches at most one complete frame for its first exact filter binding. Other bindings remain independently signed. The 2 MiB retained-ring budget is unchanged. It reserves payload storage, one possible cached frame and its cache cell before publication.

Near-maximum payloads can therefore expire earlier than the count limit. This ring budget is not a process-wide memory ceiling for queued or HTTP-held references.

A fresh stream's ready cursor is an opaque checkpoint, not a retained event record. A newly issued checkpoint remains resumable when older history has already expired. It does not revive an evicted record cursor or survive loss of a newer event.

Age, filter, instance and recording-reset checks still apply. Compare delivery and replay positions, not cursor bytes.

Published events are `stream.ready`, `runtime.updated`, `flow.updated`, `flow.gap`, `generation.changed`, `operation.updated` and `x-honk.socket_error`. Operation events reflect admitted work, not only reloads. Generation events originate at accepted publication, not request receipt.

The `x-honk.socket_error` event reports `instance_id`, `observed_at`, `dialed_ip`, and `os_error` without enabling flow or log recording. Each engine emits at most eight events in any ten seconds, and at most one per distinct IP and error in that period. A normal event subscription is sufficient. Without a subscriber while event recording is off, replay is not guaranteed. Clients classify addresses and decide whether to offer OS permission guidance.

Events contain bounded safe IDs and state, not packet bodies or raw configuration. Flow and event retention is memory-only, not a durable log.

Every event's JSON data contains `instance_id` and UTC `observed_at`:

| Event | Additional data fields |
| --- | --- |
| `runtime.updated` | `href` |
| `flow.updated` | `resource_id`, safe integer `revision`, `href` |
| `flow.gap` | Nullable `resource_id`, `reason` (`buffer_overflow`, `evicted` or `recording_changed`), nullable decimal-string `dropped_records` |
| `operation.updated` | Operation `resource_id`, `status` (`queued`, `running`, `succeeded` or `failed`), `href`; provider refreshes also name the provider in `target_id` |
| `generation.changed` | `previous_generation_id`, `generation_id` |
| `x-honk.socket_error` | `dialed_ip` and `os_error` from the failed physical first hop |

`flow.updated` is an invalidation hint: fetch its `href` for the latest retained revision. Each live client queue keeps only the newest pending hint for a given flow, appended at its new sequence position. Revisions may jump, but delivered cursors remain ordered.

Publication is immediate, including terminal updates, with no batching timer. While event capture is active, the replay ring records every published notification, and replay is not coalesced. Other event kinds and logs are never coalesced.

A distinct-flow event or any other nonreplaceable event still disconnects a full live queue. Flow data, revisions and captured trace steps are unchanged.

Event capture is active while a client is attached or a permitted recorder is explicitly pinned on. An idle hub still admits new streams. Stopping capture invalidates earlier event cursors.

`flow.gap` with `reason=recording_changed` marks lost continuity across manual or automatic recording transitions when events are active. It does not count packet loss or uncaptured flows. A sleeping hub does not replay its shutdown gap.

Reattaching a client starts a fresh boundary.

### Outbound counters and telemetry

`runtime/outbounds` retains `kind` (`builtin`, `node` or `group`) alongside `name`: names can collide across kinds, so do not key rows by name alone. Cumulative connections, bytes and errors are full 64-bit decimal strings. Active connections are safe JSON integers.

`GET /runtime/outbounds` returns `{observed_at,counter_since,outbounds}`. Each row has `name`, `kind`, numeric `active_connections`, and decimal-string `total_connections`, `upload_bytes`, `download_bytes` and `errors`.

`GET /runtime/memory` returns `observed_at`, `process` (`rss_bytes`), `cgroup` and `kernel`. `cgroup` is null or has `scope` (`service`, `shared` or `unknown`), `current_bytes`, `limit_bytes` and `events` (`high`, `oom`, `oom_kill`). `kernel` is null or `{ebpf_bytes, sampled_at}`. All byte and event values are decimal strings or null.

Both history routes return `{observed_at,window_seconds,sampled_every_seconds,samples}`. Traffic samples have `sampled_at`, `upload_bytes_per_second`, `download_bytes_per_second` and nullable numeric `connections`. Memory samples have `sampled_at`, `rss_bytes`, `cgroup_current_bytes` and `kernel_ebpf_bytes`. Other sample values are decimal strings or null.

Traffic history also returns top-level `peak_upload_bytes_per_second` and `peak_download_bytes_per_second`. Each is the highest non-null rate in the full window before thinning, as a UInt64 decimal string, or null if no rate was observed in that direction.

Counters share the engine's existing statistics lifetime and survive a reload. A dashboard or listener request does not reset them.

The one-second sampler skips missed ticks and records even without clients. The traffic ring retains up to 3600 points for 3600 seconds, and the memory ring up to 600 for 600 seconds. Each window defaults to its retention period. `max_points` defaults to 600 for both. Restart clears both rings.

`record_traffic: false` or `record_memory: false` disables the corresponding history capability. The buffer is released on restart, without disabling current observations. History selects actual samples in the requested window. If thinning is needed, it uses the smallest stride that fits `max_points`, anchored at the newest sample, and returns oldest first.

An in-process engine without the native memory sampler reads current memory on demand and does not offer memory history, even with `record_memory: true`.

`sampled_every_seconds` describes that nominal stride, not a promise of evenly spaced timestamps: gaps and nulls remain, with no interpolation or zero filling.

`process.cpu_percent` in `/runtime` is the process CPU-time delta (`CLOCK_PROCESS_CPUTIME_ID`) divided by the actual elapsed sampler interval, as a percentage of one CPU. A value of 100 is one fully busy core. Multi-threaded work can exceed 100. Sampling is nominally every second. It is null until two usable samples exist, or when readings are unavailable, time or counters move backward, or the wall interval is zero.

RSS comes from `/proc/self/status`. Cgroup-v2 membership and mount discovery select the actual `memory.current`, `memory.max` and `memory.events` files. Unreadable or unknown values are null, not zero or substituted RSS.

An unlimited `memory.max` also has a null `limit_bytes`. `scope` is `service` when honk is the only process in a leaf cgroup with no child cgroups, `shared` when another process or child cgroup is present, and `unknown` when membership cannot be read. Process and cgroup usage overlap and must not be added together.

`runtime_memory.metrics` in capabilities lists the metrics read so far: it starts with those readable at startup, and later samples add names without removing any. `kernel` is null when honk has no BPF object with readable fdinfo memlock; once one is readable, `kernel.ebpf_bytes` also appears in `metrics` and sums memlock once per kernel object. It is not process or cgroup memory.

### Accepted configuration and reload operations

The source manager requires a genuine `.dae` startup captured by the file loader. Programmatic configurations and compatibility serde loaders do not provide lossless sources. For those loaders, the configuration, validation and reload capabilities stay unavailable.

`GET /config` describes the accepted snapshot, not a fresh disk scan. It reports opaque source IDs, exact-byte SHA-256 hashes, main and include kinds, write permissions and safe diagnostics. Source `path` and rule `file` keep canonical entry-directory-relative names, such as `config.d/routing.dae`. Source `absolute_path` also exposes the canonical absolute path.

`GET /config` returns `{generation_id,revision,sources,diagnostics,secrets_redacted,x-honk:{store}}`. Each source has `id`, `path`, `kind` (`main` or `include`), `content_sha256`, `content`, `bytes`, `line_count`, `writable` and `loaded_at`. In the list, `parent_source_id` names the direct including source and is null for the main file. A read-only source adds `read_only_reason`. File mode adds `absolute_path`. `GET /config/sources/{source_id}` returns one source object without `parent_source_id`, `writable`, `read_only_reason` and `loaded_at`.

Source hashes, configuration revision and runtime generation are distinct.
Accepting a comments-only change advances the revision without requiring a new
runtime generation. Effective group membership changes the revision, but health
observations do not. A reload refreshes any previously captured dependency
fingerprints; unchanged sources and fingerprints keep their configuration
revision.

Configuration reads return the accepted content. Admitted anonymous loopback requests read the same data as bearer-authenticated requests. Accepted content includes ordinary credentials, share links and paths. Only declared native and Clash listener-secret values are masked, including duplicate and overridden declarations and occurrences elsewhere in the source.

Parser spans identify the secret values and preserve nonsecret text and line structure. A source that declares or contains a listener secret cannot be replaced as a whole, and its hash covers the original bytes. A whole-source write whose content contains a masked value, in raw or JSON-escaped spelling, returns `403 permission_denied`.

Block edits work in such a source, because honk reads the original bytes and rewrites only the parts the edit concerns: creating, editing, renaming or deleting a group, creating or deleting a node, creating, editing or deleting a provider, and replacing one section. A group rename also rewrites the references to the group. Before writing, honk refuses an edit that changes a listener-secret declaration or listener setting, adds an occurrence of a masked value to an edited source, or finds another secret-declaring source changed. The `writable` and `read_only_reason` fields describe whole-source writes only.

`PUT /api/v1/x-honk/config/sources/{source_id}/sections/{section}` replaces only the `routing` or `dns` section. Any other section name returns 404. The body is `{"content":"routing { ... }"}` and holds that one complete section. Only whitespace may surround it, otherwise the request returns `422 unsupported_value`. honk appends the section when the source has none, and returns `409 state_conflict` when the source declares it more than once. If the stored section contains a masked value, the request returns 403 with reason `listener_secret_in_content`. `If-Match`, `Idempotency-Key`, size limits and the operation response follow the source PUT. `resources.config.x-honk.section_edit` lists the editable sections and is present only when the configuration is editable.

A value shorter than eight bytes is neither masked nor refused. It can be written into an ordinary source and is read back unmasked. The required `secrets_redacted` boolean reports whether honk withheld listener-secret values. Masked content is never an editable round-trip payload.

Native settings and listener credentials cannot be changed or moved through this API. Edit them locally and restart. To replace a main file as a whole through the API, first move the listener credentials to a dedicated include locally. Block edits do not need this.

With `config_write: true` and either a nonempty secret or `password_auth`, the accepted main source and all accepted includes are writable as a whole unless they declare or contain a listener secret. Only accepted source IDs authorize replacement, and creation accepts only a new `.dae` path that an include pattern loads. Caller-supplied paths do not authorize arbitrary file writes.

Subscription and generated sources are not writable. Ordinary include glob ordering, entry-root confinement, duplicate or cycle rejection and no-match semantics remain unchanged. Saving does not flatten or reformat other files.

A refused configuration write names its cause in `details.reason`, merged with any other details such as `stage`. Non-object details are preserved under `value`. The `code`, `message` and HTTP status do not change.

Full admission also checks the selected datapath configuration before durable file or database mutation. A backend change requires restart. On XDP, changes to `lan`, `wan` or `host` interfaces, effective `xsk` mode, effective `workers` count or effective `dns_projection` require restart; omitted and explicit `zerocopy` are equivalent. `poll_mode` and `busy_poll` remain reloadable. Any TUN setup change requires restart. This validates configuration policy, not physical device capabilities.

Each response names the first failed check:

| Reason | First failed check |
| --- | --- |
| `writes_disabled` | `config_write` is off, or neither a secret nor `password_auth` is configured |
| `configuration_unavailable` | the configuration coordinator is not running |
| `listener_secret_source` | the source declares a native or Clash listener secret, the write would make it declare one, or a block edit would change its declarations |
| `listener_secret_in_content` | the source or the written content contains a listener secret value, a block edit submits, moves, copies, tests or adds an occurrence of one, or in db mode a source path contains one |
| `listener_settings_changed` | the candidate changes `experimental.native_api` other than the geodata download URLs and route, `clash_api.secret` or, in db mode, `global.data_dir` from the running configuration |
| `credential_sources_changed` | the write, or an edit on disk since the last reload, changes the sources that declare a listener secret; reload honk and retry |
| `import_entry_changed` | the `-c` entry is not the entry of the db's active revision |
| `unsafe_path` | the store refused the target path |

Write-refusal reasons appear on these responses:

| Request or condition | Response |
| --- | --- |
| Source PUT or creation, import or revision activation | `403 permission_denied` |
| Group PATCH, group delete, or node or provider write/delete when writes are disabled or unavailable | `404 capability_not_supported` (`POST /groups` returns `403 permission_denied` for `writes_disabled`) |
| Unsafe target path during a managed entry write or delete | `503 temporarily_unavailable`, reason `unsafe_path` |
| Block edit refused by a guard | `403 permission_denied` |
| Group rename touching a protected reference or adding a secret occurrence in another source | `422 unsupported_value`, reason `listener_settings_changed` or `listener_secret_in_content` |
| Store refuses a created source | `400 invalid_request` |
| Database import leaves a secret outside its field after stripping | `422 unsupported_value`, reason `listener_secret_in_content` |

Source and management admission check `writes_disabled` before `configuration_unavailable`.

Candidate guards check secret declarations, secret content, credential-source changes, then listener-setting changes. Other refusals carry no `reason`. When a refusal carries a reason, its request log line is written at INFO with `reason` and never with the path or content.

Native `/logs` shows that line with `reason` and `status`, while other request lines stay withheld.

A source listed by `GET /config` with `writable: false` names its first failed check in `read_only_reason`. Writable sources omit the field. Both fields describe whole-source writes. The reason describes the accepted snapshot:

| Reason | Meaning |
| --- | --- |
| `writes_disabled` | Configuration writes are disabled, as above. |
| `store_blocked` | In database mode, a failed record blocks writes until the head revision is activated again. |
| `listener_secret_source` | The source declares a listener secret. |
| `listener_secret_in_content` | The source contains a listener-secret value. |

A source that contains a listener-secret value stays read-only for whole-source writes, and honk keeps running. At startup and each accepted reload, including no-op reloads, honk logs one WARN per such source. This includes secret-declaring sources and applies even when configuration writes are disabled.

The warning includes the source ID and the path masked as in the listing. A secret that no source contains makes the source writable again.

Validation takes JSON `{"mode":"syntax","sources":[{"id":"candidate","content":"..."}]}`. Each source may also carry `path`. Syntax mode parses only submitted documents: IDs and paths are diagnostic labels, not filesystem authority.

For a semantic comparison, send `"mode":"full","include_diff":true` when `resources.config_validate.x-honk.diff` is true. Without the option the response omits `diff`; syntax mode with the option returns `422 unsupported_value`. A completed invalid candidate or Recovery without a live generation returns `diff:null`.

`diff.base_generation_id` and `base_revision` identify the comparison baseline (revision is null without accepted sources). `changed` covers the listed sections, not the entire configuration. Nodes exclude fetched provider nodes; groups compare configured settings (including `tcp_udp_affinity`) and static membership. Providers and effective named DNS upstreams expose only masked names. Traffic, DNS request and DNS response rules compare ordered occurrences and fallback separately; items use zero-based positions, never expressions. Global, datapath, assets, `dns` (bind, hosts, client subnet, flat routing, strategy, cache, fixed domain TTL, resolver, node host) and `experimental` report only a change flag. Each section reports exact counts where applicable and at most 64 items; `truncated` marks omitted items. Names are limited to 128 UTF-8 bytes; unsafe names are withheld. The comparison does not apply the candidate.

`GET /api/v1/config` and successful `full` validation return `x-honk.compatibility` for the accepted or candidate source tree. It reports only registered settings and known cases for the daemon or embedded bare TUN, not arbitrary keys. A winning explicit declaration can be `skipped` or `partially_applied`; omitted defaults and unreferenced files are not findings. Each item identifies its source and UTF-8 byte span, without the value, path or credentials. Totals and `by_source` include all matches; `items` shows the first 128 in source order. `requires_restart_to_change` describes an effective change under reload policy; `null` means it depends on which value changes. Syntax-only and invalid requests omit the report. Recovery has no live generation or diff. Both resources advertise `x-honk.compatibility` and `max_compatibility_items` in capabilities.

For a Selector group, `group.check_url` is skipped only for automatic probe registration; an explicit native HTTP group probe still uses it. `tcp+udp://` selects UDP alone in `dns.upstream`, not in `dns.bind`, where it enables both transports.

An omitted `sources[].id` defaults to `source-1`, `source-2` and so on. IDs are 1–128 bytes of ASCII letters, digits, `-`, `_` or `.`, and unique within the request; they label diagnostics and compatibility items. Supplied paths must be nonempty and unique. Invalid IDs or paths, or an empty `sources` array, return 400. More than 32 sources return 413, and an unknown `mode` returns 422.

A diagnostic is `{level,source_id,line,column,span,code,message}` plus an optional static schema `field` path (omitted for whole-file errors or indexed paths). `level` is `error`, `warning` or `info`. When the parser can locate a source range, `span` is `{start_line,start_column,end_line,end_column}` with one-based lines and UTF-8 byte columns and an exclusive end. Unavailable positions are null.

Full validation uses the accepted ID for an unsubmitted include when that ID is free. Otherwise it uses `included-N`. A compatibility report, when present, uses the same IDs.

Full mode overlays the first document on the configured entry file, resolves additional `.dae` paths within its authorized entry root, and checks real local dependencies. They are cached subscriptions, geodata, hosts and ECH material. A never-fetched subscription is admitted with a warning and no cached nodes. If the same fetch already has active nodes, they can still be rebased.

Other missing or invalid dependencies are errors. A full-mode first `path` other than the entry file, a non-`.dae` path, or a path outside the entry root returns `400 invalid_request`. Validation never fetches dependencies, creates or changes permissions on cache directories, starts workers or publishes a generation.

A completed invalid candidate returns HTTP 200 with `valid:false` and safe diagnostics. This offline admission is not a promise that later runtime activation will succeed.

Source and dependency admission allows at most 32 sources and 8 MiB in total. Each dependency materialization counts, including repeated references. Geodata files are runtime assets that the engine loads whole; honk hashes them for conflict detection, but they never count toward this budget. The HTTP JSON body limit is independent: 1 MiB for `POST /config/validate` (`config_validate.x-honk.max_body_bytes`) and 64 KiB elsewhere.

| Capability | Limit | Basis |
| --- | --- | --- |
| `config.max_bytes` | 61440 bytes | The 65536-byte request body reserves 4096 bytes for the creation envelope. This is the maximum replacement or created content per request. |
| `config_validate.max_bytes` | 8 MiB | Full validation also counts dependencies read from disk. |

`resources.config` has no `content` member. Replacement or created content exceeding `config.max_bytes` returns `413 request_too_large`. Full validation and PUT use these bounds.

Limits are errors, not silent truncation.

Full validation applies include ordering before semantic admission. Submitted documents outside the effective include tree are checked only for structure, including recovered lexer errors. Their settings and warnings do not change the effective candidate.

Their bytes and source count still share the same budget as every materialized dependency reference.

Unknown fields in PUT and validation bodies, `secrets_redacted` included, return `400 invalid_request`. PUT takes JSON `{"content":"..."}` and RFC 9110 `If-Match` over the current disk bytes, not the config revision or runtime generation. The resource's strong ETag is its lowercase SHA-256 hash, quoted: `If-Match: "<64 lowercase hex digits>"`.

Lists and multiple header field lines are combined. Any matching strong tag satisfies the condition, weak tags are valid syntax but never match, and `*` matches an existing resource. A well-formed nonmatching opaque tag, including a hash in a different case, yields `412 stale_revision`, not a schema error.

Missing `If-Match` is 428, checked before `Content-Type` and the body. Malformed syntax or non-text values are 400. The condition is reevaluated on detected target or dependency changes. Failure returns 412. A change while the condition still holds, including `*` or a matching list, returns `409 state_conflict`.

Invalid candidates return 422 without a write or reload. Denied writes return 403.

A candidate changing a restart-required setting also returns 422 without a write or reload. Otherwise, reload would reject the change and leave the disk file ahead of the accepted hash. Each setting receives an `error` diagnostic with code `restart-required` and a message naming the setting.

This applies to source PUT, Group PATCH, node or provider edits, database import and revision activation.

`full` validation reports these rows as warnings. Change such settings in the file and restart honk. JSON-bearing requests require `Content-Type: application/json`.

The whole candidate is validated before a mode-preserving, exclusive temporary write, file sync, atomic rename and parent-directory sync. Target identity and hash, and the complete dependency set, are rechecked before rename.

These checks do not lock out arbitrary external editors: an uncoordinated change can still race between the final check and rename. Do not manually edit the same configuration while an API save is in progress. Detected conflicts are rejected, not overwritten.

If rename succeeds but directory sync fails, the 503 reports `written:true,durability_confirmed:false` without `Retry-After`. The bytes have changed. Durability is unconfirmed, and the write is not rolled back. A later reload-queue failure can likewise report `written:true`, also without `Retry-After`. An HTTP error alone does not imply that nothing was written.

`POST /api/v1/config/sources` creates one new source file. Capabilities advertise `config.create` only when `config.writable` is true. An unavailable or read-only configuration answers as for PUT, and a writable configuration whose `config.create` is false returns `404 capability_not_supported`.

The body is `{"path":"config.d/proxies.dae","content":"..."}`. `path` must meet these requirements:

- Relative to the entry directory, using only normal segments.
- Ends in `.dae`.
- At most 1024 bytes, with no control characters.
- Its parent stays inside the entry root, including through symlinks.

Otherwise the request returns `400 invalid_request`.

A path that exists on disk or names an accepted source returns `409 state_conflict` and is never overwritten. The candidate gets the same full validation, credential checks and restart-required checks as PUT, and an include pattern must load the new file. Otherwise the 422 carries a `source-not-included` error diagnostic on the main source with a null location.

For creation, `error.details.reason` is `already_exists` if the child path is occupied, or `concurrent_change` if the candidate changed while the entry precondition still held. A failed `If-Match` remains `412 stale_revision`.

The file is written through a temporary file and a no-replace rename with the entry file's mode. In database mode the new source is recorded in a new revision instead. A failed reload leaves the created file in place, because honk cannot remove it without racing other editors of that path.

To have the entry include the child, add `"include_in":{"source_id":"<entry-id>"}` and send one `If-Match` header with the entry's quoted `content_sha256`, not the configuration revision. `resources.config.x-honk.create_include_in` is true only when the entry is writable and the store can accept writes. An unknown ID returns 404, a non-entry ID returns 422, and a read-only entry returns 403 with its reason. A missing header returns 428, a malformed or repeated header returns 400, and a weak-only or nonmatching tag returns 412. Without `include_in`, sending `If-Match` returns 400.

Use a literal relative `.dae` path: no whitespace, glob metacharacters (`*?[]`), quotes, `#`, braces or backslash. File mode refuses symlinked directories for this operation. If an existing glob in the entry loads the child, the entry stays unchanged; otherwise honk adds one quoted include. DB mode publishes both sources in one revision. File mode syncs both temporary files, installs the child without overwriting, syncs its directory, then replaces the entry and syncs its directory. This is not atomic across two files. If the two-file write fails after the child becomes visible, the response is `503 temporarily_unavailable`, with `stage:"partial_replace", written:true, committed:false` and no `Retry-After`. The child stays on disk; inspect both files before retrying.

Precondition and validation refusals before a write do not carry `written` or `committed`. If creation was accepted but activation later fails, read the operation's error details: `written` reports storage and `committed` reports activation (`true`, `false` or `null` if unconfirmed). Size limits, `Idempotency-Key`, and the 413, 415, 429 and 503 responses follow PUT.

For PUT, HTTP 202 is sent only after durable replacement and real reload queue admission. `Location` matches the returned operation `href`, with `Retry-After: 1`. A 202 is not activation success. The daemon owns the admitted work across HTTP disconnects.

Admission returns `{operation_id,kind,status,href}`. Polling `href` returns:

```json
{"operation_id":"operation-id","kind":"reload","status":"queued","created_at":"2026-11-13T00:00:00Z","started_at":null,"finished_at":null,"result":null,"error":null}
```

`status` is `queued`, `running`, `succeeded` or `failed`; while it is not terminal, the response carries `Retry-After: 1`. `result` and `error` stay null until the operation finishes.

| `kind` | Successful `result` |
| --- | --- |
| `reload` | `{active_generation_id,datapath_generation_id}`; each ID can be null |
| `probe` | Probe result described under bounded probes |
| `provider_refresh` | Provider representation described below |
| `group_update` | `{group_id,config_revision}` |
| `geodata_update` | GeoData representation described below |

An optional `Idempotency-Key` binds principal, method, path and daemon instance plus the exact body bytes. Concurrent or later requests that repeat the same key and body share the original admission and operation. They perform no further write, hash check or reload, even when retrying with the old hash after losing the first 202. A different body under that key is 409.

A repeated, empty or non-text `Idempotency-Key` returns `400 invalid_request`.

At most 32 reservations and operations are retained. Terminal operations remain for up to 300 seconds. When the store is full, a new admission evicts the oldest terminal operation, whose ID then returns 404.

Its `Idempotency-Key` still replays the original 202, or returns 409 for a different body, until 300 seconds after the operation finished. At most 1024 evicted keys are kept (`resources.operations.max_replay_keys`), and past that the oldest is forgotten. Only when every slot holds a preparing or running operation does admission return `503 temporarily_unavailable` with `Retry-After: 1`.

Restart clears this process-local replay state.

The same coordinator serializes API writes, reloads and SIGHUP before reading or parsing files, then uses the real runtime reload and subscription reconciliation. Rejected activation retains the previous accepted snapshot and generation, but already-written bytes remain on disk. A committed-but-degraded result retains the new snapshot and generation and reports the operation as failed, with commit information.

There is no automatic file rollback. Repair the disk configuration and explicitly reload when needed. When files on disk fail to load, the failed operation and `last_reload` carry the same details:

- An `unsupported_value` error.
- The `details.diagnostics` that a write of that content returns, naming accepted source IDs and lines.
- `committed:false`.

When keeping every row would exceed the 4 KiB operation error details, honk keeps only the error rows. Every failed reload, source write and node or provider write reports `error.details.committed`, which is `false`, `true` or `null`. A plain reload's details omit `written`, which writes carry instead.

GET operation, `runtime.last_reload` and `operation.updated` expose actual API reload outcomes. SIGHUP itself does not create a synthetic operation or populate `last_reload`. A no-op may accept changed source text without a new runtime generation.

Operations also serve probes, provider refresh and group updates. Probes and provider refresh do not require source-management capability. Native suspend and resume remain unavailable with `404 capability_not_supported`.

When a configured secret or password login protects the listener, all sessions use the same administrator operation principal and logout does not remove retained operations.

### Configuration db (`--store db`)

`honk-core --store db` keeps the administered `.dae` sources as revisions in the state db, `<data_dir>/state/honk.db`. `data_dir` is `--data-dir` (default `/var/lib/honk`) and must equal `global.data_dir`. There is no working-directory fallback.

The `state` directory is 0700 and the file 0600, both owned by the daemon user and neither a symlink. At startup or `honk-core admin reset`, honk checks the mode. If the daemon user owns the path and it has only extra group or other read or execute bits, honk removes those bits and logs a warning. Any other mode, including group-writable or other-writable, is refused.

`config export` and other offline reads refuse any mode other than 0700 and 0600 and never change permissions. The db uses WAL, so `honk.db-wal` and `honk.db-shm` sit beside it with the same mode. On a filesystem that cannot hold WAL, for example one without shared memory, honk falls back to a rollback journal (`honk.db-journal`) with a warning.

Only the `.dae` sources move into the db. Subscription bodies are there in both modes. Hosts, ECH and geodata stay on disk and resolve against `data_dir`.

The directory of the imported tree grants no authority.

With an empty db, startup imports `-c`. It needs `native_api.enabled`, `config_write` and a credential. It strips every `native_api` and `clash_api` `secret:`, checks that the stripped tree with the secrets re-applied parses to the same configuration, and records revision 1 with principal `startup`.

The import is refused if a secret value survives stripping, for example in a comment or a file name. With a revision present, startup runs the active revision and does not read `-c`. Startup also refuses to continue if another instance moved `head` during startup. Only a mock-mode instance can do that, because it holds no instance lock.

Db mode runs without the Clash API: a non-empty `experimental.clash_api.external_controller` refuses startup, both in an imported tree and in the active revision. A corrupt db, a foreign `application_id` or a newer schema refuses startup. The db is never renamed or recreated.

Startup and API re-import compare configured values after restoring stripped credentials and reconciling parser-generated group and provider IDs and parse timestamps. Derived node identities, endpoints, group definitions and subscription fetch settings still participate in the strict comparison.

Listener secrets are stored separately from revisions. An authenticated HTTP archive export can restore them. Writes cannot change them, `native_api` settings other than the geodata download URLs and route, or `global.data_dir`; such a write returns 403. A write that would leave a stored secret value in a source is refused. Ordinary source reads and the `--without-secrets` CLI export mask stored values.

In db mode source `absolute_path` is omitted, source paths are labels rather than files, and `If-Match` covers the stored source bytes.

A write is activated first and recorded after. The revision row and `head` move only once activation commits, including degraded and reconciliation-failed commits. A rejected activation adds no row and reports `written:false`.

If recording fails, the operation fails with code `store_unavailable` and `details {committed:true,written:false,active_generation_id}`. If the engine stops before confirming activation, the operation code is `activation_unconfirmed` with `details {committed:null}`. After either, `store.recorded` is false, capabilities report the config as not writable, the export filename carries no revision, and writes return `503 temporarily_unavailable` with `details.stage:"store"`.

Activating the `head` revision re-activates it without a new row and clears the state. So does a restart, which runs `head`. Retention keeps at most 50 revisions and 16 MiB of stored JSON, pruning the oldest first and never the active one.

JSON escaping can make a revision larger than its sources, and a revision whose JSON alone exceeds 16 MiB is refused.

Between publishing new accepted sources and completing their durable record, `store.recorded` is false and export uses `honk.dae`. `revision` and `parent` still describe the durable head. Reads of unchanged old accepted sources can remain recorded.

The coordinator awaits blocking SQLite promotion before finishing the operation, processing its next mutation or acknowledging shutdown.

`GET /config` reports `x-honk.store {kind,revision,parent,recorded}`, where `kind` is `file` or `db`. Capabilities report `config.x-honk.store` and the following fields under `resources.x-honk`.

| Resource | Fields |
| --- | --- |
| `config_export` | `available` |
| `config_import` | `available, replace_required` |
| `config_revisions` | `available, can_activate, max_revisions` |
| `config_revision` | `available, can_rename` |
| `config_section_edit` | `available` |
| `node_share_link` | `available` |
| `node_link_preview` | `available`, `max_bytes`, `max_lines` |
| `dns_upstreams` | `available` |
| `provider_edit` | `available` |
| `runtime_usage` | `available, retention_days` |
| `runtime_mode` | `available, writable` |
| `dns_stats` | `available` |

Admitted discovery lists these links under `links.x-honk`. All paths here are relative to `/api/v1/x-honk`.

- `GET /config/export?kind=portable` (the default) inlines accepted sources, strips listener-secret declarations and masks protected copies. If declarations were omitted, the file starts with `# listener secrets omitted`. `kind=archive` preserves declarations in file mode and restores effective stored listener secrets in db mode. An archive containing any effective or superseded listener secret requires a bearer credential or password session (`403 permission_denied` for anonymous loopback). Both formats return `text/plain; charset=utf-8`, a strong ETag over the actual response bytes, `Cache-Control: no-store` and a `Content-Disposition` attachment named `honk-r<n>.dae` for a recorded db revision or `honk.dae` otherwise.
- `POST /config/import` (db mode, writable) takes strict JSON `{"replace":bool}` and a required `Idempotency-Key`. It re-reads the `-c` tree and records it through a reload operation as a new revision with origin `import`. Startup always records revision 1, so `replace:true` is required and anything else returns `409 state_conflict`. A secret copy that survives stripping returns `422 unsupported_value`. The tree must keep the entry path, listener secrets, `native_api` settings other than the geodata download URLs and route, and `data_dir`. Otherwise the request returns 403.
- `GET /config/revisions` (db mode) returns `{active, max_revisions, revisions:[{revision, parent, restored_from, name, created_at, principal, origin, content_sha256, bytes, sources:[{path, sha256}]}]}`, newest first and without content. `active` and rows share one database snapshot. `parent` is the previous head; `restored_from` is the historical revision selected for an activation. Pruning pre-accounts `active` first, then preserves named revisions ahead of unnamed ones within `max_revisions` per tier and the 16 MiB stored JSON budget. Each link becomes null if its target is pruned. Older revisions and ordinary writes have no recorded restoration source.
- `GET /config/revisions/{number}` adds `files:[{path,parent,sha256,content}]` to that revision's metadata. `parent` in a file is the zero-based index of its parent file, or null for the main file. Listener secrets are masked in the response. `PATCH` accepts `{"name":"backup"}` or `{"name":null}`. A name is 1–128 characters without control characters. Success returns the updated metadata and keeps the same revision and head.
- `POST /config/revisions/{n}/activate` (db mode, writable) takes an empty body or `{}` and an optional `Idempotency-Key`. It validates revision `n`, activates it and records it as a new revision with origin `activate`. In the embedded recovery router, activation instead moves `head` to revision `n` without recording a new revision. Activating the active revision is a no-op unless `store.recorded` is false. An unknown `n` returns `404 resource_not_found`.
  Embedded Recovery rejects an empty, repeated or non-text `Idempotency-Key` with 400. Rejected configurations return `422 unsupported_value`; `error.details.diagnostics[].code` can be `unsupported-embedded-tun-setting`, also on source writes. A storage or runtime failure returns 503 and leaves Recovery and the active revision unchanged.
  An optional `If-Match` uses the quoted decimal active database revision, e.g. `"12"`, not the configuration UUID or a source hash. Lists and repeated fields are combined; weak tags never match, and `*` matches only an existing head. Malformed tags return 400, an unmet condition returns `412 stale_revision`. Retrying an admitted request with the same key and body returns the original 202 even if the head moved.
- `PATCH /providers/{provider_id}` edits a main-source HTTP(S) subscription. Send at least one of `name`, `user_agent`, `route`, `update_interval` (seconds) or `cache`. `user_agent:null` restores the configured default; `route:null` removes the download override and inherits `assets.route`. A change in fetch identity can change the provider ID and clear or restore cached nodes. Use `provider.id` and `nodes_cleared` from the `200 {provider,nodes_cleared}` response. Renaming leaves `subtag(...)` references as written.
- `GET /dns/stats` returns `{counter_since,observed_at,counters}`. The 27 decimal-string counters measure process-wide DNS events since this native API instance was created, independently of DNS log recording. A configuration reload does not reset them.
- `GET /runtime/usage` reads the state db's 90-day hourly UTC byte totals. `granularity` is `hour` or `day` (default). Optional `days` (`1`–`90`, strict ASCII digits; invalid or out-of-range values return `400 invalid_request`) restricts the query window while `retention_days` remains `90`. Daily totals group whole UTC hours by their start in `tz_offset_minutes` (−840 to 840, default 0). Each bucket has `bucket_start`, `date` (null for hours), and decimal-string `upload_bytes` and `download_bytes`. The response has `observed_at`, `granularity`, `tz_offset_minutes`, `retention_days` and `buckets`. Buckets are ascending and include pending samples; the array is empty when no stored or pending usage exists. Without usage storage the route returns `404 capability_not_supported`. Embedders without `NativeServer` drive `sample_usage_now()` on their timer and await `flush_usage()` at shutdown.
  `connections` is a decimal-string count of userspace outbound guards opened, including zero-byte connections. Counts are assigned to the UTC hour of the sample, not the exact connection start. Pre-v5 buckets start at zero because no count was collected.
- `GET /nodes/{node_id}/share-link` returns `{link}` for a single-hop proxy node whose settings the link can reproduce. Builtins, chains and lossy encodings such as plaintext Trojan return `422 unsupported_value`. Display names mask listener secrets. A link that still contains a protected listener secret returns `403 permission_denied`.
- `POST /api/v1/x-honk/nodes/preview` accepts `{text}` (64 KiB of JSON, at most 1,024 physical lines). Blank lines are ignored. `importable` rows contain the original line number, safe name, protocol and warning codes; `skipped` rows contain the line number, error code and, when known, `field`. Counts include all nonblank lines; a legacy warning is not a rejection. At most 8 warnings per line and 128 per response are retained; `warnings_truncated` reports omissions. Unsafe names become `protocol-line`. Preview does no network or configuration writes and works in read-only, Standby and Recovery modes.
  The terminal `skipped[].code` values are `config-parse`, `unknown-protocol`, `invalid-config-value`, `removed-vless-mode`, `unsupported-vless-parameter`, `duplicate-vless-parameter` and `unsupported-wireguard-peers`. `legacy-*` warnings belong to importable rows.
  `skipped[].field` names a static schema path such as `nodes.tls`, `nodes.multiplex.padding` or `config.protocol`, never a submitted key or value. An explicit port `0` names `nodes.port`. The field is omitted for whole-link errors and paths containing indices.
- `GET` and `PUT /runtime/mode` read and publish the active mode and target. [Mode and datapath lifecycle](#connection-closing-mode-and-datapath-lifecycle)

In file mode, import and the revision routes return `404 capability_not_supported`.

To return to file mode:

1. Run `honk-core config export --out /etc/honk/config.dae`.
2. Restart without `--store db`.

A later database-mode start resumes from `head`. File edits reach the database only through import with `replace:true`.

To recover from a damaged database:

1. Run `honk-core config export --out exported.dae`. Export checks only the application ID and schema version, so it may still read a damaged file.
2. Stop honk.
3. Move the whole directory aside with `mv <data_dir>/state <data_dir>/state.bad`, keeping `honk.db-wal` with the main file.
4. Start with `--store db -c exported.dae`.

### Exit IP

`POST /api/v1/x-honk/exit-ip` accepts JSON, no query parameters: `{"target":{"type":"node","node_id":"…"},"ip_version":"auto"}`. For a group, use `{"type":"group","group_id":"…"}`. No other fields are accepted. The admitted Live discovery link and `capabilities.resources["x-honk"].exit_ip` describe this operation; Recovery does not offer it.

`ipv4` and `ipv6` query only that family. `auto` (default) tries IPv4 first. It tries IPv6 only if IPv4 fails for a reason other than `timeout` or `cancelled` and time remains on the shared 8-second deadline. `both` queries both families under that same deadline. HTTP 200 returns `observed_at`, `target`, `ip_version`, `ipv4`, and `ipv6`. An unqueried family is null. Each queried row has `ip`, `resolved_node_id` (the terminal hop for that family), the fixed `target` URL, a nullable static `error`, and a nullable first-hop `socket_error`. Partial success is reported; cold ambiguous choices and unpinned load balancing do not fall back. The response never contains the peer's body or raw errors.

This explicit query reveals the egress IP to Cloudflare at `https://1.1.1.1/cdn-cgi/trace` or `https://[2606:4700:4700::1111]/cdn-cgi/trace`. The client verifies the IP SAN, refuses redirects and accepts at most 4096 response bytes. It neither advances group selection nor writes probe health. Hop sessions are private; WireGuard uses the plane's shared tunnel registry and a query never shuts down a production tunnel. No background query runs in Standby. Unknown IDs return 404; four active queries, a draining epoch or an unavailable engine return 503. The rate limit is 30 requests per minute (429 with `Retry-After`).

### Bounded probes

`POST /probes` requires JSON, for example `{"target":{"type":"node","node_id":"<id>"},"kind":"http","transport":["tcp"],"ip_version":"ipv4","warmth":"cold"}`.

`target`, `kind`, `transport`, `ip_version` and `warmth` are required. `members` is optional but cannot be null. A member-ID list with empty or duplicate IDs is rejected, and a node target rejects `members`. A DNS probe over both transports looks like this:

```json
{"target":{"type":"group","group_id":"<id>"},"kind":"dns","transport":["tcp","udp"],"ip_version":"ipv4","warmth":"cold","members":"direct"}
```

| Field | Values |
| --- | --- |
| Node target | `{"type":"node","node_id":"<id>"}`; rejects `members` |
| Node batch | `{"type":"nodes","node_ids":["<uuid>","<uuid>"]}`; one or more distinct configured node IDs, no `members` |
| `attempt_timeout_ms` | Optional integer, 500–15000; default 5000. Out-of-range values return `422 unsupported_value`. |
| Group target | `{"type":"group","group_id":"<id>"}` |
| Group `members` | `"direct"` (default), `"leaves"`, or a nonempty list of direct-member IDs |
| `kind` | `tcp_connect` and `http`: data probes over TCP only. `dns`: DNS probes over TCP, UDP or both. |
| `transport` | `["tcp"]`, `["udp"]` or `["tcp","udp"]`; only `dns` accepts UDP |
| `ip_version` | `ipv4`, `ipv6`, `any` |
| `warmth` | `cold`, `warm` |

The purpose follows from `kind`; it is not sent in the request.

Targets come only from accepted configuration:

| Probe | Target |
| --- | --- |
| Raw TCP | Node's configured server endpoint |
| HTTP | Configured check URL |
| DNS | Configured check target, with real UDP or framed TCP exchanges |

Requests accept no caller URL, and a probe never follows redirects. Probes apply no address or port policy checks to configured targets or node servers.

Probe targets and node server names resolve with the DNS configuration captured at admission. If it cannot answer, for example under `asis` routing, the probe uses that configuration's bootstrap resolver, not one published by a later reload. IPv4-mapped IPv6 is normalized, and the selected IP is pinned while HTTP Host and TLS SNI keep the configured name. Probes, geodata and shared downloads use configured targets without an address or port allowlist, including private or loopback addresses and nondefault ports.

If a proxy entry needs an explicit ECH query name but the captured DNS configuration has no `ech_upstream`, HTTP and DNS probes and exit-IP checks report `local_refusal` without resolving the physical entry or its split download peer. No health sample is published. Other batch members and raw `tcp_connect` probes are unaffected.

Whoever can write the configuration or control subscription content decides those targets. Provider content is trusted configuration. Raw TCP permits only the actual configured node port, not an arbitrary caller port.

A node-targeted `tcp_connect` probe of `direct`, `block`, or a [proxy chain](./nodes.md#proxy-chains) returns `422 unsupported_value` before measuring. A UDP probe of a node without UDP returns the same error. A group's `tcp_connect` probe still measures its other members. A chain member has `state` `unavailable` and `error` `no_node_address` because the chain has no server endpoint of its own.

Probe rows include `socket_error`, normally `null`. On `probe_failed`, `timeout` or `connection_refused` it may contain `dialed_ip` (the canonical first-hop IP) and `os_error` (`permission_denied`, `network_unreachable`, or `host_unreachable`). Provider and geodata download failures include the same object in error details when known. An environment proxy is the physical peer when used; the URL host, port and raw OS message are not part of this diagnostic.

Native HTTP and framed TCP DNS probes of a chain use private runtimes for both the chain and its physical hops. They share the generation and process dial limits and applicable VLESS carrier budget, without borrowing or populating live sessions. The captured DNS configuration pins the entry server address separately from the configured probe destination. Later hop hostnames are passed to the preceding proxy. The operation joins private runtime cleanup, including after cancellation or expiry.

A hosts alias for an upload or split-download peer follows [the alias target's node-host policy](./dns.md#node-server-hosts). A check URL with the same hostname still uses the probe destination's DNS policy; the two lookups do not share an alias result. If the destination has no address in the requested IP family, the probe does not look up either physical peer.

For native HTTP, `cold` times the dial, target TLS when used, and one validated request. `warm` times the configured request after a validated HEAD on the privately opened connection and can return that first sample on an eligible transport failure. The chain uses private hop runtimes in either mode.

| Probe budget | Limit |
| --- | --- |
| Group member associations per job | 64 |
| Projected rows per job | 256 |
| Concurrent measurements per job | Up to 32, capped by the generation’s FD-backed dial limit |
| Active jobs | 4 |
| Queued jobs | 16 |
| Jobs per target | 1 |
| Preparation, queueing and measurement | Wave-scaled 30–90 second job deadline (`clamp(ceil(attempts / 32) × attempt_timeout_ms, 30s, 90s)`; `job_timeout_ms: 90000` ceiling) |
| Probe requests per minute, per principal and globally | 30 for the daemon, 180 for the in-process host |

A batch keeps request order and claims each node until completion. Another batch or single-node job for any claimed node gets 429. The 256-row limit counts nodes × transports × address families (`any` counts twice). For example, DNS over both transports and both families admits 64 nodes. Empty, repeated or malformed IDs return 400; unknown IDs return 404. Excess direct fan-out returns 413 with `error.details: {"max_members": 64, "max_results": 256}`. For oversized subgroup expansion, `error.details` identifies the group by `group_id`, masked `group_name` and `max_results` (256).

Each leaf, transport and family gets its own `attempt_timeout_ms` when its turn starts, including dial admission and the HTTP or DNS exchange. All attempts share the job's wave-scaled deadline (`30–90` seconds, scaling from `ceil(attempts / 32) × attempt_timeout_ms` up to the 90-second `job_timeout_ms` ceiling). An attempt cut off by `attempt_timeout_ms` or the job deadline leaves `state: "unknown"` and `error: "deadline"`; it does not lower node health. A large batch can reach the job deadline before every row starts; those rows keep `error: "not_started"`. A timeout reported before the attempt deadline returns `timeout`. A refused socket connection reports `connection_refused`. Like `probe_failed`, both are completed failures. A refusal reported by a proxy stays `probe_failed`.

Completed measurements update each node's health and stability. Group probes retain each group association and also record the measured leaf once when using the global target. An explicit group `check_url` keeps HTTP samples separate even when it matches the global URL. Obsolete tickets cannot publish samples.

Final transport-owner cleanup remains joined after the deadline, so total operation time can exceed the job deadline (up to 90 seconds). Rate rejection returns `429 rate_limited`, and capacity rejection returns 503. Both include `Retry-After`.

Admission returns 202 with a `queued` operation at once, even while four jobs are active. A job that ends before measurement fails with `probe_cancelled`, `probe_deadline`, `unsupported_value` or `engine_unavailable`. `unsupported_value` means local resolution is refused, or the node cannot carry UDP to the probe port. Repeating an optional `Idempotency-Key` replays the retained probe admission.

Results keep the member-to-leaf associations even when execution is deduplicated. They also report the actual measurement, family and warmth, and whether current-generation health accepted the result. Raw TCP latency is not HTTP ranking evidence. Cancelled, unavailable and obsolete work does not become a fake unhealthy sample.

A successful probe operation's `result` has this shape:

```json
{"target":{"type":"group","group_id":"group-id"},"selection_changed":{"tcp":false,"udp":false},"selection_before":{"tcp":"member-id","udp":null},"selection_after":{"tcp":"member-id","udp":null},"results":[{"member_id":"member-id","resolved_leaf_node_id":"node-id","kind":"dns","purpose":"dns","transport":"udp","ip_version":"ipv4","warmth":"cold","state":"healthy","latency_ms":12.5,"health_updated":true,"error":null,"observed_at":"2026-11-13T00:00:00Z"}]}
```

`latency_ms`, `resolved_leaf_node_id` and `error` can be null. `health_updated` reports whether the sample was applied to health.

Selection observations do not advance policy state. If final cleanup fails, the operation fails with `probe_cleanup_failed`: `result` stays null and the completed measurements are in `error.details`.

A child group among the direct members is probed through one selected leaf. Selection can expand descendants; the planner rejects graphs above 256 entries. A Selector without subgroups or `final` is exempt from that planner limit.

The target group still has the 64-member and 256-row limits. To probe larger groups in batches, send `members` as a list of at most 64 IDs. `members: "leaves"` also rejects a whole-group graph above 256 entries.

### DNS query, cache and outcome history

`POST /dns/query` requires a strict JSON body with `Content-Type: application/json`. Other media types return 415.

Embedded `TunnelConfig.disable_ipv6` affects tunnel clients, not this diagnostic endpoint. An AAAA answer here can therefore differ from the answer received through the tunnel.

The body is limited to 4096 bytes. A larger body returns `413 request_too_large`.

| Field | Location | Requirement or default |
| --- | --- | --- |
| `domain` | Body | Required |
| `type` | Body | Optional nonempty array of up to eight distinct record types; default `["A"]`. More types return `413 request_too_large`. |
| `cache_mode` | Body | `normal` (default) or `bypass` |
| `upstream` | Body | Configured upstream name, including an otherwise unreferenced upstream |
| `resolver` | Body | Configured named resolver, ASCII case-insensitive; mutually exclusive with `upstream` (400). Unknown target: 422; paused: 503. |
| `detail` | Query string | `summary` (default) or `full` |

Supported types are A, AAAA, NS, CNAME, SOA, PTR, MX, TXT, SRV, SVCB, HTTPS and CAA.

A type is an uppercase name, a decimal number, or `TYPE` plus a number, so `"A"`, `"1"` and `"TYPE1"` are the same. Type names are case-sensitive. Invalid or duplicate types return 400. A valid type outside the twelve above returns 422. Cache and log `type` filters accept any valid type.

All types share one generation and a ten-second deadline. The rate ceiling is 30 requests per minute for the sole principal and globally.

A forced upstream replaces request-stage routing. It does not replace hosts, strategy precedence, or response policy. A local-host answer still reports the default route and no upstream.

`bypass` does none of the following:

- Read or write positive, negative or stale cache entries.
- Join a writing singleflight.
- Supersede entries or start refresh work.

Full detail projects validated answer records. Per-type timeouts, refusals and errors stay actual outcomes.

A `detail=full` response follows. The summary omits `answers`:

```json
{"domain":"example.com.","cache_mode":"normal","query_time":"2026-11-13T00:00:00Z","results":[{"type":"A","question":{"name":"example.com.","type":"A","class":"IN"},"elapsed_ms":12,"cached":false,"cache_entry_id":null,"resolver":"dns1","upstream":"dns1","route":{"source":"default","rule":null},"status":"NOERROR","answers":[{"name":"example.com.","type":"A","class":"IN","ttl":60,"data":"192.0.2.1"}]}]}
```

`route.source` is `default`, `dns.routing` or `forced`, and `route.rule` is nullable. `upstream` is null for cached results. `status` is the response code, or `TIMEOUT`, `REFUSED` or `ERROR` for a failed type.

DNS query and cache responses, and DNS log pages, mask listener-secret display values without changing opaque IDs or cursor bindings.

Literal `.` names the DNS root and works for live queries, exact cache listing and name-based deletion. Ordinary input names are case-insensitive with an optional trailing dot. Presented names retain their canonical trailing dot.

Without its optional trailing dot, a name is 1–253 bytes of labels, and each label is 1–63 bytes of ASCII letters, digits, `-` or `_`. Live queries, cache `name` and routing-trace `domain` use this rule.

Valid root wire questions also use the ordinary strict DNS path. Non-UTF-8 labels remain outside that consumer contract.

`GET /dns/cache` accepts `name`, `domain`, repeated `type`, `include_expired=false|true`, `detail`, `limit` (1–1000, default 100) and `cursor`. Reads neither promote LRU nor count hits. Up to eight immutable snapshots are bound to a filter and instance. They live for 30 seconds within an aggregate 8 MiB wire and metadata budget.

`name` matches one exact name. `domain` matches a case-insensitive substring. The page is `{observed_at,coverage,entries,total,next_cursor,usage}`, where `total` counts matching entries. An entry is `{entry_id,domain,type,class,status,resolver,winning_view,expires_at,stale_until}` with nullable `stale_until`. `detail=full` adds `answers`. The resolver is the canonical identity saved in the entry. `winning_view` contains the winning branch’s `prefer` and `project`, before caller-specific overrides; neither changes when a later page is read after reload.

Exhausted capacity returns `503 snapshot_unavailable` rather than clipping. An unrecognised cache cursor returns `410 snapshot_expired`. A recognised cursor sent with different filters or a different `limit` returns `400 invalid_request`.

Coverage is the runtime cache (`persistent:false`), not a SQLite inventory. Opaque `entry_id` identifies an exact cache incarnation, not merely a name and type.

The name, type and expiry selection happens before snapshot byte admission and cloning. Unselected cache entries do not consume the requested snapshot's budget. Negative-answer precedence and expiry selection use one observation instant.

Every page also carries `usage {entries, entry_capacity}` for the whole runtime cache at snapshot time, ignoring the filters. `entry_capacity` is the configured cache size (`dns.cache.size`, or legacy `dns.max_cache_size`) after clamping to 1–100,000. Both values are decimal strings, taken while every shard is locked, and later pages of one snapshot repeat them.

Eviction is per shard and also bounded by cached answer bytes, so a shard can evict while the totals still show headroom. `usage.entries` also counts expired and non-exact slots that `total` excludes.

`DELETE /dns/cache/{entry_id}` takes no body or query and returns `{deleted}`. `DELETE /dns/cache?name=...&type=A` takes no body and returns `{matched,deleted}`. Omit types to select all types for that name. `POST /dns/cache/flush` accepts an empty body or JSON `{}` and returns `{matched,deleted}`.

A full flush (`All`) also invalidates bootstrap addresses and pending address lookups for the active upstream pool in O(1), even when the answer cache is empty. They are not counted as deleted answers. Deleting by name or entry ID leaves them intact.

The common cache owner fences old foreground and refresh publications and queued persistent puts, then waits for persistence deletion acknowledgement. Old work cannot resurrect invalidated entries after success. Persistence errors propagate instead of reporting a successful flush.

Routing and domain maps are not cleared.

`GET /dns/log` records each completed ordinary client DNS outcome once. It includes a known client socket and ingress, plus parseable refusals and errors. Native and Clash diagnostics and background refresh duplicates are excluded. `record_dns_log` defaults true and permits recording while its independent DNS-log demand is active, retaining at most 512 records and 8 MiB.

An explicit runtime `record_dns_log: "on"` keeps recording enabled without clients. Configuration false prohibits it until changed and restarted. When effective recording stops, history is released and its cursors become invalid.

Eviction removes whole oldest records. Pages are newest first with `name`, `type`, `src`, `limit` (1–500, default 100) and filter-bound `cursor`. Eviction or shrink invalidates affected cursors.

`name` matches a case-insensitive substring. `src` is an IP address without a port. The page is `{observed_at,total,next_cursor,records}`, where `total` counts all retained records, not matches. A record has `id`, `observed_at`, a nullable client `src` with address and port, `question`, `status`, `cached`, nullable `upstream`, `route`, `elapsed_ms` and `answers`, shaped as in DNS query results.

An unrecognised log cursor returns `410 snapshot_expired`. A recognised cursor sent with different filters or a different `limit` returns `400 invalid_request`. Query, cache and log JSON responses are capped at 262144 bytes.

A cache or log page ends before the first entry that would exceed the cap and returns `next_cursor`. Thus `limit` is a maximum, not a promised count.

An entry exceeding the cap by itself occupies one complete page, without clipping. Its 65535-byte wire limit bounds the expansion. Refusing the entry would make every following entry inaccessible.

A query response over the cap returns 503 with `Retry-After`, never a silently clipped RRset.

### Routing simulation and rule locations

The routing trace simulates routing for one input against the running generation. Admitted anonymous loopback requests have the same rule reads and routing simulation as bearer-authenticated requests. `POST /routing/trace` takes `{"input":{"network":"tcp","domain":"example.com","dst_port":443},"resolve":"none"}`. Input requires TCP or UDP, a nonzero destination port and at least one of `domain` or `dst_ip`.

Other input fields are optional: `dst_ip`, `src_ip`, `src_port` (1–65535), `pname`, `dscp` (0–63) and `mark` (32-bit, accepted but not evaluated). Unknown fields return 400. Missing evidence remains unknown.

A trace does not resolve DNS, dial, probe or mutate group selection. `resolve` defaults to `none`. `live` requires a domain and no `dst_ip`.

A request that violates that shape returns 400, while a well-shaped live request returns 422 because live resolution is unsupported. Content-Type, JSON and schema, input and resolve checks precede rate admission. Rejected validation consumes no trace-rate slot.

Limits are one address, five seconds and 30 requests per minute for the sole principal and globally. The step limit, advertised as `routing_trace.max_rule_steps`, is the larger of 4096 and the loaded policy's cost (1 plus, for each rule, 1 plus its condition count), so every loaded policy can be traced.

The response is a `simulation` pinned to one `instance_id` and `generation_id`, not historical flow evidence. `/rules` returns the complete dictionary including fallback, never truncated. `max_rules` is 4096 or the running dictionary size if larger, and `dns_rules.max_rules` likewise covers the larger DNS list.

`GET /rules` returns `{generation_id,rules,fallback}`. A rule has `rule_id`, `index`, `expression`, `outbound`, `must`, nullable `source` and `kind`; `fallback` is `{outbound,source}`.

Every `rules[]` row, including the last `kind:"fallback"` row, also has decimal-string UInt64 `upload_bytes` and `download_bytes` attributed to the executed userspace rule in this generation. New generations start fresh counters. The top-level `fallback` only identifies its outbound and source.

A trace is `{mode,instance_id,generation_id,observed_at,evaluations,dns}`. Each evaluation has nullable `dst_ip`, `decision`, nullable `outbound`, `missing_inputs` and `rules`. A rule evaluation is `{rule_id,expression,result,missing_inputs,conditions}` and a condition `{id,expression,result,missing_inputs}`; `result` is `matched`, `not_matched`, `indeterminate` or `skipped`.

The fallback entry's `expression` is its source statement, such as `fallback: proxy`, or `fallback: <outbound>` when none is retained. Trace evaluations use `fallback: <outbound>`. If `/rules` or the trace cannot pin the router within its deadline, that request returns `503 snapshot_unavailable` with `Retry-After`.

Rule IDs use the same generation-scoped identity as the trace and captured userspace flow evidence. Where accepted parser spans exist, source locations contain opaque `source_id`, one-based `line` and `column`, and `file` matching that source's entry-relative `path`. Otherwise source is null.

Rules, groups, DNS upstreams and subscription providers carry a nullable `source` with `source_id`, `content_sha256` and the full statement `span`. Lines and UTF-8 byte columns start at 1; the end is exclusive. Provider `ua_span` identifies the local UA value, or is null when inherited or absent. Legacy subscription wrappers point only to their header. An implicit fallback has no source. `fallback_anchor` (DNS: `request_fallback_anchor`, `response_fallback_anchor`) instead identifies the applicable block (`section_span`) and a zero-width `insert_at` before its closing brace, or is null when there is no such block. Use only with the matching source hash.

An editor must use that source ID and its content permission, and must never derive a filesystem path from the display label. Edit rules through source PUT, not PATCH `/rules`.

For accepted `.dae` rules, `/rules` and `/routing/trace` rule `expression` retain the authored condition values, including geosite and geoip names, negation and quoted arguments. This includes rules in credential-bearing sources. Comments and the outbound clause are removed.

Trace condition expressions show configured values as unquoted dae text, in actual compiled predicate order. Ordinary domain alternatives and geosite in one `domain(...)` call form one union condition. Negation applies to the whole union.

Destination IP and geoip alternatives likewise share one condition. Listener-secret values remain masked. Ordinary condition text is visible without write permission.

Rules without accepted source metadata expose compiled condition values with null source provenance. Compiled displays reflect normalized predicates, not exact authored syntax or expanded geodata. Trace pins display metadata and decisions to the same accepted generation.

Disk edits do not change either response until a reload is accepted. Rejected reloads retain the previous expressions. Historical flows retain the bounded compiled values captured with their own generation, including programmatic-router values.

### DNS routing rules

`GET /dns/rules` returns `{generation_id, request, response, request_fallback_anchor, response_fallback_anchor, routing, node_host, resolvers}`. The legacy `request` and `response` lists retain their fallbacks. `routing` and `node_host` list flat declarations; each `resolvers` item has its name in `resolver` and its own `response` list. Pipeline rows carry `index`, `kind`, `expression`, `target` and nullable `source`; when the accepted parser located the statement, `source` includes its half-open UTF-8 byte `byte_span` and continuation `segments` alongside the line/column statement `span`. These are declarations, not executed predicates.

The legacy `request` and `response` lists are in evaluation order and each ends with exactly one `kind: "fallback"` entry. Legacy entries carry `rule_id`, zero-based `index`, `expression`, `action`, `upstream`, `source` and `kind`. Request actions are `upstream`, `asis` and `reject`.

Response actions are `accept`, `reject` and `requery`. For `upstream` and `requery`, `upstream` names the upstream the engine uses, lowercased. It is null for the other actions. `expression` is the whole statement as written, action included and trailing comment removed, such as `qname(suffix: example.com) -> AliDNS` or `fallback: googledns`.

Pipeline tables preserve declaration order and include a `kind: "fallback"` row only when the declaration provides one. When accepted source metadata locates a row, `expression` is the authored statement. Otherwise honk composes it from the parsed conditions, and renders a fallback row as `fallback: <target>`, where `target` is a serialized JSON string.

In the legacy lists, a fallback that the configuration does not write still appears, with the engine default action: `upstream` `default` for requests and `accept` for responses. Its expression is `fallback: <action>`, and its `source` is null. Rules the parser omits with a warning do not appear.

`rule_id` is `{instance}:{generation}:dns_request:rule:{index}`, `{instance}:{generation}:dns_request:fallback`, or the same forms with `dns_response`. It is unique across the legacy lists and changes with the generation, so address a rule by `generation_id` and `rule_id` together.

`source` has the same shape as in `/rules`:

| Field | Meaning |
| --- | --- |
| `source_id` | Opaque source identifier |
| `file` | Display value matching that source's entry-relative `path` |
| `line` | One-based line where the statement starts in that source |
| `column` | One-based byte column where the statement starts in that source |
| `span` | Half-open UTF-8 byte range of the whole statement in that source |
| `segments` | Statement segments as half-open UTF-8 byte ranges; at least one |

Rules without accepted source metadata have null `source`, and their expression comes from the parsed conditions. honk returns legacy lists whole, including fallback; pipeline tables contain every declared rule and any declared fallback. `resources.dns_rules.max_rules` is at least 4096 and at least the largest running list size.

A read that cannot pin the running configuration within five seconds returns `503 snapshot_unavailable` with `Retry-After`. Disk edits change the response only after a reload is accepted.

### Provider observations and refresh

Provider GETs do no networking. Admitted anonymous loopback requests read the same provider data as bearer-authenticated requests. The list route accepts `limit` (1–1000, default 100) and `cursor`, with eight 30-second snapshots and 4 MiB aggregate retention.

A page is `{providers,next_cursor}`. A provider has `id`, `name`, `kind` (`inline` or `subscription`), nullable `url_redacted`, `updated_at` and `expires_at`, `node_count`, `status` (`ok`, `stale` or `error`), `traffic` (null or `{upload_bytes,download_bytes,total_bytes}` as decimal strings), `last_error` (null or `{code,message,details}`) and `download` (the route object below, or null).

Subscription rows include the last accepted `format` (`clash`, `sing_box`, `sip008`, `uri` or `records`, null until known) and the effective request `user_agent`, with listener-secret masking. Both fields are null for `inline`.

`update_interval` is the configured subscription interval in seconds: `0` disables periodic updates; `inline` returns `null`.

A list that cannot fit returns `503 snapshot_unavailable` with `Retry-After`. An unrecognised provider cursor returns `410 snapshot_expired`. A recognised cursor sent with different filters or a different `limit` returns `400 invalid_request`.

Provider IDs match accepted `Node.provider_id` values. Subscriptions return their configured names and full URLs in `url_redacted`. The field name remains for compatibility.

GET and successful operation results use the same representation. `traffic` and `expires_at` come from the provider's `subscription-userinfo` header and are null without it. A configured name matching the former `provider-<id>` label is an ordinary name, never an ID alias.

Provider status comes from the subscription owner: `ok` requires a successful usable publication. Cached, pending, never-loaded, disabled or failed-with-retained-nodes providers are `stale`. `error` requires a real failure with no nodes.

Never-loaded or disabled-without-cache rows have zero nodes, a null update time and a null error, not synthetic failures.

Subscription rows carry `download`, derived from `download_detour` and shaped like the geodata route:

| Field | Meaning |
| --- | --- |
| `route` | `routing`, `direct` or `group` |
| `group_id` | The group's `GET /groups` ID; null for other routes or a group that no longer exists |

Inline rows report `download: null`. There is no file-provider kind.

A failed fetch reports `last_error.code` `fetch_failed`. It reports `route_unavailable` when the subscription's download route has no usable node yet. See the [subscription reference](./subscription.md#fetch-persistence-and-recovery). For a classified `fetch_failed` error, `details` gives the failing `stage`, the selected `node`, and its selecting group's `group_id`. Stages include `connection_failed`, `download_timeout`, `tls_failed` and `parse_failed`. Invalid URLs and unclassified redirect refusals have `details: null`. HTTP subscriptions are allowed. A redirect from HTTPS to HTTP is refused before fetching the next URL, even if the subscription started on HTTP. Both the provider and the failed refresh report `fetch_failed` with `details.stage` set to `redirect_downgrade`; the operation carries no URL or socket error. `node` is null for direct downloads, failures before node selection, and parse failures whose download attribution is unavailable. `group_id` is null when attribution has no group, or when that group no longer exists in the catalog. A publication that configuration validation rejects, such as a node that duplicates a static node, reports `publication_rejected` with the diagnostic in `details.diagnostic_code`, for example `duplicate-node-id`.

If the download succeeds but honk cannot parse any usable nodes from the body, the refresh operation fails with `error.code` set to `fetch_failed`. Its `error.details` is exactly `{"stage":"parse_failed"}`. The provider's `last_error.details` remains `{"stage":"parse_failed","node":null,"group_id":null}`. The active nodes and `updated_at` stay unchanged. Neither `supervisor_stopped` nor `provider_replaced` inherits `parse_failed` from a previous fetch.

When the subscription server returns a rejected status, `last_error.details.http_status` and the failed refresh operation’s `error.details.http_status` carry the integer status (for example 403, 404 or 503). The stage is `http_not_found` for 404 and `http_status_rejected` otherwise. Other failures omit `http_status`. Neither error includes the URL, credentials or response body.

`Provider.last_error.details.socket_error` is optional, in-memory evidence from a physical first-hop socket; it does not survive a restart.

A rejected publication carries the same `details.diagnostic_code` on the refresh operation. When a fetch fails with evidence from a physical first-hop socket, the operation's error details contain `stage` and `socket_error`; they do not include `node`, `group_id`, the URL or the raw cause. See the provider's `last_error` for route attribution.

`POST /providers/{id}/refresh` takes an empty body and optional `Idempotency-Key`, returning a 202 operation. Success requires actual revision-authorized runtime publication, not just fetch or cache write. Disconnecting HTTP does not cancel admitted work.

A distinct concurrent refresh for the same provider returns 409, while retained same-key replay returns the original operation first. Disabled providers, or a runtime without a subscription owner (`can_refresh: false`), return `404 capability_not_supported`. Stopped or capacity-limited owners return 503.

`refreshing` stays true while a refresh is queued, fetching, or awaiting publication. `refresh_operation_id` identifies a manual refresh; it is null for automatic refreshes and idle providers. The `inline` provider is always idle. A 409 conflict includes `details.operation_id` only for a manual refresh of the same provider revision. An existing list cursor still reads its frozen snapshot.

The virtual `inline` provider is not refreshable or deletable. It groups static non-builtin nodes, whose `provider_id` is `inline`. Builtins retain null provider ownership.

Subscription IDs remain UUIDs.

### Managed entries and geodata

`POST /api/v1/nodes` accepts either `{name,link}` with a 1–8192 character link or `{name,hops}` with two to four ordered hop names, entry first. A longer declaration (for example XHTTP `extra` near its 16 KiB header bound) belongs in a configuration source edit. A link the engine rejects returns `422 unsupported_value` with the parser's static reason as `error.message`, such as `XHTTP xPaddingBytes must stay within 1-8192`, and `details.fields: ["name","link"]`.

Submitted names, links and option values are never echoed, and nothing is written. `POST /api/v1/providers` reports a rejected subscription entry the same way. Other refusals keep the generic message.

`resources.nodes.can_manage` and `resources.providers.can_manage` require a running source coordinator and configuration writes to be enabled. The accepted `main` source may hold a listener secret; the [block edit guards](#accepted-configuration-and-reload-operations) apply. Node creation accepts `{"name":"edge","link":"socks5://192.0.2.2:1080"}`. Provider creation accepts `{"name":"feed","kind":"subscription","url":"https://example.net/sub"}`.

`resources.providers.create_options` lists the effective defaults for omitted provider fields:

| Field | Constraint | Built-in default |
| --- | --- | --- |
| `update_interval` | Seconds, at most one year; `0` means refresh only on request | `86400` |
| `user_agent` | 1–256 printable ASCII characters | `honk/<version>` |
| `route` | `direct`, `routing`, or a configured group name (1–64 characters, no controls); inherits `assets.route` | `routing` |
| `cache` | Available only when `global.store_subscribe` opened a subscription store | `true` |

Where `assets.subscription` sets a default, `create_options` returns that value instead of the built-in fallback.

`resources.providers` also advertises `create_unfetched: true`. Explicit options are written in a `tag: 'url' { ... }` block; editing `route` replaces the legacy `download_detour` if present. An invalid route returns `400 invalid_request` with `details.field: "route"`.

An unadvertised option, such as `cache` without its store, returns `422 unsupported_value`. Strict JSON and the 64 KiB body limit remain. The engine parser and full offline admission run before the existing FD-relative durable replacement and real reload.

`201` with the live node or provider and its `Location` is returned only after activation and subscription reconciliation. HTTP disconnect does not cancel queued work. With `--store db`, these actions record a new revision instead of rewriting the main file.

Node names are 1–64 characters and links at most 8192 characters. Provider names are 1–64 characters without control characters; a name outside `[A-Za-z0-9_.-]` is written quoted, and one the configuration cannot quote returns `422 unsupported_value`. Provider URLs are HTTP(S) and at most 4096 characters. Schema length, pattern, enum or bound violations return `400 invalid_request`.

Duplicate names return 409. Structurally valid but unsupported links, identities, provider URL schemes or options return 422. New providers start with zero nodes, stale status and no update time, even if an old cached body exists.

The exact source specification stays deferred through unrelated edits and reloads until an explicit refresh. Changing that specification or restarting restores ordinary subscription startup behavior. Same-fetch provider aliases cannot be created through this API, and ambiguous alias deletion is refused rather than transferring IDs or nodes.

DELETE takes no body or query. Sending one returns `400 invalid_request`, and a body over the limit returns `413 request_too_large`, both without `Retry-After`. Unknown IDs return `{"deleted":0}` without a write.

Successful removal returns `{"deleted":1}` only after activation. A main-source inline node or chain can be deleted. Builtins, subscription-derived nodes, declarations outside the main source and unsupported or ambiguous ownership return `404 capability_not_supported`. Static includes remain visible under `inline`.

The fixed client contract has no per-node writable flag, so a displayed removal action may still be refused. Deleting a node referenced by a group's `final` or `exit`, or used as a chain hop, returns `409 state_conflict`. `details.groups` lists the groups and `details.chains` lists any referring chains. Other still-referenced entries fail validation before writing.

`DELETE /api/v1/groups/{groupId}` handles bodies, queries and unknown IDs the same way. It requires `resources.groups.can_delete`, advertised on the same terms as `resources.nodes.can_manage`, and removes the declaration from whichever source declares it. A group no source declares returns `403 permission_denied` with `details.reason` set to `not_source_owned`. The declaring source may hold a listener secret, which the deletion leaves in place. A group declared more than once returns `409 state_conflict` with `details.reason` set to `declared_more_than_once` and `details.sources` listing the declaring sources' paths, because removing one declaration would let another take effect. While a routing rule, the routing fallback, a DNS upstream, another group (`group('<name>')`, `final` or `default`), a download route (`assets.route`, `assets.geodata.route`, `assets.ui.route`, or the stored geodata route `geodata.download` in `/api/v1/runtime/settings`) or a subscription's `route` names the group, it returns `409 state_conflict` and removes nothing. `details.routing_fallback` is always present; each list appears only when it is not empty: `details.routing_rules` (1-based rule ordinals), `details.dns_upstreams` (upstream names, listener secrets masked), `details.groups` (group IDs), `details.download_routes` (setting paths) and `details.providers` (provider IDs). An unset `assets.geodata.route`, `assets.ui.route` or subscription `route` inherits `assets.route`, so it is listed alongside it.

A main source changed on disk after it was read returns `409 state_conflict`. Edit existing nodes and subscription URLs through source PUT. `PATCH /api/v1/x-honk/providers/{provider_id}` edits the other supported main-source subscription fields.

These synchronous actions serialize with source PUT, Group PATCH and SIGHUP. They fence accepted revision, disk bytes and dependencies, but do not lock out arbitrary external editors. Safe failure details include `stage`, `written`, `durability_confirmed` and `committed`. These synchronous writes always carry `stage`, and `durability_confirmed` appears only when `written` is true.

An unknown completion state is null, not false. Lifecycle and operational failures use 503 with Retry-After. POST name conflicts use 409, and a source changed on disk during the write returns `409 state_conflict`, since the request carries no precondition.

DELETE still maps other validation failures to 503. A durable write followed by rejected activation reports written true and committed false. With `--store db` nothing is written before activation, so rejection reports written false.

A committed degradation reports committed true and sets `active_generation_id`. The ID is null when unknown. No rollback is promised. Source PUT keeps its independent disk-hash If-Match contract, so a stale editor conflicts after a managed mutation.

The geodata route reports loaded asset metadata. Admitted anonymous loopback requests read the same geodata as bearer-authenticated requests. Geodata GET joins the retained traffic and DNS metadata under the existing router-before-config publication order. It never scans disk or downloads.

Hash and size describe loaded bytes, not later disk edits. Unrecorded or differing modification times are null.

`GET /geodata` returns `{observed_at,updating,assets}`. `updating` is true while a geodata update operation is active. Poll its operation ID for the final outcome. An asset is `{kind,sha256,size_bytes,modified_at,source_redacted}`: `kind` is `geosite` or `geoip`, `size_bytes` is a decimal string, and `modified_at` and `source_redacted` are nullable. With an initialized geodata owner, each asset adds `fetched_url_redacted`, `verified` and `download_route`, and the response adds the update-status fields described below.

`source_redacted` keeps its compatibility field name. GET and successful operation results show the first download URL with these protections:

- Remove userinfo, query and fragment.
- Replace each potentially credential-bearing path segment with `[redacted]`.
- Mask listener-secret values.

It is null for an asset without URLs or a URL that cannot be shown safely. Unused assets are absent. Incompatible loaded snapshots are unavailable rather than arbitrarily selected.

Updates require `config_write`, source authority and download URLs for every loaded asset. URLs come from the configuration file's `assets.geodata.geosite` or `assets.geodata.geoip` setting. When sources are configurable, they come from the stored or built-in URLs described below. URLs are never request parameters. Only direct final HTTP(S) URLs are accepted: no userinfo, fragments or redirects. The size limit applies to both the wire body and the decoded body.

HTTPS verifies certificates. A direct request resolves a non-literal host only with the configured numeric `global.bootstrap_resolver`, without system-DNS fallback. To match routing rules, `routing` first looks up the host with that resolver. If it is unset or fails, lookup uses `/etc/hosts` and the system nameserver.

Requests take the download route described below, `routing` by default. One update owns at most two 256 MiB assets. Each URL's file must return headers within 30 seconds of the request.

No pause in the file body may last 30 seconds, and the whole download is capped at 10 minutes. The checksum request has a separate 10-second deadline that starts once the file arrives. That deadline covers the whole request, including route decision, resolution, tunnel and TLS setup. Validation, filesystem work and mandatory joins have no hard total-time guarantee.

All downloads are parsed and the full candidate compiled before any replacement. A file that lacks a category the active configuration uses fails with `asset_validation_failed` and leaves the loaded file in place. A loaded file in `global.data_dir` or `$DAE_LOCATION_ASSET` is replaced where it is.

Updates never overwrite files loaded from lower-priority locations, such as a package's `/usr/share/honk`. Instead, they create `global.data_dir/<file>`, which takes precedence in later lookups. If another file appears there meanwhile, replacement is refused.

Files are opened through no-symlink parent and file descriptors. Aliases, changed bytes, source or dependency conflicts and unsafe paths reject the work.

Parent-component spellings are normalized only after the safe open, for identity comparison. Replacements are individually atomic and durable, not a multi-file transaction. An error after the first rename keeps the per-asset written and durability facts and does not undo the replacement. The normal reload receives the immutable verified geo snapshot in both no-op and rebuild paths, so later disk changes cannot substitute different activation bytes.

Results are actual published GeoData. Rejected or degraded activation remains a failure with commit information. Repair conflicting disk state before retrying.

Cached subscriptions remain dependencies of this admission, but their fingerprints name database rows rather than filesystem paths. Geodata updates fence those row bytes with the final pre-rename recapture. Only real file dependencies acquire inode guards.

`POST /geodata/update` has no body. Same-key replay returns the retained operation before checking exclusivity. A distinct in-flight update conflicts, and operation capacity returns 503.

`202` means daemon ownership, not that files or routing changed. An asset whose downloaded bytes equal the loaded file is not written. When every asset is identical the update succeeds without activation, a generation event or a change to `runtime.last_reload`.

An update that reaches activation sets `runtime.last_reload`. A failure before activation leaves it unchanged.

### Geodata sources and automatic updates

With a state db and an initialized geodata owner, `resources.geodata.configurable_sources` is true, and `runtime_settings.fields` lists `geodata`. The capability then reports `max_urls: 4` and `interval_hours: {min: 6, max: 168, default: 24}`. Under a cron schedule, `interval_hours` reads the default. It also reports `lifecycle: {file_values: activation, overrides_persist: true}`: honk takes all file values at startup, a later activation takes only the URLs and the route that changed in the file, and a patch lasts across restarts. `checksum` is `sha256sum` with or without a state db.

The native API tries to open `<data_dir>/state/honk.db` whenever it is enabled. A failed open aborts startup in db mode. It also aborts startup when `password_auth` is set, when the application ID is foreign or the schema is newer, and when another honk instance holds the database. Other failures may continue without persistence.

When it opens, the settings live in its strict `geodata_settings` row and survive restarts and activations. If that row cannot be opened the listener still starts, logs a warning and advertises no geodata capability. Without a state db or geodata owner, only the configuration file's URLs apply and none of the fields below appear.

`GET /runtime/settings` then carries `geodata`: `source`, `geosite.urls`, `geoip.urls`, `auto_update` (`enabled`, `interval_hours`, `cron`), `download` (`route`, `group_id`) and `verify_checksum`. The stored settings are the only ones in force. At startup, when `assets.geodata` names a download URL, a route, `auto_update`, `cron` or `checksum`, honk writes that value into the stored settings in place of a patched value.

If the file names no URL for an asset, honk deletes a URL list from an earlier file and built-in URLs apply. A patched list is kept. The schedule and `verify_checksum` follow the same rule. When the file no longer names a value that an earlier file wrote, honk deletes it and the default applies. A patched value is kept. A reload applies the same rule to each download URL and to the route, but only when its effective value in the file changed. Other activations never touch the stored settings, so a patch lasts until the file changes that value or until the next startup. The schedule and checksum switch are startup-owned. A reload that changes them is rejected as restart-required.

| `source` | Meaning |
| --- | --- |
| `config` | Every stored list came from the configuration file. |
| `override` | At least one stored list came from a URL patch. |
| `default` | No list is stored. Built-in MetaCubeX `meta-rules-dat` release files apply, from raw.githubusercontent.com first and fastly.jsdelivr.net second. |

`download.route` selects the route for every geodata request, including checksums. `routing`, the default, follows the routing rules like user traffic. `group` forces the group in `group_id`, the ID `GET /groups` reports. `direct` dials the host over the bypass mark with the bootstrap resolver.

Routed and group requests use the external UI download's route decision and tunnel. An unusable route fails that URL like a connection error:

| `last_error.code` | Condition |
| --- | --- |
| `group_unavailable` | Group absent or without a selectable member |
| `route_blocked` | Routing rules select `block` |
| `connection_failed` | Tunnel cannot be opened |

honk tries the next URL and never falls back to direct.

The same failure applies just after startup, when the group selected by the route or rules has no reachable node. Through a node, a hostname is resolved at the node's egress. At startup, and on a reload that changes the effective route, `assets.geodata.route` overrides `assets.route` and writes its effective route into the stored settings over an API patch.

Without a file route, a patched route is retained. Otherwise the route follows routing and a previous file route is removed. The route does not affect `source`.

See the [assets reference](./assets.md).

`PATCH /runtime/settings` merges `geodata` and stores it without downloading. A `urls` list has 1–4 distinct HTTP(S) URLs of at most 4096 bytes, without userinfo or fragment, and replaces the whole list in fallback order. Patching one asset stores only that list, so `source` becomes `override`, whatever it was, and the other asset keeps following the file or the built-in URLs.

`auto_update` is stored on its own. `interval_hours` (6 to 168) switches to an interval schedule, and `cron` switches to a cron schedule. Both in one patch return 400, and `enabled` alone keeps the current schedule. A cron schedule reads `interval_hours: 24` and its expression as `cron`; an interval reads `cron: null`. `assets.geodata.auto_update` and `cron` seed it; see the [assets reference](./assets.md). `download` is stored on its own. `group_id` is required for `group` and refused otherwise, and an ID that is not a current group returns `409 state_conflict`.

The first example `PATCH /runtime/settings` body replaces only the geosite URL list. The second enables a cron schedule that downloads through a group:

```json
{"geodata":{"geosite":{"urls":["https://example.net/geosite.dat"]}}}
```

```json
{"geodata":{"auto_update":{"enabled":true,"cron":"0 3 * * *"},"download":{"route":"group","group_id":"<id-from-GET-groups>"}}}
```

Cron grammar and calendar parsing are zone-independent. Geodata owner startup and PATCH also reject an explicit cron with no future occurrence in the actual local zone, even with `enabled: false`. A retained schedule is checked when enabled: an unavailable one can still be disabled or repaired by PATCH, and a valid file override can repair an old stored plan at startup. Unavailable plans are not replaced with defaults.

A stored group that a later activation removes reads `group_id: null`, and its downloads fail with `group_unavailable` until the route changes. `verify_checksum` is stored on its own, and `assets.geodata.checksum` seeds it. `"geodata": null` deletes the stored row.

The file's values are written again at the next startup; a reload writes only a URL or route that changed in the file. The top-level `source` is unaffected. A geodata patch with other fields is validated as one request, and validation failures leave everything unchanged.

The anonymous loopback principal cannot patch `geodata` (`403 permission_denied`). Every admitted caller reads the URLs as written, with listener secrets masked.

If shutdown prevents recorder settings from landing after geodata was stored, PATCH returns `503 temporarily_unavailable` with `details.geodata_stored: true`. The stored geodata is not rolled back.

An update tries each asset's URLs in order. It advances to the next URL after a connection error, non-200 file response, deadline expiry or checksum failure.

The checksum URL appends `.sha256sum` to the file URL's path and preserves its query:

| Checksum response | Result |
| --- | --- |
| 200 | The first token must equal the file's SHA-256. |
| 404 | No published checksum; use the file unverified. |
| Other status or failure | Reject that URL. |

If every URL fails, the details describe the last attempted URL:

| Field | Meaning |
| --- | --- |
| `stage` | Failed stage |
| `asset` | `geosite` or `geoip` |
| `http_status` | Present for a rejected reply: a file status other than 200, or a checksum status other than 200 or 404 |

`asset: geoip, stage: checksum_unavailable, http_status: 403` means the server refused the `.sha256sum`, not the file.

`stage` is one of the following:

| Stage | Meaning |
| --- | --- |
| `invalid_source` | The URL cannot be parsed, or it has no host or port. |
| `download_timeout` | No response headers within 30 seconds, no body progress for 30 seconds, the whole download exceeded 10 minutes, or the checksum request exceeded its 10-second deadline. |
| `connection_failed` | The connection or tunnel could not be established. |
| `tls_failed` | TLS setup or certificate verification failed. |
| `http_failed` | The HTTP exchange failed after the connection was established, such as a malformed response or a body read error. |
| `http_not_found` | The file URL answered 404. |
| `http_status_rejected` | The file URL answered a status other than 200, or the checksum URL answered a status other than 200 or 404; `http_status` carries the code. |
| `content_encoding_rejected` | Unsupported or stacked content encoding. Use no encoding, `identity`, `gzip`, `x-gzip` or `br`. |
| `asset_too_large` | The body exceeds 256 MiB, or the checksum body exceeds 1 KiB. |
| `route_blocked` | The download route sent the request to `block`. |
| `group_unavailable` | The route or its group has no usable outbound or node. |
| `checksum_unavailable` | The checksum request failed with a status other than 404, or with another error. |
| `checksum_mismatch` | The published digest differs from the file's SHA-256. |
| `asset_validation_failed` | The downloaded file cannot satisfy the active configuration's geodata requirements, for example because it lacks a required category. |
| `candidate_validation_failed` | The candidate configuration with the new asset fails validation. |
| `staging_failed` | The verified bytes could not be staged for replacement. |
| `replacement_failed` | The replacement was refused or failed before writing; that asset's bytes on disk are unchanged. |
| `directory_sync_failed` | The bytes were written but the directory entry could not be confirmed durable. |
| `written_asset_conflict` | The installed file changed before the final check. |

Configured, stored and built-in geodata URLs, including their checksum requests, have no address or port allowlist.

`verify_checksum` is `true` by default. When set to `false`, manual and automatic updates request no `.sha256sum` and use every downloaded file unverified. `verified` is `false`, and `sha256` is still reported. The setting suits mirrors that answer a missing checksum with a status other than 404 or with a page that is not a checksum.

A failure with `checksum_unavailable` or `checksum_mismatch` logs a warning that names this setting. Nothing turns the check off automatically.

`GET /geodata` also reports these fields:

| Scope | Field | Meaning |
| --- | --- | --- |
| Per asset | `fetched_url_redacted` | URL of the loaded file's download, displayed like `source_redacted` |
| Per asset | `verified` | Whether the download was verified |
| Per asset | `download_route.route` | Route setting used for that download |
| Per asset | `download_route.group_id` | Group traversed by the request, including one chosen by rules; otherwise null |
| Top level | `last_checked_at`, `last_updated_at`, `next_check_at`, `last_error` | Update status and schedule |
| Top level | `required_codes` | Sorted categories referenced by the active configuration for each loaded asset |

`last_error.code` identifies the failed stage, such as `http_status_rejected`, `checksum_mismatch` or `asset_validation_failed`.

`last_checked_at`, `last_updated_at`, `last_error` and the consecutive failure count persist in the state database's strict `geodata_status` row. Each startup recomputes `next_check_at` from that state and draws a new random delay. It is not stored.

Per-asset fields remain in memory only. After restart they are null, and `verified` is false, until the next attempt.

Automatic updates are on by default, daily at 03:00 local time (`0 3 * * *`). `auto_update.enabled: false` stops them. A cron schedule checks at the first time the expression names after the last recorded check, in the system's local time zone. An interval schedule, set by a patch or kept from a record stored before cron schedules, checks once the interval has elapsed since that check. After startup the schedule continues from the last recorded check.

Nonexistent local times are skipped. Repeated times fire only at their first occurrence. If a later time-zone change makes the schedule unavailable, honk warns when entering that state and queues no future scheduled download. Failure backoff continues independently, so `next_check_at` can still name a retry. `last_error` continues to describe the last actual update attempt.

The first check runs five minutes plus the random delay after startup when the previous check meets one of these conditions:

- It is older than the wait, or a time named by the cron expression has passed since it.
- It lies in the future because the clock ran ahead.
- It does not exist.

Restart therefore never downloads immediately. A host that restarts more often than the schedule still updates. `POST /geodata/update` fetches immediately.

Automatic updates queue the same `geodata_update` operation. A manual update while one runs returns `409 state_conflict`. If an update is running when an automatic update becomes due, its outcome determines the schedule. Each scheduled check gets up to 60 minutes of random delay. After consecutive failures the wait is one hour, doubling per failure, never later than the next scheduled check, and the count survives restarts.

A success restores the schedule.

### Embedded doona provenance

Default-off `native-ui` implies `native-api`. The build embeds both editions:

| Edition | Absolute asset directory |
| --- | --- |
| Standard doona | `HONK_DOONA_DIR` |
| doona lite | `${HONK_DOONA_DIR}-lite`, ignoring trailing slashes on `HONK_DOONA_DIR` |

Both directories must contain `index.html`. `HONK_DOONA_DIR` is the only required environment variable.

| Pin in `.github/ci/pins.env` | Value |
| --- | --- |
| doona release | `0.1.0-rc.10` |
| Commit | `d620618db166a72e99c071fe06d8bedcf2bca705` |
| Archive checksums | `DOONA_SHA256`, `DOONA_LITE_SHA256` |

From the repository root, run `export HONK_DOONA_DIR=$(ci/fetch-doona.sh)`. The script:

1. Downloads both program archives from the pinned release.
2. Checks each archive against its checksum.
3. Extracts each archive into a temporary directory and removes `fonts/`.
4. Checks for `LICENSE`, `NOTICE`, `THIRD-PARTY-NOTICES.txt` and every `LICENSES/` file named by `NOTICE`.
5. Moves the standard edition into the requested directory and lite into its `-lite` sibling, then prints only the standard directory.

`just lint` and `just test-ci` run the script when the variable is unset.

Full release builds include the embedded UI. The lean `-clash-api` and `-native-api` artifacts do not. The binary embeds each edition's own AGPL-3.0-only license and notices, and every full release tarball carries them under `doona/` and `doona-lite/`, respectively.

The release workflow attaches `doona-source-0.1.0-rc.10.tar.gz` to the tag release and to the rolling Debug release. `ci/fetch-doona.sh --source` checks that the tag still points at the pinned commit and generates it with `git archive --format=tar --prefix=doona/ v0.1.0-rc.10 | gzip -n` (GNU gzip). Redistributors of a `native-ui` binary must preserve the notices and provide corresponding source through a method permitted by AGPL-3.0 section 6.

To reproduce the assets, extract the source archive into its own directory, use Node matching `^22.13.0 || ^24.0.0 || >=26.0.0` and `pnpm@11.15.1`. From the extracted source directory:

1. `pnpm install --frozen-lockfile`.
2. `pnpm build`.
3. `pnpm -C apps/lite build`.
4. `SOURCE_DATE_EPOCH=1793194168 pnpm package`.

The epoch is the pinned upstream commit's timestamp. The source archive has no Git history. Install brotli and use GNU tar and GNU gzip on `PATH`. The reproduction was verified with tar 1.35 and gzip 1.15.

Another gzip implementation can produce different archive hashes from identical tar bytes. Cargo builds embed only the files in `HONK_DOONA_DIR` and its `-lite` sibling and never build or download the frontend. That source's checker is `tools/conformance.mjs`.

Its live walk is read-only and skips controls, diagnostics and missing observed IDs. Check base and management contracts, and exercise browser actions separately: schema passes alone are not full UI, kernel or platform acceptance.

For fonts, UI installation and packaging, see the [doona manual](https://daeuniverse.org/doona/).

### Native logs and runtime settings

`GET /logs` serves SSE to authenticated callers and admitted anonymous loopback callers. Optional filters set a minimum `level` and a `target` prefix. Capture is a separate structured tracing layer, not formatted console or Clash text. Records contain actual `ts`, `level` and `target`.

`GET /logs` takes `level` (lowercase `error`, `warn`, `info`, `debug` or `trace`; default `trace`) and `target` (a module-path prefix of 1–256 bytes). The filters select from captured records and do not raise the capture level. Each `log` event's data is `{ts,level,target,message,fields}` with nullable `fields`. A withheld message reads `[message withheld: not audited for native disclosure]`.

Only audited static messages and bounded typed fields are disclosed. Unaudited messages are explicitly withheld, and arbitrary Debug, error and config fields are not formatted into the native buffer. `record_logs` defaults true and permits capture while its independent `/logs` SSE demand is active, retaining up to 512 records for 60 seconds.

`Outbound dial failed` is a debug record with `protocol`, `reason` and, when a physical socket error is known, `os_error`. TCP and UDP share one 500 ms cooldown across threads; these records are not a failure counter. Subscription refresh warnings report `code` and, when known, `stage` and `os_error`. Geo warnings report `reason` or `diagnostic_code`. A TUN owner closing on failure and embedded tunnel transitions (`phase`, `reason`) are separate events. These audit records are under 512 bytes of JSON and contain no peer address, URL, subscription name or raw error.

`Routing reload stage failed` identifies `stage` (for example `build_router`, `compile_plan` or `publish_plan`). `Packet endpoint worker failed` identifies `reason` (for example `tcp_task_panic`); `Embedded engine operation failed` identifies `stage` (for example `runtime_shutdown`). These labels come from fixed lists. Native logs never include rule text, paths or raw causes. Additional unaudited fields on an admitted event are omitted and set `native_withheld_fields: true`.

An embedded host can set `EmbedOptions.logging.extra_layer` (`EmbedLogging::extra_layer`) to `Some(Box::new(layer))` before opening the engine, for example to use a platform log sink. This host tracing layer receives ordinary engine events under the host log filter; it does not inherit the native SSE disclosure rules.

The logs capability advertises these limits as `max_buffered_records` and `retention_seconds`, and lists `filters: [level, target]`. An explicit runtime `record_logs: "on"` keeps capture enabled without clients. Configuration false prohibits it until changed and restarted.

When effective recording stops, retained logs are released and resume cursors expire.

Like Clash `/logs`, capture omits `boringtun`: its handshake-retry and session-expiry lines carry no node name. The WireGuard driver reports those events with the node name.

Use `Last-Event-ID` for resume. Logs have independent stream- and filter-bound cursors and, like `/events`, send ready → replay → live, retaining the supplied cursor on ready until replay advances it. Both reject expired, foreign or filter-changed cursors with `409 event_cursor_expired` before 200, allow 16 clients with 64 queued events each, disconnect full queues and send 15-second heartbeat comments.

A new stream while all 16 slots are taken returns `503 temporarily_unavailable` with `Retry-After`. Retention shrink invalidates evicted cursors.

`PATCH /runtime/settings` uses ordinary JSON merge semantics, for example `{"log":{"level":"debug","buffered_records":128},"flows":{"retention_seconds":60}}`. GET and successful PATCH return a coherent snapshot of recorder settings with `source: "config"|"runtime"`. Persistent geodata, subscription and session settings are read separately and may reflect a concurrent update.

Supported fields are:

| Field | Allowed value | Configured value |
| --- | --- | --- |
| `record_flows`, `record_logs`, `record_dns_log` | `"on"`, `"off"`, `"auto"` | `"auto"` |
| `log.level` | `trace`, `debug`, `info`, `warn`, `error` | Configured `global.log_level` |
| `log.buffered_records` | 64–512 | 512 |
| `dns_log.max_records` | 64–512 | 512 |
| `flows.max_flows` | 64–1024 | 1024 |
| `flows.retention_seconds` | 1–300 | 300 |
| `geodata` | See [geodata sources](#geodata-sources-and-automatic-updates) | Stored separately; activation replaces only a URL or route that changed in the file |
| `subscriptions.auto_update` | Boolean | `true`; stored in state db, not reset by activation |
| `auth.session_lifetime_seconds` | 3600–7776000 (1 hour to 90 days) | 43200; stored in state db, not reset by activation |

Configuration permission determines which level and retention controls are available, independently of temporary recording activity. Schema and bound violations return `400 invalid_request`. Examples are empty, unknown or out-of-range values, and null for every field except `geodata: null`, which clears stored geodata settings. An anonymous request containing `geodata`, `subscriptions` or `auth` returns `403 permission_denied` before those settings are decoded.

With a state db, `resources.runtime_settings.fields` includes `subscriptions.auto_update`. `PATCH` with `{"subscriptions":{"auto_update":false}}` pauses automatic fetches while preserving subscription intervals, cached-node restore and manual refreshes. Without a db, an authenticated write returns `404 capability_not_supported`.

`auth.session_lifetime_seconds` is available in password mode. `PATCH` with `{"auth":{"session_lifetime_seconds":2592000}}` makes the next setup or login issue a 30-day session. The setting survives a restart; sessions do not.

`422 unsupported_value` applies to a recorder's `log.*`, `dns_log.*` or `flows.*` fields when configuration prohibits that recorder, `geodata` without a state db or geodata owner, and `auth` outside password mode. The full merge is validated before any store changes, and shrinking discards old records.

The capabilities advertise the bounds, not the current values: `logs.min_buffered_records`, `dns_log.min_records` and `flows.min_flows` are 64, and the `flows` capability reports the largest `max_flows` (1024) and `retention_seconds` (300). A patched `log.level` also replaces the console and log file filters, including one from `RUST_LOG` or `--debug`. Clash `/logs` keeps its per-request level.

Recorder overrides are memory-only. Every accepted explicit activation, including a no-op or committed-degraded activation, restores configured settings and the startup console and file filters. Recorder modes reset to `"auto"`. Rejected activation and provider/network refresh do not reset them.

When `resources.runtime_settings.log_level_if_match` is true, a client can restore a temporary log level without overwriting a newer one. Each successful `log.level` write returns a fresh `log.level_version` UUID, even for the same level. Other settings leave it unchanged; activation resets it to `null`. Send the UUID in double quotes as `If-Match` on a PATCH containing `log.level` and no `geodata`, `subscriptions` or `auth`. Strong tags match; `*` requires an existing override. A stale or weak tag returns `412 stale_revision`; malformed or inapplicable conditions return `400 invalid_request`. The settings response has no `ETag`.

The top-level recorder fields accept `"on"` to keep a permitted recorder on, `"off"` to force it off, or `"auto"` to follow the corresponding independent flow, log or DNS-log demand. Omitted fields remain unchanged. Null is rejected.

Configuration false prohibits recording, and a runtime request to pin that recorder on rejects the entire patch with `422 unsupported_value`.

GET and successful PATCH include readonly `recording`: `flows`, `logs` and `dns_log` each contain `{allowed, mode, active}`, where `mode` is `"auto"`, `"on"` or `"off"`. `events.active` reports event capture, and `grace_remaining_seconds` reports the remaining general attachment grace, not any of the independent flow, log or DNS-log diagnostic countdowns. It is zero while a general stream is open.

Settings reads renew none of these deadlines.

### Connection closing, mode and datapath lifecycle

`DELETE /connections/{connection_id}` accepts no body or query. It returns 204 only after the exact TCP owner has closed or the UDP view has retired with token, generation, backend and in-flight reply-delivery acknowledgement. Concurrent or repeated closes of the same still-tracked owner wait for the same real completion (`Pending`) and inherit its success or `Failed` result.

A closing or failed close is not reported as a fabricated gone state or 404. Absent IDs or captured owners replaced by another incarnation remain gone and return 404. Visible but non-closable owners return 409.

Unconfirmed retirement returns 503. Closing one shared XUDP view does not kill its carrier or siblings.

Bulk DELETE combines `type=all|tcp|udp`, `src` and `mac` by intersection. A MAC alone suffices. Without `type=tcp`, `type=udp`, `src` or `mac`, pass `all=true`. This never overrides a filter or permits malformed MACs. `detail` and `limit` are invalid. The server selects once and rejects more than 1000 matches, including non-closable rows, with 413 before closing anything.

Success returns `{closed,skipped}`. Vanished rows do not count as closed, and non-closable rows are skipped. A retirement failure returns 503 after every selected close has finished, with the `{closed,skipped}` counts in `error.details`.

Those owners stay closed. Repeating an optional `Idempotency-Key` re-evaluates current owners. Synchronous close has no operation replay ledger.

`GET /api/v1/x-honk/runtime/mode` returns `{mode,source,revision,writable,target}`. `source` is `config` or `runtime`. `target` is null or `{kind,id,name,available}` with a masked display name. `resources.x-honk.runtime_mode.available` indicates whether GET is available, and `writable` whether the engine can currently accept a change.

`PUT` accepts `mode` (`rule`, `direct` or `global`) and an optional `target`, for example `{"mode":"global","target":{"kind":"group","id":"<group_id>"}}`. Use `kind:"node"` with a node UUID. When `target` is omitted or null, Global retains a valid pin or, with no prior pin, selects the first group and then the first node if there are no groups. The backend publishes mode and target in one write. A failed write preserves both and their revision.

| Status | Meaning |
| --- | --- |
| 200 | GET or PUT succeeded. HEAD returns the GET headers. |
| 404 `capability_not_supported` | The mode owner has not been installed. |
| 409 `state_conflict` | A write conflicts with startup, draining, failure or shutdown. |
| 422 `unsupported_value` | The mode or target is unsupported, or Global has no usable target. |
| 503 `temporarily_unavailable` | The command channel is full or closed, flags are uninitialized, the datapath is unhealthy, or the backend write failed. |

With native enabled, a single in-memory owner holds the mode and typed target, including in builds without `clash-api`. When present, Clash reads and writes the same state. Startup uses `mode: "rule"`, `source: "config"` and `target: null`. An explicit activation, including a no-op, preserves the mode and rebinds a Global target by ID. If that ID no longer exists, the engine clears the target, returns to Rule, increments the revision and emits `runtime.updated`.

A failed mode publication before commit rejects activation. After routing commit it reports committed-degraded, retains the previous mode and source, and fences admission. Provider or network refresh preserves the mode; a missing Global target then fails closed rather than selecting a same-named replacement.

`must` and `block` remain final. With native disabled, the existing Clash default and cached mode behavior is unchanged.

`GET /datapath` and runtime's datapath summary use backend-owned observations of programs, hooks, routing and admission, not configured-interface guesses. The mock backend reports `disabled` and `none`. Real observations are partial, with unknown or null values for unverified facts and a separate datapath routing-generation identity.

Map capacity may be known while occupancy remains null. Attached hooks alone do not establish active admission, and `full_transparency` is never advertised.

`GET /datapath` returns `{observed_at,kind,state,visibility,ebpf,errors,x-honk}`. `ebpf` is null unless `kind` is `ebpf`; `x-honk.routing` is present only for `kind:"userspace"`. `detail=full` adds `ebpf.attachments` and `ebpf.maps`; the default `summary` omits them.

For `kind:"userspace"` (PacketUserspace), an unhealthy datapath or observation error yields `degraded`; otherwise closed admission yields `disabled`, open admission with a verified routing generation yields `active`, and incomplete evidence yields `unknown`. `GET /datapath` also supplies `x-honk.routing.{state,generation_id}`.

While plain Linux TUN runs, `GET /api/v1/datapath` includes `x-honk.tun.queues` in both views. Each of the 1–8 queues has a row with `queue_id` (0 through `queues - 1`), `udp_io_backend` (`epoll` by default, or `io_uring` when explicitly opted in via `HONK_UDP_IO_BACKEND=io_uring`), `epoll` wait counters and `direct_udp` submission and retry counters (nullable). Counters are decimal strings. Each owner samples at startup, at most once a second on active turns and at exit, without an idle timer. Stopping removes `x-honk.tun`; `x-honk.tun_write_pressure_drops` remains a separate decimal counter for TUN and bare TUN.

Only embedded bare TUN includes `x-honk.tcp_admission` in `GET /api/v1/datapath` (default, `summary` and `full`). `pre_accept_capacity_drops` counts new SYNs silently refused for capacity before SYN-ACK. `post_accept_budget_aborts` counts admitted flows aborted because a required local reservation failed. Both are cumulative `UInt64` decimal strings, without addresses or UIDs. Successful fallbacks count neither. `EmbeddedEngine::tcp_admission()` reads the same counters, which survive tunnel restarts on the same plane. When TUN or embedded bare TUN is active with `kind:"userspace"`, `x-honk.tun_write_pressure_drops` also reports cumulative `ENOBUFS`/`ENOMEM` TUN write drops as a `UInt64` decimal string.

| Field | Values |
| --- | --- |
| `kind` | `ebpf`, `userspace`, `mock`, `unknown` |
| `state` | `active`, `degraded`, `detached`, `disabled`, `unknown` |
| `visibility` | `partial` for `ebpf` and `userspace`, otherwise `none` |
| `ebpf` | `backend: "real"`, `programs`, `hooks`, `routing`, `health`, nullable `last_error`, `checked_at` |
| `ebpf.programs` | `loaded`, `not_loaded`, `error`, `unknown` |
| `ebpf.hooks` | `attached`, `detached`, `partially_attached`, `unknown` |
| `ebpf.routing` | `state` (`published`, `not_published`, `error`, `unknown`), nullable `generation_id` of the form `<instance>:datapath:<n>`, null `epoch` |
| `ebpf.health` | `healthy`, `degraded`, `unknown` |
| `ebpf.attachments[]` | `name`, `kind: "interface"`, `interface`, `direction` (`ingress` or `egress`), `state` (`attached`, `detached`, `error`, `unknown`) |
| `ebpf.maps` | `state` (`partial`, `error`, `unknown`) and `conn_state`: null or `{occupancy,capacity,occupancy_known}` |

`errors[]` is `{code,message}` with `code` one of `program_observation_failed`, `hook_observation_incomplete`, `routing_observation_failed`, `admission_observation_failed`, `map_observation_failed` and `observation_limit_reached`.

XDP publishes `x-honk.xdp` from the capture owner's latest observations. The summary view omits `queues` and `truncated`; `detail=full` includes every XDP field. Clash `GET /stats` exposes the same full projection as `xdp`. It is null until an XDP owner exists, including on TC/TUN deployments. The producer remains available independently of either HTTP feature. honk bounds each XDP projection to 64 KiB; `truncated: true` means only the first queues in admitted device/queue order fit, while `queue_count` retains the complete admitted count.

`cross_worker_handoffs` counts packet envelopes enqueued to another worker, not deliveries. `handoffs[destination][kind]` splits packets and L3 bytes by destination worker (`0 <= destination < W`; the source is not recorded) and kind (0: ingress requiring classification, 1: Endpoint). For compatibility, a one-worker capture also returns a zero row for destination 1. `packets` and `l3_bytes` count successful enqueues; `refused` and `refused_l3_bytes` count a full shared cell pool or a destination queue that did not accept the envelope. Counters exclude L2, driver metadata and local traffic. These count handoffs, not TCP application bytes or unique packets. Compare deltas only within the same capture. `dispatch_dropped` counts packets whose owner selection failed for lack of memory; a full destination queue counts in `handoffs` instead.

`handoff_edges[destination][kind]` splits refusals into `no_cell`, `mailbox_full` and `mailbox_closed` for each actual destination. `received` counts normal dequeues, not successful handling. `close_drained` counts envelopes discarded on close. Reconcile only when producers have stopped and mailboxes are empty: live counters and owner samples are not simultaneous.

`worker_edges[worker]` contains cumulative decimal strings from existing owner turns (readiness, at most once a second during service, and before normal close). GET does not refresh them.

- `ingress` separates local attempts, remote attempts and accepted enqueues by IP protocol. Fragments count before reassembly. RX and mailbox `WouldBlock` and `OutOfMemory` can overlap those attempts.
- `tx.control` and `tx.bulk` distinguish first emissions, producer publications, missing peers, port pressure and scope reservation failures. `idle` means the funded scalar pull found no packet. `burst_empty_or_short_cancelled` counts unused reserved frames, not bursts.
- `epoll` counts sleep aborts and actual sleep calls by earliest deadline, excluding nonblocking probes. `driver_due` means no time remained. A returned eventfd takes precedence over other ready descriptors.
- `direct_udp` sums local reactors or is null without one. `send_batches` and `submitted_packets` count batches and datagrams accepted by the socket, at syscall return for epoll and on successful completion for `io_uring`. Pending or failed sends do not count. `gso_batches` and `gso_packets` include only accepted multi-datagram `UDP_SEGMENT` sends. Plain sends after GSO refusal count only toward the send totals.

In full detail, `queues[].port` is null until sampled. `counters` distinguishes TX descriptors from published packets. `port.counters.rx_oversize_drops` is a decimal string counting complete, valid RX packets dropped above the physical MTU plus 22 bytes, once per packet, not per descriptor. `wakeups` splits RX and TX checks by call site, including flag hits, issued syscalls, gate suppressions and transient errors.

`ownership_dir_full`, `udp_reply_queue_full` and `remote_backpressure` report saturated TCP ownership admission, UDP reply admission and remote TCP buffer pressure respectively; a pressure event is not evidence of packet loss. `direct_attach_fallback` counts attempts to use Remote after a Direct attachment could not be made; `direct_attach_fallback_failed` is the subset that did not bind Remote. Both views use decimal strings. Handoff and Direct fallback counters saturate.

`dns_projection_state` distinguishes `disabled_by_config`, `inactive_no_domain_rules`, `staged_closed`, `active_tcp_udp`, `degraded_fallback` (with `dns_projection_reason`), and `closed`. `would_pass_dns` counts shadow decisions, not native traffic. `dns_projection_counters` contains `bank_id`, `inserted`, `memory_bytes`, `reclaim_errors`, `reclaimed`, `renewals`, `revocations`, `saturated`, `saturation_rotations`, `scanned` and `skipped` from the sampled bank; `revocations` counts policy withdrawals only, while `renewals` and `saturation_rotations` count expiry extensions and full-bank pressure rotations separately. honk exposes no domain or IP.

`notrack_observed` is a boolean in both views. Once true, it stays true for the capture lifetime, including reloads; it records an observed rule, not a rule hit or a projection fallback.

`dns_decisions` is a low-frequency sample of cumulative counters for this capture. `pass_dns_d1` counts first native authorizations; `pass_dns_d1_pending_retry` counts reauthorized packets before a conntrack match. Neither includes CT hits or proves delivery. `drop_native_pending_conflict` counts packets whose pending owner could not be reauthorized. `dns_native_pending_capped` is a refusal of a native slot, not a drop. `drop_hold_contention`, `drop_hold_unavailable`, and `hold_guard_release_failed` distinguish an unresolved same-key race, unavailable coordination resources, and failure to release an owned guard. `hold_insert_failed` counts drops after the pending hold table insert failed; for Host TCP, `host_direct_tcp_insert_failed` counts failed TCP ownership insertions. Counter values are decimal strings; null means no reading, not zero.
`hold_retire_failed` records failed pending cleanup or accounting independently of the current packet's CT verdict. A confirmed CT pass is not evidence that native credit was returned.

For XDP Host, `host_meta_insert_failed` counts refused Endpoint metadata publications. `host_direct_unrecorded` counts packets proved Direct that could not retain a new UDP hold because the table was full; it does not count successful connections. `host_late_packet` counts private TUN input rejected for a missing, invalid, future or more-than-30-second-old admission timestamp. It is not a TCP idle timeout or a NIC drop counter.

Each queue identifies its actual `namespace_cookie`, `attachment_generation`, `ifindex` and `queue_id`, actual `mode` (`copy` or `zerocopy`), `ring_capacity` and RX/control/bulk frame capacities. A physical queue can serve several logical realms. `sequence`, `attempted_at_unix_ms` and `last_success_at_unix_ms` identify sampling attempts and the latest successful socket read; timestamps are decimal Unix milliseconds, and all full-width integers are decimal strings. Sequence and read-error counts saturate. Queue `socket` contains the six raw cumulative XDP_STATISTICS counters: `rx_dropped`, `rx_invalid_descs`, `tx_invalid_descs`, `rx_ring_full`, `rx_fill_ring_empty_descs` and `tx_ring_empty_descs`. `rings` contains raw `producer`/`consumer` u32 indices for `rx`, `tx`, `fill` and `cq`; these wrap and are descriptor indices, not packet counts.

Sampling runs outside DEBUG filtering, at most once per second on existing owner turns, plus a final sample before normal socket close. There is no new idle timer: a quiet queue may retain an old observation. Socket and ring reads are sequential, not an atomic snapshot across counters, rings or queues. `socket_available: false` with null `socket` means unobserved or unavailable, never zero loss; after an attempted failure `socket_error` is `statistics_unavailable`, optional `socket_errno` preserves the numeric errno, and `socket_read_errors` increases even without an errno. `last_success_at_unix_ms` may remain older after failure, but stale successful counters are not returned as current data. Errors remain nonfatal. `rx_fill_ring_empty_descs` records kernel empty-FILL events, not a packet-loss rate; a populated current FILL ring does not disprove earlier starvation. Counters are neither summed into total loss nor converted to rates/deltas.

Lifecycle is `starting` until actual activation, then `active`, `closing` after capture admission closes, `closed` after socket teardown, or terminal `failed_retained` when failure retains capture ownership/UMEM. Terminal states freeze lifecycle; policy reload preserves the same attachment identity and counters. HTTP reads only project retained values: they do not sample sockets, advance sequence, reset counters or alter polling/admission. Diagnostic readers retain the observation's memory funding, without retaining a Port, FD or packet lease.

The optional [business-connection grace](./global.md#shutdown) does not permit detaching unfinished cleanup to claim success. Already-started blocking work is not cancelled by aborting an async wrapper: the StateTick maintenance owner warns after its nominal stop deadline and continues to join the actual SQLite work. Blocking credential KDF/database work and an already-started NSS lookup also retain their real join.

These exceptions can extend total shutdown beyond nominal per-stage or HTTP grace deadlines. See [control-plane ownership](../design/control-plane.md#native-observation-api).

## Enablement and authentication

The API server starts only when `experimental.clash_api.external_controller` is non-empty and the binary includes the default-on `clash-api` feature. The controller requires a numeric socket address such as `127.0.0.1:9090` or `[::1]:9090`, not a DNS hostname. A leading `:port` binds `0.0.0.0:port`.

An invalid address is logged and does not stop the engine.

When `experimental.clash_api.secret` is non-empty, API requests require:

```http
Authorization: Bearer <secret>
```

A WebSocket upgrade may instead pass `?token=<percent-encoded-secret>`. honk percent-decodes the token before exact comparison. Query-token authentication is limited to WebSocket upgrades.

The header must be exactly `Bearer ` followed by the secret, with that case and one space. On a WebSocket upgrade a nonempty `token` is checked instead of the header, so a wrong token fails even with a correct header. Failure returns `401 {"message":"Unauthorized"}`.

Ordinary HTTP requests use the Bearer header. An empty `secret` disables authentication. The `/ui` static tree is outside the API authentication layer.

The API has no TLS. Bind it to localhost or place a TLS reverse proxy in front of it, and set a strong `secret` when untrusted clients can reach the listener.

The Clash listener allows any CORS origin and has none of the native API's Host or Origin checks.

The shipped `config.dae` binds to `127.0.0.1:9090`. A non-loopback controller with an empty `secret` emits a startup warning but is still allowed. The warning and the allowance cover wildcard and assigned addresses, regardless of firewall configuration.

## Endpoint map

The table follows the router in `crates/honk-core/src/clash_api.rs`.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/` | Return the Clash hello document, or redirect a non-JSON client to `/ui/` when external UI hosting is enabled. |
| GET | `/version` | Return `honk <build-version>` (including the release tag, using the same build identity as the CLI) and Clash premium and meta capability flags. |
| GET | `/configs` | Return the current mode, the implemented Clash-compatible configuration snapshot, and safe active-generation diagnostics under `honk-diagnostics`. |
| PUT | `/configs` | Compatibility no-op; accepts the request and returns `204 No Content`. |
| PATCH | `/configs` | Set `mode` to `Rule`, `Global`, or `Direct`; matching is case-insensitive. |
| GET | `/proxies` | Return every node and group plus the synthetic `GLOBAL` selector. |
| GET | `/proxies/{name}` | Return one node, group, or `GLOBAL` selector. |
| PUT | `/proxies/{name}` | Select a direct member of a Selector group with `{"name":"member"}`; also mutates the synthetic `GLOBAL` selector. Automatic groups, including Score, reject writes. |
| GET | `/proxies/{name}/delay` | Run an on-demand proxied delay test against the caller's `?url=` for a node or group. Already-warm transports are reused; every cold reusable session or QUIC client is warmed in a throwaway runtime before timing. |
| GET | `/group/{name}/delay` | Test all group members against the caller's `?url=` with up to `URLTEST_MAX_CONCURRENT` (32) proxied dials, subject to the generation’s dial limit, returning successful member delays with the same timing semantics. |
| GET | `/rules` | Return one row per route. Simple matchers use native Clash rule types; compound, negated and `must` rules use `complex` with the full dae statement. |
| GET | `/connections` | Return a connection snapshot, or stream snapshots after a WebSocket upgrade. |
| DELETE | `/connections` | Close all tracked connections. |
| DELETE | `/connections/{id}` | Close one tracked connection. |
| GET | `/traffic` | Stream per-second traffic JSON over WebSocket or chunked JSON lines. |
| GET | `/memory` | Stream process RSS JSON over WebSocket or chunked JSON lines. |
| GET | `/stats` | Return the userspace outbound, ready-pool, warm-resource, Score selection-reason, and UDP snapshot documented below. |
| GET | `/logs` | Stream tracing events over WebSocket or chunked JSON lines from one shared 256-slot broadcast queue; `?level=` defaults to `info`. |
| GET | `/dns/query` | Resolve `?name=` through honk DNS and return DoH-style JSON; `?type=` defaults to `A`. |
| POST | `/cache/fakeip/flush` | Compatibility no-op returning 204; no FakeIP mappings are persisted to flush. |
| POST | `/cache/dns/flush` | Flush the live DNS cache and its persisted DNS state. |
| GET | `/providers/proxies` | Expose non-empty groups as Clash proxy providers. Each provider is a group, not a subscription; subscription state is under [Provider observations and refresh](#provider-observations-and-refresh). |
| GET | `/providers/rules` | Return the current stub document `{"providers":[]}`. |
| GET | `/ui`, `/ui/*` | Redirect `/ui` to `/ui/` and serve the configured external UI directory. |

`/traffic`, `/memory` and `/logs` send one JSON document per line for a plain HTTP GET. `/logs` installs dynamic tracing interest only while subscribers exist. With no subscribers, the Clash tracing layer does not format events.

Each subscriber's level filter runs after the shared queue. Lagged clients skip overwritten events without a gap marker.

`GET /` returns `{"hello":"clash"}`, or a 302 to `/ui/` when external UI is enabled and `Accept` does not contain `application/json`; `/ui` redirects with 301. `GET /version` returns:

```json
{"version":"honk <build-version>","premium":true,"meta":true}
```

`GET /configs` also returns `mode-list: ["Rule","Global","Direct"]`, `port`, `socks-port` and `mixed-port` of 0, `allow-lan: false`, `bind-address: "*"` and the configured `log-level`. Without `datapath.tun`, `ipv6` is true and `tun` is `{"enable":false}`. With TUN, `ipv6` is true only when `address6` is configured, and `tun` is `{"enable":true,"device":"<name>","mtu":<mtu>,"stack":"honk"}`; these fields report accepted configuration, not runtime health.

`GET /proxies` returns `{"proxies":{"<name>":<document>}}`; `GET /proxies/{name}` returns one document. A node document has `name`, `type`, `udp: true`, `alive` and `history`. A group document has `name`, `type`, member names in `all`, its TCP choice in `now` and `history`; Score adds `scoreVerification`. `GLOBAL` has `type: "selector"`, `all` and `now` but no `history`.

Node `type` is `Shadowsocks`, `Trojan`, `Vmess`, `Vless`, `Socks5`, `Hysteria2`, `Tuic`, `Juicity`, `AnyTLS`, `WireGuard`, `Chain`, `Direct` or `Reject` (for `block`). Group `type` is `selector`, `url_test`, `load_balance` or `fallback`; Score reports `url_test`. A `history` entry is `{time,delay}` from the latest real TCP IPv4 measurement.

`alive` is true if any measured TCP address family is alive or neither has a result yet. An unmeasured family cannot mask a failure. A dead node can still have `history`. Each node uses its own ID, including `Chain` (not a vote across hops), `Direct` and `Reject`. Built-in direct and block failures do not mark them dead. Provider entries use their representative leaf. Groups and `GLOBAL` omit `alive`.

`GET /rules` returns `{"rules":[{"type","payload","proxy"}]}`, built from the configured routing rules, without native rule IDs or a fallback row.

`GET /connections` returns `{downloadTotal,uploadTotal,connections,memory}`. The totals sum the current rows, and `memory` is process RSS in bytes. A row is `{id,metadata,upload,download,start,chains,rule,rulePayload}`. `metadata` has `network`, `type`, `sourceIP`, `destinationIP`, `sourcePort` and `destinationPort` as strings, `host`, `dnsMode: "normal"`, `process` and `processPath`; unknown values are `""`. `chains` runs from the dialed node back to the rule's target: the node, then each group it was selected through. A [proxy chain](./nodes.md#proxy-chains) node is preceded by its hops, exit first. A route through a group [`exit`](./groups.md#exit) lists its hops the same way, from the outermost exit back to the leaf.

On a WebSocket, `?interval=` sets the push period in milliseconds (default 1000), rounded up to 100, 200, 500, 1000, 2000, 5000, 10000, 30000 or 60000 and capped at 60000.

`DELETE /connections/{id}` returns 204 when the connection is closed or unknown, 409 when it cannot be closed, and 503 when closing fails. `DELETE /connections` returns 204, or 503 if any close failed. Neither has a body.

`/traffic` frames are `{"up":<bytes>,"down":<bytes>}`, the bytes since the previous frame. `/memory` frames are `{"inuse":<rss-bytes>,"oslimit":0}`; `inuse` is 0 when RSS cannot be read.

`/logs?level=` accepts `trace`, `debug`, `info`, `warn`, `warning` or `error` in any case. Another value returns `400 {"message":"invalid log level"}`. Frames are `{"type":"<level>","payload":"<text>"}`.

`GET /dns/query` takes `name` and `type` (`A`, `NS`, `CNAME`, `SOA`, `PTR`, `MX`, `TXT`, `AAAA`, `SRV`, `SVCB`, `HTTPS`, `CAA` in any case, or a number). A missing name or invalid type returns 400. The response is DoH JSON with numeric types:

```json
{"Status":0,"Question":[{"name":"example.com","type":1}],"Answer":[{"name":"example.com.","type":1,"TTL":60,"data":"192.0.2.1"}]}
```

A resolution failure returns 200 with `Status: 2` and an empty `Answer`.

`GET /providers/proxies` returns `{"providers":{"<group>":{"name","type":"Proxy","vehicleType":"Compatible","updatedAt":null,"proxies":[...]}}}`, each proxy a node document.

### Diagnostics in `/configs`

`GET /configs` preserves the existing Clash fields and adds `honk-diagnostics`. Settings and diagnostics are read from one committed configuration snapshot. Startup publishes only admitted file and subscription diagnostics. Failed reloads and rejected subscription refreshes leave the active list unchanged; there is no last-failed-attempt cache.

A successful reload with unchanged effective settings can replace diagnostics without advancing the generation. An authorized, admitted provider refresh replaces only that provider's diagnostics, even when its nodes are unchanged; static-file and other-provider diagnostics remain.

Library callers pass `DiagnosticBuckets` to `ControlPlane::reload_runtime_config(config, diagnostics)`, keeping static and provider-body diagnostics separate. Programmatic inputs without diagnostics use `DiagnosticBuckets::default()`. `merge_subscription_nodes(provider, nodes, diagnostics)` accepts that provider's diagnostic vector, including for admitted providers without worker declarations.

Full configuration replacement moves the complete candidate provenance into place, while provider replacement affects only that provider. SIGHUP retains the buckets of provider bodies actually retained by rebasing. Generated topology and ECS updates preserve source provenance.

All changes publish under the existing configuration write barrier, acquiring the diagnostics lock only after the configuration lock.

Full-replacement provider buckets must have unique UUIDs. Duplicate UUIDs reject the entire reload before publication, including when the effective configuration is unchanged. The active configuration and diagnostics remain intact.

| Field | Meaning |
| --- | --- |
| `honk-diagnostics.generation` | Active configuration generation; startup begins at `0`. |
| `honk-diagnostics.sources` | Metadata-only source rows referenced by retained diagnostics or their parents. |
| `sources[].id` | Opaque numeric source ID used by `diagnostics[].source` in this snapshot. |
| `sources[].ordinal` | Original zero-based ordinal within the attempt-local source table. |
| `sources[].parent` | Opaque `id` of the parent source, or `null` for a root source. |
| `honk-diagnostics.diagnostics` | Safe diagnostics retained for the active configuration and admitted providers. |
| `diagnostics[].code` | Stable diagnostic code. |
| `diagnostics[].severity` | Lower-case severity: `info`, `warning`, or `error`. |
| `diagnostics[].source` | Opaque `sources[].id`. |
| `diagnostics[].span` | Zero-based byte range `{start, end}` with exclusive `end`, or `null` when unavailable. |
| `diagnostics[].line` | Optional physical line number, or `null`. |
| `diagnostics[].byte_column` | Optional byte column, or `null`. |
| `diagnostics[].setting` | Fixed schema path with original sequence ordinals; it never contains operator-supplied names. |
| `diagnostics[].value` | Safe value representation; private values are redacted. |
| `diagnostics[].message` | Static diagnostic message. |
| `diagnostics[].entry_index` | Optional original entry ordinal, or `null`. |
| `diagnostics[].related_indices` | Related original entry ordinals. |
| `diagnostics[].terminal` | Whether this diagnostic represents the terminal failure. |

The generation matches the active DNS runtime generation. Source IDs are snapshot-local, not filesystem identifiers. Sources are ordered static-file first, then providers in configured declaration order, followed by admitted non-worker providers in retained bucket order. Each source table keeps its original order; only referenced sources and their ancestors are included. Paths, raw input, credentials and provider names or IDs are never exported.

### Delay measurement

The caller selects the test URL with `?url=`. A group request fans out to at most `URLTEST_MAX_CONCURRENT` (10) proxied measurements at once.

Both delay routes accept `timeout` in milliseconds. An omitted value or 0 means 15000. Example: `GET /proxies/edge/delay?url=https%3A%2F%2Fexample.com%2Fgenerate_204&timeout=5000`.

Delay tests use the canonical HTTP check-target decoder:

- HEAD preserves the raw path and query, including dot segments and query-only `/?query`.
- Authority omits credentials and default ports.
- Fragments are never sent.

Delay tests use the same HTTP implementation as periodic health checks. They report the second request's warm-path RTT, excluding proxy dial, target TLS and the first request. HTTPS verifies certificates, negotiates HTTP/2 or HTTP/1.1, and disables server push.

Both final responses must have valid decoded 200–499 statuses. A measured-round transport failure or timeout can fall back to the validated first sample. HTTP/1 partial responses never fall back, including on timeout, while graceful HTTP/2 GOAWAY can.

HTTP/1 informational and final response heads share a 16 KiB per-round cap. HTTP/2 response header lists also have a 16 KiB cap. Session warm-up, dial, target TLS, HTTP/2 startup and each request have separate timeout budgets.

For ordinary nodes with reusable transports, a cold generation probe uses a guarded temporary runtime that closes afterward. Clash delay tests and periodic HTTP checks use the admitted live chain runtime for chain nodes, as does legacy generation URLTest. These paths can reuse a session on the physical first hop. HTTP/2 drivers are released on completion or cancellation, so group scans retain no new temporary runtime per tested node. See [native probe ownership](#bounded-probes).

A measurement admitted before reload can still return its result. Registered nodes update health history only while their registration and physical dial path still match. A successful `/proxies/{name}/delay` test of an unregistered ordinary node updates only its Clash display history, not health or Score. The sample and pending tests survive unrelated reloads while the same physical node remains continuously unregistered. Failures return `503` for a single node and are omitted from group results. Manual test failures do not advance real-dial failure streaks.

`/proxies/{name}/delay` returns `{"delay":12}`. `/group/{name}/delay` returns `{"<member>":12,...}`. Delays are milliseconds, capped at 65535. Either route can reselect a URLTest group only while its original group manager is still current.

On-demand delay measurements are neither business outcomes nor comparable Score probe waves.

Both delay routes retain admitted jobs through measurement cleanup even if the HTTP client disconnects. Owner-admission `503` responses distinguish exhausted capacity, stopped checks and failed workers. A QUIC probe timeout or normal close linger is a measurement result, not a failed health owner. The probe drives the handshake and bounded close on the caller's task; the grace period does not enter the measured latency.

Actual owned-worker failure still closes health admission.

### Score group representation

Clash presents Score as automatic `type: "url_test"`. `all` contains direct member tags, `now` uses the aggregate TCP choice, and `PUT /proxies/{name}` is rejected. The Native Score detail fields are not added here or to `/stats`; `/connections` keeps its existing destination metadata.

## Mode and selector mutations

`PATCH /configs` reads the body as JSON whatever the `Content-Type`, and acts only on a string `mode`. A body without one returns 204 and changes nothing. Invalid JSON or an unknown mode returns 400, and a failed mode change returns 500 or 503. For example:

```json
{"mode":"Global"}
```

The mode update goes through `DatapathFlagsHandle`, the sole serialized writer for shared mode and `DATAPATH_FLAGS_MAP`. Updates compose with reload's NFQUEUE fence, reopen and disable rather than republishing stale readiness. Rule-derived bits belong to the immutable routing descriptor.

Mode is cached only when native is disabled. With native enabled, both APIs use the [same transient mode contract](#connection-closing-mode-and-datapath-lifecycle).

`PUT /proxies/{name}` accepts the body regardless of `Content-Type`. For a configured Selector, the target must be a direct member tag, not a leaf reachable only through a nested group. It validates and writes both TCP and UDP choices together.

GET displays TCP. Changed choices invoke per-network persistence and warm callbacks. Selector choices persist when the state cache is available, unless `experimental.cache_file.enabled` is explicitly false.

Omitting the setting retains persistence. With `interrupt_connections`, the control owner closes captured affected transports and waits for confirmation rather than removing tracker rows. Writing unchanged choices causes no interruption.

URLTest, LoadBalance, Fallback and Score reject manual selection.

`GLOBAL` is synthetic, but every `all` member is a concrete configured group or node with a top-level proxy document. `PUT /proxies/GLOBAL` accepts a member name through the same flags owner. With native disabled, the cache stores it under the `GLOBAL` selector key and unresolved display selections fall back to the first member.

With native enabled, writes resolve a stable identity and do not persist. Removing that target makes global routing fail closed, even if the legacy display projection shows another first member.

## External UI hosting

Set `experimental.clash_api.external_ui` to serve a static dashboard directory. If the directory is missing or empty, honk starts a background ZIP download. Startup does not wait, and the static route returns `404` until files are available.

`assets.ui.url` replaces the built-in zashboard URL, while `HONK_UI_DOWNLOAD_URL` remains the highest-precedence override.

Every download hop accepts only HTTP(S), with at most five redirects and a 128 MiB limit on the downloaded ZIP body. Extraction accepts at most 128 MiB and 10,000 entries. Downloads allow HTTPS-to-HTTP redirects and IP-literal hosts. Each hop follows routing or the effective route from `assets.ui.route` then `assets.route`.

`assets.ui.route` overrides `assets.route` for the initial request and redirects. `direct` uses the direct HTTP client. A group forces its selected outbound leaf.

With no configured route, each URL follows honk's traffic routing decision:

| Result | Download path |
| --- | --- |
| `direct` | Direct HTTP client |
| `block` | Abort |
| Proxy | Selected outbound leaf |

Each direct or proxied HTTP exchange reports the real host and IP to its traversed Score groups. The same report carries the port, setup, first response, bytes and terminal outcome. Paths that traverse no Score group create no score reporter or cell.

Setup is recorded after connection and TLS preparation and before sending the HTTP request. First response still requires the real response. Shared HTTP errors preserve their original typed causes: target failures remain target-scoped, while typed carrier failures keep node attribution even after setup.

Download or extraction failures are logged and do not stop the engine.

## `GET /stats`

`GET /stats` is a userspace snapshot. It is not the eBPF `OUTBOUND_STATS` map and does not expose its packet counters. The fixed DNS, TCP, UDP and NFQUEUE schemas create no dynamic per-node labels.

```text
{
  outbounds: [{ name, totalConns, activeConns, upload, download, errors }],
  xdp: null | { state, state_changed_at_unix_ms, queue_count, cross_worker_handoffs, handoffs, handoff_edges, worker_edges, dispatch_dropped, notrack_observed, ownership_dir_full, udp_reply_queue_full, remote_backpressure, direct_attach_fallback, direct_attach_fallback_failed, dns_projection_state, dns_projection_reason, would_pass_dns, dns_decisions, dns_projection_counters, truncated, queues },
  pool: { readyHits, readyMisses, entries },
  dns: {
    exchange_budget_exceeded, parallel_loser_cancelled, fallback_hedged,
    persistence_oversize_dropped, swr_refresh_dropped, swr_refresh_failed,
    node_host_lookup_failed, cache_bypassed, projection_suppressed,
    socketAdmission: { refused, timeouts },
    proxyAdmission: { timeouts },
    pressure: { retiredUdpPools, retiredTransports }
  },
  quic: {
    activeConnections, srttUs, cwndBytes, flowReceivedBytes, flowSentBytes,
    receiveWindowBytes, receiveWindowAvailableBytes, streamReceiveWindowBytes,
    sendWindowBytes, sendWindowAvailableBytes, lossRatePpm, sentPackets,
    ackFrames, lostPackets,
    sentPlpmtudProbes, lostPlpmtudProbes, currentMtu, blackHoles,
    congestionEvents, txBytes, rxBytes, txDatagrams, rxDatagrams, txIos, rxIos,
    transportTxWouldBlock, transportTxDrops, transportRxDrops, sessionRxDrops,
    sendTimeouts, pathStalls
  },
  warm: {
    nodes: { preconnect, health, udp, selector, traffic },
    sessions: { anytls, vless, tuic, juicity, hysteria2 }
  },
  tcp: {
    activeFlows, limit, capacity: { rejected }
  },
  score: {
    groups: [{ name, tcp: R, udp: R, verification: { tcp: V, udp: V }, budget: { tcp: B, udp: B } }],
    businessStarts,
    cache: {
      exactCells, aggregateCells, exactEvictions, aggregateEvictions,
      comparisonCells, comparisonLogicalBytes, comparisonLogicalCapacity,
      comparisonEvictions, comparisonExpired, comparisonRejected
    }
  },
  udp: {
    endpoint: { hits, misses },
    latency: {
      route: H, dial: H, replyReady: H, firstSend: H, firstReply: H
    },
    capacity: { rejected },
    slowPermit: { accepted, rejected, closed },
    queue: { accepted, full, flowFull, globalPayloadFull, closed },
    firstSend: { failures },
    stagger: { attempts, winners, cancellations },
    warm: { attempts, successes, failures },
    nfqueue: {
      received, activeFlows, kernelQueueDepth, kernelStatsAvailable,
      kernelStatsReadErrors, kernelDropped, kernelUserDropped, heldPackets,
      heldPeak, socketReceiveBufferBytes, actorQueueFull, correlatorFull,
      actorQueueDepth, actorQueuedBytes, actorOldestAgeNanos, directAccepted,
      proxyCopied, proxyDropped, block, cancel, drop, tokenMismatch,
      tokenExhaustion, tokenRollovers, verdictErrors, receiptToVerdict: H
    }
  }
}
H = { count, sumNanos, buckets }  // buckets has 64 fixed log2 slots
R = {
  coldExplore, periodicExplore, reliabilityWinner, performanceWinner,
  incumbentHeld, insufficientEvidenceHeld, directionalTradeoffHeld, incumbentIneligible,
  freshFailureBypass, deadFiltered, ordinarySwitch, switchFlap,
  failStreakExcluded, exploreBackedOff, carrierPressure, carrierRttPressure,
  carrierLossPressure, carrierValidation
} // every R value is a u64 count
V = { provisionalSelections, usableSelections, validationSelections }
B = { businessStarts, sources: { cold, periodic, recovery }, trialStarts,
      reserved, spent, budgetBlocked, inFlightBlocked, refunded, expired,
      coldAllowance, coldAvailable, earnedAvailable, earningPeriod, scopes,
      trialSuccess, trialFailure, trialCancelled, trialSetupHistogram,
      trialSetupMillis, trialElapsedMillis }
```

### DNS fields

All `dns` fields are process-lifetime `u64` event counters shared across active and retired generations. A reload does not reset them. Fields are sampled independently, so one snapshot does not imply cross-counter coherence. Clash `/stats` exposes process totals; native `GET /api/v1/x-honk/dns/stats` reports instance-relative deltas.

| Field | Meaning |
| --- | --- |
| `socketAdmission.refused` | Endpoint network bootstrap refused because the whole DNS socket partition is smaller than the two credits it needs. |
| `socketAdmission.timeouts` | Mandatory physical socket admission calls that return because their admission deadline expires. |
| `proxyAdmission.timeouts` | Mandatory proxy stream or non-raw packet preparation admission calls that return because their admission deadline expires. |
| `pressure.retiredUdpPools` | Idle UDP socket pools selected for pressure retirement, once per detached pool. |
| `pressure.retiredTransports` | Idle TCP, TLS, HTTP/2 or QUIC transport pools first selected for pressure retirement; resuming retained teardown does not count again. |
| `exchange_budget_exceeded` | Attempt refused by the shared 12-exchange budget. |
| `parallel_loser_cancelled` | Started parallel loser cancelled, excluding completed or unstarted lanes. |
| `fallback_hedged` | Fallback hedge actually dispatched, excluding ineligible previews. |
| `persistence_oversize_dropped` | One persistence row over 4 KiB, before or after encoding. |
| `swr_refresh_dropped` | Refresh admission refused. |
| `swr_refresh_failed` | Admitted refresh execution failed. |
| `node_host_lookup_failed` | An authoritative, claimed node-host lookup failed. |
| `cache_bypassed` | Resolution bypassed the answer cache. |
| `projection_suppressed` | Projection disabled for an otherwise effective routing update. Ordinary retain is not counted. |

`socketAdmission.refused` and `socketAdmission.timeouts` are disjoint. Initial contention, optional UDP shard-growth misses and caller cancellation do not count as admission failures. Counters advance at admission, not once per singleflight follower or client reply. Pressure counters describe selected resources, not queries, drops or descriptors already released. One transport pool may own multiple sockets. DNS admission failure may render as `SERVFAIL`, independently of singleflight `REFUSED`. Existing throttled failure logging is unchanged.

### TCP fields

| Field | Meaning |
| --- | --- |
| `activeFlows` | Accepted transparent TCP flows currently holding an admission permit. |
| `limit` | Current process-wide TCP-flow admission ceiling; it starts at the descriptor-derived floor and scales with idle descriptor headroom. |
| `capacity.rejected` | Monotonic count of accept-loop iterations that waited for a permit because the TCP budget was full; accepted sockets remain in the kernel backlog rather than being dropped. |

### QUIC fields

| QUIC field | Meaning |
| --- | --- |
| `srttUs`, `cwndBytes`, `currentMtu` | Average across active connections; zero when none are active |
| `receiveWindowBytes`, `receiveWindowAvailableBytes`, `streamReceiveWindowBytes` | Average across active connections; zero when none are active |
| `sendWindowBytes`, `sendWindowAvailableBytes` | Cumulative peer-advertised connection credit and its unused portion, respectively. Both are averages across active connections, or zero when none are active. |
| `flowReceivedBytes` | Stream bytes released from receive flow-control accounting, including discarded data, not just application reads. |
| `flowSentBytes` | Stream bytes accounted as accepted for sending, not acknowledged by the peer. Cancelling unsent data can reduce the count. |

The byte counters include completed pooled connections, as do the packet, UDP-byte, I/O, loss, black-hole and congestion counters.

Pooled TUIC, Juicity and Hysteria2 connections sample flow-control state once per second. Only the connection and stream receive floors are adaptive. The receive-rate EWMA estimates BDP from changes in the connection's receive byte accounting, giving a new sample 10% weight after initialization.

| Window-growth input | Effect |
| --- | --- |
| Positive receive progress, RTT of at least 80 ms, and estimated BDP near the current connection receive window | Count a qualifying connection sample. Three are required for a promotion toward `2 × BDP`. |
| Peer `DATA_BLOCKED` | Count a qualifying connection sample without the RTT gate. On promotion the target is the larger of the usual BDP-based target and twice the current connection receive window, since the blocked window may suppress the estimated rate. |
| Peer `STREAM_DATA_BLOCKED` | Target twice the current stream receive window without a three-sample requirement. Aggregate connection throughput cannot identify a single stream's demand. |
| Zero receive progress without new `DATA_BLOCKED` | Preserve, but do not advance, a connection streak only while RTT and BDP still qualify and receive credit remains pressured. |

Each receive floor has its own five-minute promotion cooldown. Automatic promotions stop at 32 MiB without lowering larger explicit configurations. The floors apply to the live connection and to active and future streams without reconnecting.

honk never shrinks a learned window because application demand is low. It never changes congestion control on a live connection.

| Counter | Meaning |
| --- | --- |
| `ackFrames` | Received ACK frames, a path-progress signal. Duplicate frames may count more than once. |
| `lossRatePpm` | Loss rate excluding PLPMTUD probes; denominator `sentPackets - sentPlpmtudProbes` |
| `lostPackets` | Packet losses excluding PLPMTUD probes |
| `sentPlpmtudProbes`, `lostPlpmtudProbes` | Separate PLPMTUD probe counters |
| `txIos`, `rxIos` | I/O counts exposing batching efficiency |
| `transportTxWouldBlock` | Retained compatibility field; there is no intermediate transmit queue |
| `transportTxDrops` | Datagrams intentionally discarded after the proxied transport reports congestion or timeout |
| `transportRxDrops` | Retained compatibility field; the driver receives directly from the transport |
| `sessionRxDrops` | Datagrams dropped because a TUIC or Hysteria2 session receive queue was full |
| `sendTimeouts` | UDP sends on a metrics-enabled connection whose deadline expired while still admitted into that connection's current no-ACK wait |
| `pathStalls` | Shared QUIC connections retired by the path watchdog after a full no-ACK grace |

`sendTimeouts` is a congestion diagnostic, not a count of all timeouts, node failures or recoveries. `pathStalls` counts neither packet loss, affected flows nor recoveries. Both are process-lifetime totals.

### Score selection-reason fields

`/stats.score.groups` reports TCP and UDP counters by group. `ordinarySwitch` counts a model switch away from an existing winner; the first selection does not count. `switchFlap` remains a compatibility counter, not a switching rule. `deadFiltered` and `failStreakExcluded` concern candidates, not independent business failures. Admitted carrier pressure can accelerate a probe comparison without counting as a failed flow. Reads do not increment counters.

### Score verification

`scoreVerification` is a read-only compatibility view in `/proxies` and `/proxies/{name}`. It retains `objective`, `scope` and separate TCP/UDP results. `selected` is the ordinary aggregate choice or `null`; `state` reflects whether the selected leaf has recorded a reply. `coverage` is `{scope, candidates, evaluated, unevaluated, pending}`, with `scope` equal to `bounded` or `all`. `network` is `tcp` or `udp`, `healthFamily` is always `ipv4`, `targetFamily` is always null, and `targetSpecific` is always false. `challengers` is empty.

When all evaluated hot candidates are in circuit-breaker backoff, `selected` is `null` and `coverage` retains the actual `candidates` and `evaluated` counts. In this case `nextAction` is `backoff`, `question` is `recovery` and `waitReason` is `backoff`; otherwise all three are `none`. Reading this view neither schedules work nor certifies an optimal path.

### Score work budget and observed costs

The wire keys remain compatible. `businessStarts` counts unique original admissions at the root, or starts in the named group/network; a continuation in a shard contributes to `sources.recovery`. Do not sum nested groups as unique flows. Optional-trial credit, spend, comparison-store and cost fields remain zero under v2; no budget buys challenger traffic. The exact-cache counts describe bounded target avoidance, not exported target identities.

### Outbound and ready-pool fields

| Field | Meaning |
| --- | --- |
| `outbounds[].name` | Outbound name. |
| `outbounds[].totalConns` | Connections started through the outbound. |
| `outbounds[].activeConns` | Connections currently open through the outbound. |
| `outbounds[].upload` | Userspace bytes from client to proxy. |
| `outbounds[].download` | Userspace bytes from proxy to client. |
| `outbounds[].errors` | Failed connection attempts attributed to the outbound. |
| `pool.readyHits` | Ready bare-connection pool hits. |
| `pool.readyMisses` | Ready bare-connection pool misses. |
| `pool.entries` | Current ready bare-connection entries. |

### Histogram format

Each `H` is `{count, sumNanos, buckets}`. `count` is the number of observations and `sumNanos` is their nanosecond sum. `buckets` is a 64-element array of non-cumulative counts: slot $n$ covers $2^n$ through $2^{n+1}-1$ ns, slot 0 also includes zero, and the final slot saturates at `u64::MAX`.

### UDP fields

| Field | Meaning |
| --- | --- |
| `endpoint.hits` | Packets handled by an already-established UDP endpoint fast path. |
| `endpoint.misses` | Cold-flow endpoint lookup misses. |
| `latency.route` | Cold route-selection latency. |
| `latency.dial` | Cold UDP dial-attempt latency. |
| `latency.replyReady` | Synchronous reply-socket preparation before endpoint-driver commit. |
| `latency.firstSend` | First-send attempt latency. |
| `latency.firstReply` | Time until the first reply is successfully reinjected to the client. |
| `capacity.rejected` | Exact endpoint-capacity reservation rejections. |
| `slowPermit.accepted` | Admissions into the active UDP slow path. |
| `slowPermit.rejected` | Slow-path admissions rejected because the shared connection semaphore is full. |
| `slowPermit.closed` | Slow-path admissions rejected while the generation is draining. |
| `queue.accepted` | Packets admitted to a bounded endpoint-driver queue. |
| `queue.full` | Aggregate retained-queue drop-newest events. |
| `queue.flowFull` | Drop-newest events caused by one flow's packet-slot bound. |
| `queue.globalPayloadFull` | Drop-newest events caused by the global retained-payload byte bound. |
| `queue.closed` | Queue attempts against a closing or closed endpoint driver. |
| `firstSend.failures` | First-send errors or timeouts; both are treated as ambiguous sends. |
| `stagger.attempts` | Cold URLTest speculative preparation attempts started. |
| `stagger.winners` | First eligible staggered preparations that succeeded. |
| `stagger.cancellations` | Started speculative preparations cancelled after another candidate won. |
| `warm.attempts` | Generation-owned UDP warm dispatches started. |
| `warm.successes` | Warm dispatches returning `Ready`. |
| `warm.failures` | True warm failures while the generation remains live. `NotApplicable` is neutral. |

`queue` measures the endpoint-driver queue. It is distinct from `slowPermit`, which measures admission to the UDP slow path.

### NFQUEUE fields

| Field | Meaning |
| --- | --- |
| `received` | Packets delivered by the NFQUEUE listener. |
| `activeFlows` | Current flow cells owned by the pending-verdict correlator. |
| `kernelQueueDepth` | Current queued packet count for the active kernel queue instance. |
| `kernelStatsAvailable` | Whether the latest kernel queue-statistics read succeeded. |
| `kernelStatsReadErrors` | Cumulative kernel queue-statistics read failures. |
| `kernelDropped` | Packets dropped because the kernel NFQUEUE reached its queue limit, accumulated for the process lifetime across hard queue rebinds. |
| `kernelUserDropped` | Packets dropped while the kernel delivered NFQUEUE messages to userspace, accumulated for the process lifetime across hard queue rebinds. |
| `heldPackets` | Current delivered packets whose verdict guards remain held. |
| `heldPeak` | Peak simultaneous held verdict guards reported by the queue service. |
| `socketReceiveBufferBytes` | Effective netlink socket receive-buffer size. |
| `actorQueueFull` | Packets dropped fail-closed because the bounded ingest actor queue was full. |
| `correlatorFull` | Packets dropped at either hard correlator limit: 4,096 flow cells or 64 retained verdicts per flow. |
| `actorQueueDepth` | Current ingest actor queue entries. |
| `actorQueuedBytes` | Current payload bytes retained in the ingest actor queue. |
| `actorOldestAgeNanos` | Age in nanoseconds of the oldest current ingest actor item. |
| `directAccepted` | Successful marked `NF_ACCEPT` verdicts for direct decisions. |
| `proxyCopied` | Payload ownership transfers into the canonical UDP initializer. |
| `proxyDropped` | Successful original-packet `NF_DROP` verdicts for proxy decisions. |
| `block` | Successful policy-block drop verdicts. |
| `cancel` | Successful cancellation drop verdicts. |
| `drop` | Other successful fail-closed drop verdicts. |
| `tokenMismatch` | Stale or mismatched decision-token or flow-identity events. |
| `tokenExhaustion` | Observations that the persistent decision-token allocator is exhausted. |
| `tokenRollovers` | Successful exhausted-token generation rotations. |
| `verdictErrors` | Failed `NF_ACCEPT` or `NF_DROP` operations. |
| `receiptToVerdict` | Histogram from listener receipt to a successful terminal verdict; it is not kernel queue residence time. |

A one-second sampler reads the owned kernel queue independently of packet dispatch. After a failed read, the previous `kernelQueueDepth`, `kernelDropped` and `kernelUserDropped` remain visible, while local held-packet and receive-buffer gauges continue to refresh.

### Warm-resource fields

| Field | Meaning |
| --- | --- |
| `warm.nodes.preconnect` | Warm nodes attributed to startup bare-TCP preconnect. |
| `warm.nodes.health` | Warm nodes observed during health probing. |
| `warm.nodes.udp` | Warm nodes attributed to the UDP warm coordinator. |
| `warm.nodes.selector` | Warm nodes retained as configured Selector leaves. |
| `warm.nodes.traffic` | Warm nodes with no explicit attribution mark, therefore attributed to traffic. |
| `warm.sessions.anytls` | Retained AnyTLS pool sessions. |
| `warm.sessions.vless` | Retained VLESS pool sessions. |
| `warm.sessions.tuic` | Occupied TUIC client slots. |
| `warm.sessions.juicity` | Occupied Juicity client slots. |
| `warm.sessions.hysteria2` | Occupied Hysteria2 client slots. |

A node may count under several explicit reasons. The gauges follow the current runtime generation, so drained resources disappear from the next snapshot.

## Related docs

- [Experimental configuration](./experimental.md)
- [NFQUEUE design](../design/nfqueue.md)
- [Control-plane design](../design/control-plane.md)
