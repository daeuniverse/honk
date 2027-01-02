# AGENTS.md — honk

Agent guide to understanding, building, testing, and modifying honk.

A rule is in force only while it is in context: re-read this file and the routed rules file when a conversation grows long or context is trimmed. Claims rest on current code and command output, not on memory or resemblance.

<!-- task-routing:start -->
## Task routing

| Doing | Read first |
|---|---|
| any change | this file; also `.agents/skills/honk-change/SKILL.md` (the loop every PR here follows) |
| honk-config, honk-tool, `doc/*/reference`, `dialect.md`, or a core/outbound consumer of `Config`, `Node`, `derive_id`, group filters, DNS routing | `.agents/rules/configuration.md`; skill [`honk-config-change`](.agents/skills/honk-config-change/SKILL.md) |
| outbound protocols and transports (gRPC, XHTTP, VLESS runtime, shared UDP sources), TCP/UDP connection establishment | `.agents/rules/outbound.md` |
| group policy, Score v2 hot pools, health or traffic feedback and Score telemetry | `.agents/rules/score.md` |
| native API server, observation (`crate::observe`), log targets | `.agents/rules/native-api.md` |
| kernel/userspace ABI, marks, netns, NFQUEUE, token states, or any item under Runtime invariants | `.agents/rules/datapath.md` |
| real-kernel or eBPF work, `crates/honk-ebpf*`, `crates/honk-core/src/ebpf/`, mock-eBPF development | `.agents/rules/real-ebpf.md`; skill [`honk-real-ebpf-tests`](.agents/skills/honk-real-ebpf-tests/SKILL.md) |
| `crates/honk-quota`, `crates/honk-netstack`, `crates/honk-outbound/src/proxy/wireguard/`, WireGuard node runtime or tunnel behavior | `.agents/rules/netstack.md`; `doc/en/design/netstack.md`; `just outbound-ci` |
| XDP gateway, TUN Endpoint, Host egress capture, `datapath.xdp.lan` raw-IP auxiliary TCX/TUN capture or hot rebind | `.agents/rules/netstack.md`; `.agents/rules/real-ebpf.md`; `doc/en/design/datapath.md` |
| `honk-io`, Direct UDP completion ownership or backend selection | `.agents/rules/netstack.md`; `.agents/rules/test-locations.md` |
| placing or finding tests, benchmarks | `.agents/rules/test-locations.md` |
| releases, CI workflows | `.agents/rules/release.md`; skill [`honk-release`](.agents/skills/honk-release/SKILL.md) |
| deployment, security-sensitive paths | `.agents/rules/deployment.md`, `.agents/rules/security.md` |
| reviewing a change | `.agents/rules/review.md` |
| REALITY / xtls interop verification against live servers | `.agents/rules/maintainer-lab.md` (the maintainer's lab; not required for contributions) |
<!-- task-routing:end -->

Maintaining this guide: a rule that binds every change goes in this file; a subsystem's reference goes in its `.agents/rules/` file, in the section it belongs to. A new rules file gets a row in the routing table, and every file the table sends the reader to exists. `.agents/tools/` describes the one-time extraction and is not re-run on later edits. The CI mechanical review drops its documentation reminder when either `AGENTS.md` or `.agents/rules/` changes alongside code. Success signal for an edit here: the CI `docs` job (`lychee --offline --include-fragments` over `*.md`, `.agents/**/*.md`, `doc/**/*.md`, `changes/*.md`) passes.

## Project overview

`honk` is a Rust transparent-proxy engine for Linux, **inspired by** [dae](https://github.com/daeuniverse/dae) (eBPF datapath and configuration surface) and [sing-box](https://github.com/SagerNet/sing-box) (outbound groups, multi-protocol dialers, Clash-compatible API). It is not a line-for-line port of either: the default kernel path uses TC hooks with a restricted native-BPF routing policy compiled from userspace, while the userspace outbound/control stack follows sing-box-oriented designs.

- Omitted `datapath` or `datapath { tc {} }` selects TC: redirect and userspace relay, with NFQUEUE 320 for ambiguous LAN UDP when prerequisites pass. Its owned nftables table/chain installs no global `iptables` TPROXY rules. `datapath.xdp` and `datapath.tun` disable omitted NFQUEUE with `datapath-nfqueue-auto-disabled` Info and reject explicit enablement. See [configuration rules](.agents/rules/configuration.md).
- `honk-config` provides shared types/parsers for original dae `{ section { ... } }`, the primary and only documented config syntax.
- Status: **experimental alpha**. Expect breaking changes.
- License: **GPL-3.0-only**. Repository: <https://github.com/daeuniverse/honk>
- Docs: `README.md` / `README.zh.md` give the project overview. [doc/README.md](doc/README.md) indexes the guides, design, reference and operations pages in `en/`, `zh/` and `zh-TW/`. Keep migration guides paired under `doc/migration/{en,zh}/` by release or feature and add both links to the index. See the [V2.3 upgrade guide](doc/migration/en/refactor-layer.md). Lab benchmark tooling, evidence, and bilingual docs live only on `bench`.
- `honk-dns` owns the compiled policy, exact cache and branch-local execution facts. `honk-core` owns transport (including each `UpstreamPool` bootstrap address cache), persistence, routing projection and HTTP observation; diagnostics never publish client routing facts.

## Repository layout

```text
.
├── Cargo.toml / Cargo.lock   # Workspace manifest (release + release-musl profiles)
├── Justfile                  # Day-to-day dev tasks (build, test, run, debug via clash API, cleanup)
├── README.md / README.zh.md  # Bilingual project overview
├── AGENTS.md                 # This file
├── .agents/                  # rules/ (subsystem reference), skills/ (task skills), tools/ (the split scripts); see Task routing
├── LICENSE                   # GPL-3.0-only
├── config.dae                # Full-featured example config (production-leaning)
├── config.min.dae            # Minimal example (good for --mock-ebpf dev)
├── example.dae               # Annotated example (Chinese comments)
├── doc/                      # README.md, en/, zh/, zh-TW/ and migration/{en,zh}/
├── changes/                  # Changelog fragments; see changes/README.md
├── tools/dae-parse/          # Go oracle for parser conformance
├── fuzz/                     # Separate cargo-fuzz workspace and saved inputs
├── ci/                       # musl-builder.Dockerfile + build-musl.sh (alpine:3.24 static musl builds), fetch-doona.sh, CI gates and smoke scripts
├── .github/workflows/        # release.yml: tag-triggered test + native x86_64/aarch64 builds + GitHub Release
└── crates/                    # 13 workspace members plus honk-ebpf
    ├── honk-config           # Config schema + dae-syntax parser + share links (workspace member)
    ├── honk-matcher          # Shared domain, IP, geodata and predicate evaluation algorithms (workspace member)
    ├── honk-dns              # Transport-independent DNS policy compiler, executor and answer cache (workspace member)
    ├── honk-ebpf-common      # no_std shared eBPF/userspace types (workspace member)
    ├── honk-nfqueue          # Raw-netlink NFQUEUE 320 + owned nftables table/chain (workspace member)
    ├── honk-quota            # Shared byte budgets, reservations and aggregate accounts; std only (workspace member)
    ├── honk-netstack         # Sans-I/O IPv4/IPv6 TCP/UDP: WireGuard Endpoint and explicit core packet termination; consumed by outbound, xsk and core (workspace member)
    ├── honk-io               # Budgeted Linux/Android epoll, Linux io_uring core and UDP batch I/O (workspace member)
    ├── honk-datapath         # Scoped frame ownership and L2 output headers; device authority stays in adapters (workspace member)
    ├── honk-xsk              # Linux XDP/AF_XDP device primitives for explicit consumers and the configured daemon; UMEM retained until process exit (workspace member)
    ├── honk-outbound         # Proxy handlers, groups, health checks (workspace member)
    ├── honk-core             # eBPF proxy engine, library + `honk-core` binary (workspace member)
    ├── honk-tool             # CLI: sub, bpf, diagnose, geosite and geoip (workspace member)
    └── honk-ebpf             # Kernel eBPF programs (EXCLUDED from workspace, own Cargo.lock)
```

Notable absences (referenced by older docs but **not in this tree**): `Makefile`, `scripts/`, `plan.md`, `run_tests.sh`, `test-honk.sh`, `log/`, and the vendored reference checkouts (`honk/`, `outbound/`, `sing-box/`; these paths are `.gitignore`d). The old `run` / `deploy` / `docker*` recipes were removed with those missing files; use `run-debug`, `run-dae`, and `deploy-vyos`. Those recipes called `scripts/debug-local.sh` / `scripts/deploy-gateway.sh` and an earlier `Dockerfile` / `docker-compose.yml`; today's root `Dockerfile` repackages a published release (`.agents/rules/deployment.md`). `test-routing` and its dependent `test-netns` share one complete disposable-VM gate; prepare its toolchain, objects and environment through `honk-real-ebpf-tests`, which keeps root-cgroup hooks inside the VM.

## Technology stack

- **Language:** Rust, edition 2024 in the workspace and the separate eBPF crate.
- **Async runtime:** Tokio (`full`).
- **Direct UDP I/O:** eligible native Linux XDP workers try one `io_uring` per owned realm shard; plain Linux TUN (1–8 queues) defaults to epoll. `HONK_UDP_IO_BACKEND=io_uring` opts in only if all queues fit after reserving TCP floors. HostFacts and bare TUN stay on epoll. Backend fallback occurs only during setup, never to replay in-flight sends.
- **Allocator:** default-on `jemalloc` makes **jemalloc** global in shipped `honk-core` (musl malloc is slow under contention). Static musl builds compile `tikv-jemallocator` natively in `alpine:3.24` via `ci/build-musl.sh` (Rust uses jemalloc, C/C++ such as BoringSSL uses musl `mallocng`; `-stock` uses pure `mallocng`). `tikv-jemalloc-sys` lists `musl` in `NO_BG_THREAD_TARGETS`, so runtime `background_thread` stays off and unsupported on musl. Linux `main.rs` disables THP before Tokio, builds the runtime explicitly, and dispatches the top-level future onto a worker. jemalloc returns unused pages on its own decay schedule (no worker park hook or idle sweep); tune via `_RJEM_MALLOC_CONF` (`MALLOC_CONF` is ignored because symbols are `_rjem_`-prefixed).
- **eBPF:** userspace [aya](https://github.com/aya-rs/aya) 0.16 (optional `ebpf` feature in `honk-core`); kernel side `aya-ebpf` 0.3 targeting `bpfel-unknown-none` (nightly + `-Zbuild-std=core` + `bpf-linker`). `honk-ebpf-common` defaults to `ebpf-types` (covering `aya-ebpf-bindings` and `network-types` for `honk-ebpf`, `honk-tool`, and Linux `honk-core`); `honk-outbound` and non-Linux `honk-core` opt out via `default-features = false`, and `aya-obj` / `control::routing_matcher::codegen` stay Linux-only so Android embedded builds pull zero kernel-eBPF crates.
- **Embedded bare TUN (`embed/`):** opt-in `embedded` (with `socket-protect` on Android/Linux) exposes `EmbeddedEngine` over a caller-supplied bare-IP TUN FD with in-process `native-api` routing, standby/recovery states, and `honk_core::routing::validate_geo_file(&Path, bool)` for pure file-level geo validation without global `set_data_dir` mutation.
- **NFQUEUE:** `honk-nfqueue` uses raw `NETLINK_NETFILTER` for one fixed queue and its nftables transaction; no libnetfilter_queue/libmnl/libnftnl or firewall subprocess.
- **HTTP APIs:** axum 0.8 + tower-http 0.7. Default-on `clash-api` enables WebSockets. The engine owns observation evidence in every build; recording requires an attached recorder. Opt-in `native-api` exposes evidence, config, probes, DNS and lifecycle management over HTTP/1.1 and SSE. The listener stays off until configured; `native-ui` also embeds the UI. See `.agents/rules/native-api.md` and `.agents/rules/security.md`.
- **QUIC:** TUIC, Juicity, Hysteria2, DoQ and DoH3 share [Glassyiris/quiche](https://github.com/Glassyiris/quiche) (pinned in root `Cargo.toml`) with BoringSSL. `DirectUdp` batches marked socket I/O through `honk-io`; routed DNS uses the selected `PacketTransport`. DoH3 uses `quiche::h3`; `hysteria2/h3.rs` omits `SETTINGS_H3_DATAGRAM` for official quic-go peers. `bbr` uses `Bbr2Gcongestion` with BBRv3 parameters; requesting v1 warns and keeps that controller. Apply the [Hysteria2 upload rate](doc/en/reference/nodes.md#hysteria2) once after authentication, never on reuse. Leave sent-packet backpressure to quiche. Preserve typed carrier loss separately from stream and H3 response errors.
- **WireGuard:** boringtun 0.7.1 (`default-features = false`, Noise transport only) plus `honk-netstack` (sans-I/O inner TCP/UDP stack) in `honk-outbound/src/proxy/wireguard/`; the outer socket uses `honk-io` for GRO/GSO. One peer per node.
- **TLS:** [boring](https://github.com/cloudflare/boring) 5.2.0 through the shared BoringSSL client bridge for proxy/DNS TCP TLS and REALITY; tokio-boring 5.2.0 for compatibility and tests; the same BoringSSL for QUIC through quiche; webpki-root-certs CA roots. rustls supplies loopback wire interop tests and HTTP downloads (`rustls-platform-verifier` on desktop/Linux; `webpki-root-certs` on Android). boring-sys builds BoringSSL from source with `cmake`, C compiler, `libclang` (bindgen). Pin all three Boring crates to 5.2.0; patch boring-sys to `https://github.com/Glassyiris/boring-sys`, revision `3beb573b65ecaa69b7eefe3c2fecd074b97facd2`, branch `boring-sys-5.2`. The fork adds REALITY-required `SSL_set1_client_x25519_private_key` and `SSL_set_client_hello_fixup_cb`. Rebase it before upgrading the stack.
- **Persistence:** rusqlite 0.43 (`bundled`) for the state db (`state.rs`, `<data_dir>/state/honk.db`, schema v6): `--store db` revisions with editable display names (`native_api/store/db.rs`), runtime-state cache tables and 90-day hourly usage (`state/cache.rs`, `native_api/usage.rs`), subscription bodies and auto-update settings (`subscription/store.rs`, `subscription/settings.rs`), the password-mode administrator and session lifetime (`native_api/auth.rs`) and geodata sources (`native_api/geodata/sources.rs`); the cache, subscription bodies and administrator each import their pre-state-db file once.
- **Serialization:** serde, toml 1, serde_json, serde_yaml.
- **Logging:** tracing + tracing-subscriber (`env-filter`, `json`); also `log`. Levels: Code style guidelines; quiet targets and `RUST_LOG` precedence: `.agents/rules/native-api.md` (Logs).
- **HTTP downloads:** marked TCP or a routed tunnel + Hyper HTTP/1 + tokio-rustls/platform verifier for subscriptions, geodata and external UI downloads (one GET in `marked_http`); `url` supplies URL types and the `reqwest` 0.13 dev-dependency supplies API test clients. Keep platform CA roots and SAN validation, redirect credential stripping, proxy authentication precedence, body caps and cancellation-owned connection drivers.
- **Error handling:** anyhow + thiserror 2.
- **Misc:** socket2, ipnet, aho-corasick, lru, dashmap, parking_lot, h2 0.4 (urltest probes + DoH), tokio-tungstenite (WS transport), zip (external-UI download only), libsystemd (only `sd_notify`), nix (POSIX/Linux syscall wrappers), aes-gcm/chacha20poly1305/blake3/sha1/sha2/hmac/hkdf/md-5.
- **Dev/test:** tempfile, rcgen 0.14, tokio-tungstenite, criterion 0.8 (including DNS, UDP and reload benchmarks).

See [design docs](doc/en/design/overview.md).

## Build and test commands

### Rust workspace

```bash
cargo check
cargo build --release                 # whole workspace (needs cmake + C compiler + libclang for boring-sys)
cargo build --release -p honk-core    # engine (default features: clash-api, jemalloc, rprx; mock eBPF)
cargo test --all                      # default-feature workspace suite (see current validation guidance below)
```

The root `rust-toolchain.toml` pins the host compiler; `crates/honk-ebpf/rust-toolchain.toml` pins the eBPF compiler and components. Real-eBPF and standalone eBPF builds: `.agents/rules/real-ebpf.md`. CI and releases consume the same files: `.agents/rules/release.md`.

### Justfile (preferred for day-to-day dev)

| Recipe                                                                          | Purpose                                                                                                                                                                                                                                      |
| ------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `build` / `check` / `lint` / `fmt` / `fmt-check`                                              | `cargo build --release` / `check` / `clippy --all --all-targets --features honk-core/native-ui,honk-core/dns-syslog,honk-core/udp-bench,honk-core/dns-bench -- -D warnings` / `fmt --all` / `fmt --all -- --check`                                                                                                                                  |
| `test-routing` | Complete pre-provisioned floor-kernel VM gate, including compiled routing goldens and failed-publication preservation; prerequisites in `honk-real-ebpf-tests` |
| `test` / `test-ci` / `test-core` / `test-config` / `test-ebpf` | Test suites (`test` = default-feature workspace; `test-ci` = nextest CI profile with `honk-core/native-ui,honk-core/dns-syslog`, per-test timeouts and JUnit; `test-core` = core + outbound + netstack + quota unit/integration tests; `test-config` = config unit/integration tests; `test-ebpf` = honk-ebpf-common only) |
| `test-netns` | Depends on `test-routing`, sharing its single disposable-VM run of routing, real NFQUEUE/eBPF, ownership, lifecycle and exact SO_MARK tests |
| `outbound-ci` / `outbound-ci-e2e`                                               | honk-outbound gate (`ci/outbound-ci.sh`: fmt + clippy + honk-config, honk-quota, honk-netstack & honk-outbound suites; `...-e2e` adds live hy2 e2e via `HONK_HY2_SERVER=`) — run after every outbound, netstack or quota change                                                            |
| `dns-ci` | DNS gate (`ci/dns-ci.sh`): fmt, Clippy, matcher, DNS, config, core DNS/control/audit and outbound library tests |
| `parser-ci` / `fuzz-replay` | Compare with the pinned dae parser (Go, Python and network required) / replay saved config and netstack inputs on stable Rust |
| `build-core` / `build-all` | Build `honk-core` with `ebpf` (`legacy-tc` includes `packet-ebpf`) |
| `build-musl` / `build-musl-native` / `build-musl-embedded-ui` / `build-musl-tool` | Static host-arch (`x86_64`/`aarch64`) musl builds via `ci/build-musl.sh` (`alpine:3.24`, needs `docker`/`podman`; checks zero `INTERP`/`NEEDED` and `--version`). `build-musl` takes `features` (default `ebpf,native-api`, running `build-ebpf` if `ebpf` is set); `-native` builds exact `ebpf,native-api,rprx,jemalloc`; `-embedded-ui` fetches doona unless `HONK_DOONA_DIR` is set (`ebpf,native-ui`); `-tool` builds `honk-tool` |
| `build-ebpf` | Build and verify the `legacy-tc` (default) or `packet-ebpf` objects, BTF and receipts via `ci/ebpf-objects.sh` |
| `run-debug`                                                                     | Build with ebpf, clean previous state, run with `config.dae` + external object                                                                                                                                                               |
| `run-dae`                                                                       | Run with `config.dae` + `--mock-ebpf`                                                                                                                                                                                                        |
| `debug-status` / `debug-config` / `debug-alive` / `debug-stats` / `watch-debug` | Query the clash HTTP API on :9090, which `config.dae` leaves off (`/version`, `/configs`, `/proxies`, `/group/{n}/delay`, `/stats`, `/connections`)                                                                                                                         |
| `bpf-progs` / `bpf-maps`                                                        | Inspect loaded BPF programs and pinned maps                                                                                                                                                                                                  |
| `deploy-vyos HOST=...`                                                          | musl build + scp to a VyOS router                                                                                                                                                                                                            |
| `clean` / `clean-all`                                                           | `cargo clean` / stop honk-core, remove `dae0`/`daens`, ephemeral BPF pins and policy routes while preserving `UDP_DECISION_SEQUENCE` and `ROUTING_GENERATION_SEQUENCE`                                                                                                         |
| `cycle`                                                                         | `clean-all` + `build-core`                                                                                                                                                                                                                   |
| `watch-core`                                                                    | `cargo watch` rebuild                                                                                                                                                                                                                        |

`outbound-ci` runs all-target Clippy and crate test suites in separate `rprx`-off and `rprx`-on invocations; the config, quota and netstack suites run once. The weekly/manual `public-vless-loopback` lane separately runs the three public ignored `vless_udp` official-peer cases, the ignored official Vision uplink Direct case and the ignored shared-source sing-box matrix with pinned executables, not the legacy external-mask test.

## Current validation guidance

Repository status is current command output and CI; dated pass counts are history. `just test-routing` and `just test-netns` use the same complete pre-provisioned disposable-VM gate. Prepare the `routing-test` object, toolchain and VM environment as `honk-real-ebpf-tests` documents; that skill also names the host shortcuts that do not count as running the gate.

DNS syslog auditing is a default-off `dns-syslog` feature, independent of API
features. Builds without it use zero-sized audit hooks and reject enabled audit
at startup. Wire contract: `doc/en/design/dns-syslog.md`; implementation rules: `.agents/rules/configuration.md`.

`just test-ci` requires `cargo-nextest` and selects `.config/nextest.toml`'s `ci` profile: no retries, a three-minute per-test timeout and no fail-fast. The recipe also runs the no-default-feature audit tests with `dns-syslog` off and on. JUnit is written to `target/nextest/ci/junit.xml`; CI uploads it on failure. Plain `cargo test` remains supported.

Run `just dns-ci` after DNS changes. When editing a reference example, check `crates/honk-config/conformance/manifest.toml`: `fence` counts only `dae` blocks, starting at 1. Preserve each case’s input and wrapper. `just test-config` skips the feature-gated suites. Run `cargo test -p honk-config --features conformance --test conformance -- --nocapture` for local acceptance and diagnostics without the Go oracle, or `just parser-ci` for the full comparison.

```bash
env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
  cargo test --workspace --no-fail-fast
cargo clippy --workspace --all-targets --features honk-core/udp-bench,honk-core/dns-bench -- -D warnings
```

Group-policy and Score changes should run `cargo test -p honk-config group_policy`, `cargo test -p honk-outbound group::score`, and focused Native group detail and Clash compatibility tests before the workspace gate. Score needs no feature flag.

For UDP, run focused `honk-outbound` SOCKS5/group, `honk-nfqueue` parser/verdict/rule,
and `honk-core` control/NFQUEUE/token-transition/endpoint/reload/warm-up/Clash `/stats`
tests before the workspace gate. Held-packet changes also require `just test-netns`:
only the ignored root NFQUEUE test proves real nftables/queue/verdict semantics,
not the unprivileged suite. Deployment A/B needs real eBPF/netns/upstreams and the
`bench` lab harness. TLS backends and the HTTP-download exception: Technology stack.

`routing::tests::test_geosite_*` need `geosite.dat`/`geoip.dat`. Both tests call `use_repo_geo_assets()`, which points `DAE_LOCATION_ASSET` at the checkout root, so files at the top of the checkout are the quickest local setup; otherwise the loader falls through the documented geo asset search order, which is how CI's `/etc/dae` install works, and the tests fail for a reason unrelated to the change under test.
Unset `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` so HTTP clients fetch loopback addresses directly.
The maintainer's REALITY interop lab: `.agents/rules/maintainer-lab.md` (not required for contributions); it also records the REALITY lab peer's target-record limit.

## Change workflow

The steps live in skill `honk-change`; this section sets how deep each step goes.

### Risk classes

| Class | Covers | Plan | Proof | Review |
|---|---|---|---|---|
| Low | docs, tests only | the commit message | the checks of the touched area (link check, the changed tests run) | read your own diff |
| Medium | config, features a human assigns, and the refactors and tests `CONTRIBUTING.md` §3 allows an agent to originate, all outside §2 | a short plan, reviewed before code | tests for the changed behaviour, plus the impact inventory | a reviewer with fresh context |
| High | `CONTRIBUTING.md` §2 areas, any invariant named in this file (Runtime invariants and the sections it links), hot-path performance | a written plan, reviewed before code | a test that fails without the fix, every behaviour hunk ablated, and the VM gate (`just test-netns`) when the change reaches eBPF, NFQUEUE, held packets or routing | `CONTRIBUTING.md` §6 deep review |

When unsure, take the higher class. `CONTRIBUTING.md` §2 changes must be originated by a human, unless the §11 domain-expert exception applies; an agent may analyze, review and suggest there. Signal: the plan and the PR's Verified section name the class and the proof that ran.

### Diagnosis

- **Read to the end of the path before describing a defect.** The trigger, the consequence, and the absence of a thing are each bounded by code you have not opened yet: the callee, the caller, the consumer that clamps the value, the search that would have settled it.
- **Fix where the paths converge**, not where you first saw the failure: a guard on one loader leaves its siblings failing open.

### Ablation

A multi-hunk change proves each behaviour hunk: revert that hunk alone, run the covering tests and watch one fail. High ablates every behaviour hunk. Low and Medium ablate each one or list the unablated hunks in the PR's Verified section. Docs, comments and pure moves have no behaviour hunk; say so instead.

### Flaky tests

A flaky test is red. Fix it, or quarantine it (ignored, with a reason naming an owner and a date) in the PR that found it. CI does not retry: `.config/nextest.toml`'s `ci` profile has no retries, and it stays that way.

### Checks and gates

- **A check that could not run did not pass.** If a gate is missing, errors, or produces no output, say so; empty output reads exactly like a clean run.
- A new check or gate script proves itself before it guards anything: it fails on a planted violation and fails when its selection scans nothing, as `ci/run-exact-ignored-tests.sh` and the routing-golden CI step do. Exit codes: 0 clean, 1 violation found, 2 could not run.

### Performance baselines

Hot-path changes (dial, relay, Shadowsocks/VLESS streams, DNS, reload) carry a before/after measurement on the same host with its load recorded. Repeat the runs before calling a difference real. Harnesses and their run rules: `.agents/rules/test-locations.md` (Benchmarks); lab and deployment harnesses live on branch `bench`.

### Stop points

Stop and ask before touching an area `CONTRIBUTING.md` §2 reserves, before anything leaves the machine, and before discarding work someone else may want; otherwise continue.

## Code style guidelines

- Rust source files carry no SPDX/copyright headers; licensing and attribution live in the root `README.md`/`LICENSE`.
- Prefer `anyhow::Result` for application/binary code and `thiserror` for library error types.
- Use `tracing` macros for logging; prefer structured fields (`info!(network = "tcp", outbound = %name, ...)`). Levels follow frequency × actionability: ERROR only when configured function is lost until an operator acts (committed-degraded activation, process exit, permanent subsystem death, invariant breach); WARN once per entered degraded state (fallback, ceiling, node/group unavailable, rejected candidate with the old config intact); INFO for low-rate lifecycle, operator outcomes and recovery; DEBUG for single connection/request/query outcomes and periodic maintenance. Log a failure once, at the layer that owns its stats/Score/recovery; repeat a persisting state at DEBUG, not per tick. A failure that repeats per query with no episode boundary (DNS SERVFAIL, singleflight saturation) uses `logging::warn_throttled!`: WARN at most every 10 s per site. Native `/api/v1/logs`, Clash `/logs` and the console all receive these levels.
- Use `tokio` async/await and `tokio::select!` for long-lived loops.
- Kernel/userspace structs belong in `honk-ebpf-common`; follow its stable `#[repr(C)]` layout and coordinated `honk-ebpf`/`honk-core` map-writer change rules.
- Follow `cargo fmt --all` and keep `just lint` (all targets with `honk-core/native-ui,honk-core/dns-syslog,honk-core/udp-bench,honk-core/dns-bench`) and `cargo clippy --workspace --all-targets --no-default-features --features honk-core/udp-bench,honk-core/dns-bench -- -D warnings` clean.
- Match the surrounding file's idioms; make minimal, scoped changes (no opportunistic cleanups).

## Commits and pull requests

- **Commits:** `type(scope): one short imperative line`: `feat|fix|refactor|perf|test|docs|style|bench(<area>)`, no body, no markdown. Each commit stands alone and leaves the tree building; multi-part work is more commits, and fixups are squashed before pushing rather than pushed.
- **Changelog:** a PR touching `crates/`, `Cargo.toml`, `Cargo.lock`, `ci/fetch-doona.sh` or `.github/ci/pins.env` adds `changes/<branch-slug>.md`; format and exemptions are in [changes/README.md](changes/README.md). CI fails without it unless a maintainer applies the `no-changelog` label.
- **PR bodies:** English or Simplified Chinese, one short paragraph under each of `## Problem / 问题`, `## How I fixed it / 解决方法` and `## Verified / 验证`, in that order: what is wrong, what changed, what was checked. Follow the single bilingual `.github/pull_request_template.md` and link long evidence instead of pasting it. Start the pull request body from that template, also when you open it with `gh pr create --body` or the API, which leave it empty. Keep its checklist, check only true boxes, and check exactly one of its two AI-disclosure boxes (`CONTRIBUTING.md` §5). For an outside contributor, `template-check` closes a pull request that drops a required box, does not check exactly one of the two AI boxes, or checks the unread or AI-agent box, and reopens it once the body is fixed.

## Writing

Applies to code comments, docs, PR and issue text.

- **Lead with the result.** One point per sentence; no introduction or recap paragraphs.
- **Claims need their line.** A consequence stated in a PR or an issue names the code producing it, or is narrowed until it can; say what you did not check. Line numbers come from `origin/main`, not your working tree.
- **Label the unverified.** Mark anything not run or not read as such (for example `not run:` in Verified) rather than leaving it implied.
- **Comment discipline: readable code; comments explain "why", the code says "what".** Allow module `//!` purpose/non-obvious architecture, public-item `///`, and short rationale/invariant/wire-format/upstream-parity/past-bug comments. Narrating/restating code is a defect. Ordinary logic should have near-zero comments (see `crates/honk-core/src/dns/runtime.rs`); prefer descriptive names/small functions. **Before closing each work phase, review touched comments and delete/rewrite stale behavior descriptions**; stale comments are defects.
- **Language:** code comments and `doc/en/` docs are English; user docs are bilingual (`README.zh.md`, `doc/zh/`); update both when you change documented behavior. Chinese docs use Simplified Chinese, one script per document, with a space between Chinese and Latin letters or digits. `doc/zh-TW/` is the Traditional Chinese (Taiwan) copy of `doc/zh/` that daeuniverse.org serves; after changing `doc/zh/`, carry the same change into `doc/zh-TW/` with Taiwan wording.

## Testing instructions

- **A new test must fail without the change.** Remove the production hunk, run it, read the failure; a test that passes either way is not evidence. Read what already covers the behaviour first; several deliberate oddities here are pinned by one test (see Intentional designs). A deletion needs no test of its own. Multi-hunk changes: Change workflow, Ablation.
- **Say which gates you ran and which you did not.** Running a subset is fine; reporting no limits after running a subset is not.
- A flaky test counts as a failure: Change workflow, Flaky tests.
- `cargo test --all`: unprivileged default workspace unit/integration suites using mock eBPF/loopback where appropriate. `just test-routing` and dependent `just test-netns` share the full isolated floor-kernel VM gate, including routing goldens, failed-publication preservation, real NFQUEUE/eBPF and guarded root-cgroup fixtures.
- Test locations: `.agents/rules/test-locations.md`.
- Older standalone netns/podman scripts mentioned in stale docs are absent; use the supported `just test-netns` gate above.

## Intentional designs

Behaviour that looks like a defect but is deliberate. Reviewers skip these unless the change alters them; a change that does alter one says so in its plan.

| Behaviour | Reason | Ruling source |
|---|---|---|
| Direct eBPF offload traffic is not counted in stats | performance | maintainer, 2026-10-04 |
| VLESS permits UDP/443 by default, including base Vision | users block QUIC through routing | `.agents/rules/configuration.md` |
| VLESS Auto keeps native UDP on 53/443 without Vision instead of Single XUDP | Single XUDP measured about half the goodput and 1.9-3.3× the CPU per MB | `.agents/rules/outbound.md` (UDP transport invariant) |
| A dead outbound drops new flows; there is no implicit `direct` fallback | fail-closed | Runtime invariants: Fail-closed on dead outbounds |
| A group exit needs no independent direct probe; confirmed faults still gate the affected proxy or path | an exit may be reachable only through a front | [Exit liveness](doc/en/reference/groups.md#exit-liveness) |
| Real LAN self-protection only warns; it rejects no configuration and synthesizes no rules | advisory, not a connectivity guarantee | `.agents/rules/configuration.md` (Interface modes) |
| Native probes, geodata and shared downloads have no address or port allowlist | whoever writes the configuration or controls subscription content decides those targets; provider content is trusted configuration | `.agents/rules/configuration.md`, `.agents/rules/security.md` |
| Listener-secret values shorter than eight bytes are neither masked nor refused | not recorded | `.agents/rules/security.md` (Native source writes) |
| A partial multi-asset geodata replacement is reported, not rolled back | after rename the new bytes are visible, so no rollback is claimed | `.agents/rules/security.md` (Native entry management) |
| `MALLOC_CONF` has no effect; `_RJEM_MALLOC_CONF` tunes jemalloc | the crate prefixes jemalloc symbols and the variable | Technology stack |
| Default logs silence `boringtun` | the WireGuard driver reports handshake and expiry with the node name | `.agents/rules/native-api.md` (Logs) |
| `honk-core proxy <group> <node>` persists nothing; `delay` times raw TCP | local-only commands that do not talk to the running engine | `.agents/rules/configuration.md` (CLI) |
| `just test-routing` runs the complete VM gate, same as `test-netns` | routing contains root-cgroup cases | `.agents/skills/honk-real-ebpf-tests/SKILL.md` |

## Notes for agents

Configuration contracts (settings, dialect, `honk-tool`): `.agents/rules/configuration.md`. Deployment and security-sensitive paths: `.agents/rules/deployment.md`, `.agents/rules/security.md`.

- Choose commands for the owning crate: workspace `cargo` skips `honk-ebpf`, which has separate `Cargo.lock` and nightly-only target.
- Before behavior changes, read `doc/en/design/overview.md` and subsystem siblings in `doc/en/design/`, plus config guide/reference `doc/en/configuration.md` / `doc/en/reference/`. Update both `doc/en/` and `doc/zh/` for behavior changes.
- If you add or remove workspace crates, update this file and the root `Cargo.toml` `[workspace] members` list.
- `honk-netstack` and WireGuard (detail: `.agents/rules/netstack.md`): the stack stays sans-I/O — no clock, I/O, locks, `unsafe`, or dependency beyond `blake3`/`thiserror`/`honk-quota`; one owner drives `&mut Stack`, pending output is flow state pulled by `poll_transmit`, and a receive batch shares one ingress `Instant`. `Mode::Endpoint` (default) is the WireGuard behavior and must not change; `Mode::Transparent` is consumed by the explicit core packet-endpoint API and configured Linux XDP/TUN Endpoint owners; the execution profile does not change WireGuard defaults. Endpoint RX checksum verification is unconditional; only transparent `receive_reported` accepts a local-device driver's `Csum::Valid`/`Partial`, never WireGuard, and IPv4 headers, ICMP and reassembled datagrams always verify. Never advertise a window beyond committed memory or below the per-flow progress floor. The WireGuard driver keeps one tunnel per (private key, peer key, endpoint host, endpoint port) per tunnel registry — the registry belongs to the `OutboundRuntimeRegistry` chain of one control plane, so its reload successors and DNS forks share it and two planes never do; runtime-less dials use a separate process-wide registry nothing closes — behind one `Mutex<Inner>` per tunnel. Linux and Android register tunnels on the shared `honk-wg-io` reactor (`ReactorWake`, one 16-slot receive batch); `honk-wg-drop` releases leases off the reactor. Other platforms use one task and `Notify` per tunnel. `OutboundRuntimeRegistry::shutdown_wireguard_tunnels()` joins only that plane’s owners at terminal teardown. Register wakers under the lock and call `take_tx_wakeup()` after every application call. Targets are numeric and must lie inside the allowed IPs both ways; keep target vs node failure provenance typed (a tunnel closed by its owner fails flows with `RuntimeClosed`, never `NodeFailure`; a waiter's handshake timeout never fails the shared tunnel; unauthenticated datagrams are dropped silently). Tunnel stacks share the process-wide `MemoryBudget` set by `init_memory_share`. Each registry caps its tunnel count by fixed per-tunnel cost.
- Packet scope identity is not kernel capture or HostFacts authority. Endpoint/source/reply/sniffer indices retain scope, while kernel UDP retirement requires captured kernel ownership and HOST domain. `control/netstack` retains original FlowId output owners through protocol/app retirement; local buffer release is not NIC CQ. `PacketEndpoints` owns the shared joined supervisor; configured XDP/TUN supply explicit capture owners, never implicit TC/NFQUEUE fallback. TUN uses one nonpersistent FD per configured queue, CPU output leases, required marks and exact RPDB/blackhole/receipt containment. Single-queue authenticated socket HostFacts use a separate scope under the shared budget; witnessed plain input is not proved Transit. Standalone DNS shares routing facts, not HostFacts identity. TUN Direct creates new outbound sockets without original-operation, pre-NAT or TTL equivalence. Capture and RX retention share the one `CAPTURE_MEMORY` budget. Standalone TUN retains its own receipt and guards. XDP Host instead owns an FD-managed TCX egress and nonpersistent TUN for each configured interface. Accounted Stack reservations are not whole-process RSS.
- Standalone TUN allows 1–8 queues. Verify all workers and FDs before publishing capture routes, and close whole-device admission on any fatal queue error. See [.agents/rules/netstack.md](.agents/rules/netstack.md) for ownership and [.agents/rules/real-ebpf.md](.agents/rules/real-ebpf.md) for separate native and VM evidence.
- Physical XDP Endpoint uses FD-owned links, with process exit restoring kernel forwarding; Host keeps separate execution bindings within the control plane’s shared DNS projection. A proved Direct UDP packet may pass unrecorded only on actual hold exhaustion; no fallback from uncertainty or Endpoint capacity. Static D1 remains stateless. DNS-derived native forwarding requires a pure TCP SYN or complete UDP datagram, a live shared DNS fact on an eligible ingress and exact-key arbitration; a pending record alone never authorizes PASS. A true UDP first fragment neither creates nor renews a DNS-native owner. Endpoint holds precede CT; confirmed zone-0 CT is independent of the successful retirement of matching pending state. Bond member identity stays separate from logical peer identity and exported output. Local non-53 passes; port 53 follows policy including static `direct(must)`, never DNS-derived native forwarding.
- Physical XDP uses dedicated queue owners 0 through W−1; a Host-only plane has none. The async coordinator fences admission before reclaiming its single blocking maintenance job. Live owners and returned startup queues share one pre-detach deadline. Preserve real CQ ownership after timeout or detach; see `.agents/rules/netstack.md`.
- README authorship disclosure: the maintainer focuses on eBPF; most userspace subsystems were largely AI-authored with partial review. Review userspace changes accordingly.

### Runtime invariants

Each item is an invariant named in this file for the High risk class and `CONTRIBUTING.md` §6. Its full contract lives in the linked section, which carries the same status as text in this file; a change to any of them is High.

- Datapath, full text in [`.agents/rules/datapath.md`](.agents/rules/datapath.md#runtime-invariants):
  - **Kernel/userspace ABI:** layouts, map key sizes, marks, state transitions and statistics keys change together across `honk-ebpf-common`, `honk-ebpf`, `honk-core` and their consumers ([Kernel and userspace ABI](.agents/rules/datapath.md#kernel-and-userspace-abi)).
  - **Bypass mark:** originated sockets and transparent listeners carry the exact effective `global.so_mark_from_dae`.
  - **Anyfrom UDP replies:** replies keep original-destination addressing and leave transparent TPROXY listeners out of the reply path.
  - **Netns discipline:** `daens` is entered only through scoped synchronous `daens::with_daens_netns`, with no `.await` inside.
  - **Datapath admission:** admission opens after every internal hook, listener and queue is ready, and closes before listener teardown.
  - **NFQUEUE readiness and ownership**, **Fragmented LAN UDP53**, **Token-checked terminal state**, **NFQUEUE lifecycle.**
  - **must/block are final:** Clash mode override leaves `block` and `must` results in force.
  - **Fail-closed on dead outbounds** and **group connectivity** using ordinary group-OR or routed eligibility, with the sole-TCP-leaf exception.
  - **Internal traffic is never proxied; broadcast/multicast passes through eBPF.**
  - **Reserved outbound indices:** `0 Direct | 1 Block | 2+ user groups | 0xFC MustRules | 0xFD ControlPlaneRouting | 0xFE OR | 0xFF AND`.
- **UDP transport invariant** and VLESS carrier ownership: [`.agents/rules/outbound.md`](.agents/rules/outbound.md#udp-transport-invariant); gRPC and XHTTP replay no application bytes ([gRPC and XHTTP](.agents/rules/outbound.md#grpc-and-xhttp)).
- **Node identity and group filters:** `Node::derive_id()` is the sole identity source ([configuration](.agents/rules/configuration.md#node-identity-and-group-filters)).
- **Score v2** hot-pool membership, fault attribution, breaker recovery, canary and target-private telemetry: [`.agents/rules/score.md`](.agents/rules/score.md).
- **Native observation evidence** is source evidence of what executed, not a reconstruction from current state: [`.agents/rules/native-api.md`](.agents/rules/native-api.md#observation).
