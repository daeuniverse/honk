### honk-core with real eBPF

TC startup verifies only the initial interface-plan variants plus a routing target
when necessary. Later variants are verified on a blocking thread without the shared
backend lock; commit installs the current routing extension before bindability.
Attempt every independent variant after individual load or extension errors. Keep
original relocation map FDs alive through every verifier job, including after logger
or event-consumer cancellation; consumers use duplicate handles. Routing publication
requires a committed target and validates every field of the 128-byte RoutingInput, and receive-trace preparation cannot wait for the
program-loader mutex while holding backend ownership.

Read with: `AGENTS.md` (Technology stack, Current validation guidance); `datapath.md` for the ABI and runtime invariants; `configuration.md` for NFQUEUE activation; `test-locations.md` for where the real-kernel tests live; the VM procedure is `.github/workflows/ci.yml` and skill `honk-real-ebpf-tests`.

The proxy engine (library `honk_core` + `honk-core` binary). Cargo features:

- `default = ["clash-api", "jemalloc", "rprx"]`
- `ebpf` selects `legacy-tc`, which includes `packet-ebpf`, the real Aya TC backend and `honk-nfqueue` (Linux 6.12+). `packet-ebpf` alone includes Host and TUN objects and requires explicit `datapath.xdp` or `datapath.tun` and rejects TC configurations. A build without either capability keeps the default mock. Physical XDP and TUN use the shared userspace policy backend. Explicit XDP Host and TUN `host_facts: true` require `packet-ebpf` and real source admission; TUN false remains independently buildable. TUN requires `/dev/net/tun`, device/route and SO_MARK privileges, and rejects mock. On both packet backends omitted NFQUEUE becomes false with `datapath-nfqueue-auto-disabled` Info; an explicit true in either spelling is refused. Its Direct path creates new outbound sockets without original-operation, pre-NAT or TTL equivalence. NFQUEUE activation follows `configuration.md`.
- XDP Host is an explicitly configured FD-owned TCX egress with a private nonpersistent TUN per binding. Check the actual cgroup attachments, socket-storage BTF and kernel consumption, positive tracked zone-zero replies and precise fd/flow/return ownership. Current, worker and children time namespaces need a matching zero MONOTONIC offset. It does not require BPF LSM, private XSKs or external program pins. All kernel attachments and saturation, late-packet, coexistence and crash fixtures belong in disposable guests, never on the maintainer's host.
- XDP Host's admission does not establish TUN S-b capability. TUN `host_facts: true` needs its own actual socket-source/read admission and lifecycle evidence.
- `clash-api` — Clash-compatible REST/WS API (pulls in optional axum/tower-http).
- `native-api` — independent, opt-in native HTTP observations/control with a default-off listener; build with `--features native-api` (or `native-ui`); the full and `-native-api` release artifacts include it. It can run with mock or real eBPF and without Clash; real-kernel CI enables it for lifecycle regression coverage.
- `jemalloc` — shipped binary allocates through jemalloc (see Technology stack in `AGENTS.md`); build with `--no-default-features --features "clash-api,ebpf,rprx,native-ui"` for the release capabilities with stock malloc. `native-ui` embeds both pinned doona editions and requires the absolute standard directory `HONK_DOONA_DIR` plus its `-lite` sibling (`export HONK_DOONA_DIR=$(ci/fetch-doona.sh)`); use `native-api` instead only when embedded hosting (`ui: embedded` or `ui: embedded-lite`, the lighter doona lite preview edition; both need `native-ui`) is not needed.
- `rprx` — forwards to `honk-outbound/rprx`: registers VLESS (VLESS Encryption and xtls-rprx-vision) and VMess handlers; without it VLESS/VMess nodes parse fine but fail at dial with "No handler for protocol".

Score is always compiled, without a Cargo feature; omitted policy selects Selector.


Preserve [TCX finality](../../doc/en/design/datapath.md#interface-hook-sets): unguarded, mark-preserving passes continue with NEXT; mark writers and existing ownership guards terminate with PASS, never PIPE as continuation.

`RoutingInput.flags` reuses the final 32-bit word for independent MAC presence
and direct-finality permission captured from the caller's Rule-mode flags.
Only domain-independent live prefixes may use that permission; Global retains
its previous handoff/sniff authority. Keep the 128-byte input/328-byte witness
sizes and reject old `mac_present` objects through nested-input BTF validation.

Native routing keeps domain resolution in the prologue for `domain_final`.
Complete positive/negative port conditions precede the other conditions within
each rule; non-domain facts use per-invocation READY-guarded bitmap copy/zero-fill.
Missing facts count as resolved. The READY mask is loaded back from the
decision's zeroed `mark`, the unresolved areas are pre-filled from independent
loads of that field, and each guard is a `jset` on the mask register itself; a
constant mask, an area spilled from the mask register, or a guard on a copy of
the mask each split verifier states per resolution history and multiply the walk
of the later process-name chains (measured on Linux 6.12.107, roughly 3× for the
#280 policy; `doc/en/design/routing.md`).
Keep the emitter's private tests in `control/routing_matcher/codegen/tests.rs`;
real decision/load goldens remain in `ebpf/real/routing/tests/`.

Gateway programs carry self-contained BTF for the entry and `BTF_FUNC_GLOBAL`
`honk_gw_route`. Verify the route separately from its callers. Do not require
`vmlinux` for route-function BTF, change OpenWrt TC loading or bypass kfunc
lookup. In `emit_process_names`, keep wide loads naturally aligned outside
x86-64/AArch64. Reload `R4` at each name boundary so the previous length dies
on short-input edges. The floor VM smoke must check both function records,
the stress policies and the actual late Host bind, not just list the tests.

For `BPF_PROG_LOAD`, only a shadow candidate's `E2BIG` earns `verifier_budget`;
never mask `EACCES`, `ENOSPC` or invalid code. In `bind_member`, require a live
device and ready capture before using reload's candidate classifier. Stage one
static generation for the entire gateway, never grant WAN DNS maps. Suspend
before reader grace and custody checks; retain pending arbitration and its
high-water mark. Budget memory and FDs for both generations. On clean failure
resume under link custody with fresh epochs; on authority loss stop capture.
After a successful downshift drop the old slot without clearing final publication.
Retry once; a failed bind leaves the gateway static and the member unbound.

Never infer token-zero WAN userspace ownership from `must`: keep its ownership bit distinct from OFFLOAD and check tuple fences before borrowing state. Retirement and initial staged commits follow the [fence/grace protocol](../../doc/en/design/nfqueue.md#exact-tuple-retirement), preserving the locked `DirectArmed` activation exception and frozen staged timestamps.

Use coherent locked conn snapshots; a refused UDP lookup is not a publication miss, and auxiliary ownership/freshness checks remain independent. Capture WAN UDP socket identity before cached-route lookup so tuple reuse cannot bypass the control-plane identity check.

Reserve UDP `cb[4]` for its listener marker without disturbing the TCP SYN incarnation carrier; every listener-selection path must use the shared host-byte-order tuple hash. Layout and admission contracts live in [datapath](../../doc/en/design/datapath.md), not duplicated constants here.

TCP cached-SYN classification queries the FD-owned daens by its explicit
host-relative namespace ID, never the packet namespace or an assumed ID zero.
ABI sizes: ConnState 72 bytes (80 with its lock wrapper), TcpSocketBinding 120
with syn_isn at offset 116, DaeParam 44. The sock_ops child proof compares the
owned daens netns cookie and reads no kernel structure. Proof selection, IPv6
and sysctl rules live in `datapath.md` (Kernel and userspace ABI).

Socket process identity is native non-cloned `SK_STORAGE`, captured once by
create/connect/sendmsg and reclaimed only with the actual socket object. The
hooks sit on the root cgroup, so capture failure is counted and the operation
proceeds without identity; no cookie hash, release hook or janitor remains.
Required cgroup attachment failure aborts startup. Discover cgroup mounts through
`/proc/thread-self/mounts`; root-cgroup tests require a disposable VM, because
private mount/network namespaces do not isolate cgroup BPF attachment.

`just test-routing` and `just test-netns` both use the existing disposable VM
gate (`.github/ci/run-vm-gate.sh floor`); `test-netns` retains `test-routing` as
its dependency and boots only one guest. The complete routing suite also has
root-cgroup cases, so neither recipe executes ignored tests on the host.
The VM gate includes compiled routing (its exact-name-guarded `dns_ownership::tcx::unsupported_lan_ingress_frames_continue_tcx_without_marking`), real backend/datapath, NFQUEUE/netns,
TCP accepted-FD child-proof and tuple-reuse ownership, UDP fullcone source ownership, real VLAN/macsec frame cases,
bond binding, native lifecycle, UDP receive tracing (including per-family attachment failure), route-only watcher,
lazy interface binding and SO_MARK socket checks. Exact nonempty
selections in the guest gate must remain intact. The XDP daemon smoke must verify FD link detachment and kernel forwarding after exit/SIGKILL, plus Nth-queue startup unwind; physical guard/pin readback is no longer its contract. Preserve the separate Host binding/cleanup lane. Gateway CT kfunc lookups are zone 0 only; test nft/legacy startup admission and nft runtime changes in the private VM namespace. CI builds the optimized test binaries in its own step (`.github/ci/build-kernel-test-bins.sh`) and the gate reuses them (`HONK_KERNEL_TEST_BINS_PREBUILT=1`, failing if missing); a local `run-vm-gate.sh` run builds them itself. The guest gate runs every gate even after one fails and writes `gates.tsv` and the job summary table, plus `unrun-ignored.txt` listing ignored tests no gate ran; the XDP, TUN and Host smokes copy their artifacts from guest tmpfs to the workspace when the gate ends, and a failed copy warns without changing the smoke status.
The `l3-lan` selection in the XDP daemon smoke needs guest `wireguard-tools` and kernel WireGuard in addition to TCX and TUN. It exercises an actual auxiliary LAN beside physical queues; a userspace WireGuard peer or a socketpair alone does not prove auxiliary TCX capture or return-path ownership.

TUN S-a real-FD validation belongs to `.github/ci/tun-daemon-smoke.sh`, restricted to the same disposable floor/recent guest and its private namespaces with a matching daemon. The fixture owns operator forwarding/firewall/main-route prerequisites; the daemon must own TUN/address/table/five-rule/receipt setup. The complete gate must retain TC/XDP selections and exercise all twelve A Host/Transit × IPv4/IPv6 × TCP/connected/unconnected UDP rows, actual proxy and Endpoint Direct exchanges, FD/read-write/mark/DNS/reload/failure/representation subrows and confirmed stop versus crash guards. Socketpair/unit tests are not TUN evidence; record missing rows as NOT_RUN, never HostFacts/Native or E6.4 acceptance. This location/required matrix is not a claim that the gate has run.

Wave 3C Stage 1 uses unprivileged config, realm, queue lifecycle and fault-injection tests. Stage 2 uses the disposable Linux 6.12.0 and 7.2.5 guests to validate actual `IFF_MULTI_QUEUE` attachment, traffic, shutdown and 1/2/4/8-queue scaling. Record each stage separately. HostFacts uses a separate single-reader lane. Auxiliary TCX TUN admission rejects multiqueue.

Use skill `honk-real-ebpf-tests` for the prerequisite sequence from CI: an
x86_64 Ubuntu 24.04 host, repository-pinned Rust toolchains, build/VM packages,
checksum-pinned virtme-ng and bpf-linker, geo assets, both BTF-bearing objects,
and the runner's workspace/temp/summary environment. Host dependency setup
requires root; the guest runs as root. KVM access is optional with explicit TCG
fallback. The recipes do not install host packages or change shared-host KVM
permissions. Non-x86_64/non-Linux hosts and restricted containers without these
prerequisites cannot run this runner; report the gate as not run and use CI.
Native builds and unprivileged tests remain supported, but Linux 6.12+ and root
are not sufficient isolation for direct protected-suite execution: the protected
suites run only in the guest, under the fixture guard and markers that skill
`honk-real-ebpf-tests` describes.

Keep every object map unpinned, including allocator maps; core owns explicit pin paths (see [object admission](../../doc/en/design/control-plane.md#startup-and-shutdown)).

`build.rs` always emits `HONK_VERSION` from the GitHub release tag, local `git describe`, or Cargo package version without Git metadata. `honk_core::VERSION` supplies both CLIs and Clash `/version`; runtime needs no Git. `ci/ebpf-objects.sh` prepares the selected artifacts under `crates/honk-ebpf/target/bpfel-unknown-none/release/prebuilt`. Each receipt binds name, compiler channel, source inputs and ELF bytes. A local stale bundle rebuilds using the pinned nightly. `HONK_EBPF_PREBUILT_DIR` selects a verified read-only bundle and rejects stale or missing objects. The producing job strips Host debug information before publication.

```bash
# Requires Linux kernel 6.12+, clang/llvm/libbpf headers, nightly + bpf-linker.
# build.rs auto-builds the eBPF object on first build (~30s).
cargo build --release -p honk-core --features ebpf
sudo ./target/release/honk-core --config /etc/honk/config.dae          # embedded object
sudo ./target/release/honk-core --config c.dae --bpf-object /path.o    # external object
```

NFQUEUE activation, mock/preflight fallback, and restart requirements: `configuration.md`.

Dev without kernel eBPF (unprivileged):

```bash
cargo run --release -p honk-core -- --config config.min.dae --mock-ebpf
```

### eBPF program standalone

Kernel eBPF, **excluded from the workspace**, own `Cargo.lock`. Edition 2024, `aya-ebpf` 0.3; release `panic = "abort"`, `lto = true`, `opt-level = 2`. `src/main.rs`: `#![no_std] #![no_main]`, spin-loop panic handler, module declarations. Optional `log` enables `aya-log-ebpf`; otherwise `log_shim.rs` macros are no-ops.

```bash
cd crates/honk-ebpf
cargo build --release -Zbuild-std=core --target bpfel-unknown-none
```

`.cargo/config.toml` resolves `bpf-linker` from `PATH`. The root `rust-toolchain.toml` pins the host compiler; `crates/honk-ebpf/rust-toolchain.toml` pins the eBPF compiler and components for local builds and CI. CI pins the prebuilt `bpf-linker` 0.11.0 release.
