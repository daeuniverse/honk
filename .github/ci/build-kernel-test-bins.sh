#!/usr/bin/env bash
# Compile the real-kernel test binaries and record their paths in target/kernel-test-bins.env.
# CI builds the honk-core unit tests and the rest on two machines, joins both manifests and
# has run-vm-gate.sh reuse them; a local run of run-vm-gate.sh calls this without a part.
set -euo pipefail

part=${1:-all}
case $part in all|core-tests|rest) ;; *) exit 2 ;; esac

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd "$repo"
: "${GITHUB_WORKSPACE:?}"
mkdir -p "$GITHUB_WORKSPACE/target"

# Real-kernel fixtures bound busy polling to 1 ms intervals; on Linux 6.12 the unoptimized
# test build never completed a round inside them, so the adaptive fixture counted no probe.
export CARGO_PROFILE_DEV_OPT_LEVEL=2
# Tests inherit this profile: with one debug setting the daemon and the test binaries share
# the workspace crates instead of compiling them twice.
export CARGO_PROFILE_DEV_DEBUG=0
unset CARGO_PROFILE_TEST_DEBUG
core_tests() {
  cargo test -p honk-core --features ebpf,native-api --lib --no-run --message-format=json
}
rest() {
  cargo build -p honk-core --features ebpf,native-api --bin honk-core --message-format=json
  cargo test -p honk-core --features ebpf,native-api --test ebpf_datapath_test --no-run --message-format=json
  cargo test -p honk-nfqueue --lib --no-run --message-format=json
  cargo test -p honk-outbound --lib --no-run --message-format=json
  cargo test -p honk-xsk --lib --no-run --message-format=json
  cargo test -p honk-io --lib --test alloc_free --no-run --message-format=json
}
manifest() {
  jq -sr --arg part "$1" '
  def executable($name):
    [.[] | select(.reason == "compiler-artifact" and .target.name == $name and .executable != null) | .executable]
    | unique | if length == 1 then .[0] else error("missing or ambiguous test executable: " + $name) end;
  def io_test($name; $kind):
    [.[] | select(.reason == "compiler-artifact" and .profile.test and .target.name == $name
      and (.target.kind | index($kind)) != null and (.manifest_path | endswith("/crates/honk-io/Cargo.toml")) and .executable != null) | .executable]
    | unique | if length == 1 then .[0] else error("missing or ambiguous honk-io test: " + $name) end;
  if $part == "core-tests" then "HONK_CORE_TEST_BIN=" + (executable("honk_core") | @sh) else
  "HONK_IO_LIB_TEST_BIN=" + (io_test("honk_io"; "lib") | @sh),
  "HONK_IO_ALLOC_TEST_BIN=" + (io_test("alloc_free"; "test") | @sh),
  "HONK_DATAPATH_TEST_BIN=" + (executable("ebpf_datapath_test") | @sh),
  "HONK_NFQUEUE_TEST_BIN=" + (executable("honk_nfqueue") | @sh),
  "HONK_OUTBOUND_TEST_BIN=" + (executable("honk_outbound") | @sh),
  "HONK_XSK_TEST_BIN=" + (executable("honk_xsk") | @sh),
  "HONK_XDP_DAEMON=" + (executable("honk-core") | @sh) end
'
}
# Separate statements, so a failed build stops the script.
env="$GITHUB_WORKSPACE/target/kernel-test-bins.env"
: > "$env"
if test "$part" != core-tests; then rest | manifest rest >> "$env"; fi
if test "$part" != rest; then core_tests | manifest core-tests >> "$env"; fi
