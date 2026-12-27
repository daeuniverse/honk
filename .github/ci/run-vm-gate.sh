#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd "$repo"
source .github/ci/pins.env
lane=${1:?usage: run-vm-gate.sh <floor|recent> [all|host-ct-reply|host-pname|rawip-host-egress|tunnel-host-egress]}
host_selection=${2:-all}
[[ $# -le 2 && ( $lane == floor || $lane == recent ) ]]
case $host_selection in all|host-ct-reply|host-pname|rawip-host-egress|tunnel-host-egress) ;; *) exit 2 ;; esac
part=${HONK_CI_VM_PART:-all}
case $part in all|daemon-smoke|tun-host|other) ;; *) exit 2 ;; esac
prefix="KERNEL_${lane^^}"
declare -n base="${prefix}_BASE" image="${prefix}_IMAGE" modules="${prefix}_MODULES"
declare -n image_sha256="${prefix}_IMAGE_SHA256" modules_sha256="${prefix}_MODULES_SHA256"
declare -n release="${prefix}_RELEASE"
kernel_dir="${RUNNER_TEMP:?}/kernel-$lane"
log_dir="${GITHUB_WORKSPACE:?}/target/vm-tests/$lane"
mkdir -p "$kernel_dir" "$log_dir"
host_peers="$repo/.github/ci/host-daemon-peer.py"
host_inputs="$log_dir/host-inputs.json"
host_source=$(python3 -I -B "$host_peers" source "$repo")

# CI builds in its own timed step and sets the flag on the gate step; a local run builds here.
if test "${HONK_KERNEL_TEST_BINS_PREBUILT:-0}" = 1; then
  if ! test -f "$GITHUB_WORKSPACE/target/kernel-test-bins.env"; then
    echo "HONK_KERNEL_TEST_BINS_PREBUILT=1 but $GITHUB_WORKSPACE/target/kernel-test-bins.env is missing" >&2
    exit 1
  fi
else
  bash "$repo/.github/ci/build-kernel-test-bins.sh"
fi

if ! test -f "$kernel_dir/$image"; then
  curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o "$kernel_dir/$image" "$base/$image"
fi
if ! test -f "$kernel_dir/$modules"; then
  curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o "$kernel_dir/$modules" "$base/$modules"
fi
echo "$image_sha256  $kernel_dir/$image" | sha256sum -c -
echo "$modules_sha256  $kernel_dir/$modules" | sha256sum -c -
dpkg-deb --extract "$kernel_dir/$image" "$kernel_dir/root"
dpkg-deb --extract "$kernel_dir/$modules" "$kernel_dir/root"

printf 'HONK_CI_VNG_DISABLE_KVM=%s\n' "${HONK_CI_VNG_DISABLE_KVM:-0}" >> "${GITHUB_STEP_SUMMARY:?}"
kvm_args=()
if test "${HONK_CI_VNG_DISABLE_KVM:-0}" = 1; then
  kvm_args+=(--disable-kvm)
fi
host_uuid=$(</proc/sys/kernel/random/uuid)
host_daemon=$(bash -c 'source "$1"; printf "%s" "$HONK_XDP_DAEMON"' _ "$GITHUB_WORKSPACE/target/kernel-test-bins.env")
python3 -I -B "$host_peers" manifest "$repo" "$lane" "$release" "$host_uuid" \
  "$host_daemon" "$host_source" "$host_selection" > "$host_inputs"
host_inputs_sha=$(sha256sum "$host_inputs")
# Only the workspace is writable in the guest; copy its summary back on failure too.
status=0
: > "$log_dir/summary.md"
vng -r "$kernel_dir/root/boot/vmlinuz-$release" \
  "${kvm_args[@]}" \
  --user root \
  --rwdir "$GITHUB_WORKSPACE" \
  --cpus 2 \
  --memory 4G \
  --disable-microvm \
  --qemu-opts="-uuid $host_uuid" \
  --append 'lsm=landlock,lockdown,yama,integrity,apparmor,bpf' \
  -- \
  env \
    GITHUB_WORKSPACE="$GITHUB_WORKSPACE" \
    GITHUB_STEP_SUMMARY="$log_dir/summary.md" \
    CARGO_TARGET_DIR="$GITHUB_WORKSPACE/target" \
    RUST_BACKTRACE=1 \
    HONK_CI_VM_LANE="$lane" \
    HONK_CI_VM_PART="$part" \
    HONK_CI_EXPECTED_KERNEL="$release" \
    HONK_CI_HOST_INPUTS="$host_inputs" \
    HONK_CI_HOST_INPUTS_SHA256="${host_inputs_sha%% *}" \
    HONK_CI_HOST_SELECTION="$host_selection" \
    HONK_ROUTING_TEST_OBJECT="$GITHUB_WORKSPACE/target/honk-ebpf-routing-test/bpfel-unknown-none/release/honk-ebpf" \
    bash "$GITHUB_WORKSPACE/.github/ci/ebpf-vm-tests.sh" || status=$?
if test -f "$log_dir/summary.md"; then
  cat "$log_dir/summary.md" >> "$GITHUB_STEP_SUMMARY"
fi
# The guest writes gates.tsv into the shared workspace beside its other output.
if test -f "$log_dir/gates.tsv"; then
  {
    printf '\n### Real-kernel gates (%s, %s)\n\n| gate | result | seconds | ran after a failure |\n| --- | --- | ---: | --- |\n' "$lane" "$part"
    awk -F'\t' 'NR > 1 { printf "| %s | %s | %s | %s |\n", $1, ($2 == 0 ? "pass" : "FAIL (" $2 ")"), $3, $4 }' "$log_dir/gates.tsv"
  } >> "$GITHUB_STEP_SUMMARY"
fi
exit "$status"
