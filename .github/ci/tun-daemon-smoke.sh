#!/usr/bin/env bash
# Disposable-virtme-guest gate; the matching daemon is supplied by run-vm-gate.sh.
set -euo pipefail

fail() { printf 'tun-daemon-smoke: %s\n' "$*" >&2; exit 1; }
[[ $(id -u) == 0 && $(uname -s) == Linux ]] || fail 'requires Linux guest root'
read -r cmdline </proc/cmdline
[[ " $cmdline " == *' virtme.'* ]] || fail 'requires a disposable virtme guest'
[[ ${HONK_CI_VM_LANE:-} == floor || ${HONK_CI_VM_LANE:-} == recent ]] || fail 'requires floor/recent guest lane'
[[ $(uname -r) == "${HONK_CI_EXPECTED_KERNEL:?missing guest kernel identity}" ]] || fail 'guest kernel mismatch'
for tool in ip nft tc ethtool ss python3 unshare mount stat timeout; do
    command -v "$tool" >/dev/null || fail "missing provisioned prerequisite: $tool"
done
[[ -c /dev/net/tun ]] || fail 'requires provisioned /dev/net/tun'

if [[ ${1:-} != --isolated ]]; then
    [[ $# -ge 1 || -n ${HONK_XDP_DAEMON:-} ]] || fail 'expected a matching daemon executable and optional row IDs'
    daemon=${1:-${HONK_XDP_DAEMON:-}}
    [[ $daemon == /* && -x $daemon ]] || fail 'supply the absolute matching honk-core executable'
    export HONK_TUN_PARENT_NETNS
    HONK_TUN_PARENT_NETNS=$(stat -Lc %i /proc/self/ns/net)
    exec unshare --mount --net -- bash "${BASH_SOURCE[0]}" --isolated "$daemon" "${@:2}"
fi
[[ $# -ge 2 && $2 == /* && -x $2 ]] || fail 'invalid isolated invocation'
current_netns=$(stat -Lc %i /proc/self/ns/net)
[[ $current_netns != "${HONK_TUN_PARENT_NETNS:?missing outer guest guard}" &&
   $current_netns != "$(stat -Lc %i /proc/1/ns/net)" ]] || fail 'refusing initial network namespace'
mount --make-rprivate /
[[ -r /sys/kernel/security/lsm ]] || mount -t securityfs securityfs /sys/kernel/security
mount -t tmpfs -o mode=0755 tmpfs /run
mkdir -m 700 /run/honk-tun-state
mkdir /run/netns
mkdir -m 700 /run/honk-tun-cgroup /run/honk-tun-bpf
mount -t cgroup2 cgroup2 /run/honk-tun-cgroup
mount -t bpf bpf /run/honk-tun-bpf
export HONK_TUN_BPF_PIN_ROOT=/run/honk-tun-bpf
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
# Written on guest tmpfs: the shared workspace refuses reads of a file that is still being
# appended (ENODATA) and refuses chown. The tree is copied there when the gate ends.
dest=${HONK_TUN_ARTIFACT_ROOT:-/tmp}
mkdir -m 700 /run/honk-tun-artifacts
work=$(mktemp -d /run/honk-tun-artifacts/honk-tun-daemon.XXXXXX)
printf 'TUN smoke artifacts: %s (copied to %s)\n' "$work" "$dest"
# The fixture owns operator forwarding/firewall/main-route prerequisites. The
# daemon must create its own TUN, addresses, table, five rules and crash guards.
status=0
timeout --signal=TERM --kill-after=20s 900s \
    python3 "$script_dir/tun-endpoint-peer.py" gate "$2" "$work" "${@:3}" || status=$?
cp -R --preserve=mode,timestamps "$work" "$dest/" ||
    printf 'WARNING: TUN smoke artifacts not copied: %s\n' "$work" >&2
exit "$status"
