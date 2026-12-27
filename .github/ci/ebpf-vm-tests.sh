#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
source "${CARGO_TARGET_DIR:?}/kernel-test-bins.env"
test -x "$HONK_CORE_TEST_BIN"
test -x "$HONK_DATAPATH_TEST_BIN"
test -x "$HONK_NFQUEUE_TEST_BIN"
test -x "$HONK_OUTBOUND_TEST_BIN"
test -x "$HONK_XSK_TEST_BIN"
test -x "$HONK_XDP_DAEMON"

cd "$repo"
test "$(id -u)" -eq 0
read -r cmdline </proc/cmdline
[[ " $cmdline " == *' virtme.'* ]]
kernel=$(uname -r)
printf 'Guest uname -r: %s\n' "$kernel" >> "${GITHUB_STEP_SUMMARY:?}"
test "$kernel" = "${HONK_CI_EXPECTED_KERNEL:?}"
test -d "/lib/modules/$kernel"
modprobe -a tun veth bonding bridge sch_ingress cls_bpf nf_tables nfnetlink_queue nft_queue 8021q macsec
test -e /sys/fs/cgroup/cgroup.controllers
test -r "${HONK_ROUTING_TEST_OBJECT:?}"
if ! mountpoint -q /sys/fs/bpf; then
  mount -t bpf bpf /sys/fs/bpf
fi
test "$(stat -f -c %T /sys/fs/bpf)" = bpf_fs

log_dir="${GITHUB_WORKSPACE:?}/target/vm-tests/${HONK_CI_VM_LANE:?}"
mkdir -p "$log_dir"
# Start this run's logs fresh: gates append with tee -a and the unrun report reads every log.
find "$log_dir" -type f \( -name '*.log' -o -name 'hang-*.txt' \) -delete
rm -rf "$log_dir/complete"
log_owners="$log_dir/log-owners.tsv"
: > "$log_owners"
# A hung gate prints nothing before the step timeout; record every task's
# state and kernel stack first so the uploaded guest output shows where.
# Each gate gets its own timer, so a long keep-going run is not mistaken for a hang.
watchdog=
start_watchdog() {
  local name=$1
  # Its own session, so stopping the group takes the sleep with it.
  setsid bash -c '
    sleep 2100
    echo 1 > /proc/sys/kernel/sysrq
    echo t > /proc/sysrq-trigger
    dmesg > "$1/hang-dmesg-$2.txt"
    ps -eo pid,ppid,stat,wchan:32,etime,args > "$1/hang-ps-$2.txt"
  ' _ "$log_dir" "$name" </dev/null >/dev/null 2>&1 &
  watchdog=$!
}
# vng waits for the console to close, so the watchdog and its sleep must not
# hold it or outlive the gate.
stop_watchdog() {
  test -n "$watchdog" || return 0
  kill -- "-$watchdog" 2>/dev/null || true
  wait "$watchdog" 2>/dev/null || true
  watchdog=
}
trap stop_watchdog EXIT

# CI runs the gates in three guests at once; every gate belongs to exactly one part, and a new
# one lands in "other" without being listed anywhere. A local run takes all of them.
part=${HONK_CI_VM_PART:-all}
in_part() {
  local owner=other
  case $1 in
    xdp-daemon-smoke) owner=daemon-smoke ;;
    tun-daemon-smoke|host-smoke) owner=tun-host ;;
  esac
  [[ $part == all || $part == "$owner" ]]
}
# Tell the unrun report which ignored tests a gate of another part selects.
note_other_part() {
  local log bin
  case $1 in
    run_ignored) log=$2 bin=$3; shift 3 ;;
    marked_test) log="$log_dir/$4.log" bin=$2; set -- "$3" --exact ;;
    *) return 0 ;;
  esac
  printf '%s\t%s\n' "$bin" "$log" >> "$log_owners"
  { "$bin" "$@" --ignored --list --format terse || true; } |
    sed -n 's/^\(.*\): test$/test \1 ... runs in another part/p' >> "$log"
}

# Run one gate to completion whatever it prints or returns, and record it. The body runs
# in a subshell with errexit and pipefail so it stops at its own first failing command
# but never ends the run; leftover state is why gates after a failure are marked.
gates_tsv="$log_dir/gates.tsv"
printf 'name\tstatus\tseconds\tafter_failure\n' > "$gates_tsv"
failed_gates=0
gate() {
  local name=$1 status after=no started=$SECONDS
  shift
  if ! in_part "$name"; then
    note_other_part "$@"
    return 0
  fi
  if test "$failed_gates" -gt 0; then after=yes; fi
  printf '::group::gate %s\n' "$name"
  start_watchdog "$name"
  set +e
  ( set -euo pipefail; "$@" )
  status=$?
  set -e
  stop_watchdog
  printf '::endgroup::\n'
  printf '%s\t%s\t%s\t%s\n' "$name" "$status" "$((SECONDS - started))" "$after" >> "$gates_tsv"
  if test "$status" -ne 0; then
    failed_gates=$((failed_gates + 1))
    printf 'GATE FAILED: %s (exit %s)\n' "$name" "$status"
  fi
  return 0
}

gate_summary() {
  local name status seconds after
  printf '\nGate summary\n'
  tail -n +2 "$gates_tsv" | while IFS=$'\t' read -r name status seconds after; do
    printf '%-6s %-60s %5ss%s\n' "$(test "$status" -eq 0 && echo PASS || echo FAIL)" "$name" "$seconds" \
      "$(test "$after" = yes && echo '  (after an earlier failure)')"
  done
  printf '%s gate(s) failed\n' "$failed_gates"
}

host_smoke() {
  HONK_XDP_DAEMON="$HONK_XDP_DAEMON" \
  bash "$repo/.github/ci/host-daemon-smoke.sh" \
    "${HONK_CI_HOST_INPUTS:?}" "${HONK_CI_HOST_INPUTS_SHA256:?}" \
    2>&1 | tee "$log_dir/honk-host-daemon.log"
}
test -x "$HONK_IO_LIB_TEST_BIN"
test -x "$HONK_IO_ALLOC_TEST_BIN"

# check_listed <bin> <name> [libtest args...]: the exact name lists as one test. The list
# command's own status counts, not only what it prints.
check_listed() {
  local bin=$1 name=$2 listed
  shift 2
  listed=$("$bin" "$name" --exact "$@" --list --format terse) || {
    printf 'listing %s failed\n' "$name" >&2
    return 1
  }
  test "$listed" = "$name: test"
}
marked_test() {
  local bin=$1 name=$2 marker=$3 log="$log_dir/$3.log"
  check_listed "$bin" "$name"
  shift 3
  printf '%s\t%s\n' "$bin" "$log" >> "$log_owners"
  "$@" "$bin" "$name" --exact --nocapture --test-threads=1 2>&1 | tee "$log"
  if grep -Fq SKIPPED_HOST_UNAVAILABLE "$log"; then return 1; fi
  grep -Fwq "$marker" "$log"
  grep -Fq 'test result: ok. 1 passed; 0 failed; 0 ignored;' "$log"
}
# Exact checks keep the substring-selected runs from silently omitting a case.
list_exact() {
  local bin=$1 name
  shift
  for name in "$@"; do
    check_listed "$bin" "$name" --ignored
  done
}
# run_ignored <log> <bin> <libtest args...>: one ignored-test run, output to the log and console.
run_ignored() {
  local log=$1 bin=$2
  shift 2
  printf '%s\t%s\n' "$bin" "$log" >> "$log_owners"
  "$bin" "$@" --ignored --test-threads=1 2>&1 | tee -a "$log"
}
# Report the ignored tests of every gate binary that no gate output shows as run. It never
# fails the run: some of them are ignored for reasons other than needing a kernel. A log a gate
# wrote through run_ignored or marked_test is tied to its binary (log-owners.tsv); every other
# log, including the per-case logs under complete/, can only be matched by test name against
# all binaries, so a same-named test in two binaries counts as run in both.
unrun_report() {
  local var bin name count listed log owner ran unrun="$log_dir/unrun-ignored.txt" table=
  local names="$log_dir/ran-names.txt" binary_only="$log_dir/ran-by-binary.txt"
  : > "$unrun"
  printf '\nIgnored tests that no gate ran (results of untied logs are matched by name only)\n'
  # Names run per log, found anywhere under the run's log tree.
  : > "$names"
  : > "$binary_only"
  while IFS= read -r -d '' log; do
    owner=$(awk -F'\t' -v l="$log" '$2 == l { print $1; exit }' "$log_owners")
    { grep -hE '^test [^ ]+ \.\.\. ' "$log" || true; } | { grep -v ' \.\.\. ignored' || true; } | awk '{print $2}' |
      if test -n "$owner"; then awk -v o="$owner" '{ print o "\t" $0 }' >> "$binary_only"; else cat >> "$names"; fi
  done < <(find "$log_dir" -type f -name '*.log' -print0)
  for var in HONK_CORE_TEST_BIN HONK_DATAPATH_TEST_BIN HONK_NFQUEUE_TEST_BIN HONK_OUTBOUND_TEST_BIN \
      HONK_XSK_TEST_BIN HONK_IO_LIB_TEST_BIN HONK_IO_ALLOC_TEST_BIN; do
    bin=${!var}
    if ! listed=$("$bin" --ignored --list --format terse 2>/dev/null); then
      printf '%-28s unknown (listing failed)\n' "$var"
      table+="| $var | unknown |"$'\n'
      continue
    fi
    ran="$log_dir/ran-$var.txt"
    { awk -F'\t' -v b="$bin" '$1 == b { print $2 }' "$binary_only"; cat "$names"; } | sort -u > "$ran"
    count=0
    while IFS= read -r name; do
      name=${name%: test}
      if ! grep -Fxq -- "$name" "$ran"; then
        printf '%s\t%s\n' "$var" "$name" >> "$unrun"
        count=$((count + 1))
      fi
    done < <(grep -E ': test$' <<<"$listed" || true)
    printf '%-28s %s\n' "$var" "$count"
    table+="| $var | $count |"$'\n'
  done
  printf '\n### Ignored tests that no gate ran\n\nResults in logs not tied to a binary are matched by test name only.\n\n| binary | count |\n| --- | ---: |\n%s' "$table" >> "$GITHUB_STEP_SUMMARY"
  printf 'List: %s\n' "$unrun"
}
# The verdict comes from gates.tsv alone. The report is extra output: any error in it only warns.
finish() {
  local failed
  gate_summary
  if test "${1:-}" = report; then
    set +e
    ( set -euo pipefail; unrun_report )
    test $? -eq 0 || printf 'WARNING: the unrun-ignored-tests report failed; the gate result is unchanged\n'
    set -e
  fi
  failed=$(awk -F'\t' 'NR > 1 && $2 != 0 { n++ } END { print n + 0 }' "$gates_tsv") || failed=1
  test "$failed" -eq 0
}

case ${HONK_CI_HOST_SELECTION:?} in
  all) ;;
  host-ct-reply|host-pname|rawip-host-egress|tunnel-host-egress) gate host-smoke host_smoke; finish; exit ;;
  *) exit 2 ;;
esac

udp=control::udp_endpoint::direct::tests
gate uring-loopback marked_test "$HONK_IO_LIB_TEST_BIN" udp::uring::tests::two_socket_batch_preserves_family_packet_info_ecn_gro_and_empty_payload HOST_URING_LOOPBACK_EXECUTED
gate uring-epoll-blocked-wake marked_test "$HONK_IO_LIB_TEST_BIN" udp::uring::tests::epoll_blocked_issuer_wakes_on_async_reply_after_empty_cq HOST_URING_EPOLL_BLOCKED_WAKE_EXECUTED
gate uring-alloc-free marked_test "$HONK_IO_ALLOC_TEST_BIN" warmed_io_uring_batch_round_trips_without_allocating HOST_URING_ALLOC_FREE_EXECUTED
gate uring-pbuf-ladder marked_test "$HONK_CORE_TEST_BIN" "$udp::provided_buffers_step_down_only_as_far_as_the_budget_requires" HOST_URING_PBUF_LADDER_EXECUTED
gate uring-same-turn marked_test "$HONK_CORE_TEST_BIN" "$udp::io_uring_readable_turn_delivers_reply_without_extra_spin" HOST_URING_SAME_TURN_EXECUTED
gate uring-worker-epoll-wake marked_test "$HONK_CORE_TEST_BIN" "$udp::io_uring_worker_epoll_wakes_on_delayed_reply_while_blocked" HOST_URING_WORKER_EPOLL_BLOCKED_WAKE_EXECUTED
gate uring-direct-alloc-free marked_test "$HONK_CORE_TEST_BIN" "$udp::io_uring_warmed_direct_exchange_allocates_nothing" HOST_URING_DIRECT_ALLOC_FREE_EXECUTED
gate direct-first-flight marked_test "$HONK_CORE_TEST_BIN" control::packet_endpoint::tests::udp::unsniffed_direct_first_flight_uses_the_queue_for_any_payload DIRECT_FIRST_FLIGHT_EXECUTOR=queue_direct
gate capture-watch marked_test "$HONK_XSK_TEST_BIN" topology::capture::tests::capture_watch_subscribes_only_to_link_and_address_notifications CAPTURE_WATCH_CONSTRUCTOR_EXECUTED unshare --net --

gate core-real run_ignored "$log_dir/honk-core-real.log" "$HONK_CORE_TEST_BIN" ebpf::real::tests
gate list-real-tests list_exact "$HONK_CORE_TEST_BIN" \
  ebpf::real::tests::bare_load_holds_no_tracing_links \
  ebpf::real::tests::bindings::private_netns_binding_is_owned_and_detached_by_true_ifindex \
  ebpf::real::tests::bindings::unchanged_plan_keeps_link_ids_and_leaves_foreign_hooks \
  ebpf::real::tests::bindings::role_and_framing_change_updates_links_in_place \
  ebpf::real::tests::bindings::watcher::watcher_reconcile_binds_reprograms_writes_accept_ra_and_releases \
  ebpf::real::tests::bindings::moved_device_recreated_with_same_name_and_index_is_rebound \
  ebpf::real::tests::bindings::full_chain_fails_one_direction_and_retry_does_not_stack \
  ebpf::real::tests::bindings::observation_follows_add_replace_remove \
  ebpf::real::tests::bindings::failure::rejected_update_keeps_old_link_and_commits_the_healthy_direction \
  ebpf::real::tests::bindings::failure::device_deleted_before_verified_apply_reports_failure_without_recreating \
  ebpf::real::tests::bindings::failure::rename_after_planning_is_not_confirmed_and_update_rolls_back \
  ebpf::real::tests::bindings::failure::device_deleted_before_attach_is_a_topology_change_not_an_attach_failure \
  ebpf::real::tests::bindings::lazy::absent_interfaces_start_pending_then_bind_release_and_rebind \
  ebpf::real::tests::bindings::lazy::startup_refuses_nested_entry_while_binding_the_ordinary_lan \
  ebpf::real::tests::bindings::lazy::only_one_interface_missing_binds_the_down_one_at_startup \
  ebpf::real::tests::bindings::lazy::startup_attach_failure_degrades_and_recovers_without_stacking \
  ebpf::real::tests::bindings::lazy::bridge_member_leaving_releases_master_links_and_a_recreated_bridge_rebinds \
  ebpf::real::tests::bindings::lazy::accept_ra_and_rp_filter_are_written_on_sight_for_dotted_names \
  ebpf::real::tests::bindings::lazy::watcher_binds_on_an_event_from_the_subscription_startup_opened \
  ebpf::real::tests::bindings::framing::gre_binds_l3_only_when_point_to_point \
  ebpf::real::tests::bindings::framing::collect_md_gre_binds_l3 \
  ebpf::real::tests::mandatory_helpers::mandatory_programs_call_no_probe_read_helper \
  ebpf::real::tests::socket_identity::occupied_sock_ops_slot_refuses_startup_without_leaving_links \
  ebpf::real::receive_trace::tests::receive_trace_family_failure_is_isolated \
  ebpf::real::receive_trace::tests::receive_trace_registration_loss_and_successful_zero_byte \
  ebpf::real::receive_trace::tests::receive_trace_stays_armed_between_receives \
  ebpf::real::receive_trace::tests::receive_trace_ignores_other_processes
gate core-receive-trace run_ignored "$log_dir/honk-core-receive-trace.log" "$HONK_CORE_TEST_BIN" ebpf::real::receive_trace::tests
route_health_test=ebpf::real::routing::tests::dns_ownership::health::accepted_prefix_failure_updates_real_tc_admission
gate list-route-health list_exact "$HONK_CORE_TEST_BIN" "$route_health_test"
gate core-route-health run_ignored "$log_dir/honk-core-route-health.log" "$HONK_CORE_TEST_BIN" "$route_health_test" --exact
udp_route_health_test=ebpf::real::routing::tests::dns_ownership::health::accepted_udp_prefix_failure_updates_real_tc_admission
gate list-udp-route-health list_exact "$HONK_CORE_TEST_BIN" "$udp_route_health_test"
gate core-udp-route-health run_ignored "$log_dir/honk-core-udp-route-health.log" "$HONK_CORE_TEST_BIN" "$udp_route_health_test" --exact
gate core-routing run_ignored "$log_dir/honk-core-routing.log" "$HONK_CORE_TEST_BIN" ebpf::real::routing::tests \
  --skip "$route_health_test" --skip "$udp_route_health_test"
gate datapath run_ignored "$log_dir/ebpf-datapath.log" "$HONK_DATAPATH_TEST_BIN"
gate nfqueue run_ignored "$log_dir/honk-nfqueue.log" "$HONK_NFQUEUE_TEST_BIN" nfqueue_service_isolated_netns_kernel_contract
gate list-netns-tests list_exact "$HONK_CORE_TEST_BIN" \
  control::tests::bond_binding::netns_bond_lan_tcp_udp_master_reply_and_failover \
  control::tests::bond_binding::netns_bond_wan_only_local_failover \
  control::tests::bond_binding::netns_bond_inactive_member_respects_receive_admission \
  control::tests::bond_binding::netns_bond_bridge_port_keeps_native_udp_reverse_path \
  control::tests::bond_binding::netns_bond_non_lacp_modes_proxy_tcp_udp \
  control::tests::tcp_binding::netns_tcp_accepted_fd_proves_original_syn \
  control::tests::tcp_tuple_reuse::netns_tcp_reuses_tuple_during_daens_time_wait \
  control::tests::udp_fullcone::netns_udp_full_cone_source_contract \
  control::tests::vlan_frames::netns_vlan_client_on_parent_lan_is_forwarded_natively \
  control::tests::vlan_frames::netns_vlan_device_lan_is_proxied_beside_its_parent \
  control::tests::vlan_frames::netns_vlan_priority_tagged_lan_client_is_still_proxied \
  control::tests::vlan_frames::netns_vlan_host_connection_on_parent_wan_is_native \
  control::tests::vlan_frames::netns_vlan_device_wan_intercepts_host_connection \
  control::tests::vlan_frames::netns_macsec_upper_device_lan_flow_is_classified \
  ebpf::real::routing::tests::dns_ownership::tcx::unsupported_lan_ingress_frames_continue_tcx_without_marking
gate core-netns run_ignored "$log_dir/honk-core-netns.log" "$HONK_CORE_TEST_BIN" netns
watcher_test=ebpf::real::iface_watch::tests::route_only_change_wakes_network_subscription
gate list-iface-watch list_exact "$HONK_CORE_TEST_BIN" "$watcher_test"
gate core-iface-watch run_ignored "$log_dir/honk-core-iface-watch.log" "$HONK_CORE_TEST_BIN" "$watcher_test" --exact
native_lifecycle_test=control::lifecycle::tests::ordinary_shutdown_preserves_live_tcp_until_graceful_completion
gate list-native-lifecycle list_exact "$HONK_CORE_TEST_BIN" "$native_lifecycle_test"
gate core-native-lifecycle run_ignored "$log_dir/honk-core-native-lifecycle.log" "$HONK_CORE_TEST_BIN" control::lifecycle::tests
race_test=control::connection::tcp::dial_permit_scope_tests::direct_race_preserves_per_flow_marks
gate list-socket-marks list_exact "$HONK_CORE_TEST_BIN" "$race_test"
gate core-socket-marks run_ignored "$log_dir/honk-core-socket-marks.log" "$HONK_CORE_TEST_BIN" "$race_test" --exact
mark_test=proxy::packet::socket_mark_tests::socket_marks_preserve_global_and_direct_flow_isolation
gate list-outbound-socket-marks list_exact "$HONK_OUTBOUND_TEST_BIN" "$mark_test"
gate outbound-socket-marks run_ignored "$log_dir/honk-outbound-socket-marks.log" "$HONK_OUTBOUND_TEST_BIN" "$mark_test" --exact
mkdir -p "$log_dir/complete"
xdp_daemon_smoke() {
  HONK_XDP_CORE_TEST_BIN="$HONK_CORE_TEST_BIN" HONK_XDP_XSK_TEST_BIN="$HONK_XSK_TEST_BIN" HONK_XDP_ARTIFACT_ROOT="$log_dir/complete" \
    bash "$repo/.github/ci/xdp-daemon-smoke.sh" "$HONK_XDP_DAEMON" all \
    2>&1 | tee "$log_dir/honk-xdp-daemon.log"
}
gate xdp-daemon-smoke xdp_daemon_smoke
# TUN uses the same fresh executable, independently of the eBPF Cargo feature.
tun_tests=(
  tun::setup::tests::kernel_tun_exclusive_fd_and_containment_are_owned
  control::packet_endpoint::tests::startup::tun_dns_bind_starts_with_prepared_addresses_and_marks_both_transports
  control::dns_listener::tests::tun_prepared_listener_marks_tcp_udp_and_accepted_sockets
  clash_api::sampler_tests::netns_tun_listener_marks_accepted_sockets
  native_api::startup::tests::netns_tun_listener_marks_accepted_sockets
)
# Each case is its own gate: its existence check, then its run.
for tun_test in "${tun_tests[@]}"; do
  tun_scope=${tun_test%::*}
  tun_gate=${tun_scope##*::}::${tun_test##*::}
  gate "list-tun-$tun_gate" list_exact "$HONK_CORE_TEST_BIN" "$tun_test"
  gate "tun-$tun_gate" run_ignored "$log_dir/honk-tun-consumers.log" "$HONK_CORE_TEST_BIN" "$tun_test" --exact
done
tun_readiness_test=tun::tests::writable_readiness_retries_the_same_lease_without_new_input
tun_readiness() {
  check_listed "$HONK_CORE_TEST_BIN" "$tun_readiness_test"
  "$HONK_CORE_TEST_BIN" "$tun_readiness_test" --exact --test-threads=1 \
    2>&1 | tee "$log_dir/honk-tun-readiness.log"
}
gate tun-readiness tun_readiness
tun_daemon_smoke() {
  HONK_TUN_ARTIFACT_ROOT="$log_dir" \
    bash "$repo/.github/ci/tun-daemon-smoke.sh" "$HONK_XDP_DAEMON" \
    2>&1 | tee "$log_dir/honk-tun-daemon.log"
}
gate tun-daemon-smoke tun_daemon_smoke
gate host-smoke host_smoke
# xdp-daemon-smoke picks its ignored tests itself, so only its part can tell what no gate ran.
case $part in all|daemon-smoke) finish report ;; *) finish ;; esac
