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
# A hung gate prints nothing before the step timeout; record every task's
# state and kernel stack first so the uploaded guest output shows where.
(
  sleep 2100
  echo 1 > /proc/sys/kernel/sysrq
  echo t > /proc/sysrq-trigger
  dmesg > "$log_dir/hang-dmesg.txt"
  ps -eo pid,ppid,stat,wchan:32,etime,args > "$log_dir/hang-ps.txt"
) </dev/null >/dev/null 2>&1 &
watchdog=$!
# vng waits for the console to close, so the watchdog and its sleep must not
# hold it or outlive the gate.
trap 'pkill -P "$watchdog" 2>/dev/null || true; kill "$watchdog" 2>/dev/null || true' EXIT

host_smoke() {
  HONK_XDP_DAEMON="$HONK_XDP_DAEMON" \
  bash "$repo/.github/ci/host-daemon-smoke.sh" \
    "${HONK_CI_HOST_INPUTS:?}" "${HONK_CI_HOST_INPUTS_SHA256:?}" \
    2>&1 | tee "$log_dir/honk-host-daemon.log"
}
case ${HONK_CI_HOST_SELECTION:?} in
  all) ;;
  host-ct-reply|host-pname|rawip-host-egress|tunnel-host-egress) host_smoke; exit ;;
  *) exit 2 ;;
esac

test -x "$HONK_IO_LIB_TEST_BIN"
test -x "$HONK_IO_ALLOC_TEST_BIN"

marked_test() {
  local bin=$1 name=$2 marker=$3 log="$log_dir/$3.log" listed
  listed=$("$bin" "$name" --exact --list --format terse)
  test "$listed" = "$name: test"
  shift 3
  "$@" "$bin" "$name" --exact --nocapture --test-threads=1 2>&1 | tee "$log"
  if grep -Fq SKIPPED_HOST_UNAVAILABLE "$log"; then return 1; fi
  grep -Fwq "$marker" "$log"
  grep -Fq 'test result: ok. 1 passed; 0 failed; 0 ignored;' "$log"
}
udp=control::udp_endpoint::direct::tests
marked_test "$HONK_IO_LIB_TEST_BIN" udp::uring::tests::two_socket_batch_preserves_family_packet_info_ecn_gro_and_empty_payload HOST_URING_LOOPBACK_EXECUTED
marked_test "$HONK_IO_LIB_TEST_BIN" udp::uring::tests::epoll_blocked_issuer_wakes_on_async_reply_after_empty_cq HOST_URING_EPOLL_BLOCKED_WAKE_EXECUTED
marked_test "$HONK_IO_ALLOC_TEST_BIN" warmed_io_uring_batch_round_trips_without_allocating HOST_URING_ALLOC_FREE_EXECUTED
marked_test "$HONK_CORE_TEST_BIN" "$udp::provided_buffers_step_down_only_as_far_as_the_budget_requires" HOST_URING_PBUF_LADDER_EXECUTED
marked_test "$HONK_CORE_TEST_BIN" "$udp::io_uring_readable_turn_delivers_reply_without_extra_spin" HOST_URING_SAME_TURN_EXECUTED
marked_test "$HONK_CORE_TEST_BIN" "$udp::io_uring_worker_epoll_wakes_on_delayed_reply_while_blocked" HOST_URING_WORKER_EPOLL_BLOCKED_WAKE_EXECUTED
marked_test "$HONK_CORE_TEST_BIN" "$udp::io_uring_warmed_direct_exchange_allocates_nothing" HOST_URING_DIRECT_ALLOC_FREE_EXECUTED
marked_test "$HONK_CORE_TEST_BIN" control::packet_endpoint::tests::udp::unsniffed_direct_first_flight_uses_the_queue_for_any_payload DIRECT_FIRST_FLIGHT_EXECUTOR=queue_direct
marked_test "$HONK_XSK_TEST_BIN" topology::capture::tests::capture_watch_subscribes_only_to_link_and_address_notifications CAPTURE_WATCH_CONSTRUCTOR_EXECUTED unshare --net --

"$HONK_CORE_TEST_BIN" ebpf::real::tests --ignored --test-threads=1 \
  2>&1 | tee "$log_dir/honk-core-real.log"
for real_test in \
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
  ebpf::real::receive_trace::tests::receive_trace_ignores_other_processes; do
  test "$("$HONK_CORE_TEST_BIN" "$real_test" --exact --ignored --list --format terse)" = "$real_test: test"
done
"$HONK_CORE_TEST_BIN" ebpf::real::receive_trace::tests --ignored --test-threads=1 \
  2>&1 | tee "$log_dir/honk-core-receive-trace.log"
route_health_test=ebpf::real::routing::tests::dns_ownership::health::accepted_prefix_failure_updates_real_tc_admission
test "$("$HONK_CORE_TEST_BIN" "$route_health_test" --exact --ignored --list --format terse)" = "$route_health_test: test"
"$HONK_CORE_TEST_BIN" "$route_health_test" --exact --ignored --test-threads=1 \
  2>&1 | tee "$log_dir/honk-core-route-health.log"
udp_route_health_test=ebpf::real::routing::tests::dns_ownership::health::accepted_udp_prefix_failure_updates_real_tc_admission
test "$("$HONK_CORE_TEST_BIN" "$udp_route_health_test" --exact --ignored --list --format terse)" = "$udp_route_health_test: test"
"$HONK_CORE_TEST_BIN" "$udp_route_health_test" --exact --ignored --test-threads=1 \
  2>&1 | tee "$log_dir/honk-core-udp-route-health.log"
"$HONK_CORE_TEST_BIN" ebpf::real::routing::tests --skip "$route_health_test" \
  --skip "$udp_route_health_test" --ignored --test-threads=1 2>&1 | tee "$log_dir/honk-core-routing.log"
"$HONK_DATAPATH_TEST_BIN" --ignored --test-threads=1 \
  2>&1 | tee "$log_dir/ebpf-datapath.log"
"$HONK_NFQUEUE_TEST_BIN" nfqueue_service_isolated_netns_kernel_contract \
  --ignored --test-threads=1 2>&1 | tee "$log_dir/honk-nfqueue.log"
# Exact checks keep the substring-selected routing/netns runs from silently omitting a case.
for kernel_test in \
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
  ebpf::real::routing::tests::dns_ownership::tcx::unsupported_lan_ingress_frames_continue_tcx_without_marking; do
  test "$("$HONK_CORE_TEST_BIN" "$kernel_test" --exact --ignored --list --format terse)" = "$kernel_test: test"
done
"$HONK_CORE_TEST_BIN" netns --ignored --test-threads=1 \
  2>&1 | tee "$log_dir/honk-core-netns.log"
watcher_test=ebpf::real::iface_watch::tests::route_only_change_wakes_network_subscription
test "$("$HONK_CORE_TEST_BIN" "$watcher_test" --exact --ignored --list --format terse)" = "$watcher_test: test"
"$HONK_CORE_TEST_BIN" "$watcher_test" --exact --ignored --test-threads=1 \
  2>&1 | tee "$log_dir/honk-core-iface-watch.log"
native_lifecycle_test=control::lifecycle::tests::ordinary_shutdown_preserves_live_tcp_until_graceful_completion
test "$("$HONK_CORE_TEST_BIN" "$native_lifecycle_test" --exact --ignored --list --format terse)" = "$native_lifecycle_test: test"
"$HONK_CORE_TEST_BIN" control::lifecycle::tests --ignored --test-threads=1 \
  2>&1 | tee "$log_dir/honk-core-native-lifecycle.log"
race_test=control::connection::tcp::dial_permit_scope_tests::direct_race_preserves_per_flow_marks
test "$("$HONK_CORE_TEST_BIN" "$race_test" --exact --ignored --list --format terse)" = "$race_test: test"
"$HONK_CORE_TEST_BIN" "$race_test" --exact --ignored --test-threads=1 \
  2>&1 | tee "$log_dir/honk-core-socket-marks.log"
mark_test=proxy::packet::socket_mark_tests::socket_marks_preserve_global_and_direct_flow_isolation
test "$("$HONK_OUTBOUND_TEST_BIN" "$mark_test" --exact --ignored --list --format terse)" = "$mark_test: test"
"$HONK_OUTBOUND_TEST_BIN" "$mark_test" --exact --ignored --test-threads=1 \
  2>&1 | tee "$log_dir/honk-outbound-socket-marks.log"
mkdir -p "$log_dir/complete"
HONK_XDP_CORE_TEST_BIN="$HONK_CORE_TEST_BIN" HONK_XDP_XSK_TEST_BIN="$HONK_XSK_TEST_BIN" HONK_XDP_ARTIFACT_ROOT="$log_dir/complete" \
  bash "$repo/.github/ci/xdp-daemon-smoke.sh" "$HONK_XDP_DAEMON" all \
  2>&1 | tee "$log_dir/honk-xdp-daemon.log"
# TUN uses the same fresh executable, independently of the eBPF Cargo feature.
for tun_test in \
  tun::setup::tests::kernel_tun_exclusive_fd_and_containment_are_owned \
  control::packet_endpoint::tests::startup::tun_dns_bind_starts_with_prepared_addresses_and_marks_both_transports \
  control::dns_listener::tests::tun_prepared_listener_marks_tcp_udp_and_accepted_sockets \
  clash_api::sampler_tests::netns_tun_listener_marks_accepted_sockets \
  native_api::startup::tests::netns_tun_listener_marks_accepted_sockets; do
  test "$("$HONK_CORE_TEST_BIN" "$tun_test" --exact --ignored --list --format terse)" = "$tun_test: test"
  "$HONK_CORE_TEST_BIN" "$tun_test" --exact --ignored --test-threads=1 \
    2>&1 | tee -a "$log_dir/honk-tun-consumers.log"
done
tun_readiness_test=tun::tests::writable_readiness_retries_the_same_lease_without_new_input
test "$("$HONK_CORE_TEST_BIN" "$tun_readiness_test" --exact --list --format terse)" = "$tun_readiness_test: test"
"$HONK_CORE_TEST_BIN" "$tun_readiness_test" --exact --test-threads=1 \
  2>&1 | tee "$log_dir/honk-tun-readiness.log"
HONK_TUN_ARTIFACT_ROOT="$log_dir" \
  bash "$repo/.github/ci/tun-daemon-smoke.sh" "$HONK_XDP_DAEMON" \
  2>&1 | tee "$log_dir/honk-tun-daemon.log"
host_smoke
