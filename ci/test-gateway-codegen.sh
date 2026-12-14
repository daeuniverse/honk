#!/usr/bin/env bash
# Run from the workspace root. Cargo also exits zero for ignored or missing tests.
set -uo pipefail
export LC_ALL=C CARGO_TERM_COLOR=never
fail() { echo "$2" >&2; exit "$1"; }

tests=(
    bpf::general::gateway::emit::tests::special_ipv4_preserves_broadcast_bytes_and_pending_targets
    bpf::general::gateway::emit::tests::dns_epoch_index_encodes_four_words_and_three_folds
    bpf::general::gateway::emit::tests::labels_count_both_scalar_slots_and_stack_operations
    bpf::general::gateway::emit::tests::cold_route_call_clears_parser_history_before_passing_scratch
    bpf::general::gateway::emit::tests::dns_bytecode_retains_busy_until_the_final_exchange
    bpf::general::gateway::diagnostics::annotates_targets_regions_and_double_slots
    bpf::general::gateway::ingress_tests::reports_real_gateway_regions_and_statistics
    bpf::general::gateway::stack::rejects_bad_extents_alignment_and_overlapping_live_slots
    bpf::general::gateway::host::tests::host_framing_and_dns_match_linux_slots
    bpf::general::gateway::ingress_tests::physical_xdp_matches_linux_boot_and_data_slots
    bpf::general::gateway::ingress_tests::xdp_preserves_independent_kfunc_indices
    bpf::general::gateway::ingress_tests::managed_dns_replay_targets_one_route_and_keeps_map_roles
    bpf::encoding::tests::gateway_function_btf_has_two_global_typed_entry_points
    bpf::general::gateway::finish_tests::cold_call_and_branch_land_after_scratch_release
    bpf::general::gateway::finish_tests::patches_calls_branches_and_routing_suffix
    bpf::general::gateway::finish_tests::rejects_invalid_assembly_without_budget_fallback
    bpf::general::gateway::finish_tests::enforces_inclusive_branch_and_instruction_limits
    bpf::general::gateway::finish_tests::backward_displacement_includes_negative_i16_limit
)
platform="$(uname -s):$(uname -m)"
case $platform in
    Darwin:arm64) expected=18 ;;
    Linux:x86_64|Linux:aarch64)
        tests+=(
            bpf::general::gateway::tests::epoch_index_matches_all_canonical_address_words
            bpf::general::gateway::finish_tests::load_errors_preserve_precedence_and_shadow_reason
            bpf::tests::gateway_routing_validation_preserves_branches_and_map_authority
            bpf::tests::only_shadow_e2big_is_a_program_verifier_budget_failure
        )
        expected=22 ;;
    *) fail 2 "unsupported Gateway test platform: $platform" ;;
esac
[[ ${#tests[@]} == "$expected" && $(printf '%s\n' "${tests[@]}" | sort -u | grep -c .) == "$expected" ]] ||
    fail 1 "expected $expected distinct cases"

run() {
    echo "+ $*"
    output=$("$@")
    status=$?
    printf '%s\n' "$output"
    if [[ $status != 0 ]]; then
        grep -q '^test result: FAILED\.' <<<"$output" && fail 1 'test failure'
        fail 2 'command could not run successfully'
    fi
    [[ -n $output ]] || fail 2 'command produced no output'
}

for feature in default host; do
    args=(cargo test --locked -p honk-xsk --lib)
    [[ $feature == default ]] || args+=(--features host)
    # Reuse Cargo's exact artifact, never a glob that could pick a stale feature build.
    artifact=$("${args[@]}" --no-run --message-format=json-render-diagnostics | jq -ser '
        [.[] | select(.reason == "compiler-artifact" and .profile.test and
          .target.name == "honk_xsk" and .target.kind == ["lib"] and .executable != null)]
        | if length == 1 then .[0] else error("missing or ambiguous honk-xsk test binary") end
    ') || fail 2 "cannot build $feature tests"
    jq -e --arg feature "$feature" '
        (.features | type == "array") and ((.features | index("host") != null) == ($feature == "host"))
    ' <<<"$artifact" >/dev/null || fail 1 "unexpected Cargo features for $feature tests"
    exe=$(jq -er '.executable' <<<"$artifact") || fail 2 "missing $feature executable"
    run "$exe" --list --format terse
    list=$output
    for test in "${tests[@]}"; do
        [[ $(grep -Fxc "$test: test" <<<"$list") == 1 ]] || fail 1 "missing or duplicate case: $test"
        run "$exe" --exact "$test"
        grep -Eq '^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out;' <<<"$output" || fail 1 "not exactly one nonignored pass: $test"
    done
    run "$exe"
    grep -Eq '^test result: ok\. [1-9][0-9]* passed; 0 failed;' <<<"$output" || fail 1 'empty or unsuccessful library suite'
done
