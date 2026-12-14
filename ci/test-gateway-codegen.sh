#!/usr/bin/env bash
# Run from the workspace root. Cargo also exits zero for ignored or missing tests.
set -uo pipefail
export LC_ALL=C CARGO_TERM_COLOR=never
fail() { echo "$2" >&2; exit "$1"; }

tests=(
    bpf::general::gateway::emit::tests::special_ipv4_preserves_broadcast_bytes_and_pending_targets
    bpf::general::gateway::emit::tests::dns_epoch_index_encodes_four_words_and_three_folds
    bpf::encoding::tests::gateway_function_btf_has_two_global_typed_entry_points
)
[[ ${#tests[@]} == 3 && $(printf '%s\n' "${tests[@]}" | sort -u | grep -c .) == 3 ]] || fail 1 'expected three distinct cases'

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
    run "${args[@]}" -- --list --format terse
    list=$output
    for test in "${tests[@]}"; do
        [[ $(grep -Fxc "$test: test" <<<"$list") == 1 ]] || fail 1 "missing or duplicate case: $test"
        run "${args[@]}" -- --exact "$test"
        grep -Eq '^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out;' <<<"$output" || fail 1 "not exactly one nonignored pass: $test"
    done
    run "${args[@]}"
    grep -Eq '^test result: ok\. [1-9][0-9]* passed; 0 failed;' <<<"$output" || fail 1 'empty or unsuccessful library suite'
done
