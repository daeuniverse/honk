Fixed

- Score rotates UDP recovery probes past silent nodes and honors an explicit `final` when every ordinary UDP member is tripped. Rejected routes no longer spend canary slots, pre-setup hard failures roll back a canary, and a slow-source cooldown cannot leave a healthy replacement unselected.
- Admitted flows still settle against retained members during reload. Score and bare-node health distinguish recent out-of-order carrier failures from duplicates; invalid VLESS Encryption peer records count against the node, not the target. Clash `sources.recovery` counts half-open admissions rather than ordinary retries.
- Rust API: removed `GroupManager::selection_plan_for_target_with_health_fallback` and `GroupManager::urltest_retry_plan_for_target`. Use `dial_plan_for_target(...).0` and `urltest_retry_dial_plan(...).0`, respectively.
