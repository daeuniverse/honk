Internal
- Core routing and DNS share the same observation code with or without the native API. Recording still requires an attached recorder; Clash-only mode keeps its name-based selection.
- Rust callers constructing `ConnectionEntry` without `native-api` must now supply `routed_outbound`, `native_flow_id`, and `rule_traffic`; use `None` when there is no such evidence.
