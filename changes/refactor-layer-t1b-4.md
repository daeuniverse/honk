Internal
- Core routing and DNS share the same observation code with or without the native API. Recording still requires an attached recorder; Clash-only mode keeps its name-based selection.
- Rust callers constructing `ConnectionEntry` without `native-api` supply `routed_outbound` and `rule_traffic` (both optional), and set `has_flow` only for a recorded flow.
