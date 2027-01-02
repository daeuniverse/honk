Fixed

- Native probes report `not_started` for items the job deadline left unstarted, `timeout` for timeouts reported before the attempt deadline and `connection_refused` for refused socket connections (not a refusal a proxy reports), instead of `deadline` or `probe_failed`.
