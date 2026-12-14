Added
- Configuration tools can parse and validate DNS resolver chains, flat routing and cache policies, and direct-only node-host rules. The daemon rejects these policies until it can execute them.
- DNS rejects upstream declarations that differ only in ASCII case, including across included files, instead of silently selecting the last endpoint.
