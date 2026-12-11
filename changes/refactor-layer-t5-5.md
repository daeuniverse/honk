Changed

- DNS now executes named resolvers, node-host rules and flat routing policies. Changing the effective DNS cache capacity requires a restart.
- Persisted answers use a new exact-key format; older saved answers are ignored.
