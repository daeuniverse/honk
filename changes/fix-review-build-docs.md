Security

- Update `serde_json` and `curve25519-dalek` to versions without published security advisories.
- The install guide now creates `/etc/honk/config.dae` with mode 0600, so other local users cannot read the secrets in it.
