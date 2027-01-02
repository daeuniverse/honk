# Nodes and share links

`node { ... }` declares dialable outbounds from share links and assigns each one a stable runtime identity.

If you are authoring share links or proxy chains rather than structured JSON/YAML/TOML input, jump directly to [Share-link schemes](#share-link-schemes), [VLESS](#vless) ([REALITY and Vision](#reality-and-vision)), [WireGuard](#wireguard), or [Proxy chains](#proxy-chains); the [Fields](#fields) section below lists the complete internal Node model.

## Example

```dae
node {
    iris: 'socks5://10.10.10.1:2077'
    'hk1': 'ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@hk1.example.com:8388#fragment-name'
    'trojan://secret@example.com:443?sni=example.com#trojan1'
    socks5://10.10.10.2:1080
}
```

## Fields

The Node model exposes the fields below. Share links fill the operator-facing fields from the scheme, userinfo, authority, fragment and query; structured loaders, import and runtime fill the rest. None of these fields is a separate key inside dae `node {}`: declare nodes as links or [proxy chains](#proxy-chains) under [`node {}` declarations](#node--declarations).

Flat structured input requires `name`, `protocol`, `address` and `port`, even when `host` is set. A chain gives `protocol: chain`, `address: ""`, `port: 0` and a `hops` list. Defaults in the table are model defaults.

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `id` | UUID | derived | Stable content identity; nil is invalid at runtime. See [Node identity](#node-identity). |
| `name` | string | `""` | Dae tag, decoded fragment, `remark` query, VMess `ps`, or the credential-free `{scheme}-{host}` fallback. |
| `protocol` | enum | `ss` | Derived from the share-link scheme; `chain` for a proxy chain. |
| `address` | string | `""` | `host:port` parsed from the link; it does not supply a missing port. |
| `host` | string | `""` | Explicit server host; otherwise `Node::host()` derives it from `address`. |
| `port` | u16 | `0` | Server port; a WireGuard link requires an explicit nonzero port, other URL-shaped links default to `443`, and a v2rayN VMess payload requires a valid port. |
| `username` / `password` | string? | `null` | Protocol credentials; flat VMess and VLESS read the user UUID from `password`. |
| `encryption` | string? | `null` | SS/VMess cipher or VLESS Encryption client string; Shadowsocks falls back to `aes-128-gcm` at dial time when omitted. See [Encryption](#encryption). |
| `packet_encoding` | `VlessUdpEncoding` | VLESS `auto` | VLESS fallback encoding: `auto`, `native`, `xudp` or `uot-v2`; the canonical URI `packetEncoding=none` maps to `native`. |
| `multiplex` | `VlessMultiplex` | VLESS `{"protocol":"off"}` | VLESS carrier selection: `off`, `h2` or `xray`; shapes are under [VLESS UDP and multiplexing](#vless-udp-and-multiplexing). |
| `plugin` / `plugin_opts` | string? | `null` | SIP002 plugin metadata; subscription import rejects a non-empty value because proxy plugins are unsupported. |
| `transport` | string | `"tcp"` | Stream transport: empty or `tcp`, `ws`, `grpc`, or canonical `xhttp`, which input `splithttp` normalizes to; see [Stream transports](#stream-transports). |
| `tls` | bool | `false` | Stream TLS flag; Trojan and AnyTLS links enable it, and canonical VLESS links keep the historical enabled default. |
| `sni` | string? | `null` | TLS server name; non-empty `sni` and `peer` claims must agree, then an unconsumed `host` supplies the fallback. |
| `tls_alpn` | string[] | `[]` | Raw-TCP TLS ALPN names for AnyTLS and TCP Trojan/VMess/VLESS. See [`tls_alpn`](#tls_alpn). |
| `skip_cert_verify` | bool | `false` | Certificate-verification bypass from the `allowInsecure`, `allow_insecure` and `insecure` claims. See [`skip_cert_verify`](#skip_cert_verify). |
| `ech_enabled` | bool | `false` | Static ECH config present, or `ech=1`/`true`/`<domain>`. |
| `ech_config` | string? | `null` | Base64 ECHConfigList from `ech_config` or `echconfig`. |
| `ech_config_path` | string? | `null` | Structured-loader path to a base64 ECHConfigList; not a share-link query. |
| `ech_query_server_name` | string? | `null` | Explicit HTTPS record owner for dynamic ECH. Requires `ech_enabled: true` and no static list or path. |
| `reality_public_key` | string? | `null` | REALITY X25519 public key from `pbk`. |
| `reality_short_id` | string? | `null` | REALITY short ID from `sid`. |
| `reality_spider_x` | string? | `null` | Stored `spx`; a REALITY link defaults it to `/`. |
| `flow` | string? | `null` | VLESS `xtls-rprx-vision` or `xtls-rprx-vision-udp443`; Shadowrocket `xtls=2` selects the base flow. |
| `network` | string? | `null` | Packet capability for supported protocols; independent of VMess JSON `net` and other stream-transport fields. |
| `udp_over_tcp` | bool | `false` (omitted on output) | Enables non-connect UoT v2 for VMess when `network` permits UDP. |
| `ws_path` / `ws_host` | string? | `null` | At upgrade time an empty path becomes `/` and a relative path gains a leading `/`. Existing escapes and the query are preserved. The request URI and Host header bracket bare IPv6 literals. An explicit Host keeps its port. |
| `ws_headers` | object | `{}`; empty maps are omitted on output | Additional WebSocket upgrade headers. See [`ws_headers`](#ws_headers). |
| `grpc_service` | string? | `null` | gRPC `serviceName` or `service_name`; over ordinary TLS, `:authority` uses `sni` when set, otherwise the node host (bare IPv6 literals are bracketed). |
| `xhttp` | object? | omitted | Canonical XHTTP options in flat structured input and output. See [`xhttp`](#xhttp). |
| `hy2_auth` / `hy2_obfs` | string? | `null` | Hysteria2 authentication and salamander password. |
| `hy2_up_mbps` / `hy2_down_mbps` | u32? | `null` | [Hysteria2 bandwidth hints](#hysteria2). |
| `hy2_port_hopping` / `hy2_hop_interval` | string? / u64? | `null` | Hysteria2 `mport` port list and `mhop` hop seconds. See [`hy2_port_hopping` / `hy2_hop_interval`](#hy2_port_hopping--hy2_hop_interval). |
| `hy2_init_stream_recv_window` / `hy2_init_conn_recv_window` | u64? | `null` | Hysteria2 QUIC receive windows. See [`hy2_init_stream_recv_window` / `hy2_init_conn_recv_window`](#hy2_init_stream_recv_window--hy2_init_conn_recv_window). |
| `hy2_disable_mtu_discovery` | bool? | `null` | Hysteria2 compatibility alias for `quic_disable_mtu_discovery`. |
| `quic_disable_mtu_discovery` | bool | `false` | Stop sending path MTU probes for Hysteria2, TUIC and Juicity. |
| `quic_mtu` | u16? | `null` | QUIC UDP payload size from `mtu`. See [`quic_mtu`](#quic_mtu). |
| `tls_pin_sha256` | string? | `null` | Leaf-certificate SHA-256 pin from `pinSHA256` or `pin_sha256`. See [`tls_pin_sha256`](#tls_pin_sha256). |
| `tuic_uuid` / `tuic_password` | string? | `null` | TUIC credentials; flat aliases must agree with `username` / `password`. |
| `tuic_congestion` / `tuic_alpn` | string? | `null` | TUIC `congestion_control` and comma-separated `alpn`; see [TUIC and Juicity](#tuic-and-juicity). |
| `tuic_init_stream_recv_window` / `tuic_init_conn_recv_window` | u64? | `null` | TUIC QUIC receive windows; effective defaults are 8 MiB / 8 MiB, with the conn window auto-tuned up to 32 MiB. |
| `juicity_uuid` / `juicity_password` | string? | `null` | Juicity credentials; flat aliases must agree with `username` / `password`. |
| `anytls_password` | string? | `null` | AnyTLS secret copied from the link userinfo. |
| `anytls_min_idle_session` | usize? | `null` | Requested idle-session floor from `min_idle_session`; effective default `0`, bounded by the eight-session pool cap. |
| `anytls_idle_session_check_interval` | u64? | `null` | Parsed `idle_session_check_interval` seconds; current runtime janitor cadence remains fixed at 30 s. |
| `anytls_idle_session_timeout` | u64? | `null` | Idle eviction from `idle_session_timeout`; effective default 30 s. |
| `hops` | string[] | omitted | Chain hop node names from entry to exit. Other protocols discard the field and warn if the list is nonempty. |
| `wg_private_key` / `wg_public_key` | base64 string | required for WireGuard | Our private key and the single peer's public key; each decodes to exactly 32 bytes |
| `wg_preshared_key` | base64 string? | null | Optional 32-byte peer PSK; all-zero means absent |
| `wg_addresses` | string[] | required for WireGuard | At least one tunnel address, at most one IPv4 and one IPv6; valid prefix suffixes are accepted and removed without masking the host |
| `wg_mtu` | u16 | `1420` | Inner IP MTU; `1280..=65472` with a local IPv6 address, `576..=65472` for IPv4 only (65472 is the largest value whose padded, encrypted datagram fits one IPv4 UDP payload); zero and out-of-range input reject |
| `wg_keepalive` | u16? | null | Persistent keepalive seconds; `0` disables it |
| `wg_reserved` | byte[3]? | null | WARP client identifier; the driver preserves it in header bytes 1–3; all-zero means absent |
| `wg_allowed_ips` | CIDR string[] | `["0.0.0.0/0", "::/0"]` | Single-peer destination/source prefixes; mask host bits, sort and deduplicate before identity; an explicit empty list rejects |
| `wg_tcp_congestion_control` | string? | `bbr` (omitted) | Inner TCP congestion control: `bbr` (default, BBRv3 excluding ECN, omitted from serialized output) or `cubic`. WireGuard-only; stripped with a warning on other protocols. Excluded from node identity; changing it replaces the live WireGuard tunnel on hot reload without counting as a node failure. |
| `mark` | u32? | `null` | Structured-model outbound `SO_MARK`; not a dae share-link query. |
| `tags` | string[] | `[]` | Classification metadata; not a dae share-link query. |
| `subscription_id` / `group_id` | UUID? | `null` | Import and runtime ownership metadata. |
| `created_at` / `updated_at` | datetime | current time | Runtime metadata. |

All nodes require a nonempty name. Physical proxies require an effective host and an explicit nonzero `port`. `address` does not supply a missing port, and address-only IPv6 requires an explicit `host`. The injected `direct` and `block` nodes are endpoint-exempt. A [chain](#proxy-chains) requires an empty host and address and port `0`.

In URL userinfo, Trojan, AnyTLS, VLESS and VMess use the password part of `user:pass`, or the whole userinfo when it has no colon. Hysteria2 keeps `user:pass` whole, TUIC and Juicity read `uuid:password`, and SOCKS5 keeps both parts. Credentials are percent-decoded and must be valid UTF-8. Write a literal `:` or `@` inside a secret as `%3A` or `%40`.

### `tls_alpn`

Sets the raw-TCP TLS ALPN list for AnyTLS and for Trojan, VMess and VLESS on TCP. Each name must be 1–255 bytes. The default is `[]`.

XHTTP canonicalizes omission or `h2` to `["h2"]`, including REALITY and explicit cleartext H2.

honk rejects the node when another protocol, a disabled-TLS context, REALITY, WS/gRPC or a QUIC override carries a non-empty value. TUIC keeps its own `tuic_alpn`.

Only structured input and imports set this list; outside XHTTP, share-link `alpn` stays compatibility-only and is not stored.

### `skip_cert_verify`

Skips certificate verification. The value comes from `allowInsecure`, `allow_insecure` and `insecure` claims that agree; the default is `false`.

Share-link booleans ignore surrounding whitespace and ASCII case:

| Value | Certificate verification |
| --- | --- |
| `true`, `yes`, `1`, `on` | Disabled |
| `false`, `f`, `no`, `n`, `0`, `off`, `t`, `y` | Enabled |
| Empty or unknown text, or conflicting aliases | Reject the link |

**Security change:** `yes` and `on` previously left verification enabled. They now disable it and emit a warning. Use explicit `true` or `false` and review these links before upgrading. Native structured booleans remain typed; strings and numbers are not coerced.

### `ws_headers`

Adds WebSocket upgrade headers as a string map. Names normalize to lowercase; equal-value aliases merge, and conflicting aliases reject. A map holds at most 64 entries and 16 KiB of name and value bytes, and control bytes reject. The default is `{}`, and an empty map is omitted on output.

honk rejects reserved header names: `host`, `connection`, `upgrade`, `sec-websocket-key`, `sec-websocket-version`, `sec-websocket-extensions`, `sec-websocket-accept`, `sec-websocket-protocol`, `content-length`, `transfer-encoding`.

honk rejects a non-empty map on a non-WebSocket stream transport. A protocol without a stream transport drops the field. `null` is invalid.

Only subscriptions and structured input supply headers; no share-link dialect carries them.

### `xhttp`

Holds canonical XHTTP options in flat structured input and output. `{}` selects the defaults; `null` is rejected.

Options on another transport reject the node.

See [XHTTP over H2](#xhttp-over-h2) for the option names, bounds and normalization.

### `hy2_port_hopping` / `hy2_hop_interval`

Selects Hysteria2 port hopping: the `mport` port list and the `mhop` hop interval in seconds.

`mport` takes comma-separated ports and inclusive ranges, such as `443,5000-5010`; empty segments are skipped. A repeated port or an overlapping range rejects the node before dialing, including `443,443`; a singleton stays valid. The official client form with hop ports in the authority (`:443,5000-6000`) is equivalent to `mport`; specifying both rejects, and a malformed embedded list fails at parse time. The embedded authority form still rejects empty segments.

`mhop` is a bare unsigned integer in seconds: write `30`, not `30s`. `500ms` and `1s` are ignored with a redacted warning. The default is `30`, and a configured value clamps to the upstream minimum of `5`.

Valid specifications keep their spelling.

```dae
node {
    hy2: 'hysteria2://secret@example.com:443?mport=20000-30000&mhop=30#hy2'
}
```

### `hy2_init_stream_recv_window` / `hy2_init_conn_recv_window`

Overrides the two Hysteria2 QUIC receive windows in bytes. Each value is an unsigned integer below `2^62`; larger values load but fail when the QUIC connection is created. The defaults are 8 MiB / 8 MiB. Adaptive flow control tunes the connection window while the application drains it quickly; quiche caps receive-window growth at the larger of the configured window and 32 MiB.

In a share link, honk ignores a malformed value rather than rejecting the link.

### `quic_mtu`

`mtu` sets the initial send limit and the advertised receive limit in bytes. Share links accept 1200–65527. The defaults depend on how QUIC reaches the server.

| QUIC transport | Initial send limit | Advertised receive limit |
| --- | ---: | ---: |
| Direct socket | 1252 | 65527 |
| Direct Hysteria2 socket with Salamander | 1252 | 65519 |
| UDP association from a preceding hop | 1252 | 65527 |
| Other packet carriers | 1252 | 1252 |

The flat `quic_mtu` field accepts any `u16`. A direct socket clamps the value to 1200–65527 at connection setup. With Salamander, it reserves eight bytes for the salt and caps both limits at 65519. Path MTU discovery can further limit sends.

For a packet carrier, honk takes the smaller of the configured or default limit and the carrier capacity, then subtracts filter overhead. QUIC needs at least 1200 bytes in each direction after this adjustment.

`quic_disable_mtu_discovery` affects probes only. It changes neither the receive limit nor GSO eligibility.
Hysteria2 accepts both flat keys if they agree and writes both when true. False omits the new key; the old key stays `null` in JSON/YAML and absent in TOML.
TUIC and Juicity ignore the old key with a warning. Other protocols discard both keys, even explicit `false`.

Share links check `disablePathMTUDiscovery`, `disable_mtu_discovery`, then `disable-mtu-discovery`.
The first spelling present wins; its last occurrence counts. Only `1` or case-insensitive `true` disables discovery. Spaces are significant.
Export writes `disablePathMTUDiscovery=1` only when discovery is disabled. Changing the switch preserves the node ID but replaces the runtime.

A value above 1252 enables GSO on regular sockets, excluding the Hysteria2 obfuscation and hopping socket. `HONK_QUIC_GSO` overrides this choice for regular sockets: `1` or case-insensitive `true` enables GSO, and any other value disables it; see [environment variables](./cli.md#environment-variables). A GSO `EMSGSIZE` switches the connection to unsegmented sends.

In a share link, a malformed or out-of-range `mtu` is ignored rather than rejecting the link.

```dae
node {
    quic_mtu: 'tuic://00000000-0000-4000-8000-000000000001:secret@edge.example:443?mtu=1300#quic-mtu'
}
```

### `tls_pin_sha256`

Pins the leaf certificate; a match replaces chain and hostname verification on any TLS or QUIC protocol. Takes 64 hex digits, with colons and whitespace ignored.

The link sources are `pinSHA256` and, when that is absent, `pin_sha256`. The default is `null`.

Hysteria2 share links discard exactly empty pin values before applying the usual alias and last-value precedence; if no pin remains, the node has none. Elsewhere an empty pin is rejected. A selected malformed nonempty pin is always rejected.

```dae
node {
    hy2_pin: 'hysteria2://secret@example.com:443?pinSHA256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef#hy2-pin'
}
```

### Structured-loader compatibility

TOML, YAML, and JSON retain the legacy flat node keys. Loading reads fields owned by the selected `protocol`. honk strips non-default fields from other protocols without rejecting the node and lists their names in one warning. For example, `tls: true` on an `ss` node is ignored with a warning rather than enabling TLS.

VMess and VLESS read the user UUID from `password`; `id` is the node identity, not a credential.

`username` is not a credential alias for Trojan, VLESS, Hysteria2, or AnyTLS. Without the protocol's effective credential field, a supplied `username` is stripped with a targeted warning, preserving legacy behavior and IDs.

Values used by the selected protocol still undergo normal parsing and validation. honk's own output remains round-trip safe. With `store_subscribe`, a raw subscription body is persisted only after successful parsing. A rejected refresh leaves the last valid body untouched.

`vless_mode` is removed from VLESS flat input; use `network` for packet permission, `packet_encoding` for fallback, and `multiplex` for carrier selection. Its raw presence rejects the node even when its value is `null` or an old recognized spelling. The only remaining `vless_mode: "legacy"` field is a non-VLESS serialization placeholder retained for flat-format compatibility. It does not configure VLESS, and non-VLESS behavior and identity are unchanged.

Flat credential aliases are compared before incompatible fields are stripped:

| Protocol | Aliases that must agree |
| --- | --- |
| Hysteria2 | `hy2_auth` / `password` |
| TUIC | `tuic_uuid` / `username`; `tuic_password` / `password` |
| Juicity | `juicity_uuid` / `username`; `juicity_password` / `password` |
| AnyTLS | `password` / `anytls_password` |

Missing or null claims are absent. Supplied strings must agree byte for byte, including empty strings and surrounding spaces. An empty credential remains subject to its protocol's requirements. Flat credential fields remain strings; numeric coercion applies only to subscription feeds.

`tls_alpn` is deliberately excluded from legacy stripping; see [`tls_alpn`](#tls_alpn).

VMess cipher claims accept `auto` and `aes-128-gcm`, case-insensitively, and store lowercase names. Empty optional claims use the default. These sources must agree before assignment: JSON `scy`/`security`, encoded share-link `encryption`/`scy`/cipher-valued `security`, and supported feed cipher aliases. Unsupported or conflicting values reject the node. In encoded share links, `security=none` and `security=tls` still select TLS behavior, not a cipher. Record positional ciphers remain lower-priority fallbacks.

TUIC share links and feeds accept only absent, empty, or `native` relay mode. Unsupported `udp-relay-mode`/`udp_relay_mode` claims reject the entry even beside a valid alias.

| Hysteria2 source | Obfuscation rules |
| --- | --- |
| Share link | Require exact lowercase `obfs=salamander`. Absent/empty disables obfuscation; unknown names, including `SALAMANDER`, reject. A missing/empty password disables Salamander. Repeated password claims and `obfs-password`/`obfs_password` must agree. |
| Clash | Accept case-insensitive Salamander with a nonblank password. |
| sing-box | Require an exact lowercase type; reject active incomplete obfuscation objects. |

Duration conversion rejects negative, nonfinite, and out-of-range values instead of saturating them. Structured feed seconds fields round integer milliseconds up: `500ms` and `1000ms` both become `1`, and zero stays zero. Aliases are compared after that conversion. In share links, Hy2 `mhop` follows [`hy2_port_hopping` / `hy2_hop_interval`](#hy2_port_hopping--hy2_hop_interval). AnyTLS share-link durations keep the seconds parser, and dae millisecond settings keep bare/ms/s syntax while truncating fractional milliseconds.

Sing-box `hop_interval`, `idle_session_timeout`, and `idle_session_check_interval` preserve native numeric zero as an explicit value; missing or null remains absent. Hysteria2 records compare every `mhop`, `hop-interval`, and `hop_interval` occurrence after conversion to seconds, rejecting conflicts and invalid values even beside a valid alias.

The outbound constructor uses the same checked decoder for directly constructed nodes.

Every canonical adapter completion applies intrinsic validation: ordinary share links, VMess JSON, standalone flat Node serde, and subscription imports.

- UUID-based protocols require valid UUIDs. Unsupported cipher, transport, packet capability, flow, ALPN context, or hopping sets reject before identity derivation.
- On a TLS or QUIC node, a malformed `tls_pin_sha256` rejects the node before identity derivation, so it is never loaded without its pin. A node list, such as a `node` section or a subscription body, warns and skips that entry; `Node::from_share_link`, which parses a single link, returns an error.
- Without VLESS Encryption, Vision requires TLS or REALITY. Constructed nodes also reject empty SNI/flow/network values that adapters normalize away.
- Feed-only nonempty-password requirements remain format-specific. Optional SOCKS authentication and handler-supported empty credentials remain valid.
- Invalid dae node lines and feed entries retain their existing skip policy; valid siblings survive.
- Parse-only Config fragments remain parse-only, except that invalid contained nodes now reject at construction.
- Standalone serde preserves a supplied ID; runtime identity admission is separate.

Direct `Node::validate()` calls return the same static, redacted errors as adapter completion. Validation errors never include the supplied node name or credential values.

Detailed Config loaders and configuration/registry admission keep the intrinsic field and cause. They add the original one-based node ordinal instead of replacing the reason with a generic invalid-node error. Credential conflicts name the canonical alias field without exposing either value. Standalone `NodeSeed` and Node serde still return redacted generic serde errors.

For VMess JSON with `net: "ws"`, an omitted or empty `host` uses the endpoint host in the WebSocket handshake. A supplied nonempty `host` remains the explicit override.

## `node {}` declarations

Each non-comment line is one share link. Tags and links may be quoted or bare. The [example](#example) covers both forms.

Outside matching quotes, `#` starts a comment at the start of a statement or immediately after an ASCII space or tab.

| Position of `#` | Result | Example |
| --- | --- | --- |
| After whitespace in a bare link | Starts a comment | `ss://…#hk1 # note` keeps the name `hk1`. |
| Joined to text in a bare link | Remains link data | `ss://…#hk2#note` keeps `hk2#note`. |
| Immediately after a closing link quote | Starts a compatibility comment and emits `legacy-glued-hash` at that byte | `'ss://…#hk1'#note` keeps `hk1`. |

Put whitespace before a comment. honk skips the entry with `trailing-entry-text` when other text follows a closing quote. See the [dialect reference](./dialect.md) for quote-error and block rules.

The parser accepts both tagged and untagged entries. A nonempty dae tag names the node. Otherwise a URL link takes its nonempty decoded fragment, then a nonempty `remark` query value, then `{scheme}-{host}`.

An absent or empty VMess JSON `ps` remark uses `vmess-{host}` before validation. A non-empty dae tag then replaces it.

In quoted tags and links, a backslash escapes the next character when locating the closing quote; the source escape is retained in the parsed text.

The parser handles invalid entries as follows:

| Input | Result |
| --- | --- |
| Malformed link with a recognized scheme | Drop the entry with a warning. Known invalid fields retain a specific safe reason and schema path; unknown parse failures use `invalid-node-entry`. |
| Unknown scheme or removed VLESS `vless_mode` | Reject the configuration. |
| Standalone `mux:` or `mux=` line | Reject the configuration. Use the link's exact `packetEncoding=`, `mux=`, and `udp=` query parameters for VLESS packet and carrier choices. |

Diagnostics retain the original node-entry ordinal and source location. They never contain the raw link, value, or node name. Data entrypoints return diagnostics without logging; plain entrypoints report them once.

An accepted link warns only with `legacy-*` codes. Any other warning on a node entry means the parser dropped it. A client validating a single `node { name: 'link' }` declaration in `syntax` mode can distinguish skipped and accepted links by code alone.

In the legacy `ss://base64(method:password@host:port)` form, honk treats decoded credentials as literal text and does not URL-decode them: `%20` stays `%20`, and `?`, `/`, `#`, `:` and `@` remain password characters. The last `@` separates the endpoint; the userinfo may itself be `base64(method:password)`. A decoded payload without `@`, or credentials that cannot supply a method and password, is rejected. URL userinfo forms still percent-decode their credentials. The endpoint, path, query (including `/?plugin=...`) and fragment keep the usual URL handling.

## Node identity

`Node::derive_id()` is the only identity derivation path. For ordinary nodes it computes UUID v5 over the fields below. [Proxy chains](#proxy-chains) use their resolved hop IDs.

```text
protocol|host|port|credential-fingerprint|dial-shape
```

A Hysteria2 node with port hopping uses its hop set in place of `port`, which it never dials.

The credential fingerprint follows each handler's field precedence. The dial shape includes:

- `sni`, transport, and WebSocket/gRPC shape;
- Hysteria2 obfuscation, REALITY parameters, and `flow`;
- effective VLESS TLS posture, UDP permission, fallback encoding, and multiplex paths.

Plaintext VLESS has a different identity from TLS. A REALITY key selects the authenticated transport regardless of a redundant TLS flag.

| Structured `tls_alpn` | Identity derivation |
| --- | --- |
| Nonempty | Derive a child UUID v5 with the base ID as namespace and the JSON tuple `["tls-alpn", <ordered list>]` as name. This separates ALPN from arbitrary credential text. |
| Empty | Retain the base ID. |

Tuning and display metadata do not participate, except VLESS multiplex limits that change a physical path.

VMess keeps its historical ID when `udp_over_tcp` is omitted or `false`, including for `network: tcp`. Enabling UoT v2 changes the ID. A UoT-enabled node restricted to TCP has a different ID from one that permits UDP.

For XHTTP, identity also includes the effective TLS/plaintext posture and every accepted canonical XHTTP option, including headers, padding and POST pacing. Input aliases, header-name casing and equivalent range representations normalize before derivation. Existing TCP/WS/gRPC identity material is unchanged by adding XHTTP.

For WebSocket, a nonempty canonical header map also joins identity. Header-name casing, insertion order and equal-value aliases do not change it; different values do. An absent or empty map preserves the previous identity.

WireGuard identity includes the normalized endpoint host/port and the decoded private, public and preshared keys. It also includes local tunnel host addresses, reserved bytes, masked/sorted/deduplicated allowed IPs, and effective UDP permission. Numeric endpoint spellings and DNS ASCII case normalize. honk discards a `/length` suffix on a local tunnel address without masking the host bits, so the suffix does not change identity. An all-zero preshared key or reserved value is equivalent to omission. MTU, persistent keepalive and `wg_tcp_congestion_control` are excluded because they tune the same authenticated peer rather than select another dial path. Display names, tags, marks and provenance are also excluded. Other protocols' existing identity rules are unchanged.

Before joining, each raw credential field, each dial-shape field and the effective host escape `\` as `\\` and `|` as `\|`. Joined fingerprints are not escaped again. For nodes accepted by `Config::validate`, different identity fields produce different hash material. This guarantee does not cover nodes rejected by full configuration validation, even if `Node::from_share_link` can derive their IDs.

**Breaking upgrade:** every successfully re-derived VLESS node receives a new ID. This includes links that never specified `vless_mode`, UDP-disabled nodes, and nodes with ALPN overrides. ID-keyed health and warm/session state is rebuilt. For that migration, other protocols change ID only when `|` or `\` occurs in the pipe-joined identity fields. A delimiter in ALPN alone does not trigger the change, because ALPN uses a separate JSON child-UUID step.

**Addressed UDP framing:** VLESS nodes receive another new ID when their effective UDP path on port 53, 443, or 54 is UoT v2 or H2MUX. These paths now carry an address per packet, so the change covers `packetEncoding=uot-v2`, `mux=h2mux`, and a pool fallback that reaches either path.

Auto, native, XUDP, Mux.Cool, and UDP-disabled nodes keep their IDs. Direct-node Selector choices use node IDs and are lost when those IDs change. A structured JSON/YAML/TOML configuration follows an old ID in a group's `nodes` to the new ID when loaded.

Migrating IDs does not require deleting the cache. When persistence is enabled and readable:

| State | Effect of a node-ID change |
| --- | --- |
| Direct-node Selector choice | Lost because the pin is keyed by node ID. |
| Sub-group Selector choice | Retained because the choice is keyed by group name. |
| Valid TCP-v4 delay sample no older than 24 hours | Re-keyed by node name at startup. It seeds ranking, not liveness. Renamed or ambiguous duplicate names do not guarantee the same leaf. |

Ready streams already retire with their generation. The `name`/`subtag` filter semantics are unchanged.

Identity is stable across rename, reload, and subscription refresh when the dialable endpoint and dial shape are unchanged. Configuration/runtime assembly rejects duplicate derived IDs. `Node::default()` has a nil ID; construction paths derive it, and the outbound runtime registry rejects any nil ID that reaches it.

## Protocols

| Protocol | Alias | TCP | UDP | Notes |
| --- | --- | --- | --- | --- |
| `ss` | `shadowsocks` in Clash and sing-box `type` only | Yes | Yes | AEAD and Shadowsocks 2022 |
| `trojan` | — | Yes | Yes* | TLS; TCP/WS/gRPC/XHTTP transport |
| `vmess` | — | Yes | Configurable* | AEAD with opt-in UoT v2; TCP/WS/gRPC/XHTTP and REALITY; handler requires `rprx` |
| `vless` | — | Yes | Configurable* | Native UDP, UoT v2, H2MUX, XUDP, Mux.Cool, Encryption, REALITY, and Vision; handler requires `rprx` |
| `socks5` | — | Yes | Yes | CONNECT and UDP ASSOCIATE |
| `hysteria2` | — | Yes | Yes | QUIC/H3, salamander, brutal/BBR, and port hopping |
| `tuic` | — | Yes | Yes | TUIC v5 over QUIC |
| `juicity` | — | Yes | Yes | Juicity over QUIC |
| `anytls` | — | Yes | Yes* | Multiplexed TLS sessions and UoT v2 |
| `wireguard` | `wg` | Yes | Yes* | Single-peer IPv4/IPv6 userspace tunnel; targets are dialed by address inside the peer's allowed IPs |
| `direct` | — | Yes | Yes | Reserved built-in bypass outbound; no share-link scheme |
| `block` | — | No | No | Reserved built-in reject outbound; no share-link scheme |
| `chain` | — | Yes | Requires an eligible prefix and exit | Dials through two to four nodes in order. See [Proxy chains](#proxy-chains). |

`network` can disable packet dialing for Trojan, AnyTLS, VLESS and VMess independently of the stream transport. VMess defaults to TCP-only. Enable UoT v2 only with a compatible sing-box or mihomo peer. Stock Xray and v2ray VMess peers use different UDP framing, so leave UoT off for them. honk supports neither VMess `CMD_UDP` nor XUDP.

| Protocol | UDP behavior |
| --- | --- |
| AnyTLS | Reject payloads above 16 KiB, matching anytls-go 0.0.13's relay buffer. Non-connect UoT v2 carries each datagram's destination and the server's real source address. One stream serves all destinations of a client source; unsolicited replies retain their real source. |
| Trojan | One associate stream serves every destination of a client source and returns each reply's real source. A cooperating server can provide EIM/EIF behavior. Destinations share the stream's head-of-line blocking and fail together. |
| VMess UoT v2 | Addressed datagrams travel over a VMess TCP stream. Loopback tests with a sing-box 1.12.4 inbound cover a single VMess node and a SOCKS5 → VMess chain. |


WireGuard uses the same `network` packet-permission gate: absent, `udp` or `tcp,udp` permits UDP, while `tcp` disables it. This does not prohibit TCP. The inner network is layer 3: a TCP or UDP target is connected by its numeric address and must lie inside `wg_allowed_ips`. Otherwise the flow is refused as a target failure (TCP) or a policy rejection (UDP) without sending anything. A target domain is metadata and is never resolved remotely. When the target's IP family has no tunnel address, the node refuses the TCP or UDP association as a target failure before any handshake starts. Datagrams the peer sends from outside `wg_allowed_ips` are dropped. An inner RST or ICMP unreachable is the target's refusal. A handshake that does not complete is a node failure. A session that expires or a tunnel that is lost while flows use it is also a node failure. Datagrams that fail authentication are dropped silently and never count against the node. A control plane keeps one tunnel registry, shared by its reload generations and DNS forks; dials without a runtime use a separate process-wide registry. Within a registry, the key pair plus the endpoint host string and port identify a tunnel. Two sessions with the same key pair to the same peer would invalidate each other. Runtimes whose complete tunnel settings match, including MTU, keepalive and `wg_tcp_congestion_control`, therefore share one live tunnel. A node with the same key pair and endpoint but different settings replaces the live tunnel. It closes that tunnel's flows with a runtime-closed error, which is not a node failure. Nodes that share key pair and endpoint therefore must agree on every tunnel setting, or they keep replacing each other. The same key pair at different endpoints (a WARP-style list) gives independent tunnels. The tunnel key compares the normalized host string, not a resolved address. A hostname and the IP address it resolves to, or an IPv4 and an IPv6 literal of one server, are different endpoints. They create separate tunnels with separate sessions. See [WireGuard tunnel](../design/outbound.md#wireguard-tunnel).

All tunnels of a process draw their inner-flow buffers from one memory budget. The budget is one eighth of effective memory (the smaller readable host or cgroup limit), between 64 MiB and 4 GiB. When effective memory is unknown, the budget is 256 MiB. Each admitted TCP flow reserves about 33 KiB at admission. At the 64 MiB minimum (512 MiB of effective memory or less), the budget alone admits roughly 2,000 concurrent inner flows. It admits 8,000 at 256 MiB (2 GiB) and 32,000 at 1 GiB (8 GiB). A flow's window beyond that floor is taken from the same budget while it lasts. A few fast downloads therefore use it up before many idle flows do. One tunnel carries at most 4,096 flows and runs on one core. Each registry bounds its live tunnels separately by their fixed cost (4 MiB each, at most 128, derived from the process memory share). The bound is 16 tunnels at 512 MiB of effective memory or less, 64 at 2 GiB, and 128 from 4 GiB. Each registry counts and evicts only its own tunnels, so multiple registries in one process can each reach this bound. Past the bound an unused tunnel in that registry is retired to make room. When every tunnel there is in use, the new dial is refused as local capacity, which is not a node failure.

SOCKS5 UDP ASSOCIATE keeps one control TCP connection and one relay socket per client source, shared by every destination of that source. Each reply returns the real remote peer named in its header. Whether a peer the client never contacted can reach it depends on the server: Dante's default `udp.connectdst: yes` connects its outbound socket only while a single destination has been used.

**UDP full-cone.** These UDP-capable proxy protocols share one association across all destinations of a client source and return each reply's real remote peer:

- Hysteria2, TUIC, Shadowsocks (AEAD and 2022), Juicity, and SOCKS5;
- Trojan, AnyTLS, and VMess with UoT v2 enabled;
- VLESS XUDP/Mux.Cool, UoT v2, and H2MUX.

VLESS native UDP is the exception: its stream names one target. This applies to explicit `native` and to `auto` on UDP/53 and UDP/443 without Vision.

A reply from a previously uncontacted peer is delivered with that peer's source address. This implements the client side of RFC 5780 full-cone. The server must also use one unconnected socket per association and forward replies from any peer. honk cannot override server-side filtering, and `direct` traffic follows the host's NAT. Limits:

- A flow dialed by domain keeps one association per original destination, and its replies project to that destination, so it never gets endpoint-independent mapping.
- All destinations of a source share one association only on one node. A group can send a new destination, or a Score trial, to another node, which has its own mapping.
- With protocol fallback, neither H2MUX nor an Xray UDP pool owns the path. For non-Vision nodes, `packetEncoding=auto` uses connected native UDP on ports 53 and 443. Its stream names one target, so those ports cannot be full-cone. Vision nodes and other ports use Single XUDP. Set `packetEncoding=xudp` to opt in on the native paths.
- Single XUDP is not the default because of its measured cost. Against sing-box 1.12.4 on loopback with unpaced 1200-byte datagrams, it delivered about half of native's goodput and used 1.9–3.3 times the client CPU per MB. Its p99.9 latency tail was heavier; median and cold-start latency showed no measurable difference. XUDP also rejects datagrams above 7,526 bytes.
- A VLESS source whose selected paths differ per port gets one association per selected path, even on one node. An example is an Xray UDP pool with UDP/443 `skip`, where 443 takes the protocol fallback instead of the pool.
- Trojan, Juicity, AnyTLS and VMess UoT v2 carry all destinations of a source on one reliable stream. A stalled destination therefore delays its siblings, and a failed write ends all of them. Datagram carriers (Hysteria2, TUIC, Shadowsocks, SOCKS5) do not.
- Port-53 flows do not publish client reply framing in the datapath, so an unsolicited reply to a port-53 flow depends on host forwarding.
- All client sources share one process-wide foreign-reply socket pool, with one socket per peer address and a cap of seven sockets per endpoint of capacity. A new foreign peer above the cap evicts the least recently used socket. The janitor closes a socket unused for one NAT timeout.
- Replies from a source's 64 most recently closed destinations are dropped instead of delivered as foreign replies. This covers connection closure and dead-node purges. Rebinding removes a destination from the list; the 65th closure removes the oldest entry. Idle expiry and transport errors do not add entries, so those peers can still send foreign replies while the source lives. Bound flows are unaffected.

For protocols that own `network`, flat structured input accepts comma-separated `tcp`/`udp` tokens, ignoring token whitespace and ASCII case. `tcp` disables UDP, while `udp` and `tcp,udp` both permit it. Empty or whitespace-only text becomes absent and keeps the protocol's default capability. An unknown token such as `quic`, or an empty token inside a nonempty list, rejects the node. This controls UDP admission only; `udp` adds no TCP rejection policy.

VMess and VLESS nodes still parse without the `rprx` Cargo feature, but no handler is registered and dialing fails with `No handler for protocol`. Normal feature-off builds do not allocate VLESS pools or carrier semaphores. `honk-core` and `honk-tool` enable `rprx` by default.

`honk-core` injects `direct` and `block` at startup and reload with fixed reserved IDs. User nodes may use neither those names nor those protocols. Groups do not draw them from the pool: only `filter: name(direct)` or `name(block)` spelled exactly admits one; see the [group reference](./groups.md#filter-resolution).

## Protocol parameters

### Shadowsocks 2022

The legacy AEAD methods `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305` and its alias `chacha20-poly1305` take an ordinary password. Method names are case-insensitive; other methods fail handler construction. Shadowsocks 2022 methods take standard Base64 PSKs:

| Method | Decoded base64 PSK length |
| --- | --- |
| `2022-blake3-aes-128-gcm` | 16 bytes |
| `2022-blake3-aes-256-gcm` | 32 bytes |
| `2022-blake3-chacha20-poly1305` | 32 bytes |

An incorrect or non-base64 key fails handler construction.

The AES 2022 methods accept a colon-separated PSK chain in `password`, from the first identity key to the user key. Every key must decode to the method's length. `2022-blake3-chacha20-poly1305` takes one PSK only; a chain fails with `Shadowsocks 2022 EIH support only available in AES ciphers`.

UDP replay protection retains separate current and previous server-session
windows. A third session is admitted only after the previous session has been
inactive for 60 seconds. Authentication and response-header validation precede
all receive-session state changes, so an invalid packet cannot reset replay history.

Shadowsocks UDP, legacy AEAD and 2022 alike, keeps one server-facing socket per
client source for all of its destinations. 2022 keeps one session ID, one
increasing packet counter and one set of replay windows across them.

Replies return the real remote address the server reports, so a host that was never
contacted can still reach the client when the server forwards it. A reply that
names a domain other than the dialed one is dropped.

honk never sends a name other than the dialed one per datagram. Real servers
(sing-box 1.12.4) pin their outbound form by the first destination and end the
association on a later different name, so such a name goes out as the numeric
target.

### Stream transports

Stream-capable share links select transport with `type=` or its `network=` alias:

| Value | Transport | Field mapping |
| --- | --- | --- |
| Empty or `tcp` | Raw TCP | — |
| `ws` | WebSocket | `path` → `ws_path`; `host` → `ws_host`; upgrade headers have no share-link field |
| `grpc` | gRPC | `serviceName` or `service_name` → `grpc_service`; over ordinary TLS, `:authority` is `sni` when set, otherwise the node address |
| `xhttp` or input alias `splithttp` | XHTTP | See the H2 profile below. |

Stream-selector claims from `type`, `network`, and compatible `obfs` declarations must agree, including repeated selectors. Unsupported names such as `h2` and `kcp` reject the link during parsing. `sni` is independent. Outside XHTTP, share-link `alpn` remains compatibility-only and is not stored.

Outside XHTTP, a repeated query key takes its last value, and `serviceName`, `pinSHA256` and `ech_config` win over `service_name`, `pin_sha256` and `echconfig`. TLS, SNI, certificate-verification and VMess cipher claims must still agree. Encoded-authority VMess rejects a repeated key with a different value. XHTTP requires repeated `host`, `path`, `mode`, `alpn` and `extra` values to agree.

WebSocket paths and gRPC service names are percent-encoded where a URI cannot carry a character as is, such as a space or non-ASCII text. Existing `%XX` escapes and query delimiters stay unchanged; spaces and non-ASCII text in query values are also encoded (for example, `?tag=a b` becomes `?tag=a%20b`). XHTTP keeps its own escaping rules below.

```dae
node {
    trojan_ws: 'trojan://secret@example.com:443?type=ws&sni=example.com&host=example.com&path=/path#trojan_ws'
    vless_grpc: 'vless://00000000-0000-4000-8000-000000000001@example.com:443?security=tls&type=grpc&serviceName=GunService#vless_grpc'
}
```

VMess accepts v2rayN Base64 JSON (`net`, `host`, `path`, `sni`) and Shadowrocket's `vmess://base64(auto:UUID@host:port)?...` authority form. The latter maps `tls`, `peer`/`sni`, `obfs=websocket|grpc`, `obfsParam`, `path`, and `remark`; standard/URL-safe Base64 and optional padding are accepted. Encoded-authority VMess requires AEAD authentication and `auto`/`aes-128-gcm`; unsupported ciphers and REALITY parameters are rejected, not silently replaced.

The encoded authority may omit `auto:` and follows the same rules as [Shadowrocket VLESS](#shadowrocket-vless). `alterId` must be absent or `0`.

The v2rayN JSON form requires `add`, a UUID `id` and a `port` from 1 to 65535, written as a number or a numeric string. Only `"tls":"tls"` enables TLS. `aid` is ignored; authentication is always AEAD.

```json
{"add":"edge.example","port":443,"id":"00000000-0000-4000-8000-000000000001","ps":"vmess-tls","tls":"tls"}
```

Base64-encode the whole object and append it to `vmess://`. A `?query` or `#fragment` after the Base64 makes the link invalid; name the node with `ps` or a dae tag.

VMess JSON `net` and Shadowrocket transport options select the stream transport. In v2rayN JSON, `"udp_over_tcp": true` is a honk extension. Omission or `false` leaves UoT off. Other types, including `null`, reject the link. On a Shadowrocket encoded-authority link, `packetEncoding=uot-v2` enables UoT and `packetEncoding=none` leaves it off. `udp=0` disables UDP even with UoT enabled. `udp=1` alone keeps the TCP-only default, as does a standalone Clash `udp: true`.

An enabled VMess node exports an encoded authority with `packetEncoding=uot-v2`, also when restricted by `udp=0`. Equivalent `udp` spellings (`1`/`true`, `0`/`false`) may repeat. If the link cannot preserve the node, export fails instead of reverting to JSON. VMess cannot carry a port-hopping Hysteria2 hop.

Valid empty transport spelling is preserved where already used. On non-XHTTP transports, unrelated `mode` and `extra` export fields retain their legacy ignored behavior. Explicit conflicting transport claims still reject the node.

VLESS supports TCP+REALITY+Vision, TCP+REALITY, TCP+WS, TCP+WS+TLS, TCP+gRPC, and the H2 XHTTP profile below. Unencrypted Vision's direct-copy path requires raw TCP with TLS 1.3 or REALITY, not WS/gRPC/XHTTP; encrypted Vision follows the composition rules below.

Vision adds uplink padding and removes downstream padding. Uplink Direct needs
an eligible TLS 1.3 ServerHello before the first complete application-data record;
early data or an undecided inspection-budget expiry ends padding with End on the outer transport.
Each direction switches independently. See the
[Vision support boundary](../design/outbound.md#vision-and-vless-encryption).

#### XHTTP over H2

Trojan, VMess and VLESS share this outbound transport. A single-hop VMess node can carry UoT v2 over XHTTP. This profile supports XHTTP over H2, not full Xray or mihomo configuration parity.

| Security mode | H2 requirement |
| --- | --- |
| Ordinary TLS | Must negotiate `h2`. |
| Authenticated REALITY | Selects H2 by the transport contract even when the server omits ALPN. |
| Explicit cleartext | Requires an H2-capable peer. |

There is no H1/H3 fallback.

```dae
node {
    xhttp: 'vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls&type=xhttp&mode=stream-up&path=%2Fxhttp%2F&sni=edge.example&alpn=h2#xhttp'
}
```

`mode` defaults to `auto`; an empty string is also `auto`:

| Mode | Request layout |
| --- | --- |
| `auto` | Select `packet-up` for ordinary TLS or cleartext, and `stream-one` for REALITY. |
| `packet-up` | Finite ordered POST bodies with a shared-session GET. |
| `stream-up` | Separate streaming POST and GET. |
| `stream-one` | One bidirectional POST. |

VMess JSON also accepts v2rayN's `type` as the mode on `net=xhttp|splithttp`; explicit `mode` and `type` must agree. JSON `fp`, `insecure` and `allowInsecure` are accepted and ignored, as on legacy VMess transports. Certificate verification remains enabled.

URI, VMess JSON and Mihomo imports trim ALPN strings and list members, then omit empty values. Omission selects `h2`. Bodies contain raw proxy bytes despite gRPC/SSE camouflage headers.

| XHTTP request field | Normalization and validation |
| --- | --- |
| `path` | Defaults to `/`. Add leading/trailing slashes before the query without cleaning dot segments or percent escapes. |
| HTTP `host` | Independent of the dial address and SNI. An authority such as `cdn.example:8443`, without scheme, path, userinfo or whitespace. Empty or absent falls back to SNI, then the server host. |
| Path component | A decoded literal. On the wire, Xray-style escaping converts literal `%` to `%25` and percent-encodes spaces, `<`, `>`, and UTF-8 bytes. |
| Query | Sent unchanged and validated as raw HTTP URI syntax. Literal spaces must already be percent-encoded. |
| Whole path and query | At most 16 KiB. Control bytes, DEL and `#` are rejected anywhere. |

URI share-link values are percent-decoded once before this processing. For example, `path=%2Fxhttp%2F` sends `/xhttp/`; Mihomo paths are literal YAML strings.

Directly constructed nodes must call `normalize_stream_transport()` before deriving their IDs. Immutable admission rejects noncanonical XHTTP spelling, options and ALPN.

URI `extra` accepts a percent-encoded JSON object containing `host`, `path` and `mode` with the same meaning, normalization and validation as the top-level fields, plus only the options below. Extra request fields fill absent top-level fields; explicit top-level presence wins even when empty. Repeated URI extras coalesce only when their effective canonical options agree.

VMess JSON accepts `extra` as an object or as a string holding the same JSON. In a URI, `extra` is the percent-encoded object. This object sets a header, a padding range and a separate download endpoint:

```json
{
  "headers": {"X-Client": "honk"},
  "xPaddingBytes": "100-200",
  "downloadSettings": {
    "address": "download.example",
    "port": 443,
    "network": "xhttp",
    "security": "tls",
    "tlsSettings": {"serverName": "download.example", "alpn": ["h2"]},
    "xhttpSettings": {"path": "/download/", "host": "cdn.example"}
  }
}
```

Compacted and percent-encoded, it becomes this link:

```dae
node {
    xhttp_split: 'vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls&type=xhttp&extra=%7B%22headers%22%3A%7B%22X-Client%22%3A%22honk%22%7D%2C%22xPaddingBytes%22%3A%22100-200%22%2C%22downloadSettings%22%3A%7B%22address%22%3A%22download.example%22%2C%22port%22%3A443%2C%22network%22%3A%22xhttp%22%2C%22security%22%3A%22tls%22%2C%22tlsSettings%22%3A%7B%22serverName%22%3A%22download.example%22%2C%22alpn%22%3A%5B%22h2%22%5D%7D%2C%22xhttpSettings%22%3A%7B%22path%22%3A%22%2Fdownload%2F%22%2C%22host%22%3A%22cdn.example%22%7D%7D%7D#xhttp-split'
}
```

| Xray extra key | Flat `xhttp` field | Default | Supported bounds |
| --- | --- | --- | --- |
| `headers` | `headers` | `{}` | At most 64 headers and 16 KiB of names plus values |
| `xPaddingBytes` | `x_padding_bytes`; alias `x-padding-bytes` | `100-1000` | 1–8192 bytes |
| `noGRPCHeader` | `no_grpc_header`; alias `no-grpc-header` | `false` | Boolean |
| `scMaxEachPostBytes` | `sc_max_each_post_bytes`; alias `sc-max-each-post-bytes` | `1000000` | 1–16777216 bytes |
| `scMinPostsIntervalMs` | `sc_min_posts_interval_ms`; alias `sc-min-posts-interval-ms` | `30` | 0–60000 ms; zero disables the minimum interval |

The kebab-case aliases apply only to flat `xhttp` objects.

Ranges accept an unsigned integer, a numeric string such as `"30"`, a `min-max` string or `{"min":N,"max":N}`. An empty string restores the default above. Headers normalize to lowercase and equal aliases coalesce; conflicting aliases, control characters and protocol-managed headers (`host`, `content-type`, `content-length`, `referer`, hop-by-hop headers and trailers) reject. URI/VMess extra JSON rejects duplicate members before map construction. Padding remains enabled. The bounds are local safety limits, not a guarantee that a peer or CDN accepts every value.

Without a configured `User-Agent`, XHTTP requests use Xray's default Chrome `fetch()` headers:

| Headers | Behavior |
| --- | --- |
| Chrome-on-Windows `User-Agent` and `Sec-CH-UA` brands | The major version follows [Xray's estimate](https://github.com/XTLS/Xray-core/blob/836a6fed385b902e437dde43ee9adc82d23a5303/common/utils/browser.go#L26-L34), with a random delay drawn once per process. |
| `Sec-CH-UA-Mobile`, `Sec-CH-UA-Platform`, `DNT`, `Accept-Language`, `Sec-Fetch-Mode: cors`, `Sec-Fetch-Dest: empty`, `Sec-Fetch-Site: same-origin` | Replace configured values of those names, as Xray does. |
| `Accept`, `Priority`, `Cache-Control`, `Pragma` | Added only when not configured. |

CDN bot filters can reject XHTTP requests without these headers. A configured `User-Agent` disables the default set and is sent verbatim. Xray's `chrome`, `firefox`, `edge` and `golang` keywords are not interpreted. These headers are runtime-only and do not change node identity.

Top-level `host`, `path` and `mode` remain authoritative when `extra` is present.

| Compatibility input | Handling |
| --- | --- |
| URI `fp` | Accepted but ignored; global TLS mode owns the fingerprint. |
| `headerType` / `quicSecurity` set to `none` or empty; empty `serviceName` | Accepted but ignored because XHTTP owns HTTP framing. |
| `headers` query | Accepted and dropped only for a JSON object containing solely `Referer`. Xray's padding overwrites that header, so it never reaches the wire. |
| `allowInsecure`, `allow_insecure`, `insecure` | Retain shared TLS semantics; aliases must agree. |
| Extra `noSSEHeader`, `scMaxBufferedPosts`, `scStreamUpServerSecs` | Server-only Xray settings; type-checked and dropped. |
| `xmux` | Accepted and dropped only when all-zero or exactly Xray's fill-in for omitted XMUX: `maxConcurrency` 1, `hMaxRequestTimes` 600–900, `hMaxReusableSecs` 1800–3000, everything else 0. Other values reject. |

Unknown or unsupported options reject the entire node, even when null or empty. These include alternate session/sequence/payload placement, custom upload methods and padding-obfuscation profiles. Mihomo subscriptions use the corresponding `xhttp-opts` fields. Official sing-box and client-record XHTTP transports remain unsupported.

Extra `downloadSettings` is an Xray StreamConfig that sends the GET to a separate endpoint. It inherits nothing from the upload side, including configured headers. Download GETs therefore carry the default Chrome `fetch()` set even when upload requests have a configured `User-Agent`.

| Download setting | Requirement or mapping |
| --- | --- |
| Required fields | `address`, `port`, `network: xhttp`, `security: tls`. |
| `address` | Trimmed and lowercased. Must be a hostname or IPv4 literal because the dialer joins it with the port textually. |
| `tlsSettings.serverName`, `xhttpSettings.path`, `xhttpSettings.host` | Map to `xhttp.download.server_name`, `path`, and `host`. The flat `xhttp.download` object also contains `address`, `port`, and `x_padding_bytes`, which defaults to `100-1000`. |
| Top-level or `tlsSettings` ALPN | Only absent or `h2`. |
| `tlsSettings.fingerprint`, `xhttpSettings.mode` | Checked and ignored. |
| Known members set to null | Treated as absent. |
| HTTP host | Falls back to the download server name, then its address. |

The download peer always verifies TLS. Upload pins, insecure verification, ECH and REALITY do not apply to it. `allowInsecure: true`, REALITY, `sockopt`, download `headers` or `extra`, and any other member reject. Download settings also reject with `stream-one` mode or a REALITY upload.

Each peer has its own carrier pool. A Trojan or VMess node can therefore hold four reusable carriers outside the VLESS process permit. Delay probes and `honk-tool sub` address-family columns describe only the upload endpoint.

XHTTP does not permit TCP Mux.Cool, but UDP-only XUDP carriers remain supported. Existing VLESS UDP permission, packet encoding and UDP/443 policy are unchanged. Packet-up has no wire upload-EOF marker. Shutdown flushes accepted upload bytes and retains the GET for the application's final reply, and closing the logical flow retires its requests.


### Shadowrocket VLESS

The unified parser accepts `vless://base64(auto:UUID@host:port)?...` and the same encoded authority without `auto:`. Standard and URL-safe Base64, with or without padding, are accepted; IPv6 endpoints must be bracketed. The encoded authority must contain a valid UUID and an explicit nonzero port. Malformed encoded authorities are rejected, never treated as hostnames or display names.

The query mapping follows the [Shadowrocket exporter](https://github.com/cedar2025/Xboard/blob/master/app/Protocols/Shadowrocket.php):

| Input | Meaning |
| --- | --- |
| `tls=0` / `tls=1` | Disable / enable TLS. Encoded links without security options default to plaintext; canonical `UUID@host:port` links retain their TLS-on default. |
| `pbk`, `sid`, `spx` without `security` | Select REALITY; a non-empty `pbk` is mandatory. Explicit `security=reality` remains supported. |
| `xtls=0` / `xtls=2` | No flow / `xtls-rprx-vision`. Retired XTLS Direct (`xtls=1`) and unknown values are rejected. |
| `remark` | Display name when a non-empty fragment is absent; decoded once as a query value. |
| `peer` | Explicit SNI alias; nonempty `sni` and `peer` must agree. Empty or whitespace-only names are absent. |
| `obfs=websocket`, `obfsParam`, `path` | WebSocket transport, Host header fallback, and path. |
| `obfs=grpc`, `path` | gRPC transport and service-name fallback. |

honk rejects conflicting TLS/REALITY, flow or transport declarations instead of silently downgrading them. For VLESS, `obfs` accepts only empty/`none`, `websocket`, or `grpc`; honk does not reinterpret unsupported transports as TCP. Canonical `host` and `serviceName`/`service_name` fields keep their existing fallback precedence. Explicit SNI aliases are compared before assignment: equal bytes coalesce, and unequal names reject without case rewriting. Empty or whitespace-only SNI and flow normalize to absent before node-ID derivation. A nonempty flow must be `xtls-rprx-vision` or `xtls-rprx-vision-udp443`.

Clash imports compare `servername`, `server-name`, and `sni`; record imports also compare `tls-name` and `tls-host`, retaining `obfs_sni` as a lower-priority fallback, including Quantumult X WSS Host. Record `off` remains invalid. In share links and VMess JSON, WebSocket `host` is stored only as the Host header; outside WebSocket it is a lower-priority SNI fallback. Ordinary TLS uses the explicit `sni`, then a nonempty WebSocket `Host` without its port, then the endpoint host. An IPv6 literal taken from `Host` or the endpoint is unbracketed for TLS verification and sends no SNI extension. A CDN-fronted node can thus verify the certificate for the distribution named in `Host`.

### Hysteria2

Both `hysteria2://` and `hy2://` are accepted. The entire percent-decoded userinfo is the authentication string: literal `user:password` retains both halves and the colon, matching percent-encoded `user%3Apassword`.

| Link input | Node field / behavior |
| --- | --- |
| userinfo secret | `hy2_auth`; preserves the full `user:password` form rather than taking only the password |
| `obfs=salamander&obfs-password=...` | Exact lowercase `salamander` with a nonempty password sets `hy2_obfs`. Absent/empty obfuscation or a missing/empty password disables it. Unknown obfuscation names reject the link. |
| `upmbps` / `downmbps` | `hy2_up_mbps` / `hy2_down_mbps`. Integer Mbps without a suffix. Upload stays on BBR when unset or zero, or when the server replies `Hysteria-CC-RX: auto`. Otherwise Brutal uses the upload rate as its base. Only a positive response in bytes/s (ASCII digits, at most `u64::MAX`) caps that base. The request uses the same header for download in bytes/s, or `0` if unset. |
| `mport` / `mhop` | `hy2_port_hopping` / `hy2_hop_interval`; see [`hy2_port_hopping` / `hy2_hop_interval`](#hy2_port_hopping--hy2_hop_interval) |
| `pinSHA256` | `tls_pin_sha256`, replacing PKI/hostname verification |
| `initStreamReceiveWindow` / `initConnReceiveWindow` | QUIC receive-window overrides in bytes |
| `disablePathMTUDiscovery` | Disables QUIC PMTU discovery when `1`/`true` |
| `mtu` | Shared QUIC UDP-payload cap, accepted only in 1200–65527 |
| `sni` / `peer`, insecure aliases, ECH parameters | Shared TLS behavior; nonempty explicit SNI aliases must agree |

`mport` takes comma-separated ports and inclusive ranges such as `443,5000-5010`, skipping empty segments. honk ignores malformed `upmbps`, `downmbps`, receive-window and `mtu` values rather than rejecting the link, and also ignores an `mtu` outside 1200–65527. It parses receive-window values as `u64`, so values at or above `2^62` remain in the node and fail when creating the QUIC connection. TUIC parses its receive windows and `mtu` the same way.

```dae
node {
    hy2: 'hysteria2://secret@example.com:443?sni=example.com&obfs=salamander&obfs-password=obfspw&upmbps=50&downmbps=200&mport=20000-30000&mhop=30#hy2'
}
```

### TUIC and Juicity

| Protocol | Link input | Node field / behavior |
| --- | --- | --- |
| TUIC | `uuid:password` userinfo | Generic `username` / `password`; handler fallback for `tuic_uuid` / `tuic_password` |
| TUIC | `congestion_control` | `cubic`, `new_reno`, or `bbr` (quiche `Bbr2Gcongestion` with BBRv3 parameters); `cubic` when omitted; unknown values warn and fall back to cubic |
| TUIC | `alpn` | Comma-separated ALPN override; share links default to `tuic`; original Clash/Mihomo imports use the source default described below |
| TUIC | `initStreamReceiveWindow` / `initConnReceiveWindow` | Receive-window overrides |
| Juicity | `uuid:password` userinfo | Generic `username` / `password`; handler fallback for `juicity_uuid` / `juicity_password` |
| Juicity | protocol defaults | ALPN `h3`, BBR, and 8 MiB / 8 MiB initial receive windows that the shared adaptive flow control can grow |
| Juicity | UDP | One QUIC bi stream per client source carries every destination; replies return the real remote peer, subject to the server's own UDP socket and egress policy |
| Both | `mtu`, `disablePathMTUDiscovery`, `sni`, insecure aliases, pin, ECH | Shared QUIC/TLS parameters |

```dae
node {
    tuic: 'tuic://00000000-0000-4000-8000-000000000001:secret@edge.example:443?congestion_control=bbr&alpn=h3#tuic'
    juicity: 'juicity://00000000-0000-4000-8000-000000000001:secret@edge.example:443?sni=edge.example#juicity'
}
```

`HONK_QUIC_BBR=v1` warns and keeps `Bbr2Gcongestion`; see [environment variables](cli.md#environment-variables).

Original Clash/Mihomo `proxies` entries materialize `h3` when TUIC `alpn` is missing or null. Explicit nonempty lists retain their order; explicit empty lists or blank strings retain honk's existing `tuic` fallback, not a no-ALPN handshake. This source default does not apply to native share links, flat nodes, sing-box `outbounds`, or textual record formats.

**Upgrade:** imported TUIC nodes that relied on the previous `tuic` fallback must specify `alpn: [tuic]` to retain it. The protocol-specific ALPN does not change the node UUID, but an effective configuration change replaces its runtime for new work; existing flows retain the normal generation-retirement behavior.

### AnyTLS

| Link input | Node field / behavior |
| --- | --- |
| userinfo secret | `password` and `anytls_password` |
| `min_idle_session` | `anytls_min_idle_session`; integer 0–65535, default 0, used as the requested standby floor and bounded by the eight-session pool cap. Invalid values are ignored. |
| `idle_session_check_interval` | Duration stored in seconds; currently not applied, because the janitor cadence is fixed at 30 s |
| `idle_session_timeout` | Duration stored in seconds; defaults to 30 s |

Durations are whole seconds, bare or with an `s`, `m` or `h` suffix. `ms` values round up to whole seconds, so `500ms` becomes 1 s. Invalid values are ignored and keep the default.

```dae
node {
    anytls: 'anytls://secret@edge.example:443?sni=edge.example&min_idle_session=1&idle_session_timeout=1m#anytls'
}
```

## VLESS

<a id="vless-udp-and-multiplexing"></a>

### UDP and multiplexing

VLESS has three independent choices: `udp=0|1` controls packet-dialing permission; `packetEncoding=auto|none|xudp|uot-v2` selects the fallback packet protocol; `mux=off|h2mux|xray` selects the TCP/UDP carrier paths. These choices are not negotiated.

| Canonical URI query | Default | Accepted values and effect |
| --- | --- | --- |
| `udp` | enabled | `1`/`true` permits packet dialing; `0`/`false` disables it without disabling TCP. Text booleans are ASCII-case-insensitive; repeated claims must agree. |
| `packetEncoding` | `auto` | `auto`, `none` (native VLESS command-UDP), `xudp` (Single XUDP), or `uot-v2`. This is the fallback whenever mux does not own the UDP path. |
| `mux` | `off` | `off`, `h2mux`, or `xray`. |
| `padding` | `false` | Exact `true` or `false`, valid only with `mux=h2mux`; selects sing-mux v1 padding. Unlike `udp`, other spellings such as `1` or `TRUE` reject. |
| `concurrency` | `0` | Signed `i16`, valid only with `mux=xray`. Negative disables TCP mux; zero allows 8 concurrent logical children per TCP carrier. A positive value sets that per-carrier concurrency, capped at 128. It does not set the number of physical carriers. |
| `xudpConcurrency` | `0` | Signed `i16`, valid only with `mux=xray`. Negative uses the protocol fallback. Zero shares the TCP pool and its per-carrier concurrency when TCP mux is enabled; otherwise it uses the protocol fallback. A positive value creates a separate UDP pool with that many concurrent logical children per carrier, capped at 128. |
| `xudpProxyUDP443` | `allow` | `reject`, `skip`, or `allow`, valid only with `mux=xray`; the exact UDP/443 precedence is below. |

`packetEncoding`, `mux`, and each mux control may occur at most once. Repeated `udp` claims are accepted only when all values agree.

| `mux` value | TCP and UDP paths |
| --- | --- |
| `off` | Ordinary VLESS TCP; UDP uses `packetEncoding`. UoT v2 opens one non-connect stream per client source for all destinations and returns each reply's real source address. |
| `h2mux` | Logical TCP and sing-mux PacketAddr UDP share the node-owned HTTP/2 carrier pool. UDP uses one stream per client source with per-datagram addressing. `padding=true` selects the existing padded H2MUX wire format. |
| `xray` | Xray Mux.Cool serves each pool enabled by the two concurrency settings. TCP and UDP pooling are independent. |

H2MUX owns both paths, so the fallback encoding does not replace its UDP path. It retains its existing pool policy and does not inherit Mux.Cool's 128-child carrier rollover.

Canonical examples (with a synthetic UUID) are:

```dae
node {
    auto: 'vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls&packetEncoding=auto&mux=off&udp=1#auto'
    h2_padded: 'vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls&packetEncoding=auto&mux=h2mux&padding=true&udp=1#h2-padded'
    xray_shared: 'vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls&packetEncoding=auto&mux=xray&concurrency=0&xudpConcurrency=0&xudpProxyUDP443=skip&udp=1#xray-shared'
    vision_udp_pool: 'vless://00000000-0000-4000-8000-000000000001@edge.example:443?security=tls&flow=xtls-rprx-vision&packetEncoding=auto&mux=xray&concurrency=-1&xudpConcurrency=8&xudpProxyUDP443=skip&udp=1#vision-udp-pool'
}
```

Structured TOML/YAML/JSON separates these fields:

| Field | Meaning |
| --- | --- |
| `network` | Packet permission: `tcp` disables UDP; omission, `udp`, or `tcp,udp` permits it. |
| `packet_encoding` | Fallback: `auto`, `native`, `xudp`, or `uot-v2`. |
| `multiplex` | Tagged carrier selection, with the shapes below. |

| Multiplex protocol | Structured shape |
| --- | --- |
| Off | `{"protocol":"off"}` |
| H2 | `{"protocol":"h2","padding":true\|false}` |
| Xray | `{"protocol":"xray","tcp":N\|null,"udp":"protocol"\|"shared-tcp"\|{"separate":N},"udp443":"reject"\|"skip"\|"allow"}` |

Omitted members default to `padding: false`, `tcp: null`, `udp: "protocol"` and `udp443: "allow"`. Structured `{"protocol":"xray"}` therefore enables neither mux pool, while URI `mux=xray` defaults to TCP concurrency 8 with UDP sharing the TCP pool.

`tcp` and every `separate` value are positive per-carrier logical-child concurrency limits of at most 128. Omitting `tcp` or setting it to null disables the TCP mux pool.

`udp: "shared-tcp"` requires a non-null `tcp` limit. Limits outside `1..=128` or a shared pool without TCP reject the node, even with `network: "tcp"`; they are not clamped or normalized into a disabled pool. This differs from the signed URI controls above (and corresponding Clash controls), whose positive values above 128 are clamped to 128.

#### Migration from `vless_mode`

**Breaking configuration change:** `vless_mode` is removed, not a deprecated alias. Migrate static links and provider content before upgrading. A static `node {}` entry containing it rejects the candidate configuration. A subscription drops that entry but keeps other valid nodes. An all-old-mode cached subscription body cannot restore nodes offline, so keep a migrated body available locally before an offline upgrade, and do not delete usable Selector or delay state. Failure to restore one provider does not itself abort startup, though the assembled configuration must still validate.

Every old mode has a direct capability-preserving replacement:

| Removed `vless_mode` | `packetEncoding` | `mux` | `udp` | Additional query |
| --- | --- | --- | --- | --- |
| `auto` | `auto` | `off` | `1` | — |
| `native` | `none` | `off` | `1` | — |
| `legacy` | `auto` | `off` | `0` | Preserves TCP-only behavior; the old identity is not retained. |
| `uot-v2` | `uot-v2` | `off` | `1` | — |
| `h2mux` | `auto` | `h2mux` | `1` | `padding=false` |
| `h2mux-padded` | `auto` | `h2mux` | `1` | `padding=true` |
| `xudp` | `xudp` | `off` | `1` | — |
| `mux-cool` | `auto` | `xray` | `1` | `concurrency=0&xudpConcurrency=0&xudpProxyUDP443=skip` |

The last row preserves TCP/UDP availability. A skipped UDP/443 target uses the protocol fallback rather than pooled XUDP. UDP/443 is allowed by default, including with Vision; use routing rules to block QUIC when desired. Every admitted VLESS node uses the new identity derivation at this upgrade, as described under [Node identity](#node-identity).

Old `vless_mode` URI syntax is rejected. The parser also rejects ambiguous third-party URI spellings such as `smux`, `multiplex`, `udp-over-tcp`, `packet-encoding`, `packet_encoding`, `packet-addr`, `xudp`, `only-tcp`, Brutal controls, and H2 stream-count tuning; only the exact canonical parameters in the table above configure these choices.

Encoded-authority VMess links also accept `packetEncoding=uot-v2`. Other non-VLESS links accept only `packetEncoding=none` as an inert compatibility value. Any other `packetEncoding` value or a `vless_mode` key rejects them.

#### Target selection and composition

Without Vision, `packetEncoding=auto` uses native VLESS UDP for destination ports 53 and 443 and Single XUDP elsewhere. With Vision, permitted targets use Single XUDP. Native sends accept 1–8190 bytes and Single XUDP sends 1–7526 bytes. Empty or oversized sends are packet-local refusals, while a received zero-length frame is still a datagram.

UDP/443 is allowed by default, including with base `xtls-rprx-vision`. To block it, place `l4proto(udp) && dport(443) -> block` before a broader matching routing rule.

| `mux=xray` UDP/443 policy | Result |
| --- | --- |
| `reject` | Refuse UDP/443 even if both mux pools are disabled. |
| `skip` | Select `packetEncoding`. |
| `allow` (default) | Use the configured UDP pool, or protocol fallback when no pool is enabled. |

`xtls-rprx-vision-udp443` normalizes to base Vision. It no longer changes permission or identity; the wire addon remains the base flow. Policy and capacity refusals are terminal for that attempt and health/Score-neutral. They never trigger another-node/direct fallback or automatic packet replay.

Vision always requires a direct TCP path: `mux=off`, or `mux=xray` with TCP mux disabled. Every H2MUX TCP composition is invalid, including with Encryption.

An Xray UDP-only pool is legal with Vision; with `concurrency=-1`, use a positive `xudpConcurrency` to create it.

Unencrypted Vision also requires raw TCP over negotiated TLS 1.3 or REALITY. Encrypted Vision may keep its selected outer stream transport and random-XOR handling, but it still cannot enable TCP mux, H2MUX UDP, native UDP, or UoT v2. XUDP/Xray UDP and disabled UDP remain valid.

honk allocates VLESS carrier slots from the process-wide file-descriptor budget before UDP endpoint slots. It trades endpoint count for reusable carrier capacity, and exhaustion is reported as local capacity rather than a remote protocol failure. honk scopes XUDP Global IDs to its reusable source/session ownership and per-destination routing semantics. They are not Xray's source-only identity and do not promise collision-free NAT identity. See [source/session ownership and capacity](../design/outbound.md#sourcesession-ownership-and-capacity) for the canonical lifecycle and scope definition.

### Encryption

An omitted, blank or `none` `encryption` leaves VLESS Encryption disabled. Any other value must start with `mlkem768x25519plus.`, and the handler checks the rest of the string.

The base client-string form accepted in `encryption=` is:

```text
mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>.<base64url-key>
```

A key is Base64url, padded or not, and decodes to a 32-byte X25519 key or a 1184-byte ML-KEM-768 key. Chained keys follow as further dot-separated segments, not a colon-separated list.

Optional `probability-min-max` padding segments may precede the first key, as in `mlkem768x25519plus.native.1rtt.100-35-35.<key1>.<key2>`. Even segments, counting from zero, set lengths in bytes and odd segments set gaps in milliseconds. The first segment needs probability 100 and a minimum of at least 35 bytes, and the length maxima must sum to at most 65553 bytes.

`0rtt` uses a cached ticket and takes the 1-RTT path while cold. VLESS Encryption runs inside the selected outer TCP/TLS/REALITY/WS/gRPC transport. It supports native or XUDP fallback and Xray UDP pools, but not H2MUX TCP/UDP or UoT v2. Encryption and Vision may be combined under the direct-TCP-path rules above.

### REALITY and Vision

For VLESS and Trojan URL links, `security=reality` enables TLS and maps the REALITY query fields instead of silently falling back to ordinary PKI TLS. Other share-link schemes reject REALITY intent; structured VMess REALITY remains supported. Only VLESS uses `flow` to select Vision.

| Query | Meaning |
| --- | --- |
| `security=reality` | Select REALITY and enable TLS. A node that selects REALITY without `pbk` is rejected at validation rather than degraded to plain TLS. |
| `pbk` | Base64url 32-byte X25519 server public key; invalid input fails closed. |
| `sid` | Even-length hexadecimal short ID, at most 8 bytes; empty is valid. |
| `spx` | Stored spider path; defaults to `/` when REALITY is selected. |
| `flow=xtls-rprx-vision` | Enable Vision with the UDP/443 rules above. |
| `flow=xtls-rprx-vision-udp443` | Normalizes to `xtls-rprx-vision`; UDP/443 is already allowed by default. |
| `fp` | Accepted but ignored; global TLS mode owns the ClientHello fingerprint. |

VLESS TLS selection follows these rules:

| Input | TLS behavior |
| --- | --- |
| Explicit `security=none` | Disable TLS, overriding the historical default. |
| Any other explicit `security=` value | Enable TLS. |
| No `security`, but explicit `tls=0\|1` | Use the explicit TLS choice. |
| Neither setting on an ordinary VLESS link | Enable TLS by default. |
| Neither setting on a Base64-authority Shadowrocket link | Disable TLS unless REALITY fields enable it. |

Standard VMess links use their v2rayN JSON `tls` field instead.

Repeated `security` and recognized `tls` claims must agree, including cross-alias TLS enablement. A later value never overrides an earlier contradiction. VLESS and encoded VMess accept only `tls=0|1`; other schemes retain their handling of unrecognized `tls` text. Trojan and AnyTLS reject explicit plaintext claims rather than silently retaining mandatory TLS.

REALITY is TLS-1.3-only. Its first attempt advertises hybrid `X25519MLKEM768` followed by the preset classic `X25519` share. Only a completed handshake with a non-ed25519 leaf permits one fresh same-peer X25519-only connection. That connection must still authenticate with the configured REALITY key/HMAC before proxy data is sent.

Both attempts share one `3 × connect_timeout` setup deadline and introduce no new setting. This unauthenticated trigger is not server-version detection. Invalid ed25519 HMAC, TLS/IO errors and HRR remain terminal. Each connection seals its ClientHello exactly once, without key/nonce reuse. See [compatibility and authentication boundaries](../design/outbound.md#server-authentication-and-fingerprint-constraints).

The bare-TCP pool admits a pre-handshake socket only while it is silent. Any queued server byte, including a fatal TLS alert, rejects that bare entry at admission or checkout. There is no SNI/alert exception and no handshake retry. This does not reject a fully prepared ready stream merely because it has valid buffered application data.

REALITY does not use CA verification or `skip_cert_verify`. Target TLS-record buffering depends on the server version: the documented sing-box 1.12 / MetaCubeX-uTLS 1.8.0 peer has an 8192-byte buffer including framing, not a universal honk certificate limit. See the [server-version constraints](../design/outbound.md#server-authentication-and-fingerprint-constraints). The REALITY profile also adds ed25519, and neither the ignored `fp` nor the global Chrome-oriented mode promises exact browser identity.

## TLS fingerprint and ECH

Global `tls_implementation` applies to proxy TCP TLS and QUIC:

| Value | Behavior |
| --- | --- |
| `tls` | Plain BoringSSL ClientHello |
| `utls` | Chrome-shaped ClientHello with GREASE, permuted extensions, Chrome algorithms/curves, certificate compression, ALPS, and ECH GREASE |

Per-node ECH controls are:

| Input | Behavior |
| --- | --- |
| `ech_config=<base64>` / `echconfig=<base64>` | Static ECHConfigList; implies `ech_enabled` and takes precedence |
| `ech_config_path` | Structured-loader file path; `ech_config` wins when both exist |
| `ech=1` / `ech=true` | Enable DNS HTTPS-RR discovery when no static config exists |
| `ech=<domain>` | Use `ech=owner.example` to query HTTPS records for `owner.example` without changing the endpoint, inner SNI or certificate verification name. An IP address still uses its IP SAN. VMess exports this option in authority form. |

`ech_config` and the `ech_config_path` file hold Base64 text, standard or URL-safe, padding optional; the file is not binary ECHConfigList data. A read or decode failure rejects the node instead of falling back to discovery.

The list must be structurally valid, with at most 87,384 Base64 characters and 65,537 decoded bytes. Only surrounding ASCII whitespace is ignored. Do not mix alphabets.

- `ech_config` takes precedence over `echconfig`, then `ech`. Empty explicit lists and combinations with `ech=0` or `ech=false` are invalid.
- `ech=<base64>` also supplies a static list. Empty `ech`, `0` and `false` turn discovery off. Resolver URLs are unsupported.
- A literal `+` and `%2B` both mean `+` in those three values. `%20` is a space. Other query values keep form decoding.

A non-TLS share link (for example SOCKS5, Shadowsocks or WireGuard) rejects `ech_config`, `echconfig` and active `ech` values. In flat structured input, protocols without TLS support instead strip incompatible fields with a warning. A TLS-capable stream with TLS disabled and a REALITY node both reject explicit query names. Nodes with explicit query names never use bare TCP preconnect, warming or pooling; a completed Trojan stream can still be reused.

Plaintext streams cannot enable ECH. QUIC and AnyTLS use TLS even when the flat `tls` flag is false. REALITY ignores external ECH files but inline syntax is still checked.
A rejected real ECH handshake fails without a plaintext retry. When no supported configuration is selected, `utls` sends ECH GREASE.

The query name must contain at least two ASCII labels and no trailing dot. Each label has 1–63 letters, digits or hyphens, with no leading or trailing hyphen. The whole name is at most 253 bytes. IP literals, whitespace, decimal or hexadecimal numeric endings, resolver URLs and `domain+https://…` are invalid. Imports lowercase ASCII letters.

`Node::derive_id()` derives a child UUID from the explicit owner after ALPN; omission preserves the previous ID. QUIC separates tickets by owner and from default discovery, which uses the TLS name and skips IP literals in best-effort mode. An explicit owner requires [an encrypted direct upstream](./dns.md#ech-discovery-ech_upstream) at dial time. Without `dns.ech_upstream`, honk refuses locally before DNS or transport I/O without penalizing the node.

## WireGuard

Both `wireguard://` and `wg://` accept the v2rayN-style private key in userinfo and the Hiddify-style `pk` query. All key fields accept standard or URL-safe base64, with or without padding, decode to exactly 32 bytes, and serialize as padded standard base64. Percent-encode userinfo and query keys, especially `/` and `+`; literal query `+` is also retained as key data. Key errors and diagnostics never echo credentials. Repeated keys/aliases must agree after typed normalization. There is exactly one peer; multi-peer records are rejected and valid subscription siblings survive.

| Share-link query | Canonical field | Accepted aliases / rule |
| --- | --- | --- |
| userinfo or `privatekey` | `wg_private_key` | `private_key`, `private-key`, `privateKey`, `pk`; userinfo and query must agree |
| `publickey` | `wg_public_key` | `public_key`, `public-key`, `publicKey`, `peer_pk`, `peer_public_key` |
| `presharedkey` | `wg_preshared_key` | `preshared_key`, `pre_shared_key`, `pre-shared-key`, `presharedKey`, `psk` |
| `address` | `wg_addresses` | `local_address`, `local-address`; comma-separated host IPs with optional prefixes; separate `selfIP` / `selfIPv6` claims must agree |
| `mtu` | `wg_mtu` | Default and family-dependent range above; malformed values reject rather than default |
| `keepalive` | `wg_keepalive` | `keep-alive`, `persistent-keepalive`, `persistent_keepalive`, `persistent_keepalive_interval`; unsigned 16-bit integer seconds |
| `reserved` | `wg_reserved` | `client_id`, `client-id`; exactly three comma-separated decimal bytes or base64-decoded bytes |
| `allowedips` | `wg_allowed_ips` | `allowed_ips`, `allowed-ips`; comma-separated IPs/CIDRs, omission defaults to both full routes |
| `udp` | `network` | `1`/`true` permits, `0`/`false` disables; an explicit packet `network` must agree |
| `tcp_congestion_control` | `wg_tcp_congestion_control` | `tcp-congestion-control`; case-insensitive `bbr` (default, omitted when encoding share links) or `cubic` |

WireGuard query aliases are ASCII case-insensitive. No local address is invented when missing. `peers` URI payloads and AmneziaWG wire-obfuscation parameters are unsupported rather than silently downgraded. Endpoint hosts use the existing Node host/port fields. See the [subscription reference](./subscription.md) for Mihomo `peers` and sing-box endpoint mappings.

Example (with synthetic 32-byte Base64 keys):

```dae
node {
    wg_edge: 'wireguard://AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=@edge.example:51820?publickey=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=&address=172.16.0.2/32,fd00::2/128&mtu=1280&keepalive=25#wg-edge'
}
```

## Proxy chains

TCP and UDP chains use two to four hops. List the node names from entry to exit, separated by `->`.

```dae
node {
    front: 'socks5://127.0.0.1:1080'
    'hk: east': 'ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@hk.example.com:8388'
    land: 'trojan://secret@land.example.com:443?sni=land.example.com'

    via_hk: front -> 'hk: east' -> land
}
```

honk connects to the entry using its usual dialer. Each subsequent hop uses the stream or UDP association provided by the preceding hop. The exit connects to the destination. Groups can select the chain through `filter` or `final`. Routing rules select the group.

The entry syntax is a honk extension; see the [dialect reference](./dialect.md#node-and-subscription-entries).

| Input | Result |
| --- | --- |
| `->` outside quotes | A chain. Spaces around `->` are optional. |
| A hop name containing `->`, `://` or a `#` after whitespace | Quote that hop: `front -> 'a->b'`. Unquoted, `->` splits the hop, `://` makes the value a share link and ` #` starts a comment. A `:` or a space inside a hop name needs no quotes. |
| An unquoted `://` in the value | A share link even when it contains `->`. For example, `land: trojan://…#hk->jp` declares a Trojan node. See [Share-link schemes](#share-link-schemes). |
| The whole value quoted, `via: 'front -> land'` | A malformed link. The entry is dropped with `invalid-node-entry`. |
| No unquoted `->`, `via: front` | Not a chain: the value is read as a share link, and the entry is dropped with `invalid-node-entry`. |
| No tag, more than four hops, an empty hop, or the chain's own name as a hop | Reject the configuration. Unlike a malformed share link, an invalid chain entry is not skipped. |

Hops resolve by name after honk assembles the static and subscription nodes. A configuration, reload, or subscription refresh that fails a check is rejected. The active configuration stays in place.

| Check | Diagnostic code |
| --- | --- |
| Each hop names exactly one node | `invalid-chain-hop-reference` when none matches, `ambiguous-chain-hop-reference` when several do |
| A hop is not `direct`, `block`, or another chain | `unsupported-chain-hop` |
| Every hop after the entry supports tunneled dial (table below) | `unsupported-chain-hop` |

Each hop must name a node. A subscription refresh is rejected if it removes a referenced name or makes that name ambiguous.

| Chain position | Supported nodes |
| --- | --- |
| Entry | Any supported physical proxy, dialed as usual |
| Later hops, including the exit | SOCKS5, Shadowsocks, Trojan or VMess without XHTTP, and VLESS without Vision, Encryption, XHTTP, or active TCP multiplexing (H2MUX or Mux.Cool) |
| Later hop over datagrams | Hysteria2, TUIC or Juicity behind a UDP-capable prefix; Hysteria2 port hopping requires multi-target UDP |

AnyTLS and WireGuard are entry-only. VMess and VLESS require a build with `rprx` at any position.

honk resolves the entry server as usual. A later stream server name goes to the preceding proxy. For a later QUIC hop, an application proxy resolves the server name remotely, including on port changes. A WireGuard entry instead requires an IP literal or an explicit address pin. Neither path falls back to local DNS or a direct connection. Later hops refuse ECH discovery whenever a DNS name must be queried. An explicit query name still requires DNS with an IP-literal TLS name. Static ECH and REALITY do not require that lookup.

A chain has no server endpoint, credential, or share-link scheme. JSON, YAML, and TOML store `protocol: chain` and the two to four hop names in entry-to-exit order under `hops`. The admitted snapshot exposes a [chain ID](#node-identity) derived from `chain` and the ordered, resolved physical node UUIDs. A chain display rename or a hop display rename with references updated keeps that ID. Changing a hop's physical UUID, for example by replacing its endpoint, credentials, or protocol under the same name, rekeys the chain. Reordering distinct hops or adding or removing a hop also changes the ID. Two chains with the same ordered physical UUIDs fail admission with `duplicate-node-id`. The ordinary node ID rules stay the same.

### UDP forwarding

Configured chains and group routes forward UDP in hop order. honk checks that each hop provides the transport the next hop needs.

| UDP exit | Configuration |
| --- | --- |
| Shadowsocks AEAD or Shadowsocks 2022 | Use one or more consecutive Shadowsocks servers at the end of the chain. |
| Trojan or VMess | Enable UDP on the exit. For VMess, enable `udp_over_tcp` (UoT v2). |
| VLESS | Enable UDP, turn off multiplexing and set the encoding to `auto` or `native`. Both settings use native UDP through the tunnel. |
| Hysteria2, TUIC or Juicity | Use a preceding hop that forwards UDP. Hysteria2 port hopping requires multi-target UDP. |

For an all-stream chain ending in Trojan, VMess UoT v2 or native VLESS, choose an entry that also supports dialing over a stream. A tunneled VLESS exit opens a transport per flow and accepts replies from that flow’s destination.

**Shadowsocks exits**

| Chain | UDP forwarding |
| --- | --- |
| `VLESS Vision → SS2022` | The entry sends datagrams to SS2022 over a single XUDP session. |
| `SOCKS5 → Trojan → SS → SS2022` | SOCKS5 opens a TCP connection to Trojan. Trojan sends UDP to SS, which relays it to SS2022. |
| All Shadowsocks | The entry sends UDP to the second hop. Each subsequent server forwards the datagram in turn. |

- A later hop can send UDP to a Shadowsocks server using Trojan, VMess UoT v2, native VLESS, Hysteria2, TUIC or Juicity. An entry can also use SOCKS5 or Shadowsocks. A Trojan or VMess entry cannot use XHTTP when it sends UDP directly to the next Shadowsocks server.
- A VLESS entry can use single-session XUDP, including XHTTP or Vision. Native UDP and UoT v2 at the entry exclude XHTTP, Vision and VLESS Encryption.
- If the entry opens a stream to a later UDP sender without an intervening packet tunnel, a Vision entry requires a direct TCP path without XHTTP or VLESS Encryption.
- If large QUIC datagrams are lost on a WAN path with uncertain PMTU, try setting `mtu=1252` explicitly on the QUIC hop to limit the advertised receive size.
- The sending hop’s UDP policy must allow the next Shadowsocks server’s port. The preceding hop resolves the server name unless the address is pinned.
- The complete datagram, including all headers and padding, must fit the sending hop’s payload limit.

### Selection, pooling, and health

- Configured chains with a Shadowsocks, Trojan or VMess UoT v2 exit can share a UDP association and receiver across destinations for the same client source, chain runtime and reply-address mode.
- Multi-hop group routes open a transport per flow. A route that resolves to one node uses that node’s native UDP transport.
- Chains connect on demand. The entry can reuse its session. Later QUIC hops reuse a connection within the same generation when the ordered path up to and including that hop matches.
- A dae group with neither node filters nor subgroups includes both the chain and its physical hops. Use `filter` to exclude an exit that cannot be reached directly.
- If either snapshot contains a chain, a subscription refresh rebinds an explicit, unfiltered member list and removes vanished members without adding unrelated nodes. Between two chain-free snapshots, an unfiltered group without subgroups keeps its legacy behavior: it also takes new ordinary nodes. That refresh does not declare a wildcard for a later chain.
- TCP dial results and ordinary TCP health use the chain's own ID. Score retains the chain as the selected leaf when the policy selects it. With an HTTP check target, TCP health probes dial through the whole chain. With `tcp_check_url` empty, raw TCP health checks are inapplicable to a chain and leave its TCP health alone. Ordinary nodes, including flat nodes with an empty `address`, keep the existing raw probe behavior. Successful TCP traffic that still reaches a dead chain can revive its TCP health. Two consecutive successful manual Clash delay checks can restore its TCP IPv4 health. A reload that rekeys the chain starts a new live health registration. See [native probes](./api.md#bounded-probes), [Clash delay](./api.md#delay-measurement), and [CLI delay](./cli.md#delay).
- Routed UDP health follows the bound physical hops and ordered prefixes. A delivered UDP reply can confirm the path. See [Exit liveness](./groups.md#exit-liveness) for scoped failure handling and recovery.
- Chain traffic can put pressure on the physical entry. A later QUIC hop records pressure only for its ordered prefix in the current generation, not for the bare node or the whole chain. See [Outbound design](../design/outbound.md#proxy-chains).
- Manage chains in the configuration or via [native node entry management](./api.md#managed-entries-and-geodata); see [Clash connection reporting](./api.md#endpoint-map) for how hops appear in `/connections`.

## Share-link schemes

Outside XHTTP, unknown query keys are ignored, so a misspelled key produces no error. XHTTP links reject unknown keys, and VLESS rejects the third-party spellings listed above.

| Scheme | Format and mapping |
| --- | --- |
| `ss://` | SIP002 Base64 userinfo or full authority, or plain `ss://method:password@host:port` |
| `vmess://` | Flexible-base64 v2rayN JSON or encoded authority as described under stream transports |
| `vless://` | URL userinfo UUID plus stream transport, TLS/REALITY, flow, Encryption, and the canonical UDP/mux queries above |
| `trojan://` | URL userinfo secret plus transport and TLS queries |
| `anytls://` | URL userinfo secret plus TLS and pool queries |
| `hysteria2://` | Hysteria2 query mapping above; `hysteria://` is also accepted |
| `tuic://` | TUIC userinfo and QUIC tuning above |
| `juicity://` | Juicity userinfo and shared QUIC/TLS queries |
| `socks5://` | SOCKS5 userinfo; `socks4://` and `socks4a://` are accepted aliases that still speak SOCKS5, so a SOCKS4-only server does not work |
| `wireguard://`, `wg://` | Single-peer WireGuard userinfo/query keys, tunnel addresses, routes and WARP reserved bytes; explicit endpoint port required |

In plain `method:password` userinfo the method may itself be Base64, such as `ss://YWVzLTEyOC1nY20=:password@host:port`. Userinfo that yields no method and password becomes the whole password, and the method falls back to `aes-128-gcm`.

honk runs no Shadowsocks plugins. `plugin=name;options`, `plugin-opts` and `plugin_opts` are kept only as metadata, and other schemes reject these keys.

SOCKS5 offers username/password authentication only when the link has both; each must fit in 255 bytes.

A share link ignores its text from the first `->` on. Node names come from the dae tag, `#fragment`, `remark`, VMess `ps` or `{scheme}-{host}`, never from the raw URI or userinfo, so credentials do not leak into them.

## Related docs

- [Subscription reference](./subscription.md)
- [Group reference](./groups.md)
- [Outbound design](../design/outbound.md)
