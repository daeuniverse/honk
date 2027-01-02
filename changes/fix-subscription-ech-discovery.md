Fixed

- Native subscription refresh failures where the body downloads cleanly but produces no usable nodes now report `parse_failed` without leaking prior fetch details, and share-link `ech` parameters reject resolver URLs per entry without echoing the value.
- Dynamic ECH discovery adds `dns.ech_upstream` for strict fail-closed HTTPS record lookups and ECH-isolated QUIC 1-RTT tickets, plus `ech_query_server_name` across share links (`ech=<domain>`), Clash (`query-server-name`), sing-box (`query_server_name`), and flat config without changing TLS identity.
