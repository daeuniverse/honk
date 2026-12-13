Added

- VMess nodes can opt into UoT v2 for UDP, including eligible chain exits. Existing TCP-only nodes keep their IDs. Exhausted shared associations rotate without penalizing the node.
- WebSocket upgrades now bracket IPv6 addresses in the URI and Host header and add a missing leading slash to the request path.
