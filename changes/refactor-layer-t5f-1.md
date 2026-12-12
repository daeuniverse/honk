Fixed

- Concurrent health checks no longer borrow another caller’s timeout or hide measurements from Score groups. Waking a group checks its custom URL in parallel within the probe limit.
- Unsent burst tails no longer fail a shared UDP connection. Score recognizes empty UDP requests and replies and accounts for started dials that time out.
- AnyTLS sessions finish draining when a reservation races retirement. Proxy chains preserve the failing hop, avoid repeated REALITY retries and respect the VLESS datagram limit.
