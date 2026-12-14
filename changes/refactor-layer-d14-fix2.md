Fixed
- DNS cache invalidation now finishes even when its caller disconnects; persistence backs off on database errors and no longer restores error replies.
- Network changes retire old DNS transports, while unrelated configuration reloads reuse discovered client subnets.
- Proxied DNS retries no longer double-count failures or repeat a TCP-truncated reply. Node aliases and TCP connect probes respect the configured address family and physical server name.
