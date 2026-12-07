Fixed

- A staggered TCP or UDP dial no longer starts an unpolled candidate after the race stops. A rejection from an already-started candidate can still veto the winner.
- A diagnostics-only update no longer drops a packet flow. UDP group checks, probe identities and connection interruptions use their published routing state rather than combining different revisions.
- DNS source rules accept IPv4-mapped IPv6 prefixes for IPv4 clients. Retiring DNS reply work no longer records a spurious client-send failure.
- Directory walks reject relative paths. Netlink device discovery handles invalid kernel error codes without overflowing.
