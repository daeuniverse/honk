Fixed

- Hysteria2 chains accept replies naming the dialed server on a configured hop port and reject replies from other ports, including for pinned servers. A local address or MTU refusal no longer penalizes the node. Pressure from a chained QUIC connection stays off the direct node's Score.
- An old group manager cannot interrupt a replacement manager's connections. Private probes report failed QUIC prefix tasks at cleanup, and running generations reap finished prefix tasks.
