Internal

- Runtime admission tests expect the `port` field when a node has port 0.
- The TUN stall test holds the Tokio worker until the retransmit arrives, instead of racing a 10 ms sleep.
