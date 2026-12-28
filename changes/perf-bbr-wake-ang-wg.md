Changed

- BBRv3 is less likely to slow TCP transfers on links with random packet loss.
- Concurrent Direct TCP downloads share the send budget on standalone TUN queues with TCP segmentation offload.
- WireGuard batches packets and avoids unnecessary wakeups during transfers.
- TUN can finish shutting down even when a new connection reuses an aborted TCP connection's slot.
