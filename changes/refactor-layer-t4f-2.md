Changed

- All physical XDP queues now use dedicated packet workers, including worker 0. Host-only capture no longer reserves a physical worker or handoff pool. Gateway checks run outside the packet loop.
- Shutdown fences admission before awaiting maintenance. Live workers and returned startup queues share one drain deadline; socket wakeups cannot cross detachment.
