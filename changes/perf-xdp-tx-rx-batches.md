Changed

- The userspace stack computes common TCP/IP checksums from header fields and uses a smaller scatter list for single-chunk sends. Software TCP bursts follow the pacing rate within the existing two-millisecond ceiling.
- XDP Endpoint batches funded output and completion accounting, reuses validated flow, peer and header information, recycles sidecars in allocation order, and avoids redundant single-queue wakeups. Reassembly timeout output stays funded until completion.
