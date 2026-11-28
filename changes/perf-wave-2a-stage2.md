Changed

- XDP Endpoint batches funded TCP output and completion accounting, reuses sidecars in allocation order and coalesces single-queue Event wakeups. Software TCP bursts can scale with the pacing rate within the existing two-millisecond ceiling. Reassembled timeout errors retain a separately funded output box through completion.
