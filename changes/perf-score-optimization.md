Changed

- Score can calibrate hot peers through plain Selector groups. It prefers a different first hop on failover when latency is close and avoids switching away from a fast proxy just because one site limits throughput.
- Score detects sustained send loss across multiple samples and severe TCP MSS reductions. Native and Clash trial counters now report calibration and timing outcomes without counting extra connections.
