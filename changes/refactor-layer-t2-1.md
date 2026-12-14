Internal

- The `udp` and `udp_io` benchmarks both require `udp-bench`. Production builds use `url` without pulling in the `reqwest` test client.
