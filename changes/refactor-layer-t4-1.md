Internal

- XDP retention tests use the daemon's `PeerAuthority` instead of the test-only `Peer` and `PeerPolicy`. Completion batches without a local driver or peer pin go directly to batch release.
- Split `honk-xsk` topology into shared RTNL, physical capture and TUN modules. The XDP workers and auxiliary TUN I/O loops stay separate: merging them cost cycles in hardware PMU measurements.
