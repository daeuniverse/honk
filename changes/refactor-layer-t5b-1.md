Fixed
- QUIC clients can receive larger datagrams without increasing their default initial send size. TUIC limits concurrent UDP-over-stream reads and releases stalled readers.
