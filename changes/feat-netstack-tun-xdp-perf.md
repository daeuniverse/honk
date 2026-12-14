Changed

- TUN queues drain ready Direct UDP replies within the turn budget without waking their own worker. Multiqueue TUN reserves 64 bulk output frames per queue.
- Direct TCP relays can move up to 256 KiB per direction per turn.
- TUN and XDP batch consecutive same-peer UDP proxy replies while preserving datagram boundaries and delivery receipts. Trojan returns complete buffered frames without waiting for more input.
- XDP Endpoint batches new TCP data for competing flows on their original return paths. Explicit Event mode skips adaptive polling checks; `xsk_mode: auto` uses larger RX rings when it selects ZeroCopy on an eligible gateway.
