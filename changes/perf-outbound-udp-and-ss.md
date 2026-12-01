Changed

- Shared SOCKS5 and Shadowsocks UDP batch ready datagrams without waiting to fill a batch. Receive buffers grow only with backlog and memory credit; an oversized Ready datagram does not retire the view when burst credit is unavailable. Shadowsocks authenticates in place; SS-2022 preserves per-association replay state and refuses packet-counter wrap.
- VLESS native UDP and UDP-over-TCP read into bounded decoder storage and release drained jumbo buffers. VLESS and Trojan reuse small send buffers; Trojan reads coalesced replies through one 8 KiB buffer per association.
- Hysteria2 and TUIC avoid a transmit list for single QUIC datagrams. Their receivers reassemble under one association lock without pinning socket batches or allocating a whole-packet temporary; a short caller buffer receives no partial reply.
- Shadowsocks TCP copies an incomplete encrypted tail only once when reading directly into the caller's buffer.
