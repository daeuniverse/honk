Changed
- Hysteria2 and TUIC avoid allocating a frame list when a UDP message fits in one QUIC datagram.
- Each QUIC UDP association now receives and reassembles a reply under one lock without retaining the socket receive batch.
- Fragmented replies now assemble directly into the caller's buffer; a short buffer receives no partial packet.
- Shadowsocks TCP no longer moves an incomplete encrypted chunk twice when reading directly into the caller's buffer.
