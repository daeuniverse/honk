Changed

- VLESS native UDP and UDP-over-TCP now read directly into bounded decoder storage and release large buffers once buffered replies are drained.
- VLESS and Trojan reuse small send buffers; Trojan reads coalesced replies through one 8 KiB buffer per association.
