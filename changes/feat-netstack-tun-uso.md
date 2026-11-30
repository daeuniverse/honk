Changed

- Plain standalone TUN negotiates IPv4/IPv6 UDP segmentation at startup; kernels that reject the pair retain checksum and TCP segmentation. HostFacts and auxiliary devices keep their existing mask.
- Direct UDP replies on negotiated TUNs share a funded output frame when the ready datagrams have compatible lengths. Each logical datagram retains its own accounting.
