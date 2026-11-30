Changed

- Plain standalone TUN negotiates IPv4/IPv6 UDP segmentation at startup; kernels that reject the pair retain checksum and TCP segmentation. HostFacts and auxiliary devices keep their existing mask.
