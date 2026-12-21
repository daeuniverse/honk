Changed

- Transparent mode reuses TCP buffers across bursts.
- Standalone TUN uses 16 KiB TCP chunks when memory permits and both IPv4 and IPv6 support TCP segmentation offload.
- Plain TUN with UDP segmentation offload can combine up to 64 compatible UDP replies across multiple reads without waiting for more traffic.
