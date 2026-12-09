Fixed

- XDP and TUN now detect silent TCP clients after four unanswered keepalive probes, using the same timing as Linux TPROXY.
- Active TCP flows, capacity refusals, UDP endpoint lookups and shared UDP reply traffic are attributed to the relay or route that owns them. Client disconnects and local refusals no longer inflate outbound errors.
- Clash reports IPv6 support on non-TUN backends, and an unchanged XDP calibration error no longer repeats the calibration log.
