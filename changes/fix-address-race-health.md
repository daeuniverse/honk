Fixed

- Multi-address proxy dials and raw TCP health probes race up to six resolved endpoints with per-protocol-layer endpoint health tracking, avoiding black-holed IPs instead of marking the whole node dead.
