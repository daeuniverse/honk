Fixed

- WireGuard connections can grow their windows when the tunnel memory share is small, such as 64 MiB; one tunnel then carries about 1,000 TCP connections instead of 2,000.
