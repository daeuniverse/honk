Fixed

- Separate auxiliary L3 LAN and Host egress TCP slab slots from live flow limits so 384–512 MiB capture budgets retain 128–170 TIME_WAIT slots instead of stalling new connections after 16–29 short flows.
