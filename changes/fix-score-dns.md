Fixed

- Score rotates TCP attempts when all members have tripped and restores a winner after two confirmed successes on the same member.
- Proxied DNS over TCP can retry once on another Score member without extending the original dial deadline.
