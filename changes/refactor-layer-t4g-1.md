Fixed

- Score keeps later probe batches, admits a TCP fallback only after ordinary and final routes are exhausted, and no longer treats a fast asymmetric transfer or an expired, unreplaced recovery lease as a failure.
- Shared UDP associations no longer claim their opener's target milestones. Local protocol refusals stay distinct from carrier faults, and direct Hysteria2 port hopping validates the wire source before rewriting it.
