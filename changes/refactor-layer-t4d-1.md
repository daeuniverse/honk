Fixed

- XDP gateways keep DNS projection enabled when they observe `notrack`, warn once per capture and expose `notrack_observed` in the Clash and Native APIs. Runtime checks still reject nonzero conntrack zones.
- DNS-derived ordinary unmarked `direct` in Rule mode can use the kernel route in all four dial modes. DNS-derived forwarding still excludes port 53.
