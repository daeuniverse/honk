Fixed

- XDP gateways still check all conntrack zones after nftables notification loss (`ENOBUFS`). They retry interrupted dumps and lookups of sets lost across ruleset changes, but still reject nonzero or unverified zones.
