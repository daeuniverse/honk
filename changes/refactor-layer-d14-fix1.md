Fixed

- DNS refreshes preserve usable cached answers after transient failures. Resolver redirects keep their own TTL, cache and address-family policy, and failed replies no longer win fallback races or reward an upstream.
- UDP DNS replies respect advertised limits and retain EDNS metadata on truncation. Private-address matching handles IPv4-mapped replies without publishing loopback or unspecified addresses to routing.
- Flat DNS rules accept a condition and target on consecutive lines and reject missing fallback targets during configuration validation.
