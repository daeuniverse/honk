Fixed

- A DNS over TCP or TLS query retries on a new connection when the reused one fails, instead of on another idle one that the upstream may have closed as well.
