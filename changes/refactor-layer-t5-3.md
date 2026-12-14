Fixed
- Cancelling a DNS query no longer cancels a shared connection attempt needed by another query. DNS shutdown and network resets reclaim abandoned attempts.
- Automatic client-subnet discovery no longer holds up other reloads. DNS alias resolution and persisted-answer restoration respect their configuration generation, and oversized persistence drops are counted.
