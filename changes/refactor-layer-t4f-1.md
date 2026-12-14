Fixed

- Physical XDP workers wake promptly on activation and capture failure, preserve fatal receive errors, and stop explicit deferred and drain TX wakeups before detachment. Queue diagnostics no longer depend on traffic at startup or shutdown.
- Single-worker XDP adaptive polling uses the same device and queue context format as multi-worker polling. Recalibrate existing single-worker `context_sha256` records.
