Changed

- XDP Endpoint batches new TCP data for concurrent flows without mixing their return paths. Explicit Event mode skips adaptive polling checks, and `xsk_mode: auto` uses the larger RX rings when it selects ZeroCopy on an eligible gateway.
