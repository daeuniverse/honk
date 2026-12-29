Fixed

- Outbound multi-address dials (including `connect_marked_resolved` direct downloads) and raw TCP health probes now race up to six resolved endpoints (250 ms initial fallback, 150 ms subsequent fallbacks) so stalled addresses do not starve healthy siblings.
