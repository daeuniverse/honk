Added

- Native API password sessions can last from 1 hour to 90 days. Set `auth.session_lifetime_seconds` through `PATCH /api/v1/runtime/settings`; it applies to sessions issued afterwards and survives a restart. The default stays at 12 hours. The state database moves to schema version 6, which older releases refuse to open.
