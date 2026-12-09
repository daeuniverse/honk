Fixed

- Offline configuration export can recover an intact database revision even if its settings are no longer accepted. Startup reports the rejected setting instead of treating the revision as corrupt.
- XDP reloads fence configured auxiliary LANs even before gateway publication, without treating Host-only capture as an auxiliary LAN.
