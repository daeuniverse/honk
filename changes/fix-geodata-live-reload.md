Fixed

- Changing `assets.geodata.geosite`, `geoip` or `route` applies on save or SIGHUP without a restart; the configuration API no longer refuses such a save with `listener_settings_changed`.
