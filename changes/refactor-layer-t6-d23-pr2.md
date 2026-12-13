Changed

- A dead UDP health domain normally needs two consecutive successful probes to recover. A network change still allows one fresh success to confirm recovery.
- Clash proxy nodes report `alive` based on measured TCP address families.
- The Native API can filter live connections by source MAC when listing or closing them. Only full detail includes `src_mac`.
- Routing now ignores malformed MAC values such as mixed separators. Check negated rules: if no valid values remain, the negated condition matches everything.
