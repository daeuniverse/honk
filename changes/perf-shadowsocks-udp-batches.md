Changed

- Shadowsocks UDP authenticates replies in place and batches ready datagrams on Linux without waiting for a full batch.
- Shadowsocks 2022 keeps independent send and replay state per association and refuses sends before its packet counter could wrap.
