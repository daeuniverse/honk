Fixed

- A group with its own `check_url` resolves the host again when the last lookup gave no address. The empty answer used to be kept until the URL changed or honk restarted.
- HTTP sniffing finds the Host header when binary body data arrives together with the request headers.
- The VLESS Encryption handshake respects the dial timeout, so a silent server no longer blocks the connection pool.
