Fixed

- A share link with a malformed TLS certificate pin is dropped with a warning at parse time instead of stopping every node from being published; the link is never loaded without its pin.
- Registry admission and TLS preflight errors name the rejected node and the setting or TLS input class, without the value or file path.
