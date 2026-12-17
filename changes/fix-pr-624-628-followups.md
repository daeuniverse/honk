Fixed

- Keep XDP bulk windows at or below 256 frames per owner when multiple logical realms share a physical port.
- Show oversized RX packet drops in XDP queue statistics and count Direct UDP sends only after the socket accepts them, without counting plain retries as GSO.
