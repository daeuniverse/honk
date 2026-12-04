Changed

- TUN and XDP batch same-peer UDP proxy replies while retaining individual datagram boundaries and delivery receipts. Trojan can return additional complete frames already buffered on its stream without waiting for more data.
