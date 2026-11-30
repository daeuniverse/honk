Changed

- Established packet UDP flows can enqueue while TCP/DNS work slots are full. UDP proxy sends and replies retain their deadlines without rearming a timer on every packet.
- Worker Remote TCP reads downloads into funded ring chunks instead of a separate relay buffer.
