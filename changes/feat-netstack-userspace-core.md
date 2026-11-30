Changed

- Established packet UDP flows can enqueue while TCP/DNS work slots are full. UDP proxy sends and replies retain their deadlines without rearming a timer on every packet.
- Worker Remote TCP reads downloads into funded ring chunks instead of a separate relay buffer. Two short initial probes no longer cap a bulk download at 16 KiB for life; record-sized streams receive at most six 64 KiB offers.
