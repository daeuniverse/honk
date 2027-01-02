Changed

- Plain Linux TUN now runs each of its 1–8 queues and its Direct sockets on a dedicated native thread. Write pressure pauses output for 1 ms after four consecutive drops without stopping reads.
- Plain Linux TUN can accept new Direct TCP connections without waiting for earlier connections to leave `TIME_WAIT` after both sides have finished and the upstream socket has closed.
- Direct UDP defaults to epoll on plain Linux TUN. With `HONK_UDP_IO_BACKEND=io_uring`, honk sizes receive buffers for all queues after reserving TCP capacity. If the minimum does not fit, honk warns once and keeps all queues on epoll. `/api/v1/datapath` reports the active backend and counters for each queue.
- Embedded Linux and Android tunnels now drive the bare TUN queue and Direct sockets on one native epoll thread. Local TCP flows reserve less memory up front, and a failed tunnel withdraws socket protection before reporting `failed`.
