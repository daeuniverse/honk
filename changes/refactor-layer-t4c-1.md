Fixed

- Closing a TCP connection on a shared packet endpoint no longer fails because blocked UDP senders or other TCP connections have filled the waiter table.
