Changed

- Retired session pools close when the last stream releases its permit. Uncached proxy QUIC connections close as soon as their last flow releases them, without a separate polling task.
