use serde::{Serialize, Serializer};

pub(crate) const MAX_SAFE_UINT: u64 = (1 << 53) - 1;

pub(crate) fn elapsed_us<S: Serializer>(
    elapsed: &std::time::Duration,
    s: S,
) -> Result<S::Ok, S::Error> {
    let us = elapsed.as_micros();
    (us <= u128::from(MAX_SAFE_UINT))
        .then_some(us as u64)
        .serialize(s)
}

/// Compact JSON length without retaining the encoded bytes.
pub(crate) fn encoded_len(
    value: &(impl Serialize + ?Sized),
    limit: usize,
) -> serde_json::Result<usize> {
    use std::io;
    struct CountingWriter(usize);
    impl io::Write for CountingWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 = self
                .0
                .checked_sub(bytes.len())
                .ok_or(io::ErrorKind::InvalidData)?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut count = CountingWriter(limit);
    serde_json::to_writer(&mut count, value)?;
    Ok(limit - count.0)
}
