use std::io;

/// Compact JSON length without retaining the encoded bytes.
pub(crate) fn encoded_len(
    value: &(impl serde::Serialize + ?Sized),
    limit: usize,
) -> serde_json::Result<usize> {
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
