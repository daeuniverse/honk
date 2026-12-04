use bytes::Bytes;

#[derive(Clone, Default, Debug)]
pub(crate) struct BytesBufFactory;

impl quiche::BufFactory for BytesBufFactory {
    type Buf = Bytes;
    type DgramBuf = Bytes;

    fn buf_from_slice(buf: &[u8]) -> Bytes {
        Bytes::copy_from_slice(buf)
    }

    fn dgram_buf_from_slice(buf: &[u8]) -> Bytes {
        Bytes::copy_from_slice(buf)
    }
}
