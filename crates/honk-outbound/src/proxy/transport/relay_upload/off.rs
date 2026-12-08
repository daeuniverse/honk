use super::AsyncReadWrite;
use std::{
    io,
    task::{Context, Poll},
};

#[derive(Debug)]
pub(in crate::proxy) struct Reader;
#[derive(Debug)]
pub(in crate::proxy) struct Writer;

pub(super) fn pipe() -> (Writer, Reader) {
    (Writer, Reader)
}
pub(super) const fn is_terminator() -> bool {
    false
}
pub(super) fn drive<T>(_: bool, poll: impl FnOnce() -> T) -> T {
    poll()
}
impl Reader {
    pub(super) fn forward<F: Future>(&self, _: u64, frame: impl FnOnce(bool) -> F) -> F {
        frame(false)
    }
}
impl Writer {
    pub(super) fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    pub(super) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        write: impl FnOnce(&mut Context<'_>) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        write(cx)
    }
}
pub(super) async fn wrap_node_ws(
    node: &honk_config::node::Node,
    io: Box<dyn AsyncReadWrite>,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    super::wrap_ws(node, io, false).await
}
pub(in crate::proxy) fn routed_vmess<F: Future>(_: bool, dial: F) -> F {
    dial
}
