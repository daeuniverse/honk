//! Source selection on a bound UDP socket; this grants no transparent capture authority.
use super::*;

pub(super) use honk_io::udp::sendmsg_with_src;

pub(in crate::control) async fn send_to_with_src(
    socket: &UdpSocket,
    data: &[u8],
    src_ip: std::net::IpAddr,
    src_ifindex: u32,
    dst: SocketAddr,
) -> io::Result<usize> {
    socket
        .async_io(Interest::WRITABLE, || {
            sendmsg_with_src(socket, data, src_ip, src_ifindex, dst)
        })
        .await
}
