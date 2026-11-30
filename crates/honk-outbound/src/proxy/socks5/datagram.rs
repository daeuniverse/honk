use super::*;
use socket2::{MaybeUninitSlice, SockRef};
use std::io::IoSlice;
use std::task::{Context, Poll, ready};
use tokio::io::{Interest, ReadBuf};

impl Socks5UdpTransport {
    fn check_control(&self, cx: &mut Context<'_>) -> io::Result<()> {
        // Register even when the data socket is idle; check first so a busy relay cannot hide EOF.
        loop {
            match self.control.poll_read_ready(cx) {
                Poll::Pending => return Ok(()),
                Poll::Ready(r) => r?,
            }
            match self.control.try_read(&mut [0]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "SOCKS5 UDP control connection closed",
                    ));
                }
                Ok(_) => {
                    return Err(Self::invalid_packet(
                        "SOCKS5 UDP control connection sent unexpected data",
                    ));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    }
    fn with_header<T>(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        send: impl FnOnce(&[u8]) -> io::Result<T>,
    ) -> io::Result<T> {
        let port = target.port().to_be_bytes();
        if let Some(name) = crate::proxy::addr::dialed_name(self.target_domain.as_deref(), domain) {
            let len = u8::try_from(name.len()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 UDP domain exceeds 255 bytes",
                )
            })?;
            let mut h = [0; 262];
            h[3] = ATYP_DOMAIN;
            h[4] = len;
            let end = 5 + name.len();
            h[5..end].copy_from_slice(name.as_bytes());
            h[end..end + 2].copy_from_slice(&port);
            return send(&h[..end + 2]);
        }
        let mut h = [0; 22];
        let end = match target {
            SocketAddr::V4(addr) => {
                h[3] = ATYP_IPV4;
                h[4..8].copy_from_slice(&addr.ip().octets());
                8
            }
            SocketAddr::V6(addr) => {
                h[3] = ATYP_IPV6;
                h[4..20].copy_from_slice(&addr.ip().octets());
                20
            }
        };
        h[end..end + 2].copy_from_slice(&port);
        send(&h[..end + 2])
    }

    fn submit(&self, header: &[u8], payloads: &[&[u8]]) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        if payloads.len() > 1 {
            return send_many(&self.socket, header, payloads);
        }
        let payload = payloads[0];
        let n = SockRef::from(&self.socket)
            .send_vectored(&[IoSlice::new(header), IoSlice::new(payload)])?;
        if n != header.len() + payload.len() {
            return Err(io::Error::other("short SOCKS5 UDP send"));
        }
        Ok(1)
    }
    fn receive_wire(&self, slots: &mut [DatagramSlot]) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        if slots.len() > 1 {
            return self.receive_many(slots);
        }
        let slot = &mut slots[0];
        let mut buf = ReadBuf::new(&mut slot.wire);
        // SAFETY: recv_vectored writes only initialized bytes and cannot uninitialize the slot.
        let dst = MaybeUninitSlice::new(unsafe { buf.unfilled_mut() });
        let (n, flags) = SockRef::from(&self.socket).recv_vectored(&mut [dst])?;
        slot.packet = if flags.is_truncated() {
            Ok(None)
        } else {
            self.decode(&slot.wire[..n])
        };
        Ok(1)
    }
    #[cfg(target_os = "linux")]
    fn receive_many(&self, slots: &mut [DatagramSlot]) -> io::Result<usize> {
        use crate::proxy::MAX_NATIVE_DATAGRAMS as CAP;
        use std::os::fd::AsRawFd;
        let len = slots.len().min(CAP);
        // SAFETY: only initialized descriptors of the bounded prefix are visible to Linux.
        let mut msgs: [libc::mmsghdr; CAP] = unsafe { std::mem::zeroed() };
        let mut iov = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; CAP];
        for ((msg, vec), slot) in msgs
            .iter_mut()
            .zip(&mut iov)
            .zip(slots.iter_mut().take(len))
        {
            *vec = libc::iovec {
                iov_base: slot.wire.as_mut_ptr().cast(),
                iov_len: slot.wire.len(),
            };
            msg.msg_hdr.msg_iov = vec;
            msg.msg_hdr.msg_iovlen = 1;
        }
        // SAFETY: each destination is a separate live writable wire slot; no pointers survive this syscall.
        let n = unsafe {
            libc::recvmmsg(
                self.socket.as_raw_fd(),
                msgs.as_mut_ptr(),
                len as _,
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if n == 0 {
            return Err(io::Error::other("empty nonblocking recvmmsg result"));
        }
        for (slot, msg) in slots.iter_mut().zip(&msgs[..n as usize]) {
            slot.packet = if msg.msg_hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
                Ok(None)
            } else {
                self.decode(&slot.wire[..msg.msg_len as usize])
            };
        }
        Ok(n as usize)
    }
}
#[cfg(target_os = "linux")]
fn send_many(socket: &UdpSocket, header: &[u8], payloads: &[&[u8]]) -> io::Result<usize> {
    use crate::proxy::MAX_NATIVE_DATAGRAMS as CAP;
    use std::os::fd::AsRawFd;
    let len = payloads.len().min(CAP);
    let header = libc::iovec {
        iov_base: header.as_ptr().cast_mut().cast(),
        iov_len: header.len(),
    };
    let mut iov = [[header; 2]; CAP];
    // SAFETY: zero describes empty messages; only the initialized prefix is submitted.
    let mut msgs: [libc::mmsghdr; CAP] = unsafe { std::mem::zeroed() };
    for ((msg, pair), data) in msgs.iter_mut().zip(&mut iov).zip(&payloads[..len]) {
        pair[1] = libc::iovec {
            iov_base: data.as_ptr().cast_mut().cast(),
            iov_len: data.len(),
        };
        msg.msg_hdr.msg_iov = pair.as_mut_ptr();
        msg.msg_hdr.msg_iovlen = 2;
    }
    // SAFETY: the connected FD, headers, disjoint iovec pairs and borrowed payloads outlive the syscall.
    let n = unsafe {
        libc::sendmmsg(
            socket.as_raw_fd(),
            msgs.as_mut_ptr(),
            len as _,
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    match n {
        -1 => Err(io::Error::last_os_error()),
        0 => Err(io::ErrorKind::WriteZero.into()),
        n => Ok(n as usize),
    }
}
impl NativeDatagrams for Socks5UdpTransport {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        target: SocketAddr,
        domain: Option<&str>,
        payloads: &[&[u8]],
    ) -> Poll<io::Result<usize>> {
        assert!(!payloads.is_empty());
        loop {
            ready!(self.socket.poll_send_ready(cx))?;
            match self.with_header(target, domain, |header| {
                self.socket
                    .try_io(Interest::WRITABLE, || self.submit(header, payloads))
            }) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                result => return Poll::Ready(result.map_err(crate::proxy::send_size_refusal)),
            }
        }
    }
    fn receive_backlog(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            let mut probe = [std::mem::MaybeUninit::uninit()];
            self.socket
                .try_io(Interest::READABLE, || {
                    SockRef::from(&self.socket).peek(&mut probe)
                })
                .is_ok()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        slots: &mut [DatagramSlot],
    ) -> Poll<io::Result<usize>> {
        assert!(!slots.is_empty());
        loop {
            self.check_control(cx)?;
            ready!(self.socket.poll_recv_ready(cx))?;
            match self
                .socket
                .try_io(Interest::READABLE, || self.receive_wire(slots))
            {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                result => return Poll::Ready(result),
            }
        }
    }
}
