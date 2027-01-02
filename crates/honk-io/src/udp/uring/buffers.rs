use super::GROUP;
use crate::udp::{Buffer, UdpRxMeta, sys};
use crate::uring::{Cqe, Kernel, Map, page};
use honk_quota::MemoryCharge;
use linux_raw_sys::io_uring as u;
use rustix::io_uring as r;
use std::{
    io,
    mem::offset_of,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    num::NonZeroU16,
    ptr,
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering::Release},
    },
};

const NAME: usize = size_of::<libc::sockaddr_storage>();
const HEADER: usize = size_of::<u::io_uring_recvmsg_out>();

fn ctl(full: bool) -> usize {
    if full { sys::FULL_CONTROL } else { 32 }
}

pub(super) fn template(full: bool) -> libc::msghdr {
    // SAFETY: an empty receive template has no buffer pointers; selection supplies their storage.
    let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
    m.msg_namelen = NAME as _;
    m.msg_controllen = ctl(full) as _;
    m
}

pub(super) struct Pool {
    desc: Map,
    cells: Box<[Option<Buffer>]>,
    capacity: usize,
    tail: u16,
    pub available: usize,
    credit: Arc<MemoryCharge>,
}

impl Pool {
    fn layout(count: usize, capacity: usize) -> (usize, usize) {
        (
            page(count * size_of::<u::io_uring_buf>()),
            HEADER + NAME + sys::FULL_CONTROL + capacity,
        )
    }

    pub(super) fn required_bytes(count: usize, capacity: usize) -> usize {
        let (ring_bytes, slab) = Self::layout(count, capacity);
        ring_bytes
            + count * (slab + size_of::<Option<Buffer>>())
            + size_of::<MemoryCharge>()
            + 2 * size_of::<usize>()
    }

    pub fn new(
        k: &Kernel,
        count: usize,
        capacity: usize,
        reserve: impl FnOnce(usize) -> Option<MemoryCharge>,
    ) -> io::Result<Self> {
        let (ring_bytes, slab) = Self::layout(count, capacity);
        let bytes = Self::required_bytes(count, capacity);
        let credit = Arc::new(reserve(bytes).ok_or(io::ErrorKind::OutOfMemory)?);
        let desc = Map::new(-1, ring_bytes, 0)?;
        let cells = (0..count)
            .map(|id| {
                Some(Buffer {
                    data: vec![0; slab].into_boxed_slice(),
                    len: 0,
                    offset: 0,
                    peer: (Ipv4Addr::UNSPECIFIED, 0).into(),
                    stride: None,
                    invalid: None,
                    control: Default::default(),
                    provided: NonZeroU16::new(id as u16 + 1),
                    _credit: Some(Arc::clone(&credit)),
                })
            })
            .collect();
        let mut p = Self {
            desc,
            cells,
            capacity,
            tail: 0,
            available: 0,
            credit,
        };
        // SAFETY: the registration is initialized, page aligned and retained through explicit unregister.
        let mut reg: u::io_uring_buf_reg = unsafe { std::mem::zeroed() };
        reg.ring_addr = p.desc.at::<u8>(0) as u64;
        reg.ring_entries = count as u32;
        reg.bgid = GROUP;
        // SAFETY: the kernel copies the registration now; descriptor storage is owned by the pool.
        unsafe {
            r::io_uring_register(
                &k.fd,
                r::IoringRegisterOp::RegisterPbufRing,
                (&raw const reg).cast(),
                1,
            )
        }?;
        for id in 0..count {
            p.offer(id)
        }
        Ok(p)
    }

    fn offer(&mut self, id: usize) {
        let index = self.tail as usize & (self.cells.len() - 1);
        let b = self.cells[id]
            .as_mut()
            .expect("selected buffer returned once");
        let s = self
            .desc
            .at::<u::io_uring_buf>(index * size_of::<u::io_uring_buf>());
        // SAFETY: the consumer released one descriptor per selected buffer. Never overwrite resv:
        // descriptor zero shares it with the atomic tail. Its slab is not borrowed until a CQE selects it.
        unsafe {
            ptr::write(&raw mut (*s).addr, b.data.as_mut_ptr() as u64);
            ptr::write(&raw mut (*s).len, b.data.len() as u32);
            ptr::write(&raw mut (*s).bid, id as u16);
            self.tail = self.tail.wrapping_add(1);
            (*self.desc.at::<AtomicU16>(offset_of!(
                u::io_uring_buf_ring__bindgen_ty_1__bindgen_ty_1,
                tail
            )))
            .store(self.tail, Release)
        }
        self.available += 1;
    }

    pub fn recycle(&mut self, b: Buffer) {
        assert!(
            b.provided.is_some()
                && b._credit
                    .as_ref()
                    .is_some_and(|c| Arc::ptr_eq(c, &self.credit)),
            "foreign provided buffer"
        );
        let i = usize::from(b.provided.unwrap().get() - 1);
        assert!(self.cells[i].is_none());
        self.cells[i] = Some(b);
        self.offer(i);
    }

    pub fn take(&mut self, c: Cqe, full: bool) -> (Buffer, UdpRxMeta) {
        let id = (c.flags >> u::IORING_CQE_BUFFER_SHIFT) as usize;
        let mut b = self.cells[id].take().expect("duplicate kernel buffer ID");
        self.available -= 1;
        let mut m = UdpRxMeta::default();
        let start = HEADER + NAME + ctl(full);
        b.offset = start as u32;
        b.len = b.offset;
        b.stride = None;
        b.peer = ([0; 4], 0).into();
        b.invalid = decode(
            &b.data,
            c.result.max(0) as usize,
            full,
            self.capacity,
            &mut m,
        )
        .map(|n| {
            b.len += n as u32;
            b.peer = m.peer;
            b.stride = m.gro_stride;
        })
        .inspect_err(|_| m = UdpRxMeta::default())
        .err();
        (b, m)
    }

    pub fn unregister(&self, k: &Kernel) -> io::Result<()> {
        // SAFETY: no target OP can reference the group now. The kernel copies only this registration.
        let mut reg: u::io_uring_buf_reg = unsafe { std::mem::zeroed() };
        reg.bgid = GROUP;
        // SAFETY: initialized UAPI argument and a live creator-owned ring FD.
        unsafe {
            r::io_uring_register(
                &k.fd,
                r::IoringRegisterOp::UnregisterPbufRing,
                (&raw const reg).cast(),
                1,
            )
        }?;
        Ok(())
    }
}

fn peer(b: &[u8]) -> Option<SocketAddr> {
    let family = u16::from_ne_bytes(b.get(..2)?.try_into().ok()?);
    match i32::from(family) {
        libc::AF_INET if b.len() == size_of::<libc::sockaddr_in>() => {
            // SAFETY: length and family were validated. Unaligned native integer fields accept every bit pattern.
            let a = unsafe { b.as_ptr().cast::<libc::sockaddr_in>().read_unaligned() };
            Some(
                (
                    Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes()),
                    u16::from_be(a.sin_port),
                )
                    .into(),
            )
        }
        libc::AF_INET6 if b.len() == size_of::<libc::sockaddr_in6>() => {
            // SAFETY: as for IPv4; preserve the IPv6 scope as well as the port.
            let a = unsafe { b.as_ptr().cast::<libc::sockaddr_in6>().read_unaligned() };
            let ip = Ipv6Addr::from(a.sin6_addr.s6_addr);
            let port = u16::from_be(a.sin6_port);
            Some(ip.to_ipv4_mapped().map_or_else(
                || {
                    SocketAddr::V6(SocketAddrV6::new(
                        ip,
                        port,
                        a.sin6_flowinfo,
                        a.sin6_scope_id,
                    ))
                },
                |ip| (ip, port).into(),
            ))
        }
        _ => None,
    }
}

fn decode(
    b: &[u8],
    used: usize,
    full: bool,
    cap: usize,
    m: &mut UdpRxMeta,
) -> Result<usize, &'static str> {
    let limit = ctl(full);
    let prefix = HEADER + NAME + limit;
    let b = b
        .get(..used)
        .filter(|s| s.len() >= prefix)
        .ok_or("truncated_udp_datagram")?;
    // SAFETY: a CQE released this descriptor and the complete initialized header lies in the bounded slice.
    let o = unsafe {
        b.as_ptr()
            .cast::<u::io_uring_recvmsg_out>()
            .read_unaligned()
    };
    let n = used - prefix;
    if o.flags as i32 & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
        || n != o.payloadlen as usize
        || n > cap
    {
        return Err("truncated_udp_datagram");
    }
    m.peer = peer(
        b[HEADER..HEADER + NAME]
            .get(..o.namelen as usize)
            .ok_or("malformed_udp_peer")?,
    )
    .ok_or("malformed_udp_peer")?;
    let control = b[HEADER + NAME..prefix]
        .get(..o.controllen as usize)
        .ok_or("malformed_udp_cmsg")?;
    m.gro_stride = sys::control::decode(control, full.then_some(&mut *m))?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "foreign provided buffer")]
    fn recycle_refuses_a_standalone_buffer_before_indexing() {
        let mut pool = Pool {
            desc: Map::new(-1, page(1), 0).unwrap(),
            cells: Box::new([]),
            capacity: 1,
            tail: 0,
            available: 0,
            credit: Arc::new(
                honk_quota::reserve_with_cap(&honk_quota::MemoryBudget::new(1), None, 1).unwrap(),
            ),
        };
        pool.recycle(Buffer::new(1));
    }

    #[test]
    fn ipv6_flowinfo_scope_and_mapped_peer_match_socket2() {
        let mapped = Ipv4Addr::new(192, 0, 2, 5);
        for ip in [Ipv6Addr::LOCALHOST, mapped.to_ipv6_mapped()] {
            let address = SocketAddrV6::new(ip, 4791, 0x1234_5678, 0x3456);
            let raw = socket2::SockAddr::from(address);
            // SAFETY: socket2 initializes the entire Linux sockaddr_in6, including flowinfo and scope.
            let bytes = unsafe {
                std::slice::from_raw_parts(raw.as_ptr().cast::<u8>(), raw.len() as usize)
            };
            let expected = raw.as_socket().unwrap();
            assert_eq!(expected, SocketAddr::V6(address));
            assert_eq!(
                peer(bytes),
                Some(if ip == Ipv6Addr::LOCALHOST {
                    expected
                } else {
                    (mapped, address.port()).into()
                })
            );
        }
    }
}
