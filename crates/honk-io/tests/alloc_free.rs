#![cfg(any(target_os = "linux", target_os = "android"))]

use honk_io::udp::{BackendKind, BatchGrant};
use honk_netstack::MemoryBudget;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::UdpSocket;

thread_local! {static COUNT: Cell<Option<usize>> = const {Cell::new(None)};}

struct Counting;

fn count() {
    if let Some(n) = COUNT.get() {
        COUNT.set(Some(n + 1));
    }
}

// SAFETY: all allocator operations forward the original arguments unchanged to System.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count();
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count();
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new: usize) -> *mut u8 {
        count();
        unsafe { System.realloc(ptr, layout, new) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

#[test]
fn warmed_direct_batch_borrows_the_original_receive_slab_without_allocating() {
    let io = BackendKind::Epoll;
    let a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").unwrap();
    io.enable_gro(&b).unwrap();
    let peer = b.local_addr().unwrap().into();
    let credit = MemoryBudget::new(1 << 20);
    let (mut cells, owner) = BatchGrant::reserve(&credit, 2, 1024, 0).unwrap().allocate();
    let packets: &[&[u8]] = &[b"0123", b"4567", b"8"];
    let mut gso = true;
    let mut turn = || {
        assert_eq!(io.send(&a, &peer, packets, &mut gso).unwrap(), 3);
        assert!(gso);
        assert_eq!(io.receive(&b, &mut cells).unwrap(), 1);
        let mut iter = cells[0].segments();
        let head = iter.next().unwrap();
        assert_eq!(head, packets[0]);
        let addr = head.as_ptr();
        for (i, s) in iter.enumerate() {
            assert_eq!(s, packets[i + 1]);
            assert_eq!(s.as_ptr(), addr.wrapping_add(4 * (i + 1)));
        }
        addr
    };
    let original = turn();
    COUNT.set(Some(0));
    for _ in 0..64 {
        assert_eq!(turn(), original);
    }
    let allocs = COUNT.replace(None);
    assert_eq!(allocs, Some(0));
    drop((cells, owner));
    assert_eq!(credit.used(), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn warmed_io_uring_batch_round_trips_without_allocating() {
    use honk_io::udp::{RingEvent, UdpRing, UdpTxMeta};
    use std::{
        collections::VecDeque,
        time::{Duration, Instant},
    };

    let budget = MemoryBudget::new(2 << 20);
    let mut ring = match UdpRing::<UdpSocket, Box<[u8]>>::new(&budget, 2, 4, 1024) {
        Ok(r) => r,
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(
                    libc::EPERM
                        | libc::EACCES
                        | libc::ENOSYS
                        | libc::EINVAL
                        | libc::ENOMEM
                        | libc::EOPNOTSUPP
                )
            ) =>
        {
            assert_eq!(budget.used(), 0);
            eprintln!("SKIPPED_HOST_UNAVAILABLE: {e}");
            return;
        }
        Err(e) => panic!("ring setup: {e}"),
    };
    let [a, b] = std::array::from_fn(|_| UdpSocket::bind("127.0.0.1:0").unwrap());
    let addresses = [a.local_addr().unwrap(), b.local_addr().unwrap()];
    for socket in [&a, &b] {
        BackendKind::Epoll.enable_gro(socket).unwrap();
    }
    let handles = [
        ring.register(0, a, false).unwrap(),
        ring.register(1, b, false).unwrap(),
    ];
    let mut packets: VecDeque<Box<[u8]>> =
        [32, 32, 7].map(|n| vec![0; n].into_boxed_slice()).into();
    let mut round_trip = |nonce: u8| {
        for (from, to) in [(0, 1), (1, 0)] {
            let tag = nonce | ((from as u8) << 7);
            for (i, payload) in packets.iter_mut().enumerate() {
                payload.fill(tag.wrapping_add(i as u8));
            }
            assert_eq!(
                ring.send(
                    handles[from],
                    UdpTxMeta::new(addresses[to].into()),
                    &mut packets,
                    3
                )
                .unwrap(),
                (3, 71)
            );
            let (mut sent, mut received) = (false, false);
            let deadline = Instant::now() + Duration::from_secs(3);
            while !sent || !received {
                assert!(Instant::now() < deadline, "ring did not finish the batch");
                ring.drive(false).unwrap();
                match ring.next_event() {
                    Some(RingEvent::Ready(h)) => {
                        if let Some(rc) = ring.take_send(h, &mut packets) {
                            assert!(!sent);
                            assert_eq!((h, rc.unwrap(), packets.len()), (handles[from], 3, 3));
                            sent = true;
                        }
                    }
                    Some(RingEvent::Received(h, cell, meta)) => {
                        assert!(!received);
                        assert_eq!(
                            (h, meta.peer, cell.invalid),
                            (handles[to], addresses[from], None)
                        );
                        assert_eq!(cell.gro_stride().unwrap().get(), 32);
                        assert!(cell.segments().eq([
                            &[tag; 32][..],
                            &[tag.wrapping_add(1); 32][..],
                            &[tag.wrapping_add(2); 7][..],
                        ]));
                        ring.recycle(cell);
                        received = true;
                    }
                    Some(RingEvent::ReceiveError(_, e)) => panic!("unexpected RX: {e}"),
                    None => std::thread::yield_now(),
                }
            }
        }
    };
    round_trip(0);
    COUNT.set(Some(0));
    for nonce in 1..=64 {
        round_trip(nonce);
    }
    assert_eq!(COUNT.replace(None), Some(0));
    drop(ring);
    assert_eq!(budget.used(), 0);
    println!("HOST_URING_ALLOC_FREE_EXECUTED");
}
