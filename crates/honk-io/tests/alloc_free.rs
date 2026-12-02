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
