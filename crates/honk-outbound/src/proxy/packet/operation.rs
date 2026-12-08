use std::cell::Cell;
use std::marker::{PhantomData, PhantomPinned};
use std::mem::{MaybeUninit, align_of, size_of};
use std::pin::Pin;
use std::task::{Context, Poll};

#[repr(C, align(16))]
struct Storage<const N: usize>([MaybeUninit<u8>; N]);

/// Inline storage for an unnameable async operation crossing the packet trait boundary.
/// Changing a backend to exceed the stack budget is a compile error, never a heap fallback.
pub struct PacketOperation<'a, T, const N: usize = 768> {
    storage: Storage<N>,
    poll: unsafe fn(*mut u8, &mut Context<'_>) -> Poll<T>,
    destroy: unsafe fn(*mut u8),
    lifetime: PhantomData<(&'a mut (), Cell<()>, PhantomPinned)>,
}

impl<'a, T, const N: usize> PacketOperation<'a, T, N> {
    pub fn new<F: Future<Output = T> + Send + 'a>(future: F) -> Self {
        const { assert!(size_of::<F>() <= N && align_of::<F>() <= align_of::<Storage<N>>()) };
        let mut op = Self {
            storage: Storage([MaybeUninit::uninit(); N]),
            poll: |ptr, cx| {
                // SAFETY: poll is installed for F above, and its caller pins the containing storage.
                unsafe { Pin::new_unchecked(&mut *ptr.cast::<F>()).poll(cx) }
            },
            destroy: |ptr| {
                // SAFETY: this slot contains exactly one initialized F, also after Ready or unwind.
                unsafe { ptr.cast::<F>().drop_in_place() }
            },
            lifetime: PhantomData,
        };
        // SAFETY: the const check covers size and alignment; F is not yet pinned.
        unsafe { op.storage.0.as_mut_ptr().cast::<F>().write(future) };
        op
    }
}

impl<T, const N: usize> Future for PacketOperation<'_, T, N> {
    type Output = T;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        // SAFETY: !Unpin and no mutable storage accessor; the erased F stays at this address through Drop.
        unsafe {
            let this = self.get_unchecked_mut();
            (this.poll)(this.storage.0.as_mut_ptr().cast(), cx)
        }
    }
}

impl<T, const N: usize> Drop for PacketOperation<'_, T, N> {
    fn drop(&mut self) {
        // SAFETY: destruction is in place, before Storage expires, using F's original drop glue.
        unsafe { (self.destroy)(self.storage.0.as_mut_ptr().cast()) };
    }
}
