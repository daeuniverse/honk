use std::cell::UnsafeCell;
use std::marker::{PhantomData, PhantomPinned};
use std::mem::{MaybeUninit, align_of, size_of};
use std::pin::Pin;
use std::task::{Context, Poll};

#[repr(C, align(16))]
struct Storage<const N: usize>(UnsafeCell<[MaybeUninit<u8>; N]>);

/// Inline storage for an unnameable async operation crossing the packet trait boundary.
/// Changing a backend to exceed the stack budget is a compile error, never a heap fallback.
pub struct PacketOperation<'a, T, const N: usize = 768> {
    storage: Storage<N>,
    poll: unsafe fn(*mut u8, &mut Context<'_>) -> Poll<T>,
    destroy: unsafe fn(*mut u8),
    lifetime: PhantomData<(&'a mut (), PhantomPinned)>,
}

impl<'a, T, const N: usize> PacketOperation<'a, T, N> {
    pub fn new<F: Future<Output = T> + Send + 'a>(future: F) -> Self {
        const { assert!(size_of::<F>() <= N && align_of::<F>() <= align_of::<Storage<N>>()) };
        let op = Self {
            storage: Storage(UnsafeCell::new([MaybeUninit::uninit(); N])),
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
        unsafe { op.storage.0.get().cast::<u8>().cast::<F>().write(future) };
        op
    }
}

impl<T, const N: usize> Future for PacketOperation<'_, T, N> {
    type Output = T;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        let this = self.as_ref().get_ref();
        // SAFETY: the pinned cell keeps F in place without reborrowing its backing bytes.
        unsafe { (this.poll)(this.storage.0.get().cast::<u8>(), cx) }
    }
}

impl<T, const N: usize> Drop for PacketOperation<'_, T, N> {
    fn drop(&mut self) {
        // SAFETY: destruction is in place, before Storage expires, using F's original drop glue.
        unsafe { (self.destroy)(self.storage.0.get().cast::<u8>()) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    };
    use std::task::{Wake, Waker};

    struct WakeSignal(mpsc::Sender<()>);

    impl Wake for WakeSignal {
        fn wake(self: Arc<Self>) {
            self.0.send(()).unwrap();
        }
    }

    #[test]
    fn suspended_inline_borrow_survives_wake_and_cancellation() {
        fn assert_send<T: Send>() {}
        assert_send::<PacketOperation<'_, (), 768>>();
        struct Held<'a>(&'a mut u8, &'a AtomicUsize);
        impl Drop for Held<'_> {
            fn drop(&mut self) {
                self.1.fetch_add(usize::from(*self.0), Ordering::Relaxed);
            }
        }
        for cancel in [true, false].into_iter().cycle().take(8) {
            let (send, recv) = mpsc::channel::<Waker>();
            let (signal, woke) = mpsc::channel();
            let worker = std::thread::spawn(move || recv.recv().unwrap().wake());
            let waker = Waker::from(Arc::new(WakeSignal(signal)));
            let mut cx = Context::from_waker(&waker);
            let dropped = AtomicUsize::new(0);
            let mut op = Box::pin(PacketOperation::<'_, _, 768>::new(async {
                let mut data = [1u8; 256];
                let held = Held(&mut data[std::hint::black_box(193)], &dropped);
                let mut first = true;
                std::future::poll_fn(|cx| {
                    if std::mem::take(&mut first) {
                        send.send(cx.waker().clone()).unwrap();
                        Poll::Pending
                    } else {
                        Poll::Ready(())
                    }
                })
                .await;
                *held.0 = 2;
            }));
            assert!(op.as_mut().poll(&mut cx).is_pending());
            woke.recv().unwrap();
            if !cancel {
                assert_eq!(op.as_mut().poll(&mut cx), Poll::Ready(()));
            }
            drop(op);
            worker.join().unwrap();
            assert_eq!(dropped.into_inner(), if cancel { 1 } else { 2 });
        }
    }
}
