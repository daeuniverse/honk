use honk_outbound::util::{ProtectPolicy, SocketProtector, set_protect_policy};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) fn recorder(refuse: bool) -> Arc<AtomicUsize> {
    struct Recorder {
        calls: Arc<AtomicUsize>,
        refuse: bool,
    }
    impl SocketProtector for Recorder {
        fn protect(&self, _: std::os::fd::RawFd) -> std::io::Result<()> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.refuse {
                Err(std::io::Error::from_raw_os_error(libc::EPERM))
            } else {
                Ok(())
            }
        }
    }
    let calls = Arc::new(AtomicUsize::new(0));
    set_protect_policy(ProtectPolicy::Active(Arc::new(Recorder {
        calls: calls.clone(),
        refuse,
    })));
    calls
}
