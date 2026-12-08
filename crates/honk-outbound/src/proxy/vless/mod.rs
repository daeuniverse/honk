//! VLESS outbound handler and reusable carrier backends.

use crate::session::{IdleClock, ManagedSession, SessionPermit, SessionState};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::sync::{Notify, Semaphore};
use tokio::time::Instant;

#[derive(Debug)]
struct SessionLease {
    state: AtomicU8,
    created_at: Instant,
    idle: IdleClock,
    limit: usize,
    capacity: Arc<Semaphore>,
    changed: OnceLock<Arc<Notify>>,
}

impl SessionLease {
    fn new(limit: usize) -> Self {
        Self {
            state: AtomicU8::new(SessionState::Active as u8),
            created_at: Instant::now(),
            idle: IdleClock::new(),
            limit,
            capacity: Arc::new(Semaphore::new(limit)),
            changed: OnceLock::new(),
        }
    }

    fn close(&self) -> bool {
        let previous = self
            .state
            .swap(SessionState::Closed as u8, Ordering::AcqRel);
        self.capacity.close();
        previous != SessionState::Closed as u8
    }

    fn notify(&self) {
        if let Some(notify) = self.changed.get() {
            notify.notify_waiters();
        }
    }
}

trait LeaseOwner: Send + Sync {
    fn lease(&self) -> &SessionLease;
    fn close_carrier(&self);
}

impl<S: LeaseOwner> ManagedSession for S {
    fn active_streams(&self) -> usize {
        let lease = self.lease();
        lease.limit - lease.capacity.available_permits()
    }

    fn is_closed(&self) -> bool {
        self.state() == SessionState::Closed
    }

    fn close(&self) {
        self.close_carrier();
    }

    fn bind_capacity_notify(&self, notify: Arc<Notify>) {
        if let Err(notify) = self.lease().changed.set(notify) {
            assert!(
                Arc::ptr_eq(self.lease().changed.get().unwrap(), &notify),
                "session cannot belong to multiple pools"
            );
        }
    }

    fn state(&self) -> SessionState {
        match self.lease().state.load(Ordering::Acquire) {
            v if v == SessionState::Active as u8 => SessionState::Active,
            v if v == SessionState::Draining as u8 => SessionState::Draining,
            _ => SessionState::Closed,
        }
    }

    fn created_at(&self) -> Instant {
        self.lease().created_at
    }

    fn begin_drain(&self) {
        let lease = self.lease();
        if lease
            .state
            .compare_exchange(
                SessionState::Active as u8,
                SessionState::Draining as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            lease.notify();
            if self.active_streams() == 0 {
                self.close_carrier();
            }
        }
    }

    fn permit_released(&self) {
        let active = self.active_streams();
        self.lease().idle.stream_released(active);
        if self.state() == SessionState::Draining && active == 0 {
            self.close_carrier();
        }
    }

    fn idle_since(&self) -> Option<Instant> {
        self.lease().idle.idle_since()
    }

    fn try_reserve(self: &Arc<Self>) -> Option<SessionPermit<Self>> {
        if self.state() != SessionState::Active {
            return None;
        }
        let lease = self.lease();
        let permit = lease.capacity.clone().try_acquire_owned().ok()?;
        lease.idle.stream_opened();
        let permit = SessionPermit::new(self.clone(), permit);
        (self.state() == SessionState::Active).then_some(permit)
    }
}

pub(crate) trait ReadyMux: crate::proxy::MuxSession {
    fn check_ready(
        self: std::sync::Arc<Self>,
    ) -> impl Future<Output = Result<(), crate::session::OpenError>> + Send {
        std::future::ready(match self.state() {
            crate::session::SessionState::Active => Ok(()),
            crate::session::SessionState::Draining => Err(crate::session::OpenError::Draining(
                anyhow::anyhow!("mux carrier is draining"),
            )),
            crate::session::SessionState::Closed => Err(crate::session::OpenError::Session(
                anyhow::anyhow!("mux carrier is closed"),
            )),
        })
    }
}

impl ReadyMux for cool::VlessCoolSession {}
pub(crate) mod cool;
pub(crate) mod decoder;
mod encryption;
mod handler;
pub(crate) mod mux;

pub use cool::{VlessXudpTransport, is_vless_source_post_admission_cancel};
pub use handler::{VLessHandler, VisionSplice};
