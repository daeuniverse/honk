use super::*;
use honk_outbound::socket_error::PhysicalSocketError;

const COOLDOWN: Duration = Duration::from_secs(10);
const LIMIT: usize = 8;

#[derive(Default)]
struct Window {
    recent: [Option<(Instant, PhysicalSocketError)>; LIMIT],
    next: usize,
}

impl Window {
    fn admit(&mut self, fact: PhysicalSocketError, now: Instant) -> bool {
        let active = |at| now.duration_since(at) < COOLDOWN;
        // At most LIMIT entries can be live. The next overwrite must be expired, and
        // those same entries are the complete per-key cooldown table.
        if self.recent[self.next].is_some_and(|(at, _)| active(at))
            || self
                .recent
                .iter()
                .flatten()
                .any(|&(at, key)| key == fact && active(at))
        {
            return false;
        }
        self.recent[self.next] = Some((now, fact));
        self.next = (self.next + 1) % LIMIT;
        true
    }
}

pub(crate) struct SocketErrorEmitter {
    hub: Arc<EventHub>,
    window: Mutex<Window>,
}

impl SocketErrorEmitter {
    pub(in crate::native_api) fn new(hub: Arc<EventHub>) -> Self {
        Self {
            hub,
            window: Mutex::default(),
        }
    }

    pub(crate) fn report(&self, fact: PhysicalSocketError) {
        if !self.hub.has_active_recording() {
            return;
        }
        if self.window.lock().admit(fact, Instant::now()) {
            self.hub
                .publish(Kind::SocketError.name(), json!(fact), None);
        }
    }
}

impl std::fmt::Debug for SocketErrorEmitter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocketErrorEmitter").finish_non_exhaustive()
    }
}

impl crate::stats::SocketErrorSink for SocketErrorEmitter {
    fn report(&self, fact: PhysicalSocketError) {
        Self::report(self, fact);
    }
}
