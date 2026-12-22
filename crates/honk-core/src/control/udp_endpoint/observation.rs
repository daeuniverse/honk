//! Flow evidence one UDP endpoint reports, and the terminal outcome it shares
//! with its initializer.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};
#[cfg(packet_datapath)]
use std::time::{Instant, SystemTime};

use crate::control::task_registry::{MemoryCharge, reserve_with_cap};
#[cfg(packet_datapath)]
use honk_netstack::MemoryBudget;
use honk_outbound::runtime::flow_observation::FlowObserver;
use parking_lot::Mutex;
#[cfg(packet_datapath)]
use tokio::sync::Notify;

use super::{UdpEndpointPool, UdpTerminal};
use crate::observe::flows::FlowGuard;

pub(in crate::control) struct NativeUdpTerminal {
    flow: Arc<FlowGuard>,
    state: Mutex<NativeUdpState>,
    pool: Weak<UdpEndpointPool>,
    observer: OnceLock<FlowObserver>,
    received_reply: AtomicBool,
    #[cfg(packet_datapath)]
    packet_drops: PacketDropSink,
    _memory: Option<MemoryCharge>,
}

struct NativeUdpState {
    outcome: Option<UdpTerminal>,
    cleaned: Option<bool>,
    initializer_done: bool,
}

#[cfg(packet_datapath)]
const PACKET_DROP_CAPACITY: usize = 8;

#[cfg(packet_datapath)]
struct PacketDrop {
    reason: &'static str,
    at: (Instant, SystemTime),
}

#[cfg(packet_datapath)]
#[derive(Default)]
struct PacketDropBatch {
    entries: [Option<PacketDrop>; PACKET_DROP_CAPACITY],
    len: usize,
}

#[cfg(packet_datapath)]
struct PacketDropBuffer {
    batch: Mutex<PacketDropBatch>,
    lost: AtomicBool,
    ready: Notify,
    _memory: MemoryCharge,
}

#[cfg(packet_datapath)]
enum PacketDropSink {
    Inline,
    Deferred(Box<PacketDropBuffer>),
    Unfunded(AtomicBool),
}

#[cfg(packet_datapath)]
impl PacketDropSink {
    fn new(budget: Option<&Arc<MemoryBudget>>, live_cap: Option<&Arc<MemoryBudget>>) -> Self {
        let Some(budget) = budget else {
            return Self::Inline;
        };
        let Some(memory) = reserve_with_cap(budget, live_cap, size_of::<PacketDropBuffer>()) else {
            return Self::Unfunded(AtomicBool::new(false));
        };
        Self::Deferred(Box::new(PacketDropBuffer {
            batch: Mutex::default(),
            lost: AtomicBool::new(false),
            ready: Notify::new(),
            _memory: memory,
        }))
    }

    fn publish(&self, flow: &FlowGuard) {
        match self {
            Self::Inline => (),
            Self::Deferred(buffer) => buffer.publish(flow),
            Self::Unfunded(lost) => {
                if lost.swap(false, Ordering::AcqRel) {
                    flow.mark_overflow();
                }
            }
        }
    }
}

#[cfg(packet_datapath)]
impl PacketDropBuffer {
    fn push(&self, reason: &'static str) {
        // The worker may hold UDP admission state. Recorder publication runs on Tokio.
        if let Some(mut batch) = self.batch.try_lock()
            && batch.len < PACKET_DROP_CAPACITY
        {
            let index = batch.len;
            batch.entries[index] = Some(PacketDrop {
                reason,
                at: (Instant::now(), SystemTime::now()),
            });
            batch.len += 1;
        } else {
            self.lost.store(true, Ordering::Release);
        }
        self.ready.notify_one();
    }

    fn publish(&self, flow: &FlowGuard) {
        let batch = std::mem::take(&mut *self.batch.lock());
        for dropped in batch.entries.into_iter().flatten() {
            flow.udp_queue_drop_at(dropped.reason, dropped.at);
        }
        if self.lost.swap(false, Ordering::AcqRel) {
            flow.mark_overflow();
        }
    }
}

#[cfg(packet_datapath)]
pub(super) async fn observe_packet_drops<T>(
    terminal: Option<&SharedTerminal>,
    mut operation: std::pin::Pin<&mut impl Future<Output = T>>,
) -> T {
    let Some(terminal) = terminal else {
        return operation.await;
    };
    let PacketDropSink::Deferred(drops) = &terminal.packet_drops else {
        return operation.await;
    };
    loop {
        tokio::select! {
            result = &mut operation => {
                drops.publish(&terminal.flow);
                return result;
            }
            () = drops.ready.notified() => drops.publish(&terminal.flow),
        }
    }
}

/// The terminal outcome an endpoint shares with its initializer.
pub(in crate::control) type SharedTerminal = Arc<NativeUdpTerminal>;

pub(super) struct InitializerTerminalSlot(OnceLock<Option<SharedTerminal>>);

impl InitializerTerminalSlot {
    pub(super) fn new() -> Self {
        Self(OnceLock::new())
    }

    pub(super) fn get(&self) -> Option<&SharedTerminal> {
        self.0.get()?.as_ref()
    }

    pub(super) fn get_if(&self, condition: impl FnOnce() -> bool) -> Option<&SharedTerminal> {
        if condition() { self.get() } else { None }
    }

    pub(super) fn get_or_init(
        &self,
        flow: &Arc<FlowGuard>,
        pool: &Arc<UdpEndpointPool>,
        #[cfg(packet_datapath)] packet_budget: Option<&Arc<MemoryBudget>>,
    ) -> Option<SharedTerminal> {
        self.0
            .get_or_init(|| {
                NativeUdpTerminal::new(
                    pool,
                    Arc::clone(flow),
                    false,
                    #[cfg(packet_datapath)]
                    packet_budget,
                )
            })
            .clone()
    }
}

#[derive(Default)]
pub(super) struct TerminalSlot(Option<SharedTerminal>);

impl TerminalSlot {
    pub(super) fn new(terminal: Option<SharedTerminal>) -> Self {
        Self(terminal)
    }

    pub(super) fn get(&self) -> Option<&SharedTerminal> {
        self.0.as_ref()
    }
}

const _: () = assert!(size_of::<TerminalSlot>() == size_of::<usize>());

pub(in crate::control) struct NativeInitializerGuard {
    terminal: SharedTerminal,
    completed: bool,
}

impl NativeInitializerGuard {
    pub(in crate::control) fn complete(&mut self) {
        self.completed = true;
    }
}

impl Drop for NativeInitializerGuard {
    fn drop(&mut self) {
        let mut state = self.terminal.state.lock();
        if !self.completed {
            state
                .outcome
                .get_or_insert(UdpTerminal::InitializerCancelled);
        }
        state.initializer_done = true;
        self.terminal.publish(&state);
    }
}

impl NativeUdpTerminal {
    pub(super) const BYTES: usize = size_of::<Self>() + 2 * size_of::<usize>();

    fn new(
        pool: &Arc<UdpEndpointPool>,
        flow: Arc<FlowGuard>,
        initializer_done: bool,
        #[cfg(packet_datapath)] packet_budget: Option<&Arc<MemoryBudget>>,
    ) -> Option<SharedTerminal> {
        let memory = pool
            .memory_budget
            .as_ref()
            .and_then(|b| reserve_with_cap(b, pool.live_cap.as_ref(), Self::BYTES));
        if pool.memory_budget.is_some() && memory.is_none() {
            flow.mark_overflow();
            flow.finish(
                crate::observe::vocab::ConnectionState::Unknown,
                "observation_capacity",
            );
            return None;
        }
        Some(Arc::new(Self {
            pool: Arc::downgrade(pool),
            observer: OnceLock::new(),
            received_reply: AtomicBool::new(false),
            _memory: memory,
            flow,
            #[cfg(packet_datapath)]
            packet_drops: PacketDropSink::new(packet_budget, pool.live_cap.as_ref()),
            state: Mutex::new(NativeUdpState {
                outcome: None,
                cleaned: None,
                initializer_done,
            }),
        }))
    }

    pub(in crate::control) fn initializer(self: &Arc<Self>) -> NativeInitializerGuard {
        self.state.lock().initializer_done = false;
        NativeInitializerGuard {
            terminal: Arc::clone(self),
            completed: false,
        }
    }

    pub(super) fn packet_drop(&self, reason: &'static str) {
        #[cfg(packet_datapath)]
        match &self.packet_drops {
            PacketDropSink::Inline => (),
            PacketDropSink::Deferred(drops) => return drops.push(reason),
            PacketDropSink::Unfunded(lost) => return lost.store(true, Ordering::Release),
        }
        self.flow.datapath(
            crate::observe::vocab::Plane::Userspace,
            "drop",
            reason,
            None,
        );
    }

    /// The first outcome wins, except that a cleanup failure overrides any
    /// earlier one: a flow whose teardown failed did not end cleanly.
    pub(in crate::control) fn outcome(&self, outcome: UdpTerminal) {
        let mut terminal = self.state.lock();
        if terminal.outcome.is_none() || outcome == UdpTerminal::CleanupFailed {
            terminal.outcome = Some(outcome);
        }
        self.publish(&terminal);
    }

    pub(super) fn cleaned(&self, success: bool) {
        let mut terminal = self.state.lock();
        terminal.cleaned = Some(terminal.cleaned.unwrap_or(true) && success);
        self.publish(&terminal);
    }

    fn publish(&self, terminal: &NativeUdpState) {
        if !terminal.initializer_done {
            return;
        }
        let outcome = match (terminal.outcome, terminal.cleaned) {
            (_, Some(false)) => UdpTerminal::CleanupFailed,
            (Some(outcome), Some(true)) => outcome,
            _ => return,
        };
        #[cfg(packet_datapath)]
        self.packet_drops.publish(&self.flow);
        let (state, reason) = outcome.outcome();
        self.flow.finish(state, reason);
    }
}

#[derive(Default)]
pub(in crate::control) struct EndpointObservation(Option<SharedTerminal>);
const _: () = assert!(size_of::<EndpointObservation>() == size_of::<usize>());

impl EndpointObservation {
    pub(in crate::control) fn new(
        terminal: Option<SharedTerminal>,
        observer: Option<FlowObserver>,
    ) -> Self {
        if let (Some(terminal), Some(observer)) = (&terminal, observer) {
            terminal
                .observer
                .set(observer)
                .unwrap_or_else(|_| unreachable!("one endpoint per initializer"));
        }
        Self(terminal)
    }

    pub(in crate::control) fn flow(&self) -> Option<&Arc<FlowGuard>> {
        self.0.as_ref().map(|terminal| &terminal.flow)
    }

    pub(super) fn observer(&self) -> Option<&FlowObserver> {
        self.0.as_ref()?.observer.get()
    }

    pub(super) fn terminal(&self) -> Option<&SharedTerminal> {
        self.0.as_ref()
    }

    pub(super) fn received_reply(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(|terminal| terminal.received_reply.load(Ordering::Relaxed))
    }

    pub(super) fn dropped(&self, reason: &'static str, error: Option<&'static str>) {
        if let Some(flow) = self.flow() {
            flow.datapath(
                crate::observe::vocab::Plane::Userspace,
                "drop",
                reason,
                error,
            );
        }
    }

    pub(super) fn reply_received(&self) {
        if let Some(terminal) = &self.0 {
            let flow = &terminal.flow;
            terminal.received_reply.store(true, Ordering::Relaxed);
            if flow.first_reply() {
                flow.transition(
                    crate::observe::vocab::ConnectionState::Active,
                    "reply_received",
                    crate::observe::vocab::ConnectionMilestone::FirstReply,
                    Some(true),
                );
            }
        }
    }

    pub(super) fn finish(&self, outcome: UdpTerminal) {
        if let Some(terminal) = &self.0 {
            let shutdown = terminal
                .pool
                .upgrade()
                .is_some_and(|pool| pool.terminal.load(Ordering::Acquire));
            if shutdown {
                terminal.outcome(UdpTerminal::Shutdown);
            } else {
                terminal.outcome(outcome);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::udp_endpoint::SystemUdpReplySocketFactory;
    use honk_netstack::MemoryBudget;

    #[test]
    fn empty_native_udp_observation_setters_do_not_allocate() {
        if crate::test_support::run_exact_in_child(
            "HONK_UDP_OBSERVATION_ALLOCATION_CHILD",
            "control::udp_endpoint::observation::tests::empty_native_udp_observation_setters_do_not_allocate",
        ) {
            return;
        }

        let budget = MemoryBudget::new(4 << 20);
        let pool = Arc::new(
            UdpEndpointPool::with_packet_reply_factory(
                (1, None),
                Arc::new(SystemUdpReplySocketFactory),
                Arc::clone(&budget),
            )
            .unwrap(),
        );
        let hold = budget.reserve(budget.limit() - budget.used()).unwrap();
        use crate::control::connection::observation::{ConnectionObservation, PacketRouteSlot};
        use crate::observe::vocab::Network;
        let detached = crate::observe::test_support::observation(&honk_config::Config::default());
        let addr = "192.0.2.1:53".parse().unwrap();
        let region = stats_alloc::Region::new(&stats_alloc::INSTRUMENTED_SYSTEM);
        let native = EndpointObservation::new(None, None);
        let observed = ConnectionObservation::begin_in(
            Some(&detached),
            Network::Udp,
            addr,
            addr,
            Some(&budget),
        );
        std::hint::black_box(PacketRouteSlot::ABSENT);
        let delta = region.change();
        assert_eq!((delta.allocations, delta.reallocations), (0, 0));
        assert!(!observed.is_recording());
        assert!(native.terminal().is_none());
        assert_eq!(budget.used(), budget.limit());
        drop(hold);
        drop(pool);
        assert_eq!(budget.used(), 0);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn physical_udp_drop_receipts_keep_origin_and_gap_through_retirement() {
        use crate::observe::vocab::Network;

        let native = crate::observe::test_support::observation(&honk_config::Config::default());
        let store = &native.flows;
        store.set_recording(true);
        let client = "192.0.2.11:50000".parse().unwrap();
        let destination = "198.51.100.20:443".parse().unwrap();
        let flow = Arc::new(store.begin(Network::Udp, client, destination).unwrap());
        let same_tuple = store.begin(Network::Udp, client, destination).unwrap();
        let budget = MemoryBudget::new(size_of::<PacketDropBuffer>());
        let pool = Arc::new(UdpEndpointPool::new());
        let terminal =
            NativeUdpTerminal::new(&pool, Arc::clone(&flow), true, Some(&budget)).unwrap();
        assert_eq!(budget.used(), budget.limit());

        for _ in 0..=PACKET_DROP_CAPACITY {
            terminal.packet_drop("queue_capacity");
        }
        let expected = {
            let PacketDropSink::Deferred(buffer) = &terminal.packet_drops else {
                panic!("funded receipt buffer");
            };
            let batch = buffer.batch.lock();
            crate::observe::timestamp(batch.entries[0].as_ref().unwrap().at.1)
        };
        assert!(
            store.test_detail(flow.id())["trace"]["steps"]
                .as_array()
                .unwrap()
                .iter()
                .all(|step| step["stage"] != "datapath")
        );

        {
            let operation = std::pin::pin!(std::future::pending::<()>());
            let mut observer = std::pin::pin!(observe_packet_drops(Some(&terminal), operation));
            assert!(futures::poll!(observer.as_mut()).is_pending());
        }
        terminal.packet_drop("queue_closed");
        terminal.outcome(UdpTerminal::Shutdown);
        terminal.cleaned(true);

        let detail = store.test_detail(flow.id());
        let dropped = detail["trace"]["steps"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|step| step["stage"] == "datapath")
            .collect::<Vec<_>>();
        assert_eq!(dropped.len(), PACKET_DROP_CAPACITY + 1);
        assert_eq!(dropped[0]["observed_at"], expected);
        assert_eq!(dropped[0]["data"]["reason"], "queue_capacity");
        assert_eq!(
            dropped[PACKET_DROP_CAPACITY]["data"]["reason"],
            "queue_closed"
        );
        assert!(
            detail["trace"]["missing"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("buffer_overflow"))
        );
        assert!(
            store.test_detail(same_tuple.id())["trace"]["steps"]
                .as_array()
                .unwrap()
                .iter()
                .all(|step| step["stage"] != "datapath")
        );
        let unfunded =
            NativeUdpTerminal::new(&pool, Arc::new(same_tuple), true, Some(&budget)).unwrap();
        let PacketDropSink::Unfunded(lost) = &unfunded.packet_drops else {
            panic!("a second receipt buffer would exceed the shared budget");
        };
        unfunded.packet_drop("queue_capacity");
        assert!(lost.load(Ordering::Acquire));
        unfunded.outcome(UdpTerminal::Shutdown);
        unfunded.cleaned(true);
        assert!(!lost.load(Ordering::Acquire));

        let retained = Arc::clone(&terminal);
        drop(terminal);
        assert_eq!(budget.used(), budget.limit());
        drop(retained);
        assert_eq!(budget.used(), 0);
    }
}
