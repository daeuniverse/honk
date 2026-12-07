use super::*;
use crate::dns::forwarder::{DnsForwarder, DnsUpstreamPool};
use crate::routing::Router;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::Notify;

mod fixtures;
mod packet;
mod singleflight;
mod snapshots;
mod tcp;
mod udp;

use fixtures::*;

fn dns_flow_observer() -> (
    honk_outbound::runtime::flow_observation::FlowObserver,
    Arc<parking_lot::Mutex<Vec<honk_outbound::runtime::flow_observation::DnsLookup>>>,
) {
    use honk_outbound::runtime::flow_observation::{FlowContext, FlowEvent, FlowObserver};
    let rows = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let captured = rows.clone();
    let observer = FlowObserver::new(
        FlowContext {
            flow_id: uuid::Uuid::new_v4(),
            generation: 0,
            attempt_id: None,
            lookup_id: None,
            dns_purpose: "intercepted_query",
        },
        Arc::new(move |_, event| {
            if let FlowEvent::Dns(row) = event {
                captured.lock().push(row);
            }
        }),
    );
    (observer, rows)
}
