//! Wire projection of recorded flow evidence, independent of HTTP transport.

use crate::observe::flows::read::{FlowDetail, FlowPage};
use serde_json::{Value, json};

#[cfg(feature = "native-api")]
#[path = "flows/http.rs"]
mod http;
#[cfg(feature = "native-api")]
pub(super) use http::{detail, list};

impl From<FlowPage> for Value {
    fn from(p: FlowPage) -> Self {
        let userspace = if p.recording { "partial" } else { "none" };
        json!({"instance_id":p.instance_id,"observed_at":p.observed_at,"dropped_records":p.dropped_records,
            "coverage":{"userspace_tcp":userspace,"userspace_udp":userspace,"kernel_direct":"none","kernel_block":"none","dns_intercept":userspace,"kernel_bypass":"none"},
            "flows":p.flows,"next_cursor":p.next_cursor})
    }
}

impl From<FlowDetail> for Value {
    fn from(d: FlowDetail) -> Self {
        let mut row = json!(d.summary);
        row["input"] = json!(d.input);
        row["trace"] = json!({"status":d.summary.trace_status,"missing":d.missing,"steps":d.steps});
        row
    }
}
