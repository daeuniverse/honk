Changed
- Recorded connections and their flow timelines share one UUID. Rust callers constructing `ConnectionEntry` now set `has_flow` instead of `native_flow_id`; unrecorded connections still return a null `flow_id` over HTTP.
