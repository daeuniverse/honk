use super::*;
use honk_dns::executor::DnsOutcome;

fn capture() -> (DnsAudit, mpsc::Receiver<Entry>) {
    let (sender, receiver) = mpsc::channel(QUEUE_LEN);
    let audit = DnsAudit {
        sender: Some(sender),
        ..Default::default()
    };
    (audit, receiver)
}

fn begin(audit: &DnsAudit) -> DnsAuditQuery {
    audit
        .begin(
            &query(),
            IngressProfile::Tcp,
            "192.0.2.8:53000".parse().unwrap(),
        )
        .unwrap()
}

fn outcome(source: honk_dns::executor::Source, leaf: Option<&str>) -> DnsOutcome {
    let wire = query();
    let q = honk_dns::query::QueryContext::parse_with_profile(&wire, IngressProfile::Tcp).unwrap();
    let rendered = honk_dns::response::build_dns_refused(&wire);
    let answer = crate::dns::fixtures::answer(&q, rendered.clone(), leaf);
    DnsOutcome {
        request_source: Default::default(),
        domain: "audit.example".into(),
        qtype: 1,
        projection: answer.projection.clone(),
        view: answer.winning_view,
        answer,
        rendered,
        source,
        refresh: None,
    }
}

#[tokio::test(start_paused = true)]
async fn processing_duration_is_monotonic_fractional_and_frozen_before_queuing() {
    let (audit, mut receiver) = capture();
    let mut pending = begin(&audit);
    pending.request.as_mut().unwrap().started = SystemTime::now() + Duration::from_secs(3600);
    tokio::time::advance(Duration::from_micros(429_064)).await;
    pending.finish(&honk_dns::response::build_dns_refused(&query()), None);
    tokio::time::advance(Duration::from_secs(60)).await;
    let input = receiver.try_recv().unwrap();
    assert!(input.completed < input.request.started);
    let value = encode(&input, "instance:1").unwrap();
    assert_eq!(value["duration_ms"], 429.064);
    assert!(value["upstream"].is_null());
    tokio::time::advance(Duration::from_secs(3600)).await;
    assert_eq!(encode(&input, "instance:1").unwrap(), value);
}

#[tokio::test(start_paused = true)]
async fn cancellation_keeps_elapsed_processing_time_without_an_upstream() {
    let (audit, mut receiver) = capture();
    let pending = begin(&audit);
    tokio::time::advance(Duration::from_micros(12_345)).await;
    drop(pending);
    tokio::time::advance(Duration::from_secs(30)).await;
    let input = receiver.try_recv().unwrap();
    let value = encode(&input, "instance:1").unwrap();
    assert_eq!(value["duration_ms"], 12.345);
    assert_eq!(value["result"], "cancelled");
    assert!(value["upstream"].is_null());
}

#[test]
fn upstream_uses_only_the_final_name_and_cache_overrides_retained_metadata() {
    let (audit, mut receiver) = capture();
    for (provenance, final_name, expected) in [
        (
            honk_dns::executor::Source::Upstream,
            Some("final"),
            json!("final"),
        ),
        (honk_dns::executor::Source::Cache, None, json!("cache")),
        (
            honk_dns::executor::Source::Cache,
            Some("old-upstream"),
            json!("cache"),
        ),
        (
            honk_dns::executor::Source::Stale,
            Some("failed-upstream"),
            json!("cache"),
        ),
        (honk_dns::executor::Source::Local, None, json!(null)),
        (honk_dns::executor::Source::Upstream, None, json!(null)),
    ] {
        let result = outcome(provenance, final_name);
        begin(&audit).finish(&result.rendered, Some(&result));
        let input = receiver.try_recv().unwrap();
        assert_eq!(encode(&input, "instance:1").unwrap()["upstream"], expected);
    }
}

#[test]
fn upstream_bytes_share_response_admission_and_release_their_permits() {
    let (audit, mut receiver) = capture();
    let result = outcome(honk_dns::executor::Source::Upstream, Some("final"));
    let pending = begin(&audit);
    let available = audit.admission.bytes.available_permits();
    let held = Arc::clone(&audit.admission.bytes)
        .try_acquire_many_owned((available - result.rendered.len()) as u32)
        .unwrap();
    pending.finish(&result.rendered, Some(&result));
    assert!(receiver.try_recv().is_err());
    assert_eq!(audit.admission.counters.dropped.load(Ordering::Relaxed), 1);
    drop(held);
    assert_eq!(audit.admission.bytes.available_permits(), QUEUE_BYTES);

    begin(&audit).finish(&result.rendered, Some(&result));
    let input = receiver.try_recv().unwrap();
    assert_eq!(
        audit.admission.bytes.available_permits(),
        QUEUE_BYTES - query().len() - size_of::<Entry>() - result.rendered.len() - "final".len()
    );
    drop(input);
    assert_eq!(audit.admission.bytes.available_permits(), QUEUE_BYTES);
}

#[test]
fn default_event_adds_only_duration_and_upstream_to_the_existing_contract() {
    let input = entry(honk_dns::response::build_dns_refused(&query()));
    let mut value = encode(&input, "instance:1").unwrap();
    assert_eq!(
        value.as_object_mut().unwrap().remove("duration_ms"),
        Some(json!(10.0))
    );
    assert_eq!(
        value.as_object_mut().unwrap().remove("upstream"),
        Some(json!(null))
    );
    assert_eq!(
        value,
        json!({
            "schema_version":1,"event":"dns.query","event_id":"instance:1",
            "message":"DNS 192.0.2.8 audit.example. A IN: REFUSED answers=0",
            "query_time":"1970-01-01T00:00:00.000000Z",
            "completed_at":"1970-01-01T00:00:00.010000Z",
            "client_ip":"192.0.2.8","client_port":53000,"transport":"tcp",
            "domain":"audit.example.","qtype":"A","qclass":"IN",
            "result":"response","rcode":"REFUSED","response_truncated":false,
            "answers":[],"answers_omitted":null,
            "answer_ips":[],"answer_cnames":[],"answer_types":[]
        })
    );
}
