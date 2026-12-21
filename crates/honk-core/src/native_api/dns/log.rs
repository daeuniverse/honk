//! HTTP projection of process-scoped client DNS history.

use std::net::{IpAddr, SocketAddr};
use std::time::SystemTime;

use axum::http::{StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::RequestRoute;
use super::records::{self, DnsAnswer, DnsQuestion, MAX_JSON_BYTES};
use crate::native_api::{
    ApiError, ErrorCode, NativeState, error, invalid_query, parse_query, secrets::ListenerSecrets,
    timestamp, types::RequestId,
};
use crate::observe::dns::history::{
    DnsRecorder,
    management::{Entry, MAX_RECORDS},
};

pub(crate) const MAX_PAGE_SIZE: usize = 500;

/// `{sequence}:{issued}:{bound}`: `issued` proves this process issued
/// the cursor, `bound` ties it to the filter and `limit`.
fn cursor(instance: &str, sequence: u64, filter: &Filter, limit: usize) -> String {
    let issued = issued(instance, sequence);
    let mut digest = Sha256::new();
    digest.update(issued.as_bytes());
    digest.update(limit.to_be_bytes());
    let name = filter.name.as_deref().unwrap_or_default();
    digest.update(name.len().to_be_bytes());
    digest.update(name.as_bytes());
    digest.update(
        filter
            .qtype
            .map(u32::from)
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    if let Some(source) = filter.source {
        match source {
            IpAddr::V4(value) => digest.update(value.octets()),
            IpAddr::V6(value) => digest.update(value.octets()),
        }
    }
    format!(
        "{sequence}:{issued}:{}",
        crate::configuration::encode_digest(&digest.finalize())
    )
}

fn issued(instance: &str, sequence: u64) -> String {
    let digest = Sha256::new()
        .chain_update(instance.as_bytes())
        .chain_update(sequence.to_be_bytes())
        .finalize();
    crate::configuration::encode_digest(&digest)
}

fn page(
    history: &DnsRecorder,
    filter: Filter,
    limit: usize,
    cursor: Option<&str>,
    secrets: &ListenerSecrets,
    id: &RequestId,
) -> Result<Response, ApiError> {
    // ponytail: at most 512 records under one lock; indexed snapshots only if this ceiling grows.
    let entries = history.view();
    let anchor = if let Some(cursor) = cursor {
        let expired = || super::super::catalog::snapshot_expired(id);
        let mut parts = cursor.split(':');
        let sequence = parts
            .next()
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(expired)?;
        if parts.next() != Some(issued(&history.instance, sequence).as_str())
            || !entries.iter().any(|entry| entry.sequence == sequence)
        {
            return Err(expired());
        }
        if self::cursor(&history.instance, sequence, &filter, limit) != cursor {
            return Err(invalid_query(id));
        }
        sequence
    } else {
        u64::MAX
    };
    let mut selected = entries
        .iter()
        .rev()
        .filter(|entry| entry.sequence < anchor && filter.matches(entry));
    let mut budget = MAX_JSON_BYTES - 512;
    let mut rows = Vec::new();
    let mut last = None;
    let mut full = false;
    for entry in selected.by_ref().take(limit) {
        let meta = Metadata {
            id: format!("{}:dns:{}", history.instance, entry.sequence),
            observed_at: timestamp(entry.observed_at),
            src: entry.source,
            question: &entry.question,
            status: records::status(&entry.response),
            cached: entry.cached,
            upstream: entry.upstream.as_deref(),
            route: RequestRoute {
                source: &entry.route,
                rule: (),
            },
            elapsed_ms: super::elapsed_ms(entry.elapsed),
        };
        let charge = crate::json::encoded_len(&meta, usize::MAX)
            .map_err(|_| unavailable(id))?
            .saturating_add(size_of::<Row<'_>>() + 16);
        let first = rows.is_empty();
        match budget.checked_sub(charge) {
            Some(rest) => budget = rest,
            None if first => budget = 0,
            None => {
                full = true;
                break;
            }
        }
        let Some(answers) = records::page_row(
            entry.fact.context.as_ref().map_err(|_| unavailable(id))?,
            &entry.response,
            &mut budget,
            first,
        )
        .map_err(|_| unavailable(id))?
        else {
            full = true;
            break;
        };
        rows.push(Row { meta, answers });
        last = Some(entry.sequence);
    }
    let more = full || selected.next().is_some();
    let page = Page {
        observed_at: timestamp(SystemTime::now()),
        total: entries.len(),
        next_cursor: last
            .filter(|_| more)
            .map(|sequence| self::cursor(&history.instance, sequence, &filter, limit)),
        records: rows,
    };
    let multiple = page.records.len() > 1;
    let mut page = serde_json::to_value(&page).map_err(|_| unavailable(id))?;
    secrets.mask_value(&mut page);
    // A single record is served whole; see `records::page_row`.
    let limit = if multiple { MAX_JSON_BYTES } else { usize::MAX };
    let bytes = crate::json::encoded_len(&page, limit).map_err(|_| unavailable(id))?;
    let mut body = Vec::with_capacity(bytes);
    serde_json::to_writer(&mut body, &page).map_err(|_| unavailable(id))?;
    Ok(([(header::CONTENT_TYPE, "application/json")], body).into_response())
}

pub(in crate::native_api) fn capability(api: &super::DnsApi) -> serde_json::Value {
    serde_json::json!({"available": api.log_allowed, "min_records": crate::native_api::settings::MIN_RECORDS, "max_records": MAX_RECORDS, "max_page_size": MAX_PAGE_SIZE})
}

#[derive(Default)]
struct Filter {
    name: Option<String>,
    qtype: Option<u16>,
    source: Option<IpAddr>,
}

impl Filter {
    fn matches(&self, entry: &Entry) -> bool {
        self.qtype.is_none_or(|qtype| qtype == entry.qtype)
            && self.source.is_none_or(|source| {
                entry
                    .source
                    .is_some_and(|actual| actual.ip().to_canonical() == source)
            })
            && self.name.as_deref().is_none_or(|name| {
                entry
                    .question
                    .name
                    .as_bytes()
                    .windows(name.len())
                    .any(|part| part.eq_ignore_ascii_case(name.as_bytes()))
            })
    }
}

#[derive(Serialize)]
struct Metadata<'a> {
    id: String,
    observed_at: String,
    src: Option<SocketAddr>,
    question: &'a DnsQuestion,
    status: String,
    cached: bool,
    upstream: Option<&'a str>,
    route: RequestRoute<'a>,
    elapsed_ms: u64,
}

#[derive(Serialize)]
struct Row<'a> {
    #[serde(flatten)]
    meta: Metadata<'a>,
    answers: Vec<DnsAnswer>,
}

#[derive(Serialize)]
struct Page<'a> {
    observed_at: String,
    total: usize,
    next_cursor: Option<String>,
    records: Vec<Row<'a>>,
}

fn unavailable(id: &RequestId) -> ApiError {
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::TemporarilyUnavailable,
        "DNS log response exceeds the projection budget",
        id,
    )
    .with_retry_after(1)
}

pub(super) async fn serve(
    state: &NativeState,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    let history = &state.observation.dns.recorder;
    if !state.observation.dns.log_allowed {
        return Err(error(
            StatusCode::NOT_FOUND,
            ErrorCode::CapabilityNotSupported,
            "DNS recording is disabled",
            id,
        ));
    }
    let query = parse_query(uri, &["name", "type", "src", "limit", "cursor"], id)?;
    if query.values().any(String::is_empty) {
        return Err(invalid_query(id));
    }
    let limit = query
        .get("limit")
        .map(|value| value.parse::<usize>())
        .transpose()
        .map_err(|_| invalid_query(id))?
        .unwrap_or(100);
    if !(1..=MAX_PAGE_SIZE).contains(&limit) {
        return Err(invalid_query(id));
    }
    let qtype = query
        .get("type")
        .map(|value| records::parse_type(value).ok_or_else(|| invalid_query(id)))
        .transpose()?;
    let source = query
        .get("src")
        .map(|value| {
            value
                .parse::<IpAddr>()
                .map(|ip| ip.to_canonical())
                .map_err(|_| invalid_query(id))
        })
        .transpose()?;
    let filter = Filter {
        name: query.get("name").map(|value| value.to_ascii_lowercase()),
        qtype,
        source,
    };
    let secrets = state.observation.configuration.current_secrets();
    page(
        history,
        filter,
        limit,
        query.get("cursor").map(String::as_str),
        &secrets,
        id,
    )
}

#[cfg(test)]
pub(super) fn page_for_test(history: &DnsRecorder) -> Response {
    page(
        history,
        Filter::default(),
        MAX_PAGE_SIZE,
        None,
        &ListenerSecrets::new(&[], ""),
        &RequestId("dns-log-test".into()),
    )
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use honk_dns::query::IngressProfile;

    fn no_secrets() -> ListenerSecrets {
        ListenerSecrets::new(&[], "")
    }
    fn capture(store: &DnsRecorder, name: &str, source: Option<SocketAddr>) {
        let query = honk_dns::wire::build_dns_query(name, 1);
        let response = honk_dns::response::build_dns_refused(&query);
        store.capture(
            &crate::observe::DnsTelemetry::new(
                &query,
                IngressProfile::Udp {
                    advertised_size: 512,
                },
                false,
            ),
            source,
            (None, Default::default()),
            &response,
            Duration::from_millis(7),
        );
    }

    async fn value(response: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn ipv6_socket_filter_and_cursor_are_bound_to_retained_records() {
        let store = DnsRecorder::new("first-instance".into(), std::sync::Weak::new(), true);
        let source: SocketAddr = "[2001:db8::12]:53210".parse().unwrap();
        capture(&store, "older.example", Some(source));
        capture(&store, "newer.example", Some(source));
        capture(
            &store,
            "excluded.example",
            Some("192.0.2.1:53".parse().unwrap()),
        );
        let id = RequestId("test".into());
        let filter = || Filter {
            source: Some(source.ip()),
            ..Default::default()
        };
        let first = value(page(&store, filter(), 1, None, &no_secrets(), &id).unwrap()).await;
        assert_eq!(first["total"], 3);
        assert_eq!(first["records"][0]["src"], "[2001:db8::12]:53210");
        assert_eq!(first["records"][0]["question"]["name"], "newer.example.");
        let cursor = first["next_cursor"].as_str().unwrap();
        let second =
            value(page(&store, filter(), 1, Some(cursor), &no_secrets(), &id).unwrap()).await;
        assert_eq!(second["records"][0]["question"]["name"], "older.example.");
        let status =
            |result: Result<Response, ApiError>| result.unwrap_err().into_response().status();
        assert_eq!(
            status(page(
                &store,
                Filter::default(),
                1,
                Some(cursor),
                &no_secrets(),
                &id
            )),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            status(page(&store, filter(), 2, Some(cursor), &no_secrets(), &id)),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            status(page(
                &store,
                filter(),
                1,
                Some("1:forged:forged"),
                &no_secrets(),
                &id
            )),
            StatusCode::GONE
        );
        let other = DnsRecorder::new("second-instance".into(), std::sync::Weak::new(), true);
        capture(&other, "older.example", Some(source));
        capture(&other, "newer.example", Some(source));
        assert_eq!(
            status(page(&other, filter(), 1, Some(cursor), &no_secrets(), &id)),
            StatusCode::GONE
        );
        store.set_limit(1);
        assert_eq!(
            status(page(&store, filter(), 1, Some(cursor), &no_secrets(), &id)),
            StatusCode::GONE
        );
        assert_eq!(value(page_for_test(&store)).await["total"], 1);
    }

    #[tokio::test(start_paused = true)]
    async fn disabled_diagnostic_and_background_calls_do_not_enter_history() {
        let owner =
            crate::native_api::observation::NativeObservation::new(&honk_config::Config::default());
        let store = &owner.dns.recorder;
        capture(store, "disabled.example", None);
        owner
            .settings
            .renew(&owner, crate::native_api::settings::Demand::NONE);
        capture(store, "ordinary-events.example", None);
        owner
            .settings
            .renew(&owner, crate::native_api::settings::Demand::FLOWS);
        owner
            .settings
            .renew(&owner, crate::native_api::settings::Demand::LOGS);
        capture(store, "other-diagnostics.example", None);
        assert_eq!(value(page_for_test(store)).await["total"], 0);
        owner
            .settings
            .renew(&owner, crate::native_api::settings::Demand::DNS_LOG);
        let query = honk_dns::wire::build_dns_query("diagnostic.example", 1);
        let response = honk_dns::response::build_dns_refused(&query);
        let mapped: SocketAddr = "[::ffff:192.0.2.1]:53000".parse().unwrap();
        store.capture(
            &crate::observe::DnsTelemetry::new(&query, IngressProfile::Api, false),
            Some(mapped),
            (None, Default::default()),
            &response,
            Duration::ZERO,
        );
        store.capture(
            &crate::observe::DnsTelemetry::new(&query, IngressProfile::Internal, false),
            None,
            (None, Default::default()),
            &response,
            Duration::ZERO,
        );
        assert_eq!(value(page_for_test(store)).await["total"], 0);
        store.capture(
            &crate::observe::DnsTelemetry::new(&query, IngressProfile::Internal, false),
            Some(mapped),
            (None, Default::default()),
            &response,
            Duration::ZERO,
        );
        let filter = Filter {
            source: Some("192.0.2.1".parse().unwrap()),
            ..Default::default()
        };
        let page = value(
            page(
                store,
                filter,
                1,
                None,
                &no_secrets(),
                &RequestId("test".into()),
            )
            .unwrap(),
        )
        .await;
        assert_eq!(page["total"], 1);
        assert_eq!(page["records"][0]["src"], mapped.to_string());
        assert_eq!(page["records"][0]["status"], "REFUSED");
        tokio::time::advance(Duration::from_secs(59)).await;
        owner
            .settings
            .renew(&owner, crate::native_api::settings::Demand::FLOWS);
        owner
            .settings
            .renew(&owner, crate::native_api::settings::Demand::LOGS);
        tokio::time::advance(Duration::from_secs(1)).await;
        owner.settings.maintain(&owner);
        assert!(!store.recording());
        capture(store, "expired.example", None);
        assert_eq!(value(page_for_test(store)).await["total"], 0);
        owner
            .settings
            .renew(&owner, crate::native_api::settings::Demand::DNS_LOG);
        assert!(store.recording());
        assert_eq!(value(page_for_test(store)).await["total"], 0);
        capture(store, "renewed.example", None);
        let renewed = value(page_for_test(store)).await;
        assert_eq!(
            renewed["records"][0]["question"]["name"],
            "renewed.example."
        );
        assert_eq!(renewed["records"][0]["status"], "REFUSED");
    }

    #[tokio::test]
    async fn byte_eviction_retains_whole_unknown_records_and_never_clips_projection() {
        let store = DnsRecorder::new("instance".into(), std::sync::Weak::new(), true);
        let query = honk_dns::wire::build_dns_query("large.example", 65000);
        let mut response = query.clone();
        response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 12, 0xfd, 0xe8, 0, 1, 0, 0, 0, 1]);
        response.extend_from_slice(&60000u16.to_be_bytes());
        response.resize(response.len() + 60000, 0xab);
        for _ in 0..150 {
            store.capture(
                &crate::observe::DnsTelemetry::new(&query, IngressProfile::Tcp, false),
                None,
                (None, Default::default()),
                &response,
                Duration::ZERO,
            );
        }
        let id = RequestId("test".into());
        let page =
            value(page(&store, Filter::default(), 1, None, &no_secrets(), &id).unwrap()).await;
        let count = page["total"].as_u64().unwrap();
        assert!(count > 0 && count < 150);
        assert_eq!(
            page["records"][0]["answers"][0]["data"],
            format!("\\# 60000 {}", "AB".repeat(60000))
        );
    }

    #[tokio::test]
    async fn pages_end_early_at_the_projection_budget_and_walk_every_record_once() {
        let store = DnsRecorder::new("instance".into(), std::sync::Weak::new(), true);
        let query = honk_dns::wire::build_dns_query("large.example", 65000);
        let mut response = query.clone();
        response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 12, 0xfd, 0xe8, 0, 1, 0, 0, 0, 1]);
        response.extend_from_slice(&60000u16.to_be_bytes());
        response.resize(response.len() + 60000, 0xab);
        for _ in 0..7 {
            store.capture(
                &crate::observe::DnsTelemetry::new(&query, IngressProfile::Tcp, false),
                None,
                (None, Default::default()),
                &response,
                Duration::ZERO,
            );
        }
        let id = RequestId("test".into());
        let data = format!("\\# 60000 {}", "AB".repeat(60000));
        let mut ids = std::collections::BTreeSet::new();
        let mut pages = 0;
        let mut cursor = None;
        loop {
            let page = value(
                page(
                    &store,
                    Filter::default(),
                    MAX_PAGE_SIZE,
                    cursor.as_deref(),
                    &no_secrets(),
                    &id,
                )
                .unwrap(),
            )
            .await;
            assert_eq!(page["total"], 7);
            let records = page["records"].as_array().unwrap();
            assert!(!records.is_empty());
            for record in records {
                assert_eq!(record["answers"][0]["data"], data);
                assert!(ids.insert(record["id"].as_str().unwrap().to_owned()));
            }
            pages += 1;
            match page["next_cursor"].as_str() {
                Some(next) => cursor = Some(next.to_owned()),
                None => break,
            }
        }
        assert_eq!(ids.len(), 7);
        assert!(pages > 1);
    }

    #[tokio::test]
    async fn a_record_larger_than_any_page_is_served_alone_and_the_walk_continues() {
        let store = DnsRecorder::new("instance".into(), std::sync::Weak::new(), true);
        let domain = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        let query = honk_dns::wire::build_dns_query(&domain, 5);
        let mut response = query.clone();
        response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        response[6..8].copy_from_slice(&2000u16.to_be_bytes());
        for _ in 0..2000 {
            response.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
        }
        capture(&store, "older.example", None);
        store.capture(
            &crate::observe::DnsTelemetry::new(&query, IngressProfile::Tcp, false),
            None,
            (None, Default::default()),
            &response,
            Duration::ZERO,
        );
        capture(&store, "newer.example", None);
        let id = RequestId("test".into());
        let mut pages = Vec::new();
        let mut cursor = None;
        loop {
            let page = value(
                page(
                    &store,
                    Filter::default(),
                    2,
                    cursor.as_deref(),
                    &no_secrets(),
                    &id,
                )
                .unwrap(),
            )
            .await;
            let records = page["records"].as_array().unwrap();
            pages.push(
                records
                    .iter()
                    .map(|record| record["answers"].as_array().unwrap().len())
                    .collect::<Vec<_>>(),
            );
            match page["next_cursor"].as_str() {
                Some(next) => cursor = Some(next.to_owned()),
                None => break,
            }
        }
        assert_eq!(pages, [vec![0], vec![2000], vec![0]]);
    }
}
