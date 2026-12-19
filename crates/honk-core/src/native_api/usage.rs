//! Sampled userspace byte and connection counts, retained in whole UTC hour buckets.

use super::{
    ApiError, ErrorCode, NativeState, error, invalid_query, parse_query, types::RequestId,
};
use crate::state::{
    cache::{CacheDb, CacheDbError, UsageHours, UsageTotals},
    reader::usage::UsageFlushMode,
};
use axum::{
    Json,
    http::{StatusCode, Uri},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::json;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, oneshot};

pub(super) const RETENTION_DAYS: i64 = 90;
const DAY: i64 = 86_400;
const HOUR: i64 = 3600;
const FLUSH_INTERVAL: Duration = Duration::from_secs(60);
const MAX_PENDING_BUCKETS: usize = (RETENTION_DAYS as usize) * 24 + 48;
/// Guard persisted history against a transient live RTC forward jump wiping 90 days in one tick.
const MAX_PRUNE_JUMP: i64 = 7 * DAY;

fn hour_of(seconds: i64) -> i64 {
    seconds.div_euclid(HOUR) * HOUR
}

fn cutoff(hour: i64) -> i64 {
    hour.saturating_sub(RETENTION_DAYS * DAY)
}

fn cutoff_days(hour: i64, days: Option<i64>) -> i64 {
    match days {
        Some(days) => hour.saturating_sub(days * DAY - HOUR),
        None => cutoff(hour),
    }
}

fn parse_days(value: &str) -> Option<i64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let days = value.parse::<i64>().ok()?;
    (1..=RETENTION_DAYS).contains(&days).then_some(days)
}

fn add(total: &mut UsageTotals, delta: UsageTotals, limit: u64) {
    total.upload_bytes = total
        .upload_bytes
        .saturating_add(delta.upload_bytes)
        .min(limit);
    total.download_bytes = total
        .download_bytes
        .saturating_add(delta.download_bytes)
        .min(limit);
    total.connections = total
        .connections
        .saturating_add(delta.connections)
        .min(limit);
}

struct Flush {
    rows: Arc<UsageHours>,
    ack: oneshot::Receiver<Result<(), CacheDbError>>,
    hour: i64,
    advance_prune_anchor: bool,
    at: Instant,
}

struct Counters {
    previous_bytes: Option<(u64, u64)>,
    previous_connections: Option<u64>,
    sampled_at: Instant,
    confirmed_at: Instant,
    flushed_hour: i64,
    prune_anchor_hour: i64,
    pending: UsageHours,
    writing: Option<Flush>,
}

impl Counters {
    fn is_forward_jump(&self, hour: i64) -> bool {
        hour.saturating_sub(self.prune_anchor_hour) > MAX_PRUNE_JUMP
    }

    fn record(
        &mut self,
        bytes: Option<(u64, u64)>,
        connections: Option<u64>,
        hour: i64,
        at: Instant,
    ) {
        if at < self.sampled_at {
            return;
        }
        self.sampled_at = at;
        let previous_bytes = std::mem::replace(&mut self.previous_bytes, bytes);
        let previous_connections = std::mem::replace(&mut self.previous_connections, connections);
        let (upload_bytes, download_bytes) =
            bytes
                .zip(previous_bytes)
                .map_or((0, 0), |((up, down), (old_up, old_down))| {
                    (up.saturating_sub(old_up), down.saturating_sub(old_down))
                });
        let connections = connections
            .zip(previous_connections)
            .map_or(0, |(now, old)| now.saturating_sub(old));
        let delta = UsageTotals {
            upload_bytes,
            download_bytes,
            connections,
        };
        if delta != UsageTotals::default() {
            add(
                self.pending.entry(hour).or_default(),
                delta,
                i64::MAX as u64,
            );
        }
        if !self.is_forward_jump(hour) {
            while self
                .pending
                .first_key_value()
                .is_some_and(|(&bucket, _)| bucket < cutoff(hour))
            {
                self.pending.pop_first();
            }
        }
        while self
            .pending
            .last_key_value()
            .is_some_and(|(&bucket, _)| bucket > hour)
        {
            self.pending.pop_last();
        }
        while self.pending.len() > MAX_PENDING_BUCKETS {
            self.pending.pop_first();
        }
    }

    // Leave the receiver in the owner while awaiting it: cancelling GET or shutdown
    // cannot erase the outcome of a transaction already queued at SQLite.
    async fn settle(&mut self, mode: UsageFlushMode) -> Result<(), CacheDbError> {
        let Some(flush) = &mut self.writing else {
            return Ok(());
        };
        let result = match mode {
            UsageFlushMode::Blocking => (&mut flush.ack).await.unwrap_or(Err(CacheDbError::Closed)),
            UsageFlushMode::NonBlocking => match flush.ack.try_recv() {
                Ok(result) => result,
                Err(oneshot::error::TryRecvError::Empty) => return Ok(()),
                Err(oneshot::error::TryRecvError::Closed) => Err(CacheDbError::Closed),
            },
        };
        let Some(flush) = self.writing.take() else {
            return result;
        };
        if result.is_ok() {
            self.confirmed_at = flush.at;
            self.flushed_hour = flush.hour;
            if flush.advance_prune_anchor {
                self.prune_anchor_hour = flush.hour;
            }
        } else {
            for (&hour, &delta) in flush.rows.iter() {
                add(
                    self.pending.entry(hour).or_default(),
                    delta,
                    i64::MAX as u64,
                );
            }
        }
        result
    }

    fn submit(
        &mut self,
        db: &CacheDb,
        hour: i64,
        at: Instant,
        mode: UsageFlushMode,
    ) -> Result<(), CacheDbError> {
        if self.pending.is_empty() || self.writing.is_some() {
            return Ok(());
        }
        let rows = Arc::new(std::mem::take(&mut self.pending));
        let forward_jump = self.is_forward_jump(hour);
        let prune_before = if forward_jump { i64::MIN } else { cutoff(hour) };
        match db.queue_usage(Arc::clone(&rows), prune_before, mode) {
            Ok(ack) => {
                self.writing = Some(Flush {
                    rows,
                    ack,
                    hour,
                    advance_prune_anchor: !forward_jump,
                    at,
                });
                Ok(())
            }
            Err(error) => {
                self.pending = Arc::try_unwrap(rows).unwrap_or_else(|arc| (*arc).clone());
                Err(error)
            }
        }
    }
}

pub(super) struct Usage {
    db: Arc<CacheDb>,
    counters: Mutex<Counters>,
}

impl Usage {
    pub(super) fn new(
        db: Arc<CacheDb>,
        totals: Option<(u64, u64)>,
        connections: Option<u64>,
        seconds: i64,
        at: Instant,
    ) -> Self {
        let hour = hour_of(seconds);
        Self {
            db,
            counters: Mutex::new(Counters {
                previous_bytes: totals,
                previous_connections: connections,
                sampled_at: at,
                confirmed_at: at,
                flushed_hour: hour,
                prune_anchor_hour: hour,
                pending: UsageHours::new(),
                writing: None,
            }),
        }
    }

    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(super) async fn record_unflushed(
        &self,
        bytes: Option<(u64, u64)>,
        connections: Option<u64>,
        seconds: i64,
        at: Instant,
    ) {
        self.counters
            .lock()
            .await
            .record(bytes, connections, hour_of(seconds), at);
    }

    pub(super) async fn sample(
        &self,
        totals: Option<(u64, u64)>,
        connections: Option<u64>,
        seconds: i64,
        at: Instant,
    ) -> Result<(), CacheDbError> {
        let hour = hour_of(seconds);
        let mut state = self.counters.lock().await;
        state.record(totals, connections, hour, at);
        state.settle(UsageFlushMode::NonBlocking).await?;
        if hour != state.flushed_hour
            || at.saturating_duration_since(state.confirmed_at) >= FLUSH_INTERVAL
        {
            state.submit(&self.db, hour, at, UsageFlushMode::NonBlocking)?;
        }
        Ok(())
    }

    pub(super) async fn flush(
        &self,
        totals: Option<(u64, u64)>,
        connections: Option<u64>,
        seconds: i64,
        at: Instant,
    ) -> Result<(), CacheDbError> {
        let hour = hour_of(seconds);
        let mut state = self.counters.lock().await;
        state.record(totals, connections, hour, at);
        // A previously failed batch is back in pending and gets one final write.
        let _ = state.settle(UsageFlushMode::Blocking).await;
        state.submit(&self.db, hour, at, UsageFlushMode::Blocking)?;
        state.settle(UsageFlushMode::Blocking).await
    }

    async fn hours(&self, hour: i64, days: Option<i64>) -> anyhow::Result<UsageHours> {
        let since = cutoff_days(hour, days);
        let mut state = self.counters.lock().await;
        let _ = state.settle(UsageFlushMode::Blocking).await;
        let db = Arc::clone(&self.db);
        let mut hours = tokio::task::spawn_blocking(move || db.usage_hours(since, hour)).await??;
        for (&hour, &delta) in state.pending.range(since..=hour) {
            let total = hours.entry(hour).or_default();
            add(total, delta, i64::MAX as u64);
        }
        Ok(hours)
    }
}

pub(super) async fn get(
    state: &NativeState,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    query(state.usage.as_ref(), uri, id, Utc::now()).await
}

#[derive(Clone, Copy)]
enum Granularity {
    Day,
    Hour,
}

impl Granularity {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "day" => Some(Self::Day),
            "hour" => Some(Self::Hour),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::Hour => "hour",
        }
    }
}

async fn query(
    usage: Option<&Usage>,
    uri: &Uri,
    id: &RequestId,
    observed_at: DateTime<Utc>,
) -> Result<Response, ApiError> {
    let query = parse_query(uri, &["granularity", "tz_offset_minutes", "days"], id)?;
    let granularity = query
        .get("granularity")
        .map_or(Some(Granularity::Day), |value| Granularity::parse(value))
        .ok_or_else(|| invalid_query(id))?;
    let minutes = query
        .get("tz_offset_minutes")
        .map_or(Ok(0), |s| s.parse::<i32>())
        .map_err(|_| invalid_query(id))?;
    if !(-840..=840).contains(&minutes) {
        return Err(invalid_query(id));
    }
    let days = query
        .get("days")
        .map(|s| parse_days(s).ok_or_else(|| invalid_query(id)))
        .transpose()?;
    let usage = usage.ok_or_else(|| {
        error(
            StatusCode::NOT_FOUND,
            ErrorCode::CapabilityNotSupported,
            "Traffic usage storage is unavailable",
            id,
        )
    })?;
    let unavailable = || {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::TemporarilyUnavailable,
            "Traffic usage could not be read",
            id,
        )
    };
    let hours = usage
        .hours(hour_of(observed_at.timestamp()), days)
        .await
        .map_err(|_| unavailable())?;
    let offset = i64::from(minutes) * 60;
    let grouped = match granularity {
        Granularity::Day => hours
            .into_iter()
            .fold(UsageHours::new(), |mut days, (hour, delta)| {
                let midnight = (hour + offset).div_euclid(DAY) * DAY - offset;
                add(days.entry(midnight).or_default(), delta, u64::MAX);
                days
            }),
        Granularity::Hour => hours,
    };
    let buckets = grouped
        .into_iter()
        .map(|(seconds, totals)| {
            let start = DateTime::from_timestamp(seconds, 0).ok_or_else(unavailable)?;
            let date = matches!(granularity, Granularity::Day)
                .then(|| (start + chrono::Duration::seconds(offset)).date_naive());
            Ok(json!({
                "bucket_start": start.to_rfc3339_opts(SecondsFormat::Millis, true),
                "date": date,
                "upload_bytes": totals.upload_bytes.to_string(),
                "download_bytes": totals.download_bytes.to_string(),
                "connections": totals.connections.to_string(),
            }))
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    Ok(Json(json!({
        "observed_at": observed_at.to_rfc3339_opts(SecondsFormat::Millis, true),
        "granularity": granularity.as_str(),
        "tz_offset_minutes": minutes,
        "retention_days": RETENTION_DAYS,
        "buckets": buckets,
    }))
    .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{StateDb, cache::CHANNEL_CAPACITY};
    use serde_json::Value;

    const PATH: &str = "/api/v1/x-honk/runtime/usage";

    async fn body(usage: &Usage, query_string: &str, now: i64) -> Value {
        let uri = format!("{PATH}?{query_string}").parse().unwrap();
        let response = query(
            Some(usage),
            &uri,
            &RequestId("usage".into()),
            DateTime::from_timestamp(now, 0).unwrap(),
        )
        .await
        .unwrap();
        serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap(),
        )
        .unwrap()
    }

    fn totals(upload_bytes: u64, download_bytes: u64, connections: u64) -> UsageTotals {
        UsageTotals {
            upload_bytes,
            download_bytes,
            connections,
        }
    }

    #[tokio::test]
    async fn zero_byte_connections_survive_independent_counter_overflow() {
        use crate::stats::{OutboundKind, StatsManager};
        use std::sync::atomic::Ordering;
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(CacheDb::in_dir(dir.path()));
        let stats = StatsManager::new();
        let a = stats.outbound_tracker("a", OutboundKind::Node);
        let b = stats.outbound_tracker("b", OutboundKind::Node);
        let start = Instant::now();
        let wide = u64::from(u32::MAX) + 7;
        a.total_connections.store(wide, Ordering::Relaxed);
        let usage = Usage::new(
            db.clone(),
            stats.traffic_totals(),
            stats.connection_totals(),
            0,
            start,
        );
        a.increment_connections();
        let sample = async |t| {
            usage
                .sample(
                    stats.traffic_totals(),
                    stats.connection_totals(),
                    0,
                    start + Duration::from_secs(t),
                )
                .await
                .unwrap()
        };
        sample(1).await;
        assert_eq!(
            usage.hours(0, None).await.unwrap().get(&0),
            Some(&totals(0, 0, 1))
        );
        a.tx_bytes.store(u64::MAX, Ordering::Relaxed);
        b.add_bytes(1, 0);
        b.increment_connections();
        assert_eq!(stats.traffic_totals(), None);
        sample(2).await;
        assert_eq!(usage.hours(0, None).await.unwrap()[&0], totals(0, 0, 2));
        a.tx_bytes.store(0, Ordering::Relaxed);
        a.total_connections.store(u64::MAX, Ordering::Relaxed);
        assert_eq!(stats.connection_totals(), None);
        sample(3).await;
        b.add_bytes(7, 11);
        sample(4).await;
        assert_eq!(usage.hours(0, None).await.unwrap()[&0], totals(7, 11, 2));
        usage
            .flush(
                stats.traffic_totals(),
                stats.connection_totals(),
                0,
                start + Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(db.usage_hours(0, 0).unwrap()[&0], totals(7, 11, 2));
    }

    #[tokio::test]
    async fn pending_connections_saturate_like_the_persisted_hour() {
        let directory = tempfile::tempdir().unwrap();
        let state = Arc::new(StateDb::open(directory.path()).unwrap());
        let db = Arc::new(CacheDb::open(state.clone()).unwrap());
        state
            .strict()
            .execute(
                "INSERT INTO traffic_usage_hourly VALUES(0,0,0,?1)",
                [i64::MAX - 1],
            )
            .unwrap();
        let now = Instant::now();
        let usage = Usage::new(db.clone(), Some((0, 0)), Some(10), 0, now);
        usage.sample(Some((0, 0)), Some(14), 1, now).await.unwrap();
        assert_eq!(
            body(&usage, "granularity=hour", 1).await["buckets"][0]["connections"],
            i64::MAX.to_string()
        );
        usage.flush(Some((0, 0)), Some(14), 2, now).await.unwrap();
        assert_eq!(
            db.usage_hours(0, 0).unwrap()[&0].connections,
            i64::MAX as u64
        );
    }

    #[tokio::test]
    async fn usage_flush_handles_restart_rollover_retention_and_missing_db() {
        let directory = tempfile::tempdir().unwrap();
        let db = Arc::new(CacheDb::in_dir(directory.path()));
        let base = DateTime::parse_from_rfc3339("2026-01-05T18:00:00Z")
            .unwrap()
            .timestamp();
        let start = Instant::now();
        let at = |second| start + Duration::from_secs(second);
        let usage = Usage::new(Arc::clone(&db), Some((1000, 2000)), Some(10), base, start);
        usage
            .sample(Some((1040, 2070)), Some(12), base + 10, at(10))
            .await
            .unwrap();
        assert_eq!(
            body(&usage, "granularity=hour", base + 10).await["buckets"][0]["upload_bytes"],
            "40"
        );
        assert!(db.usage_hours(base, base).unwrap().is_empty());

        db.set_query_only_for_test(true);
        usage
            .sample(Some((1050, 2090)), Some(13), base + 60, at(60))
            .await
            .unwrap();
        assert_eq!(
            usage.hours(base, None).await.unwrap().get(&base),
            Some(&totals(50, 90, 3)),
            "failed transaction must return the pending delta"
        );
        assert!(db.usage_hours(base, base).unwrap().is_empty());
        db.set_query_only_for_test(false);
        let blocked = db.lock_for_test();
        for _ in 0..CHANNEL_CAPACITY {
            db.save_clash_mode("Rule");
        }
        assert!(matches!(
            usage
                .sample(Some((1060, 2100)), Some(14), base + 61, at(61))
                .await,
            Err(CacheDbError::Full)
        ));
        assert_eq!(
            usage.hours(base, None).await.unwrap()[&base],
            totals(60, 100, 4)
        );
        {
            let mut flush =
                std::pin::pin!(usage.flush(Some((1060, 2100)), Some(14), base + 62, at(62)));
            assert!(futures::poll!(&mut flush).is_pending());
        }
        drop(blocked);
        usage
            .flush(Some((1060, 2100)), Some(14), base + 63, at(63))
            .await
            .unwrap();
        assert_eq!(
            db.usage_hours(base, base).unwrap()[&base],
            totals(60, 100, 4)
        );

        usage
            .sample(Some((8, 10)), Some(0), base + 64, at(64))
            .await
            .unwrap();
        usage
            .sample(Some((13, 16)), Some(1), base + 65, at(65))
            .await
            .unwrap();
        let next = base + HOUR;
        usage
            .sample(Some((20, 22)), Some(3), next, at(66))
            .await
            .unwrap();
        assert_eq!(
            usage.hours(next, None).await.unwrap(),
            UsageHours::from([(base, totals(65, 106, 5)), (next, totals(7, 6, 2))])
        );
        assert_eq!(
            db.usage_hours(base, next).unwrap()[&next],
            totals(7, 6, 2),
            "crossing an hour flushes before another minute elapses"
        );
        drop((usage, db));

        let state = Arc::new(StateDb::open(directory.path()).unwrap());
        let db = Arc::new(CacheDb::open(Arc::clone(&state)).unwrap());
        let usage = Usage::new(Arc::clone(&db), Some((500, 900)), Some(50), next, at(70));
        usage
            .sample(Some((501, 903)), Some(51), next, at(71))
            .await
            .unwrap();
        let hours = body(&usage, "granularity=hour", next).await;
        assert_eq!(
            hours["buckets"],
            json!([
            {"bucket_start":"2026-01-05T18:00:00.000Z","date":null,"upload_bytes":"65","download_bytes":"106","connections":"5"},
            {"bucket_start":"2026-01-05T19:00:00.000Z","date":null,"upload_bytes":"8","download_bytes":"9","connections":"3"}])
        );
        let east = body(&usage, "granularity=day&tz_offset_minutes=330", next).await;
        assert_eq!(
            east["buckets"],
            json!([
            {"bucket_start":"2026-01-04T18:30:00.000Z","date":"2026-01-05","upload_bytes":"65","download_bytes":"106","connections":"5"},
            {"bucket_start":"2026-01-05T18:30:00.000Z","date":"2026-01-06","upload_bytes":"8","download_bytes":"9","connections":"3"}])
        );
        let west = body(&usage, "tz_offset_minutes=-60", next).await;
        assert_eq!(west["granularity"], "day");
        assert_eq!(
            west["buckets"],
            json!([{"bucket_start":"2026-01-05T01:00:00.000Z","date":"2026-01-05","upload_bytes":"73","download_bytes":"115","connections":"8"}])
        );

        let oldest = cutoff(next);
        for bucket in [oldest - HOUR, oldest] {
            state
                .strict()
                .execute("INSERT INTO traffic_usage_hourly (bucket_start,upload_bytes,download_bytes) VALUES (?1,1,1)", [bucket])
                .unwrap();
        }
        usage
            .flush(Some((u64::MAX, u64::MAX)), Some(u64::MAX), next, at(72))
            .await
            .unwrap();
        let stored = db.usage_hours(oldest - HOUR, next).unwrap();
        assert!(!stored.contains_key(&(oldest - HOUR)));
        assert_eq!(stored[&oldest], totals(1, 1, 0));
        assert_eq!(
            stored[&next],
            totals(i64::MAX as u64, i64::MAX as u64, i64::MAX as u64)
        );
        usage
            .flush(Some((u64::MAX, u64::MAX)), Some(u64::MAX), next, at(73))
            .await
            .unwrap();
        assert_eq!(db.usage_hours(oldest - HOUR, next).unwrap(), stored);

        // Transient live forward jump >7d must neither evict pending buckets nor wipe 90d history.
        let jumped = Usage::new(Arc::clone(&db), Some((100, 200)), Some(0), next, at(74));
        jumped
            .sample(Some((110, 220)), Some(0), next, at(75))
            .await
            .unwrap();
        let far_future = next + 120 * DAY;
        jumped
            .flush(Some((125, 250)), Some(0), far_future, at(76))
            .await
            .unwrap();
        assert_eq!(
            db.usage_hours(oldest, oldest).unwrap()[&oldest],
            totals(1, 1, 0)
        );
        assert_eq!(
            db.usage_hours(far_future, far_future).unwrap()[&far_future],
            totals(15, 30, 0)
        );
        let before_jump = Usage::new(Arc::clone(&db), Some((0, 0)), Some(0), base, at(77));
        before_jump
            .sample(Some((10, 20)), Some(0), base, at(78))
            .await
            .unwrap();
        before_jump
            .flush(Some((15, 30)), Some(0), far_future, at(79))
            .await
            .unwrap();
        assert_eq!(
            db.usage_hours(base, base).unwrap()[&base],
            totals(75, 126, 5),
            "unflushed bucket before a >7d forward jump must survive and persist"
        );
        jumped
            .flush(Some((145, 290)), Some(0), far_future, at(140))
            .await
            .unwrap();
        assert_eq!(
            db.usage_hours(oldest, oldest).unwrap()[&oldest],
            totals(1, 1, 0),
            "second flush >= 60s later at far_future must still retain 90d history"
        );
        assert_eq!(
            db.usage_hours(far_future, far_future).unwrap()[&far_future],
            totals(40, 80, 0)
        );
        jumped
            .sample(Some((150, 300)), Some(0), far_future, at(141))
            .await
            .unwrap();
        assert_eq!(
            db.usage_hours(far_future, far_future).unwrap()[&far_future],
            totals(40, 80, 0),
            "sampling 1s later inside the jumped hour must not busy-flush"
        );

        let mut counters = Counters {
            previous_bytes: Some((0, 0)),
            previous_connections: Some(0),
            sampled_at: at(0),
            confirmed_at: at(0),
            flushed_hour: base,
            prune_anchor_hour: base,
            pending: UsageHours::new(),
            writing: None,
        };
        counters.record(Some((10, 20)), Some(0), base + 5 * HOUR, at(1));
        assert!(counters.pending.contains_key(&(base + 5 * HOUR)));
        counters.record(Some((15, 25)), Some(0), base + HOUR, at(2));
        assert!(!counters.pending.contains_key(&(base + 5 * HOUR)));
        assert_eq!(counters.pending[&(base + HOUR)], totals(5, 5, 0));

        let now = DateTime::from_timestamp(next, 0).unwrap();
        let id = RequestId("usage".into());
        let err_status = async |target: Option<&Usage>, uri: &str| {
            query(target, &uri.parse().unwrap(), &id, now)
                .await
                .unwrap_err()
                .into_response()
                .status()
        };
        for invalid in [
            "granularity=week",
            "tz_offset_minutes=-841",
            "tz_offset_minutes=841",
            "tz_offset_minutes=3.5",
            "granularity=day&granularity=hour",
            "other=1",
        ] {
            assert_eq!(
                err_status(Some(&usage), &format!("{PATH}?{invalid}")).await,
                StatusCode::BAD_REQUEST
            );
        }
        assert_eq!(err_status(None, PATH).await, StatusCode::NOT_FOUND);

        let small = tempfile::tempdir().unwrap();
        let db =
            Arc::new(CacheDb::open(Arc::new(StateDb::open_for_test(small.path(), 6144))).unwrap());
        let usage = Usage::new(Arc::clone(&db), Some((0, 0)), Some(0), base, start);
        assert!(matches!(
            usage.flush(Some((3, 5)), Some(0), base, at(1)).await,
            Err(CacheDbError::Budget)
        ));
        assert_eq!(
            usage.hours(base, None).await.unwrap()[&base],
            totals(3, 5, 0)
        );
        assert!(db.usage_hours(base, base).unwrap().is_empty());
    }

    #[tokio::test]
    async fn usage_hours_days_1_bounded_and_strict_parser_rejects_invalid() {
        let directory = tempfile::tempdir().unwrap();
        let state = Arc::new(StateDb::open(directory.path()).unwrap());
        let db = Arc::new(CacheDb::open(Arc::clone(&state)).unwrap());
        let now_hour = DateTime::parse_from_rfc3339("2026-04-01T12:00:00Z")
            .unwrap()
            .timestamp();
        {
            let mut conn = state.strict();
            let tx = conn.transaction().unwrap();
            for h in 0..(RETENTION_DAYS * 24) {
                tx.execute(
                    "INSERT INTO traffic_usage_hourly (bucket_start,upload_bytes,download_bytes,connection_count) VALUES (?1,10,20,1)",
                    [now_hour - h * HOUR],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        let usage = Usage::new(db, Some((0, 0)), Some(0), now_hour, Instant::now());
        let one_day = body(&usage, "granularity=hour&days=1", now_hour).await;
        assert_eq!(one_day["retention_days"], RETENTION_DAYS);
        assert_eq!(one_day["buckets"].as_array().unwrap().len(), 24);
        let two_days = body(&usage, "granularity=hour&days=2", now_hour).await;
        assert_eq!(two_days["retention_days"], RETENTION_DAYS);
        assert_eq!(two_days["buckets"].as_array().unwrap().len(), 48);
        let all_days = body(&usage, "granularity=hour&days=90", now_hour).await;
        assert_eq!(all_days["retention_days"], RETENTION_DAYS);
        assert_eq!(all_days["buckets"].as_array().unwrap().len(), 90 * 24);

        let now = DateTime::from_timestamp(now_hour, 0).unwrap();
        let id = RequestId("usage".into());
        for invalid in [
            "days=",
            "days=0",
            "days=91",
            "days=+1",
            "days=-1",
            "days=%201",
            "days=abc",
        ] {
            let uri: Uri = format!("{PATH}?{invalid}").parse().unwrap();
            assert_eq!(
                query(Some(&usage), &uri, &id, now)
                    .await
                    .unwrap_err()
                    .into_response()
                    .status(),
                StatusCode::BAD_REQUEST,
                "expected 400 for {invalid}"
            );
        }
    }
}
