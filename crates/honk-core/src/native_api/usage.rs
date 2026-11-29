//! Sampled userspace byte totals, retained in whole UTC hour buckets.

use super::{
    ApiError, ErrorCode, NativeState, error, invalid_query, parse_query, types::RequestId,
};
use crate::state::cache::{CacheDb, CacheDbError, UsageFlushMode, UsageHours};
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

fn add(total: &mut (u64, u64), delta: (u64, u64)) {
    total.0 = total.0.saturating_add(delta.0);
    total.1 = total.1.saturating_add(delta.1);
}

struct Flush {
    rows: Arc<UsageHours>,
    ack: oneshot::Receiver<Result<(), CacheDbError>>,
    hour: i64,
    advance_prune_anchor: bool,
    at: Instant,
}

struct Counters {
    previous: Option<(u64, u64)>,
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

    fn record(&mut self, totals: Option<(u64, u64)>, hour: i64, at: Instant) {
        if at < self.sampled_at {
            return;
        }
        self.sampled_at = at;
        let previous = std::mem::replace(&mut self.previous, totals);
        if let (Some((up, down)), Some((old_up, old_down))) = (totals, previous) {
            let delta = (up.saturating_sub(old_up), down.saturating_sub(old_down));
            if delta != (0, 0) {
                add(self.pending.entry(hour).or_default(), delta);
            }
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
                add(self.pending.entry(hour).or_default(), delta);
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
        seconds: i64,
        at: Instant,
    ) -> Self {
        let hour = hour_of(seconds);
        Self {
            db,
            counters: Mutex::new(Counters {
                previous: totals,
                sampled_at: at,
                confirmed_at: at,
                flushed_hour: hour,
                prune_anchor_hour: hour,
                pending: UsageHours::new(),
                writing: None,
            }),
        }
    }

    pub(super) async fn sample(
        &self,
        totals: Option<(u64, u64)>,
        seconds: i64,
        at: Instant,
    ) -> Result<(), CacheDbError> {
        let hour = hour_of(seconds);
        let mut state = self.counters.lock().await;
        state.record(totals, hour, at);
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
        seconds: i64,
        at: Instant,
    ) -> Result<(), CacheDbError> {
        let hour = hour_of(seconds);
        let mut state = self.counters.lock().await;
        state.record(totals, hour, at);
        // A previously failed batch is back in pending and gets one final write.
        let _ = state.settle(UsageFlushMode::Blocking).await;
        state.submit(&self.db, hour, at, UsageFlushMode::Blocking)?;
        state.settle(UsageFlushMode::Blocking).await
    }

    async fn hours(&self, hour: i64) -> anyhow::Result<UsageHours> {
        let mut state = self.counters.lock().await;
        let _ = state.settle(UsageFlushMode::Blocking).await;
        let db = Arc::clone(&self.db);
        let mut hours =
            tokio::task::spawn_blocking(move || db.usage_hours(cutoff(hour), hour)).await??;
        for (&hour, &delta) in state.pending.range(cutoff(hour)..=hour) {
            let total = hours.entry(hour).or_default();
            add(total, delta);
            total.0 = total.0.min(i64::MAX as u64);
            total.1 = total.1.min(i64::MAX as u64);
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
    let query = parse_query(uri, &["granularity", "tz_offset_minutes"], id)?;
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
        .hours(hour_of(observed_at.timestamp()))
        .await
        .map_err(|_| unavailable())?;
    let offset = i64::from(minutes) * 60;
    let grouped = match granularity {
        Granularity::Day => hours
            .into_iter()
            .fold(UsageHours::new(), |mut days, (hour, delta)| {
                let midnight = (hour + offset).div_euclid(DAY) * DAY - offset;
                add(days.entry(midnight).or_default(), delta);
                days
            }),
        Granularity::Hour => hours,
    };
    let buckets = grouped
        .into_iter()
        .map(|(seconds, (up, down))| {
            let start = DateTime::from_timestamp(seconds, 0).ok_or_else(unavailable)?;
            let date = matches!(granularity, Granularity::Day)
                .then(|| (start + chrono::Duration::seconds(offset)).date_naive());
            Ok(json!({
                "bucket_start": start.to_rfc3339_opts(SecondsFormat::Millis, true),
                "date": date,
                "upload_bytes": up.to_string(),
                "download_bytes": down.to_string(),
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

    #[tokio::test]
    async fn usage_flush_handles_restart_rollover_retention_and_missing_db() {
        let directory = tempfile::tempdir().unwrap();
        let db = Arc::new(CacheDb::in_dir(directory.path()));
        let base = DateTime::parse_from_rfc3339("2026-01-05T18:00:00Z")
            .unwrap()
            .timestamp();
        let start = Instant::now();
        let at = |second| start + Duration::from_secs(second);
        let usage = Usage::new(Arc::clone(&db), Some((1000, 2000)), base, start);
        usage
            .sample(Some((1040, 2070)), base + 10, at(10))
            .await
            .unwrap();
        assert_eq!(
            body(&usage, "granularity=hour", base + 10).await["buckets"][0]["upload_bytes"],
            "40"
        );
        assert!(db.usage_hours(base, base).unwrap().is_empty());

        db.set_query_only_for_test(true);
        usage
            .sample(Some((1050, 2090)), base + 60, at(60))
            .await
            .unwrap();
        assert_eq!(
            usage.hours(base).await.unwrap().get(&base),
            Some(&(50, 90)),
            "failed transaction must return the pending delta"
        );
        assert!(db.usage_hours(base, base).unwrap().is_empty());
        db.set_query_only_for_test(false);
        let blocked = db.lock_for_test();
        for _ in 0..CHANNEL_CAPACITY {
            db.save_clash_mode("Rule");
        }
        assert!(matches!(
            usage.sample(Some((1060, 2100)), base + 61, at(61)).await,
            Err(CacheDbError::Full)
        ));
        assert_eq!(usage.hours(base).await.unwrap()[&base], (60, 100));
        {
            let mut flush = std::pin::pin!(usage.flush(Some((1060, 2100)), base + 62, at(62)));
            assert!(futures::poll!(&mut flush).is_pending());
        }
        drop(blocked);
        usage
            .flush(Some((1060, 2100)), base + 63, at(63))
            .await
            .unwrap();
        assert_eq!(db.usage_hours(base, base).unwrap()[&base], (60, 100));

        usage
            .sample(Some((8, 10)), base + 64, at(64))
            .await
            .unwrap();
        usage
            .sample(Some((13, 16)), base + 65, at(65))
            .await
            .unwrap();
        let next = base + HOUR;
        usage.sample(Some((20, 22)), next, at(66)).await.unwrap();
        assert_eq!(
            usage.hours(next).await.unwrap(),
            UsageHours::from([(base, (65, 106)), (next, (7, 6))])
        );
        assert_eq!(
            db.usage_hours(base, next).unwrap()[&next],
            (7, 6),
            "crossing an hour flushes before another minute elapses"
        );
        drop((usage, db));

        let state = Arc::new(StateDb::open(directory.path()).unwrap());
        let db = Arc::new(CacheDb::open(Arc::clone(&state)).unwrap());
        let usage = Usage::new(Arc::clone(&db), Some((500, 900)), next, at(70));
        usage.sample(Some((501, 903)), next, at(71)).await.unwrap();
        let hours = body(&usage, "granularity=hour", next).await;
        assert_eq!(
            hours["buckets"],
            json!([
            {"bucket_start":"2026-01-05T18:00:00.000Z","date":null,"upload_bytes":"65","download_bytes":"106"},
            {"bucket_start":"2026-01-05T19:00:00.000Z","date":null,"upload_bytes":"8","download_bytes":"9"}])
        );
        let east = body(&usage, "granularity=day&tz_offset_minutes=330", next).await;
        assert_eq!(
            east["buckets"],
            json!([
            {"bucket_start":"2026-01-04T18:30:00.000Z","date":"2026-01-05","upload_bytes":"65","download_bytes":"106"},
            {"bucket_start":"2026-01-05T18:30:00.000Z","date":"2026-01-06","upload_bytes":"8","download_bytes":"9"}])
        );
        let west = body(&usage, "tz_offset_minutes=-60", next).await;
        assert_eq!(west["granularity"], "day");
        assert_eq!(
            west["buckets"],
            json!([{"bucket_start":"2026-01-05T01:00:00.000Z","date":"2026-01-05","upload_bytes":"73","download_bytes":"115"}])
        );

        let oldest = cutoff(next);
        for bucket in [oldest - HOUR, oldest] {
            state
                .strict()
                .execute("INSERT INTO traffic_usage_hourly VALUES (?1,1,1)", [bucket])
                .unwrap();
        }
        usage
            .flush(Some((u64::MAX, u64::MAX)), next, at(72))
            .await
            .unwrap();
        let stored = db.usage_hours(oldest - HOUR, next).unwrap();
        assert!(!stored.contains_key(&(oldest - HOUR)));
        assert_eq!(stored[&oldest], (1, 1));
        assert_eq!(stored[&next], (i64::MAX as u64, i64::MAX as u64));
        usage
            .flush(Some((u64::MAX, u64::MAX)), next, at(73))
            .await
            .unwrap();
        assert_eq!(db.usage_hours(oldest - HOUR, next).unwrap(), stored);

        // A transient live forward jump > 7 days must neither evict unflushed pending buckets
        // nor wipe 90 days of persisted history across repeated flushes.
        let jumped = Usage::new(Arc::clone(&db), Some((100, 200)), next, at(74));
        // Hold a real unflushed delta in `pending` before the RTC jumps forward.
        jumped.sample(Some((110, 220)), next, at(75)).await.unwrap();
        let far_future = next + 120 * DAY;
        jumped
            .flush(Some((125, 250)), far_future, at(76))
            .await
            .unwrap();
        assert_eq!(db.usage_hours(oldest, oldest).unwrap()[&oldest], (1, 1));
        assert_eq!(
            db.usage_hours(far_future, far_future).unwrap()[&far_future],
            (15, 30)
        );
        // Verify the pending bucket from `next` survived `record()` during the forward jump.
        let before_jump = Usage::new(Arc::clone(&db), Some((0, 0)), base, at(77));
        before_jump
            .sample(Some((10, 20)), base, at(78))
            .await
            .unwrap();
        before_jump
            .flush(Some((15, 30)), far_future, at(79))
            .await
            .unwrap();
        assert_eq!(
            db.usage_hours(base, base).unwrap()[&base],
            (75, 126),
            "unflushed bucket before a >7d forward jump must survive and persist"
        );
        // Second flush >= 60s later while still at far_future must still refuse to prune 90d history.
        jumped
            .flush(Some((145, 290)), far_future, at(140))
            .await
            .unwrap();
        assert_eq!(db.usage_hours(oldest, oldest).unwrap()[&oldest], (1, 1));
        assert_eq!(
            db.usage_hours(far_future, far_future).unwrap()[&far_future],
            (40, 80)
        );
        // Sampling 1s later inside the same jumped hour must not busy-flush every tick.
        jumped
            .sample(Some((150, 300)), far_future, at(141))
            .await
            .unwrap();
        assert_eq!(
            db.usage_hours(far_future, far_future).unwrap()[&far_future],
            (40, 80)
        );

        // Backward clock jump drops future pending buckets without unbounded growth.
        let mut counters = Counters {
            previous: Some((0, 0)),
            sampled_at: at(0),
            confirmed_at: at(0),
            flushed_hour: base,
            prune_anchor_hour: base,
            pending: UsageHours::new(),
            writing: None,
        };
        counters.record(Some((10, 20)), base + 5 * HOUR, at(1));
        assert!(counters.pending.contains_key(&(base + 5 * HOUR)));
        counters.record(Some((15, 25)), base + HOUR, at(2));
        assert!(!counters.pending.contains_key(&(base + 5 * HOUR)));
        assert_eq!(counters.pending[&(base + HOUR)], (5, 5));

        let now = DateTime::from_timestamp(next, 0).unwrap();
        let id = RequestId("usage".into());
        for invalid in [
            "granularity=week",
            "tz_offset_minutes=-841",
            "tz_offset_minutes=841",
            "tz_offset_minutes=3.5",
            "granularity=day&granularity=hour",
            "other=1",
        ] {
            let uri = format!("{PATH}?{invalid}").parse().unwrap();
            assert_eq!(
                query(Some(&usage), &uri, &id, now)
                    .await
                    .unwrap_err()
                    .into_response()
                    .status(),
                StatusCode::BAD_REQUEST
            );
        }
        assert_eq!(
            query(None, &PATH.parse().unwrap(), &id, now)
                .await
                .unwrap_err()
                .into_response()
                .status(),
            StatusCode::NOT_FOUND
        );

        let small = tempfile::tempdir().unwrap();
        let db =
            Arc::new(CacheDb::open(Arc::new(StateDb::open_for_test(small.path(), 6144))).unwrap());
        let usage = Usage::new(Arc::clone(&db), Some((0, 0)), base, start);
        assert!(matches!(
            usage.flush(Some((3, 5)), base, at(1)).await,
            Err(CacheDbError::Budget)
        ));
        assert_eq!(usage.hours(base).await.unwrap()[&base], (3, 5));
        assert!(db.usage_hours(base, base).unwrap().is_empty());
    }
}
