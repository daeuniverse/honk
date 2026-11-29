//! Runtime state in the cache tables of the state database: Selector choices,
//! delay samples, Clash mode and GLOBAL, and DNS answers.
//!
//! One writer thread owns the cache-class connection, so readers never wait
//! behind a write batch. Point writes (selectors, Clash state) are coalesced
//! in `pending` and read from there until the writer has committed them; the
//! writer flushes them `FLUSH_INTERVAL` after the first one arrives.
//! Write failures are logged and never fatal.
//!
//! Each batch checks the page budget (`StateDb::cache_budget_pages`) inside its
//! transaction: above it, DNS rows are pruned to `DNS_BUDGET_ROWS`, and if that
//! is not enough the batch is rolled back, so cache writes can never take the
//! room a strict write needs.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Instant;

use honk_outbound::group::{SelectionNetwork, SelectorMember};
use rusqlite::{Connection, params};

use super::{Class, StateDb, StateError};

pub(crate) const CHANNEL_CAPACITY: usize = 256;
/// Rows kept after each DNS batch, earliest expiry evicted first.
pub(crate) const MAX_DNS_ROWS: i64 = 4096;
const DNS_BUDGET_ROWS: i64 = 2048;
const FLUSH_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);
const POINTS: &str = "state cache point-write batch";

#[derive(Debug, thiserror::Error)]
pub enum CacheDbError {
    #[error("state cache writer is closed")]
    Closed,
    /// Only the result code: SQLite messages can quote stored values.
    #[error("state cache operation failed with SQLite result code {0}")]
    Sqlite(i32),
    #[cfg(feature = "native-api")]
    #[error("state cache write queue is full")]
    Full,
    #[cfg(feature = "native-api")]
    #[error("state cache page budget exhausted")]
    Budget,
}

impl From<rusqlite::Error> for CacheDbError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error.sqlite_error().map_or(-1, |error| error.extended_code))
    }
}

/// A coalesced point write.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Key {
    Selector(String, &'static str),
    Clash(&'static str),
}

struct PendingWrite {
    sequence: u64,
    value: String,
}

/// `(key, expire_at_unix, entry)`.
pub(crate) type DnsRow = (String, u64, Vec<u8>);

#[cfg(feature = "native-api")]
pub(crate) type UsageHours = std::collections::BTreeMap<i64, (u64, u64)>;

#[cfg(feature = "native-api")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UsageFlushMode {
    NonBlocking,
    Blocking,
}

/// What became of a DNS batch that did not fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DnsWrite {
    Written,
    /// Dropped because the db is over its cache page budget.
    Skipped,
}

/// A failed DNS batch hands its rows back to the caller.
pub(crate) type DnsWriteError = (CacheDbError, Vec<DnsRow>);

/// Deletions for one maintenance tick, in one transaction.
#[derive(Debug, Default)]
pub(crate) struct Maintenance {
    pub(crate) groups: Vec<String>,
    pub(crate) nodes: Vec<String>,
    /// Delay samples measured before this are deleted.
    pub(crate) delay_cutoff: u64,
    /// DNS rows expiring at or before this are deleted.
    pub(crate) dns_expired_at: Option<u64>,
}

enum Write {
    Wake,
    Barrier(mpsc::Sender<Result<(), CacheDbError>>),
    Delays(Vec<(String, u64, u64)>),
    DeleteDelaysBefore(u64),
    Dns(Vec<DnsRow>, mpsc::Sender<Result<DnsWrite, DnsWriteError>>),
    #[cfg(feature = "native-api")]
    Usage(
        Arc<UsageHours>,
        i64,
        tokio::sync::oneshot::Sender<Result<(), CacheDbError>>,
    ),
    Maintain(Maintenance, mpsc::Sender<Result<(), CacheDbError>>),
    FlushDns(mpsc::Sender<Result<(), CacheDbError>>),
    #[cfg(any(feature = "native-api", test))]
    DeleteDns(Vec<String>, mpsc::Sender<Result<(), CacheDbError>>),
    #[cfg(test)]
    SetQueryOnly(bool, mpsc::Sender<Result<(), CacheDbError>>),
    #[cfg(test)]
    Block(mpsc::Sender<()>, mpsc::Receiver<()>),
}

fn network_name(network: SelectionNetwork) -> &'static str {
    match network {
        SelectionNetwork::Tcp => "tcp",
        SelectionNetwork::Udp => "udp",
    }
}

fn unix(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Whether the batch in `transaction` leaves the db within the page budget,
/// pruning DNS rows first; the caller rolls back a batch that does not fit.
fn fits(transaction: &Connection, budget_pages: i64) -> rusqlite::Result<bool> {
    if super::used_pages(transaction)? <= budget_pages {
        return Ok(true);
    }
    transaction.execute(
        "DELETE FROM dns_answer WHERE key IN (SELECT key FROM dns_answer ORDER BY expire_at
           LIMIT max(0, (SELECT count(*) FROM dns_answer) - ?1))",
        [DNS_BUDGET_ROWS],
    )?;
    Ok(super::used_pages(transaction)? <= budget_pages)
}

struct Writer {
    connection: Connection,
    pending: Arc<Mutex<HashMap<Key, PendingWrite>>>,
    budget_pages: i64,
    /// Batches skipped for the page budget; the first one is logged.
    skipped: u64,
    points_failing: bool,
    delays_failing: bool,
    #[cfg(test)]
    timer_wakeups: Arc<std::sync::atomic::AtomicU64>,
    // The directory lock must outlive the writer connection.
    _state: Arc<StateDb>,
}

impl Writer {
    fn skip(&mut self) {
        self.skipped = self.skipped.saturating_add(1);
        if self.skipped == 1 {
            tracing::warn!("state db is over its cache page budget; skipping cache writes");
        }
    }

    fn pending_len(&self) -> usize {
        self.pending.lock().map_or(0, |pending| pending.len())
    }

    /// Writes the pending points; returns when the next flush is due.
    fn flush_points(&mut self) -> Option<Instant> {
        match self.write_points() {
            Ok(()) => note_success(&mut self.points_failing, POINTS),
            Err(error) => note_failure(&mut self.points_failing, POINTS, CacheDbError::from(error)),
        }
        (self.pending_len() > 0).then(|| Instant::now() + FLUSH_INTERVAL)
    }

    /// Keeps the first-pending deadline fixed while writes keep arriving, and
    /// flushes once it has passed.
    fn reschedule(&mut self, due: Option<Instant>) -> Option<Instant> {
        match (self.pending_len(), due) {
            (0, _) => None,
            (_, None) => Some(Instant::now() + FLUSH_INTERVAL),
            (_, Some(at)) if Instant::now() >= at => self.flush_points(),
            (_, due) => due,
        }
    }

    fn write_points(&mut self) -> rusqlite::Result<()> {
        let batch: Vec<(Key, u64, String)> = match self.pending.lock() {
            Ok(pending) => pending
                .iter()
                .map(|(key, write)| (key.clone(), write.sequence, write.value.clone()))
                .collect(),
            Err(_) => return Ok(()),
        };
        if batch.is_empty() {
            return Ok(());
        }
        let transaction = self.connection.transaction()?;
        {
            let mut selector = transaction.prepare(
                "INSERT OR REPLACE INTO selector (grp, network, member) VALUES (?1, ?2, ?3)",
            )?;
            let mut clash = transaction
                .prepare("INSERT OR REPLACE INTO clash_state (key, value) VALUES (?1, ?2)")?;
            for (key, _, value) in &batch {
                match key {
                    Key::Selector(group, network) => {
                        selector.execute(params![group, network, value])?;
                    }
                    Key::Clash(key) => {
                        clash.execute(params![key, value])?;
                    }
                }
            }
        }
        if fits(&transaction, self.budget_pages)? {
            transaction.commit()?;
        } else {
            drop(transaction);
            self.skip();
        }
        if let Ok(mut pending) = self.pending.lock() {
            for (key, sequence, _) in batch {
                if pending
                    .get(&key)
                    .is_some_and(|write| write.sequence == sequence)
                {
                    pending.remove(&key);
                }
            }
        }
        Ok(())
    }

    fn write_delays(&mut self, samples: &[(String, u64, u64)]) -> rusqlite::Result<()> {
        let transaction = self.connection.transaction()?;
        {
            let mut statement = transaction.prepare(
                "INSERT OR REPLACE INTO delay_sample (node, delay_ms, measured_at)
                 VALUES (?1, ?2, ?3)",
            )?;
            for (node, delay_ms, measured_at) in samples {
                statement.execute(params![node, unix(*delay_ms), unix(*measured_at)])?;
            }
        }
        if !fits(&transaction, self.budget_pages)? {
            drop(transaction);
            self.skip();
            return Ok(());
        }
        transaction.commit()
    }

    /// Writes the batch, then evicts the earliest expiry down to `MAX_DNS_ROWS`.
    fn write_dns(&mut self, entries: &[DnsRow]) -> rusqlite::Result<DnsWrite> {
        let transaction = self.connection.transaction()?;
        {
            let mut statement = transaction.prepare(
                "INSERT OR REPLACE INTO dns_answer (key, expire_at, entry) VALUES (?1, ?2, ?3)",
            )?;
            for (key, expire_at, entry) in entries {
                statement.execute(params![key, unix(*expire_at), entry])?;
            }
        }
        transaction.execute(
            "DELETE FROM dns_answer WHERE key IN (SELECT key FROM dns_answer ORDER BY expire_at
               LIMIT max(0, (SELECT count(*) FROM dns_answer) - ?1))",
            [MAX_DNS_ROWS],
        )?;
        if !fits(&transaction, self.budget_pages)? {
            drop(transaction);
            self.skip();
            return Ok(DnsWrite::Skipped);
        }
        transaction.commit()?;
        Ok(DnsWrite::Written)
    }

    #[cfg(feature = "native-api")]
    fn write_usage(&mut self, rows: &UsageHours, cutoff: i64) -> Result<(), CacheDbError> {
        let transaction = self.connection.transaction()?;
        {
            let mut insert = transaction.prepare("INSERT INTO traffic_usage_hourly (bucket_start, upload_bytes, download_bytes)
                VALUES (?1, ?2, ?3) ON CONFLICT(bucket_start) DO UPDATE SET
                upload_bytes = min(upload_bytes, 9223372036854775807 - excluded.upload_bytes) + excluded.upload_bytes,
                download_bytes = min(download_bytes, 9223372036854775807 - excluded.download_bytes) + excluded.download_bytes")?;
            for (&hour, &(up, down)) in rows {
                insert.execute(params![hour, unix(up), unix(down)])?;
            }
        }
        transaction.execute(
            "DELETE FROM traffic_usage_hourly WHERE bucket_start < ?1",
            [cutoff],
        )?;
        if !fits(&transaction, self.budget_pages)? {
            drop(transaction);
            self.skip();
            return Err(CacheDbError::Budget);
        }
        transaction.commit()?;
        Ok(())
    }

    fn maintain(&mut self, work: &Maintenance) -> rusqlite::Result<()> {
        let transaction = self.connection.transaction()?;
        {
            let mut selector = transaction.prepare("DELETE FROM selector WHERE grp = ?1")?;
            for group in &work.groups {
                selector.execute([group])?;
            }
            let mut delay = transaction.prepare("DELETE FROM delay_sample WHERE node = ?1")?;
            for node in &work.nodes {
                delay.execute([node])?;
            }
        }
        transaction.execute(
            "DELETE FROM delay_sample WHERE measured_at < ?1 OR delay_ms <= 0 OR measured_at <= 0",
            [unix(work.delay_cutoff)],
        )?;
        if let Some(expired_at) = work.dns_expired_at {
            transaction.execute(
                "DELETE FROM dns_answer WHERE expire_at <= ?1",
                [unix(expired_at)],
            )?;
        }
        transaction.commit()?;
        super::incremental_vacuum(&self.connection)
    }
}

macro_rules! writer_lost {
    ($cache:expr, $($arg:tt)+) => {
        if !$cache.writer_lost.swap(true, std::sync::atomic::Ordering::Relaxed) {
            tracing::error!($($arg)+)
        } else {
            tracing::debug!($($arg)+)
        }
    };
}

fn note_failure(failing: &mut bool, what: &'static str, error: impl std::fmt::Display) {
    crate::logging::warn_on_entry!(!std::mem::replace(failing, true), %error, "{what} failed");
}

fn note_success(failing: &mut bool, what: &'static str) {
    if std::mem::take(failing) {
        tracing::info!("{what} recovered");
    }
}

fn run_writer(mut writer: Writer, receiver: mpsc::Receiver<Write>) {
    let mut due: Option<Instant> = None;
    loop {
        let write = match due {
            None => match receiver.recv() {
                Ok(write) => write,
                Err(_) => break,
            },
            Some(at) => match receiver.recv_timeout(at.saturating_duration_since(Instant::now())) {
                Ok(write) => write,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    #[cfg(test)]
                    writer
                        .timer_wakeups
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    due = writer.flush_points();
                    continue;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            },
        };
        match write {
            Write::Wake => {
                if writer.pending_len() >= 64 {
                    due = writer.flush_points();
                }
            }
            Write::Barrier(ack) => {
                // The barrier's sender reports its failure; its success still
                // ends a batch failure episode.
                let result = writer.write_points();
                if result.is_ok() {
                    note_success(&mut writer.points_failing, POINTS);
                }
                let _ = ack.send(result.map_err(CacheDbError::from));
                due = None;
            }
            Write::Delays(samples) => {
                const WHAT: &str = "state cache delay batch";
                match writer.write_delays(&samples) {
                    Ok(()) => note_success(&mut writer.delays_failing, WHAT),
                    Err(error) => {
                        note_failure(&mut writer.delays_failing, WHAT, CacheDbError::from(error))
                    }
                }
            }
            Write::DeleteDelaysBefore(cutoff) => {
                if let Err(error) = writer.connection.execute(
                    "DELETE FROM delay_sample WHERE measured_at < ?1 OR delay_ms <= 0 OR measured_at <= 0",
                    [unix(cutoff)],
                ) {
                    tracing::warn!(error = %CacheDbError::from(error), "state cache delay prune failed");
                }
            }
            Write::Dns(entries, ack) => {
                let result = writer
                    .write_dns(&entries)
                    .map_err(|error| (CacheDbError::from(error), entries));
                let _ = ack.send(result);
            }
            #[cfg(feature = "native-api")]
            Write::Usage(rows, cutoff, ack) => {
                let _ = ack.send(writer.write_usage(&rows, cutoff));
            }
            Write::Maintain(work, ack) => {
                let _ = ack.send(writer.maintain(&work).map_err(CacheDbError::from));
            }
            Write::FlushDns(ack) => {
                let result = writer
                    .connection
                    .execute("DELETE FROM dns_answer", [])
                    .map(|_| ())
                    .map_err(CacheDbError::from);
                let _ = ack.send(result);
            }
            #[cfg(any(feature = "native-api", test))]
            Write::DeleteDns(keys, ack) => {
                let result = (|| -> rusqlite::Result<()> {
                    let transaction = writer.connection.transaction()?;
                    {
                        let mut statement =
                            transaction.prepare("DELETE FROM dns_answer WHERE key = ?1")?;
                        for key in &keys {
                            statement.execute([key])?;
                        }
                    }
                    transaction.commit()
                })()
                .map_err(CacheDbError::from);
                let _ = ack.send(result);
            }
            #[cfg(test)]
            Write::SetQueryOnly(enabled, ack) => {
                let result = writer
                    .connection
                    .pragma_update(None, "query_only", enabled)
                    .map_err(CacheDbError::from);
                let _ = ack.send(result);
            }
            #[cfg(test)]
            Write::Block(entered, release) => {
                let _ = entered.send(());
                let _ = release.recv();
            }
        }
        due = writer.reschedule(due);
    }
    if let Err(error) = writer.write_points() {
        tracing::warn!(error = %CacheDbError::from(error), "state cache final point-write flush failed");
    }
}

#[cfg(test)]
pub(crate) struct CacheDbWriterGuard {
    release: mpsc::Sender<()>,
}

#[cfg(test)]
impl Drop for CacheDbWriterGuard {
    fn drop(&mut self) {
        let _ = self.release.send(());
    }
}

pub struct CacheDb {
    /// Reader connection; writes go through `writer`.
    conn: Mutex<Connection>,
    pending: Arc<Mutex<HashMap<Key, PendingWrite>>>,
    writer: mpsc::SyncSender<Write>,
    next_sequence: std::sync::atomic::AtomicU64,
    /// Set once the writer thread is gone or the pending map is poisoned;
    /// neither recovers, so only the first rejection is an ERROR.
    writer_lost: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    timer_wakeups: Arc<std::sync::atomic::AtomicU64>,
    #[cfg(test)]
    write_attempted: std::sync::atomic::AtomicBool,
    _state: Arc<StateDb>,
}

impl Drop for CacheDb {
    fn drop(&mut self) {
        if let Err(error) = self.flush_pending() {
            tracing::warn!(%error, "state cache final point-write flush failed");
        }
    }
}

impl CacheDb {
    /// Opens the reader and writer connections and starts the writer thread.
    pub fn open(state: Arc<StateDb>) -> Result<Self, StateError> {
        let reader = state.connect(Class::Cache)?;
        let pending = Arc::new(Mutex::new(HashMap::new()));
        #[cfg(test)]
        let timer_wakeups = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let thread = Writer {
            connection: state.connect(Class::Cache)?,
            pending: Arc::clone(&pending),
            budget_pages: state.cache_budget_pages(),
            skipped: 0,
            points_failing: false,
            delays_failing: false,
            #[cfg(test)]
            timer_wakeups: Arc::clone(&timer_wakeups),
            _state: Arc::clone(&state),
        };
        let (writer, receiver) = mpsc::sync_channel(CHANNEL_CAPACITY);
        std::thread::Builder::new()
            .name("honk-cache-db-writer".into())
            .spawn(move || run_writer(thread, receiver))
            .map_err(|_| StateError::Unavailable)?;
        Ok(Self {
            _state: state,
            conn: Mutex::new(reader),
            pending,
            writer,
            next_sequence: std::sync::atomic::AtomicU64::new(1),
            writer_lost: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            timer_wakeups,
            #[cfg(test)]
            write_attempted: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn get(&self, key: &Key) -> Option<String> {
        if let Some(value) = self.pending.lock().ok()?.get(key) {
            return Some(value.value.clone());
        }
        let conn = self.conn.lock().ok()?;
        match key {
            Key::Selector(group, network) => conn.query_row(
                "SELECT member FROM selector WHERE grp = ?1 AND network = ?2",
                params![group, network],
                |row| row.get(0),
            ),
            Key::Clash(key) => conn.query_row(
                "SELECT value FROM clash_state WHERE key = ?1",
                [key],
                |row| row.get(0),
            ),
        }
        .ok()
    }

    fn set(&self, key: Key, value: String) {
        let sequence = self
            .next_sequence
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let Ok(mut pending) = self.pending.lock() else {
            writer_lost!(self, "state cache pending-write lock poisoned");
            return;
        };
        let previous = pending.insert(key.clone(), PendingWrite { sequence, value });
        // A full queue already guarantees the writer will look at `pending`.
        match self.writer.try_send(Write::Wake) {
            Ok(()) | Err(mpsc::TrySendError::Full(_)) => {}
            Err(error) => {
                match previous {
                    Some(value) => {
                        pending.insert(key, value);
                    }
                    None => {
                        pending.remove(&key);
                    }
                }
                writer_lost!(self, %error, "state cache writer closed; point write rejected");
            }
        }
    }

    fn flush_pending(&self) -> Result<(), CacheDbError> {
        if self
            .pending
            .lock()
            .map_err(|_| CacheDbError::Closed)?
            .is_empty()
        {
            return Ok(());
        }
        self.request(Write::Barrier)
    }

    fn request(
        &self,
        write: impl FnOnce(mpsc::Sender<Result<(), CacheDbError>>) -> Write,
    ) -> Result<(), CacheDbError> {
        let (ack, result) = mpsc::channel();
        self.writer
            .send(write(ack))
            .map_err(|_| CacheDbError::Closed)?;
        result.recv().map_err(|_| CacheDbError::Closed)?
    }

    pub fn load_network_selector(
        &self,
        group: &str,
        network: SelectionNetwork,
    ) -> Option<Result<SelectorMember, serde_json::Error>> {
        self.get(&Key::Selector(group.to_owned(), network_name(network)))
            .map(|value| serde_json::from_str(&value))
    }

    pub(crate) fn save_network_selector(
        &self,
        group: &str,
        network: SelectionNetwork,
        member: &SelectorMember,
    ) {
        self.set(
            Key::Selector(group.to_owned(), network_name(network)),
            serde_json::to_string(member).expect("selector identity serializes"),
        );
    }

    pub fn load_clash_mode(&self) -> Option<String> {
        self.get(&Key::Clash("mode"))
    }

    pub fn save_clash_mode(&self, mode: &str) {
        self.set(Key::Clash("mode"), mode.to_owned());
    }

    /// The Clash GLOBAL selection.
    pub fn load_clash_global(&self) -> Option<String> {
        self.get(&Key::Clash("global"))
    }

    pub fn save_clash_global(&self, selection: &str) {
        self.set(Key::Clash("global"), selection.to_owned());
    }

    /// Records `(node, delay_ms, measured_at_unix)` samples in one transaction
    /// (sing-box URLTest history storage parity: selections formed right after
    /// a restart must not start cold).
    pub fn save_delay_samples(&self, samples: Vec<(String, u64, u64)>) {
        if samples.is_empty() {
            return;
        }
        if let Err(error) = self.writer.send(Write::Delays(samples)) {
            writer_lost!(self, %error, "state cache writer closed; delay batch rejected");
        }
    }

    /// Every delay sample no older than `max_age_secs` relative to `now_unix`,
    /// as `(node, delay_ms, measured_at_unix)`. Older or zero samples are
    /// deleted.
    pub fn load_delay_samples(&self, now_unix: u64, max_age_secs: u64) -> Vec<(String, u64, u64)> {
        let cutoff = now_unix.saturating_sub(max_age_secs);
        let rows = (|| -> rusqlite::Result<Vec<(String, u64, u64)>> {
            let conn = self
                .conn
                .lock()
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
            let mut statement = conn.prepare(
                "SELECT node, delay_ms, measured_at FROM delay_sample
                 WHERE measured_at >= ?1 AND measured_at > 0 AND delay_ms > 0",
            )?;
            statement
                .query_map([unix(cutoff)], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?.unsigned_abs(),
                        row.get::<_, i64>(2)?.unsigned_abs(),
                    ))
                })?
                .collect()
        })();
        if let Err(error) = self.writer.send(Write::DeleteDelaysBefore(cutoff)) {
            writer_lost!(self, %error, "state cache writer closed; delay prune rejected");
        }
        rows.unwrap_or_else(|error| {
            tracing::warn!(error = %CacheDbError::from(error), "state cache delay load failed");
            Vec::new()
        })
    }

    /// Writes DNS rows in one transaction; on failure the rows come back.
    pub(crate) fn write_dns(&self, entries: Vec<DnsRow>) -> Result<DnsWrite, DnsWriteError> {
        if entries.is_empty() {
            return Ok(DnsWrite::Written);
        }
        #[cfg(test)]
        self.write_attempted
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let (ack, result) = mpsc::channel();
        if let Err(mpsc::SendError(write)) = self.writer.send(Write::Dns(entries, ack)) {
            let Write::Dns(entries, _) = write else {
                unreachable!("the rejected write is the one sent")
            };
            return Err((CacheDbError::Closed, entries));
        }
        result
            .recv()
            .unwrap_or_else(|_| Err((CacheDbError::Closed, Vec::new())))
    }

    #[cfg(feature = "native-api")]
    pub(crate) fn queue_usage(
        &self,
        rows: Arc<UsageHours>,
        cutoff: i64,
        mode: UsageFlushMode,
    ) -> Result<tokio::sync::oneshot::Receiver<Result<(), CacheDbError>>, CacheDbError> {
        let (ack, result) = tokio::sync::oneshot::channel();
        match self.writer.try_send(Write::Usage(rows, cutoff, ack)) {
            Ok(()) => {}
            Err(mpsc::TrySendError::Full(work)) if mode == UsageFlushMode::Blocking => {
                let writer = self.writer.clone();
                tokio::task::spawn_blocking(move || {
                    let _ = writer.send(work);
                });
            }
            Err(mpsc::TrySendError::Full(_)) => return Err(CacheDbError::Full),
            Err(mpsc::TrySendError::Disconnected(_)) => return Err(CacheDbError::Closed),
        }
        Ok(result)
    }

    #[cfg(feature = "native-api")]
    pub(crate) fn usage_hours(
        &self,
        cutoff: i64,
        through: i64,
    ) -> Result<UsageHours, CacheDbError> {
        let conn = self.conn.lock().map_err(|_| CacheDbError::Closed)?;
        let mut statement = conn.prepare(
            "SELECT bucket_start, upload_bytes, download_bytes FROM traffic_usage_hourly
            WHERE bucket_start BETWEEN ?1 AND ?2 ORDER BY bucket_start",
        )?;
        let rows = statement.query_map([cutoff, through], |row| {
            let count = |column| {
                let value: i64 = row.get(column)?;
                u64::try_from(value)
                    .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(column, value))
            };
            Ok((row.get(0)?, (count(1)?, count(2)?)))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Calls `visit(key, entry)` for every DNS row, one row at a time.
    pub(crate) fn for_each_dns(
        &self,
        mut visit: impl FnMut(&str, &[u8]),
    ) -> Result<(), CacheDbError> {
        let conn = self.conn.lock().map_err(|_| CacheDbError::Closed)?;
        let mut statement = conn.prepare("SELECT key, entry FROM dns_answer")?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let key = row.get_ref(0)?.as_str().map_err(rusqlite::Error::from)?;
            visit(
                key,
                row.get_ref(1)?.as_blob().map_err(rusqlite::Error::from)?,
            );
        }
        Ok(())
    }

    /// Every DNS row as `(key, entry)`.
    #[cfg(test)]
    pub(crate) fn load_dns(&self) -> Result<Vec<(String, Vec<u8>)>, CacheDbError> {
        let mut rows = Vec::new();
        self.for_each_dns(|key, entry| rows.push((key.to_owned(), entry.to_vec())))?;
        Ok(rows)
    }

    /// Groups with a stored Selector choice.
    pub(crate) fn selector_groups(&self) -> Result<Vec<String>, CacheDbError> {
        self.keys("SELECT DISTINCT grp FROM selector")
    }

    /// Nodes with a stored delay sample.
    pub(crate) fn delay_nodes(&self) -> Result<Vec<String>, CacheDbError> {
        self.keys("SELECT node FROM delay_sample")
    }

    fn keys(&self, sql: &str) -> Result<Vec<String>, CacheDbError> {
        let conn = self.conn.lock().map_err(|_| CacheDbError::Closed)?;
        let mut statement = conn.prepare(sql)?;
        let keys = statement
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(keys)
    }

    pub(crate) fn maintain(&self, work: Maintenance) -> Result<(), CacheDbError> {
        self.flush_pending()?;
        self.request(|ack| Write::Maintain(work, ack))
    }

    pub(crate) fn flush_dns(&self) -> Result<(), CacheDbError> {
        self.request(Write::FlushDns)
    }

    #[cfg(any(feature = "native-api", test))]
    pub(crate) fn delete_dns_entries(&self, keys: &[String]) -> Result<(), CacheDbError> {
        self.request(|ack| Write::DeleteDns(keys.to_vec(), ack))
    }

    /// A cache over a new state db in `directory`.
    #[cfg(test)]
    pub(crate) fn in_dir(directory: &std::path::Path) -> Self {
        Self::open(Arc::new(StateDb::open(directory).expect("state db"))).expect("state cache")
    }

    #[cfg(test)]
    pub(crate) fn set_query_only_for_test(&self, enabled: bool) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.pragma_update(None, "query_only", enabled);
        }
        let _ = self.request(|ack| Write::SetQueryOnly(enabled, ack));
    }

    #[cfg(test)]
    pub(crate) fn lock_for_test(&self) -> CacheDbWriterGuard {
        let (entered, ready) = mpsc::channel();
        let (release, released) = mpsc::channel();
        self.writer
            .send(Write::Block(entered, released))
            .expect("state cache writer available");
        ready.recv().expect("state cache writer blocked");
        CacheDbWriterGuard { release }
    }

    #[cfg(test)]
    pub(crate) fn write_attempted_for_test(&self) -> bool {
        self.write_attempted
            .load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Delay samples older than this are pruned.
pub(crate) const DELAY_SAMPLE_MAX_AGE_SECS: u64 = 24 * 3600;

/// Names the config holds when a tick starts.
pub(crate) struct Live {
    selector_groups: HashSet<String>,
    nodes: HashSet<String>,
}

impl Live {
    pub(crate) fn of(config: &honk_config::Config) -> Self {
        Self {
            selector_groups: config
                .groups
                .iter()
                .filter(|group| group.policy == honk_config::group::GroupPolicy::Selector)
                .map(|group| group.name.clone())
                .collect(),
            nodes: config.nodes.iter().map(|node| node.name.clone()).collect(),
        }
    }
}

/// Keys that were missing from the config at the previous tick, one per row.
#[derive(Default)]
pub(crate) struct Missing {
    groups: HashSet<String>,
    nodes: HashSet<String>,
    bodies: HashSet<String>,
    /// Failure episodes of the tick's steps, so a persistent failure is
    /// reported once rather than every tick.
    bodies_failing: bool,
    groups_read_failing: bool,
    nodes_read_failing: bool,
    maintain_failing: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct TickOwners {
    pub(crate) store_dns: bool,
    pub(crate) store_subscribe: bool,
}

/// One maintenance tick. With `store_subscribe`, deletes subscription bodies
/// whose subscription was not enabled at this tick and the previous one. With
/// the cache open, writes `samples`, deletes Selector and delay rows whose
/// group or node was missing at this tick and the previous one, delay rows
/// older than 24 h and, with `store_dns`, expired DNS rows, then runs
/// `incremental_vacuum`. The two-tick rule keeps rows across a config that
/// briefly drops and restores a group, node or subscription.
pub(crate) fn maintenance_tick(
    state: &StateDb,
    db: Option<&CacheDb>,
    live: &Live,
    samples: Vec<(String, u64, u64)>,
    missing: &mut Missing,
    owners: TickOwners,
    now: u64,
) {
    if owners.store_subscribe {
        let what = "state db subscription body maintenance";
        match crate::subscription::prune_bodies(state, &mut missing.bodies) {
            Ok(()) => note_success(&mut missing.bodies_failing, what),
            Err(error) => note_failure(&mut missing.bodies_failing, what, error),
        }
    }
    let Some(db) = db else {
        return;
    };
    db.save_delay_samples(samples);
    let stale = |rows: Result<Vec<String>, CacheDbError>,
                 present: &HashSet<String>,
                 previous: &mut HashSet<String>,
                 failing: &mut bool| {
        let what = "state db maintenance read";
        let current: HashSet<String> = match rows {
            Ok(rows) => {
                note_success(failing, what);
                rows.into_iter()
                    .filter(|key| !present.contains(key))
                    .collect()
            }
            Err(error) => {
                note_failure(failing, what, error);
                HashSet::new()
            }
        };
        let expired = current.intersection(previous).cloned().collect();
        *previous = current;
        expired
    };
    let work = Maintenance {
        groups: stale(
            db.selector_groups(),
            &live.selector_groups,
            &mut missing.groups,
            &mut missing.groups_read_failing,
        ),
        nodes: stale(
            db.delay_nodes(),
            &live.nodes,
            &mut missing.nodes,
            &mut missing.nodes_read_failing,
        ),
        delay_cutoff: now.saturating_sub(DELAY_SAMPLE_MAX_AGE_SECS),
        dns_expired_at: owners.store_dns.then_some(now),
    };
    let what = "state db maintenance";
    match db.maintain(work) {
        Ok(()) => note_success(&mut missing.maintain_failing, what),
        Err(error) => note_failure(&mut missing.maintain_failing, what, error),
    }
}

#[cfg(test)]
mod tests;
