use crate::state::cache::{CacheDb, CacheDbError, UsageHours};
use std::sync::{Arc, mpsc};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UsageFlushMode {
    NonBlocking,
    Blocking,
}

impl CacheDb {
    pub(crate) fn queue_usage(
        &self,
        rows: Arc<UsageHours>,
        cutoff: i64,
        mode: UsageFlushMode,
    ) -> Result<tokio::sync::oneshot::Receiver<Result<(), CacheDbError>>, CacheDbError> {
        let (ack, result) = tokio::sync::oneshot::channel();
        match self.writer.try_send((rows, cutoff, ack).into()) {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn hourly_usage_publication_and_expiry_wait_for_the_sqlite_writer() {
        let directory = tempfile::tempdir().unwrap();
        let db = CacheDb::in_dir(directory.path());
        let blocked = db.lock_for_test();
        let mut receipt = db
            .queue_usage(
                Arc::new([(0, (1, 2)), (3600, (3, 4))].into()),
                0,
                UsageFlushMode::NonBlocking,
            )
            .unwrap();
        assert!(matches!(
            receipt.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
        assert!(db.usage_hours(0, 3600).unwrap().is_empty());
        drop(blocked);
        receipt.await.unwrap().unwrap();
        db.queue_usage(
            Arc::new([(3600, (5, 6))].into()),
            3600,
            UsageFlushMode::Blocking,
        )
        .unwrap()
        .await
        .unwrap()
        .unwrap();
        drop(db);
        let reopened = CacheDb::in_dir(directory.path());
        assert_eq!(
            reopened.usage_hours(0, 3600).unwrap(),
            [(3600, (8, 10))].into()
        );
    }
}
