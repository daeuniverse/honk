pub(crate) mod usage;

use super::*;

use crate::subscription::store::{open_body, subscription_filename};
use honk_config::subscription::Subscription;
use std::{
    io::{self, Read as _},
    sync::Arc,
};

/// Stored bodies read through a read-only connection, for offline validation.
pub(crate) struct StoredBodies {
    data_dir: PathBuf,
    connection: Connection,
    _directory: File,
}

impl StoredBodies {
    /// `None` when `data_dir` has no state db: nothing was ever stored.
    pub(crate) fn open(data_dir: &Path) -> io::Result<Option<Self>> {
        let path = data_dir
            .join(crate::state::STATE_DIR)
            .join(crate::state::DB_FILE);
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
            Ok(_) => {}
        }
        let (directory, connection) = open_read_only(data_dir).map_err(io::Error::other)?;
        Ok(Some(Self {
            data_dir: data_dir.to_path_buf(),
            connection,
            _directory: directory,
        }))
    }

    /// The stored body, not yet read, so its length can be checked first.
    pub(crate) fn find(&self, sub: &Subscription) -> io::Result<Option<StoredBody<'_>>> {
        if !sub.cache {
            return Ok(None);
        }
        let key = subscription_filename(sub);
        let Some((blob, length)) = open_body(&self.connection, &key).map_err(io::Error::other)?
        else {
            return Ok(None);
        };
        Ok(Some(StoredBody {
            label: self
                .data_dir
                .join(format!("state/honk.db#subscription/{key}")),
            length,
            blob,
        }))
    }
}

pub(crate) struct StoredBody<'a> {
    /// The dependency label naming the body.
    pub(crate) label: PathBuf,
    pub(crate) length: usize,
    blob: rusqlite::blob::Blob<'a>,
}

impl StoredBody<'_> {
    /// Allocated once at its final size and filled in place.
    pub(crate) fn read(mut self) -> io::Result<Arc<[u8]>> {
        let mut body: Arc<[u8]> = std::iter::repeat_n(0, self.length).collect();
        self.blob
            .read_exact(Arc::get_mut(&mut body).expect("a new Arc is unique"))?;
        Ok(body)
    }
}

/// A `query_only` connection for readers such as `config export`, whether or
/// not a daemon holds the file open. It sets no pragma that writes and does not
/// checkpoint when it closes; besides the `-shm` index SQLite may create, the
/// only write it can cause is rolling back a rollback journal left by a crash.
/// Only `application_id` and `user_version` are checked, so it can read a file
/// that fails `quick_check`.
pub(crate) fn open_read_only(data_dir: &Path) -> Result<(File, Connection), StateError> {
    let directory = state_dir(data_dir, false, private)?;
    let file = existing(directory.as_ref())?;
    private(&file, Target::Database)?;
    let metadata = file.metadata().map_err(|_| StateError::Unavailable)?;
    drop(file);
    let path = resolved(directory.as_ref())?.join(DB_FILE);
    // Read-write without CREATE, so a rollback journal left by a crash can be
    // rolled back; `query_only` refuses every other write.
    let connection = open_checked(
        &path,
        (metadata.dev(), metadata.ino()),
        OpenFlags::SQLITE_OPEN_READ_WRITE,
    )?;
    run_pragma(&connection, "PRAGMA query_only = ON")?;
    // Closing as the last connection must not checkpoint and delete the `-wal`.
    connection
        .set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
            true,
        )
        .map_err(sql)?;
    if pragma(&connection, "application_id")? != APPLICATION_ID
        || !(1..=SCHEMA_VERSION).contains(&pragma(&connection, "user_version")?)
    {
        return Err(StateError::Unsupported);
    }
    Ok((directory.into_file(), connection))
}
