#![forbid(unsafe_code)]
//! FD-relative custody journal for TUN setup and Host source receipts.
//!
//! Only exclusive creation, atomic temp-write/rename, inode-identity checks,
//! and verified unlink live here. Receipt schemas, state machines, and
//! failure-cleanup policies stay with each owner.

use std::fs::File;
use std::io::{self, Write as _};

use nix::fcntl::{AtFlags, OFlag, openat, renameat};
use nix::sys::stat::{FileStat, Mode, fstat, fstatat};
use nix::unistd::{UnlinkatFlags, unlinkat};

/// Failure-cleanup policy owned by each receipt kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FailurePolicy {
    /// Setup receipt: unlink our own newly created file or `.tmp` if writing or
    /// pre-rename replacement fails.
    CleanupOwned,
    /// Host receipt: re-verify receipt ownership before creating `.tmp` and
    /// leave any partial file or `.tmp` on disk so startup refuses adoption.
    #[cfg(any(test, feature = "packet-ebpf"))]
    RetainResidual,
}

impl FailurePolicy {
    fn check_before_stage(self) -> bool {
        match self {
            Self::CleanupOwned => false,
            #[cfg(any(test, feature = "packet-ebpf"))]
            Self::RetainResidual => true,
        }
    }

    fn cleanup_owned_on_error(self) -> bool {
        match self {
            Self::CleanupOwned => true,
            #[cfg(any(test, feature = "packet-ebpf"))]
            Self::RetainResidual => false,
        }
    }
}

/// Storage error returned by [`CustodyJournal`].
#[derive(Debug)]
pub(crate) enum CustodyError {
    /// Initial exclusive creation failed (for example, a stale receipt exists).
    Create(io::Error),
    /// The receipt path no longer names the regular file inode this journal owns.
    Replaced,
    /// Any other filesystem or encoding I/O error.
    Io(io::Error),
}

/// Private FD-relative custody journal holding typed header and entry data.
pub(crate) struct CustodyJournal<H, E> {
    directory: File,
    file_name: String,
    // A saved dev/ino pair alone can be recycled after another writer unlinks it.
    file: File,
    policy: FailurePolicy,
    pub(crate) header: H,
    pub(crate) entries: Vec<E>,
}

pub(crate) fn create_private(directory: &File, name: &str) -> io::Result<File> {
    openat(
        directory,
        name,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::S_IRUSR | Mode::S_IWUSR,
    )
    .map(File::from)
    .map_err(io::Error::from)
}

pub(crate) fn process_starttime() -> io::Result<u64> {
    let stat = std::fs::read_to_string("/proc/self/stat")?;
    // Field 22; the command name before it may contain spaces and parentheses.
    stat.rsplit_once(')')
        .and_then(|(_, fields)| fields.split_ascii_whitespace().nth(19))
        .and_then(|field| field.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unparseable /proc/self/stat"))
}

fn identity(stat: &FileStat) -> (libc::dev_t, libc::ino_t) {
    (stat.st_dev, stat.st_ino)
}

fn file_owned(directory: &File, name: &str, file: &File) -> io::Result<bool> {
    let named = fstatat(directory, name, AtFlags::AT_SYMLINK_NOFOLLOW)?;
    Ok(
        named.st_mode & libc::S_IFMT == libc::S_IFREG
            && identity(&named) == identity(&fstat(file)?),
    )
}

impl<H, E> CustodyJournal<H, E> {
    pub(crate) fn create(
        directory: File,
        file_name: String,
        policy: FailurePolicy,
        header: H,
        encode: impl FnOnce(&H, &[E], &mut Vec<u8>) -> io::Result<()>,
    ) -> Result<Self, CustodyError> {
        let file = create_private(&directory, &file_name).map_err(CustodyError::Create)?;
        let journal = Self {
            directory,
            file_name,
            file,
            policy,
            header,
            entries: Vec::new(),
        };
        let written = journal
            .write_synced(&journal.file, encode)
            .and_then(|()| journal.directory.sync_all());
        if let Err(error) = written {
            if journal.policy.cleanup_owned_on_error()
                && file_owned(&journal.directory, &journal.file_name, &journal.file)
                    .unwrap_or(false)
            {
                let _ = unlinkat(
                    &journal.directory,
                    journal.file_name.as_str(),
                    UnlinkatFlags::NoRemoveDir,
                );
            }
            return Err(CustodyError::Io(error));
        }
        Ok(journal)
    }

    #[cfg(test)]
    pub(crate) fn directory(&self) -> &File {
        &self.directory
    }

    pub(crate) fn file_name(&self) -> &str {
        &self.file_name
    }

    pub(crate) fn persist(
        &mut self,
        encode: impl FnOnce(&H, &[E], &mut Vec<u8>) -> io::Result<()>,
    ) -> Result<(), CustodyError> {
        if self.policy.check_before_stage() {
            self.check_owned()?;
        }
        let temporary = format!("{}.tmp", self.file_name);
        let file = create_private(&self.directory, &temporary).map_err(CustodyError::Io)?;
        let replaced = self
            .write_synced(&file, encode)
            .map_err(CustodyError::Io)
            .and_then(|()| self.check_owned())
            .and_then(|()| {
                renameat(
                    &self.directory,
                    temporary.as_str(),
                    &self.directory,
                    self.file_name.as_str(),
                )
                .map_err(|err| CustodyError::Io(io::Error::from(err)))
            });
        if let Err(error) = replaced {
            if self.policy.cleanup_owned_on_error()
                && file_owned(&self.directory, &temporary, &file).unwrap_or(false)
            {
                let _ = unlinkat(
                    &self.directory,
                    temporary.as_str(),
                    UnlinkatFlags::NoRemoveDir,
                );
            }
            return Err(error);
        }
        // renameat has already made the new inode visible; keep ownership even
        // if directory sync fails so callers never fall back to the old inode.
        self.file = file;
        self.directory.sync_all().map_err(CustodyError::Io)
    }

    pub(crate) fn remove(&self) -> Result<(), CustodyError> {
        self.check_owned()?;
        unlinkat(
            &self.directory,
            self.file_name.as_str(),
            UnlinkatFlags::NoRemoveDir,
        )
        .map_err(|err| CustodyError::Io(io::Error::from(err)))?;
        self.directory.sync_all().map_err(CustodyError::Io)
    }

    fn check_owned(&self) -> Result<(), CustodyError> {
        match file_owned(&self.directory, &self.file_name, &self.file) {
            Ok(true) => Ok(()),
            Ok(false) => Err(CustodyError::Replaced),
            Err(error) => Err(CustodyError::Io(error)),
        }
    }

    fn write_synced(
        &self,
        mut file: &File,
        encode: impl FnOnce(&H, &[E], &mut Vec<u8>) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut bytes = Vec::new();
        encode(&self.header, &self.entries, &mut bytes)?;
        file.write_all(&bytes)?;
        file.sync_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_dir() -> (tempfile::TempDir, File) {
        let root = tempfile::tempdir().unwrap();
        let dir = crate::state::state_directory(root.path(), true, crate::state::private).unwrap();
        (root, dir)
    }

    #[test]
    fn cleanup_owned_policy_cleans_own_file_and_temp_on_failure() {
        let (root, dir) = state_dir();
        let state_path = root.path().join(crate::state::STATE_DIR);

        let err = CustodyJournal::<(), ()>::create(
            dir.try_clone().unwrap(),
            "setup-init.json".into(),
            FailurePolicy::CleanupOwned,
            (),
            |_, _, _| Err(io::Error::other("encode failed")),
        );
        assert!(matches!(err, Err(CustodyError::Io(_))));
        assert!(!state_path.join("setup-init.json").exists());

        let mut journal = CustodyJournal::<u32, u32>::create(
            dir,
            "setup-persist.json".into(),
            FailurePolicy::CleanupOwned,
            1,
            |h, _, out| write!(out, "{h}"),
        )
        .unwrap();
        let err = journal.persist(|_, _, _| Err(io::Error::other("stage failed")));
        assert!(matches!(err, Err(CustodyError::Io(_))));
        assert!(!state_path.join("setup-persist.json.tmp").exists());
        assert_eq!(
            std::fs::read_to_string(state_path.join("setup-persist.json")).unwrap(),
            "1"
        );
    }

    #[test]
    fn retain_residual_policy_preserves_partial_files_and_checks_before_staging() {
        let (root, dir) = state_dir();
        let state_path = root.path().join(crate::state::STATE_DIR);

        let err = CustodyJournal::<(), ()>::create(
            dir.try_clone().unwrap(),
            "host-init.json".into(),
            FailurePolicy::RetainResidual,
            (),
            |_, _, _| Err(io::Error::other("encode failed")),
        );
        assert!(matches!(err, Err(CustodyError::Io(_))));
        assert!(state_path.join("host-init.json").exists());

        let mut journal = CustodyJournal::<u32, u32>::create(
            dir,
            "host-persist.json".into(),
            FailurePolicy::RetainResidual,
            1,
            |h, _, out| writeln!(out, "{h}"),
        )
        .unwrap();
        let err = journal.persist(|_, _, _| Err(io::Error::other("stage failed")));
        assert!(matches!(err, Err(CustodyError::Io(_))));
        assert!(state_path.join("host-persist.json.tmp").exists());
        std::fs::remove_file(state_path.join("host-persist.json.tmp")).unwrap();

        let receipt_path = state_path.join("host-persist.json");
        std::fs::rename(&receipt_path, state_path.join("host-old.json")).unwrap();
        std::fs::write(&receipt_path, b"foreign").unwrap();
        assert!(matches!(
            journal.persist(|_, _, out| out.write_all(b"new")),
            Err(CustodyError::Replaced)
        ));
        assert!(!state_path.join("host-persist.json.tmp").exists());
        assert!(matches!(journal.remove(), Err(CustodyError::Replaced)));
        assert_eq!(std::fs::read(&receipt_path).unwrap(), b"foreign");
    }
}
