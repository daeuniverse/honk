//! FD-relative directory guard primitives shared by configuration writes,
//! `StateDb`, legacy `.sub` imports, and custody journals.
//!
//! Callers retain their own authorization, permission, publication, and
//! rollback policies; this module only owns descriptor-relative operations.

use std::fs::{File, Metadata};
use std::io;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::AsRawFd;
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::path::PathBuf;

use nix::NixPath;
use nix::errno::Errno;
#[cfg(any(target_os = "linux", feature = "native-api"))]
use nix::fcntl::renameat;
use nix::fcntl::{AtFlags, Flock, FlockArg, OFlag, open, openat};
#[cfg(any(test, target_os = "linux", feature = "native-api"))]
use nix::sys::stat::fstat;
use nix::sys::stat::{FileStat, Mode, fstatat, mkdirat};
use nix::unistd::{UnlinkatFlags, unlinkat};

const DIR_FLAGS: OFlag = OFlag::O_RDONLY
    .union(OFlag::O_DIRECTORY)
    .union(OFlag::O_NOFOLLOW)
    .union(OFlag::O_CLOEXEC);

/// An open directory descriptor pinned against path-level redirection.
pub(crate) struct PinnedDir(File);

/// A directory descriptor holding an advisory `flock`.
pub(crate) struct LockedDir(Flock<File>);

/// Borrowed view of a pinned directory descriptor for FD-relative operations.
#[derive(Clone, Copy)]
pub(crate) struct PinnedDirRef<'a>(BorrowedFd<'a>);

impl PinnedDir {
    /// Opens `path` as a directory without following a symlink at the final
    /// component.
    pub(crate) fn open_final(path: &Path) -> nix::Result<Self> {
        open(path, DIR_FLAGS, Mode::empty())
            .map(File::from)
            .map(Self)
    }

    /// Walks `path` from `/` one component at a time with `O_DIRECTORY | O_NOFOLLOW`.
    #[cfg(any(test, feature = "native-api"))]
    pub(crate) fn open_walk(path: &Path) -> nix::Result<Self> {
        use std::ffi::OsStr;
        use std::path::Component;

        let mut directory = Self::open_final(Path::new("/"))?;
        for component in path.components() {
            let name = match component {
                Component::RootDir | Component::CurDir => continue,
                Component::Normal(name) => name,
                Component::ParentDir => OsStr::new(".."),
                Component::Prefix(_) => return Err(Errno::EINVAL),
            };
            directory = directory.open_dir(name)?;
        }
        Ok(directory)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn from_file(file: File) -> Self {
        Self(file)
    }

    pub(crate) fn into_file(self) -> File {
        self.0
    }

    pub(crate) fn as_file(&self) -> &File {
        &self.0
    }

    pub(crate) fn as_ref(&self) -> PinnedDirRef<'_> {
        PinnedDirRef(self.0.as_fd())
    }

    #[cfg(feature = "native-api")]
    pub(crate) fn try_clone(&self) -> io::Result<Self> {
        self.0.try_clone().map(Self)
    }

    pub(crate) fn metadata(&self) -> io::Result<Metadata> {
        self.0.metadata()
    }

    pub(crate) fn sync_all(&self) -> io::Result<()> {
        self.0.sync_all()
    }

    pub(crate) fn lock(self, arg: FlockArg) -> Result<LockedDir, (Self, Errno)> {
        Flock::lock(self.0, arg)
            .map(LockedDir)
            .map_err(|(file, error)| (Self(file), error))
    }

    pub(crate) fn mkdir<P: ?Sized + NixPath>(&self, name: &P, mode: Mode) -> nix::Result<()> {
        self.as_ref().mkdir(name, mode)
    }

    pub(crate) fn open_dir<P: ?Sized + NixPath>(&self, name: &P) -> nix::Result<Self> {
        self.as_ref().open_dir(name)
    }

    pub(crate) fn open_file<P: ?Sized + NixPath>(
        &self,
        name: &P,
        flags: OFlag,
        mode: Mode,
    ) -> nix::Result<File> {
        self.as_ref().open_file(name, flags, mode)
    }

    pub(crate) fn fstatat_nofollow<P: ?Sized + NixPath>(&self, name: &P) -> nix::Result<FileStat> {
        self.as_ref().fstatat_nofollow(name)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn is_same_regular_file<P: ?Sized + NixPath>(
        &self,
        name: &P,
        file: &File,
    ) -> nix::Result<bool> {
        self.as_ref().is_same_regular_file(name, file)
    }

    #[cfg(any(target_os = "linux", feature = "native-api"))]
    pub(crate) fn rename_replace<P1, P2>(&self, from: &P1, to: &P2) -> nix::Result<()>
    where
        P1: ?Sized + NixPath,
        P2: ?Sized + NixPath,
    {
        self.as_ref().rename_replace(from, to)
    }

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(test, feature = "native-api")
    ))]
    pub(crate) fn rename_noreplace<P1, P2>(&self, from: &P1, to: &P2) -> nix::Result<()>
    where
        P1: ?Sized + NixPath,
        P2: ?Sized + NixPath,
    {
        self.as_ref().rename_noreplace(from, to)
    }

    pub(crate) fn unlink_file<P: ?Sized + NixPath>(&self, name: &P) -> nix::Result<()> {
        self.as_ref().unlink_file(name)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn read_dir(&self) -> io::Result<std::fs::ReadDir> {
        self.as_ref().read_dir()
    }

    #[cfg(any(test, feature = "native-api"))]
    pub(crate) fn matches_walked_path(&self, path: &Path) -> nix::Result<bool> {
        self.as_ref().matches_walked_path(path)
    }
}

impl LockedDir {
    pub(crate) fn as_ref(&self) -> PinnedDirRef<'_> {
        PinnedDirRef(self.0.as_fd())
    }
}

impl PinnedDirRef<'_> {
    pub(crate) fn mkdir<P: ?Sized + NixPath>(self, name: &P, mode: Mode) -> nix::Result<()> {
        mkdirat(self.0, name, mode)
    }

    pub(crate) fn open_dir<P: ?Sized + NixPath>(self, name: &P) -> nix::Result<PinnedDir> {
        openat(self.0, name, DIR_FLAGS, Mode::empty())
            .map(File::from)
            .map(PinnedDir)
    }

    /// Opens a child relative to this directory, always enforcing
    /// `O_NOFOLLOW | O_CLOEXEC`.
    pub(crate) fn open_file<P: ?Sized + NixPath>(
        self,
        name: &P,
        flags: OFlag,
        mode: Mode,
    ) -> nix::Result<File> {
        openat(
            self.0,
            name,
            flags | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            mode,
        )
        .map(File::from)
    }

    /// Opens an existing child with `O_PATH | O_NOFOLLOW | O_CLOEXEC`.
    ///
    /// Closing a normal file descriptor drops every POSIX lock this process
    /// holds on that inode (including open SQLite connections); Linux keeps
    /// POSIX locks intact when closing an `O_PATH` descriptor.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn open_path<P: ?Sized + NixPath>(self, name: &P) -> nix::Result<File> {
        openat(
            self.0,
            name,
            OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map(File::from)
    }

    pub(crate) fn fstatat_nofollow<P: ?Sized + NixPath>(self, name: &P) -> nix::Result<FileStat> {
        fstatat(self.0, name, AtFlags::AT_SYMLINK_NOFOLLOW)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn is_same_regular_file<P: ?Sized + NixPath>(
        self,
        name: &P,
        file: &File,
    ) -> nix::Result<bool> {
        let named = self.fstatat_nofollow(name)?;
        let expected = fstat(file)?;
        Ok(named.st_mode & libc::S_IFMT == libc::S_IFREG
            && (named.st_dev, named.st_ino) == (expected.st_dev, expected.st_ino))
    }

    #[cfg(any(target_os = "linux", feature = "native-api"))]
    pub(crate) fn rename_replace<P1, P2>(self, from: &P1, to: &P2) -> nix::Result<()>
    where
        P1: ?Sized + NixPath,
        P2: ?Sized + NixPath,
    {
        renameat(self.0, from, self.0, to)
    }

    /// Renames `from` to `to` within this directory, failing with `EEXIST`
    /// rather than replacing `to`. Uses raw `SYS_renameat2` because `nix` wraps
    /// `renameat2` only for glibc while releases also target musl.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn rename_noreplace<P1, P2>(self, from: &P1, to: &P2) -> nix::Result<()>
    where
        P1: ?Sized + NixPath,
        P2: ?Sized + NixPath,
    {
        let fd = self.0.as_raw_fd();
        let result = from.with_nix_path(|from| {
            to.with_nix_path(|to| {
                // SAFETY: `fd` is a live open directory descriptor borrowed from
                // `self.0`, and `from`/`to` are NUL-terminated `CStr` pointers
                // valid for the duration of the syscall.
                unsafe {
                    libc::syscall(
                        libc::SYS_renameat2,
                        fd,
                        from.as_ptr(),
                        fd,
                        to.as_ptr(),
                        libc::RENAME_NOREPLACE,
                    )
                }
            })
        })??;
        Errno::result(result).map(drop)
    }

    pub(crate) fn unlink_file<P: ?Sized + NixPath>(self, name: &P) -> nix::Result<()> {
        unlinkat(self.0, name, UnlinkatFlags::NoRemoveDir)
    }

    pub(crate) fn sync_all(self) -> nix::Result<()> {
        nix::unistd::fsync(self.0)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn resolved_path(self) -> io::Result<PathBuf> {
        std::fs::read_link(format!("/proc/self/fd/{}", self.0.as_raw_fd()))
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn read_dir(self) -> io::Result<std::fs::ReadDir> {
        std::fs::read_dir(format!("/proc/self/fd/{}", self.0.as_raw_fd()))
    }

    #[cfg(any(test, feature = "native-api"))]
    pub(crate) fn matches_walked_path(self, path: &Path) -> nix::Result<bool> {
        let current = PinnedDir::open_walk(path)?;
        let expected = fstat(self.0)?;
        let actual = fstat(&current.0)?;
        Ok((expected.st_dev, expected.st_ino) == (actual.st_dev, actual.st_ino))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn walk_and_recheck_reject_symlinks_and_moved_parents() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("parent");
        let moved = root.path().join("moved");
        let outside = root.path().join("outside");
        std::fs::create_dir(&parent).unwrap();
        std::fs::create_dir(&outside).unwrap();

        let pinned = PinnedDir::open_walk(&parent).unwrap();
        assert!(pinned.matches_walked_path(&parent).unwrap());

        std::fs::rename(&parent, &moved).unwrap();
        std::fs::create_dir(&parent).unwrap();
        assert!(!pinned.matches_walked_path(&parent).unwrap());

        std::fs::remove_dir(&parent).unwrap();
        symlink(&outside, &parent).unwrap();
        assert!(pinned.matches_walked_path(&parent).is_err());

        let target = outside.join("file");
        std::fs::write(&target, b"secret").unwrap();
        let link_in_moved = moved.join("sym");
        symlink(&target, &link_in_moved).unwrap();
        assert_eq!(
            pinned
                .open_file("sym", OFlag::O_RDONLY | OFlag::O_NONBLOCK, Mode::empty())
                .unwrap_err(),
            Errno::ELOOP
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn rename_noreplace_preserves_existing_target() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("from"), b"new").unwrap();
        std::fs::write(root.path().join("existing"), b"old").unwrap();
        let dir = PinnedDir::open_final(root.path()).unwrap();

        assert_eq!(dir.rename_noreplace("from", "existing"), Err(Errno::EEXIST));
        assert_eq!(std::fs::read(root.path().join("existing")).unwrap(), b"old");

        dir.rename_noreplace("from", "fresh").unwrap();
        assert_eq!(std::fs::read(root.path().join("fresh")).unwrap(), b"new");
    }
}
