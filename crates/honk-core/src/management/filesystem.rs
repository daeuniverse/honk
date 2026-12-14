use crate::fs_guard::{PinnedDir, PinnedDirRef};
use nix::{errno::Errno, sys::stat::FileStat};
use std::path::Path;

impl PinnedDir {
    /// Walks `path` from `/` one component at a time with `O_DIRECTORY | O_NOFOLLOW`.
    pub(crate) fn open_walk(path: &Path) -> nix::Result<Self> {
        use std::ffi::OsStr;
        use std::path::Component;

        if !path.is_absolute() {
            return Err(Errno::EINVAL);
        }
        let mut directory = Self::open_final(Path::new("/"))?;
        for component in path.components() {
            let name = match component {
                Component::RootDir | Component::CurDir => continue,
                Component::Normal(name) => name,
                Component::ParentDir => OsStr::new(".."),
                Component::Prefix(_) => return Err(Errno::EINVAL),
            };
            directory = directory.as_ref().open_dir(name)?;
        }
        Ok(directory)
    }
}

impl PinnedDirRef<'_> {
    pub(crate) fn matches_walked_path(self, path: &Path) -> nix::Result<bool> {
        let current = PinnedDir::open_walk(path)?;
        let expected = FileStat::try_from(self)?;
        let actual = FileStat::try_from(current.as_ref())?;
        Ok((expected.st_dev, expected.st_ino) == (actual.st_dev, actual.st_ino))
    }
}
