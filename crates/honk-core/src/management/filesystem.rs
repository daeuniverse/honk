use crate::fs_guard::{PinnedDir, PinnedDirRef};
use nix::{
    errno::Errno,
    fcntl::{OFlag, open, openat},
    sys::stat::{FileStat, Mode},
};
use std::{fs::File, path::Path};

impl PinnedDir {
    /// Walks `path` from `/` one component at a time with `O_PATH | O_DIRECTORY | O_NOFOLLOW`
    /// on ancestors (search-only parents such as Android `/data`) and `O_RDONLY` on the final directory.
    pub(crate) fn open_walk(path: &Path) -> nix::Result<Self> {
        use std::ffi::OsStr;
        use std::path::Component;

        if !path.is_absolute() {
            return Err(Errno::EINVAL);
        }
        let mut names = Vec::new();
        for component in path.components() {
            names.push(match component {
                Component::RootDir | Component::CurDir => continue,
                Component::Normal(name) => name,
                Component::ParentDir => OsStr::new(".."),
                Component::Prefix(_) => return Err(Errno::EINVAL),
            });
        }
        let read = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let search = OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let Some((last, ancestors)) = names.split_last() else {
            return open(Path::new("/"), read, Mode::empty())
                .map(File::from)
                .map(Self::from_file);
        };
        let mut directory = File::from(open(Path::new("/"), search, Mode::empty())?);
        for name in ancestors {
            directory = File::from(openat(&directory, *name, search, Mode::empty())?);
        }
        openat(&directory, *last, read, Mode::empty())
            .map(File::from)
            .map(Self::from_file)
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
