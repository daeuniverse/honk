//! Create-new custody journal. Ambiguous intents survive errors and process death.
use anyhow::{Context as _, ensure};
use serde::Serialize;
use serde_json::Value;
use std::io;
use std::path::{Path, PathBuf};

use crate::state::custody::{self, CustodyError, CustodyJournal, FailurePolicy};

struct HostHeader {
    pid: u32,
    starttime: u64,
    source_netns_cookie: u64,
    attachment: u64,
    pin_root: PathBuf,
    phase: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum HostState {
    Intent,
    Acknowledged,
    Removing,
    Removed,
}

// Field order matches serde_json::Value's alphabetical map serialization.
#[derive(Serialize)]
struct HostEntry {
    identity: Value,
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    observed: Option<Value>,
    state: HostState,
}

// Field order matches serde_json::Value's alphabetical map serialization.
#[derive(Serialize)]
struct HostWire<'a> {
    attachment: u64,
    format: u32,
    phase: &'a str,
    pid: u32,
    pin_root: &'a Path,
    resources: &'a [HostEntry],
    source_netns_cookie: u64,
    source_sha: &'static str,
    starttime: u64,
}

pub(super) struct Receipt {
    journal: CustodyJournal<HostHeader, HostEntry>,
}

impl Receipt {
    pub fn create(
        data_dir: &Path,
        namespace: u64,
        attachment: u64,
        pin_root: &Path,
    ) -> anyhow::Result<Self> {
        ensure!(
            namespace != 0 && attachment != 0,
            "zero Host receipt authority"
        );
        let directory = crate::state::state_directory(data_dir, true, crate::state::private)?;
        let name = format!("host-{namespace}.json");
        let starttime = custody::process_starttime()?;
        let header = HostHeader {
            pid: std::process::id(),
            starttime,
            source_netns_cookie: namespace,
            attachment,
            pin_root: pin_root.to_path_buf(),
            phase: "preparing".to_owned(),
        };
        let journal = CustodyJournal::create(
            directory,
            name,
            FailurePolicy::RetainResidual,
            header,
            Self::encode,
        )
        .map_err(Self::map_error)?;
        Ok(Self { journal })
    }

    fn map_error(error: CustodyError) -> anyhow::Error {
        match error {
            CustodyError::Create(err) => {
                anyhow::Error::new(err).context("stale Host receipt refuses startup; no adoption")
            }
            CustodyError::Replaced => {
                anyhow::anyhow!("Host custody receipt replaced; retaining all resources")
            }
            CustodyError::Io(err) => anyhow::Error::new(err),
        }
    }

    fn encode(header: &HostHeader, entries: &[HostEntry], out: &mut Vec<u8>) -> io::Result<()> {
        let wire = HostWire {
            attachment: header.attachment,
            format: 1,
            phase: &header.phase,
            pid: header.pid,
            pin_root: &header.pin_root,
            resources: entries,
            source_netns_cookie: header.source_netns_cookie,
            source_sha: env!("HONK_SOURCE_SHA"),
            starttime: header.starttime,
        };
        serde_json::to_writer_pretty(&mut *out, &wire)?;
        out.push(b'\n');
        Ok(())
    }

    fn persist(&mut self) -> anyhow::Result<()> {
        self.journal.persist(Self::encode).map_err(Self::map_error)
    }

    pub fn intent(&mut self, kind: &str, identity: Value) -> anyhow::Result<usize> {
        let index = self.journal.entries.len();
        self.journal.entries.push(HostEntry {
            kind: kind.to_owned(),
            state: HostState::Intent,
            identity,
            observed: None,
        });
        self.persist()?;
        Ok(index)
    }

    pub fn acknowledge(&mut self, index: usize, observed: Value) -> anyhow::Result<()> {
        let entry = self
            .journal
            .entries
            .get_mut(index)
            .context("unknown Host receipt intent")?;
        ensure!(
            entry.state == HostState::Intent,
            "Host receipt ACK without intent"
        );
        entry.state = HostState::Acknowledged;
        entry.observed = Some(observed);
        self.persist()
    }

    pub fn phase(&mut self, phase: &str) -> anyhow::Result<()> {
        self.journal.header.phase = phase.to_owned();
        self.persist()
    }

    pub fn begin_removal(&mut self, index: usize) -> anyhow::Result<()> {
        let entry = self
            .journal
            .entries
            .get_mut(index)
            .context("unknown Host receipt resource")?;
        ensure!(
            entry.state == HostState::Acknowledged,
            "Host resource is not acknowledged"
        );
        entry.state = HostState::Removing;
        self.persist()
    }

    pub fn removed(&mut self, index: usize) -> anyhow::Result<()> {
        let entry = self
            .journal
            .entries
            .get_mut(index)
            .context("unknown Host receipt removal")?;
        ensure!(
            entry.state == HostState::Removing,
            "Host removal ACK without intent"
        );
        entry.state = HostState::Removed;
        self.persist()
    }

    pub fn retire_pins(&mut self, root: &Path) -> anyhow::Result<()> {
        use std::os::fd::AsFd as _;
        use std::os::unix::fs::MetadataExt as _;
        let entries = &self.journal.entries;
        let directory = entries
            .iter()
            .find(|entry| entry.kind == "pin_directory")
            .context("Host pin directory receipt absent")?;
        let metadata = std::fs::symlink_metadata(root)?;
        let observed_dir = directory.observed.as_ref();
        ensure!(
            metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && observed_dir.and_then(|value| value["dev"].as_u64()) == Some(metadata.dev())
                && observed_dir.and_then(|value| value["inode"].as_u64()) == Some(metadata.ino()),
            "Host pin directory replaced"
        );
        let mut pins = Vec::new();
        for entry in entries {
            match entry.state {
                HostState::Removed => continue,
                HostState::Acknowledged => {}
                HostState::Intent | HostState::Removing => {
                    anyhow::bail!("ambiguous Host mutation retains custody")
                }
            }
            if let Some(path) = entry.identity["pin_path"].as_str() {
                let path = PathBuf::from(path);
                let (id, link) = match entry.kind.as_str() {
                    "map" => ("id", false),
                    "raw_program" => ("program_id", false),
                    "tracing_link" | "lsm_link" => ("link_id", false),
                    "selector" | "cgroup_link" => ("link_id", true),
                    _ => anyhow::bail!("unknown Host pinned resource"),
                };
                let expected = u32::try_from(
                    entry
                        .observed
                        .as_ref()
                        .and_then(|value| value[id].as_u64())
                        .context("unobserved Host pin ID")?,
                )?;
                ensure!(
                    path.starts_with(root) && expected != 0,
                    "Host pin outside custody"
                );
                let fd = super::sys::open_pin(&path, expected)?;
                pins.push((path, fd, link));
            }
        }
        let indices: Vec<_> = (0..entries.len())
            .filter(|&index| entries[index].state == HostState::Acknowledged)
            .collect();
        for &index in &indices {
            self.begin_removal(index)?;
        }
        for (_, fd, link) in &pins {
            if *link {
                super::sys::detach(fd.as_fd())?;
            }
        }
        for (path, _, _) in &pins {
            std::fs::remove_file(path)?;
        }
        for entry in std::fs::read_dir(root)? {
            let entry = entry?;
            ensure!(
                entry.file_type()?.is_dir(),
                "unexpected file in Host pin root"
            );
            std::fs::remove_dir(entry.path())?;
        }
        std::fs::remove_dir(root)?;
        for index in indices {
            self.removed(index)?;
        }
        Ok(())
    }

    pub fn finish(&self) -> anyhow::Result<()> {
        ensure!(
            self.journal
                .entries
                .iter()
                .all(|entry| entry.state == HostState::Removed),
            "unretired Host resources; retaining receipt"
        );
        self.journal.remove().map_err(Self::map_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn receipt_requires_ack_and_observed_removal_before_release() {
        let directory = tempfile::tempdir().unwrap();
        let mut receipt =
            Receipt::create(directory.path(), 41, 7, Path::new("/sys/fs/bpf/test-host")).unwrap();
        let path = directory
            .path()
            .join(crate::state::STATE_DIR)
            .join("host-41.json");
        let index = receipt
            .intent("tun_filter", json!({"ifindex":17,"attachment":7}))
            .unwrap();
        assert!(receipt.finish().is_err());
        assert!(
            Receipt::create(directory.path(), 41, 8, Path::new("/sys/fs/bpf/test-host")).is_err()
        );
        receipt.acknowledge(index, json!({"ifindex":17})).unwrap();
        assert!(receipt.finish().is_err());
        receipt.begin_removal(index).unwrap();
        assert!(receipt.finish().is_err());
        receipt.removed(index).unwrap();
        receipt.finish().unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn receipt_wire_bytes_match_v1_layout_with_trailing_newline() {
        let directory = tempfile::tempdir().unwrap();
        let mut receipt =
            Receipt::create(directory.path(), 41, 7, Path::new("/sys/fs/bpf/test-host")).unwrap();
        let path = directory
            .path()
            .join(crate::state::STATE_DIR)
            .join("host-41.json");
        let index = receipt
            .intent("tun_filter", json!({"ifindex":17,"attachment":7}))
            .unwrap();
        let mut expected = serde_json::to_vec_pretty(&json!({
            "format": 1,
            "source_sha": env!("HONK_SOURCE_SHA"),
            "pid": receipt.journal.header.pid,
            "starttime": receipt.journal.header.starttime,
            "source_netns_cookie": 41,
            "attachment": 7,
            "pin_root": "/sys/fs/bpf/test-host",
            "phase": "preparing",
            "resources": [
                {"kind": "tun_filter", "state": "intent", "identity": {"ifindex":17,"attachment":7}}
            ],
        }))
        .unwrap();
        expected.push(b'\n');
        assert_eq!(std::fs::read(&path).unwrap(), expected);

        receipt.acknowledge(index, json!({"ifindex":17})).unwrap();
        let mut expected_ack = serde_json::to_vec_pretty(&json!({
            "format": 1,
            "source_sha": env!("HONK_SOURCE_SHA"),
            "pid": receipt.journal.header.pid,
            "starttime": receipt.journal.header.starttime,
            "source_netns_cookie": 41,
            "attachment": 7,
            "pin_root": "/sys/fs/bpf/test-host",
            "phase": "preparing",
            "resources": [
                {
                    "kind": "tun_filter",
                    "state": "acknowledged",
                    "identity": {"ifindex":17,"attachment":7},
                    "observed": {"ifindex":17},
                }
            ],
        }))
        .unwrap();
        expected_ack.push(b'\n');
        assert_eq!(std::fs::read(&path).unwrap(), expected_ack);
    }
}
