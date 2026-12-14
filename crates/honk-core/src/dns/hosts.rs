use anyhow::Context;
use honk_dns::hosts::HostsTable;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read},
    path::Path,
};

pub(crate) struct HostsSourceSet {
    fingerprint: [u8; 32],
    sources: Vec<(bool, String)>,
}

impl HostsSourceSet {
    pub(crate) fn load(config: &honk_config::dns::DnsConfig) -> anyhow::Result<Self> {
        Self::load_captured(config, |source| {
            let path = honk_config::paths::resolve_dependency_path(source);
            fs::read_to_string(&path)
                .map_err(anyhow::Error::new)
                .with_context(|| format!("failed to load DNS hosts file {}", path.display()))
        })
    }

    pub(crate) fn load_captured<E>(
        config: &honk_config::dns::DnsConfig,
        mut read: impl FnMut(&str) -> Result<String, E>,
    ) -> Result<Self, E> {
        let mut hash = Sha256::new();
        let mut sources = Vec::with_capacity(config.hosts.len());
        for source in &config.hosts {
            let rules = source != honk_config::dns::SYSTEM_HOSTS_PATH;
            let contents = read(source)?;
            update_hash(&mut hash, &[u8::from(rules)]);
            update_hash(&mut hash, &Sha256::digest(contents.as_bytes()));
            sources.push((rules, contents));
        }
        Ok(Self {
            fingerprint: hash.finalize().into(),
            sources,
        })
    }

    pub(crate) fn probe_fingerprint(
        config: &honk_config::dns::DnsConfig,
    ) -> anyhow::Result<[u8; 32]> {
        let mut hash = Sha256::new();
        for source in &config.hosts {
            let rules = source != honk_config::dns::SYSTEM_HOSTS_PATH;
            let path = honk_config::paths::resolve_dependency_path(source);
            let digest = digest_file(&path)
                .map_err(anyhow::Error::new)
                .with_context(|| format!("failed to load DNS hosts file {}", path.display()))?;
            update_hash(&mut hash, &[u8::from(rules)]);
            update_hash(&mut hash, &digest);
        }
        Ok(hash.finalize().into())
    }

    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    pub(crate) fn parse(self) -> io::Result<HostsTable> {
        HostsTable::from_texts(
            self.sources
                .iter()
                .map(|(rules, text)| (*rules, text.as_str())),
        )
    }
}

fn update_hash(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_le_bytes());
    hash.update(bytes);
}

fn digest_file(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(hash.finalize().into());
        }
        hash.update(&buffer[..read]);
    }
}
