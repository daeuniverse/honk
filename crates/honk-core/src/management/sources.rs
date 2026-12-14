use crate::configuration::AcceptedSources;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum DependencyReader {
    Hosts(usize, String),
    Ech(usize, String),
    Subscription(usize),
    Geo(&'static str),
}

impl AcceptedSources {
    pub(crate) fn available(&self) -> bool {
        self.accepted.read().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configuration::{DependencySnapshot, SourceUpdate};
    use honk_config::parser::{SourceLimits, parse_dae_sources};
    use std::{path::PathBuf, sync::Arc};

    #[test]
    fn changing_the_reader_of_the_same_bytes_changes_only_the_source_revision() {
        let path = PathBuf::from("/private/main.dae");
        let mut update = SourceUpdate {
            sources: parse_dae_sources(
                &[(path, Arc::<str>::from("routing { fallback: direct }"))],
                SourceLimits::DEFAULT,
                &mut Vec::new(),
            )
            .unwrap()
            .sources,
            dependencies: vec![DependencySnapshot {
                path: "shared-data".into(),
                sha256: crate::configuration::digest(b"same"),
                bytes: 4,
                asset: false,
                readers: Vec::new(),
            }],
            geo_sources: None,
        };
        let service = AcceptedSources::default();
        assert!(!service.available());
        let mut previous = None;
        for reader in [
            DependencyReader::Hosts(0, "file".into()),
            DependencyReader::Ech(0, "file".into()),
            DependencyReader::Subscription(0),
            DependencyReader::Geo("geosite"),
        ] {
            update.dependencies[0].readers = vec![reader];
            assert!(service.accept(service.prepare_accept(&update), 1));
            assert!(service.available());
            let current = service.revision();
            assert_ne!(current, previous);
            assert!(service.accept(service.prepare_accept(&update), 1));
            assert_eq!(service.revision(), current);
            previous = current;
        }
        service.invalidate();
        assert!(!service.available());
    }
}
