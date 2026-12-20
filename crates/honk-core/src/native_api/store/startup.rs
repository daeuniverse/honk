//! `--store db` startup: run the active revision, or import `-c` as revision 1.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context as _, anyhow, ensure};
use honk_config::Config;
use honk_config::diagnostic::DetailedDiagnostic;
use honk_config::error::DetailedConfigError;
use honk_config::parser::source_edit::strip_listener_secrets;
use honk_config::parser::{LoadedConfig, SourceLimits, SourceSnapshot};

use super::super::{AdmissionProfile, secrets::ListenerSecrets};
use super::db::{DbStore, StoreError, StoredSecrets};
use crate::configuration::SourceUpdate;
use crate::state::{DB_FILE, STATE_DIR, StateDb};

pub(crate) fn load_operator_config_captured(
    path: &Path,
    diagnostics: &mut Vec<DetailedDiagnostic>,
) -> Result<(Config, Option<SourceUpdate>), DetailedConfigError> {
    if !path
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("dae"))
    {
        return crate::load_operator_config(path.to_str().unwrap_or(""), diagnostics)
            .map(|config| (config, None));
    }
    let start = diagnostics.len();
    let loaded = match Config::from_dae_file_with_sources(
        path,
        &HashMap::new(),
        SourceLimits::DEFAULT,
        diagnostics,
    ) {
        Ok(loaded) => loaded,
        Err(captured_error) => {
            diagnostics.truncate(start);
            let config = crate::load_operator_config(path.to_str().unwrap_or(""), diagnostics)?;
            if config.experimental.native_api.config_write {
                return Err(captured_error);
            }
            return Ok((config, None));
        }
    };
    let source = loaded.sources[0].source.clone();
    let config = crate::admit_operator_config(loaded.config, source, diagnostics)?;
    Ok((
        config,
        Some(SourceUpdate::new(loaded.sources, Vec::new(), None)),
    ))
}

pub(crate) struct DaemonSource {
    pub(crate) started_at: std::time::SystemTime,
    pub(crate) started: std::time::Instant,
    pub(crate) sources: Option<SourceUpdate>,
    pub(crate) database: Option<DatabaseStartup>,
}

impl DaemonSource {
    pub(crate) fn new() -> Self {
        Self {
            started_at: std::time::SystemTime::now(),
            started: std::time::Instant::now(),
            sources: None,
            database: None,
        }
    }
    pub(crate) fn load(
        mut self,
        cli: &crate::Cli,
        diagnostics: &mut Vec<DetailedDiagnostic>,
        claim: &mut dyn FnMut(&Config) -> anyhow::Result<()>,
    ) -> anyhow::Result<(Config, Self)> {
        let (config, sources, database) = if cli.store == crate::ConfigStore::Db {
            // An existing revision can start without a file at -c.
            let entry =
                std::fs::canonicalize(&cli.config).or_else(|_| std::path::absolute(&cli.config))?;
            let startup =
                DatabaseStartup::open_with_admission(&entry, &cli.data_dir, diagnostics, claim)?;
            (
                startup.config.clone(),
                Some(startup.sources.clone()),
                Some(startup),
            )
        } else {
            let (config, sources) = load_operator_config_captured(&cli.config, diagnostics)?;
            ensure!(
                sources.is_some() || !config.experimental.native_api.config_write,
                "native configuration administration requires a dae source file"
            );
            (config, sources, None)
        };
        self.sources = sources;
        self.database = database;
        Ok((config, self))
    }
}

pub(crate) struct DatabaseStartup {
    pub(crate) store: Arc<DbStore>,
    pub(crate) config: Config,
    pub(crate) sources: SourceUpdate,
    import: Option<Import>,
    /// The revision `config` was loaded from.
    head: Option<i64>,
}

#[cfg(all(feature = "embedded", packet_datapath))]
pub(crate) enum EmbeddedStartup {
    Ready(Box<DatabaseStartup>),
    Recovery(Arc<DbStore>, crate::embed::EmbedStartError),
}

struct Import {
    stripped: Vec<SourceSnapshot>,
    forbidden: ListenerSecrets,
    secrets: StoredSecrets,
}

pub(crate) enum ImportError {
    /// A listener secret value survives stripping in this file, for example in a comment or
    /// a file name; the db would keep it.
    SecretCopy(PathBuf),
    Load(DetailedConfigError),
    /// The stripped tree is not the same configuration over the same files.
    Changed,
}

/// `originals` of `original` read back from `entry` with every listener `secret:` removed,
/// and every secret value it held.
pub(crate) fn import_tree(
    entry: &Path,
    original: &Config,
    originals: &[SourceSnapshot],
) -> Result<(LoadedConfig, ListenerSecrets), ImportError> {
    let forbidden = ListenerSecrets::new(originals, "");
    let mut overlay = HashMap::new();
    for source in originals {
        let stripped = strip_listener_secrets(&source.content)
            .ok()
            .filter(|stripped| {
                !forbidden.contains(stripped) && !forbidden.contains(&source.path.to_string_lossy())
            })
            .ok_or_else(|| ImportError::SecretCopy(source.path.clone()))?;
        overlay.insert(source.path.clone(), Arc::<str>::from(stripped));
    }
    let mut loaded =
        Config::from_dae_sources_in_memory(entry, &overlay, SourceLimits::DEFAULT, &mut Vec::new())
            .map_err(ImportError::Load)?;
    if !(stripped_config_matches(original, &mut loaded.config)
        && loaded.sources.len() == originals.len()
        && loaded
            .sources
            .iter()
            .zip(originals)
            .all(|(stripped, original)| stripped.path == original.path))
    {
        return Err(ImportError::Changed);
    }
    Ok((loaded, forbidden))
}

/// Fresh parses generate identities and timestamps that are not declared source values.
pub(crate) fn stripped_config_matches(original: &Config, stripped: &mut Config) -> bool {
    stripped
        .experimental
        .native_api
        .secret
        .clone_from(&original.experimental.native_api.secret);
    stripped
        .experimental
        .clash_api
        .secret
        .clone_from(&original.experimental.clash_api.secret);
    for (node, original) in stripped.nodes.iter_mut().zip(&original.nodes) {
        node.created_at = original.created_at;
        node.updated_at = original.updated_at;
    }
    for (group, original) in stripped.groups.iter_mut().zip(&original.groups) {
        group.id = original.id;
        group.created_at = original.created_at;
    }
    for (subscription, original) in stripped
        .subscriptions
        .iter_mut()
        .zip(&original.subscriptions)
    {
        subscription.id = original.id;
        subscription.created_at = original.created_at;
    }
    stripped == original
}

impl DatabaseStartup {
    #[cfg(test)]
    pub(crate) fn open(
        entry: &Path,
        data_dir: &Path,
        diagnostics: &mut Vec<DetailedDiagnostic>,
    ) -> anyhow::Result<Self> {
        Self::open_with_admission(entry, data_dir, diagnostics, |_| Ok(()))
    }

    /// Check the selected configuration before taking the packet instance lock or creating state.
    pub(crate) fn open_with_admission(
        entry: &Path,
        data_dir: &Path,
        diagnostics: &mut Vec<DetailedDiagnostic>,
        mut claim: impl FnMut(&Config) -> anyhow::Result<()>,
    ) -> anyhow::Result<Self> {
        let exists = db_exists(data_dir);
        let needs_import = if exists && crate::PACKET_ONLY {
            if let Some(loaded) = super::db::read_active(data_dir).map_err(store_error)? {
                crate::validate_packet_build(&loaded.config, &loaded.sources[0].source)?;
                claim(&loaded.config)?;
                false
            } else {
                true
            }
        } else {
            !exists
        };
        let fresh = if needs_import {
            let fresh = FreshImport::load(entry, data_dir, diagnostics, AdmissionProfile::Daemon)?;
            claim(&fresh.config)?;
            if !exists {
                std::fs::create_dir_all(data_dir)?;
            }
            Some(fresh)
        } else {
            None
        };
        let state = StateDb::open(data_dir).map_err(|error| store_error(error.into()))?;
        let store = Arc::new(DbStore::open(Arc::new(state), entry).map_err(store_error)?);
        if let Some((head, _)) = store.cached_head() {
            let loaded = store.load(&HashMap::new(), diagnostics)?;
            let config = crate::admit_operator_config(
                loaded.config,
                loaded.sources[0].source.clone(),
                diagnostics,
            )?;
            same_data_dir(&config, data_dir, AdmissionProfile::Daemon)?;
            no_clash_api(&config)?;
            return Ok(Self {
                store,
                config,
                sources: SourceUpdate::new(loaded.sources, Vec::new(), None),
                import: None,
                head: Some(head),
            });
        }
        let fresh = match fresh {
            Some(fresh) => fresh,
            None => FreshImport::load(
                store.entry(),
                data_dir,
                diagnostics,
                AdmissionProfile::Daemon,
            )?,
        };
        Ok(Self {
            store,
            config: fresh.config,
            sources: SourceUpdate::new(fresh.stripped.clone(), Vec::new(), None),
            import: Some(Import {
                stripped: fresh.stripped,
                forbidden: fresh.forbidden,
                secrets: fresh.secrets,
            }),
            head: None,
        })
    }

    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(crate) fn open_embedded(
        entry: &Path,
        data_dir: &Path,
        diagnostics: &mut Vec<DetailedDiagnostic>,
    ) -> anyhow::Result<EmbeddedStartup> {
        let profile = AdmissionProfile::EmbeddedBareTun;
        std::fs::create_dir_all(data_dir)?;
        let store = Arc::new(DbStore::open_for(
            Arc::new(StateDb::open(data_dir)?),
            entry,
            profile,
        )?);
        let (head, rows) = store.revision_rows(true)?;
        if head.is_none() && rows.is_empty() {
            let fresh = FreshImport::load(entry, data_dir, diagnostics, profile)?;
            let sources = SourceUpdate::new(fresh.stripped, Vec::new(), None);
            Self::check_embedded_sources(&fresh.config, &sources.sources, data_dir, diagnostics)?;
            store.initialize(
                &sources.sources,
                &fresh.forbidden,
                &fresh.secrets,
                "startup",
            )?;
            return Ok(EmbeddedStartup::Ready(Box::new(Self {
                head: store.head()?,
                store,
                config: fresh.config,
                sources,
                import: None,
            })));
        }
        let error = match head {
            Some(n) => match Self::embedded_revision(&store, n, data_dir, diagnostics) {
                Ok(Some(ready)) => return Ok(EmbeddedStartup::Ready(Box::new(ready))),
                Ok(None) => anyhow!("active configuration revision does not exist"),
                Err(e) => e,
            },
            None => anyhow!("configuration database has no active revision"),
        };
        for row in rows {
            if Some(row.number) != head
                && !row.sources.is_empty()
                && matches!(
                    Self::embedded_revision(&store, row.number, data_dir, &mut Vec::new()),
                    Ok(Some(_))
                )
            {
                return Ok(EmbeddedStartup::Recovery(
                    store,
                    crate::embed::EmbedStartError::startup(&error, head, diagnostics),
                ));
            }
        }
        Err(error)
    }

    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(crate) fn embedded_revision(
        store: &Arc<DbStore>,
        number: i64,
        data_dir: &Path,
        diagnostics: &mut Vec<DetailedDiagnostic>,
    ) -> anyhow::Result<Option<Self>> {
        let Some(loaded) = store.load_revision(number, diagnostics)? else {
            return Ok(None);
        };
        let profile = AdmissionProfile::EmbeddedBareTun;
        let config =
            profile.admit_operator(loaded.config, loaded.sources[0].source.clone(), diagnostics)?;
        let source = &loaded.sources[0].source;
        same_data_dir(&config, data_dir, profile).map_err(|_| {
            DetailedConfigError::new(
                honk_config::error::ErrorCategory::Validation,
                "invalid-config-value",
                source.clone(),
                honk_config::diagnostic::SettingPath::new("global").field("data_dir"),
                "The configuration data directory differs from the embedded data directory",
            )
        })?;
        no_clash_api(&config).map_err(|_| {
            DetailedConfigError::new(
                honk_config::error::ErrorCategory::Validation,
                "invalid-config-value",
                source.clone(),
                honk_config::diagnostic::SettingPath::new("experimental")
                    .field("clash_api")
                    .field("external_controller"),
                "Database mode runs without the Clash API",
            )
        })?;
        Self::check_embedded_sources(&config, &loaded.sources, data_dir, diagnostics)?;
        Ok(Some(Self {
            store: store.clone(),
            config,
            sources: SourceUpdate::new(loaded.sources, Vec::new(), None),
            import: None,
            head: Some(number),
        }))
    }

    #[cfg(all(feature = "embedded", packet_datapath))]
    fn check_embedded_sources(
        config: &Config,
        sources: &[SourceSnapshot],
        dir: &Path,
        diagnostics: &mut Vec<DetailedDiagnostic>,
    ) -> Result<(), DetailedConfigError> {
        let loaded = LoadedConfig {
            config: config.clone(),
            sources: sources.to_vec(),
        };
        super::super::offline::validate_for_coordinator(
            AdmissionProfile::EmbeddedBareTun,
            loaded,
            sources[0].path.parent(),
            config,
            dir,
            SourceLimits::DEFAULT,
            diagnostics,
            &[],
            None,
            &[],
        )?;
        Ok(())
    }

    /// Call with the instance lock held: records the imported tree as revision 1,
    /// or refuses when another instance moved `head` after it was loaded.
    pub(crate) fn record(&mut self) -> anyhow::Result<()> {
        let Some(import) = self.import.take() else {
            let current = self.store.head().map_err(store_error)?;
            ensure!(
                current == self.head,
                "configuration db head moved from {:?} to {:?} during startup; start again",
                self.head,
                current
            );
            return Ok(());
        };
        self.store
            .initialize(
                &import.stripped,
                &import.forbidden,
                &import.secrets,
                "startup",
            )
            .map_err(store_error)?;
        Ok(())
    }
}

/// What `-c` imports as revision 1, with every precondition already checked.
struct FreshImport {
    config: Config,
    stripped: Vec<SourceSnapshot>,
    forbidden: ListenerSecrets,
    secrets: StoredSecrets,
}

impl FreshImport {
    fn load(
        entry: &Path,
        data_dir: &Path,
        diagnostics: &mut Vec<DetailedDiagnostic>,
        profile: AdmissionProfile,
    ) -> anyhow::Result<Self> {
        let captured = match profile {
            AdmissionProfile::Daemon => load_operator_config_captured(entry, diagnostics)
                .map(|(config, update)| (config, update.map(|u| u.sources))),
            #[cfg(all(feature = "embedded", packet_datapath))]
            AdmissionProfile::EmbeddedBareTun => Config::from_dae_file_with_sources(
                entry,
                &HashMap::new(),
                SourceLimits::DEFAULT,
                diagnostics,
            )
            .map(|loaded| (loaded.config, Some(loaded.sources.into()))),
        };
        let (config, sources) = captured.with_context(|| {
            format!(
                "the configuration db is empty and {} cannot be imported",
                entry.display()
            )
        })?;
        let originals = sources.ok_or_else(|| anyhow!("--store db imports a dae source tree"))?;
        let native = &config.experimental.native_api;
        ensure!(
            (profile.in_process() || native.enabled) && profile.can_write(native),
            "--store db needs experimental.native_api with enabled, config_write and a credential"
        );
        no_clash_api(&config)?;
        same_data_dir(&config, data_dir, profile)?;
        let (loaded, forbidden) =
            import_tree(entry, &config, &originals).map_err(|error| match error {
                ImportError::SecretCopy(path) => anyhow!(
                    "listener secrets in {} cannot be stripped completely; remove copies of secret values",
                    path.display()
                ),
                ImportError::Load(error) => error.into(),
                ImportError::Changed => anyhow!(
                    "{} does not read back the same once listener secrets are stripped",
                    entry.display()
                ),
            })?;
        #[cfg(all(feature = "embedded", packet_datapath))]
        let config = if profile.in_process() {
            profile.admit_operator(config, originals[0].source.clone(), diagnostics)?
        } else {
            config
        };
        let secrets = StoredSecrets {
            native_api: config.experimental.native_api.secret.clone(),
            clash_api: config.experimental.clash_api.secret.clone(),
        };
        Ok(Self {
            config,
            stripped: loaded.sources,
            forbidden,
            secrets,
        })
    }
}

/// A symlink in its place counts, so that `StateDb::open` reports the refusal.
fn db_exists(data_dir: &Path) -> bool {
    std::fs::symlink_metadata(data_dir.join(STATE_DIR).join(DB_FILE)).is_ok()
}

fn same_data_dir(
    config: &Config,
    data_dir: &Path,
    profile: AdmissionProfile,
) -> anyhow::Result<()> {
    let configured = Path::new(&config.global.data_dir);
    ensure!(
        configured == data_dir
            || (profile.in_process()
                && configured.is_absolute()
                && configured.canonicalize().is_ok_and(|dir| dir == data_dir)),
        "global.data_dir {} differs from --data-dir {}",
        config.global.data_dir,
        data_dir.display()
    );
    Ok(())
}

pub(crate) fn no_clash_api(config: &Config) -> anyhow::Result<()> {
    ensure!(
        config.experimental.clash_api.external_controller.is_empty(),
        "experimental.clash_api.external_controller is set; --store db runs without the Clash API"
    );
    Ok(())
}

fn store_error(error: StoreError) -> anyhow::Error {
    anyhow::Error::new(error).context("configuration db")
}

#[cfg(test)]
mod tests;
