use std::sync::{Arc, atomic::AtomicBool};

use serde::{Deserialize, Serialize};

#[cfg(feature = "native-api")]
use crate::state::save_singleton;
use crate::state::{SingletonTable, StateDb, load_singleton};

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SubscriptionSettings {
    pub(crate) auto_update: bool,
}

impl SubscriptionSettings {
    pub(crate) async fn load(db: Option<Arc<StateDb>>) -> anyhow::Result<Arc<AtomicBool>> {
        let enabled = match db {
            Some(db) => {
                tokio::task::spawn_blocking(move || -> anyhow::Result<bool> {
                    let record =
                        load_singleton(&db.strict(), SingletonTable::SubscriptionSettings)?;
                    Ok(record
                        .as_deref()
                        .map(serde_json::from_str::<Self>)
                        .transpose()?
                        .is_none_or(|settings| settings.auto_update))
                })
                .await??
            }
            None => true,
        };
        Ok(Arc::new(AtomicBool::new(enabled)))
    }

    #[cfg(feature = "native-api")]
    pub(crate) fn store(self, db: &StateDb) -> rusqlite::Result<()> {
        let record = serde_json::to_string(&self).expect("boolean settings serialize");
        save_singleton(&db.strict(), SingletonTable::SubscriptionSettings, &record)
    }
}
