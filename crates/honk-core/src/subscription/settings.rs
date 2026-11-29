use std::sync::{Arc, atomic::AtomicBool};

use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};

use crate::state::StateDb;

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
                    let record: Option<String> = db
                        .strict()
                        .query_row(
                            "SELECT record FROM subscription_settings WHERE id = 1",
                            [],
                            |row| row.get(0),
                        )
                        .optional()?;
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
        db.strict().execute(
            "INSERT INTO subscription_settings (id, record) VALUES (1, ?1) ON CONFLICT(id) DO UPDATE SET record = excluded.record",
            [record],
        )?;
        Ok(())
    }
}
