use std::sync::{Arc, atomic::AtomicBool};

use serde::{Deserialize, Serialize};

use crate::state::StateDb;
use rusqlite::OptionalExtension as _;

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
}
