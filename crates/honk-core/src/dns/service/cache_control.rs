use super::DnsService;
use crate::dns::cache::{CacheInvalidation, CacheMutation};

impl DnsService {
    pub(crate) async fn invalidate_cache(
        &self,
        selection: CacheInvalidation<'_>,
    ) -> anyhow::Result<CacheMutation> {
        let cache = self.cache().lock().await.service();
        self.flush_generation
            .send_modify(|generation| *generation = generation.saturating_add(1));
        cache
            .invalidate(selection)
            .await
            .map_err(anyhow::Error::from)
    }
}
