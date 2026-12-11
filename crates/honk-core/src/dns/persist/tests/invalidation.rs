use std::sync::atomic::Ordering;
use std::time::Duration;

use crate::dns::service::cache_control::CacheInvalidation;

use super::*;

#[tokio::test]
async fn targeted_deletion_orders_queued_puts_preserves_unrelated_rows_and_rejects_late_work() {
    let dir = tempfile::tempdir().unwrap();
    let db = test_db(&dir);
    db.save_clash_global("node-a");
    let persister = DnsCachePersister::spawn(db.clone());
    let service = crate::dns::DnsService::standalone(
        crate::dns::DnsResources::for_config(&config(600)).unwrap(),
    );
    service.set_persister(Some(persister.clone()));
    let cache = service.cache();
    let (first, response, _) = fixture(IngressProfile::Internal, "first");
    let (second, _, _) = fixture(IngressProfile::Tcp, "second");
    publication(&cache, cache.epoch(), &first, &response, 300).unwrap();
    publication(&cache, cache.epoch(), &second, &response, 300).unwrap();
    let first_id = cache
        .lookup(&first, tokio::time::Instant::now())
        .and_then(|(a, _)| a.fresh.revision.map(|r| cache.entry_id(r)))
        .unwrap();
    let result = service
        .invalidate_cache(CacheInvalidation::Id(&first_id))
        .await
        .unwrap();
    assert_eq!((result.deleted, result.persistent), (1, true));
    assert!(
        cache
            .lookup(&first, tokio::time::Instant::now())
            .and_then(|(a, _)| a.fresh.revision.map(|r| cache.entry_id(r)))
            .is_none()
    );
    assert!(
        cache
            .lookup(&second, tokio::time::Instant::now())
            .and_then(|(a, _)| a.fresh.revision.map(|r| cache.entry_id(r)))
            .is_some()
    );
    persister.counters.queued.fetch_add(1, Ordering::Relaxed);
    persister
        .tx
        .send(Command::Put(Put {
            epoch: 0,
            ..row(first.clone(), response.clone().into(), unix_now() + 300)
        }))
        .await
        .unwrap();
    persister.shutdown().await.unwrap();
    let rows = db.load_dns().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, codec::key_suffix(&second));
    let restarted = DnsCachePersister::spawn(db.clone());
    service.set_persister(Some(restarted.clone()));
    // Evicted runtime entries still have to be deleted by name from durable storage.
    let clear = cache.invalidate(|_| true, |_| {});
    assert!(cache.acknowledge(clear));
    let result = service
        .invalidate_cache(CacheInvalidation::Name {
            name: "EXAMPLE.COM.".into(),
            types: vec![1],
        })
        .await
        .unwrap();
    assert_eq!(result.deleted, 0);
    assert!(db.load_dns().unwrap().is_empty());
    assert_eq!(db.load_clash_global().as_deref(), Some("node-a"));
    restarted.shutdown().await.unwrap();
}

#[tokio::test]
async fn overlapping_mutations_and_cancelled_waiters_keep_publication_and_actor_ordered() {
    let dir = tempfile::tempdir().unwrap();
    let db = test_db(&dir);
    let persister = DnsCachePersister::spawn(db.clone());
    let service = crate::dns::DnsService::standalone(
        crate::dns::DnsResources::for_config(&config(600)).unwrap(),
    );
    service.set_persister(Some(persister.clone()));
    let cache = service.cache();
    let (first, response, _) = fixture(IngressProfile::Internal, "first");
    let (second, _, _) = fixture(IngressProfile::Internal, "second");
    let old_epoch = cache.epoch();
    publication(&cache, cache.epoch(), &first, &response, 300).unwrap();
    publication(&cache, cache.epoch(), &second, &response, 300).unwrap();
    let first_id = cache
        .lookup(&first, tokio::time::Instant::now())
        .and_then(|(a, _)| a.fresh.revision.map(|r| cache.entry_id(r)))
        .unwrap();
    let second_id = cache
        .lookup(&second, tokio::time::Instant::now())
        .and_then(|(a, _)| a.fresh.revision.map(|r| cache.entry_id(r)))
        .unwrap();
    let blocked = db.lock_for_test();
    let mut first_wait = Box::pin(service.invalidate_cache(CacheInvalidation::Id(&first_id)));
    let mut second_wait = Box::pin(service.invalidate_cache(CacheInvalidation::Id(&second_id)));
    assert!(futures::poll!(&mut first_wait).is_pending());
    assert!(futures::poll!(&mut second_wait).is_pending());
    assert!(
        cache
            .lookup(&second, tokio::time::Instant::now())
            .and_then(|(a, _)| a.fresh.revision.map(|r| cache.entry_id(r)))
            .is_some()
    );
    let during = cache.epoch();
    assert!(publication(&cache, during, &first, &response, 300).is_none());
    drop(first_wait);
    assert!(futures::poll!(&mut second_wait).is_pending());
    assert!(publication(&cache, cache.epoch(), &first, &response, 300).is_none());
    drop(blocked);
    assert_eq!(second_wait.await.unwrap().deleted, 1);
    assert!(publication(&cache, old_epoch, &first, &response, 300).is_none());
    assert!(publication(&cache, during, &first, &response, 300).is_none());
    assert!(publication(&cache, cache.epoch(), &first, &response, 300).is_some());
    persister.shutdown().await.unwrap();
    let rows = db.load_dns().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, codec::key_suffix(&first));
}

#[tokio::test]
async fn invalidation_reports_database_failure_and_does_not_publish_old_work() {
    let dir = tempfile::tempdir().unwrap();
    let db = test_db(&dir);
    let (key, response, _) = fixture(IngressProfile::Internal, "default");
    let encoded = codec::encode(&row(key.clone(), response.clone().into(), unix_now() + 300));
    db.write_dns(vec![(encoded.suffix, unix_now() + 300, encoded.bytes)])
        .unwrap();
    let persister = DnsCachePersister::spawn(db.clone());
    let service = crate::dns::DnsService::standalone(
        crate::dns::DnsResources::for_config(&config(600)).unwrap(),
    );
    service.set_persister(Some(persister.clone()));
    let cache = service.cache();
    let epoch = cache.epoch();
    db.set_query_only_for_test(true);
    let result = service
        .invalidate_cache(CacheInvalidation::Name {
            name: "example.com".into(),
            types: vec![],
        })
        .await;
    assert!(matches!(
        result
            .unwrap_err()
            .downcast::<PersistControlError>()
            .unwrap(),
        PersistControlError::Database(_)
    ));
    assert!(publication(&cache, epoch, &key, &response, 300).is_none());
    assert_eq!(db.load_dns().unwrap().len(), 1);
    db.set_query_only_for_test(false);
    assert!(publication(&cache, cache.epoch(), &key, &response, 300).is_some());
    service
        .invalidate_cache(CacheInvalidation::All)
        .await
        .unwrap();
    assert!(db.load_dns().unwrap().is_empty());
    persister.shutdown().await.unwrap();
}

#[tokio::test]
async fn cancelled_invalidation_stays_fenced_until_database_deletion() {
    let dir = tempfile::tempdir().unwrap();
    let db = test_db(&dir);
    let writer = DnsCachePersister::spawn(db.clone());
    let service = crate::dns::DnsService::standalone(
        crate::dns::DnsResources::for_config(&config(600)).unwrap(),
    );
    service.set_persister(Some(writer.clone()));
    let cache = service.cache();
    let (key, wire, _) = fixture(IngressProfile::Internal, "first");
    let encoded = codec::encode(&row(key.clone(), wire.clone().into(), unix_now() + 300));
    db.write_dns(vec![(encoded.suffix, unix_now() + 300, encoded.bytes)])
        .unwrap();
    let lock = db.lock_for_test();
    let mut request = Box::pin(service.invalidate_cache(CacheInvalidation::All));
    assert!(futures::poll!(&mut request).is_pending());
    drop(request);
    assert!(
        publication(&cache, cache.epoch(), &key, &wire, 300).is_none(),
        "cancelled waiter reopened publication before deletion"
    );
    drop(lock);
    writer.shutdown().await.unwrap();
    assert!(db.load_dns().unwrap().is_empty());
    assert!(publication(&cache, cache.epoch(), &key, &wire, 300).is_some());
}

#[tokio::test]
async fn reserved_invalidation_after_shutdown_reopens_publication() {
    let dir = tempfile::tempdir().unwrap();
    let writer = DnsCachePersister::spawn(test_db(&dir));
    let permit = writer.reserve_invalidation().await.unwrap();
    writer.shutdown().await.unwrap();
    let cache = fresh_cache(8);
    let mut command = None;
    cache.invalidate(
        |_| true,
        |epoch| {
            let fence = Fence::new(&cache, epoch);
            let done = permit.send(PersistInvalidation::All, Some(fence.clone()));
            command = Some((fence, done));
        },
    );
    let (caller, done) = command.unwrap();
    drop(caller);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), done)
            .await
            .unwrap(),
        Err(PersistControlError::Closed)
    );
    let (key, wire, _) = fixture(IngressProfile::Internal, "first");
    assert!(publication(&cache, cache.epoch(), &key, &wire, 300).is_some());
}
