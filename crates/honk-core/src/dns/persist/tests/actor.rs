use std::sync::atomic::Ordering;

use tokio::sync::oneshot;

use super::*;

#[tokio::test]
async fn database_backoff_survives_stale_commands_and_recovers_on_delete() {
    use std::time::Duration;
    let dir = tempfile::tempdir().unwrap();
    let db = test_db(&dir);
    let writer = DnsCachePersister::spawn(db.clone());
    writer.flush().await.unwrap();
    let (keep, wire, _) = fixture(IngressProfile::Internal, "first");
    let (remove, _, _) = fixture(IngressProfile::Internal, "second");
    db.set_query_only_for_test(true);
    enqueue(&writer, keep.clone(), wire.into(), unix_now() + 300);
    tokio::time::sleep(Duration::from_secs(1)).await;
    let count = writer.counters();
    assert!(
        (1..=3).contains(&count.write_attempts),
        "writer did not back off: {count:?}"
    );
    assert_eq!(count.pending, 1);
    for _ in 0..9 {
        assert!(matches!(
            writer
                .reserve_invalidation()
                .await
                .unwrap()
                .send(PersistInvalidation::Keys(vec![remove.clone()]), None)
                .await,
            Err(PersistControlError::Database(_))
        ));
    }
    db.set_query_only_for_test(false);
    for selection in [
        PersistInvalidation::All,
        PersistInvalidation::Keys(vec![remove.clone()]),
    ] {
        let flush = matches!(selection, PersistInvalidation::All);
        let (ack, result) = oneshot::channel();
        writer.counters.queued.fetch_add(1, Ordering::Relaxed);
        writer
            .tx
            .send(Command::Invalidate {
                epoch: 0,
                selection,
                fence: None,
                ack,
            })
            .await
            .unwrap();
        assert_eq!(result.await.unwrap().is_ok(), flush);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        db.load_dns().unwrap().is_empty(),
        "stale epoch reset the retry deadline"
    );
    writer
        .reserve_invalidation()
        .await
        .unwrap()
        .send(PersistInvalidation::Keys(vec![remove]), None)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_millis(300), async {
        while db.load_dns().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("successful invalidation did not reset retry deadline");
    assert_eq!(db.load_dns().unwrap()[0].0, codec::key_suffix(&keep));
    writer.shutdown().await.unwrap();
}
#[tokio::test]
async fn bounded_queue_drops_only_persistence_work_when_saturated() {
    let before = crate::stats::dns_snapshot();
    let dir = tempfile::tempdir().expect("tempdir");
    let db = test_db(&dir);
    let persister = DnsCachePersister::spawn(Arc::clone(&db));
    let service = fresh_cache(8);
    service.set_positive_publication(Some(Box::new(persister.clone())));
    let guard = db.lock_for_test();
    let (key, response, _) = fixture(IngressProfile::Internal, "default");
    enqueue(
        &persister,
        key.clone(),
        response.clone().into(),
        unix_now() + 300,
    );
    while !db.write_attempted_for_test() {
        std::thread::yield_now();
    }
    for _ in 0..(COMMAND_CAPACITY + 1024) {
        enqueue(
            &persister,
            key.clone(),
            response.clone().into(),
            unix_now() + 300,
        );
    }
    publication(&service, service.epoch(), &key, &response, 300).unwrap();
    assert_eq!(persister.counters().dropped_full, 1025);
    assert!(crate::stats::dns_snapshot().delta(before).persistence_drop >= 1);
    assert!(
        service
            .lookup(&key, tokio::time::Instant::now())
            .map(|(a, _)| a.template.wire())
            .is_some()
    );
    drop(guard);
    persister.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn new_epoch_put_queued_before_flush_command_survives_barrier() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = test_db(&dir);
    let persister = DnsCachePersister::spawn(Arc::clone(&db));
    let (old_key, response, _) = fixture(IngressProfile::Internal, "old");
    enqueue(
        &persister,
        old_key,
        response.clone().into(),
        unix_now() + 300,
    );
    let epoch = persister
        .epoch
        .fetch_add(1, Ordering::SeqCst)
        .saturating_add(1);
    let (new_key, _, _) = fixture(IngressProfile::Internal, "new");
    enqueue(
        &persister,
        new_key.clone(),
        response.into(),
        unix_now() + 300,
    );
    let (ack, receive) = oneshot::channel();
    persister.counters.queued.fetch_add(1, Ordering::Relaxed);
    persister
        .tx
        .send(Command::Invalidate {
            epoch,
            selection: PersistInvalidation::All,
            fence: None,
            ack,
        })
        .await
        .expect("flush command");
    receive.await.expect("flush ack").expect("flush succeeds");
    assert_eq!(db.load_dns().expect("rows").len(), 1);
    persister.shutdown().await.expect("shutdown");

    let cache = fresh_cache(8);
    let restart = DnsCachePersister::spawn(db);
    restart
        .restore(cache.clone(), pipeline(600))
        .await
        .expect("restore");
    assert!(
        cache
            .lookup(&new_key, tokio::time::Instant::now())
            .map(|(a, _)| a.template.wire())
            .is_some()
    );
    restart.shutdown().await.expect("restart shutdown");
}

#[tokio::test]
async fn flush_discards_late_old_epoch_and_preserves_new_epoch_put() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = test_db(&dir);
    let persister = DnsCachePersister::spawn(Arc::clone(&db));
    let (old_key, response, _) = fixture(IngressProfile::Internal, "old");
    persister.flush().await.expect("flush");

    persister.counters.queued.fetch_add(1, Ordering::Relaxed);
    persister
        .tx
        .send(Command::Put(Put {
            epoch: 0,
            ..row(old_key, response.clone().into(), unix_now() + 300)
        }))
        .await
        .expect("late old put");
    let (new_key, _, _) = fixture(IngressProfile::Internal, "new");
    enqueue(
        &persister,
        new_key.clone(),
        response.into(),
        unix_now() + 300,
    );
    persister.shutdown().await.expect("shutdown");

    assert_eq!(db.load_dns().expect("rows").len(), 1);
    assert_eq!(persister.counters().old_epoch_discarded, 1);
    let cache = fresh_cache(8);
    let restart = DnsCachePersister::spawn(db);
    assert_eq!(
        restart
            .restore(cache.clone(), pipeline(600))
            .await
            .expect("restore"),
        1
    );
    assert!(
        cache
            .lookup(&new_key, tokio::time::Instant::now())
            .map(|(a, _)| a.template.wire())
            .is_some()
    );
    restart.shutdown().await.expect("restart shutdown");
}

#[tokio::test]
async fn database_write_error_is_nonfatal_and_counted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = test_db(&dir);
    db.set_query_only_for_test(true);
    let persister = DnsCachePersister::spawn(Arc::clone(&db));
    let (key, response, _) = fixture(IngressProfile::Internal, "default");
    enqueue(&persister, key, response.into(), unix_now() + 300);
    let error = persister.shutdown().await.expect_err("final write fails");
    assert!(matches!(error, PersistControlError::Database(_)));
    assert!(persister.counters().db_errors >= 1);
    db.set_query_only_for_test(false);
}

#[tokio::test]
async fn flush_reports_database_clear_failure() {
    let before = crate::stats::dns_snapshot();
    let dir = tempfile::tempdir().expect("tempdir");
    let db = test_db(&dir);
    db.write_dns(vec![("row".into(), unix_now() + 300, vec![1])])
        .unwrap();
    db.set_query_only_for_test(true);
    let persister = DnsCachePersister::spawn(Arc::clone(&db));

    let error = persister
        .flush()
        .await
        .expect_err("flush must report DB error");

    assert!(matches!(error, PersistControlError::Database(_)));
    assert_eq!(persister.counters().db_errors, 1);
    assert!(
        crate::stats::dns_snapshot()
            .delta(before)
            .persistence_flush_failure
            >= 1
    );
    db.set_query_only_for_test(false);
    persister.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn out_of_order_flush_epochs_never_regress_or_strand_new_put() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = test_db(&dir);
    let persister = DnsCachePersister::spawn(Arc::clone(&db));
    persister.epoch.store(2, Ordering::SeqCst);
    let (strong_ack, strong_receive) = oneshot::channel();
    persister.counters.queued.fetch_add(1, Ordering::Relaxed);
    persister
        .tx
        .send(Command::Invalidate {
            selection: PersistInvalidation::All,
            fence: None,
            epoch: 2,
            ack: strong_ack,
        })
        .await
        .expect("strong flush");
    strong_receive
        .await
        .expect("strong ack")
        .expect("strong flush succeeds");
    let (key, response, _) = fixture(IngressProfile::Internal, "epoch-2");
    enqueue(&persister, key.clone(), response.into(), unix_now() + 300);
    let (stale_ack, stale_receive) = oneshot::channel();
    persister.counters.queued.fetch_add(1, Ordering::Relaxed);
    persister
        .tx
        .send(Command::Invalidate {
            selection: PersistInvalidation::All,
            fence: None,
            epoch: 1,
            ack: stale_ack,
        })
        .await
        .expect("stale flush");

    stale_receive
        .await
        .expect("stale ack")
        .expect("stronger barrier subsumes stale flush");
    persister.shutdown().await.expect("shutdown");
    let restart = DnsCachePersister::spawn(db);
    let cache = fresh_cache(8);
    assert_eq!(
        restart
            .restore(cache.clone(), pipeline(600))
            .await
            .expect("restore"),
        1
    );
    assert!(
        cache
            .lookup(&key, tokio::time::Instant::now())
            .map(|(a, _)| a.template.wire())
            .is_some()
    );
    restart.shutdown().await.expect("restart shutdown");
}

#[tokio::test]
async fn same_key_newer_epoch_survives_delayed_older_put_before_flush() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = test_db(&dir);
    let persister = DnsCachePersister::spawn(Arc::clone(&db));
    let (key, newer_response, _) = fixture(IngressProfile::Internal, "same-key");
    let mut older_response = newer_response.clone();
    *older_response.last_mut().expect("response byte") = 99;
    persister.epoch.store(2, Ordering::SeqCst);
    enqueue(
        &persister,
        key.clone(),
        newer_response.clone().into(),
        unix_now() + 300,
    );
    persister.epoch.store(1, Ordering::SeqCst);
    enqueue(
        &persister,
        key.clone(),
        older_response.into(),
        unix_now() + 300,
    );
    persister.flush().await.expect("epoch-2 flush");
    assert_eq!(persister.counters().old_epoch_discarded, 1);
    persister.shutdown().await.expect("shutdown");
    let cache = fresh_cache(8);
    let service = cache.clone();
    let restart = DnsCachePersister::spawn(db);
    let count = restart
        .restore(Arc::clone(&service), pipeline(600))
        .await
        .expect("restore");
    assert_eq!(count, 1);
    let entry = service
        .lookup(&key, tokio::time::Instant::now())
        .map(|(a, _)| a.template.wire())
        .expect("restored response");
    assert_eq!(entry, newer_response);
    restart.shutdown().await.expect("restart shutdown");
}

#[tokio::test]
async fn failing_database_keeps_pending_bounded_and_timer_progressing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = test_db(&dir);
    db.set_query_only_for_test(true);
    let persister = DnsCachePersister::spawn(Arc::clone(&db));
    for index in 0..(COMMAND_CAPACITY * 2) {
        let tag = format!("pending-{index}");
        let (key, response, _) = fixture(IngressProfile::Internal, &tag);
        persister.counters.queued.fetch_add(1, Ordering::Relaxed);
        persister
            .tx
            .send(Command::Put(Put {
                epoch: 0,
                ..row(key, response.into(), unix_now() + 300)
            }))
            .await
            .expect("bounded send");
    }
    let cache = fresh_cache(8);
    persister
        .restore(cache.clone(), pipeline(600))
        .await
        .expect("ordering barrier");
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        while persister.counters().write_attempts == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("periodic write attempt");

    let counters = persister.counters();
    assert_eq!(counters.pending, COMMAND_CAPACITY);
    assert_eq!(counters.dropped_pending_full, COMMAND_CAPACITY as u64);
    assert!(counters.write_attempts > 0);
    assert!(persister.shutdown().await.is_err());
    db.set_query_only_for_test(false);
}

#[tokio::test]
async fn shutdown_performs_final_write_without_periodic_wait() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db = test_db(&dir);
    let persister = DnsCachePersister::spawn(Arc::clone(&db));
    let (key, response, _) = fixture(IngressProfile::Internal, "default");
    enqueue(&persister, key, response.into(), unix_now() + 300);
    persister.shutdown().await.expect("shutdown");
    assert_eq!(db.load_dns().expect("rows").len(), 1);
}

#[tokio::test]
async fn an_encoded_entry_above_the_row_limit_is_dropped_and_its_batch_is_written() {
    const NAME: &str = "dns::persist::tests::actor::an_encoded_entry_above_the_row_limit_is_dropped_and_its_batch_is_written";
    if crate::test_support::run_exact_in_child("HONK_DNS_OVERSIZE_CHILD", NAME) {
        return;
    }
    let before = crate::stats::dns_snapshot();
    let dir = tempfile::tempdir().expect("tempdir");
    let db = test_db(&dir);
    let persister = DnsCachePersister::spawn(Arc::clone(&db));
    let (large, _, _) = fixture(IngressProfile::Internal, "large");
    let (small, response, _) = fixture(IngressProfile::Internal, "small");
    // Under 4 KiB as a response; the key and header push the entry one byte over.
    let overhead = codec::encode(&row(large.clone(), bytes::Bytes::new(), 0))
        .bytes
        .len();
    let oversized = vec![0; worker::MAX_ENTRY_BYTES + 1 - overhead];
    assert!(oversized.len() < worker::MAX_ENTRY_BYTES);
    enqueue(
        &persister,
        large.clone(),
        vec![0; worker::MAX_ENTRY_BYTES + 1].into(),
        unix_now() + 300,
    );
    enqueue(&persister, large, oversized.into(), unix_now() + 300);
    enqueue(&persister, small.clone(), response.into(), unix_now() + 300);
    persister.shutdown().await.expect("shutdown");

    let counters = persister.counters();
    assert_eq!(
        (counters.oversize, counters.written, counters.db_errors),
        (2, 1, 0)
    );
    assert_eq!(
        crate::stats::dns_snapshot().delta(before).persistence_drop,
        2
    );
    let rows = db.load_dns().expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, codec::key_suffix(&small));
}

#[tokio::test]
async fn a_response_above_the_row_limit_never_enters_the_queue() {
    let dir = tempfile::tempdir().expect("tempdir");
    let persister = DnsCachePersister::spawn(test_db(&dir));
    persister.shutdown().await.expect("shutdown");
    let (key, _, _) = fixture(IngressProfile::Internal, "large");
    enqueue(
        &persister,
        key,
        vec![0; worker::MAX_ENTRY_BYTES + 1].into(),
        unix_now() + 300,
    );
    let counters = persister.counters();
    assert_eq!((counters.oversize, counters.dropped_closed), (1, 0));
}

#[tokio::test]
async fn a_batch_over_the_page_budget_is_counted_as_skipped_not_written() {
    let dir = tempfile::tempdir().expect("tempdir");
    // A budget of 64 pages, filled one entry at a time until one is refused.
    let state = Arc::new(crate::state::StateDb::open_for_test(dir.path(), 6144 + 64));
    let db = Arc::new(CacheDb::open(state).expect("cache"));
    let persister = DnsCachePersister::spawn(Arc::clone(&db));
    let response = vec![0; 3900];
    for index in 0..200 {
        let (key, _, _) = fixture(IngressProfile::Internal, &format!("u{index}"));
        enqueue(&persister, key, response.clone().into(), unix_now() + 300);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let counters = persister.counters();
            if counters.written + counters.budget_skipped > index {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "entry {index} was not handled"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        if persister.counters().budget_skipped > 0 {
            break;
        }
    }
    persister.shutdown().await.expect("shutdown");
    let counters = persister.counters();
    assert_eq!(counters.budget_skipped, 1);
    assert!(counters.written > 0);
    assert_eq!(db.load_dns().expect("rows").len() as u64, counters.written);
}

#[tokio::test]
async fn idle_worker_parks_at_zero_hz_and_flushes_put_on_interval() {
    use std::time::Duration;
    let dir = tempfile::tempdir().expect("tempdir");
    let db = test_db(&dir);
    let persister = DnsCachePersister::spawn(Arc::clone(&db));

    let timed_parks = || persister.counters.timed_parks.load(Ordering::Relaxed);
    persister.flush().await.expect("worker started");
    tokio::time::sleep(Duration::from_millis(260)).await;
    assert_eq!(timed_parks(), 0, "idle worker armed a timer");

    let (key, response, _) = fixture(IngressProfile::Internal, "idle-test");
    enqueue(&persister, key, response.into(), unix_now() + 300);
    tokio::time::timeout(Duration::from_secs(2), async {
        while persister.counters().written == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("pending Put was not automatically flushed on FLUSH_INTERVAL");
    assert_eq!(db.load_dns().expect("rows").len(), 1);

    let after_flush = timed_parks();
    tokio::time::sleep(Duration::from_millis(260)).await;
    assert_eq!(timed_parks(), after_flush, "drained worker rearmed a timer");
    persister.shutdown().await.expect("shutdown");
}
