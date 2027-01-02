use super::*;

impl Fixture {
    async fn send_from(&self, index: usize, bytes: &[u8], mapping: SocketAddr) {
        self.targets[index].send_to(bytes, mapping).await.unwrap();
    }

    async fn replacement_flow(
        &self,
        index: usize,
        payload: &[u8],
    ) -> (
        Arc<OutboundRuntimeRegistry>,
        Arc<UdpEndpoint>,
        UdpDriverHandle,
    ) {
        let replacement = Arc::new(
            OutboundRuntimeRegistry::build(std::slice::from_ref(&self.peer.node)).unwrap(),
        );
        let runtime = replacement.get(&self.peer.node.id).unwrap();
        let target = self.target(index);
        let lease = self.reserve(ScopeId::HOST, self.client(), target, payload);
        let attachment = self
            .pool
            .prepare_source(
                ScopeId::HOST,
                &honk_outbound::proxy::ProxyRegistry::default_resolver().unwrap(),
                Arc::clone(&replacement),
                runtime,
                self.client(),
                self.path,
                None,
                target,
                None,
                TEST_TIMEOUT,
                Arc::clone(&self.alive),
                Arc::clone(&self.stats),
                self.family,
                false,
                None,
            )
            .await
            .unwrap()
            .commit(&self.pool)
            .await
            .unwrap();
        let (new_runtime, mut driver) = self
            .install(lease, attachment, self.client(), target, target)
            .await;
        driver.wait_first_ack().await.unwrap();
        (replacement, new_runtime, driver)
    }
}

fn association(p: &QuicUdpPacket) -> (u64, u32) {
    (p.connection, p.session)
}

#[tokio::test]
async fn quic_source_reuses_one_association_across_targets() {
    for mode in MODES {
        for ipv6 in [false, true] {
            let mut f = Fixture::new(mode, ipv6).await;
            let (a, b, c) = (f.target(0), f.target(1), f.target(2));
            let lease_a = f.reserve(ScopeId::HOST, f.client(), a, b"to-a");
            let lease_b = f.reserve(ScopeId::HOST, f.client(), b, b"to-b");
            let (pa, pb) = tokio::join!(
                f.prepare(ScopeId::HOST, f.client(), a, None, false),
                f.prepare(ScopeId::HOST, f.client(), b, None, false)
            );
            let (aa, ab) = tokio::join!(pa.commit(&f.pool), pb.commit(&f.pool));
            let (ea, mut da) = f.install(lease_a, aa.unwrap(), f.client(), a, a).await;
            let (eb, mut db) = f.install(lease_b, ab.unwrap(), f.client(), b, b).await;
            da.wait_first_ack().await.unwrap();
            db.wait_first_ack().await.unwrap();
            let first = f.packet().await;
            let second = f.packet().await;
            assert_eq!(
                (first.connection, first.session, first.mapping),
                (second.connection, second.session, second.mapping)
            );
            assert_ne!(first.target, second.target);
            assert_eq!(
                received(&f.targets[0]).await,
                (b"to-a".to_vec(), first.mapping)
            );
            assert_eq!(
                received(&f.targets[1]).await,
                (b"to-b".to_vec(), first.mapping)
            );
            // C is the first inbound packet, before either contacted target responds.
            f.send_from(2, b"never-contacted-c", first.mapping).await;
            assert_eq!(
                received(&f.client).await,
                (b"never-contacted-c".to_vec(), c)
            );
            assert!(!ea.has_reply() && !eb.has_reply());
            assert_eq!(ea.download.load(Ordering::Relaxed), 0);
            assert_eq!(eb.download.load(Ordering::Relaxed), 0);
            assert_eq!(
                f.score
                    .score_verification_for_network("score", SelectionNetwork::Udp)
                    .unwrap()
                    .1
                    .state,
                ScoreVerificationState::Provisional
            );
            assert!(
                !f.pool.endpoints.contains_key(&EndpointKey::new(
                    ScopeId::HOST,
                    f.client(),
                    c,
                    None,
                )),
                "foreign replies cannot create flow authority"
            );
            for (index, payload) in [(0, b"reply-a".as_slice()), (1, b"reply-b".as_slice())] {
                f.send_from(index, payload, first.mapping).await;
                assert_eq!(
                    received(&f.client).await,
                    (payload.to_vec(), f.target(index))
                );
            }
            assert!(ea.has_reply() && eb.has_reply());
            assert_eq!(ea.download.load(Ordering::Relaxed), 7);
            assert_eq!(eb.download.load(Ordering::Relaxed), 7);
            drop((ea, eb));
            f.shutdown().await;
        }
    }
}

#[tokio::test]
async fn quic_source_partitions_clients_runtimes_and_rewrites() {
    for mode in MODES {
        let mut f = Fixture::new(mode, false).await;
        let first_endpoint = f.flow(0, b"base").await;
        let first = f.packet().await;
        let second_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = second_client.local_addr().unwrap();
        let target = f.target(0);
        let lease = f.reserve(ScopeId::HOST, client, target, b"other-client");
        let attachment = f
            .prepare(ScopeId::HOST, client, target, None, false)
            .await
            .commit(&f.pool)
            .await
            .unwrap();
        let (other, mut driver) = f.install(lease, attachment, client, target, target).await;
        driver.wait_first_ack().await.unwrap();
        let second = f.packet().await;
        assert_ne!(association(&first), association(&second));
        assert_ne!(first.mapping, second.mapping);
        f.send_from(2, b"only-client-two", second.mapping).await;
        assert_eq!(
            received(&second_client).await,
            (b"only-client-two".to_vec(), f.target(2))
        );
        no_reply(&f.client).await;

        let (replacement, new_runtime, _driver) = f.replacement_flow(1, b"other-runtime").await;
        let third = f.packet().await;
        assert_ne!(association(&first), association(&third));
        assert_ne!(first.mapping, third.mapping);

        let mut rewritten = Vec::new();
        for index in [3, 4] {
            let original = f.target(index);
            let lease = f.reserve(ScopeId::HOST, f.client(), original, b"rewritten");
            let attachment = f
                .prepare(ScopeId::HOST, f.client(), target, Some(original), false)
                .await
                .commit(&f.pool)
                .await
                .unwrap();
            let (endpoint, mut driver) = f
                .install(lease, attachment, f.client(), target, original)
                .await;
            driver.wait_first_ack().await.unwrap();
            let packet = f.packet().await;
            assert_ne!(association(&first), association(&packet));
            if let Some(previous) = rewritten.last() {
                assert_ne!(association(previous), association(&packet));
            }
            f.send_from(2, b"projected", packet.mapping).await;
            assert_eq!(received(&f.client).await, (b"projected".to_vec(), original));
            f.pool.remove(ScopeId::HOST, f.client(), original);
            f.send_from(2, b"no-foreign-rewrite", packet.mapping).await;
            no_reply(&f.client).await;
            rewritten.push(packet);
            drop(endpoint);
        }
        drop((first_endpoint, other, new_runtime));
        assert!(f.pool.shutdown().await.joined);
        replacement.shutdown().await;
        f.shutdown().await;
    }
}

#[tokio::test]
async fn quic_source_foreign_reply_requires_vacant_live_scope() {
    for mode in MODES {
        let mut f = Fixture::new(mode, false).await;
        let a = f.flow(0, b"a").await;
        let packet = f.packet().await;
        let b = f.flow(1, b"b").await;
        f.packet().await;
        let (removed_tx, mut removed_rx) = mpsc::channel(16);
        f.pool.set_remove_sink(removed_tx);
        let initializing = f.reserve(ScopeId::HOST, f.client(), f.target(2), b"initializing");
        f.send_from(2, b"blocked-initializing", packet.mapping)
            .await;
        no_reply(&f.client).await;
        drop(initializing);
        let target = f.target(3);
        let (replacement, other, _driver) = f.replacement_flow(3, b"different-owner").await;
        let other_packet = f.packet().await;
        f.send_from(3, b"wrong-owner", packet.mapping).await;
        no_reply(&f.client).await;
        f.send_from(3, b"correct-owner", other_packet.mapping).await;
        assert_eq!(
            received(&f.client).await,
            (b"correct-owner".to_vec(), target)
        );
        f.peer
            .reply(&packet, "[::1]:32123".parse().unwrap(), b"wrong-family")
            .await
            .unwrap();
        no_reply(&f.client).await;
        f.pool.remove(ScopeId::HOST, f.client(), f.target(0));
        f.send_from(0, b"retiring", packet.mapping).await;
        no_reply(&f.client).await;
        drop(a);
        loop {
            let removed = tokio::time::timeout(TEST_TIMEOUT, removed_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert!(f.pool.wait_removal_io(&removed).await);
            assert!(f.pool.complete_removal(
                removed.scope,
                removed.client,
                removed.dst,
                removed.owner,
                removed.generation,
                removed.packet_lineage,
            ));
            if removed.dst == f.target(0) {
                break;
            }
        }
        f.send_from(0, b"retired", packet.mapping).await;
        no_reply(&f.client).await;
        f.send_from(1, b"sibling-lives", packet.mapping).await;
        assert_eq!(
            received(&f.client).await,
            (b"sibling-lives".to_vec(), f.target(1))
        );
        assert!(b.has_reply());
        drop((b, other));
        let pool = Arc::clone(&f.pool);
        let removals = tokio::spawn(async move {
            while let Some(removed) = removed_rx.recv().await {
                assert!(pool.wait_removal_io(&removed).await);
                assert!(pool.complete_removal(
                    removed.scope,
                    removed.client,
                    removed.dst,
                    removed.owner,
                    removed.generation,
                    removed.packet_lineage,
                ));
            }
        });
        assert!(f.pool.shutdown().await.joined);
        removals.await.unwrap();
        replacement.shutdown().await;
        f.generation.shutdown().await;
        f.peer.close().await.unwrap();
    }
}

#[tokio::test]
async fn quic_source_preparation_publishes_only_winner() {
    for mode in MODES {
        let mut f = Fixture::new(mode, false).await;
        let a = f.target(0);
        let b = f.target(1);
        let outer = Arc::new(honk_outbound::runtime::TaskOwner::production());
        let (winner, loser) = {
            let operation = std::pin::pin!(async {
                tokio::join!(
                    f.prepare(ScopeId::HOST, f.client(), a, None, true),
                    f.prepare(ScopeId::HOST, f.client(), b, None, true)
                )
            });
            outer.task_scope().scope(operation).await
        };
        assert!(f.pool.sources.is_empty(), "uncommitted source published");
        assert!(
            tokio::time::timeout(SHORT_WAIT, f.peer.packets.recv())
                .await
                .is_err(),
            "preparation sent application bytes"
        );
        drop(loser);
        let loser_connection = tokio::time::timeout(TEST_TIMEOUT, f.peer.closed.recv())
            .await
            .expect("losing preparation did not close its detached carrier")
            .unwrap();
        let attachment = winner.commit(&f.pool).await.unwrap();
        let lease = f.reserve(ScopeId::HOST, f.client(), a, b"winner");
        let (endpoint, mut driver) = f.install(lease, attachment, f.client(), a, a).await;
        driver.wait_first_ack().await.unwrap();
        let first = f.packet().await;
        assert_ne!(
            first.connection, loser_connection,
            "winner reused losing carrier"
        );
        assert_eq!(first.payload, b"winner");
        let sibling = f.flow(1, b"reused-winner").await;
        let second = f.packet().await;
        assert_eq!(
            (first.connection, first.session, first.mapping),
            (second.connection, second.session, second.mapping)
        );
        assert!(
            tokio::time::timeout(SHORT_WAIT, f.peer.packets.recv())
                .await
                .is_err(),
            "loser leaked or replayed application bytes"
        );
        f.send_from(2, b"winner-c", first.mapping).await;
        assert_eq!(
            received(&f.client).await,
            (b"winner-c".to_vec(), f.target(2))
        );
        drop((endpoint, sibling));
        outer.close().await;
        first.carrier.close(0, b"force authoritative reconnect");
        tokio::time::timeout(TEST_TIMEOUT, async {
            while !f.pool.sources.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("closed carrier retained source ownership");
        let reconnected = f.flow(3, b"authoritative-reconnect").await;
        let replacement = f.packet().await;
        assert_ne!(replacement.connection, first.connection);
        assert_eq!(replacement.payload, b"authoritative-reconnect");
        assert_eq!(
            received(&f.targets[3]).await,
            (replacement.payload, replacement.mapping)
        );
        drop(reconnected);
        f.shutdown().await;
    }
}
