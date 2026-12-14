use super::*;

impl Fixture {
    pub(super) async fn install_group(
        &self,
        index: usize,
        name: &str,
    ) -> (Arc<UdpEndpoint>, Arc<OutboundTracker>) {
        let tracker = self
            .stats
            .outbound_tracker(name, crate::stats::OutboundKind::Group);
        let (client, target) = (self.client(), self.target(index));
        let mut lease = self.reserve(client, target, b"first");
        let reply = Arc::new(
            self.pool
                .create_reply_socket(ScopeId::HOST, target, None)
                .unwrap(),
        );
        let endpoint = Arc::new(UdpEndpoint::new_source_scored(
            self.attach(client, target, None).await,
            target,
            None,
            reply.clone(),
            tracker.clone(),
            self.node.id,
            self.family,
            None,
        ));
        let mut driver = self.pool.spawn_driver(
            ScopeId::HOST,
            client,
            target,
            lease.generation(),
            lease.decision_token(),
            endpoint.clone(),
            lease.take_queue_receiver().unwrap(),
            reply,
            self.alive.clone(),
            self.stats.clone(),
            tracker.clone(),
        );
        driver.wait_ready().await.unwrap();
        assert!(lease.commit_ready(endpoint.clone()));
        driver.start(lease.take_first().unwrap()).unwrap();
        assert!(driver.confirm_first_send(&tracker).await.unwrap());
        (endpoint, tracker)
    }
}

#[tokio::test]
async fn foreign_reply_tracks_only_live_groups_and_skips_overflow() {
    let f = Fixture::new(false, 32).await;
    let (a, ta) = f.install_group(0, "A").await;
    let (b, tb) = f.install_group(1, "B").await;
    let transport = f.transport();
    let foreign = f.target(2);
    let reply = || async {
        transport.reply(foreign, b"x");
        assert_eq!(received(&f.client).await, (b"x".to_vec(), foreign));
    };
    let bytes = || (ta.snapshot().rx_bytes, tb.snapshot().rx_bytes);
    reply().await;
    assert_eq!(bytes(), (0, 1));
    f.enqueue(f.client(), f.target(0), b"latest");
    transport.wait_sent(3).await;
    reply().await;
    assert_eq!(bytes(), (1, 1));
    let slots = Arc::new(Semaphore::new(16));
    let mut views = Vec::new();
    for i in 0..16 {
        let target = SocketAddr::from(([127, 0, 0, 1], 1000 + i));
        let tracker = if i == 0 {
            ta.clone()
        } else {
            f.stats
                .outbound_tracker(&format!("extra-{i}"), crate::stats::OutboundKind::Group)
        };
        let view = UdpEndpoint::new_source_scored(
            f.attach(f.client(), target, None).await,
            target,
            None,
            a.source_reply_socket().clone(),
            tracker,
            f.node.id,
            f.family,
            None,
        );
        assert!(view.commit_source_binding(slots.clone().try_acquire_owned().unwrap()));
        views.push(view);
    }
    reply().await;
    assert_eq!(
        f.stats.snapshot().values().map(|s| s.rx_bytes).sum::<u64>(),
        2,
        "ambiguous foreign reply was charged"
    );
    let overflow = views.pop().unwrap();
    overflow.kill(false);
    drop(overflow);
    drop(views);
    f.enqueue(f.client(), f.target(0), b"again");
    transport.wait_sent(4).await;
    reply().await;
    assert_eq!(bytes(), (2, 1));
    a.kill(false);
    reply().await;
    assert_eq!(bytes(), (2, 2));
    assert!(!f.stats.snapshot().contains_key(&f.node.name));
    drop((a, b, transport));
    f.shutdown().await;
}
