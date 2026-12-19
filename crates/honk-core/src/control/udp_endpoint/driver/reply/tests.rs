use super::*;
use crate::control::netstack::{PacketOwner, PacketScope};
use crate::control::udp_endpoint::tests::burst::{self, Batch, DST, Reads, local};

const OTHER: SocketAddr = local(54);
const WRONG: SocketAddr = local(55);

// Fill the first two tiers without contributing a packet to the expected output.
fn warmup() -> [Batch; 2] {
    [(true, vec![WRONG]), (true, vec![WRONG; 4])]
}

#[derive(Debug)]
struct Replies(PacketScope);
impl UdpReplySocketFactory for Replies {
    fn uses_fd(&self) -> bool {
        false
    }
    fn create(
        &self,
        _: ScopeId,
        source: SocketAddr,
        _: Option<&SourceWork>,
    ) -> io::Result<ReplySocketFd> {
        Ok(ReplySocketFd::Packet(self.0.datagram_sender(source)))
    }
}

struct Flow {
    pool: Arc<UdpEndpointPool>,
    scope: PacketScope,
    _owner: PacketOwner,
    transport: Arc<Reads>,
    endpoint: Arc<UdpEndpoint>,
    tracker: Arc<OutboundTracker>,
}
impl Flow {
    fn full_batches(n: usize, more: bool) -> Self {
        let reads = (1..=n).map(|i| (i < n || more, vec![DST; 16]));
        Self::new(1500, 8, true, warmup().into_iter().chain(reads))
    }

    fn new(mtu: u32, bulk: usize, uso: bool, batches: impl IntoIterator<Item = Batch>) -> Self {
        let (scope, owner, root) = burst::scope(mtu, bulk, uso);
        let pool = UdpEndpointPool::with_packet_reply_factory(
            (2, None),
            Arc::new(Replies(scope.clone())),
            root,
        )
        .unwrap();
        let transport = Reads::scripted(batches);
        let endpoint = Arc::new(UdpEndpoint::new(transport.clone(), DST, uuid::Uuid::nil()));
        Self {
            pool: Arc::new(pool),
            scope,
            _owner: owner,
            transport,
            endpoint,
            tracker: Arc::new(OutboundTracker::new()),
        }
    }
    async fn run(&self) -> io::Result<()> {
        receive_loop(
            self.endpoint.clone(),
            None,
            Arc::new(
                self.pool
                    .create_reply_socket(self.scope.scope(), DST, None)?,
            ),
            self.pool.clone(),
            "192.0.2.1:5000".parse().unwrap(),
            DST,
            Arc::new(honk_outbound::alive::AliveDialerSet::new()),
            Arc::new(StatsManager::new()),
            self.tracker.clone(),
        )
        .await
    }
    fn accounted(&self, packets: u64, n: u64) {
        assert_eq!(self.endpoint.reply_epoch.load(Ordering::Acquire), packets);
        assert_eq!(self.endpoint.download.load(Ordering::Acquire), n);
        assert_eq!(self.tracker.rx_bytes.load(Ordering::Acquire), n);
    }
    async fn frame(&self, source: SocketAddr, data: &[u8]) {
        let frame = tokio::time::timeout(Duration::from_secs(1), self.scope.next_output())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&frame.packet()[20..22], &source.port().to_be_bytes());
        assert_eq!(&frame.packet()[28..], data, "one frame per accepted run");
        frame.release();
    }
}

#[tokio::test]
async fn private_reply_batches_split_at_peer_drop_and_error() {
    let v6 = "[::1]:56".parse().unwrap();
    let peers = vec![
        DST, DST, OTHER, OTHER, WRONG, OTHER, OTHER, DST, DST, v6, DST,
    ];
    let f = Flow::new(1500, 16, true, warmup().into_iter().chain([(false, peers)]));
    f.endpoint.record_pending_reply_peer(OTHER);
    f.endpoint.record_pending_reply_peer(v6);
    let err = f.run().await.unwrap_err();
    assert!(is_local_reply_error(&err));
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(*f.transport.widths.lock(), [1, 4, 16]);
    f.frame(DST, &[0, 1]).await;
    f.frame(OTHER, &[2, 3]).await;
    f.frame(OTHER, &[5, 6]).await;
    f.frame(DST, &[7, 8]).await;
    f.accounted(8, 8);
    assert_eq!(f.pool.live_cap.as_ref().unwrap().used(), 0);
}

#[tokio::test(start_paused = true)]
async fn private_reply_growth_needs_full_backlogged_funded_batches() {
    for tight in [false, true] {
        let mut batches = vec![(false, vec![DST]), (true, vec![DST])];
        if !tight {
            batches.extend([
                (true, vec![DST; 2]),
                (false, vec![DST; 4]),
                (true, vec![DST; 4]),
            ]);
        }
        let f = Flow::new(1500, 8, true, batches);
        let cap = f.pool.live_cap.as_ref().unwrap();
        let _held = tight.then(|| cap.reserve(cap.limit()).unwrap());
        let before = (f.scope.budget().used(), cap.used());
        let start = tokio::time::Instant::now();
        assert!(is_reply_idle_timeout(&f.run().await.unwrap_err()));
        assert_eq!(tokio::time::Instant::now() - start, REPLY_IDLE_TIMEOUT);
        let widths = if tight {
            &[1, 1, 1][..]
        } else {
            &[1, 1, 4, 4, 4, 16][..]
        };
        assert_eq!(*f.transport.widths.lock(), widths);
        assert_eq!((f.scope.budget().used(), cap.used()), before);
    }
}

#[tokio::test]
async fn private_reply_retirement_keeps_only_the_published_prefix() {
    let f = Flow::new(
        1500,
        1,
        false,
        [(true, vec![WRONG]), (false, vec![DST, DST, DST])],
    );
    let mut receiver = std::pin::pin!(f.run());
    assert!(futures::poll!(&mut receiver).is_pending());
    f.accounted(1, 1);
    f.endpoint.kill(false);
    f.frame(DST, &[0]).await;
    receiver.await.unwrap();
    f.accounted(1, 1);
    assert!(futures::poll!(std::pin::pin!(f.scope.next_output())).is_pending());
}

#[tokio::test(start_paused = true)]
async fn private_domain_projects_only_validated_peers() {
    let foreign = "[::1]:54".parse().unwrap();
    let mut f = Flow::new(
        1500,
        4,
        true,
        [(true, vec![WRONG]), (false, vec![DST, foreign, WRONG, DST])],
    );
    Arc::get_mut(&mut f.endpoint).unwrap().target_is_domain = true;
    f.endpoint.record_pending_reply_peer(foreign);
    assert!(is_reply_idle_timeout(&f.run().await.unwrap_err()));
    f.frame(DST, &[0, 1]).await;
    f.frame(DST, &[3]).await;
    f.accounted(3, 3);
    assert!(f.pool.foreign_replies.cached().is_empty());
}

#[tokio::test(start_paused = true)]
async fn private_burst_reaches_uso_limit_and_keeps_partial_read_pinned() {
    let f = Flow::full_batches(6, true);
    f.transport.partial.store(true, Ordering::Relaxed);
    let cap = f.pool.live_cap.as_ref().unwrap();
    let mut receiver = std::pin::pin!(f.run());
    assert!(futures::poll!(&mut receiver).is_pending());
    assert_eq!(cap.used(), 15 * budget::SLOT_BYTES + budget::RECEIVE_BYTES);
    f.accounted(96, 96);
    let data: Vec<_> = (0..16u8).cycle().take(honk_netstack::MAX_USO_TX).collect();
    f.frame(DST, &data).await;
    f.frame(DST, &data[..32]).await;
    assert_eq!(f.transport.widths.lock().len(), 9);
    f.transport.resume.notify_one();
    assert!(futures::poll!(&mut receiver).is_pending());
    f.frame(DST, &[99]).await;
    assert_eq!(
        f.transport.widths.lock().len(),
        10,
        "header read was restarted"
    );
    f.accounted(97, 97);
    assert!(is_reply_idle_timeout(&receiver.await.unwrap_err()));
    assert_eq!(cap.used(), 0);
}

#[tokio::test(start_paused = true)]
async fn private_burst_flushes_before_peer_size_jumbo_error_and_no_backlog() {
    let mut batches = Vec::from(warmup());
    let mut sizes = vec![1; 5];
    for (peer, size, more) in [
        (OTHER, 1, true),
        (DST, 2, true),
        (DST, 3000, true),
        (DST, 1, false),
        (DST, 0, true),
    ] {
        batches.extend([(true, vec![DST; 16]), (more, vec![DST, peer])]);
        sizes.extend([1; 17]);
        sizes.push(size);
    }
    let f = Flow::new(4096, 16, true, batches);
    f.endpoint.record_pending_reply_peer(OTHER);
    *f.transport.sizes.lock() = sizes.into();
    assert_eq!(f.run().await.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    let mut data: Vec<_> = (0..16u8).collect();
    data.push(0);
    for (peer, bytes) in [(OTHER, &[1][..]), (DST, &[1, 1]), (DST, &[1; 3000])] {
        f.frame(DST, &data).await;
        f.frame(peer, bytes).await;
    }
    f.frame(DST, &[data.as_slice(), &[1]].concat()).await;
    f.frame(DST, &data).await;
    f.accounted(89, 3089);
}

#[tokio::test(start_paused = true)]
async fn private_burst_carries_the_tail_after_the_uso_byte_limit() {
    let f = Flow::full_batches(6, false);
    f.transport.sizes.lock().extend([1200; 101]);
    assert!(is_reply_idle_timeout(&f.run().await.unwrap_err()));
    let packets: Vec<_> = (0..96).flat_map(|i| [i % 16; 1200]).collect();
    let (first, second) = packets.split_at(54 * 1200);
    f.frame(DST, first).await;
    f.frame(DST, second).await;
    f.accounted(96, 96 * 1200);
}

#[tokio::test(start_paused = true)]
async fn private_optimistic_hint_flushes_on_pending() {
    let f = Flow::full_batches(2, false);
    f.transport.optimistic.store(true, Ordering::Relaxed);
    let mut receiver = std::pin::pin!(f.run());
    assert!(futures::poll!(&mut receiver).is_pending());
    assert_eq!(*f.transport.widths.lock(), [1, 4, 16, 16, 16]);
    f.transport.assert_optimistic_probes();
    f.frame(DST, &(0..16u8).cycle().take(32).collect::<Vec<_>>())
        .await;
    f.accounted(32, 32);
}

#[tokio::test]
async fn private_burst_needs_uso_for_the_client_family() {
    for uso4 in [false, true] {
        let f = Flow::new(1500, 1, uso4, []);
        let socket = f
            .pool
            .create_reply_socket(f.scope.scope(), DST, None)
            .unwrap();
        for client in [local(5000), "[::1]:5000".parse().unwrap()] {
            let mut burst = source::ReplyBurst::default();
            assert_eq!(
                burst.start(&f.pool, &socket, client, DST, &[b"x"], || ()),
                uso4 && client.is_ipv4()
            );
        }
    }
}
