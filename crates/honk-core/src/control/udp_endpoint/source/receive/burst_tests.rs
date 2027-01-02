use super::*;
use crate::control::netstack::{PacketOwner, PacketScope};
use crate::control::udp_endpoint::tests::{
    burst::{self, Reads},
    reserve_lease,
};
use honk_config::node::{Node, OutboundConfig};
use honk_netstack::MAX_USO_TX;

const PEER: SocketAddr = burst::local(1234);

struct Tun {
    pool: Arc<UdpEndpointPool>,
    scope: PacketScope,
    _device: PacketOwner,
    owner: Arc<SourceOwner>,
    reads: Arc<Reads>,
}

impl Tun {
    async fn new(optimistic: bool, bulk: usize, uso: bool) -> (Self, Arc<UdpEndpoint>) {
        let count = 5 + if optimistic { 32 } else { MAX_USO_TX };
        let reads = Reads::numbered(PEER, count, optimistic);
        let (scope, device, memory) = burst::scope(1500, bulk, uso);
        let pool = Arc::new(
            UdpEndpointPool::with_packet_reply_factory(
                (4, None),
                Arc::new(SystemUdpReplySocketFactory),
                memory,
            )
            .unwrap(),
        );
        let mut node = Node {
            name: "burst".into(),
            address: "127.0.0.1:1080".into(),
            host: "127.0.0.1".into(),
            port: 1080,
            outbound: OutboundConfig::Socks5(Default::default()),
            ..Default::default()
        };
        node.id = node.derive_id();
        let runtime = NodeRuntime::try_ephemeral(&node).unwrap();
        let client = "192.0.2.1:5000".parse().unwrap();
        let attachment = SourcePreparation::Fresh {
            scope: SourceScope::new(
                scope.scope(),
                &runtime,
                client,
                SharedSourceKey::Shared,
                None,
                None,
            ),
            prepared: SourceCarrier::Tokio(PreparedUdpTransport::ready(reads.clone())),
            source_permit: pool.source_slots.clone().try_acquire_owned().unwrap(),
            packet_source: None,
            runtime,
            alive_set: Arc::new(honk_outbound::alive::AliveDialerSet::new()),
            stats: Arc::new(StatsManager::new()),
            node_id: node.id,
            health_family: honk_outbound::alive::IpVersion::V4,
            evidence: None,
        }
        .commit(&pool)
        .await
        .unwrap();
        let tun = Self {
            pool,
            scope,
            _device: device,
            reads,
            owner: attachment.owner(),
        };
        let view = tun.view(PEER, attachment);
        (tun, view)
    }

    fn view(&self, peer: SocketAddr, attachment: SourceAttachment) -> Arc<UdpEndpoint> {
        let scope = self.scope.scope();
        let owner = &self.owner;
        let mut lease = reserve_lease(
            &self.pool,
            &owner.stats,
            scope,
            owner.scope.client,
            peer,
            b"init",
        );
        assert!(lease.bind_selected(owner.node_id, None));
        let endpoint = Arc::new(UdpEndpoint::new_source_scored(
            attachment,
            peer,
            None,
            Arc::new(ReplySocket {
                scope,
                packet_source: None,
                socket: ReplySocketFd::Packet(self.scope.datagram_sender(peer)),
                _permit: None,
            }),
            Arc::new(OutboundTracker::new()),
            owner.node_id,
            owner.health_family,
            None,
        ));
        assert!(lease.commit_ready(endpoint.clone()));
        endpoint
    }

    async fn frame(&self, data: &[u8]) {
        let frame = tokio::time::timeout(Duration::from_secs(2), self.scope.next_output())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&frame.packet()[28..], data);
        frame.release();
    }
}

async fn shared_burst(optimistic: bool, count: u8) {
    let (tun, view) = Tun::new(optimistic, 8, true).await;
    tun.owner.begin_receive();
    tun.frame(&[0]).await;
    tun.frame(&[1, 2, 3, 4]).await;
    tun.frame(&(5..5 + count).collect::<Vec<_>>()).await;
    assert_eq!(
        view.reply_epoch.load(Ordering::Acquire),
        u64::from(5 + count)
    );
    if optimistic {
        tun.reads.assert_optimistic_probes();
    }
    assert!(tun.pool.shutdown().await.joined);
}

#[tokio::test]
async fn shared_burst_coalesces_four_native_reads_after_tier_growth() {
    shared_burst(false, MAX_USO_TX as u8).await;
}

#[tokio::test]
async fn shared_optimistic_hint_flushes_on_pending() {
    shared_burst(true, 32).await;
}

async fn retired_burst(replace: bool) {
    let (tun, old) = Tun::new(false, 8, true).await;
    let owner = &tun.owner;
    let sibling = tun.view("127.0.0.1:2345".parse().unwrap(), owner.attach().unwrap());
    let mut pipe = SourceReplyPipeline::new(owner);
    let mut burst = Burst::default();
    let read = |bytes: [u8; 2]| {
        bytes.map(|byte| DatagramSlot {
            wire: Box::new([byte]),
            packet: Ok(Some((0..1, PEER))),
        })
    };
    deliver(&tun.pool, &mut pipe, &mut read([1, 2]), &mut burst, true)
        .await
        .unwrap();
    assert!(burst.pending());
    tun.pool.remove(tun.scope.scope(), owner.scope.client, PEER);
    assert!(old.dead.load(Ordering::Acquire) && owner.is_ready());
    let notified = old.reply_notify.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    if replace {
        let new = tun.view(PEER, owner.attach().unwrap());
        deliver(&tun.pool, &mut pipe, &mut read([3, 4]), &mut burst, true)
            .await
            .unwrap();
        assert!(burst.pending());
        flush(&tun.pool, &mut pipe, &mut burst).await;
        tun.frame(&[3, 4]).await;
        assert_eq!(new.download.load(Ordering::Acquire), 2);
        assert_eq!(new.reply_epoch.load(Ordering::Acquire), 2);
    } else {
        flush(&tun.pool, &mut pipe, &mut burst).await;
        assert!(!owner.has_reply.load(Ordering::Acquire));
    }
    assert!(!burst.pending());
    assert!(futures::poll!(notified).is_pending());
    assert!(futures::poll!(std::pin::pin!(tun.scope.next_output())).is_pending());
    assert_eq!(old.download.load(Ordering::Acquire), 0);
    assert_eq!(old.reply_epoch.load(Ordering::Acquire), 0);
    assert!(!sibling.has_reply());
    assert!(tun.pool.shutdown().await.joined);
}

#[tokio::test]
async fn shared_burst_discards_retired_view_on_flush() {
    retired_burst(false).await;
}

#[tokio::test]
async fn shared_burst_reclassifies_new_read_after_tuple_reuse() {
    retired_burst(true).await;
}

#[tokio::test(start_paused = true)]
async fn shared_burst_without_uso_keeps_a_timeout_per_read() {
    let (tun, view) = Tun::new(false, 1, false).await;
    tun.owner.begin_receive();
    // After the 1 + 4 warmup, each 16-packet read fits in 5 s but four do not.
    for i in 0..69 {
        tokio::time::advance(Duration::from_millis(100)).await;
        tun.frame(&[i]).await;
    }
    assert_eq!(view.reply_epoch.load(Ordering::Acquire), 69);
    assert!(tun.pool.shutdown().await.joined);
}
