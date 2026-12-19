//! Keep Linux receive autotuning except on small hosts with unrestricted
//! collapse work and a short enough path for a bounded receive queue.
use super::receive_limits::{MEM_TOTAL_KIB, read, rmem_max};
use lru::LruCache;
use parking_lot::Mutex;
use socket2::{SockRef, Socket};
use std::{
    net::IpAddr,
    num::NonZeroUsize,
    sync::LazyLock,
    time::{Duration, Instant},
};
use tokio::net::TcpStream;

const MIB: u64 = 1 << 20;

const LAN_RTT: Duration = Duration::from_millis(3);
const TTL: Duration = Duration::from_secs(60);
const CAPACITY: usize = 256;

struct Limits {
    default: u64,
    max: u64,
    ceiling: u64,
    unrestricted_collapse: bool,
}

impl Limits {
    fn read(read: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let tcp = read("/proc/sys/net/ipv4/tcp_rmem")?;
        let mut fields = tcp.split_whitespace();
        let min = fields.next()?.parse::<u64>().ok()?;
        let default = fields.next()?.parse::<u64>().ok()?;
        let max = fields.next()?.parse::<u64>().ok()?;
        if fields.next().is_some()
            || min == 0
            || min > default
            || default > max
            || max > i32::MAX as u64
        {
            return None;
        }
        let ceiling = rmem_max(&read)?;
        let collapse = read("/proc/sys/net/ipv4/tcp_collapse_max_bytes");
        Some(Self {
            default,
            max,
            ceiling,
            unrestricted_collapse: collapse
                .as_deref()
                .and_then(|v| v.trim().parse::<u64>().ok())
                == Some(0),
        })
    }

    fn request(&self, ram: u64, rtt: Duration) -> Option<usize> {
        if !self.unrestricted_collapse
            || ram == 0
            || ram > 4096 * MIB
            || rtt.is_zero()
            || rtt > LAN_RTT
        {
            return None;
        }
        // Per GiB, allow 512 KiB for scheduling bursts plus two BDP at 2.5 Gb/s.
        let window =
            ram.max(512 * MIB) * ((512 << 10) + 625 * rtt.as_micros() as u64) / (1024 * MIB);
        let bytes = window.div_ceil(2);
        (self.default <= window && window < self.max && bytes <= self.ceiling)
            .then_some(bytes as usize)
    }
}

struct Peer {
    rtt: Duration,
    confirmed: Instant,
    slow: bool,
}

struct LanCache(Mutex<LruCache<IpAddr, Peer>>);
static LAN: LazyLock<LanCache> = LazyLock::new(LanCache::new);

impl LanCache {
    fn new() -> Self {
        Self(Mutex::new(LruCache::new(
            NonZeroUsize::new(CAPACITY).unwrap(),
        )))
    }

    fn prepare(
        &self,
        ip: IpAddr,
        ram: u64,
        now: Instant,
        read: impl Fn(&str) -> Option<String>,
        socket: &Socket,
    ) -> Option<usize> {
        let ip = ip.to_canonical();
        if ip.is_loopback() || !self.0.lock().contains(&ip) {
            return None;
        }
        // Do not hold the cache lock during procfs I/O. Recheck the entry
        // after sampling: another dial may have retired it in the meantime.
        let limits = Limits::read(read);
        let mut cache = self.0.lock();
        let peer = cache.peek(&ip)?;
        let Some(size) = limits
            .filter(|_| now.saturating_duration_since(peer.confirmed) < TTL)
            .and_then(|limits| limits.request(ram, peer.rtt))
        else {
            cache.pop(&ip);
            return None;
        };
        drop(cache);
        socket.set_recv_buffer_size(size).ok()?;
        Some(size)
    }

    fn observe(
        &self,
        ip: IpAddr,
        ram: u64,
        now: Instant,
        sample: Option<Duration>,
        prepared: Option<usize>,
        limits: Option<Limits>,
    ) -> Option<usize> {
        let ip = ip.to_canonical();
        if ip.is_loopback() {
            return None;
        }
        let mut cache = self.0.lock();
        if let Some(rtt) = sample
            && let Some(size) = limits.as_ref().and_then(|l| l.request(ram, rtt))
        {
            cache.put(
                ip,
                Peer {
                    rtt,
                    confirmed: now,
                    slow: false,
                },
            );
            return Some(size);
        }
        // A single late SYN can reflect local scheduling delay. It must not
        // renew the TTL or provide evidence for a previously unknown peer.
        if sample.is_some_and(|rtt| rtt > LAN_RTT)
            && let Some(peer) = cache.peek_mut(&ip)
            && !peer.slow
            && now.saturating_duration_since(peer.confirmed) < TTL
            && limits
                .as_ref()
                .is_some_and(|l| l.request(ram, peer.rtt).is_some())
        {
            peer.slow = true;
            return None;
        }
        cache.pop(&ip);
        drop(cache);
        // Linux cannot unlock SO_RCVBUF. For an already locked connection,
        // widen up to the current kernel ceilings, never shrink on eviction.
        let old = prepared?;
        let limits = limits?;
        let larger = (limits.max / 2).min(limits.ceiling) as usize;
        (larger > old).then_some(larger)
    }
}

fn small_host_ram() -> Option<u64> {
    (*MEM_TOTAL_KIB)?
        .checked_mul(1024)
        .filter(|&ram| ram <= 4096 * MIB)
}

pub(super) fn prepare(socket: &Socket, ip: IpAddr) -> Option<usize> {
    let ram = small_host_ram()?;
    LAN.prepare(ip, ram, Instant::now(), read, socket)
}

pub(super) fn tune(stream: &TcpStream, prepared: Option<usize>) {
    let Some(ram) = small_host_ram() else { return };
    let Ok(peer) = stream.peer_addr() else { return };
    let ip = peer.ip().to_canonical();
    if ip.is_loopback() {
        return;
    }
    let sample = crate::transport_quality::tcp::established_rtt(stream);
    if prepared.is_none() && sample.is_none_or(|rtt| rtt > LAN_RTT) {
        return;
    }
    if let Some(size) = LAN.observe(
        ip,
        ram,
        Instant::now(),
        sample,
        prepared,
        Limits::read(read),
    ) && Some(size) != prepared
    {
        let _ = SockRef::from(stream).set_recv_buffer_size(size);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTER: u64 = 1024 * MIB;
    const LAN_SAMPLE: Duration = Duration::from_micros(726);
    const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));

    fn knobs(path: &str) -> Option<String> {
        Some(
            match path.rsplit('/').next()? {
                "tcp_collapse_max_bytes" => "0\n",
                "tcp_rmem" => "4096 87380 33554432\n",
                "rmem_max" => "16777216\n",
                _ => return None,
            }
            .into(),
        )
    }

    fn changed<'a>(key: &'a str, value: Option<&'a str>) -> impl Fn(&str) -> Option<String> + 'a {
        move |p| {
            if p.ends_with(key) {
                value.map(str::to_owned)
            } else {
                knobs(p)
            }
        }
    }

    fn request(ram: u64, rtt: Duration) -> Option<usize> {
        Limits::read(knobs)?.request(ram, rtt)
    }

    fn socket() -> Socket {
        Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap()
    }

    fn effective(request: usize) -> usize {
        2 * (request as u64).min(rmem_max(read).unwrap()) as usize
    }

    impl LanCache {
        fn sample(&self, now: Instant, rtt: Duration, prepared: Option<usize>) -> Option<usize> {
            self.observe(PEER, ROUTER, now, Some(rtt), prepared, Limits::read(knobs))
        }

        fn learn(&self, now: Instant) -> usize {
            self.sample(now, LAN_SAMPLE, None).unwrap()
        }

        fn prepare_peer(&self, now: Instant) -> Option<usize> {
            self.prepare(PEER, ROUTER, now, knobs, &socket())
        }
    }

    #[test]
    fn router_window_scales_with_rtt_and_ram() {
        let mut previous = [0; 3];
        for mib in [512, 1024, 2048, 4096] {
            let sizes =
                [100, 726, 2500].map(|us| request(mib * MIB, Duration::from_micros(us)).unwrap());
            if mib == 1024 {
                assert!((256 << 10..=512 << 10).contains(&sizes[1]));
            }
            assert!(sizes.windows(2).all(|w| w[0] < w[1]));
            assert!(sizes.iter().zip(previous).all(|(&n, old)| n > old));
            previous = sizes;
        }
    }

    #[test]
    fn short_small_hosts_only_lock_a_funded_receive_window() {
        for (ram, us, expected) in [
            (ROUTER, 726, Some(489_019)),
            (ROUTER, 3000, Some(1_199_644)),
            (ROUTER, 0, None),
            (ROUTER, 3001, None),
            (4096 * MIB + 1, 726, None),
            (32 * ROUTER, 726, None),
            (0, 726, None),
            (ROUTER, 50_000, None),
            (ROUTER, 100_000, None),
            (ROUTER, 200_000, None),
        ] {
            assert_eq!(
                request(ram, Duration::from_micros(us)),
                expected,
                "{ram} bytes, {us} us"
            );
        }
        let limits = Limits::read(changed("tcp_rmem", Some("4096 87380 16043212"))).unwrap();
        assert_eq!(
            limits.request(1946 * MIB, Duration::from_micros(94)),
            Some(554_000)
        );
    }

    #[test]
    fn cold_regional_wan_never_locks_or_populates() {
        let cache = LanCache::new();
        let now = Instant::now();
        for us in [
            3001, 3500, 5000, 12000, 15000, 30000, 35000, 50000, 100000, 200000,
        ] {
            let sock = socket();
            let before = sock.recv_buffer_size().unwrap();
            assert_eq!(cache.prepare(PEER, ROUTER, now, knobs, &sock), None);
            assert_eq!(sock.recv_buffer_size().unwrap(), before);
            assert_eq!(
                cache.sample(now, Duration::from_micros(us), None),
                None,
                "{us} us"
            );
            assert!(cache.0.lock().is_empty());
        }
        assert!(cache.sample(now, LAN_RTT, None).is_some());
        assert_eq!(cache.0.lock().len(), 1);
    }

    #[test]
    fn warm_lan_sets_receive_buffer_before_syn() {
        let cache = LanCache::new();
        let now = Instant::now();
        let cold = socket();
        assert_eq!(cache.prepare(PEER, ROUTER, now, knobs, &cold), None);
        let size = cache.learn(now);
        assert_eq!(size, 489_019);
        let warm = socket();
        // Only the transport uses loopback. The cache key must be a LAN peer.
        let mapped = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(cache.prepare(mapped, ROUTER, now, knobs, &warm), Some(size));
        let expected = effective(size);
        assert_eq!(warm.recv_buffer_size().unwrap(), expected);
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        warm.connect(&server.local_addr().unwrap().into()).unwrap();
        let _peer = server.accept().unwrap();
        assert_eq!(warm.recv_buffer_size().unwrap(), expected);
        let loopback = "::ffff:127.0.0.1".parse().unwrap();
        let sample = cache.observe(
            loopback,
            ROUTER,
            now,
            Some(LAN_SAMPLE),
            None,
            Limits::read(knobs),
        );
        assert_eq!(sample, None);
        assert_eq!(cache.prepare(loopback, ROUTER, now, knobs, &cold), None);
    }

    #[test]
    fn jitter_is_not_migration_but_two_slow_samples_evict() {
        let cache = LanCache::new();
        let now = Instant::now();
        let size = cache.learn(now);
        let pre = || cache.prepare_peer(now);
        let observe = |ms| cache.sample(now, Duration::from_millis(ms), pre());
        assert_eq!(observe(12), None, "keep the already bounded warm socket");
        assert_eq!(pre(), Some(size), "one spike must not evict");
        let new = observe(1).unwrap();
        assert_ne!(size, new);
        assert_eq!(observe(15), None);
        assert_eq!(pre(), Some(new), "good sample must reset streak and resize");
        assert_eq!(
            observe(15),
            Some(16 << 20),
            "second slow sample must widen the locked socket"
        );
        assert_eq!(pre(), None, "migration must restore DRS on the next SYN");
        assert_eq!(observe(15), None);
    }

    #[test]
    fn slow_samples_do_not_renew_ttl_or_resurrect_evicted_peers() {
        let cache = LanCache::new();
        let now = Instant::now();
        let size = cache.learn(now);
        let due = now + TTL;
        let before = due - Duration::from_millis(1);
        let prior = cache.prepare_peer(before);
        assert_eq!(prior, Some(size));
        assert_eq!(cache.sample(before, Duration::from_millis(12), prior), None);
        assert_eq!(cache.prepare_peer(due), None, "expired entry locked SYN");
        assert!(cache.0.lock().is_empty());
        assert_eq!(
            cache.sample(due, Duration::from_millis(10), prior),
            Some(16 << 20)
        );
        assert!(cache.0.lock().is_empty());
    }

    #[test]
    fn live_policy_change_evicts_before_connect() {
        let cache = LanCache::new();
        let now = Instant::now();
        for (key, value) in [
            ("tcp_collapse_max_bytes", "1"),
            ("tcp_collapse_max_bytes", "4096"),
            ("rmem_max", "212992"),
            ("tcp_rmem", "4096 87380 524288"),
        ] {
            for bad in [Some(value), None, Some("invalid"), Some("unreadable")] {
                let policy = changed(key, bad);
                let cold = Limits::read(&policy).and_then(|l| l.request(ROUTER, LAN_SAMPLE));
                assert_eq!(cold, None, "{key}={bad:?}");
                cache.learn(now);
                let sock = socket();
                let before = sock.recv_buffer_size().unwrap();
                assert_eq!(
                    cache.prepare(PEER, ROUTER, now, policy, &sock),
                    None,
                    "{key}={bad:?}"
                );
                assert_eq!(sock.recv_buffer_size().unwrap(), before);
                assert!(cache.0.lock().is_empty());
            }
        }
        for ram in [0, 4096 * MIB + 1] {
            cache.learn(now);
            assert_eq!(cache.prepare(PEER, ram, now, knobs, &socket()), None);
            assert!(cache.0.lock().is_empty());
        }
    }

    #[test]
    fn eligibility_lost_during_handshake_invalidates_warm_peer() {
        let cache = LanCache::new();
        let now = Instant::now();
        let lan = Some(LAN_SAMPLE);
        let slow = Some(Duration::from_millis(12));
        for (sample, key, value, expected) in [
            (lan, "tcp_collapse_max_bytes", "1024", Some(16 << 20)),
            (slow, "tcp_collapse_max_bytes", "1024", Some(16 << 20)),
            (None, "tcp_collapse_max_bytes", "1024", Some(16 << 20)),
            (lan, "rmem_max", "212992", None), // Never shrink on eviction.
        ] {
            let old = Some(cache.learn(now));
            let limits = Limits::read(changed(key, Some(value)));
            let result = cache.observe(PEER, ROUTER, now, sample, old, limits);
            assert_eq!(result, expected);
            assert!(cache.0.lock().is_empty());
        }
    }

    #[test]
    fn lan_proof_cache_has_bounded_capacity() {
        let cache = LanCache::new();
        let now = Instant::now();
        cache.learn(now);
        for i in 0..CAPACITY {
            let ip = IpAddr::from([198, 51, 100, i as u8]);
            assert!(
                cache
                    .observe(ip, ROUTER, now, Some(LAN_SAMPLE), None, Limits::read(knobs))
                    .is_some()
            );
        }
        assert_eq!(cache.0.lock().len(), CAPACITY);
        assert_eq!(cache.prepare_peer(now), None);
    }

    #[tokio::test]
    async fn loopback_rtt_and_receive_buffer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let _peer = listener.accept().await.unwrap();
        let rtt = crate::transport_quality::tcp::established_rtt(&stream).unwrap();
        let socket = SockRef::from(&stream);
        let before = socket.recv_buffer_size().unwrap();
        tune(&stream, None);
        let actual = socket.recv_buffer_size().unwrap();
        assert_eq!(actual, before, "loopback must keep autotuning");
        let n = request(ROUTER, rtt.min(Duration::from_millis(1))).unwrap();
        socket.set_recv_buffer_size(n).unwrap();
        assert_eq!(socket.recv_buffer_size().unwrap(), effective(n));
    }
}
