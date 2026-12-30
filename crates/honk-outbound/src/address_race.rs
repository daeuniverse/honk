use crate::socket_error::{PhysicalSocketError, RaceError};
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::net::SocketAddr;
use std::time::Duration;

pub(super) const ADDRESS_RACE_DELAY: Duration = Duration::from_millis(250);
const FALLBACK_RACE_DELAY: Duration = Duration::from_millis(150);
const MIN_FAILURE_DELAY: Duration = Duration::from_millis(10);
const MAX_IN_FLIGHT: usize = 6;

struct InterleavedAddrs<'a> {
    addrs: &'a [SocketAddr],
    primary_ipv6: bool,
    primary_cursor: usize,
    secondary_cursor: usize,
    primary_turn: bool,
    remaining: usize,
}

impl<'a> InterleavedAddrs<'a> {
    fn new(addrs: &'a [SocketAddr]) -> Self {
        Self {
            addrs,
            primary_ipv6: addrs.first().is_some_and(SocketAddr::is_ipv6),
            primary_cursor: 0,
            secondary_cursor: 0,
            primary_turn: true,
            remaining: addrs.len(),
        }
    }

    fn next_family(
        addrs: &[SocketAddr],
        cursor: &mut usize,
        ipv6: bool,
    ) -> Option<(usize, SocketAddr)> {
        while let Some(addr) = addrs.get(*cursor) {
            let index = *cursor;
            *cursor += 1;
            if addr.is_ipv6() == ipv6 {
                return Some((index, *addr));
            }
        }
        None
    }
}

impl Iterator for InterleavedAddrs<'_> {
    type Item = (usize, SocketAddr);

    fn next(&mut self) -> Option<Self::Item> {
        for _ in 0..2 {
            let primary = self.primary_turn;
            self.primary_turn = !self.primary_turn;
            let ipv6 = if primary {
                self.primary_ipv6
            } else {
                !self.primary_ipv6
            };
            let cursor = if primary {
                &mut self.primary_cursor
            } else {
                &mut self.secondary_cursor
            };
            if let Some(addr) = Self::next_family(self.addrs, cursor, ipv6) {
                self.remaining -= 1;
                return Some(addr);
            }
        }
        None
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for InterleavedAddrs<'_> {}

async fn indexed_attempt<T, E, Fut>(original_index: usize, future: Fut) -> (usize, Result<T, E>)
where
    Fut: Future<Output = Result<T, E>>,
{
    (
        original_index,
        crate::runtime::admit_physical_dial(future).await,
    )
}

pub(super) async fn race_resolved_addrs<T, E, F, Fut>(
    addrs: &[SocketAddr],
    terminal: impl Fn(&E) -> bool,
    dial: F,
) -> Option<Result<T, E>>
where
    E: RaceError,
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    race_resolved_addrs_inner(
        addrs,
        ADDRESS_RACE_DELAY,
        FALLBACK_RACE_DELAY,
        terminal,
        dial,
    )
    .await
}

// Compiled into `examples/address_race_bench.rs` via `#[path]` as well as unit tests.
#[allow(dead_code)]
pub(super) async fn race_resolved_addrs_with_stagger<T, E, F, Fut>(
    addrs: &[SocketAddr],
    stagger: Duration,
    terminal: impl Fn(&E) -> bool,
    dial: F,
) -> Option<Result<T, E>>
where
    E: RaceError,
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    race_resolved_addrs_inner(addrs, stagger, stagger, terminal, dial).await
}

async fn race_resolved_addrs_inner<T, E, F, Fut>(
    addrs: &[SocketAddr],
    initial_stagger: Duration,
    fallback_stagger: Duration,
    terminal: impl Fn(&E) -> bool,
    mut dial: F,
) -> Option<Result<T, E>>
where
    E: RaceError,
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    let mut queued = InterleavedAddrs::new(addrs);
    let first = queued.next()?;
    let mut attempts = FuturesUnordered::new();
    attempts.push(indexed_attempt(first.0, dial(first.1)));
    let mut last_launch = tokio::time::Instant::now();
    let launch_delay = tokio::time::sleep_until(last_launch + initial_stagger);
    tokio::pin!(launch_delay);
    let mut last_error = None;
    let mut best: Option<(PhysicalSocketError, usize)> = None;

    loop {
        let has_queued = queued.len() != 0;
        tokio::select! {
            completed = attempts.next(), if !attempts.is_empty() => {
                let Some((index, result)) = completed else {
                    break;
                };
                match result {
                    Ok(value) => return Some(Ok(value)),
                    Err(error) if terminal(&error) => return Some(Err(error)),
                    Err(error) => {
                        if let Some(fact) = error.fact()
                            && best.is_none_or(|(old, i)| (fact.os_error, index) < (old.os_error, i))
                        {
                            best = Some((fact, index));
                        }
                        if last_error.as_ref().is_none_or(|(last_index, _)| index > *last_index) {
                            last_error = Some((index, error));
                        }
                        if attempts.len() < MAX_IN_FLIGHT && queued.len() != 0 {
                            launch_delay.as_mut().reset(std::cmp::max(
                                tokio::time::Instant::now(),
                                last_launch + MIN_FAILURE_DELAY,
                            ));
                        }
                    }
                }
            }
            () = &mut launch_delay, if has_queued && attempts.len() < MAX_IN_FLIGHT => {
                if let Some((next_index, next_addr)) = queued.next() {
                    attempts.push(indexed_attempt(next_index, dial(next_addr)));
                    last_launch = tokio::time::Instant::now();
                    let next_delay = if attempts.len() <= 1 {
                        initial_stagger
                    } else {
                        fallback_stagger
                    };
                    launch_delay.as_mut().reset(last_launch + next_delay);
                }
            }
        }
        if attempts.is_empty() && queued.len() == 0 {
            break;
        }
    }

    last_error.map(|(_, error)| {
        Err(match best {
            Some((fact, _)) if error.fact().is_none() => error.with_fact(fact),
            _ => error,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn v4(last: u8) -> SocketAddr {
        ([192, 0, 2, last], 443).into()
    }

    fn v6(last: u16) -> SocketAddr {
        (
            std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last),
            443,
        )
            .into()
    }

    #[test]
    fn address_order_interleaves_families_stably() {
        let v4_first = [v4(1), v4(2), v6(1), v6(2)];
        assert_eq!(
            InterleavedAddrs::new(&v4_first).collect::<Vec<_>>(),
            vec![(0, v4(1)), (2, v6(1)), (1, v4(2)), (3, v6(2))]
        );
        let v6_first = [v6(1), v6(2), v4(1)];
        assert_eq!(
            InterleavedAddrs::new(&v6_first).collect::<Vec<_>>(),
            vec![(0, v6(1)), (2, v4(1)), (1, v6(2))]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn all_failed_adds_the_best_fact_to_the_original_control_error_only() {
        use std::io;
        let addrs = [v4(1), v6(1), v4(2), v6(2), v4(3)];
        for (end, expected) in [(libc::ECONNREFUSED, v6(1)), (libc::EHOSTUNREACH, v4(3))] {
            let err = race_resolved_addrs(
                &addrs,
                |_| false,
                |addr| async move {
                    let errno = if addr == addrs[4] {
                        end
                    } else if addr == addrs[0] {
                        libc::ENETUNREACH
                    } else {
                        libc::EACCES
                    };
                    Err::<(), _>(PhysicalSocketError::annotate(
                        addr.ip(),
                        io::Error::from_raw_os_error(errno),
                    ))
                },
            )
            .await
            .unwrap()
            .unwrap_err();
            assert_eq!(err.kind(), io::Error::from_raw_os_error(end).kind());
            assert_eq!(
                err.to_string(),
                io::Error::from_raw_os_error(end).to_string()
            );
            assert_eq!(err.fact().unwrap().dialed_ip, expected.ip());
        }
        let run = |terminal| async move {
            race_resolved_addrs(
                &addrs,
                move |_| terminal,
                |addr| async move {
                    if addr == addrs[0] {
                        Err(PhysicalSocketError::annotate(
                            addr.ip(),
                            io::Error::from_raw_os_error(libc::EACCES),
                        ))
                    } else {
                        Ok(addr)
                    }
                },
            )
            .await
            .unwrap()
        };
        assert_eq!(run(false).await.unwrap(), v6(1));
        assert_eq!(
            run(true).await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[tokio::test(start_paused = true)]
    async fn fallback_starts_after_stagger_and_cancels_loser() {
        struct Guard(Arc<AtomicUsize>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let canceled = Arc::new(AtomicUsize::new(0));
        let addrs = [v4(1), v6(1)];
        let started = tokio::time::Instant::now();
        let winner =
            race_resolved_addrs_with_stagger(&addrs, Duration::from_millis(250), |_| false, {
                let canceled = Arc::clone(&canceled);
                move |addr| {
                    let guard = Guard(Arc::clone(&canceled));
                    async move {
                        let _guard = guard;
                        if addr.is_ipv4() {
                            std::future::pending::<std::io::Result<SocketAddr>>().await
                        } else {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            Ok(addr)
                        }
                    }
                }
            })
            .await;
        assert_eq!(winner.unwrap().unwrap(), v6(1));
        assert_eq!(started.elapsed(), Duration::from_millis(270));
        assert_eq!(canceled.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn healthy_first_never_starts_fallback() {
        let starts = Arc::new(AtomicUsize::new(0));
        let addrs = [v4(1), v6(1)];
        let started = tokio::time::Instant::now();
        let result =
            race_resolved_addrs_with_stagger(&addrs, Duration::from_millis(250), |_| false, {
                let starts = Arc::clone(&starts);
                move |addr| {
                    starts.fetch_add(1, Ordering::SeqCst);
                    async move {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Ok::<_, std::io::Error>(addr)
                    }
                }
            })
            .await;
        assert_eq!(result.unwrap().unwrap(), v4(1));
        assert_eq!(started.elapsed(), Duration::from_millis(20));
        assert_eq!(starts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn fast_failure_waits_ten_milliseconds_and_preserves_last_error() {
        let addrs = [v4(1), v4(2), v6(1)];
        let launches = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let started = tokio::time::Instant::now();
        let result =
            race_resolved_addrs_with_stagger(&addrs, Duration::from_millis(250), |_| false, {
                let launches = Arc::clone(&launches);
                move |addr| {
                    launches.lock().push((addr, started.elapsed()));
                    async move {
                        let delay = if addr == v4(1) {
                            5
                        } else if addr == v6(1) {
                            10
                        } else {
                            1
                        };
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                        Err::<(), _>(std::io::Error::other(addr.to_string()))
                    }
                }
            })
            .await;
        assert_eq!(result.unwrap().unwrap_err().to_string(), v6(1).to_string());
        assert_eq!(
            *launches.lock(),
            vec![
                (v4(1), Duration::ZERO),
                (v6(1), Duration::from_millis(10)),
                (v4(2), Duration::from_millis(20)),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn race_respects_max_in_flight_cap() {
        struct Active(Arc<AtomicUsize>);
        impl Drop for Active {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }

        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let addrs = [v4(1), v4(2), v4(3), v4(4), v6(1), v6(2), v6(3), v6(4)];
        let result =
            race_resolved_addrs_with_stagger(&addrs, Duration::from_millis(10), |_| false, {
                let active = Arc::clone(&active);
                let peak = Arc::clone(&peak);
                move |addr| {
                    let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    let guard = Active(Arc::clone(&active));
                    async move {
                        let _guard = guard;
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        Err::<(), _>(std::io::Error::other(addr.to_string()))
                    }
                }
            })
            .await;
        assert_eq!(result.unwrap().unwrap_err().to_string(), v6(4).to_string());
        assert_eq!(peak.load(Ordering::SeqCst), MAX_IN_FLIGHT);
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn multi_blackhole_pool_reaches_healthy_ip_without_waiting_for_connect_timeout() {
        // Two blackhole IPv4s + three blackhole IPv6s ahead of one healthy IPv4:
        // interleaved order puts v4(3) at launch index 4, which would starve for
        // multiple 3 s connect timeouts under a 2-slot cap.
        let addrs = [v4(1), v4(2), v4(3), v6(1), v6(2), v6(3)];
        let started = tokio::time::Instant::now();
        let winner = race_resolved_addrs(
            &addrs,
            |_| false,
            |addr| async move {
                if addr == v4(3) {
                    tokio::time::sleep(Duration::from_millis(95)).await;
                    Ok(addr)
                } else {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    Err::<SocketAddr, _>(std::io::Error::from(std::io::ErrorKind::TimedOut))
                }
            },
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(winner, v4(3));
        // Launches at 0 (v4(1)), 250 (v6(1)), 400 (v4(2)), 550 (v6(2)), 700 (v4(3)) + 95 ms.
        assert_eq!(started.elapsed(), Duration::from_millis(795));
    }

    #[tokio::test(start_paused = true)]
    async fn two_stage_stagger_keeps_initial_delay_after_fast_failure() {
        let addrs = [v6(1), v4(1), v4(2)];
        let launches = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let started = tokio::time::Instant::now();
        let winner = race_resolved_addrs(&addrs, |_| false, {
            let launches = Arc::clone(&launches);
            move |addr| {
                launches.lock().push((addr, started.elapsed()));
                async move {
                    if addr == v6(1) {
                        Err(std::io::Error::from_raw_os_error(libc::ENETUNREACH))
                    } else {
                        // 200 ms exceeds FALLBACK_RACE_DELAY (150 ms) but stays under
                        // ADDRESS_RACE_DELAY (250 ms), so v4(2) must not launch.
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        Ok(addr)
                    }
                }
            }
        })
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner, v4(1));
        assert_eq!(
            *launches.lock(),
            vec![(v6(1), Duration::ZERO), (v4(1), MIN_FAILURE_DELAY)]
        );
    }

    #[tokio::test]
    async fn real_tcp_loser_socket_closes_when_fallback_wins() {
        let first_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first_addr = first_listener.local_addr().unwrap();
        let second_addr = second_listener.local_addr().unwrap();
        let addrs = [first_addr, second_addr];

        let winner = race_resolved_addrs_with_stagger(
            &addrs,
            Duration::from_millis(20),
            |_| false,
            move |addr| async move {
                let stream = tokio::net::TcpStream::connect(addr).await?;
                if addr == first_addr {
                    let _stream = stream;
                    std::future::pending::<std::io::Result<tokio::net::TcpStream>>().await
                } else {
                    Ok(stream)
                }
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner.peer_addr().unwrap(), second_addr);

        let (mut first_server, _) = first_listener.accept().await.unwrap();
        let (second_server, _) = second_listener.accept().await.unwrap();
        use tokio::io::AsyncReadExt as _;
        let mut byte = [0];
        let read = tokio::time::timeout(Duration::from_secs(1), first_server.read(&mut byte))
            .await
            .expect("losing TCP socket stayed open")
            .unwrap();
        assert_eq!(read, 0);
        drop((winner, second_server));
    }
}
