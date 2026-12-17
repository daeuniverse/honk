//! Bounded connected DNS-over-UDP exchange pool.
//!
//! A single generation-owned socket owns its receive loop. Requests receive a
//! pool-local DNS ID and are demultiplexed by ID plus question, so a delayed
//! packet cannot be delivered to a different question after ID reuse.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use honk_outbound::SharedError;
use parking_lot::Mutex;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex as TokioMutex, OwnedSemaphorePermit, oneshot};

use super::budget::{DnsSocketBudget, IdlePressureRelease};
use super::owned_task::OwnedTask;

#[cfg(packet_datapath)]
mod error_queue;

const MAX_PENDING: usize = 1024;
const ANSWERED_QUARANTINE: Duration = Duration::from_millis(500);
const ABANDONED_QUARANTINE: Duration = Duration::from_secs(3);
const ID_BITMAP_WORDS: usize = (u16::MAX as usize + 1) / u64::BITS as usize;

#[derive(Clone, Copy)]
enum Retirement {
    Answered,
    Abandoned,
}

#[derive(Debug, thiserror::Error)]
#[error("UDP DNS {0}")]
pub(crate) struct UdpPoolCapacity(
    &'static str,
    #[source] honk_outbound::proxy::PacketRejection,
);

impl UdpPoolCapacity {
    pub(crate) const PENDING: Self = Self(
        "exchange pool saturated",
        honk_outbound::proxy::PacketRejection::Capacity,
    );
    pub(crate) const IDS: Self = Self(
        "IDs exhausted",
        honk_outbound::proxy::PacketRejection::Capacity,
    );
    pub(crate) const SHARDS: Self = Self(
        "shard admission saturated",
        honk_outbound::proxy::PacketRejection::Capacity,
    );
}

struct SocketOwner {
    socket: UdpSocket,
    _permit: OwnedSemaphorePermit,
    _extra: Option<OwnedSemaphorePermit>,
}

impl std::ops::Deref for SocketOwner {
    type Target = UdpSocket;

    fn deref(&self) -> &Self::Target {
        &self.socket
    }
}

struct Pending {
    nonce: u64,
    question: Vec<u8>,
    original_id: [u8; 2],
    reply: oneshot::Sender<Result<Vec<u8>, SharedError>>,
}

enum Received {
    Datagram(usize),
    #[cfg(packet_datapath)]
    ErrorQuote(usize, Option<io::Error>),
}

fn socket_failed(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EBADF | libc::ENOTSOCK | libc::EINVAL | libc::EIO)
    )
}

fn send_retires_socket(error: &io::Error) -> bool {
    socket_failed(error)
        || matches!(
            error.raw_os_error(),
            Some(libc::ENETUNREACH | libc::EADDRNOTAVAIL | libc::ENETDOWN | libc::ENODEV)
        )
}

struct State {
    closed: bool,
    stopped: Option<SharedError>,
    retiring: Option<i32>,
    #[cfg(test)]
    send_error: Option<io::Error>,
    next_nonce: u64,
    pending: HashMap<u16, Pending>,
    answered: VecDeque<(Instant, u16)>,
    abandoned: VecDeque<(Instant, u16)>,
    occupied: [u64; ID_BITMAP_WORDS],
    last_activity: Instant,
}

impl State {
    fn new() -> Self {
        Self {
            closed: false,
            stopped: None,
            retiring: None,
            #[cfg(test)]
            send_error: None,
            next_nonce: 0,
            pending: HashMap::new(),
            answered: VecDeque::new(),
            abandoned: VecDeque::new(),
            occupied: [0; ID_BITMAP_WORDS],
            last_activity: Instant::now(),
        }
    }
}

/// One bounded, connected socket for a direct UDP upstream.
pub struct UdpPool {
    socket: Arc<SocketOwner>,
    state: Mutex<State>,
    receive_task: TokioMutex<Option<OwnedTask>>,
    timeout: Duration,
}

struct PendingGuard<'a> {
    pool: &'a UdpPool,
    id: u16,
    nonce: u64,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.pool.state.lock();
        if state
            .pending
            .get(&self.id)
            .is_some_and(|pending| pending.nonce == self.nonce)
        {
            state.pending.remove(&self.id);
            UdpPool::retire_id(&mut state, self.id, Retirement::Abandoned, Instant::now());
        }
    }
}

impl UdpPool {
    pub async fn new(address: SocketAddr, timeout: Duration) -> anyhow::Result<Arc<Self>> {
        Self::new_tracked(address, timeout, Arc::new(AtomicUsize::new(0))).await
    }

    pub(crate) async fn new_tracked(
        address: SocketAddr,
        timeout: Duration,
        active_tasks: Arc<AtomicUsize>,
    ) -> anyhow::Result<Arc<Self>> {
        let budget = DnsSocketBudget::default();
        let permit = budget
            .acquire_until(tokio::time::Instant::now() + timeout)
            .await?;
        Self::new_budgeted(
            address,
            timeout,
            timeout,
            permit,
            None,
            &budget,
            active_tasks,
        )
        .await
    }

    pub(crate) async fn new_budgeted(
        address: SocketAddr,
        timeout: Duration,
        dial_timeout: Duration,
        permit: OwnedSemaphorePermit,
        extra: Option<OwnedSemaphorePermit>,
        budget: &DnsSocketBudget,
        active_tasks: Arc<AtomicUsize>,
    ) -> anyhow::Result<Arc<Self>> {
        let mut observation = honk_outbound::runtime::flow_observation::TransportAttempt::start(
            Some(address),
            honk_outbound::runtime::flow_observation::ResolutionLocation::Unknown,
        );
        let deadline = tokio::time::Instant::now() + dial_timeout;
        let result = tokio::time::timeout_at(deadline, async {
            Self::new_tracked_inner(
                address,
                timeout,
                active_tasks,
                permit,
                extra,
                budget.clone(),
            )
            .await
        })
        .await
        .map_err(|_| anyhow::anyhow!("UDP DNS socket setup timed out"))
        .and_then(std::convert::identity);
        if let Some(observation) = &mut observation {
            observation.finish(
                if result.is_ok() {
                    honk_outbound::runtime::flow_observation::TransportStatus::Succeeded
                } else {
                    honk_outbound::runtime::flow_observation::TransportStatus::Failed
                },
                result.as_ref().err().map(|_| {
                    honk_outbound::runtime::flow_observation::TransportError::UdpSocketFailed
                }),
            );
        }
        result
    }

    async fn new_tracked_inner(
        address: SocketAddr,
        timeout: Duration,
        active_tasks: Arc<AtomicUsize>,
        permit: OwnedSemaphorePermit,
        extra: Option<OwnedSemaphorePermit>,
        budget: DnsSocketBudget,
    ) -> anyhow::Result<Arc<Self>> {
        let domain = if address.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };
        let (socket, admission) = honk_outbound::util::open_outbound_socket(
            Some(address.ip()),
            domain,
            socket2::Type::DGRAM,
            None,
        )
        .await?;
        socket.set_nonblocking(true)?;
        #[cfg(target_os = "linux")]
        if !admission.uses_protector() {
            honk_outbound::util::set_mark_best_effort(&socket, honk_outbound::util::bypass_mark())?;
        }
        #[cfg(packet_datapath)]
        error_queue::enable(&socket, address.is_ipv6())?;
        let unspecified = if address.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        socket.bind(&SocketAddr::new(unspecified, 0).into())?;
        let socket = Arc::new(SocketOwner {
            socket: UdpSocket::from_std(socket.into())?,
            _permit: permit,
            _extra: extra,
        });
        socket.connect(address).await?;
        admission.epoch.check()?;
        let pool = Arc::new(Self {
            socket: Arc::clone(&socket),
            state: Mutex::new(State::new()),
            receive_task: TokioMutex::new(None),
            timeout,
        });
        let receive_task = OwnedTask::spawn(
            Self::receive_loop(Arc::downgrade(&pool), socket, budget),
            active_tasks,
        );
        pool.receive_task.lock().await.replace(receive_task);
        Ok(pool)
    }

    /// Soft retirement must not interrupt already submitted queries.
    pub(crate) fn is_stopped(&self) -> bool {
        let state = self.state.lock();
        state.closed || state.stopped.is_some()
    }

    pub(crate) fn reusable_pending(&self) -> Option<usize> {
        let state = self.state.lock();
        (!state.closed && state.stopped.is_none() && state.retiring.is_none())
            .then_some(state.pending.len())
    }

    #[cfg(test)]
    pub(crate) fn fail_next_send(&self, error: io::Error) {
        self.state.lock().send_error = Some(error);
    }

    #[cfg(test)]
    pub(crate) fn exhaust_ids(&self) {
        self.state.lock().occupied.fill(u64::MAX);
    }

    pub(crate) fn is_idle(&self, now: Instant, idle_timeout: Duration) -> bool {
        let state = self.state.lock();
        state.pending.is_empty()
            && now.saturating_duration_since(state.last_activity) >= idle_timeout
    }

    pub(crate) fn begin_close(&self) {
        let mut state = self.state.lock();
        state.closed = true;
        let pending = std::mem::take(&mut state.pending);
        let now = Instant::now();
        for id in pending.keys() {
            Self::retire_id(&mut state, *id, Retirement::Abandoned, now);
        }
    }

    pub(crate) async fn close(&self) {
        self.begin_close();
        let mut receive_task = self.receive_task.lock().await;
        if let Some(task) = receive_task.as_ref() {
            task.shutdown(Duration::ZERO).await;
        }
        receive_task.take();
    }

    pub async fn exchange(
        &self,
        query: &[u8],
        reporter: Option<&crate::observe::meter::CoreFlowMeter>,
    ) -> anyhow::Result<Vec<u8>> {
        self.exchange_reported((query, Default::default()), reporter)
            .await
    }

    pub(crate) async fn exchange_reported(
        &self,
        (query, submitted): super::WireQuery<'_>,
        reporter: Option<&crate::observe::meter::CoreFlowMeter>,
    ) -> anyhow::Result<Vec<u8>> {
        if query.len() < 12 {
            anyhow::bail!("malformed DNS query");
        }
        let original_id = [query[0], query[1]];
        let question = query[12..Self::question_end(query)?].to_vec();
        let (reply, receiver) = oneshot::channel();
        let (id, nonce) = {
            let mut state = self.state.lock();
            if state.closed {
                anyhow::bail!("UDP DNS exchange pool is closed");
            }
            if let Some(failure) = &state.stopped {
                return Err(anyhow::Error::new(failure.clone()));
            }
            if let Some(errno) = state.retiring {
                return Err(io::Error::from_raw_os_error(errno).into());
            }
            Self::purge_retired(&mut state, Instant::now());
            if state.pending.len() >= MAX_PENDING {
                return Err(UdpPoolCapacity::PENDING.into());
            }
            let id = Self::allocate_id(&state).ok_or(UdpPoolCapacity::IDS)?;
            let nonce = state
                .next_nonce
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("UDP DNS registration nonce exhausted"))?;
            state.next_nonce = nonce;
            Self::set_occupied(&mut state, id, true);
            state.last_activity = Instant::now();
            state.pending.insert(
                id,
                Pending {
                    nonce,
                    question,
                    original_id,
                    reply,
                },
            );
            (id, nonce)
        };
        let _pending = PendingGuard {
            pool: self,
            id,
            nonce,
        };
        let mut wire = query.to_vec();
        wire[..2].copy_from_slice(&id.to_be_bytes());
        tokio::time::timeout(self.timeout, async {
            let send = self.socket.send(&wire);
            #[cfg(test)]
            let send = async {
                let injected = self.state.lock().send_error.take();
                match injected {
                    Some(error) => Err(error),
                    None => send.await,
                }
            };
            if let Err(error) = send.await {
                // A connected socket can retain a removed source address. A send error
                // can also be delayed ICMP, so don't fail unrelated pending queries.
                if send_retires_socket(&error)
                    && let Some(code) = error.raw_os_error()
                {
                    self.state.lock().retiring.get_or_insert(code);
                }
                return Err(error.into());
            }
            submitted.record();
            if let Some(reporter) = reporter {
                reporter.setup_succeeded();
                reporter.tx(query.len() as u64);
            }
            let reply = Self::received_reply(receiver.await)?;
            if let Some(meter) = reporter {
                meter.rx(reply.len() as u64);
            }
            Ok(reply)
        })
        .await
        .map_err(|_| anyhow::anyhow!("UDP DNS query timed out after {:?}", self.timeout))?
    }

    fn received_reply(
        reply: Result<Result<Vec<u8>, SharedError>, oneshot::error::RecvError>,
    ) -> anyhow::Result<Vec<u8>> {
        match reply {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(error)) => Err(anyhow::Error::new(error)),
            Err(_) => anyhow::bail!("UDP DNS receive loop stopped"),
        }
    }

    fn stop(&self, error: io::Error) {
        let failure =
            SharedError::fanout(anyhow::Error::new(error).context("UDP DNS receive failed"));
        let pending = {
            let mut state = self.state.lock();
            state.stopped.get_or_insert_with(|| failure.clone());
            let pending = std::mem::take(&mut state.pending);
            for id in pending.keys() {
                Self::retire_id(&mut state, *id, Retirement::Abandoned, Instant::now());
            }
            pending
        };
        for pending in pending.into_values() {
            let _ = pending.reply.send(Err(failure.clone()));
        }
    }

    fn take_pending(&self, wire: &[u8], retirement: Retirement) -> Option<Pending> {
        let end = Self::question_end(wire).ok()?;
        let id = u16::from_be_bytes([wire[0], wire[1]]);
        let mut state = self.state.lock();
        if state.pending.get(&id)?.question != wire[12..end] {
            return None;
        }
        let pending = state.pending.remove(&id);
        Self::retire_id(&mut state, id, retirement, Instant::now());
        pending
    }

    async fn receive_loop(pool: Weak<Self>, socket: Arc<SocketOwner>, budget: DnsSocketBudget) {
        let mut buffer = vec![0; 65535];
        #[cfg(packet_datapath)]
        let mut quote = [0; 512];
        loop {
            let receive = async {
                #[cfg(packet_datapath)]
                {
                    tokio::select! {
                        datagram = error_queue::receive_datagram(&socket, &mut buffer) => datagram.map(Received::Datagram),
                        error = error_queue::receive(&socket, &mut quote) => error.map(|(length, error)| Received::ErrorQuote(length, error)),
                    }
                }
                #[cfg(not(packet_datapath))]
                {
                    socket.recv(&mut buffer).await.map(Received::Datagram)
                }
            };
            let event = receive.await;
            let _release = IdlePressureRelease(&budget);
            let Some(pool) = pool.upgrade() else {
                break;
            };
            if pool.is_stopped() {
                break;
            }
            match event {
                Ok(Received::Datagram(length)) => {
                    if let Some(pending) =
                        pool.take_pending(&buffer[..length], Retirement::Answered)
                    {
                        let mut response = buffer[..length].to_vec();
                        response[..2].copy_from_slice(&pending.original_id);
                        let _ = pending.reply.send(Ok(response));
                    }
                }
                #[cfg(packet_datapath)]
                Ok(Received::ErrorQuote(length, error)) => {
                    if let Some(error) = error
                        && let Some(pending) =
                            pool.take_pending(&quote[..length], Retirement::Abandoned)
                    {
                        let failure = SharedError::new(
                            anyhow::Error::new(error).context("UDP DNS receive failed"),
                        );
                        let _ = pending.reply.send(Err(failure));
                    }
                    tokio::task::yield_now().await;
                }
                Err(error) if socket_failed(&error) => {
                    pool.stop(error);
                    break;
                }
                Err(_) => {
                    // recv may report a delayed packet error without its quote. The
                    // error-queue branch owns attribution; no pending query is removed.
                    tokio::task::yield_now().await;
                }
            }
        }
    }

    fn purge_retired(state: &mut State, now: Instant) {
        for queue in [&mut state.answered, &mut state.abandoned] {
            while queue.front().is_some_and(|(until, _)| *until <= now) {
                let (_, id) = queue.pop_front().expect("expired ID is present");
                let id = usize::from(id);
                state.occupied[id / u64::BITS as usize] &= !(1u64 << (id % u64::BITS as usize));
            }
        }
    }

    fn retire_id(state: &mut State, id: u16, retirement: Retirement, now: Instant) {
        Self::set_occupied(state, id, true);
        state.last_activity = now;
        let (queue, quarantine) = match retirement {
            Retirement::Answered => (&mut state.answered, ANSWERED_QUARANTINE),
            Retirement::Abandoned => (&mut state.abandoned, ABANDONED_QUARANTINE),
        };
        queue.push_back((now + quarantine, id));
    }

    #[cfg(test)]
    fn is_retired(state: &State, id: u16) -> bool {
        let index = usize::from(id);
        state.occupied[index / u64::BITS as usize] & (1u64 << (index % u64::BITS as usize)) != 0
            && !state.pending.contains_key(&id)
    }

    fn set_occupied(state: &mut State, id: u16, occupied: bool) {
        let id = usize::from(id);
        let word = &mut state.occupied[id / u64::BITS as usize];
        let mask = 1u64 << (id % u64::BITS as usize);
        if occupied {
            *word |= mask;
        } else {
            *word &= !mask;
        }
    }
    fn question_end(wire: &[u8]) -> anyhow::Result<usize> {
        if wire.len() < 17 {
            anyhow::bail!("malformed DNS question");
        }
        let mut index = 12;
        loop {
            let label_len = *wire
                .get(index)
                .ok_or_else(|| anyhow::anyhow!("malformed DNS name"))?
                as usize;
            index += 1;
            if label_len == 0 {
                break;
            }
            if label_len > 63 || index + label_len > wire.len() {
                anyhow::bail!("malformed DNS name");
            }
            index += label_len;
        }
        if index + 4 > wire.len() {
            anyhow::bail!("malformed DNS question");
        }
        Ok(index + 4)
    }
    fn allocate_id(state: &State) -> Option<u16> {
        Self::allocate_id_from(state, rand::random())
    }

    fn allocate_id_from(state: &State, start: u16) -> Option<u16> {
        let start = usize::from(start);
        let first_word = start / u64::BITS as usize;
        let first_bit = start % u64::BITS as usize;
        for offset in 0..ID_BITMAP_WORDS {
            let index = (first_word + offset) % ID_BITMAP_WORDS;
            let free = !state.occupied[index];
            if free != 0 {
                let bit = (free.rotate_right(first_bit as u32).trailing_zeros() as usize
                    + first_bit)
                    % u64::BITS as usize;
                return Some((index * u64::BITS as usize + bit) as u16);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(transaction_id: u16) -> Vec<u8> {
        let mut query = transaction_id.to_be_bytes().to_vec();
        query.extend_from_slice(&[
            0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x', b'a',
            b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
        ]);
        query
    }

    #[tokio::test]
    async fn oversized_query_returns_the_send_error_without_waiting_for_reply() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pool = UdpPool::new(server.local_addr().unwrap(), Duration::from_secs(5))
            .await
            .unwrap();
        let mut request = query(0x1234);
        request[10..12].copy_from_slice(&1u16.to_be_bytes());
        request.extend_from_slice(&[0, 0, 41, 0xff, 0xff, 0, 0, 0, 0]);
        let padding = u16::MAX as usize - request.len() - 6;
        request.extend_from_slice(&((padding + 4) as u16).to_be_bytes());
        request.extend_from_slice(&12u16.to_be_bytes());
        request.extend_from_slice(&(padding as u16).to_be_bytes());
        request.resize(u16::MAX as usize, 0);
        let error = tokio::time::timeout(Duration::from_secs(1), pool.exchange(&request, None))
            .await
            .expect("a synchronous send refusal must not wait for a response")
            .unwrap_err();
        assert!(error.chain().any(|cause| {
            cause
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.raw_os_error() == Some(libc::EMSGSIZE))
        }));
        assert_eq!(pool.reusable_pending(), Some(0));
        pool.close().await;
    }

    #[tokio::test]
    async fn send_failures_preserve_errno_and_only_retire_unusable_sockets() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let request = query(1);
        for code in [
            libc::EBADF,
            libc::ENOTSOCK,
            libc::EINVAL,
            libc::EIO,
            libc::ENETUNREACH,
            libc::EADDRNOTAVAIL,
            libc::ENETDOWN,
            libc::ENODEV,
        ] {
            let pool = UdpPool::new(address, Duration::from_secs(1)).await.unwrap();
            pool.fail_next_send(io::Error::from_raw_os_error(code));
            let error = pool.exchange(&request, None).await.unwrap_err();
            assert_eq!(
                error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
                Some(code)
            );
            assert_eq!(pool.reusable_pending(), None, "errno {code}");
            assert!(!pool.is_stopped());
            assert!(pool.state.lock().pending.is_empty());
            assert_eq!(pool.state.lock().abandoned.len(), 1);
            pool.close().await;
        }
        let pool = UdpPool::new(address, Duration::from_secs(1)).await.unwrap();
        for error in [
            libc::EMSGSIZE,
            libc::EINTR,
            libc::EAGAIN,
            libc::EWOULDBLOCK,
            libc::ENOBUFS,
            libc::ENOMEM,
            libc::ECONNREFUSED,
            libc::ECONNRESET,
            libc::EPERM,
            libc::EACCES,
            libc::EHOSTUNREACH,
            libc::ETIMEDOUT,
        ]
        .into_iter()
        .map(io::Error::from_raw_os_error)
        .chain([io::Error::from(io::ErrorKind::NetworkUnreachable)])
        {
            let expected = (error.raw_os_error(), error.kind());
            pool.fail_next_send(error);
            let error = pool.exchange(&request, None).await.unwrap_err();
            let cause = error.downcast_ref::<io::Error>().unwrap();
            assert_eq!((cause.raw_os_error(), cause.kind()), expected);
            assert_eq!(pool.reusable_pending(), Some(0), "{error}");
        }
        assert_eq!(
            server.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let error = pool.exchange(&request, None).await.unwrap_err();
        assert!(error.to_string().contains("timed out"));
        assert_eq!(pool.reusable_pending(), Some(0));
        pool.close().await;
    }

    #[tokio::test]
    async fn stale_borrow_refuses_registration_and_hard_termination_takes_precedence() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for close in [false, true] {
            let pool = UdpPool::new(server.local_addr().unwrap(), Duration::from_secs(1))
                .await
                .unwrap();
            let request = query(0);
            let mut pending = std::pin::pin!(pool.exchange(&request, None));
            if !close {
                let mut packet = [0; 512];
                tokio::select! {
                    result = &mut pending => panic!("early reply: {result:?}"),
                    packet = server.recv_from(&mut packet) => packet.unwrap(),
                };
            }
            let stale = Arc::clone(&pool);
            pool.fail_next_send(io::Error::from_raw_os_error(libc::ENETUNREACH));
            pool.exchange(&query(1), None).await.unwrap_err();
            let before = pool.state.lock().next_nonce;
            // A second send would mask the first cause and consume another ID.
            pool.fail_next_send(io::Error::from_raw_os_error(libc::ENODEV));
            let error = stale.exchange(&query(2), None).await.unwrap_err();
            assert_eq!(
                error.downcast_ref::<io::Error>().unwrap().raw_os_error(),
                Some(libc::ENETUNREACH)
            );
            assert_eq!(pool.state.lock().next_nonce, before);
            if close {
                pool.close().await;
                assert!(
                    stale
                        .exchange(&query(3), None)
                        .await
                        .unwrap_err()
                        .to_string()
                        .contains("closed")
                );
            } else {
                assert!(futures::poll!(pending.as_mut()).is_pending());
                pool.stop(io::Error::from_raw_os_error(libc::EBADF));
                let std::task::Poll::Ready(Err(in_flight)) = futures::poll!(pending.as_mut())
                else {
                    panic!("hard stop must immediately fail the in-flight query");
                };
                for error in [
                    in_flight,
                    stale.exchange(&query(3), None).await.unwrap_err(),
                ] {
                    assert!(error.chain().any(|cause| {
                        cause
                            .downcast_ref::<io::Error>()
                            .is_some_and(|e| e.raw_os_error() == Some(libc::EBADF))
                    }));
                }
                pool.close().await;
            }
        }
    }

    #[tokio::test]
    async fn successful_exchange_quarantines_pool_id() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let (first_id_tx, first_id_rx) = oneshot::channel();
        let responder = tokio::spawn(async move {
            let mut buffer = [0_u8; 512];
            let (first_len, first_peer) = server.recv_from(&mut buffer).await.unwrap();
            let first_id = u16::from_be_bytes([buffer[0], buffer[1]]);
            let _ = first_id_tx.send(first_id);
            let mut first_response = buffer[..first_len].to_vec();
            first_response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
            server.send_to(&first_response, first_peer).await.unwrap();

            let (second_len, second_peer) = server.recv_from(&mut buffer).await.unwrap();
            let mut second_response = buffer[..second_len].to_vec();
            second_response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
            server.send_to(&second_response, second_peer).await.unwrap();
        });
        let pool = UdpPool::new(address, Duration::from_secs(1)).await.unwrap();

        pool.exchange(&query(0x1234), None).await.unwrap();
        let first_id = first_id_rx.await.unwrap();
        {
            let state = pool.state.lock();
            assert!(UdpPool::is_retired(&state, first_id));
            assert_ne!(UdpPool::allocate_id_from(&state, first_id), Some(first_id));
            assert!(state.answered.iter().any(|(_, id)| *id == first_id));
            assert!(state.abandoned.is_empty());
        }
        pool.exchange(&query(0x5678), None).await.unwrap();

        pool.close().await;
        responder.await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn refused_peer_fails_promptly_and_recovers_without_socket_replacement() {
        // The loop frees a port and rebinds it below. IPv4 uses a loopback
        // address of its own, off the shared 127.0.0.1 port pool; wildcard
        // binds elsewhere can still take the freed port, so this narrows the
        // race only.
        for bind in ["127.0.0.84:0", "[::1]:0"] {
            let closed = UdpSocket::bind(bind).await.unwrap();
            let address = closed.local_addr().unwrap();
            drop(closed);
            let pool = UdpPool::new(address, Duration::from_secs(5)).await.unwrap();
            let local = pool.socket.local_addr().unwrap();
            for attempt in 0..9 {
                let error = tokio::time::timeout(
                    Duration::from_secs(1),
                    pool.exchange(&query(0x1234), None),
                )
                .await
                .unwrap_or_else(|_| panic!("{bind} refusal {attempt} waited for timeout"))
                .unwrap_err();
                assert!(error.chain().any(|cause| {
                    cause
                        .downcast_ref::<io::Error>()
                        .is_some_and(|error| error.raw_os_error() == Some(libc::ECONNREFUSED))
                }));
            }
            {
                let state = pool.state.lock();
                assert_eq!(state.abandoned.len(), 9);
                assert!(state.answered.is_empty());
            }
            let server = UdpSocket::bind(address).await.unwrap();
            let respond = async {
                let mut wire = [0; 512];
                let (length, peer) = server.recv_from(&mut wire).await.unwrap();
                assert_eq!(peer, local);
                wire[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
                server.send_to(&wire[..length], peer).await.unwrap();
            };
            let request = query(0x5678);
            let (response, ()) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(pool.exchange(&request, None), respond)
            })
            .await
            .unwrap();
            assert_eq!(&response.unwrap()[..2], &0x5678_u16.to_be_bytes());
            pool.close().await;
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn packet_error_does_not_fail_another_pending_query() {
        tokio::time::timeout(Duration::from_secs(5), async {
            // `server` is dropped and its port rebound below. A loopback address
            // of its own keeps the port off the shared 127.0.0.1 pool; wildcard
            // binds can still take it, so this narrows the race only.
            let server = UdpSocket::bind("127.0.0.83:0").await.unwrap();
            let address = server.local_addr().unwrap();
            let pool = UdpPool::new(address, Duration::from_secs(3)).await.unwrap();
            let first_query = query(0x1234);
            let second_query = query(0x5678);
            let mut first = Box::pin(pool.exchange(&first_query, None));
            let mut second = Box::pin(pool.exchange(&second_query, None));
            let mut first_wire = [0; 512];
            let (first_len, _) = tokio::select! {
                reply = &mut first => panic!("first query ended before its peer received it: {reply:?}"),
                packet = server.recv_from(&mut first_wire) => packet.unwrap(),
            };
            let mut second_wire = [0; 512];
            let (second_len, second_peer) = tokio::select! {
                reply = &mut second => panic!("second query ended before its peer received it: {reply:?}"),
                packet = server.recv_from(&mut second_wire) => packet.unwrap(),
            };
            drop(server);
            // Produce a real ICMP quote for the first wire ID while both queries wait.
            pool.socket.send(&first_wire[..first_len]).await.unwrap();
            first.await.unwrap_err();
            let recovered = UdpSocket::bind(address).await.unwrap();
            second_wire[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
            recovered.send_to(&second_wire[..second_len], second_peer).await.unwrap();
            let response = second.await.expect("unrelated pending query must retain its response");
            assert_eq!(&response[..2], &0x5678_u16.to_be_bytes());
            pool.close().await;
        }).await.expect("packet-local error exchange stalled");
    }

    #[tokio::test]
    async fn fatal_socket_error_fails_all_waiters_and_future_queries() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pool = UdpPool::new(server.local_addr().unwrap(), Duration::from_secs(5))
            .await
            .unwrap();
        let first_query = query(0x1234);
        let second_query = query(0x5678);
        let mut first = Box::pin(pool.exchange(&first_query, None));
        let mut second = Box::pin(pool.exchange(&second_query, None));
        assert!(futures::poll!(first.as_mut()).is_pending());
        assert!(futures::poll!(second.as_mut()).is_pending());
        pool.stop(io::Error::from_raw_os_error(libc::EBADF));
        for error in [
            first.await.unwrap_err(),
            second.await.unwrap_err(),
            pool.exchange(&query(1), None).await.unwrap_err(),
        ] {
            assert!(error.chain().any(|cause| {
                cause
                    .downcast_ref::<io::Error>()
                    .is_some_and(|error| error.raw_os_error() == Some(libc::EBADF))
            }));
        }
        pool.close().await;
    }

    #[tokio::test]
    async fn cancelled_exchange_rejects_delayed_wire_response() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let pool = UdpPool::new(address, Duration::from_secs(60))
            .await
            .unwrap();

        let first_pool = Arc::clone(&pool);
        let first = tokio::spawn(async move { first_pool.exchange(&query(0x1234), None).await });
        let mut first_wire = [0_u8; 512];
        let (first_len, first_peer) = server.recv_from(&mut first_wire).await.unwrap();
        let first_id = u16::from_be_bytes(first_wire[..2].try_into().unwrap());
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        {
            let state = pool.state.lock();
            assert!(!state.pending.contains_key(&first_id));
            assert!(UdpPool::is_retired(&state, first_id));
            assert!(state.abandoned.iter().any(|(_, id)| *id == first_id));
            assert!(state.answered.is_empty());
        }

        let second_pool = Arc::clone(&pool);
        let mut second =
            tokio::spawn(async move { second_pool.exchange(&query(0x5678), None).await });
        let mut second_wire = [0_u8; 512];
        let (second_len, second_peer) = server.recv_from(&mut second_wire).await.unwrap();
        assert_ne!(
            u16::from_be_bytes(second_wire[..2].try_into().unwrap()),
            first_id
        );

        first_wire[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        server
            .send_to(&first_wire[..first_len], first_peer)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut second)
                .await
                .is_err(),
            "a delayed response for the cancelled wire ID completed its successor"
        );

        second_wire[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        server
            .send_to(&second_wire[..second_len], second_peer)
            .await
            .unwrap();
        let response = second.await.unwrap().unwrap();
        assert_eq!(&response[..2], &0x5678_u16.to_be_bytes());
        pool.close().await;
    }

    #[tokio::test]
    async fn close_wakes_pending_exchange_and_joins_receive_task() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let (received, received_rx) = oneshot::channel();
        let responder = tokio::spawn(async move {
            let mut buffer = [0_u8; 512];
            server.recv_from(&mut buffer).await.unwrap();
            let _ = received.send(());
        });
        let active = Arc::new(AtomicUsize::new(0));
        let pool = UdpPool::new_tracked(address, Duration::from_secs(60), Arc::clone(&active))
            .await
            .unwrap();
        assert_eq!(active.load(std::sync::atomic::Ordering::SeqCst), 1);
        let exchange_pool = Arc::clone(&pool);
        let exchange =
            tokio::spawn(async move { exchange_pool.exchange(&query(0x1234), None).await });
        received_rx.await.unwrap();

        pool.close().await;

        let error = tokio::time::timeout(Duration::from_secs(1), exchange)
            .await
            .expect("pending exchange did not wake during close")
            .unwrap()
            .expect_err("closed receive task cannot answer a pending exchange");
        assert!(error.to_string().contains("receive loop stopped"));
        assert_eq!(active.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(
            pool.exchange(&query(0x5678), None,)
                .await
                .expect_err("closed pool rejects exchanges")
                .to_string()
                .contains("closed")
        );
        responder.await.unwrap();
    }

    #[test]
    fn answered_and_abandoned_ids_expire_independently() {
        let now = Instant::now();
        let mut state = State::new();
        UdpPool::retire_id(&mut state, 0, Retirement::Abandoned, now);
        UdpPool::retire_id(
            &mut state,
            1,
            Retirement::Answered,
            now + Duration::from_secs(2),
        );
        UdpPool::retire_id(
            &mut state,
            2,
            Retirement::Answered,
            now + Duration::from_millis(2100),
        );

        UdpPool::purge_retired(&mut state, now + Duration::from_millis(2500));
        assert!(UdpPool::is_retired(&state, 0));
        assert!(!UdpPool::is_retired(&state, 1));
        assert!(UdpPool::is_retired(&state, 2));
        assert_eq!(UdpPool::allocate_id_from(&state, 1), Some(1));

        UdpPool::purge_retired(&mut state, now + Duration::from_secs(3));
        assert!(state.answered.is_empty());
        assert!(state.abandoned.is_empty());
        assert_eq!(UdpPool::allocate_id_from(&state, 0), Some(0));
    }

    #[test]
    fn occupied_bitmap_finds_the_only_free_id_from_every_word_boundary() {
        let mut state = State::new();
        state.occupied.fill(u64::MAX);
        assert_eq!(UdpPool::allocate_id_from(&state, 0), None);
        for free in [0, 1, 63, 64, 32768, u16::MAX] {
            UdpPool::set_occupied(&mut state, free, false);
            for start in [0, 63, 64, 32767, 32768, u16::MAX] {
                assert_eq!(UdpPool::allocate_id_from(&state, start), Some(free));
            }
            UdpPool::set_occupied(&mut state, free, true);
        }
    }

    #[tokio::test]
    async fn id_exhaustion_is_a_pre_send_capacity_refusal() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pool = UdpPool::new(server.local_addr().unwrap(), Duration::from_secs(1))
            .await
            .unwrap();
        pool.exhaust_ids();
        let error = pool.exchange(&query(1), None).await.unwrap_err();
        assert!(error.is::<UdpPoolCapacity>());
        assert_eq!(
            honk_outbound::proxy::packet_rejection(&error),
            Some(honk_outbound::proxy::PacketRejection::Capacity)
        );
        let mut wire = [0; 512];
        assert_eq!(
            server.try_recv_from(&mut wire).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        pool.close().await;
    }

    #[tokio::test]
    async fn saturation_rejects_registration_without_sending_another_packet() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pool = UdpPool::new(server.local_addr().unwrap(), Duration::from_secs(60))
            .await
            .unwrap();
        let mut exchanges = tokio::task::JoinSet::new();
        let mut wire = [0; 512];
        for id in 0..MAX_PENDING {
            let pool = Arc::clone(&pool);
            exchanges.spawn(async move { pool.exchange(&query(id as u16), None).await });
            server.recv_from(&mut wire).await.unwrap();
        }
        let error = pool.exchange(&query(0xffff), None).await.unwrap_err();
        assert!(error.is::<UdpPoolCapacity>());
        assert_eq!(
            honk_outbound::proxy::packet_rejection(&error),
            Some(honk_outbound::proxy::PacketRejection::Capacity)
        );
        assert_eq!(
            server.try_recv_from(&mut wire).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        exchanges.abort_all();
        while exchanges.join_next().await.is_some() {}
        assert_eq!(pool.reusable_pending(), Some(0));
        assert_eq!(pool.state.lock().abandoned.len(), MAX_PENDING);
        pool.close().await;
    }

    #[tokio::test]
    async fn dropped_receive_task_retains_credit_until_its_socket_is_destroyed() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let budget = DnsSocketBudget::new(1);
        let permit = budget.try_acquire().unwrap();
        let active = Arc::new(AtomicUsize::new(0));
        let pool = UdpPool::new_budgeted(
            server.local_addr().unwrap(),
            Duration::from_secs(1),
            Duration::from_secs(1),
            permit,
            None,
            &budget,
            Arc::clone(&active),
        )
        .await
        .unwrap();
        let socket = Arc::clone(&pool.socket);
        drop(pool);
        tokio::time::timeout(Duration::from_secs(1), async {
            while active.load(std::sync::atomic::Ordering::SeqCst) != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(budget.available_sockets(), 0);
        drop(socket);
        assert_eq!(budget.available_sockets(), 1);
    }
}
