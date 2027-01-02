use crate::observe::meter::CoreFlowMeter;
use honk_outbound::tls::{TlsConnector, TlsStream};
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use super::dial::CarrierIo;
use super::retry::exchange_with_route_retry;
use super::{DialContext, RouteExchange, TransportPass};

const MAX_IDLE_STREAMS: usize = 4;

pub(super) enum IdlePoolState {
    Open,
    Closed,
}

pub(super) struct IdleStream<S> {
    io: S,
    // Each routed query on a reused stream needs a fresh wire ID.
    next_id: u16,
}

#[derive(Debug, thiserror::Error)]
#[error("reused idle DNS stream failed")]
pub(super) struct ReusedStreamFailure(#[source] anyhow::Error);

/// Pop an idle stream or dial a fresh one, run one length-prefixed exchange,
/// and return the stream to the pool on success (DoT / plain-TCP shared shape).
pub(super) async fn idle_pool_exchange<S, Dial, DialFut>(
    lifecycle: &tokio::sync::RwLock<IdlePoolState>,
    idle: &Mutex<Vec<IdleStream<S>>>,
    dial: Dial,
    query: super::WireQuery<'_>,
    query_timeout: Duration,
    feedback: Option<(Option<&super::AttemptFeedback>, Option<TransportPass>)>,
    routed: bool,
) -> anyhow::Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
    Dial: FnOnce() -> DialFut,
    DialFut: Future<Output = anyhow::Result<S>>,
{
    let lifecycle = lifecycle.read().await;
    match *lifecycle {
        IdlePoolState::Open => {}
        IdlePoolState::Closed => anyhow::bail!("DNS transport pool is closed"),
    }
    let (reporter, pass) = feedback.unwrap_or_default();
    // A replacement has no retry left. Release the idle stream's credit before dialing fresh.
    let taken = idle.lock().pop();
    let taken = taken.filter(|_| pass != Some(TransportPass::ScoreReplacement));
    let reused = taken.is_some();
    let mut stream = match taken {
        Some(s) => {
            super::lifecycle::attached();
            s
        }
        None => IdleStream {
            io: dial().await?,
            next_id: 0,
        },
    };
    if let Some(reporter) = reporter {
        reporter.setup_succeeded();
    }
    let resp = super::framing::exchange_length_prefixed_reported(
        &mut stream.io,
        query,
        query_timeout,
        reporter,
        routed.then_some(stream.next_id),
    )
    .await
    .map_err(|error| {
        if reused {
            // The upstream may have expired all idle streams, not the selected leaf.
            idle.lock().clear();
            if pass == Some(TransportPass::First) && super::retry::should_retry(&error) {
                return anyhow::Error::new(ReusedStreamFailure(error));
            }
        }
        error
    })?;
    if routed {
        let Some(next_id) = stream.next_id.checked_add(1) else {
            return Ok(resp);
        };
        stream.next_id = next_id;
    }
    let mut guard = idle.lock();
    if guard.len() < MAX_IDLE_STREAMS {
        guard.push(stream);
    }
    drop(lifecycle);
    Ok(resp)
}

pub(super) async fn close_idle_pool<S>(
    lifecycle: &tokio::sync::RwLock<IdlePoolState>,
    idle: &Mutex<Vec<IdleStream<S>>>,
    timeout: Duration,
) where
    S: AsyncWrite + Unpin,
{
    let mut lifecycle = lifecycle.write().await;
    match *lifecycle {
        IdlePoolState::Closed => return,
        IdlePoolState::Open => *lifecycle = IdlePoolState::Closed,
    }
    let streams = std::mem::take(&mut *idle.lock());
    if !timeout.is_zero() {
        for mut stream in streams {
            let _ = tokio::time::timeout(timeout, stream.io.shutdown()).await;
        }
    }
}

pub trait StreamDialect: Send + Sync {
    const LABEL: &'static str;
    type Stream: AsyncRead + AsyncWrite + Unpin + Send;

    fn dial(
        &self,
        dial: &DialContext,
        routed: bool,
    ) -> impl Future<Output = anyhow::Result<Self::Stream>> + Send;
}

/// Monomorphized idle pool shared by plain DNS-over-TCP (RFC 7766) and DoT (RFC 7858).
pub struct StreamPool<D: StreamDialect> {
    dial: DialContext,
    dialect: D,
    lifecycle: tokio::sync::RwLock<IdlePoolState>,
    idle: Mutex<Vec<IdleStream<D::Stream>>>,
}

impl<D: StreamDialect> StreamPool<D> {
    fn with_dialect(dial: DialContext, dialect: D) -> Self {
        Self {
            dial,
            dialect,
            lifecycle: tokio::sync::RwLock::new(IdlePoolState::Open),
            idle: Mutex::new(Vec::new()),
        }
    }

    pub async fn exchange(
        self: &Arc<Self>,
        raw_query: &[u8],
        feedback: Option<CoreFlowMeter>,
    ) -> anyhow::Result<Vec<u8>> {
        self.exchange_routed(
            (raw_query, Default::default()),
            feedback.map(super::AttemptFeedback::Admitted),
            None,
            None,
        )
        .await
    }

    pub(crate) async fn exchange_routed(
        self: &Arc<Self>,
        query: super::WireQuery<'_>,
        feedback: Option<super::AttemptFeedback>,
        route: Option<RouteExchange<'_>>,
        pass: Option<TransportPass>,
    ) -> anyhow::Result<Vec<u8>> {
        let routed = route.is_some();
        exchange_with_route_retry(
            D::LABEL,
            query.0,
            |reporter| async move {
                idle_pool_exchange(
                    &self.lifecycle,
                    &self.idle,
                    || self.dialect.dial(&self.dial, routed),
                    query,
                    self.dial.query_timeout,
                    Some((reporter.as_ref(), pass)),
                    routed,
                )
                .await
            },
            |_| async {},
            feedback,
            route,
            pass.map(|pass| pass != TransportPass::First),
        )
        .await
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.idle.lock().is_empty()
    }

    pub(crate) async fn close(&self, grace: Duration) {
        close_idle_pool(
            &self.lifecycle,
            &self.idle,
            grace.min(self.dial.query_timeout),
        )
        .await;
    }
}

pub struct PlainTcp;

impl StreamDialect for PlainTcp {
    const LABEL: &'static str = "TCP DNS";
    type Stream = Box<dyn crate::proxy::AsyncReadWrite>;

    async fn dial(&self, dial: &DialContext, _routed: bool) -> anyhow::Result<Self::Stream> {
        if dial.proxy.is_some() {
            dial.dial_tcp_boxed().await
        } else {
            Ok(Box::new(dial.dial_tcp().await?))
        }
    }
}

pub struct TlsTcp {
    connector: TlsConnector,
}

impl StreamDialect for TlsTcp {
    const LABEL: &'static str = "DoT";
    type Stream = TlsStream<CarrierIo<Box<dyn crate::proxy::AsyncReadWrite>>>;

    async fn dial(&self, dial: &DialContext, routed: bool) -> anyhow::Result<Self::Stream> {
        let server_name = dial.endpoint.sni.clone();
        let via_proxy = dial.proxy.is_some();
        let deadline = tokio::time::Instant::now() + dial.dial_timeout;
        let tcp = dial.dial_tcp_boxed_until(deadline).await?;
        let retain = routed
            && dial
                .proxy
                .as_ref()
                .is_some_and(|proxy| proxy.route.is_none());
        let (tcp, _) = CarrierIo::capture(tcp, retain);
        tokio::time::timeout_at(deadline, self.connector.connect(&server_name, tcp))
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "DoT dial and TLS handshake timed out after {:?}",
                    dial.dial_timeout
                )
            })?
            .map_err(|error| {
                let route = if via_proxy { " (via proxy)" } else { "" };
                let context = format!("DoT TLS handshake{route}: {error}");
                if routed {
                    error.context(context)
                } else {
                    anyhow::Error::msg(context)
                }
            })
    }
}

/// Idle-pool plain-TCP DNS client for one upstream (RFC 7766).
pub type TcpPool = StreamPool<PlainTcp>;

impl TcpPool {
    pub fn new(dial: DialContext) -> Arc<Self> {
        Arc::new(Self::with_dialect(dial, PlainTcp))
    }
}

/// Idle-pool DoT client for one upstream (RFC 7858).
pub type DotPool = StreamPool<TlsTcp>;

impl DotPool {
    pub fn new(dial: DialContext) -> anyhow::Result<Arc<Self>> {
        let connector = honk_outbound::tls::build_dns_connector(false, b"\x03dot")?;
        Ok(Arc::new(Self::with_dialect(dial, TlsTcp { connector })))
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        DnsSocketBudget,
        framing::{read_length_prefixed, write_length_prefixed},
    };
    use super::*;
    use crate::dns::endpoint::DnsEndpoint;
    use honk_config::types::DnsProtocol;
    use honk_dns::wire::build_dns_query;
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    async fn serve(listener: Arc<TcpListener>) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut response = read_length_prefixed(&mut stream, Duration::from_secs(2))
            .await
            .unwrap();
        response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        write_length_prefixed(&mut stream, &response).await.unwrap();
        assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn idle_tcp_credit_blocks_cold_transport_and_survives_creator_cancellation() {
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let first_server = tokio::spawn(serve(Arc::clone(&listener)));
        let budget = DnsSocketBudget::new(1);
        let dial = DialContext {
            endpoint: DnsEndpoint::parse(
                &listener.local_addr().unwrap().to_string(),
                DnsProtocol::Tcp,
                None,
            )
            .unwrap(),
            query_timeout: Duration::from_secs(2),
            dial_timeout: Duration::from_secs(2),
            socket_budget: budget.clone(),
            proxy: None,
        };
        let pool = TcpPool::new(dial.clone());
        let cold_pool = TcpPool::new(DialContext {
            dial_timeout: Duration::from_millis(200),
            ..dial
        });
        let query = build_dns_query("example.com", 1);
        let response = pool.exchange(&query, None).await.unwrap();
        assert!(super::super::is_valid_response(&query, &response));
        assert_eq!(
            budget.available_sockets(),
            0,
            "idle TCP released its credit"
        );

        let mut blocked = Box::pin(cold_pool.exchange(&query, None));
        tokio::select! {
            biased;
            result = &mut blocked => panic!("cold transport escaped admission: {result:?}"),
            _ = listener.accept() => panic!("cold transport created an unbudgeted socket"),
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
        drop(blocked);
        assert_eq!(
            budget.available_sockets(),
            0,
            "cancellation stole the idle credit"
        );

        let error = tokio::select! {
            result = cold_pool.exchange(&query, None) => result.unwrap_err(),
            _ = listener.accept() => panic!("cold transport created a socket past admission"),
        };
        assert_eq!(
            honk_outbound::proxy::packet_rejection(&error),
            Some(honk_outbound::proxy::PacketRejection::Capacity)
        );
        assert_eq!(budget.available_sockets(), 0);

        pool.close(Duration::MAX).await;
        assert_eq!(
            budget.available_sockets(),
            1,
            "cancelled creator leaked a credit"
        );
        tokio::time::timeout(Duration::from_secs(2), first_server)
            .await
            .unwrap()
            .unwrap();

        let cold_server = tokio::spawn(serve(listener));
        let response = cold_pool.exchange(&query, None).await.unwrap();
        assert!(super::super::is_valid_response(&query, &response));
        assert_eq!(budget.available_sockets(), 0);
        cold_pool.close(Duration::MAX).await;
        assert_eq!(budget.available_sockets(), 1);
        tokio::time::timeout(Duration::from_secs(2), cold_server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn a_retry_dials_after_the_upstream_closed_the_idle_streams() {
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let address = listener.local_addr().unwrap();
        let pool = TcpPool::new(DialContext {
            endpoint: DnsEndpoint::parse(&address.to_string(), DnsProtocol::Tcp, None).unwrap(),
            query_timeout: Duration::from_secs(2),
            dial_timeout: Duration::from_secs(2),
            socket_budget: DnsSocketBudget::new(8),
            proxy: None,
        });
        for _ in 0..2 {
            let (io, peer) = tokio::io::duplex(64);
            drop(peer);
            pool.idle.lock().push(IdleStream {
                io: Box::new(io),
                next_id: 0,
            });
        }
        let server = tokio::spawn(serve(Arc::clone(&listener)));
        let query = build_dns_query("example.com", 1);
        let exchange =
            |retry| pool.exchange_routed((&query, Default::default()), None, None, Some(retry));
        let error = exchange(TransportPass::First).await.unwrap_err();
        assert!(error.is::<super::super::ProtocolRetry>());
        let response = exchange(TransportPass::Retry).await.unwrap();
        assert!(super::super::is_valid_response(&query, &response));
        assert_eq!(pool.idle.lock().len(), 1);
        pool.idle.lock().clear();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn idle_proxy_stream_slot_blocks_cold_transport_until_pool_close() {
        use super::super::ProxyDial;

        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let address = listener.local_addr().unwrap();
        let first_server = tokio::spawn(serve(Arc::clone(&listener)));
        let node = honk_config::Config::builtin_direct_node();
        let generation = Arc::new(
            honk_outbound::runtime::OutboundRuntimeRegistry::build(std::slice::from_ref(&node))
                .unwrap(),
        );
        let budget = DnsSocketBudget::new(1);
        let dial = DialContext {
            endpoint: DnsEndpoint::parse(&address.to_string(), DnsProtocol::Tcp, None).unwrap(),
            query_timeout: Duration::from_secs(2),
            dial_timeout: Duration::from_secs(2),
            socket_budget: budget.clone(),
            proxy: Some(ProxyDial {
                registry: Arc::new(crate::proxy::ProxyRegistry::default_resolver().unwrap()),
                generation: Some(generation),
                node,
                route: None,
            }),
        };
        let pool = TcpPool::new(dial.clone());
        let cold_pool = TcpPool::new(DialContext {
            dial_timeout: Duration::from_millis(200),
            ..dial
        });
        let query = build_dns_query("example.com", 1);
        let response = pool.exchange(&query, None).await.unwrap();
        assert!(super::super::is_valid_response(&query, &response));
        assert_eq!(budget.available_proxy_streams(), 0);
        assert_eq!(budget.available_sockets(), 1);

        let mut blocked = Box::pin(cold_pool.exchange(&query, None));
        tokio::select! {
            biased;
            result = &mut blocked => panic!("cold proxy escaped admission: {result:?}"),
            _ = listener.accept() => panic!("cold proxy created a socket without a stream slot"),
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
        drop(blocked);
        assert_eq!(
            budget.available_proxy_streams(),
            0,
            "cancellation released the idle proxy's stream slot"
        );

        let error = tokio::select! {
            result = cold_pool.exchange(&query, None) => result.unwrap_err(),
            _ = listener.accept() => panic!("cold proxy created a socket past admission"),
        };
        assert_eq!(
            honk_outbound::proxy::packet_rejection(&error),
            Some(honk_outbound::proxy::PacketRejection::Capacity)
        );
        assert_eq!(budget.available_proxy_streams(), 0);

        pool.close(Duration::MAX).await;
        assert_eq!(budget.available_proxy_streams(), 1);
        tokio::time::timeout(Duration::from_secs(2), first_server)
            .await
            .unwrap()
            .unwrap();

        let cold_server = tokio::spawn(serve(listener));
        let response = cold_pool.exchange(&query, None).await.unwrap();
        assert!(super::super::is_valid_response(&query, &response));
        assert_eq!(budget.available_proxy_streams(), 0);
        cold_pool.close(Duration::MAX).await;
        assert_eq!(budget.available_proxy_streams(), 1);
        assert_eq!(budget.available_sockets(), 1);
        tokio::time::timeout(Duration::from_secs(2), cold_server)
            .await
            .unwrap()
            .unwrap();
    }
}
