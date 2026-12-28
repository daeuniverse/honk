//! Low-level outbound networking helpers.

mod network;
#[cfg(all(test, feature = "socket-protect"))]
pub(crate) mod protect_tests;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) mod receive_limits;
#[cfg(target_os = "linux")]
mod receive_window;
pub use network::{
    NetworkEpoch, SocketAdmission, current_network_epoch, has_socket_protection_error,
    open_outbound_socket, socket_protection_refused, socket_protection_terminal,
};
#[cfg(feature = "socket-protect")]
pub use network::{
    ProtectLease, ProtectPolicy, SocketProtector, advance_network_epoch, set_protect_policy,
};
pub(crate) use network::{ProtectionError, ipv6_disabled_error};

use std::io;
use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::net::TcpStream;

const EINPROGRESS: i32 = libc::EINPROGRESS;

#[inline]
pub(crate) fn retry_interrupted<T>(mut call: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match call() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

/// Retry only a syscall that committed nothing; even a short positive prefix is final.
#[inline]
pub fn datagram_syscall(mut call: impl FnMut() -> isize) -> io::Result<usize> {
    retry_interrupted(|| match call() {
        n if n < 0 => Err(io::Error::last_os_error()),
        n => Ok(n as usize),
    })
}

/// A failed TCP connect to the proxy endpoint, before any proxy handshake.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct ProxyConnectFailure(#[source] io::Error);

static BYPASS_MARK: OnceLock<(u32, bool)> = OnceLock::new();

/// Process-wide mark and enforcement policy; initialize before startup network I/O.
pub fn init_dae_socket_mark(mark: u32, required: bool) -> io::Result<()> {
    if mark == 0
        || mark & (honk_ebpf_common::SKB_MARK_RESERVED_MASK | honk_ebpf_common::TPROXY_MARK) != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket bypass mark must be nonzero and exclude datapath-reserved and TPROXY bits",
        ));
    }
    if *BYPASS_MARK.get_or_init(|| (mark, required)) != (mark, required) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "socket bypass mark or enforcement policy is already initialized differently",
        ));
    }
    Ok(())
}

/// Effective process mark, retaining the legacy default for standalone users.
pub fn bypass_mark() -> u32 {
    BYPASS_MARK
        .get()
        .map_or(honk_ebpf_common::DAE_BYPASS_MARK, |&(mark, _)| mark)
}

/// Set `SO_MARK`, tolerating permission denial only when the process mark is optional.
#[cfg(target_os = "linux")]
pub fn set_mark_best_effort(socket: &socket2::Socket, mark: u32) -> io::Result<()> {
    if BYPASS_MARK.get().is_some_and(|&(_, required)| required) {
        return set_mark_verified(socket, mark);
    }
    set_mark_result_best_effort(socket.set_mark(mark))
}

/// Apply the best-effort `SO_MARK` error contract to an already attempted
/// mark operation. This is also the deterministic injection seam for callers.
#[cfg(target_os = "linux")]
pub fn set_mark_result_best_effort(result: io::Result<()>) -> io::Result<()> {
    match result {
        Ok(()) => Ok(()),
        Err(e)
            if e.kind() == io::ErrorKind::PermissionDenied
                && !BYPASS_MARK.get().is_some_and(|&(_, required)| required) =>
        {
            static ONCE: std::sync::Once = std::sync::Once::new();
            ONCE.call_once(|| {
                tracing::debug!("SO_MARK denied (unprivileged); continuing without bypass mark");
            });
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Set and read back the complete `SO_MARK`; every error or mismatch is fatal.
#[cfg(target_os = "linux")]
pub fn set_mark_verified(socket: &socket2::Socket, mark: u32) -> io::Result<()> {
    socket.set_mark(mark)?;
    let actual = socket.mark()?;
    if actual != mark {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("SO_MARK readback mismatch: expected {mark:#x}, received {actual:#x}"),
        ));
    }
    Ok(())
}

/// Bind a nonblocking TCP listener, verifying an optional mark before bind/listen.
pub fn bind_tcp_listener(
    address: SocketAddr,
    egress_mark: Option<u32>,
) -> io::Result<std::net::TcpListener> {
    let domain = if address.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    #[cfg(target_os = "linux")]
    if let Some(mark) = egress_mark {
        set_mark_verified(&socket, mark)?;
    }
    #[cfg(not(target_os = "linux"))]
    if egress_mark.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "required socket marks need Linux",
        ));
    }
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// Apply TCP keepalive tuning (idle 15s, interval 10s, 3 probes) via
/// socket2's safe API — no raw setsockopt. The first probe must fire well
/// inside a server's idle-kill window (AnyTLS servers drop idle sessions
/// around 30s): with a 60s first probe, warm mux sessions silently became
/// corpses that only a real flow would discover (mihomo #1891).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn apply_tcp_keepalive(socket: &socket2::Socket) -> io::Result<()> {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(10))
        .with_retries(3);
    socket.set_tcp_keepalive(&keepalive)
}

/// Create a nonblocking TCP socket for `addr`, nodelay + keepalive tuned,
/// optionally `SO_MARK`ed so the eBPF datapath treats it as control-plane
/// traffic and does not re-route it.
async fn new_tcp_socket(
    addr: &SocketAddr,
    _mark: Option<u32>,
) -> io::Result<(socket2::Socket, SocketAdmission)> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let (socket, admission) =
        open_outbound_socket(Some(addr.ip()), domain, socket2::Type::STREAM, None).await?;
    socket.set_nonblocking(true)?;
    socket.set_tcp_nodelay(true)?;
    socket.set_keepalive(true)?;
    #[cfg(target_os = "linux")]
    {
        if !admission.uses_protector()
            && let Some(mark) = _mark
        {
            set_mark_best_effort(&socket, mark)?;
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    apply_tcp_keepalive(&socket)?;
    Ok((socket, admission))
}

/// Create a TCP stream to `addr`, optionally setting `SO_MARK` before the
/// handshake so the local eBPF datapath treats it as control-plane traffic
/// and does not re-route it.
pub async fn connect_marked_addr(
    addr: SocketAddr,
    mark: Option<u32>,
    connect_timeout: Duration,
) -> io::Result<TcpStream> {
    connect_marked_addr_observed(addr, mark, connect_timeout, TcpPeer::Direct).await
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpPeer {
    Direct,
    Proxy,
    Resolver,
}

pub(crate) async fn connect_marked_addr_observed(
    addr: SocketAddr,
    mark: Option<u32>,
    connect_timeout: Duration,
    peer: TcpPeer,
) -> io::Result<TcpStream> {
    use crate::runtime::flow_observation::{
        ResolutionLocation, TransportAttempt, TransportError, TransportStatus,
    };
    let mut attempt = TransportAttempt::start(Some(addr), ResolutionLocation::Unknown);
    let result = connect_marked_addr_inner(addr, mark, connect_timeout, peer).await;
    if let Some(attempt) = &mut attempt {
        attempt.finish(
            if result.is_ok() {
                TransportStatus::Succeeded
            } else {
                TransportStatus::Failed
            },
            result.as_ref().err().map(|error| match error.kind() {
                io::ErrorKind::TimedOut => TransportError::Timeout,
                io::ErrorKind::ConnectionRefused => TransportError::ConnectionRefused,
                _ => TransportError::ConnectFailed,
            }),
        );
    }
    result
}

/// A target failure reported by connect(2) or SO_ERROR, not by socket setup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectConnectFailure {
    Unreachable,
    Refused,
}

#[derive(Debug, thiserror::Error)]
#[error("{source}")]
struct DirectConnectNote {
    target: SocketAddr,
    failure: DirectConnectFailure,
    source: io::Error,
}

impl DirectConnectFailure {
    /// Only for the direct socket's connect result, never bind, protection or readiness.
    pub fn annotate(target: SocketAddr, error: io::Error) -> io::Error {
        let errno = error.raw_os_error();
        let source = crate::socket_error::PhysicalSocketError::annotate(target.ip(), error);
        let failure = match errno {
            Some(libc::ENETUNREACH | libc::EHOSTUNREACH | libc::ENETDOWN | libc::EHOSTDOWN) => {
                Self::Unreachable
            }
            Some(libc::ECONNREFUSED) => Self::Refused,
            _ => return source,
        };
        io::Error::new(
            source.kind(),
            DirectConnectNote {
                target,
                failure,
                source,
            },
        )
    }

    pub fn extract(target: SocketAddr, error: &anyhow::Error) -> Option<Self> {
        if has_socket_protection_error(error) {
            return None;
        }
        let note = crate::proxy::find_cause::<DirectConnectNote>(error.as_ref())?;
        (note.target == target).then_some(note.failure)
    }
}

fn tcp_connect_error(peer: TcpPeer, addr: SocketAddr, error: io::Error) -> io::Error {
    if peer == TcpPeer::Direct {
        return DirectConnectFailure::annotate(addr, error);
    }
    let error = if peer == TcpPeer::Resolver {
        error
    } else {
        crate::socket_error::PhysicalSocketError::annotate(addr.ip(), error)
    };
    if peer == TcpPeer::Proxy
        && matches!(
            error.kind(),
            io::ErrorKind::ConnectionRefused
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::TimedOut
                | io::ErrorKind::HostUnreachable
                | io::ErrorKind::NetworkUnreachable
        )
    {
        io::Error::new(error.kind(), ProxyConnectFailure(error))
    } else {
        error
    }
}

async fn connect_marked_addr_inner(
    addr: SocketAddr,
    mark: Option<u32>,
    connect_timeout: Duration,
    peer: TcpPeer,
) -> io::Result<TcpStream> {
    let (socket, admission) = new_tcp_socket(&addr, mark).await?;
    let connect_error = |error| tcp_connect_error(peer, addr, error);
    #[cfg(target_os = "linux")]
    let prepared = receive_window::prepare(&socket, addr.ip());
    let stream = match socket.connect(&addr.into()) {
        Ok(()) => {
            let std_stream: std::net::TcpStream = socket.into();
            TcpStream::from_std(std_stream)
        }
        Err(e)
            if e.kind() == io::ErrorKind::WouldBlock || e.raw_os_error() == Some(EINPROGRESS) =>
        {
            let std_stream: std::net::TcpStream = socket.into();
            let stream = TcpStream::from_std(std_stream)?;
            tokio::time::timeout(connect_timeout, stream.writable())
                .await
                .map_err(|_| {
                    connect_error(io::Error::new(io::ErrorKind::TimedOut, "connect timeout"))
                })??;
            if let Some(e) = stream.take_error()? {
                return Err(connect_error(e));
            }
            Ok(stream)
        }
        Err(e) => Err(connect_error(e)),
    }?;
    #[cfg(target_os = "linux")]
    receive_window::tune(&stream, prepared);
    admission.epoch.check()?;
    Ok(stream)
}

/// Resolve `addr` (`host:port`) and connect to the first available address
/// with the given optional `SO_MARK`.
pub async fn connect_marked(
    addr: &str,
    mark: Option<u32>,
    connect_timeout: Duration,
) -> io::Result<TcpStream> {
    connect_marked_inner(
        addr,
        mark,
        connect_timeout,
        TcpPeer::Direct,
        crate::address_race::AddressKind::Tcp,
    )
    .await
    .map(|(stream, _)| stream)
}

async fn connect_marked_inner(
    addr: &str,
    mark: Option<u32>,
    connect_timeout: Duration,
    peer: TcpPeer,
    kind: crate::address_race::AddressKind,
) -> io::Result<(TcpStream, Option<crate::address_race::AddressHealthCommit>)> {
    // Server hostnames are resolved through the bootstrap resolver when one
    // is configured, so proxy-server DNS does not depend on the regular
    // (potentially self-intercepted) DNS path — see `bootstrap` module docs.
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "expected host:port"))?;
    let port: u16 = port
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad port"))?;
    let resolution = crate::bootstrap::resolve(host);
    // Lookup observation enlarges the resolver future embedded by every dial
    // wrapper above this one; inert builds keep their unboxed resolver.
    let resolution = Box::pin(resolution);
    let (resolution, selection) =
        crate::runtime::flow_observation::observe_resolution(resolution).await;
    let addrs: Vec<_> = resolution?
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect();
    // Address fallback stays inside one authoritative node; policy selection
    // and its dial-admission accounting remain unchanged.
    let dial = |addr: SocketAddr| {
        let selection = &selection;
        async move {
            if let Some(selection) = selection {
                selection.selected_ip(addr.ip());
            }
            connect_marked_addr_observed(addr, mark, connect_timeout, peer).await
        }
    };
    let result = match kind {
        crate::address_race::AddressKind::TcpTls => {
            crate::address_race::race_resolved_addrs_deferred(
                kind,
                &addrs,
                |e| socket_protection_terminal(e),
                dial,
            )
            .await
        }
        _ => crate::address_race::race_resolved_addrs_for(
            kind,
            &addrs,
            |e| socket_protection_terminal(e),
            dial,
        )
        .await
        .map(|res| res.map(|stream| (stream, None))),
    };
    result.unwrap_or_else(|| {
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no address",
        ))
    })
}

/// Connect to the first of the already-resolved `addrs` that accepts, racing
/// them without updating the shared endpoint health table (callers such as
/// HTTPS downloads run their own TLS handshake above this socket).
pub async fn connect_marked_resolved(
    addrs: &[SocketAddr],
    mark: Option<u32>,
    connect_timeout: Duration,
) -> io::Result<TcpStream> {
    crate::address_race::race_resolved_addrs(
        addrs,
        |e| socket_protection_terminal(e),
        |addr| connect_marked_addr(addr, mark, connect_timeout),
    )
    .await
    .unwrap_or_else(|| {
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no address",
        ))
    })
}

fn node_uses_tls(node: &honk_config::node::Node) -> bool {
    node.anytls().is_some()
        || node.tls().is_some_and(|tls| {
            tls.enabled
                || tls
                    .effective_reality_public_key()
                    .map_or(true, |key| key.is_some())
        })
}

/// Connect to a proxy server from the control plane, bypassing eBPF re-routing.
pub async fn connect_outbound(addr: &str, connect_timeout: Duration) -> io::Result<TcpStream> {
    connect_marked(addr, Some(bypass_mark()), connect_timeout).await
}

/// Connect a bare TCP socket to `node`'s server address for preconnect or
/// pool refill. TLS/REALITY nodes consult `AddressKind::TcpTls` rankings and
/// record TCP failures there, while dropping the deferred commit so an
/// unverified TCP SYN-ACK cannot promote a TLS-broken peer to Tier 0.
pub async fn connect_outbound_for_node(
    node: &honk_config::node::Node,
    connect_timeout: Duration,
) -> io::Result<TcpStream> {
    let addr = format!("{}:{}", node.host(), node.port);
    if node_uses_tls(node) {
        connect_marked_inner(
            &addr,
            Some(bypass_mark()),
            connect_timeout,
            TcpPeer::Direct,
            crate::address_race::AddressKind::TcpTls,
        )
        .await
        .map(|(stream, _commit)| stream)
    } else {
        connect_outbound(&addr, connect_timeout).await
    }
}

/// Connect to a fresh proxy endpoint with socket failure provenance.
pub(crate) async fn connect_proxy(addr: &str, connect_timeout: Duration) -> io::Result<TcpStream> {
    connect_marked_inner(
        addr,
        Some(bypass_mark()),
        connect_timeout,
        TcpPeer::Proxy,
        crate::address_race::AddressKind::Tcp,
    )
    .await
    .map(|(stream, _)| stream)
}

/// Connect to a fresh TLS/REALITY proxy endpoint, deferring winner health
/// promotion until the higher-layer handshake completes.
pub(crate) async fn connect_proxy_tls(
    addr: &str,
    connect_timeout: Duration,
) -> io::Result<(TcpStream, Option<crate::address_race::AddressHealthCommit>)> {
    connect_marked_inner(
        addr,
        Some(bypass_mark()),
        connect_timeout,
        TcpPeer::Proxy,
        crate::address_race::AddressKind::TcpTls,
    )
    .await
}

/// Connect to an already-resolved proxy endpoint with socket failure provenance.
pub(crate) async fn connect_proxy_addr(
    addr: SocketAddr,
    connect_timeout: Duration,
) -> io::Result<TcpStream> {
    connect_marked_addr_observed(addr, Some(bypass_mark()), connect_timeout, TcpPeer::Proxy).await
}

/// Bind a UDP socket with `SO_MARK` set so the local eBPF datapath treats it
/// as control-plane traffic and does not re-route it (Go dae `SoMarkFromDae`
/// parity).  Use for every UDP socket the control plane originates — proxy
/// relay sockets, direct UDP, DNS upstream — otherwise `wan_egress` would
/// classify and redirect the packets back into daens, creating a loop.
/// Single bypass-mark implementation shared with `quic::marked_udp_socket`.
pub async fn marked_udp_socket(bind_addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    marked_udp_socket_with_dual_stack(bind_addr, false).await
}

pub(crate) async fn marked_udp_socket_with_dual_stack(
    bind_addr: SocketAddr,
    dual_stack: bool,
) -> io::Result<std::net::UdpSocket> {
    let (socket, _) = bind_marked_udp_socket(bind_addr, None, bypass_mark(), dual_stack).await?;
    Ok(socket)
}

pub(crate) async fn marked_udp_socket_with_mark(
    bind_addr: SocketAddr,
    peer: Option<std::net::IpAddr>,
    mark: u32,
) -> io::Result<(std::net::UdpSocket, SocketAdmission)> {
    bind_marked_udp_socket(bind_addr, peer, mark, false).await
}

async fn bind_marked_udp_socket(
    bind_addr: SocketAddr,
    peer: Option<std::net::IpAddr>,
    _mark: u32,
    dual_stack: bool,
) -> io::Result<(std::net::UdpSocket, SocketAdmission)> {
    let domain = if bind_addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let (socket, admission) =
        open_outbound_socket(peer, domain, socket2::Type::DGRAM, None).await?;
    socket.set_nonblocking(true)?;
    #[cfg(target_os = "linux")]
    if !admission.uses_protector() {
        set_mark_best_effort(&socket, _mark)?;
    }
    // QUIC throughput is buffer-bound: the default 208 KiB rmem caps a
    // ~1ms-RTT path at ~2 Gbps (quic-go sets ~7 MiB and lands dae at ~3
    // Gbps). Request 8 MiB; the kernel clamps to 2×rmem_max, and honk-core
    // raises rmem_max/wmem_max at startup when auto-config is enabled.
    // Best-effort: sockets that don't need it (DNS queries) waste nothing
    // because buffers grow on demand.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        const QUIC_SOCK_BUF: usize = 8 << 20;
        let _ = socket.set_recv_buffer_size(QUIC_SOCK_BUF);
        let _ = socket.set_send_buffer_size(QUIC_SOCK_BUF);
    }
    bind_udp_socket(&socket, bind_addr, dual_stack)?;
    Ok((socket.into(), admission))
}

fn bind_udp_socket(
    socket: &socket2::Socket,
    bind_addr: SocketAddr,
    dual_stack: bool,
) -> io::Result<()> {
    if dual_stack {
        socket.set_only_v6(false)?;
    }
    socket.bind(&bind_addr.into())
}

pub async fn udp_bind_for_peer(
    bind: SocketAddr,
    peer: SocketAddr,
) -> io::Result<std::net::UdpSocket> {
    let (socket, _) = bind_marked_udp_socket(bind, Some(peer.ip()), bypass_mark(), false).await?;
    Ok(socket)
}

pub async fn udp_bind_tokio_for_peer(
    peer: SocketAddr,
    epoch: NetworkEpoch,
) -> io::Result<tokio::net::UdpSocket> {
    epoch.check()?;
    let bind: SocketAddr = match peer {
        SocketAddr::V4(_) => ([0; 4], 0).into(),
        SocketAddr::V6(_) => ([0u16; 8], 0).into(),
    };
    let socket = tokio::net::UdpSocket::from_std(udp_bind_for_peer(bind, peer).await?)?;
    epoch.check()?;
    Ok(socket)
}

/// [`marked_udp_socket`] as a tokio socket.
pub async fn udp_marked_bind(bind_addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    tokio::net::UdpSocket::from_std(marked_udp_socket(bind_addr).await?)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn direct_connect_failure_requires_the_original_syscall_and_target() {
        use DirectConnectFailure::{Refused, Unreachable};
        let dst = SocketAddr::from(([192, 0, 2, 8], 443));
        for (errno, expected) in [
            (libc::ENETUNREACH, Some(Unreachable)),
            (libc::EHOSTUNREACH, Some(Unreachable)),
            (libc::ENETDOWN, Some(Unreachable)),
            (libc::EHOSTDOWN, Some(Unreachable)),
            (libc::ECONNREFUSED, Some(Refused)),
            (libc::EACCES, None),
            (libc::EPERM, None),
            (libc::EINVAL, None),
            (libc::EADDRNOTAVAIL, None),
            (libc::EAFNOSUPPORT, None),
            (libc::EMSGSIZE, None),
            (libc::ETIMEDOUT, None),
            (libc::EMFILE, None),
            (libc::ENOMEM, None),
        ] {
            let raw = || io::Error::from_raw_os_error(errno);
            let extract =
                |e| DirectConnectFailure::extract(dst, &anyhow::Error::new(e).context("dial"));
            let error = tcp_connect_error(TcpPeer::Direct, dst, raw());
            assert_eq!(error.kind(), raw().kind());
            assert_eq!(error.to_string(), raw().to_string());
            assert_eq!(
                crate::socket_error::PhysicalSocketError::extract(&error),
                crate::socket_error::PhysicalSocketError::from_syscall(dst.ip(), &raw())
            );
            assert_eq!(extract(error), expected);
            assert_eq!(extract(raw()), None);
            assert_eq!(extract(tcp_connect_error(TcpPeer::Proxy, dst, raw())), None);
            assert_eq!(
                extract(tcp_connect_error(TcpPeer::Resolver, dst, raw())),
                None
            );
            assert_eq!(
                extract(tcp_connect_error(
                    TcpPeer::Direct,
                    SocketAddr::new(dst.ip(), 80),
                    raw()
                )),
                None
            );
        }
    }

    #[test]
    fn udp_bind_keeps_ipv6_only_unless_dual_stack_is_requested() {
        let bind_addr = SocketAddr::from(([0u16; 8], 0));
        for dual_stack in [false, true] {
            let socket =
                socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).unwrap();
            socket.set_only_v6(true).unwrap();
            bind_udp_socket(&socket, bind_addr, dual_stack).unwrap();
            assert_eq!(socket.only_v6().unwrap(), !dual_stack);
        }
    }

    fn assert_mark_policy(required: bool) {
        init_dae_socket_mark(0x200, required).unwrap();
        init_dae_socket_mark(0x200, required).unwrap();
        assert_eq!(bypass_mark(), 0x200);
        for (mark, required) in [(0x201, required), (0x200, !required)] {
            assert_eq!(
                init_dae_socket_mark(mark, required).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
        }
        let denied = set_mark_result_best_effort(Err(io::Error::from_raw_os_error(libc::EPERM)));
        if required {
            assert_eq!(denied.unwrap_err().raw_os_error(), Some(libc::EPERM));
        } else {
            denied.unwrap();
        }
        assert_eq!(
            set_mark_result_best_effort(Err(io::Error::from_raw_os_error(libc::EINVAL)))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EINVAL)
        );
        set_mark_result_best_effort(Ok(())).unwrap();
    }

    #[test]
    fn required_mark_rejects_permission_denial_and_policy_changes() {
        if crate::bootstrap::run_global_test_in_child(
            "util::tests::required_mark_rejects_permission_denial_and_policy_changes",
        ) {
            return;
        }
        assert_mark_policy(true);
    }

    #[test]
    fn optional_mark_keeps_legacy_permission_denial_contract() {
        if crate::bootstrap::run_global_test_in_child(
            "util::tests::optional_mark_keeps_legacy_permission_denial_contract",
        ) {
            return;
        }
        assert_mark_policy(false);
    }

    #[test]
    fn invalid_process_marks_do_not_claim_initialization() {
        if crate::bootstrap::run_global_test_in_child(
            "util::tests::invalid_process_marks_do_not_claim_initialization",
        ) {
            return;
        }
        for mark in [
            0,
            honk_ebpf_common::CLASSIFIED_MARK | 0x100,
            honk_ebpf_common::NFQUEUE_PENDING_MARK | 0x100,
            honk_ebpf_common::TPROXY_MARK | 0x100,
        ] {
            assert_eq!(
                init_dae_socket_mark(mark, true).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let mark = !(honk_ebpf_common::SKB_MARK_RESERVED_MASK | honk_ebpf_common::TPROXY_MARK);
        init_dae_socket_mark(mark, true).unwrap();
        assert_eq!(bypass_mark(), mark);
    }

    #[tokio::test]
    async fn connect_marked_resolved_stays_stateless_while_connect_marked_tracks_health() {
        if crate::bootstrap::run_global_test_in_child(
            "util::tests::connect_marked_resolved_stays_stateless_while_connect_marked_tracks_health",
        ) {
            return;
        }

        use crate::bootstrap::{NodeHostLookup, NodeHostResolver, set_node_host_resolver};
        use std::net::{IpAddr, Ipv4Addr};

        // Bind a live listener on 127.0.0.2 and a closed port on 127.0.0.1 with the same port.
        let (dead_addr, live_listener) = {
            let mut found = None;
            for _ in 0..32 {
                let probe = tokio::net::TcpListener::bind((Ipv4Addr::new(127, 0, 0, 1), 0))
                    .await
                    .unwrap();
                let port = probe.local_addr().unwrap().port();
                drop(probe);
                if let Ok(live) =
                    tokio::net::TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), port)).await
                {
                    found = Some((SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1), port)), live));
                    break;
                }
            }
            found.expect("failed to allocate matching dead/live loopback pair")
        };
        let live_addr = live_listener.local_addr().unwrap();
        let accept =
            tokio::spawn(
                async move { while let Ok((_stream, _)) = live_listener.accept().await {} },
            );

        // 1. connect_marked_resolved races past dead_addr without mutating shared
        // Tcp health (so HTTPS download callers do not pin TLS-broken peers at Tier 0).
        crate::address_race::clear_address_health();
        let stream = connect_marked_resolved(&[dead_addr, live_addr], None, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), live_addr);
        drop(stream);

        let probe_order = crate::address_race::race_resolved_addrs_for(
            crate::address_race::AddressKind::Tcp,
            &[dead_addr, live_addr],
            |_| false,
            |addr| async move { Ok::<_, io::Error>(addr) },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            probe_order, dead_addr,
            "connect_marked_resolved must not mutate shared Tcp health"
        );

        // 2. connect_marked resolves via NodeHostResolver and demotes dead_addr in Tcp health.
        struct StaticPair(Vec<IpAddr>);
        impl NodeHostResolver for StaticPair {
            fn lookup(&self, host: &str) -> Option<NodeHostLookup> {
                let ips = self.0.clone();
                (host == "raw-tcp-health.example").then(|| Box::pin(async move { Ok(ips) }) as _)
            }
        }

        crate::address_race::clear_address_health();
        set_node_host_resolver(Some(std::sync::Arc::new(StaticPair(vec![
            dead_addr.ip(),
            live_addr.ip(),
        ]))));
        let stream = connect_marked(
            &format!("raw-tcp-health.example:{}", live_addr.port()),
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), live_addr);
        drop(stream);
        set_node_host_resolver(None);

        let attempts = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
        let winner = crate::address_race::race_resolved_addrs_for(
            crate::address_race::AddressKind::Tcp,
            &[dead_addr, live_addr],
            |_| false,
            {
                let attempts = std::sync::Arc::clone(&attempts);
                move |addr| {
                    attempts.lock().push(addr);
                    async move { Ok::<_, io::Error>(addr) }
                }
            },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(winner, live_addr);
        assert_eq!(
            *attempts.lock(),
            vec![live_addr],
            "connect_marked must demote the previously failed address for subsequent dials"
        );
        crate::address_race::clear_address_health();
        accept.abort();
    }

    #[tokio::test]
    async fn connect_outbound_for_node_respects_tcptls_without_promoting_bare_tcp() {
        if crate::bootstrap::run_global_test_in_child(
            "util::tests::connect_outbound_for_node_respects_tcptls_without_promoting_bare_tcp",
        ) {
            return;
        }

        use crate::address_race::{
            AddressKind, clear_address_health, race_resolved_addrs_for, record_failure_for_test,
        };
        use crate::bootstrap::{NodeHostLookup, NodeHostResolver, set_node_host_resolver};
        use honk_config::node::{Node, OutboundConfig, TlsOptions, TrojanConfig};
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::Arc;

        let (first_listener, second_listener) = {
            let mut bound = None;
            for _ in 0..16 {
                let a = tokio::net::TcpListener::bind((Ipv4Addr::new(127, 0, 0, 1), 0))
                    .await
                    .unwrap();
                let port = a.local_addr().unwrap().port();
                if let Ok(b) =
                    tokio::net::TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), port)).await
                {
                    bound = Some((a, b));
                    break;
                }
            }
            bound.expect("failed to bind matching loopback port")
        };
        let first_addr = first_listener.local_addr().unwrap();
        let second_addr = second_listener.local_addr().unwrap();
        let a_accept =
            tokio::spawn(async move { while let Ok((_s, _)) = first_listener.accept().await {} });
        let b_accept =
            tokio::spawn(async move { while let Ok((_s, _)) = second_listener.accept().await {} });

        struct StaticPair(Vec<IpAddr>);
        impl NodeHostResolver for StaticPair {
            fn lookup(&self, host: &str) -> Option<NodeHostLookup> {
                let ips = self.0.clone();
                (host == "pool-refill.example").then(|| Box::pin(async move { Ok(ips) }) as _)
            }
        }

        clear_address_health();
        set_node_host_resolver(Some(Arc::new(StaticPair(vec![
            first_addr.ip(),
            second_addr.ip(),
        ]))));

        let tls_node = Node {
            name: "trojan-tls".into(),
            address: format!("pool-refill.example:{}", first_addr.port()),
            host: "pool-refill.example".into(),
            port: first_addr.port(),
            outbound: OutboundConfig::Trojan(TrojanConfig {
                password: Some("secret".into()),
                tls: TlsOptions {
                    enabled: true,
                    ..Default::default()
                },
                ..Default::default()
            }),
            ..Default::default()
        };

        // 1. Cold bare-TCP preconnect for a TLS node must NOT promote first_addr to Tier 0.
        let stream = connect_outbound_for_node(&tls_node, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), first_addr);
        drop(stream);
        let probe = race_resolved_addrs_for(
            AddressKind::TcpTls,
            &[second_addr, first_addr],
            |_| false,
            |addr| async move { Ok::<_, io::Error>(addr) },
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            probe, second_addr,
            "bare TCP preconnect must not promote an unverified TLS peer to Tier 0"
        );

        // 2. Once first_addr is penalized in TcpTls, bare-TCP pool refill must skip it.
        clear_address_health();
        record_failure_for_test(AddressKind::TcpTls, first_addr);
        let stream = connect_outbound_for_node(&tls_node, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(
            stream.peer_addr().unwrap(),
            second_addr,
            "bare TCP refill for a TLS node must avoid TcpTls-penalized peers"
        );
        drop(stream);

        // 3. A plaintext node uses AddressKind::Tcp and stays isolated from TcpTls penalties.
        let plain_node = Node {
            outbound: OutboundConfig::Trojan(TrojanConfig {
                password: Some("secret".into()),
                tls: TlsOptions {
                    enabled: false,
                    ..Default::default()
                },
                ..Default::default()
            }),
            ..tls_node
        };
        let stream = connect_outbound_for_node(&plain_node, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(
            stream.peer_addr().unwrap(),
            first_addr,
            "plaintext node refill must remain isolated from TcpTls penalties"
        );
        drop(stream);

        set_node_host_resolver(None);
        clear_address_health();
        a_accept.abort();
        b_accept.abort();
    }
}
