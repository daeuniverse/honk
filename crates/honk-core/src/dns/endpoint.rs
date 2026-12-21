//! Parse DNS upstream address strings into host/port/path/SNI.
//!
//! Config stores scheme-stripped fragments:
//! - `8.8.8.8:53`
//! - `dns.google:853`
//! - `dns.google/dns-query`
//! - `1.1.1.1:443/dns-query`

use honk_dns::executor::{ExchangeBudget, ExchangeError};
use honk_outbound::bootstrap;
use std::net::SocketAddr;
use std::time::Duration;

use honk_config::dns::DnsStrategy;
use honk_config::types::DnsProtocol;
use tokio::time::Instant;

use super::transport::DnsSocketBudget;

/// Parsed upstream endpoint used by the encrypted DNS transports.
#[derive(Debug, Clone)]
pub struct DnsEndpoint {
    pub host: String,
    pub port: u16,
    /// HTTP path for DoH/DoH3 (always starts with `/`).
    pub path: String,
    /// TLS/QUIC server name (SNI). Falls back to `host` when host is not an IP.
    pub sni: String,
    bootstrap_resolver: Option<honk_outbound::bootstrap::BootstrapResolver>,
    resolved_addr: Option<SocketAddr>,
    strategy: DnsStrategy,
}

impl DnsEndpoint {
    /// Parse `address` for `protocol`, applying default ports/paths and optional
    /// config-level `tls_server_name` override.
    pub fn parse(
        address: &str,
        protocol: DnsProtocol,
        tls_server_name: Option<&str>,
    ) -> anyhow::Result<Self> {
        Self::parse_with_resolver(
            address,
            protocol,
            tls_server_name,
            None,
            DnsStrategy::default(),
        )
    }

    pub(crate) fn parse_with_resolver(
        address: &str,
        protocol: DnsProtocol,
        tls_server_name: Option<&str>,
        bootstrap_resolver: Option<honk_outbound::bootstrap::BootstrapResolver>,
        strategy: DnsStrategy,
    ) -> anyhow::Result<Self> {
        let ep = honk_dns::endpoint::parse_endpoint(address, protocol, tls_server_name)?;
        Ok(Self {
            host: ep.host,
            port: ep.port,
            path: ep.path,
            sni: ep.sni,
            bootstrap_resolver,
            resolved_addr: None,
            strategy,
        })
    }

    pub(crate) fn with_resolved_addr(mut self, address: SocketAddr) -> Self {
        self.resolved_addr = Some(address);
        self
    }

    /// Resolve host to every allowed candidate, preferred family first.
    ///
    /// Dialers iterate this list so failure in the preferred family can fall
    /// back to the other family.
    pub async fn resolve_addrs(&self) -> anyhow::Result<Vec<SocketAddr>> {
        self.resolve_addrs_budgeted(
            &DnsSocketBudget::default(),
            Instant::now() + Duration::from_secs(10),
        )
        .await
    }

    pub(crate) async fn resolve_addrs_budgeted(
        &self,
        budget: &DnsSocketBudget,
        deadline: Instant,
    ) -> anyhow::Result<Vec<SocketAddr>> {
        if let Some(addr) = self.local_addr()? {
            return Ok(vec![addr]);
        }
        let records = self.records(budget, deadline, None).await?;
        Ok(self.addresses(&records.ips))
    }

    pub(super) fn local_addr(&self) -> anyhow::Result<Option<SocketAddr>> {
        if let Some(address) = self.resolved_addr {
            return Ok(Some(address));
        }
        Ok(bootstrap::local_ip(&self.host, self.strategy)
            .transpose()?
            .map(|ip| SocketAddr::new(ip, self.port)))
    }

    pub(super) fn addresses(&self, ips: &[std::net::IpAddr]) -> Vec<SocketAddr> {
        ips.iter()
            .map(|&ip| SocketAddr::new(ip, self.port))
            .collect()
    }

    pub(super) async fn records(
        &self,
        budget: &DnsSocketBudget,
        deadline: Instant,
        attempts: Option<&ExchangeBudget>,
    ) -> anyhow::Result<bootstrap::Records> {
        use std::io::{Error, ErrorKind};
        let mut records = bootstrap::resolve_records(
            self.bootstrap_resolver,
            &self.host,
            self.strategy,
            Some(deadline),
            || async {
                budget
                    .acquire_bootstrap_until(deadline)
                    .await
                    .map_err(|e| Error::other(e.into_boxed_dyn_error()))
            },
            &|| {
                attempts
                    .map_or(Ok(()), ExchangeBudget::charge)
                    .map_err(|e| Error::new(ErrorKind::QuotaExceeded, e))
            },
        )
        .await
        .map_err(|e| match e.downcast::<ExchangeError>() {
            Ok(limit) => anyhow::Error::from(limit),
            Err(error) => {
                anyhow::Error::new(error).context(format!("bootstrap resolve '{}'", self.host))
            }
        })?;
        if records.sort_by_strategy {
            // Hosts-file and host-network order is independent of the upstream dial strategy.
            let prefer_v6 = self.strategy == DnsStrategy::PreferIpv6;
            records.ips.sort_by_key(|ip| ip.is_ipv6() != prefer_v6);
        }
        Ok(records)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn parse_dot_defaults() {
        let ep = DnsEndpoint::parse("dns.google", DnsProtocol::Tls, None).unwrap();
        assert_eq!(ep.host, "dns.google");
        assert_eq!(ep.port, 853);
        assert_eq!(ep.sni, "dns.google");
        assert!(ep.path.is_empty());
    }

    #[test]
    fn parse_doh_path_and_port() {
        let ep =
            DnsEndpoint::parse("cloudflare-dns.com/dns-query", DnsProtocol::Https, None).unwrap();
        assert_eq!(ep.host, "cloudflare-dns.com");
        assert_eq!(ep.port, 443);
        assert_eq!(ep.path, "/dns-query");
        assert_eq!(ep.sni, "cloudflare-dns.com");
    }

    #[test]
    fn parse_ip_with_port() {
        let ep = DnsEndpoint::parse("1.1.1.1:853", DnsProtocol::Tls, Some("cloudflare-dns.com"))
            .unwrap();
        assert_eq!(ep.host, "1.1.1.1");
        assert_eq!(ep.port, 853);
        assert_eq!(ep.sni, "cloudflare-dns.com");
    }

    #[test]
    fn parse_ipv6() {
        let ep = DnsEndpoint::parse("[2606:4700:4700::1111]:853", DnsProtocol::Tls, None).unwrap();
        assert_eq!(ep.host, "2606:4700:4700::1111");
        assert_eq!(ep.port, 853);
    }

    #[test]
    fn dns_authority_requires_ipv6_in_brackets() {
        for bad in [
            "[not-ipv6]:853",
            "[]",
            "[1.2.3.4]",
            "[[::1]]",
            "[::1",
            "x]",
            "x[",
            "[::1]bad",
        ] {
            assert!(
                DnsEndpoint::parse(bad, DnsProtocol::Tls, None).is_err(),
                "{bad}"
            );
        }
        for good in ["[::1]:443/q[x]", "::1/q[x]"] {
            let ep = DnsEndpoint::parse(good, DnsProtocol::Https, Some("sni")).unwrap();
            assert_eq!(
                (ep.host.as_str(), ep.port, ep.path.as_str(), ep.sni.as_str()),
                ("::1", 443, "/q[x]", "sni")
            );
        }
    }

    #[test]
    fn parse_h3_default_path() {
        let ep = DnsEndpoint::parse("dns.google", DnsProtocol::H3, None).unwrap();
        assert_eq!(ep.port, 443);
        assert_eq!(ep.path, "/dns-query");
    }

    fn tls(
        host: &str,
        resolver: bootstrap::BootstrapResolver,
        strategy: DnsStrategy,
    ) -> DnsEndpoint {
        DnsEndpoint::parse_with_resolver(host, DnsProtocol::Tls, None, Some(resolver), strategy)
            .unwrap()
    }

    #[tokio::test]
    async fn resolve_addrs_uses_the_captured_bootstrap_resolver() {
        let (old_resolver, old_task) = spawn_bootstrap_server(&[[192, 0, 2, 10].into()], 2).await;
        let (replacement_resolver, new_task) =
            spawn_bootstrap_server(&[[198, 51, 100, 20].into()], 2).await;
        let endpoint = |resolver| tls("runtime.test:853", resolver, DnsStrategy::default());
        let old_addrs = endpoint(old_resolver).resolve_addrs().await.unwrap();
        let replacement_addrs = endpoint(replacement_resolver)
            .resolve_addrs()
            .await
            .unwrap();

        old_task.await.unwrap();
        new_task.await.unwrap();
        assert_eq!(old_addrs[0].ip(), IpAddr::V4([192, 0, 2, 10].into()));
        assert_eq!(
            replacement_addrs[0].ip(),
            IpAddr::V4([198, 51, 100, 20].into())
        );
    }

    #[tokio::test]
    async fn resolve_addrs_follows_upstream_family_strategy() {
        use DnsStrategy::*;
        let v4 = IpAddr::from([192, 0, 2, 10]);
        let v6 = IpAddr::from([1; 16]);
        for (strategy, expected) in [
            (Both, vec![v4, v6]),
            (PreferIpv4, vec![v4, v6]),
            (PreferIpv6, vec![v6, v4]),
            (Ipv4Only, vec![v4]),
            (Ipv6Only, vec![v6]),
        ] {
            let (server, task) = spawn_bootstrap_server(&[v4, v6], expected.len()).await;
            let endpoint = tls("dual.test:853", server, strategy);
            let budget = ExchangeBudget::default();
            let deadline = Instant::now() + Duration::from_secs(2);
            let records = endpoint
                .records(&DnsSocketBudget::new(2), deadline, Some(&budget))
                .await
                .unwrap();
            assert_eq!(records.ips, expected);
            assert_eq!(
                std::iter::from_fn(|| budget.charge().ok()).count(),
                12 - expected.len()
            );
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn bootstrap_burst_holds_two_sockets_until_inline_lookup_cancellation() {
        use honk_outbound::proxy::{PacketRejection, packet_rejection};
        use tokio::net::UdpSocket;

        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver =
            bootstrap::BootstrapResolver::parse(&silent.local_addr().unwrap().to_string()).unwrap();
        let budget = DnsSocketBudget::new(2);
        let endpoint = tls("first.invalid:853", resolver, DnsStrategy::Both);
        let mut first = Box::pin(
            endpoint.resolve_addrs_budgeted(&budget, Instant::now() + Duration::from_secs(10)),
        );
        let mut packet = [0; 512];
        let mut peers = Vec::with_capacity(2);
        let mut qtypes = Vec::with_capacity(2);
        for _ in 0..2 {
            let (length, peer) = tokio::select! {
                result = &mut first => panic!("silent bootstrap completed: {result:?}"),
                packet = tokio::time::timeout(
                    Duration::from_secs(1),
                    silent.recv_from(&mut packet),
                ) => packet.unwrap().unwrap(),
            };
            assert_eq!(&packet[12..length - 4], b"\x05first\x07invalid\0");
            qtypes.push(u16::from_be_bytes([packet[length - 4], packet[length - 3]]));
            peers.push(peer);
        }
        qtypes.sort_unstable();
        assert_eq!(qtypes, [1, 28]);
        assert_ne!(peers[0], peers[1]);
        assert_eq!(budget.available_sockets(), 0);
        for peer in &peers {
            let error = UdpSocket::bind(*peer).await.unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        }

        let mut siblings = Vec::with_capacity(8);
        for index in 0..8 {
            let endpoint = tls(
                &format!("blocked-{index}.invalid:853"),
                resolver,
                DnsStrategy::Both,
            );
            let budget = budget.clone();
            let mut sibling = Box::pin(async move {
                endpoint
                    .resolve_addrs_budgeted(&budget, Instant::now() + Duration::from_secs(10))
                    .await
            });
            assert!(futures::poll!(sibling.as_mut()).is_pending());
            siblings.push(sibling);
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(50), silent.recv_from(&mut packet))
                .await
                .is_err(),
            "blocked distinct hosts opened extra bootstrap sockets"
        );
        drop(siblings);
        assert_eq!(budget.available_sockets(), 0);

        let waiting = tls("deadline.invalid:853", resolver, DnsStrategy::Both);
        let error = waiting
            .resolve_addrs_budgeted(&budget, Instant::now() + Duration::from_millis(20))
            .await
            .unwrap_err();
        assert_eq!(packet_rejection(&error), Some(PacketRejection::Capacity));
        assert_eq!(budget.available_sockets(), 0);
        drop(first);
        assert_eq!(budget.available_sockets(), 2);
        let _first_rebound = UdpSocket::bind(peers[0]).await.unwrap();
        let _second_rebound = UdpSocket::bind(peers[1]).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), silent.recv_from(&mut packet))
                .await
                .is_err(),
            "cancelled bootstrap work sent another packet"
        );
    }

    #[tokio::test]
    async fn one_credit_refuses_hostname_bootstrap_but_numeric_and_resolved_endpoints_bypass_it() {
        use honk_outbound::proxy::{PacketRejection, packet_rejection};
        use tokio::net::UdpSocket;

        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver =
            bootstrap::BootstrapResolver::parse(&silent.local_addr().unwrap().to_string()).unwrap();
        let budget = DnsSocketBudget::new(1);
        let endpoint = tls("unadmitted.invalid:853", resolver, DnsStrategy::Both);
        for strategy in [
            DnsStrategy::Both,
            DnsStrategy::Ipv4Only,
            DnsStrategy::Ipv6Only,
        ] {
            let endpoint = DnsEndpoint {
                strategy,
                ..endpoint.clone()
            };
            let error = tokio::time::timeout(
                Duration::from_millis(100),
                endpoint.resolve_addrs_budgeted(&budget, Instant::now() + Duration::from_secs(1)),
            )
            .await
            .expect("an impossible two-socket reservation must fail immediately")
            .unwrap_err();
            assert_eq!(packet_rejection(&error), Some(PacketRejection::Capacity));
            assert_eq!(budget.available_sockets(), 1);

            let expired = endpoint
                .resolve_addrs_budgeted(&budget, Instant::now())
                .await
                .unwrap_err();
            assert_eq!(
                expired.downcast_ref::<std::io::Error>().unwrap().kind(),
                std::io::ErrorKind::TimedOut
            );
        }
        let held = budget
            .acquire_until(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();
        for address in ["192.0.2.10:853", "[2001:db8::10]:853"] {
            let numeric = DnsEndpoint::parse(address, DnsProtocol::Tls, None).unwrap();
            assert_eq!(
                numeric
                    .resolve_addrs_budgeted(&budget, Instant::now())
                    .await
                    .unwrap(),
                vec![address.parse::<SocketAddr>().unwrap()]
            );
            assert_eq!(budget.available_sockets(), 0);
        }
        let resolved = SocketAddr::from(([192, 0, 2, 11], 853));
        assert_eq!(
            endpoint
                .with_resolved_addr(resolved)
                .resolve_addrs_budgeted(&budget, Instant::now())
                .await
                .unwrap(),
            vec![resolved]
        );
        assert_eq!(budget.available_sockets(), 0);
        drop(held);
        assert_eq!(budget.available_sockets(), 1);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), silent.recv_from(&mut [0; 512]))
                .await
                .is_err(),
            "unadmitted or pre-resolved endpoints sent a bootstrap query"
        );
    }

    async fn spawn_bootstrap_server(
        ips: &[IpAddr],
        requests: usize,
    ) -> (bootstrap::BootstrapResolver, tokio::task::JoinHandle<()>) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server =
            bootstrap::BootstrapResolver::parse(&socket.local_addr().unwrap().to_string()).unwrap();
        let ips = ips.to_vec();
        let task = tokio::spawn(async move {
            for _ in 0..requests {
                crate::dns::fixtures::bootstrap_reply(&socket, &ips).await;
            }
            assert!(socket.try_recv_from(&mut [0; 512]).is_err());
        });
        (server, task)
    }
}
