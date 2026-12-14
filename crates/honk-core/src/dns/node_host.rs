//! Node server hosts claimed by DNS hosts aliases or `subtag()` request rules.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use honk_config::config::Config;
use honk_config::dns::DnsCond;

use super::DnsService;

pub(crate) type NodeHosts = HashMap<String, Option<Vec<String>>>;

pub(crate) struct NodeHostEntry {
    pub choices: [Option<honk_dns::ir::NodeHostChoice>; 2],
    pub tags: Option<Vec<String>>,
}

pub(crate) type NodeHostTable = HashMap<String, NodeHostEntry>;

pub(crate) fn compile(
    hosts: NodeHosts,
    pipeline: &honk_dns::ir::CompiledPipeline,
) -> NodeHostTable {
    if !pipeline.has_node_host_policy() {
        return HashMap::new();
    }
    hosts
        .into_iter()
        .map(|(host, tags)| {
            let choices = pipeline.node_host_choices(&host, tags.as_deref());
            (host, NodeHostEntry { choices, tags })
        })
        .collect()
}

pub(crate) fn index(config: &Config) -> NodeHosts {
    if config.dns.node_host.is_none()
        && !config.dns.routing.request.rules.iter().any(|r| {
            r.conditions
                .iter()
                .any(|c| matches!(c, DnsCond::Subtag { .. }))
        })
    {
        return HashMap::new();
    }
    let subscriptions: HashMap<_, _> = config
        .subscriptions
        .iter()
        .map(|s| (s.id, s.name.as_str()))
        .collect();
    let mut hosts = HashMap::<String, (Vec<&str>, std::collections::HashSet<Option<&str>>)>::new();
    for node in config
        .nodes
        .iter()
        .filter(|node| node.chain_hops().is_none())
    {
        let tag = node
            .subscription_id
            .and_then(|id| subscriptions.get(&id).copied());
        for host in
            std::iter::once(node.host()).chain(node.xhttp_download().map(|p| p.address.as_str()))
        {
            let host = host.trim_end_matches('.');
            if host.is_empty() || host.parse::<IpAddr>().is_ok() {
                continue;
            }
            let (tags, seen) = hosts.entry(host.to_ascii_lowercase()).or_default();
            if seen.insert(tag)
                && let Some(tag) = tag
            {
                tags.push(tag);
            }
        }
    }
    hosts
        .into_iter()
        .map(|(host, (tags, seen))| {
            if seen.len() > 1 {
                tracing::warn!(%host, "DNS node host is shared by multiple sources");
            }
            (
                host,
                (!tags.is_empty()).then(|| tags.into_iter().map(str::to_owned).collect()),
            )
        })
        .collect()
}

struct NodeHostRouting(DnsService);

/// The process-wide hook. Hosts the current generation does not claim are
/// declined synchronously, so bootstrap keeps them without a boxed lookup; a claimed lookup
/// is decided again by the generation it leases, and a host a reload stopped
/// claiming in between still resolves through bootstrap.
pub(crate) fn resolver(
    service: &DnsService,
) -> Arc<dyn honk_outbound::bootstrap::NodeHostResolver> {
    Arc::new(NodeHostRouting(service.clone()))
}

impl honk_outbound::bootstrap::NodeHostResolver for NodeHostRouting {
    fn lookup(&self, host: &str) -> Option<honk_outbound::bootstrap::NodeHostLookup> {
        if !self.0.claims_node_host(host) {
            return None;
        }
        let service = self.0.clone();
        let host = host.to_owned();
        Some(Box::pin(async move {
            match service.resolve_node_host(&host).await {
                Ok(Some(addresses)) => Ok(addresses),
                Ok(None) => {
                    honk_outbound::bootstrap::resolve_with(
                        honk_outbound::bootstrap::global(),
                        &host,
                    )
                    .await
                }
                Err(error) => {
                    crate::logging::warn_throttled!(
                        host = %host,
                        error = %format_args!("{error:#}"),
                        "node host lookup through its DNS hosts alias or subtag() rule failed"
                    );
                    Err(io::Error::other(error))
                }
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use honk_config::node::Node;

    #[test]
    fn indexes_named_hosts_of_subscription_nodes_under_a_subtag_rule() {
        let mut config = honk_config::parser::parse_dae_config(
            "subscription {\n MyAirport: 'https://sub.invalid/'\n Other: 'https://other.invalid/'\n}\ndns {\n upstream {\n  providerdoh: 'udp://192.0.2.53:53' -> direct\n }\n routing {\n  request {\n   subtag(MyAirport) -> providerdoh\n  }\n }\n}\n",
        )
        .unwrap();
        let (airport, other) = (config.subscriptions[0].id, config.subscriptions[1].id);
        for (address, subscription_id) in [
            ("Node.Example.:443", Some(airport)),
            ("node.example:8443", Some(other)),
            ("manual.example:443", None),
            ("192.0.2.1:443", Some(airport)),
        ] {
            config.nodes.push(Node {
                address: address.into(),
                subscription_id,
                ..Default::default()
            });
        }

        let hosts = index(&config);
        assert_eq!(
            hosts.len(),
            2,
            "the static hostname is indexed, the IP literal is not"
        );
        assert_eq!(hosts["manual.example"], None);
        assert_eq!(
            hosts["node.example"].as_ref().unwrap(),
            &["MyAirport", "Other"]
        );

        config.dns.routing.request.rules.clear();
        assert!(index(&config).is_empty());
    }

    #[test]
    fn static_node_is_not_a_negated_subscription_and_fallback_is_finite() {
        let source = "dns {\n upstream { default: 'udp://127.0.0.1:53' -> direct }\n node_host {\n !subtag(skip) -> default\n }\n}";
        let mut c = honk_config::parser::parse_dae_config(source).unwrap();
        c.nodes.push(Node {
            address: "static.example:443".into(),
            ..Default::default()
        });
        let hosts = index(&c);
        assert_eq!(hosts.get("static.example"), Some(&None));
        let p = crate::dns::DnsResources::for_config(&c.dns).unwrap();
        assert!(
            p.pipeline
                .node_host_choices("static.example", hosts["static.example"].as_deref())
                .into_iter()
                .flatten()
                .all(|choice| choice.target.is_none())
        );
        let mut c2 = honk_config::parser::parse_dae_config(
            &source.replace("!subtag(skip) -> default", "fallback: default"),
        )
        .unwrap();
        c2.nodes = c.nodes;
        let resources = crate::dns::DnsResources::build(
            &c2,
            Arc::new(crate::dns::upstream_pool::UpstreamPool::new(&c2.dns.upstream).unwrap()),
            &crate::routing::GeoSourceSet::load(&Default::default()),
            &mut Default::default(),
            Arc::default(),
            None,
        )
        .unwrap();
        let hook = resolver(&DnsService::standalone(resources));
        assert!(hook.lookup("static.example").is_some());
        assert!(hook.lookup("download.example").is_none());
    }

    #[test]
    fn indexes_the_xhttp_download_host_of_a_subscription_node() {
        let mut config = honk_config::parser::parse_dae_config(
            "subscription {\n MyAirport: 'https://sub.invalid/'\n}\ndns {\n routing {\n  request {\n   subtag(MyAirport) -> providerdoh\n  }\n }\n}\n",
        )
        .unwrap();
        let mut link =
            url::Url::parse("vless://b831381d-6324-4d53-ad4f-8cda48b30811@up.example:443").unwrap();
        link.query_pairs_mut()
            .append_pair("type", "xhttp")
            .append_pair("security", "tls")
            .append_pair(
                "extra",
                r#"{"downloadSettings":{"address":"down.example","port":8443,"network":"xhttp","security":"tls","alpn":["h2"]}}"#,
            );
        let mut node = Node::from_share_link(link.as_str()).unwrap();
        node.subscription_id = Some(config.subscriptions[0].id);
        config.nodes.push(node);

        let mut hosts: Vec<_> = index(&config).into_keys().collect();
        hosts.sort();
        assert_eq!(hosts, ["down.example", "up.example"]);
    }

    #[test]
    fn hook_declines_indexed_hosts_no_rule_claims() {
        struct NoPool;

        #[async_trait::async_trait]
        impl crate::dns::fixtures::WireFixture for NoPool {
            async fn answer(&self, _: &str, _: &[u8]) -> anyhow::Result<Vec<u8>> {
                anyhow::bail!("declined and unawaited lookups never query")
            }
        }

        let dns = honk_config::parser::parse_dae_config(
            "dns {\n routing {\n  request {\n   subtag(MyAirport) && qname(suffix: private.example) -> providerdoh\n  }\n }\n}\n",
        )
        .unwrap()
        .dns;
        let forwarder = {
            let mut dns = honk_config::dns::DnsConfig::clone(&dns);
            dns.cache.max_size = 8;
            let mut r = crate::dns::fixtures::scripted(dns, Arc::new(NoPool));
            let tags: std::collections::HashMap<String, Vec<String>> =
                ["node.private.example", "node.public.example"]
                    .map(|host| (host.to_owned(), vec!["MyAirport".to_owned()]))
                    .into();
            let hosts = crate::dns::node_host::compile(
                tags.into_iter().map(|(h, t)| (h, Some(t))).collect(),
                &r.pipeline,
            );
            Arc::get_mut(&mut r).unwrap().node_hosts = hosts;
            r
        };
        let hook = resolver(&DnsService::standalone(forwarder));

        assert!(hook.lookup("Node.Private.Example.").is_some());
        for unclaimed in ["node.public.example", "unindexed.private.example"] {
            assert!(hook.lookup(unclaimed).is_none(), "{unclaimed}");
        }
    }

    /// Answers every A query with 192.0.2.90 and every other query with NODATA.
    #[derive(Default)]
    struct AnswerPool(std::sync::Mutex<Vec<(String, String, u16)>>);

    #[async_trait::async_trait]
    impl crate::dns::fixtures::WireFixture for AnswerPool {
        async fn answer(&self, upstream: &str, raw_query: &[u8]) -> anyhow::Result<Vec<u8>> {
            let query = honk_dns::query::QueryContext::parse(raw_query)?;
            self.0.lock().unwrap().push((
                upstream.to_owned(),
                query.qname().unwrap().to_domain_name().unwrap(),
                query.qtype().unwrap().get(),
            ));
            let mut response = honk_dns::response::make_empty_response(raw_query, &query);
            if query.qtype().unwrap().get() == 1 {
                response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                response.extend_from_slice(&[192, 0, 2, 90]);
                response[6..8].copy_from_slice(&1u16.to_be_bytes());
            }
            Ok(response)
        }
    }

    fn alias_hook(
        rules: &str,
        node_hosts: &[&str],
    ) -> (
        tempfile::NamedTempFile,
        Arc<dyn honk_outbound::bootstrap::NodeHostResolver>,
        Arc<AnswerPool>,
    ) {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), rules).unwrap();
        let mut dns = honk_config::parser::parse_dae_config(
            "dns {\n upstream {\n  providerdoh: 'udp://192.0.2.53:53' -> direct\n }\n routing {\n  request {\n   subtag(MyAirport) -> providerdoh\n  }\n }\n}\n",
        )
        .unwrap()
        .dns;
        dns.hosts = vec![file.path().to_string_lossy().into_owned()];
        let pool = Arc::new(AnswerPool::default());
        let forwarder = {
            let mut dns = honk_config::dns::DnsConfig::clone(&dns);
            dns.cache.max_size = 8;
            let mut r = crate::dns::fixtures::scripted(dns, pool.clone());
            let tags: std::collections::HashMap<String, Vec<String>> = node_hosts
                .iter()
                .map(|host| ((*host).to_owned(), vec!["MyAirport".to_owned()]))
                .collect();
            let hosts = crate::dns::node_host::compile(
                tags.into_iter().map(|(h, t)| (h, Some(t))).collect(),
                &r.pipeline,
            );
            Arc::get_mut(&mut r).unwrap().node_hosts = hosts;
            r
        };
        let hook = resolver(&DnsService::standalone(forwarder));
        (file, hook, pool)
    }

    #[tokio::test]
    async fn hook_claims_hosts_aliases_and_resolves_their_target() {
        let (_file, hook, pool) = alias_hook(
            "full:node.example literal.example\n\
             full:literal.example 192.0.2.80\n\
             full:chained.example node.example\n\
             full:claimed.example provider.example\n\
             regexp:^rx[0-9]+\\. literal.example\n\
             keyword:kwnode node.example\n",
            &["provider.example"],
        );
        let literal = [IpAddr::from([192, 0, 2, 80])];

        for host in [
            "Node.Example.",
            "chained.example",
            "rx12.example",
            "a-kwnode.example",
        ] {
            let lookup = hook.lookup(host).expect("alias claims the host");
            assert_eq!(lookup.await.unwrap(), literal, "{host}");
        }
        let claimed = hook
            .lookup("claimed.example")
            .expect("alias claims the host");
        assert_eq!(claimed.await.unwrap(), [IpAddr::from([192, 0, 2, 90])]);
        let mut queries = pool.0.lock().unwrap().clone();
        queries.sort_unstable();
        assert_eq!(
            queries,
            [
                ("providerdoh".to_owned(), "provider.example".to_owned(), 1),
                ("providerdoh".to_owned(), "provider.example".to_owned(), 28),
            ]
        );

        for unclaimed in ["literal.example", "other.example"] {
            assert!(hook.lookup(unclaimed).is_none(), "{unclaimed}");
        }
    }
}
