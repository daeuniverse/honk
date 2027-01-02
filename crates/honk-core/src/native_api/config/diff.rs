//! An offline comparison of two assembled configurations, never a serialization of either one.

use super::{
    super::secrets::{CredentialMatcher, MAX_DISPLAY_NAME_BYTES},
    Config, ListenerSecrets, SourceSnapshot,
};
use honk_config::{group::Group, node::Node, subscription::Subscription};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    cell::OnceCell,
    cmp::Ordering,
    collections::{BTreeMap, HashSet},
};
use uuid::Uuid;
mod rules;

const MAX_ITEMS: usize = 64;

struct Labels<'a> {
    active: &'a ListenerSecrets,
    candidate: ListenerSecrets,
    configs: [&'a Config; 2],
    credentials: OnceCell<CredentialMatcher>,
}

impl Labels<'_> {
    fn name(&self, text: &str) -> String {
        if text.len() > MAX_DISPLAY_NAME_BYTES
            || text.chars().any(char::is_control)
            || text.contains("://")
            || text
                .split(|c: char| !(c.is_ascii_alphanumeric() || "+/_=-".contains(c)))
                .any(|token| token.len() >= 32)
            || self
                .credentials
                .get_or_init(|| CredentialMatcher::from_configs(&self.configs))
                .is_match(text)
        {
            return "<redacted>".into();
        }
        // Match against the original spelling in both snapshots: masking one secret first
        // could expose part of an overlapping value from the other snapshot.
        let masked = self.active.mask_borrowed(text);
        let name = if self.candidate.contains(text) {
            if masked.as_ref() != text {
                return "<redacted>".into();
            }
            self.candidate.mask(text).0
        } else {
            masked.into_owned()
        };
        if name.len() <= MAX_DISPLAY_NAME_BYTES {
            name
        } else {
            "<redacted>".into()
        }
    }
}

#[derive(Default, Serialize)]
struct Changes {
    added_count: usize,
    removed_count: usize,
    changed_count: usize,
    items: Vec<NamedItem>,
    truncated: bool,
}

impl Changes {
    fn changed(&self) -> bool {
        self.added_count + self.removed_count + self.changed_count != 0
    }
    fn item(&mut self, value: impl FnOnce() -> NamedItem) {
        if self.items.len() < MAX_ITEMS {
            self.items.push(value());
        } else {
            self.truncated = true;
        }
    }
}

#[derive(Serialize)]
struct NamedItem {
    kind: &'static str,
    name: String,
}

type Named<'a, T> = BTreeMap<&'a str, T>;

fn named<T>(
    before: Named<'_, T>,
    mut after: Named<'_, T>,
    equal: impl Fn(&T, &T) -> bool,
    labels: &Labels<'_>,
) -> Changes {
    let mut result = Changes::default();
    for (name, old) in before {
        let kind = match after.remove(name) {
            Some(new) if equal(&old, &new) => continue,
            Some(_) => {
                result.changed_count += 1;
                "changed"
            }
            None => {
                result.removed_count += 1;
                "removed"
            }
        };
        result.item(|| NamedItem {
            kind,
            name: labels.name(name),
        });
    }
    for name in after.keys() {
        result.added_count += 1;
        result.item(|| NamedItem {
            kind: "added",
            name: labels.name(name),
        });
    }
    result
}

fn same_static_node(a: &Node, b: &Node) -> bool {
    a.address == b.address
        && a.host == b.host
        && a.port == b.port
        && a.outbound == b.outbound
        && a.mark == b.mark
        && a.tags == b.tags
}

fn nodes(c: &Config) -> Named<'_, Vec<(Uuid, &Node)>> {
    let mut names: Named<'_, Vec<_>> = BTreeMap::new();
    for n in c
        .nodes
        .iter()
        .filter(|n| super::super::catalog::is_inline_node(n))
    {
        names.entry(&n.name).or_default().push((n.derive_id(), n));
    }
    names
}

fn providers(c: &Config) -> Named<'_, Vec<&Subscription>> {
    let mut names: Named<'_, Vec<_>> = BTreeMap::new();
    for s in &c.subscriptions {
        names.entry(&s.name).or_default().push(s);
    }
    names
}

fn provider_order(a: &Subscription, b: &Subscription) -> Ordering {
    (
        a.sub_type as u8,
        &a.url,
        &a.user_agent,
        a.update_interval,
        a.enabled,
        a.cache,
        &a.download_detour,
    )
        .cmp(&(
            b.sub_type as u8,
            &b.url,
            &b.user_agent,
            b.update_interval,
            b.enabled,
            b.cache,
            &b.download_detour,
        ))
        .then_with(|| {
            a.headers
                .iter()
                .map(|h| (&h.key, &h.value))
                .cmp(b.headers.iter().map(|h| (&h.key, &h.value)))
        })
}

fn occurrences<K>(
    before: Named<'_, Vec<K>>,
    mut after: Named<'_, Vec<K>>,
    labels: &Labels<'_>,
    order: impl Fn(&K, &K) -> Ordering,
    same: impl Fn(&K, &K) -> bool,
) -> Changes {
    let mut result = Changes::default();
    let mut emit = |name: &str, added: usize, removed: usize, changed: usize| {
        result.added_count += added;
        result.removed_count += removed;
        result.changed_count += changed;
        for (kind, n) in [("changed", changed), ("removed", removed), ("added", added)] {
            let limit = n.min(MAX_ITEMS - result.items.len());
            result.truncated |= limit < n;
            for _ in 0..limit {
                result.items.push(NamedItem {
                    kind,
                    name: labels.name(name),
                });
            }
        }
    };
    for (name, mut old) in before {
        let mut new = after.remove(name).unwrap_or_default();
        old.sort_unstable_by(&order);
        new.sort_unstable_by(&order);
        let (mut i, mut j, mut unchanged) = (0, 0, 0);
        while i < old.len() && j < new.len() {
            match order(&old[i], &new[j]) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
                std::cmp::Ordering::Equal => {
                    unchanged += usize::from(same(&old[i], &new[j]));
                    i += 1;
                    j += 1;
                }
            }
        }
        emit(
            name,
            new.len().saturating_sub(old.len()),
            old.len().saturating_sub(new.len()),
            old.len().min(new.len()) - unchanged,
        );
    }
    for (name, new) in after {
        emit(name, new.len(), 0, 0);
    }
    result
}

fn groups_equal(a: &Group, b: &Group, a_ids: &HashSet<Uuid>, b_ids: &HashSet<Uuid>) -> bool {
    let Group {
        id: _,
        name: _,
        icon,
        policy,
        nodes,
        filters,
        groups,
        default,
        final_outbound,
        exit,
        check_url,
        check_interval,
        tolerance,
        idle_timeout,
        interrupt_connections,
        tcp_udp_affinity,
        own,
        created_at: _,
    } = a;
    *policy == b.policy
        && *icon == b.icon
        && *groups == b.groups
        && *default == b.default
        && *final_outbound == b.final_outbound
        && *exit == b.exit
        && *check_url == b.check_url
        && *check_interval == b.check_interval
        && *tolerance == b.tolerance
        && *idle_timeout == b.idle_timeout
        && *interrupt_connections == b.interrupt_connections
        && *tcp_udp_affinity == b.tcp_udp_affinity
        && *own == b.own
        && honk_config::parser::groups::group_filters_equivalent(filters, &b.filters)
        && nodes
            .iter()
            .filter(|id| a_ids.contains(*id))
            .eq(b.nodes.iter().filter(|id| b_ids.contains(*id)))
}

fn dns_settings_changed(
    before: &honk_config::dns::DnsConfig,
    after: &honk_config::dns::DnsConfig,
) -> bool {
    let honk_config::dns::DnsConfig {
        bind,
        hosts,
        client_subnet,
        resolved_client_subnet: _,
        upstream: _,
        ech_upstream,
        routing:
            honk_config::dns::DnsRouting {
                request: _,
                response: _,
                rules: _,
                fallback: _,
                flat,
            },
        strategy,
        cache,
        fixed_domain_ttl,
        resolver,
        node_host,
        pipeline_sources: _,
    } = before;
    *bind != after.bind
        || *hosts != after.hosts
        || *client_subnet != after.client_subnet
        || *ech_upstream != after.ech_upstream
        || *flat != after.routing.flat
        || *strategy != after.strategy
        || *cache != after.cache
        || *fixed_domain_ttl != after.fixed_domain_ttl
        || *resolver != after.resolver
        || *node_host != after.node_host
}

pub(super) fn compare(
    before: &Config,
    after: &Config,
    active_secrets: &ListenerSecrets,
    sources: &[SourceSnapshot],
    generation: &str,
    revision: Option<&str>,
) -> Value {
    let labels = Labels {
        active: active_secrets,
        candidate: ListenerSecrets::new(sources, &after.experimental.native_api.secret)
            .with_config(after),
        configs: [before, after],
        credentials: OnceCell::new(),
    };
    let nodes = occurrences(
        nodes(before),
        nodes(after),
        &labels,
        |a, b| a.0.cmp(&b.0),
        |a, b| same_static_node(a.1, b.1),
    );
    let static_ids = |c: &Config| {
        c.nodes
            .iter()
            .filter(|n| n.subscription_id.is_none())
            .map(|n| n.id)
            .collect::<HashSet<_>>()
    };
    let ids_a = static_ids(before);
    let ids_b = static_ids(after);
    fn group_map(c: &Config) -> Named<'_, &Group> {
        c.groups.iter().map(|g| (g.name.as_str(), g)).collect()
    }
    fn upstream_map(c: &Config) -> Named<'_, &honk_config::dns::DnsUpstream> {
        c.dns
            .upstream
            .iter()
            .map(|u| (u.name.as_str(), u))
            .collect()
    }
    let groups = named(
        group_map(before),
        group_map(after),
        |a, b| groups_equal(a, b, &ids_a, &ids_b),
        &labels,
    );
    let providers = occurrences(
        providers(before),
        providers(after),
        &labels,
        |a, b| provider_order(a, b),
        |_, _| true,
    );
    let dns_upstreams = named(
        upstream_map(before),
        upstream_map(after),
        |a, b| a == b,
        &labels,
    );
    let routing = rules::traffic(&before.routing, &after.routing);
    let dns_request = rules::request(
        &before.dns.routing.effective_request(),
        &after.dns.routing.effective_request(),
    );
    let dns_response = rules::response(&before.dns.routing.response, &after.dns.routing.response);
    let global = before.global != after.global;
    let datapath = before.datapath != after.datapath;
    let assets = before.assets != after.assets;
    let dns = dns_settings_changed(&before.dns, &after.dns);
    let experimental = before.experimental != after.experimental;
    let changed = nodes.changed()
        || groups.changed()
        || providers.changed()
        || dns_upstreams.changed()
        || routing.changed
        || dns_request.changed
        || dns_response.changed
        || global
        || datapath
        || assets
        || dns
        || experimental;
    let truncated = nodes.truncated
        || groups.truncated
        || providers.truncated
        || dns_upstreams.truncated
        || routing.truncated
        || dns_request.truncated
        || dns_response.truncated;
    json!({"base_generation_id":generation,"base_revision":revision,"changed":changed,"truncated":truncated,"nodes":nodes,"groups":groups,"providers":providers,"dns_upstreams":dns_upstreams,"routing":routing,"dns_request":dns_request,"dns_response":dns_response,"global":{"changed":global},"datapath":{"changed":datapath},"assets":{"changed":assets},"dns":{"changed":dns},"experimental":{"changed":experimental}})
}
