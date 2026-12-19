mod bootstrap_cache;
mod pressure;
mod query;
mod routing_dial;
mod routing_leaf;
mod shutdown;
mod udp_route_retire;
mod udp_shards;

use std::sync::Arc;

use honk_config::dns::DnsUpstream;
use honk_config::node::{Group, Node};
use honk_config::types::DnsProtocol;

use super::*;

fn make_upstream(name: &str, address: &str, protocol: DnsProtocol) -> DnsUpstream {
    DnsUpstream {
        name: name.to_string(),
        address: address.to_string(),
        protocol,
        tls_server_name: None,
        outbound: None,
    }
}

fn mock_dns_response(transaction_id: u16) -> Vec<u8> {
    let wire = mock_dns_query(transaction_id);
    let context = honk_dns::query::QueryContext::parse(&wire).unwrap();
    honk_dns::response::make_address_response(&wire, &context, &[[127, 0, 0, 1].into()], 60)
}

fn mock_dns_query(transaction_id: u16) -> Vec<u8> {
    let mut q = honk_dns::wire::build_dns_query("example.com", 1);
    q[..2].copy_from_slice(&transaction_id.to_be_bytes());
    q
}

fn test_node(name: &str) -> Node {
    Node {
        id: uuid::Uuid::new_v4(),
        name: name.into(),
        ..Default::default()
    }
}

fn test_group(
    name: &str,
    policy: honk_config::group::GroupPolicy,
    node_ids: Vec<uuid::Uuid>,
) -> Group {
    Group {
        tcp_udp_affinity: true,
        id: uuid::Uuid::new_v4(),
        name: name.into(),
        icon: None,
        policy,
        nodes: node_ids,
        filters: vec![],
        groups: vec![],
        default: None,
        final_outbound: None,
        exit: None,
        check_url: None,
        check_interval: None,
        tolerance: 50,
        idle_timeout: None,
        interrupt_connections: false,
        own: Default::default(),
        created_at: chrono::Utc::now(),
    }
}
