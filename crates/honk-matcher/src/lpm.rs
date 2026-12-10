use std::net::IpAddr;

/// Binary LPM trie. Insert CIDRs and check IP matches in O(key_bits) time.
/// Handles IPv4 and IPv6 CIDRs in the same matcher.
#[derive(Debug, Clone)]
pub struct BinaryLpmTrie {
    v4_nodes: Vec<TrieNode>,
    v6_nodes: Vec<TrieNode>,
}

#[derive(Debug, Clone, Copy, Default)]
struct TrieNode {
    zero: u32,
    one: u32,
    matched: bool,
}

impl BinaryLpmTrie {
    pub fn from_nets(nets: &[ipnet::IpNet]) -> Self {
        let mut trie = Self {
            v4_nodes: vec![TrieNode::default()],
            v6_nodes: vec![TrieNode::default()],
        };

        for net in nets {
            let prefix = net.prefix_len() as u32;
            match net.addr() {
                IpAddr::V4(ip) => Self::insert(&mut trie.v4_nodes, &ip.octets(), prefix),
                IpAddr::V6(ip) => Self::insert(&mut trie.v6_nodes, &ip.octets(), prefix),
            }
        }
        trie.v4_nodes.shrink_to_fit();
        trie.v6_nodes.shrink_to_fit();
        trie
    }

    fn insert(nodes: &mut Vec<TrieNode>, bytes: &[u8], prefix: u32) {
        let mut node_idx = 0u32;
        for bit_idx in 0..prefix {
            let byte = bytes[(bit_idx / 8) as usize];
            let bit = (byte >> (7 - (bit_idx % 8))) & 1;

            let child_val = if bit == 0 {
                nodes[node_idx as usize].zero
            } else {
                nodes[node_idx as usize].one
            };

            let next_idx = if child_val == 0 {
                let new_idx = nodes.len() as u32;
                nodes.push(TrieNode::default());
                let parent = &mut nodes[node_idx as usize];
                if bit == 0 {
                    parent.zero = new_idx;
                } else {
                    parent.one = new_idx;
                }
                new_idx
            } else {
                child_val
            };
            node_idx = next_idx;
        }
        nodes[node_idx as usize].matched = true;
    }

    fn matches_nodes(nodes: &[TrieNode], bytes: &[u8], key_bits: u32) -> bool {
        if nodes.is_empty() {
            return false;
        }

        let mut node_idx = 0u32;
        for bit_idx in 0..key_bits {
            if nodes[node_idx as usize].matched {
                return true;
            }
            let byte = bytes[(bit_idx / 8) as usize];
            let bit = (byte >> (7 - (bit_idx % 8))) & 1;

            let child = if bit == 0 {
                nodes[node_idx as usize].zero
            } else {
                nodes[node_idx as usize].one
            };

            if child == 0 {
                return nodes[node_idx as usize].matched;
            }
            node_idx = child;
        }
        nodes[node_idx as usize].matched
    }

    pub fn matches(&self, ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => Self::matches_nodes(&self.v4_nodes, &ip.octets(), 32),
            IpAddr::V6(ip) => Self::matches_nodes(&self.v6_nodes, &ip.octets(), 128),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::BinaryLpmTrie;

    #[test]
    fn test_trie_empty() {
        let trie = BinaryLpmTrie::from_nets(&[]);
        assert!(!trie.matches(&"1.2.3.4".parse().unwrap()));
        assert!(!trie.matches(&"::1".parse().unwrap()));
    }

    #[test]
    fn test_trie_ipv4_exact() {
        let nets: Vec<ipnet::IpNet> = vec!["10.0.0.1/32".parse().unwrap()];
        let trie = BinaryLpmTrie::from_nets(&nets);
        assert!(trie.matches(&"10.0.0.1".parse().unwrap()));
        assert!(!trie.matches(&"10.0.0.2".parse().unwrap()));
    }

    #[test]
    fn test_trie_ipv4_prefix() {
        let nets: Vec<ipnet::IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let trie = BinaryLpmTrie::from_nets(&nets);
        assert!(trie.matches(&"10.1.2.3".parse().unwrap()));
        assert!(trie.matches(&"10.255.255.255".parse().unwrap()));
        assert!(!trie.matches(&"192.168.1.1".parse().unwrap()));
    }

    #[test]
    fn test_trie_ipv4_multi_prefix() {
        let nets: Vec<ipnet::IpNet> = vec![
            "10.0.0.0/8".parse().unwrap(),
            "192.168.0.0/16".parse().unwrap(),
            "172.16.0.0/12".parse().unwrap(),
        ];
        let trie = BinaryLpmTrie::from_nets(&nets);
        assert!(trie.matches(&"10.1.2.3".parse().unwrap()));
        assert!(trie.matches(&"192.168.1.1".parse().unwrap()));
        assert!(trie.matches(&"172.16.0.1".parse().unwrap()));
        assert!(trie.matches(&"172.31.255.255".parse().unwrap()));
        assert!(!trie.matches(&"8.8.8.8".parse().unwrap()));
        assert!(!trie.matches(&"100.64.0.1".parse().unwrap()));
    }

    #[test]
    fn test_trie_ipv6_exact() {
        let nets: Vec<ipnet::IpNet> = vec!["2001:db8::1/128".parse().unwrap()];
        let trie = BinaryLpmTrie::from_nets(&nets);
        assert!(trie.matches(&"2001:db8::1".parse().unwrap()));
        assert!(!trie.matches(&"2001:db8::2".parse().unwrap()));
    }

    #[test]
    fn test_trie_ipv6_prefix() {
        let nets: Vec<ipnet::IpNet> = vec!["2001:db8::/32".parse().unwrap()];
        let trie = BinaryLpmTrie::from_nets(&nets);
        assert!(trie.matches(&"2001:db8::1".parse().unwrap()));
        assert!(trie.matches(&"2001:db8:ffff::1".parse().unwrap()));
        assert!(!trie.matches(&"2001:db9::1".parse().unwrap()));
    }

    #[test]
    fn test_trie_ipv4_wrong_family_rejected() {
        let trie = BinaryLpmTrie::from_nets(&["10.0.0.0/8".parse().unwrap()]);
        // IPv6 address should not match an IPv4-only trie
        assert!(!trie.matches(&"::ffff:10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn test_trie_mixed_families() {
        let nets: Vec<ipnet::IpNet> = vec![
            "10.0.0.0/8".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
        ];
        let trie = BinaryLpmTrie::from_nets(&nets);
        assert!(trie.matches(&"10.1.2.3".parse().unwrap()));
        assert!(trie.matches(&"2001:db8::1".parse().unwrap()));
        assert!(!trie.matches(&"2001:db9::1".parse().unwrap()));
    }

    #[test]
    fn built_trie_keeps_no_spare_node_capacity() {
        let nets = [
            "192.0.2.0/24".parse().unwrap(),
            "2001:db8::/33".parse().unwrap(),
        ];
        let trie = BinaryLpmTrie::from_nets(&nets);
        for nodes in [&trie.v4_nodes, &trie.v6_nodes] {
            assert_eq!(nodes.capacity(), nodes.len());
        }
    }
}
