use super::super::fixtures::{assert_stream, fixture, routing};
use super::*;

#[test]
fn host_framing_and_dns_match_linux_slots() {
    use HostFraming::*;
    let routing = routing();
    for (framing, enabled, expected) in [
        (Ethernet, false, fixture!("host-ethernet")),
        (BareIp, false, fixture!("host-bare")),
        (RawIpProbe, false, fixture!("host-probe")),
        (RawIpProbe, true, fixture!("host-probe-dns", arch)),
    ] {
        let host = HostOperands {
            hook: auxiliary::Ingress {
                devices: 4,
                gate: 16,
                scratch: 17,
                realms: 3,
                realm: 7,
            },
            broadcasts: 19,
            binding: 0x1234567811112222,
            framing,
            bypass_mark: 128,
            honk_pid: enabled.then_some(789),
            identity: 26,
            decision: 27,
            layout: &HostLayout {
                cast: 719,
                sk: 24,
                nfct: 96,
                zone: Some(20),
                skb_truesize: 224,
                skb_end: 192,
                disconnects: 132,
                kernel_socket: (72, 8),
                mac_header: 180,
                network_header: 178,
                encapsulation: (129, 4),
            },
            end_limit: 126976,
            lookup: CtCalls {
                lookup: 713,
                release: 729,
                lookup_offset: 0,
                release_offset: 0,
            },
            tables: HostTables {
                meta: 6,
                hold: 9,
                slots: 10,
                bindings: 7,
                devices: 8,
                realms: &[7, 9],
            },
            arbitration: GuardOperands {
                guards: 21,
                control: 22,
            },
            maps: MapOperands {
                realms: 3,
                local_root: 5,
                hold: 11,
                fragments: 12,
                stats: 13,
                scratch: 14,
                mode_flags: 15,
            },
            dns: enabled.then_some(DnsOperands {
                facts: 18,
                epochs: 20,
            }),
        };
        let p = emit_host(&host, &routing, enabled).unwrap();
        assert_stream(
            &p,
            expected,
            &format!("Host framing={framing:?} vlan=n/a pid={:?}", host.honk_pid),
        );
        assert_eq!((p.dns_shadow, p.flags, p.ifindex), (enabled, 0, 0));
    }
}
