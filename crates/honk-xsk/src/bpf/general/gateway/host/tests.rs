use super::super::fixtures::{assert_route_calls, assert_stream, fixture, map_fds, routing};
use super::*;

#[test]
fn host_framing_and_dns_match_linux_slots() {
    use HostFraming::*;
    let routing = routing();
    for (framing, pid, dns, reference) in [
        (Ethernet, None, false, Some(fixture!("host-ethernet"))),
        (BareIp, None, false, Some(fixture!("host-bare"))),
        (RawIpProbe, None, false, Some(fixture!("host-probe"))),
        (
            RawIpProbe,
            Some(789),
            true,
            Some(fixture!("host-probe-dns", arch)),
        ),
        (RawIpProbe, Some(789), false, None),
        (RawIpProbe, None, true, None),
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
            honk_pid: pid,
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
            dns: dns.then_some(DnsOperands {
                facts: 18,
                epochs: 20,
            }),
        };
        let p = emit_host(&host, &routing, dns).unwrap();
        let case = format!("Host framing={framing:?} vlan=n/a pid={pid:?} dns={dns}");
        if let Some(reference) = reference {
            assert_stream(&p, reference, &case);
        }
        assert_eq!((p.dns_shadow, p.flags, p.ifindex), (dns, 0, 0), "{case}");
        let self_check = p
            .insns
            .iter()
            .filter(|i| (i.code, i.regs, i.imm) == (0x16, 0, 789))
            .count();
        assert_eq!(self_check, usize::from(pid.is_some()), "{case}");
        let fds = map_fds(&p);
        assert_eq!((fds.contains(&18), fds.contains(&20)), (dns, dns), "{case}");
        assert_route_calls(&p, if dns { 2 } else { 1 });
    }
}
