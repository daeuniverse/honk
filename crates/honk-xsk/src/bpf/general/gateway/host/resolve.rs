//! Keep discovery and FD authority in Linux; only copy the values encoded by the emitter.
use super::*;

pub(in crate::bpf::general) fn build(
    pair: &crate::AuxDevicePair,
    realm: u32,
    gateway: &GatewayLoad<'_>,
    host: &HostGatewayLoad<'_>,
) -> io::Result<Program> {
    let arb = gateway
        .arbitration
        .ok_or_else(|| invalid_data("Host gateway requires tuple arbitration"))?;
    let maps = gateway.maps;
    let hook = auxiliary::Ingress::new(pair, maps, realm);
    let broadcasts = pair.host_broadcasts_fd()?.as_raw_fd();
    let fd = |fd: Option<BorrowedFd<'_>>, error| {
        fd.map(|fd| fd.as_raw_fd())
            .ok_or_else(|| invalid_data(error))
    };
    let tables = HostTables {
        meta: fd(maps.host_meta_fd(), "missing Host flow metadata map")?,
        hold: fd(maps.host_hold_fd(), "missing Host hold table")?,
        slots: fd(maps.host_direct_tcp_fd(), "missing Host Direct TCP slots")?,
        bindings: fd(maps.host_bindings_fd(), "missing Host origin gates")?,
        devices: fd(maps.host_devices_fd(), "missing Host origin devices")?,
        realms: maps.host_realms(),
    };
    let ct = host.ct;
    let operands = HostOperands {
        hook,
        broadcasts,
        tables,
        binding: host.binding,
        framing: host.framing,
        bypass_mark: host.bypass_mark,
        honk_pid: host.honk_pid,
        identity: host.identity.as_raw_fd(),
        decision: host.decision.as_raw_fd(),
        ct: HostCt {
            cast: ct.cast,
            sk: ct.sk,
            nfct: ct.nfct,
            zone: ct.zone,
            skb_truesize: ct.skb_truesize,
            skb_end: ct.skb_end,
            end_limit: ct.skb_end_limit()?,
            lookup: (&ct.lookup.0).into(),
            disconnects: ct.disconnects,
            kernel_socket: ct.kernel_socket,
            mac_header: ct.mac_header,
            network_header: ct.network_header,
            encapsulation: ct.encapsulation,
        },
        arbitration: GuardOperands {
            guards: arb.guards.as_raw_fd(),
            control: arb.control.as_raw_fd(),
        },
        maps: maps.into(),
        dns: gateway.dns.map(DnsOperands::from),
    };
    let shadow = gateway.shadow_candidate();
    emit_host(&operands, gateway.routing, shadow).map_err(|e| e.into_load_error(shadow))
}
