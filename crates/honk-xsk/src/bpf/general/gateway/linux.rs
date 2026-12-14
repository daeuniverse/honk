//! Resolve Linux-owned resources once. Emission only consumes their instruction operands.
use super::*;

impl AssemblyError {
    fn into_load_error(self, shadow: bool) -> io::Error {
        match self {
            AssemblyError::Budget(message) if shadow => {
                crate::bpf::gateway::dns_load_error("verifier_budget", invalid_data(message))
            }
            AssemblyError::Invalid(message) | AssemblyError::Budget(message) => {
                invalid_data(message)
            }
        }
    }
}

impl GatewayBuilder {
    pub(super) fn finish_for_load(
        self,
        routing: &[bpf_insn],
        shadow: bool,
        calls: impl Iterator<Item = usize>,
    ) -> io::Result<Program> {
        self.finish(routing, shadow, calls)
            .map_err(|e| e.into_load_error(shadow))
    }
}

impl From<&GatewayMaps> for MapOperands {
    fn from(maps: &GatewayMaps) -> Self {
        Self {
            realms: maps.realms.as_raw_fd(),
            local_root: maps.local_root.as_raw_fd(),
            hold: maps.hold.as_raw_fd(),
            fragments: maps.fragments.as_raw_fd(),
            stats: maps.stats.as_raw_fd(),
            scratch: maps.scratch.as_raw_fd(),
            mode_flags: maps.mode_flags.as_raw_fd(),
        }
    }
}

impl From<&crate::GatewayDnsMaps> for DnsOperands {
    fn from(maps: &crate::GatewayDnsMaps) -> Self {
        Self {
            facts: maps.facts.as_raw_fd(),
            epochs: maps.epochs.as_raw_fd(),
        }
    }
}

impl From<&ConntrackKfuncs> for CtCalls {
    fn from(ct: &ConntrackKfuncs) -> Self {
        Self {
            lookup: ct.lookup,
            release: ct.release,
            lookup_offset: ct.lookup_offset,
            release_offset: ct.release_offset,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(in crate::bpf) fn build(
    capture: &GeneralCapture,
    ipv4_broadcasts: &[std::net::Ipv4Addr],
    queues: u32,
    counters: RawFd,
    xsks: RawFd,
    data: bool,
    vlan_kfunc: Option<u32>,
    gateway: &GatewayLoad<'_>,
) -> io::Result<Program> {
    validate_queues(queues)?;
    if capture.authority.ifindex == 0
        || ipv4_broadcasts.len() > crate::topology::MAX_BROADCASTS
        || capture.vlan_metadata != vlan_kfunc.is_some()
        || vlan_kfunc == Some(0)
    {
        return Err(invalid_data("invalid gateway capture or kfunc authority"));
    }
    build_ingress(
        Ingress::Xdp {
            ifindex: capture.authority.ifindex,
            broadcasts: ipv4_broadcasts,
            queues,
            counters,
            xsks,
            data,
            vlan_kfunc,
        },
        gateway,
        gateway
            .conntrack
            .ok_or_else(|| invalid_data("physical gateway requires XDP conntrack"))?,
    )
}

pub(in crate::bpf::general) fn build_auxiliary(
    pair: &crate::AuxDevicePair,
    realm: u32,
    ipv4_broadcasts: &[Ipv4Addr],
    gateway: &GatewayLoad<'_>,
    ct: &SkbConntrackKfuncs,
) -> io::Result<Program> {
    if ipv4_broadcasts.len() > crate::topology::MAX_BROADCASTS {
        return Err(invalid_data("auxiliary IPv4 broadcast capacity exceeded"));
    }
    build_ingress(
        Ingress::Auxiliary {
            hook: auxiliary::Ingress::new(pair, gateway.maps, realm),
            broadcasts: ipv4_broadcasts,
        },
        gateway,
        &ct.0,
    )
}

fn build_ingress(
    ingress: Ingress<'_>,
    gateway: &GatewayLoad<'_>,
    conntrack_kfuncs: &ConntrackKfuncs,
) -> io::Result<Program> {
    if conntrack_kfuncs.lookup == 0
        || conntrack_kfuncs.release == 0
        || [
            conntrack_kfuncs.lookup_offset,
            conntrack_kfuncs.release_offset,
        ]
        .iter()
        .any(|offset| !matches!(*offset, 0 | 1) || (*offset == 1 && conntrack_kfuncs.btf.is_none()))
    {
        return Err(invalid_data("invalid gateway capture or kfunc authority"));
    }
    let gateway_ct = GatewayCt {
        funcs: conntrack_kfuncs.into(),
        tcp_state: conntrack_kfuncs.tcp_state_offset()?,
    };
    let maps = MapOperands::from(gateway.maps);
    let inputs = GatewayOperands {
        maps: &maps,
        routing: gateway.routing,
        shadow: gateway.shadow_candidate(),
        dns: gateway.dns.map(DnsOperands::from),
        arbitration: gateway.arbitration.map(|arb| GuardOperands {
            guards: arb.guards.as_raw_fd(),
            control: arb.control.as_raw_fd(),
        }),
    };
    emit_ingress(ingress, &inputs, gateway_ct).map_err(|e| e.into_load_error(inputs.shadow))
}
