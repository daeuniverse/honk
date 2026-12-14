pub(super) use super::super::scan::{Cursor, INITIAL_BATCH};
use super::*;
use honk_ebpf_common::xdp_gateway::HOLD_IDLE_NS;

const ROWS_PER_TURN: usize = 2048;

impl HostFlows {
    pub(in crate::bpf::gateway) fn prepare_scans(
        &mut self,
        budget: &Arc<MemoryBudget>,
    ) -> io::Result<()> {
        self.endpoint_scan
            .get_mut()
            .map_err(|_| invalid_data("Host metadata scan poisoned"))?
            .prepare(budget)?;
        self.udp_scan
            .get_mut()
            .map_err(|_| invalid_data("Host UDP scan poisoned"))?
            .prepare(budget)?;
        self.direct_tcp_scan
            .get_mut()
            .map_err(|_| invalid_data("Host TCP scan poisoned"))?
            .prepare(budget)?;
        self.cleanup
            .get_mut()
            .map_err(|_| invalid_data("Host retirement poisoned"))?
            .prepare(budget)
    }
}

impl GatewayMaps {
    /// Bounded Host-only sweeps independent of traversal of the shared 65,536-slot hold.
    pub fn retire_host_flows(
        &self,
        now_ns: u64,
        arbitration: &GatewayArbitration,
        budget: &Arc<MemoryBudget>,
        mut retained: impl FnMut(&GatewayKey) -> bool,
    ) -> io::Result<usize> {
        let Some(host) = &self.host else { return Ok(0) };
        let endpoints = host
            .endpoint_scan
            .lock()
            .map_err(|_| invalid_data("Host metadata scan poisoned"))?
            .turn(
                host.meta.as_fd(),
                HOST_META_ENTRIES,
                budget,
                ROWS_PER_TURN,
                Some((now_ns, ENDPOINT_HORIZON_NS)),
                |key, meta| {
                    if now_ns
                        .checked_sub(meta.born_ns)
                        .is_none_or(|age| age <= ENDPOINT_HORIZON_NS)
                    {
                        return Ok(false);
                    }
                    let Some(owner) = lookup::<_, HostFlowOwner>(host.hold.as_fd(), key)? else {
                        return Ok(false);
                    };
                    if owner.stamp != meta.stamp
                        || owner.binding != meta.binding
                        || owner.socket_cookie != meta.socket_cookie
                    {
                        return Ok(false);
                    }
                    self.retire_endpoint(key, owner, now_ns, arbitration, &mut retained)
                },
            )?;
        let tcp = host
            .direct_tcp_scan
            .lock()
            .map_err(|_| invalid_data("Host TCP scan poisoned"))?
            .turn(
                host.direct_tcp.as_fd(),
                HOST_DIRECT_TCP_ENTRIES,
                budget,
                ROWS_PER_TURN,
                Some((now_ns, HOLD_IDLE_NS)),
                |key, owner| {
                    self.retire_native(host.direct_tcp.as_fd(), key, owner, now_ns, arbitration)
                },
            )?;
        let udp = host
            .udp_scan
            .lock()
            .map_err(|_| invalid_data("Host UDP scan poisoned"))?
            .turn(
                host.hold.as_fd(),
                HOST_HOLD_ENTRIES,
                budget,
                ROWS_PER_TURN,
                Some((now_ns, HOLD_IDLE_NS)),
                |key, owner| {
                    if !owner.is_direct() {
                        return Ok(false);
                    }
                    self.retire_native(host.hold.as_fd(), key, owner, now_ns, arbitration)
                },
            )?;
        Ok(endpoints.0 + tcp.0 + udp.0)
    }

    pub(super) fn retire_endpoint(
        &self,
        key: &GatewayKey,
        owner: HostFlowOwner,
        now_ns: u64,
        arbitration: &GatewayArbitration,
        retained: impl FnOnce(&GatewayKey) -> bool,
    ) -> io::Result<bool> {
        if !owner.is_endpoint()
            || now_ns
                .checked_sub(owner.last_seen_ns)
                .is_none_or(|age| age <= ENDPOINT_HORIZON_NS)
            || self.drained_host_binding(key.realm_id, owner.last_seen_ns)? != Some(owner.binding)
            || retained(key)
        {
            return Ok(false);
        }
        let fd = self.host_flows()?.hold.as_fd();
        Ok(arbitration
            .with_guard(&Self::guard_key(key), || {
                if lookup::<_, HostFlowOwner>(fd, key)? != Some(owner) {
                    return Ok(false);
                }
                self.delete_host_meta(key, owner)?;
                bpf(BPF_MAP_DELETE_ELEM, &mut elem(fd, key, 0, 0))?;
                Ok(true)
            })?
            .unwrap_or(false))
    }

    pub(super) fn retire_native(
        &self,
        fd: BorrowedFd<'_>,
        key: &GatewayKey,
        owner: HostFlowOwner,
        now_ns: u64,
        arbitration: &GatewayArbitration,
    ) -> io::Result<bool> {
        if now_ns
            .checked_sub(owner.last_seen_ns)
            .is_none_or(|age| age <= HOLD_IDLE_NS)
        {
            return Ok(false);
        }
        Ok(arbitration
            .with_guard(&Self::guard_key(key), || {
                if lookup::<_, HostFlowOwner>(fd, key)? != Some(owner) {
                    return Ok(false);
                }
                if !self.host_realms().contains(&key.realm_id)
                    || !owner.is_direct()
                    || owner.binding == 0
                    || (key.proto == 6 && owner.socket_cookie == 0)
                    || !matches!(key.proto, 6 | 17)
                {
                    return Err(invalid_data("invalid Host native flow owner"));
                }
                bpf(BPF_MAP_DELETE_ELEM, &mut elem(fd, key, 0, 0))?;
                Ok(true)
            })?
            .unwrap_or(false))
    }
}
