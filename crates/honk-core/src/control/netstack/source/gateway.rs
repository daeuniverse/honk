use super::*;

#[derive(Default)]
pub(super) struct Queries {
    pub(super) slots: Vec<Option<(SocketAddr, IpAddr)>>,
    memory: Option<MemoryReservation>,
}

// Controller DNS has no UDP transport entry. Keep only the admitted query's tuple, not the client's other flows.
pub(in crate::control) struct GatewayDnsQuery(PacketScope, usize);

impl Drop for GatewayDnsQuery {
    fn drop(&mut self) {
        let shared = &self.0.0;
        let mut inner = shared.inner.lock();
        let slots = &mut inner.source_work.gateway.slots;
        slots[self.1] = None;
        while slots.last() == Some(&None) {
            slots.pop();
        }
        if slots.is_empty() {
            let wake = inner.device_wake();
            drop(inner);
            shared.wake_owner(wake);
        }
    }
}

impl PacketScope {
    pub(in crate::control) fn hold_gateway_dns(
        &self,
        client: SocketAddr,
        destination: SocketAddr,
    ) -> io::Result<Option<GatewayDnsQuery>> {
        let mut inner = self.0.inner.lock();
        // Only physical XDP owns a peer table (moved out of Inner for a local worker).
        // Gateway Host and L3 LAN use auxiliary scopes; standalone TUN HostFacts does not.
        if !self.is_auxiliary()
            && inner
                .active()
                .is_some_and(|s| s.physical.tables.sources.is_empty())
        {
            return Ok(None);
        }
        let sources = &mut inner.source_work;
        let key = Some((client, destination.ip()));
        let slots = &mut sources.gateway.slots;
        let index = slots
            .iter()
            .position(Option::is_none)
            .unwrap_or(slots.len());
        if index == slots.len() {
            if index == slots.capacity() {
                let next = index.max(1).checked_mul(2).ok_or_else(capacity)?;
                let memory = self
                    .0
                    .budget
                    .reserve(
                        next.checked_mul(size_of::<Option<(SocketAddr, IpAddr)>>())
                            .ok_or_else(capacity)?,
                    )
                    .ok_or_else(capacity)?;
                let mut new = Vec::with_capacity(next);
                new.append(slots);
                *slots = new;
                sources.gateway.memory = Some(memory);
            }
            slots.push(key);
        } else {
            slots[index] = key;
        }
        Ok(Some(GatewayDnsQuery(self.clone(), index)))
    }

    pub(in crate::control) fn retains_gateway_dns(
        &self,
        client: SocketAddr,
        destination: SocketAddr,
    ) -> bool {
        self.0
            .inner
            .lock()
            .source_work
            .gateway
            .slots
            .contains(&Some((client, destination.ip())))
    }

    /// The query table keeps its grown capacity, and its charge, for the scope's lifetime.
    #[cfg(all(test, target_os = "linux", feature = "packet-ebpf"))]
    pub(in crate::control) fn gateway_dns_table_bytes(&self) -> usize {
        let inner = self.0.inner.lock();
        let memory = inner.source_work.gateway.memory.as_ref();
        memory.map_or(0, MemoryReservation::bytes)
    }
}
