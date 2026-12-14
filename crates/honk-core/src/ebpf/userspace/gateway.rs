use super::*;

#[derive(Default, PartialEq, Eq)]
pub(super) enum GatewayDnsReload {
    #[default]
    Initial,
    Pending(u64),
    Ready(u64),
    Degraded,
    Closed,
}

/// Reload operations for software policy, including before a gateway publisher is installed.
pub trait GatewayReload {
    fn pause_gateway_auxiliary(&mut self);
    fn restore_gateway_auxiliary(&mut self) -> std::io::Result<()>;
    fn verify_gateway_auxiliary(
        &self,
        fingerprint: [u8; 32],
        generation: u64,
    ) -> std::io::Result<()>;
    fn stage_gateway_dns_reload(&mut self, generation: u64);
    fn finish_gateway_dns_reload(
        &mut self,
        generation: u64,
        fingerprint: [u8; 32],
    ) -> std::io::Result<bool>;
    fn degrade_gateway_dns(&mut self);
}

#[derive(Default)]
pub(super) struct GatewayState {
    pub(super) publisher: Option<Arc<GatewayPublisher>>,
    pub(super) started: bool,
    pub(super) dns_reload: GatewayDnsReload,
    pub(super) auxiliary_fenced: bool,
}

impl GatewayReload for UserspaceBackend {
    fn pause_gateway_auxiliary(&mut self) {
        self.gateway.auxiliary_fenced = true;
        if let Some(publisher) = &self.gateway.publisher {
            publisher.pause_auxiliary();
        }
    }

    fn restore_gateway_auxiliary(&mut self) -> std::io::Result<()> {
        if self.gateway.auxiliary_fenced
            && let Some(publisher) = &self.gateway.publisher
        {
            publisher.restore_auxiliary()?;
        }
        self.gateway.auxiliary_fenced = false;
        Ok(())
    }

    fn verify_gateway_auxiliary(
        &self,
        fingerprint: [u8; 32],
        generation: u64,
    ) -> std::io::Result<()> {
        if self.gateway.auxiliary_fenced
            || matches!(
                self.gateway.dns_reload,
                GatewayDnsReload::Pending(_)
                    | GatewayDnsReload::Degraded
                    | GatewayDnsReload::Closed
            )
        {
            return Err(std::io::Error::other("gateway publication is not ready"));
        }
        if self.gateway.started
            && let Some(publisher) = &self.gateway.publisher
        {
            publisher.verify_committed(fingerprint, generation)?;
        }
        Ok(())
    }

    fn stage_gateway_dns_reload(&mut self, generation: u64) {
        // Capture can register after canonical commit releases the backend lock.
        if self.gateway.dns_reload != GatewayDnsReload::Closed {
            self.gateway.dns_reload = GatewayDnsReload::Pending(generation);
            if let Some(publisher) = &self.gateway.publisher {
                publisher.stage_dns_reload();
            }
        }
    }

    fn finish_gateway_dns_reload(
        &mut self,
        generation: u64,
        fingerprint: [u8; 32],
    ) -> std::io::Result<bool> {
        if self.gateway.dns_reload != GatewayDnsReload::Pending(generation) {
            return Ok(false);
        }
        self.restore_gateway_auxiliary()?;
        if self.gateway.started
            && let Some(publisher) = &self.gateway.publisher
        {
            publisher.activate_dns(fingerprint, generation, true)?;
        }
        self.gateway.dns_reload = GatewayDnsReload::Ready(generation);
        Ok(true)
    }

    fn degrade_gateway_dns(&mut self) {
        if self.gateway.dns_reload != GatewayDnsReload::Closed {
            self.gateway.dns_reload = GatewayDnsReload::Degraded;
            if let Some(publisher) = &self.gateway.publisher {
                publisher.degrade_dns();
            }
        }
    }
}
