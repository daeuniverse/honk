use super::{DesiredState, GatewayDnsBank, PacketDomainBitmap, RoutingProjection};
use crate::{control::netstack::AuxiliaryWork, xdp::gateway::dns::InsertOutcome};
use honk_ebpf_common::{
    DomainRouting,
    xdp_gateway::{LocalAddressKey, gateway_dns_epoch_shard},
};
use honk_outbound::alive::IpVersion;
use std::{net::IpAddr, sync::Arc};
use tokio::time::Instant;

#[derive(Clone, Copy)]
pub(crate) struct GatewayDnsFill {
    pub(crate) shard: u32,
    pub(crate) epoch: u64,
    ip: IpAddr,
    bitmap: DomainRouting,
    expires_at: Instant,
}

#[expect(
    clippy::large_enum_variant,
    reason = "answer rows stay inline on the synchronous DNS path"
)]
pub(super) enum GatewayFillPlan {
    NoBank,
    Unavailable,
    Ready {
        bank: Arc<GatewayDnsBank>,
        rows: [Option<GatewayDnsFill>; 16],
        truncated: bool,
    },
}

impl GatewayDnsFill {
    fn new(
        bank: &GatewayDnsBank,
        ip: IpAddr,
        bitmap: DomainRouting,
        expires_at: Instant,
    ) -> Option<Self> {
        let shard = gateway_dns_epoch_shard(&LocalAddressKey::from(ip).address);
        Some(Self {
            shard,
            epoch: bank.ticket_for_shard(shard)?,
            ip,
            bitmap,
            expires_at,
        })
    }
    fn write(self, bank: &GatewayDnsBank) -> InsertOutcome {
        bank.insert(
            self.shard,
            self.epoch,
            self.ip,
            self.bitmap,
            self.expires_at,
        )
    }
}

impl DesiredState {
    pub(super) fn gateway_packet_fill(
        &self,
        ip: IpAddr,
        bitmap: Option<DomainRouting>,
    ) -> Option<(Arc<GatewayDnsBank>, GatewayDnsFill)> {
        let bank = self.gateway_bank.as_ref()?;
        let bitmap = bitmap?;
        let until = self.gateway_expiry(ip, bitmap, Instant::now())?;
        Some((
            Arc::clone(bank),
            GatewayDnsFill::new(bank, ip, bitmap, until)?,
        ))
    }

    pub(super) fn gateway_answer_fills(
        &self,
        domain: &str,
        family: IpVersion,
        now: Instant,
    ) -> GatewayFillPlan {
        let Some(bank) = &self.gateway_bank else {
            return GatewayFillPlan::NoBank;
        };
        let Some(owner) = self.owners[family as usize].get(domain) else {
            return GatewayFillPlan::Unavailable;
        };
        if !bank.is_open_and_available() {
            return GatewayFillPlan::Unavailable;
        }
        let mut rows = [None; 16];
        for (row, &ip) in rows.iter_mut().zip(&owner.ips) {
            if let Some((bitmap, until)) = self.gateway_fact(ip, now) {
                let Some(fill) = GatewayDnsFill::new(bank, ip, bitmap, until) else {
                    return GatewayFillPlan::Unavailable;
                };
                *row = Some(fill);
            }
        }
        let truncated = owner.ips.len() > rows.len();
        bank.skip(owner.ips.len() - rows.iter().flatten().count());
        GatewayFillPlan::Ready {
            bank: Arc::clone(bank),
            rows,
            truncated,
        }
    }
}

impl RoutingProjection {
    pub(crate) fn activate_gateway_dns(
        &self,
        bank: Option<Arc<GatewayDnsBank>>,
        generation: u64,
        allowed: impl FnOnce() -> bool,
    ) -> bool {
        let mut state = self.state.lock();
        if state.snapshot.generation() != generation {
            return false;
        }
        let retired = state.close_gateway_dns();
        state.gateway_bank = bank.filter(|bank| {
            if allowed() && bank.activate() {
                true
            } else {
                bank.close();
                false
            }
        });
        let bound = state.gateway_bank.is_some();
        drop(state);
        drop(retired);
        self.notify_worker();
        bound
    }
    pub(crate) fn close_gateway_dns(&self) -> Option<(Arc<GatewayDnsBank>, u64)> {
        let mut state = self.state.lock();
        let generation = state.snapshot.generation();
        state.close_gateway_dns().map(|bank| (bank, generation))
    }
    pub(crate) fn hot_fill_packet_domain(
        &self,
        facts: PacketDomainBitmap,
        work: Option<AuxiliaryWork>,
    ) {
        if let Some((bank, fill)) = facts.fill {
            if bank.queue_fill(fill, work) {
                self.notify_worker();
            } else {
                bank.skip(1);
            }
        }
    }

    pub(super) fn write_gateway_dns_batch(
        &self,
        bank: &Arc<GatewayDnsBank>,
        rows: &mut [Option<GatewayDnsFill>],
        retired: &(dyn Fn() -> bool + Sync),
    ) -> bool {
        use InsertOutcome::*;
        let mut all_ok = true;
        for i in 0..rows.len() {
            let Some(row) = rows[i] else {
                continue;
            };
            if retired() {
                return false;
            }
            match row.write(bank) {
                Inserted | Present => (),
                SkippedOrSaturated => all_ok = false,
                NeedsRenew => {
                    let state = self.state.lock();
                    let now = Instant::now();
                    if retired()
                        || !state
                            .gateway_bank
                            .as_ref()
                            .is_some_and(|b| Arc::ptr_eq(b, bank))
                        || state.gateway_fact(row.ip, now).is_none()
                    {
                        all_ok = false;
                        continue;
                    }
                    let Some(epoch) = bank.renew(row.shard, row.epoch) else {
                        all_ok = false;
                        continue;
                    };
                    // Re-ticket only still-authorized rows while holding the same fact snapshot.
                    for slot in rows.iter_mut() {
                        if let Some(other) = *slot
                            && other.shard == row.shard
                        {
                            *slot =
                                state
                                    .gateway_fact(other.ip, now)
                                    .map(|(bitmap, expires_at)| GatewayDnsFill {
                                        epoch,
                                        bitmap,
                                        expires_at,
                                        ..other
                                    });
                            all_ok &= slot.is_some();
                        }
                    }
                    drop(state);
                    for other in rows[i..=i]
                        .iter()
                        .chain(&rows[..i])
                        .flatten()
                        .filter(|r| r.shard == row.shard)
                    {
                        if retired() {
                            return false;
                        }
                        all_ok &= matches!(other.write(bank), Inserted | Present);
                    }
                }
            }
        }
        if bank.needs_reclaim() {
            self.notify_worker();
        }
        all_ok
    }
}
