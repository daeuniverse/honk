use std::sync::Weak;

use crate::group::ScorePin;
use crate::runtime::OutboundRuntimeRegistry;
use crate::transport_quality::{PressureReason::*, TransportPressure, TransportQuality};

use super::model::TcpWaveTarget;
use super::*;

pub(in crate::group) struct TransportQualitySource {
    node_id: Uuid,
    groups: Vec<String>,
    udp_carried: bool,
    quality: Weak<TransportQuality>,
}

impl GroupManager {
    /// Bind concrete runtime owners before publishing this manager's authority.
    pub fn bind_transport_quality(
        &self,
        runtimes: &OutboundRuntimeRegistry,
        wake: Option<Arc<tokio::sync::Notify>>,
    ) {
        let sources = runtimes
            .values()
            .filter_map(|runtime| {
                let groups: Vec<_> = self
                    .groups
                    .values()
                    .map(|entry| &entry.group)
                    .filter(|group| group.policy == honk_config::group::GroupPolicy::Score)
                    .filter(|group| self.group_reaches_node(&group.name, runtime.node.id))
                    .map(|group| group.name.clone())
                    .collect();
                if groups.is_empty() {
                    return None;
                }
                let quality = runtime.transport_quality();
                quality.enable();
                if let Some(wake) = &wake {
                    quality.bind_wake(Arc::clone(wake));
                }
                Some(TransportQualitySource {
                    node_id: runtime.node.id,
                    groups,
                    udp_carried: runtime.udp_capable
                        && crate::proxy::ProxyRegistry::builtin_protocol_available(
                            runtime.node.protocol(),
                        )
                        && matches!(
                            runtime.node.protocol(),
                            honk_config::types::NodeProtocol::Trojan
                                | honk_config::types::NodeProtocol::VMess
                                | honk_config::types::NodeProtocol::VLess
                                | honk_config::types::NodeProtocol::AnyTLS
                                | honk_config::types::NodeProtocol::Hysteria2
                                | honk_config::types::NodeProtocol::Tuic
                                | honk_config::types::NodeProtocol::Juicity
                        ),
                    quality: Arc::downgrade(&quality),
                })
            })
            .collect();
        *self.transport_quality.write() = sources;
    }

    /// Whether any bound carrier has reported a transport-quality sample not yet observed.
    pub fn has_pending_quality_samples(&self) -> bool {
        self.transport_quality
            .read()
            .iter()
            .any(|source| source.quality.upgrade().is_some_and(|q| q.has_pending()))
    }

    /// Consume advisory carrier episodes without crediting or failing a flow.
    pub fn observe_transport_quality(&self) {
        let now = Instant::now();
        let mut wake = false;
        for source in self.transport_quality.read().iter() {
            let Some(quality) = source.quality.upgrade() else {
                continue;
            };
            let _ = quality.take_pending();
            let observations = quality.snapshot();
            if observations.iter().all(Option::is_none) {
                continue;
            }
            for group in &source.groups {
                let since = self
                    .alive_set
                    .as_ref()
                    .and_then(|a| a.group_active_since(group));
                if self.alive_set.is_some() && since.is_none() {
                    continue;
                }
                let entry = &self.groups[group];
                // Serialize both sides of a pin publication without nesting the shard locks.
                let _pins = self.selector_choice.read();
                let id = source.node_id;
                for shard in entry.score.iter().flatten() {
                    let mut s = shard.lock();
                    if !s.current(&self.score_authority) {
                        break;
                    }
                    wake |= accept(&mut s, id, observations, since, now);
                    if !source.udp_carried
                        || entry.group.tcp_udp_affinity
                            && match s.wave_target(now) {
                                TcpWaveTarget::OpaquePin => true,
                                TcpWaveTarget::Leaf(w) => w == id,
                                TcpWaveTarget::None => false,
                            }
                    {
                        break;
                    }
                }
            }
        }
        if wake && let Some(alive) = &self.alive_set {
            alive.wake_score_wave();
        }
    }
}

fn accept(
    s: &mut Score,
    id: Uuid,
    samples: [Option<TransportPressure>; 2],
    since: Option<Instant>,
    now: Instant,
) -> bool {
    if let Some(at) = since
        && at > s.pressure_fence
    {
        s.fence_pressure(at);
    }
    if s.winner != Some(id) || s.dial_only || !matches!(s.pin, ScorePin::Unpinned) {
        return false;
    }
    let Some(m) = s.members.get_mut(&id) else {
        return false;
    };
    let (mut loss, mut rtt) = (None, false);
    for (last, p) in m.pressure.iter_mut().zip(samples) {
        let Some(p) = p else { continue };
        let at = p.observed_at;
        if at <= s.pressure_fence
            || at > now
            || now - at >= Duration::from_secs(60)
            || last.is_some_and(|old| old >= at)
        {
            continue;
        }
        *last = Some(at);
        if matches!(p.reason, Loss | Both) {
            loss = loss.max(Some(at));
        }
        rtt |= matches!(p.reason, Rtt | Both);
    }
    if !(loss.is_some() || rtt) || !s.pressure(id, loss, now) {
        return false;
    }
    s.counts.carrier_pressure += 1;
    s.counts.carrier_loss_pressure += u64::from(loss.is_some());
    s.counts.carrier_rtt_pressure += u64::from(rtt);
    true
}
