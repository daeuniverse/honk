//! Only the root tagged with `epoch` is address authority. Invalidation never
//! locks it; the next data-side election retires the one detached root.
use super::{
    UpstreamPool,
    entries::UpstreamEntry,
    query::{failure, network_changed},
};
use honk_dns::executor::{ExchangeBudget, ExchangeError};
use honk_outbound::{
    SharedError,
    bootstrap::Records,
    runtime::flow_observation::{LookupSelection, observe_resolution},
};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::broadcast,
    time::{Instant, timeout_at},
};

#[derive(Default)]
pub(super) struct AddrCache {
    epoch: AtomicU64,
    root: parking_lot::Mutex<Root>,
}

#[derive(Default)]
struct Root {
    epoch: u64,
    slots: HashMap<String, Slot>,
}

enum Slot {
    Ready(Arc<Answer>),
    Loading(broadcast::WeakSender<Delivery>),
}

type Delivery = Result<Arc<Answer>, SharedError>;

#[derive(Debug)]
pub(super) struct Answer {
    pub(super) ips: Vec<IpAddr>,
    expires: Option<Instant>,
}

impl Answer {
    fn new(records: Records) -> Self {
        let mut ips = records.ips;
        // Records are distinct and preferred-family first. Reserve a secondary seat.
        if ips.len() > 8 {
            if let Some(&other) = ips.iter().find(|ip| ip.is_ipv4() != ips[0].is_ipv4())
                && !ips[..8].contains(&other)
            {
                ips[7] = other;
            }
            ips.truncate(8);
        }
        let expires = records
            .min_ttl
            .map(|ttl| Instant::now() + Duration::from_secs(ttl.clamp(5, 300).into()));
        Self { ips, expires }
    }

    fn fresh(&self) -> bool {
        self.expires.is_some_and(|until| Instant::now() < until)
    }
}

enum Role<'a> {
    Hit(Arc<Answer>),
    Join(broadcast::Receiver<Delivery>),
    Lead(Leader<'a>),
}

struct Leader<'a> {
    cache: &'a AddrCache,
    epoch: u64,
    key: &'a str,
    tx: broadcast::Sender<Delivery>,
    delivery: Option<Delivery>,
}

impl Drop for Leader<'_> {
    fn drop(&mut self) {
        let mut root = self.cache.root.lock();
        if root.epoch != self.epoch || self.cache.epoch() != self.epoch {
            return;
        }
        let Some(Slot::Loading(id)) = root.slots.get(self.key) else {
            return;
        };
        if !id.upgrade().is_some_and(|tx| tx.same_channel(&self.tx)) {
            return;
        }
        if let Some(Ok(answer)) = &self.delivery
            && answer.fresh()
        {
            root.slots
                .insert(self.key.to_owned(), Slot::Ready(answer.clone()));
        } else {
            root.slots.remove(self.key);
        }
        drop(root);
        // Dropping the only sender without a delivery reopens election.
        if let Some(result) = self.delivery.take() {
            let _ = self.tx.send(result);
        }
    }
}

impl AddrCache {
    pub(super) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub(super) fn check(&self, epoch: u64) -> Result<(), ExchangeError> {
        if epoch != self.epoch() {
            return Err(failure(network_changed()));
        }
        Ok(())
    }

    pub(super) fn live(&self, epoch: u64, key: &str, answer: &Arc<Answer>) -> bool {
        let root = self.root.lock();
        root.epoch == epoch
            && self.epoch() == epoch
            && answer.fresh()
            && matches!(root.slots.get(key), Some(Slot::Ready(a)) if Arc::ptr_eq(a, answer))
    }

    fn elect<'a>(&'a self, epoch: u64, key: &'a str) -> Result<Role<'a>, ExchangeError> {
        // Declared first so the retired table is dropped after the lock.
        let _retired;
        let mut root = self.root.lock();
        self.check(epoch)?;
        if root.epoch != epoch {
            _retired = std::mem::take(&mut *root);
            root.epoch = epoch;
        }
        let slots = &mut root.slots;
        match slots.get(key) {
            Some(Slot::Ready(a)) if a.fresh() => return Ok(Role::Hit(a.clone())),
            Some(Slot::Loading(id)) => {
                let tx = id
                    .upgrade()
                    .expect("current leader removes its slot before drop");
                if tx.receiver_count() >= 256 {
                    return Err(ExchangeError::Overloaded);
                }
                return Ok(Role::Join(tx.subscribe()));
            }
            Some(_) => {
                slots.remove(key);
            }
            None => {}
        }
        if slots.len() >= 128 {
            let victim = slots
                .iter()
                .filter_map(|(key, slot)| match slot {
                    Slot::Ready(answer) => Some((answer.expires, key)),
                    Slot::Loading(_) => None,
                })
                .min()
                .ok_or(ExchangeError::Overloaded)?
                .1
                .clone();
            slots.remove(&victim);
        }
        // Channel identity is the flight ID. Only the leader retains it strongly.
        let (tx, _) = broadcast::channel(1);
        slots.insert(key.to_owned(), Slot::Loading(tx.downgrade()));
        Ok(Role::Lead(Leader {
            cache: self,
            epoch,
            key,
            tx,
            delivery: None,
        }))
    }
}

impl UpstreamPool {
    pub(crate) fn invalidate(&self) {
        self.addr_cache.epoch.fetch_add(1, Ordering::AcqRel);
    }

    pub(super) async fn resolve_host(
        &self,
        entry: &UpstreamEntry,
        epoch: u64,
        attempts: &ExchangeBudget,
        deadline: Instant,
    ) -> Result<(Arc<Answer>, Option<LookupSelection>), ExchangeError> {
        let cache = &self.addr_cache;
        loop {
            cache.check(epoch)?;
            if Instant::now() >= deadline {
                return Err(ExchangeError::Timeout);
            }
            let role = cache.elect(epoch, &entry.host_key)?;
            cache.check(epoch)?;
            let (delivery, witness) = match role {
                Role::Hit(answer) => return Ok((answer, None)),
                Role::Join(mut rx) => {
                    let result = timeout_at(deadline, rx.recv()).await;
                    cache.check(epoch)?;
                    if Instant::now() >= deadline {
                        return Err(ExchangeError::Timeout);
                    }
                    let Ok(answer) = result.map_err(|_| ExchangeError::Timeout)? else {
                        continue;
                    };
                    if let Ok(answer) = &answer
                        && answer.expires.is_some()
                        && !answer.fresh()
                    {
                        continue;
                    }
                    (answer, None)
                }
                Role::Lead(mut leader) => {
                    // The inner future (including both socket credits) drops before Leader.
                    let lookup =
                        entry
                            .endpoint
                            .records(&self.socket_budget, deadline, Some(attempts));
                    let (result, witness) = crate::observe::flows::dns::scope_purpose(
                        "proxy_server",
                        std::pin::pin!(observe_resolution(lookup)),
                    )
                    .await;
                    cache.check(epoch)?;
                    let result = match result {
                        Ok(records) => Ok(Arc::new(Answer::new(records))),
                        Err(e) if e.is::<ExchangeError>() => return Err(e.downcast().unwrap()),
                        Err(e) => Err(SharedError::fanout(e)),
                    };
                    leader.delivery = Some(result.clone());
                    (result, witness)
                }
            };
            cache.check(epoch)?;
            return Ok((delivery.map_err(|e| failure(e.into()))?, witness));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn bounded_slots_family_reserve_and_ttl_edges() {
        let cache = AddrCache::default();
        let elect = |key| cache.elect(0, key);
        let keys: Vec<_> = (0..128).map(|i| i.to_string()).collect();
        let mut flights: Vec<_> = keys.iter().map(|k| elect(k).unwrap()).collect();
        assert!(matches!(elect("overflow"), Err(ExchangeError::Overloaded)));
        let joins: Vec<_> = (0..256).map(|_| elect("0").unwrap()).collect();
        assert!(matches!(elect("0"), Err(ExchangeError::Overloaded)));
        drop(joins);
        drop(flights.pop());
        let mut ips: Vec<_> = (0..10).map(|i| IpAddr::from([127, 0, 0, i])).collect();
        ips.push(IpAddr::from([1; 16]));
        for (ttl, seconds) in [(0, 5), (4, 5), (5, 5), (300, 300), (301, 300)] {
            let Role::Lead(mut lead) = elect("ttl").unwrap() else {
                panic!()
            };
            let answer = Arc::new(Answer::new(Records {
                ips: ips.clone(),
                min_ttl: Some(ttl),
                sort_by_strategy: false,
            }));
            assert_eq!(answer.ips.len(), 8);
            assert!(answer.ips[7].is_ipv6());
            lead.delivery = Some(Ok(answer));
            drop(lead);
            tokio::time::advance(Duration::from_secs(seconds - 1)).await;
            assert!(matches!(elect("ttl"), Ok(Role::Hit(_))));
            tokio::time::advance(Duration::from_secs(1)).await;
            assert!(matches!(elect("ttl"), Ok(Role::Lead(_))));
        }
    }
}
