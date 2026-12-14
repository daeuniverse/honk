use crate::{
    cache::{CacheKey, PublicationEpoch},
    executor::ExchangeError,
    outcome::FlightAnswer,
};
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    sync::{Arc, Weak},
};
use tokio::sync::{OnceCell, broadcast};

pub const MAX_ACTIVE_FLIGHTS: usize = 2048;
pub const MAX_FOLLOWERS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum FlightKey {
    Resolve(CacheKey, PublicationEpoch, bool),
    Refresh(CacheKey, PublicationEpoch),
}

type ProbeSlot = Arc<OnceCell<Result<bool, ExchangeError>>>;

// Completed probes live through this answer's rendering wave, never through its cache TTL.
#[derive(Default)]
pub(crate) struct SiblingWave {
    probes: Mutex<HashMap<CacheKey, ProbeSlot>>,
    owner: Option<(Weak<Mutex<Registry>>, FlightKey)>,
}

impl SiblingWave {
    pub(crate) async fn probe(
        &self,
        key: CacheKey,
        fetch: impl AsyncFnOnce() -> Result<bool, ExchangeError>,
    ) -> Result<bool, ExchangeError> {
        let slot = self.probes.lock().entry(key).or_default().clone();
        slot.get_or_init(|| fetch()).await.clone()
    }
}

impl Drop for SiblingWave {
    fn drop(&mut self) {
        if let Some((owner, key)) = &self.owner
            && let Some(owner) = owner.upgrade()
        {
            let mut registry = owner.lock();
            if registry
                .waves
                .get(key)
                .is_some_and(|wave| std::ptr::eq(wave.as_ptr(), self))
            {
                registry.waves.remove(key);
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct Delivery {
    pub answer: FlightAnswer,
    pub siblings: Option<Arc<SiblingWave>>,
}

type ResultSlot = Result<Delivery, ExchangeError>;

#[derive(Default)]
struct Registry {
    entries: HashMap<FlightKey, broadcast::Sender<ResultSlot>>,
    waves: HashMap<FlightKey, Weak<SiblingWave>>,
    #[cfg(test)]
    wave_lookups: u64,
    refresh_count: usize,
    by_leaf: HashMap<Arc<str>, usize>,
    closed: bool,
    aborts: u64,
    on_cancel: Option<fn()>,
}

#[derive(Clone, Default)]
pub struct SingleFlight(Arc<Mutex<Registry>>);

pub(crate) enum Role {
    Leader(Leader),
    Follower(broadcast::Receiver<ResultSlot>),
}

pub(crate) struct Leader {
    owner: SingleFlight,
    key: Option<FlightKey>,
}

impl SingleFlight {
    pub(crate) fn rendering(&self, key: FlightKey) -> Arc<SiblingWave> {
        let mut s = self.0.lock();
        #[cfg(test)]
        {
            s.wave_lookups += 1;
        }
        if let Some(wave) = s.waves.get(&key).and_then(Weak::upgrade) {
            return wave;
        }
        let wave = Arc::new(SiblingWave {
            owner: Some((Arc::downgrade(&self.0), key.clone())),
            probes: Default::default(),
        });
        s.waves.insert(key, Arc::downgrade(&wave));
        wave
    }

    #[cfg(test)]
    pub(crate) fn wave_lookups(&self) -> u64 {
        self.0.lock().wave_lookups
    }

    pub(crate) fn acquire(&self, key: FlightKey) -> Result<Role, ExchangeError> {
        let mut s = self.0.lock();
        if s.closed {
            return Err(ExchangeError::Closed);
        }
        if let Some(sender) = s.entries.get(&key) {
            if sender.receiver_count() >= MAX_FOLLOWERS {
                return Err(ExchangeError::Overloaded);
            }
            return Ok(Role::Follower(sender.subscribe()));
        }
        if s.entries.len() >= MAX_ACTIVE_FLIGHTS {
            return Err(ExchangeError::Overloaded);
        }
        s.entries.insert(key.clone(), broadcast::channel(1).0);
        Ok(Role::Leader(Leader {
            owner: self.clone(),
            key: Some(key),
        }))
    }

    pub fn followers(&self, key: &FlightKey) -> usize {
        self.0
            .lock()
            .entries
            .get(key)
            .map_or(0, |s| s.receiver_count())
    }

    pub fn on_cancel(&self, notify: fn()) {
        self.0.lock().on_cancel = Some(notify);
    }

    pub fn active_len(&self) -> usize {
        self.0.lock().entries.len()
    }

    pub fn followers_total(&self) -> usize {
        self.0
            .lock()
            .entries
            .values()
            .map(|s| s.receiver_count())
            .sum()
    }

    pub fn cancellations(&self) -> u64 {
        self.0.lock().aborts
    }

    pub fn close(&self) {
        self.0.lock().closed = true;
    }

    pub fn reserve_refresh(
        &self,
        key: CacheKey,
        epoch: PublicationEpoch,
        leaf: Arc<str>,
    ) -> Option<RefreshPermit> {
        let mut s = self.0.lock();
        let key = FlightKey::Refresh(key, epoch);
        if s.closed
            || s.refresh_count >= 32
            || s.by_leaf.get(&leaf).copied().unwrap_or(0) >= 8
            || s.entries.len() >= MAX_ACTIVE_FLIGHTS
            || s.entries.contains_key(&key)
        {
            return None;
        }
        s.refresh_count += 1;
        *s.by_leaf.entry(leaf.clone()).or_default() += 1;
        s.entries.insert(key.clone(), broadcast::channel(1).0);
        Some(RefreshPermit {
            owner: self.clone(),
            key,
            leaf,
        })
    }
}

impl Leader {
    pub fn publish(mut self, result: ResultSlot) {
        let mut s = self.owner.0.lock();
        if let Some(sender) = s.entries.remove(&self.key.take().expect("live leader")) {
            let _ = sender.send(result);
        }
    }
}

impl Drop for Leader {
    fn drop(&mut self) {
        if let Some(key) = &self.key {
            let mut s = self.owner.0.lock();
            s.entries.remove(key);
            s.aborts += 1;
            if let Some(notify) = s.on_cancel {
                notify();
            }
        }
    }
}

pub struct RefreshPermit {
    owner: SingleFlight,
    key: FlightKey,
    leaf: Arc<str>,
}

pub(crate) struct LeafPermit<'a>(&'a SingleFlight, Arc<str>);

impl RefreshPermit {
    // A rerouted or hedged refresh must charge its actual leaf as well as the originally reserved winner.
    pub(crate) fn admit_leaf(&self, leaf: &str) -> Result<Option<LeafPermit<'_>>, ExchangeError> {
        let mut s = self.owner.0.lock();
        if s.closed {
            return Err(ExchangeError::Closed);
        }
        if leaf == &*self.leaf {
            return Ok(None);
        }
        if s.by_leaf.get(leaf).copied().unwrap_or(0) >= 8 {
            return Err(ExchangeError::RefreshLimit);
        }
        let leaf: Arc<str> = leaf.into();
        *s.by_leaf.entry(leaf.clone()).or_default() += 1;
        Ok(Some(LeafPermit(&self.owner, leaf)))
    }
}

fn release_leaf(s: &mut Registry, leaf: &str) {
    let n = s.by_leaf.get_mut(leaf).expect("reserved leaf");
    *n -= 1;
    if *n == 0 {
        s.by_leaf.remove(leaf);
    }
}

impl Drop for LeafPermit<'_> {
    fn drop(&mut self) {
        release_leaf(&mut self.0.0.lock(), &self.1);
    }
}

impl Drop for RefreshPermit {
    fn drop(&mut self) {
        let mut s = self.owner.0.lock();
        s.entries.remove(&self.key);
        s.refresh_count -= 1;
        release_leaf(&mut s, &self.leaf);
    }
}
