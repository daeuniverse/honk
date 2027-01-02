use crate::config_diagnostics::DiagnosticBuckets;
use honk_config::{
    Config,
    node::{Group, Node},
    subscription::Subscription,
};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, info, warn};

use super::route::FetchFailure;
use super::{
    ParsedSubscription, SubscriptionFormat, SubscriptionManager, SubscriptionStore,
    SubscriptionUserinfo,
};
use crate::control::ControlCommand;
use crate::control::ReloadOutcome;
use schedule::{Provider, ProviderSchedule};
use tokio::time::Instant;

const MAX_ACTIVE_FETCHES: usize = 4;
const MAX_REFRESH_QUEUE: usize = 16;

#[derive(Debug)]
pub(crate) struct SubscriptionMergeReply {
    pub(crate) outcome: ReloadOutcome,
    pub(crate) node_count: usize,
    pub(crate) authorized: Vec<AuthorizedSubscription>,
    /// The configuration diagnostic code that rejected the publication.
    pub(crate) rejection: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RefreshState {
    Automatic,
    Manual(uuid::Uuid),
}

impl std::fmt::Display for RefreshState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Automatic => f.write_str("automatic"),
            Self::Manual(id) => write!(f, "manual:{id}"),
        }
    }
}

fn log_fetch_failure(
    subscription: &str,
    error: &anyhow::Error,
    code: &'static str,
    failure: Option<&FetchFailure>,
) {
    let os_error = failure
        .and_then(|f| f.socket_error)
        .map(|s| crate::logging::os_error_code(s.os_error));
    warn!(
        subscription = %subscription,
        cause = %error,
        stage = failure.map(|f| f.stage),
        code,
        os_error,
        message = "Subscription refresh failed; keeping active nodes"
    );
}

#[derive(Clone, Default)]
pub(crate) struct ProviderLoad {
    pub(crate) updated_at: Option<SystemTime>,
    pub(crate) format: Option<SubscriptionFormat>,
    pub(crate) userinfo: SubscriptionUserinfo,
    pub(crate) cached: bool,
    pub(crate) error: Option<&'static str>,
    /// The configuration diagnostic code behind a `publication_rejected` error.
    pub(crate) rejection: Option<&'static str>,
    /// Classified fetch diagnostics associated with the current load error, when available.
    pub(crate) fetch: Option<FetchFailure>,
    pub(crate) refresh: Option<RefreshState>,
}

/// Why the supervisor refused an explicit provider refresh.
#[derive(Clone, Copy, Debug)]
pub(crate) enum RefreshRefusal {
    /// No supervised worker owns the provider.
    NotRefreshable,
    /// A refresh is in flight or the provider's worker spec is changing.
    Busy(Option<uuid::Uuid>),
    /// The refresh queue is full or the supervisor has stopped.
    Unavailable,
}

impl std::fmt::Display for RefreshRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotRefreshable => f.write_str("provider is not refreshable"),
            Self::Busy(Some(id)) => write!(f, "provider refresh already running ({id})"),
            Self::Busy(None) => f.write_str("provider refresh already running"),
            Self::Unavailable => f.write_str("subscription supervisor unavailable"),
        }
    }
}

/// Receives the lifecycle of one explicit provider refresh, so the supervisor
/// reports progress without depending on the API that asked for it.
pub(crate) trait RefreshReport: Send + Sync {
    fn operation_id(&self) -> uuid::Uuid;
    fn accept(&self, provider: uuid::Uuid);
    fn running(&self);
    fn reject(self: Box<Self>, refusal: RefreshRefusal);
    fn finish(
        self: Box<Self>,
        subscription: &Subscription,
        load: ProviderLoad,
        result: Result<SubscriptionMergeReply, &'static str>,
    );
}

impl From<(&ProviderStatus, &Subscription)> for ProviderLoad {
    fn from((status, subscription): (&ProviderStatus, &Subscription)) -> Self {
        status
            .loads
            .read()
            .get(&subscription.id)
            .filter(|observed| same_worker_spec(&observed.authorized.subscription, subscription))
            .map(|observed| observed.load.clone())
            .unwrap_or_default()
    }
}

struct ObservedProvider {
    authorized: AuthorizedSubscription,
    load: ProviderLoad,
}

type Observations = Arc<ProviderStatus>;

pub(crate) struct ProviderStatus {
    pub(crate) auto_update: Arc<AtomicBool>,
    pub(crate) schedule_changed: tokio::sync::Notify,
    loads: parking_lot::RwLock<HashMap<uuid::Uuid, ObservedProvider>>,
}

#[derive(Clone, Debug)]
pub(crate) struct AuthorizedSubscription {
    pub(crate) subscription: Subscription,
    pub(crate) revision: u64,
}

fn same_worker_spec(left: &Subscription, right: &Subscription) -> bool {
    left.id == right.id && same_subscription_source_spec(left, right)
}

pub(crate) fn same_subscription_source_spec(left: &Subscription, right: &Subscription) -> bool {
    left.name == right.name
        && left.url == right.url
        && left.sub_type == right.sub_type
        && left.update_interval == right.update_interval
        && left.user_agent == right.user_agent
        && left.headers == right.headers
        && left.enabled == right.enabled
        && left.cache == right.cache
        && left.download_detour == right.download_detour
}

pub(crate) fn same_subscription_worker_set(left: &[Subscription], right: &[Subscription]) -> bool {
    // ponytail: subscription lists are tiny; index by UUID if config scale changes.
    left.len() == right.len()
        && left.iter().all(|subscription| {
            right
                .iter()
                .any(|other| same_worker_spec(subscription, other))
        })
}

#[derive(Debug)]
pub(crate) struct SubscriptionAuthorizations {
    next_revision: u64,
    active: HashMap<uuid::Uuid, u64>,
}

impl SubscriptionAuthorizations {
    pub(crate) fn new(subscriptions: &[Subscription]) -> anyhow::Result<Self> {
        validate_subscription_ids(subscriptions)?;
        let mut authorizations = Self {
            next_revision: 0,
            active: HashMap::new(),
        };
        authorizations.publish(&[], subscriptions);
        Ok(authorizations)
    }

    pub(crate) fn publish(&mut self, current: &[Subscription], next: &[Subscription]) {
        let mut active = HashMap::new();
        for subscription in next.iter().filter(|subscription| subscription.enabled) {
            let unchanged = current
                .iter()
                .any(|previous| previous.enabled && same_worker_spec(previous, subscription));
            let revision = if unchanged {
                self.active.get(&subscription.id).copied()
            } else {
                None
            }
            .unwrap_or_else(|| {
                self.next_revision = self
                    .next_revision
                    .checked_add(1)
                    .expect("subscription revision exhausted");
                self.next_revision
            });
            active.insert(subscription.id, revision);
        }
        self.active = active;
    }

    pub(crate) fn authorizes(&self, subscription_id: uuid::Uuid, revision: u64) -> bool {
        self.active.get(&subscription_id) == Some(&revision)
    }

    #[cfg(test)]
    pub(crate) fn revision(&self, subscription_id: uuid::Uuid) -> Option<u64> {
        self.active.get(&subscription_id).copied()
    }

    pub(crate) fn committed(&self, subscriptions: &[Subscription]) -> Vec<AuthorizedSubscription> {
        subscriptions
            .iter()
            .filter(|subscription| subscription.enabled)
            .map(|subscription| AuthorizedSubscription {
                subscription: subscription.clone(),
                revision: self.active[&subscription.id],
            })
            .collect()
    }
}

pub(crate) fn validate_subscription_ids(subscriptions: &[Subscription]) -> anyhow::Result<()> {
    let mut ids = HashSet::with_capacity(subscriptions.len());
    for subscription in subscriptions {
        anyhow::ensure!(
            !subscription.id.is_nil(),
            "subscription '{}' has a nil id",
            subscription.name
        );
        anyhow::ensure!(
            ids.insert(subscription.id),
            "duplicate subscription id {}",
            subscription.id
        );
    }
    Ok(())
}

/// Drops nodes matching `filter_node` whose name duplicates a group, returning
/// the exact dropped count and deduplicated group names (bounded by `groups`).
pub(crate) fn filter_nodes_named_like_groups<'a>(
    groups: &'a [Group],
    nodes: &mut Vec<Node>,
    mut filter_node: impl FnMut(&Node) -> bool,
) -> (usize, Vec<&'a str>) {
    if groups.is_empty() || nodes.is_empty() {
        return (0, Vec::new());
    }
    let group_names: HashSet<&str> = groups.iter().map(|group| group.name.as_str()).collect();
    let mut dropped_count = 0usize;
    let mut dropped_groups = BTreeSet::new();
    nodes.retain(|node| {
        if filter_node(node)
            && let Some(&group_name) = group_names.get(node.name.as_str())
        {
            dropped_count += 1;
            dropped_groups.insert(group_name);
            return false;
        }
        true
    });
    (dropped_count, dropped_groups.into_iter().collect())
}

/// Drops the nodes named like a group, which validation refuses together with
/// the rest of the publication. Returns the number of dropped nodes.
pub(crate) fn drop_nodes_named_like_groups(
    groups: &[Group],
    subscription: &str,
    nodes: &mut Vec<Node>,
) -> usize {
    let (dropped_count, dropped_groups) = filter_nodes_named_like_groups(groups, nodes, |_| true);
    if dropped_count > 0 {
        warn!(
            subscription,
            count = dropped_count,
            groups = %dropped_groups.join(", "),
            "Subscription nodes have the name of a group; dropped"
        );
    }
    dropped_count
}

/// Drops the nodes whose IDs another provider already published, so an
/// endpoint served by two providers stays with the first one instead of
/// rejecting the whole publication of the second.
pub(crate) fn drop_nodes_published_elsewhere(
    published: &[Node],
    subscriptions: &[Subscription],
    provider: uuid::Uuid,
    nodes: &mut Vec<Node>,
) {
    let owners: HashMap<_, _> = published
        .iter()
        .filter(|node| node.chain_hops().is_none())
        .filter_map(|node| Some((node.id, node.subscription_id.filter(|id| *id != provider)?)))
        .collect();
    let mut dropped = Vec::new();
    let mut dropped_owners = Vec::new();
    nodes.retain(|node| {
        if node.chain_hops().is_some() {
            return true;
        }
        let Some(owner) = owners.get(&node.id) else {
            return true;
        };
        dropped.push(node.name.clone());
        if !dropped_owners.contains(owner) {
            dropped_owners.push(*owner);
        }
        false
    });
    if dropped.is_empty() {
        return;
    }
    let name = |id: uuid::Uuid| {
        subscriptions
            .iter()
            .find(|subscription| subscription.id == id)
            .map_or("", |subscription| subscription.name.as_str())
    };
    let owners: Vec<_> = dropped_owners.into_iter().map(name).collect();
    warn!(
        provider = %name(provider),
        nodes = %dropped.join(", "),
        owners = %owners.join(", "),
        "Subscription nodes already published by another provider; keeping the first copy"
    );
}

struct FetchCompletion {
    authorized: AuthorizedSubscription,
    result: Option<anyhow::Result<(ParsedSubscription, SubscriptionUserinfo)>>,
    diagnostics: Vec<honk_config::diagnostic::DetailedDiagnostic>,
}

async fn fetch_once(
    manager: Arc<SubscriptionManager>,
    store: Option<SubscriptionStore>,
    authorized: AuthorizedSubscription,
    stop: watch::Receiver<bool>,
) -> FetchCompletion {
    let mut diagnostics = Vec::new();
    let fetched = if *stop.borrow() {
        None
    } else {
        let result = manager
            .fetch_content(
                &authorized.subscription,
                &mut diagnostics,
                Some(stop.clone()),
            )
            .await;
        (!*stop.borrow() || result.is_ok()).then_some(result)
    };
    let result = match fetched {
        Some(Ok((parsed, content, userinfo))) => {
            // Once a blocking cache write starts, its owner must join it even on pause/shutdown.
            SubscriptionManager::persist_content(
                &authorized.subscription,
                store.as_ref(),
                content,
                &mut diagnostics,
                0,
            )
            .await;
            Some(Ok((parsed, userinfo)))
        }
        Some(Err(error)) => Some(Err(error)),
        None => None,
    };
    honk_config::diagnostic::report_detailed_diagnostics(&diagnostics);
    FetchCompletion {
        authorized,
        result,
        diagnostics,
    }
}
struct Flight {
    authorized: AuthorizedSubscription,
    userinfo: SubscriptionUserinfo,
    format: Option<SubscriptionFormat>,
    failure: Option<FetchFailure>,
    operation: Option<Box<dyn RefreshReport>>,
}

impl Flight {
    fn automatic(&self) -> bool {
        self.operation.is_none()
    }
}

struct SupervisorState {
    manager: Arc<SubscriptionManager>,
    auto_schedule_active: bool,
    auto_stop: watch::Sender<bool>,
    store: Option<SubscriptionStore>,
    observations: Observations,
    providers: HashMap<uuid::Uuid, Provider>,
    fetches: JoinSet<FetchCompletion>,
    fetch_ids: HashMap<tokio::task::Id, uuid::Uuid>,
    publications: JoinSet<(uuid::Uuid, Result<SubscriptionMergeReply, ()>)>,
    publication_ids: HashMap<tokio::task::Id, uuid::Uuid>,
    flights: HashMap<uuid::Uuid, Flight>,
    pending: VecDeque<uuid::Uuid>,
    stop: watch::Sender<bool>,
    pause_failure: Option<String>,
}

impl SupervisorState {
    #[cfg(test)]
    fn new(manager: Arc<SubscriptionManager>, store: Option<SubscriptionStore>) -> Self {
        Self::with_auto_update(manager, store, Arc::new(AtomicBool::new(true)))
    }

    fn with_auto_update(
        manager: Arc<SubscriptionManager>,
        store: Option<SubscriptionStore>,
        auto_update: Arc<AtomicBool>,
    ) -> Self {
        Self {
            manager,
            auto_schedule_active: true,
            auto_stop: watch::channel(false).0,
            observations: Arc::new(ProviderStatus {
                auto_update,
                schedule_changed: tokio::sync::Notify::new(),
                loads: Default::default(),
            }),
            store,
            providers: HashMap::new(),
            fetches: JoinSet::new(),
            fetch_ids: HashMap::new(),
            publications: JoinSet::new(),
            publication_ids: HashMap::new(),
            flights: HashMap::new(),
            pending: VecDeque::new(),
            stop: watch::channel(false).0,
            pause_failure: None,
        }
    }

    fn schedule(&mut self, id: uuid::Uuid) {
        if self.auto_schedule_active && self.observations.auto_update.load(Ordering::Acquire) {
            self.enqueue_automatic(id);
        }
    }

    fn enqueue_automatic(&mut self, id: uuid::Uuid) {
        let Some(provider) = self.providers.get(&id) else {
            return;
        };
        if matches!(provider.schedule, ProviderSchedule::Deferred) {
            return;
        }
        if self.flights.contains_key(&id) {
            return;
        }
        self.enqueue(Flight {
            authorized: provider.authorized.clone(),
            userinfo: SubscriptionUserinfo::default(),
            format: None,
            failure: None,
            operation: None,
        });
    }

    fn enqueue(&mut self, flight: Flight) {
        let id = flight.authorized.subscription.id;
        self.pending.push_back(id);
        let entry = self.flights.entry(id).insert_entry(flight);
        let flight = entry.get();
        let state = flight
            .operation
            .as_ref()
            .map_or(RefreshState::Automatic, |op| {
                RefreshState::Manual(op.operation_id())
            });
        Self::mark_refresh(&self.observations, &flight.authorized, Some(state));
        if let Some(op) = &entry.get().operation {
            op.accept(id);
        }
    }

    fn mark_refresh(
        observations: &Observations,
        authorized: &AuthorizedSubscription,
        refresh: Option<RefreshState>,
    ) {
        if let Some(row) = observations
            .loads
            .write()
            .get_mut(&authorized.subscription.id)
            && row.authorized.revision == authorized.revision
        {
            row.load.refresh = refresh;
        }
    }

    fn take_flight(&mut self, id: uuid::Uuid) -> Option<Flight> {
        let flight = self.flights.remove(&id)?;
        Self::mark_refresh(&self.observations, &flight.authorized, None);
        Some(flight)
    }

    fn start_pending(&mut self, limit: usize) {
        while self.fetches.len() + self.publications.len() < limit {
            let Some(id) = self.pending.pop_front() else {
                break;
            };
            let flight = &self.flights[&id];
            let automatic = flight.automatic();
            if automatic
                && !(self.auto_schedule_active
                    && self.observations.auto_update.load(Ordering::Acquire))
            {
                self.take_flight(id);
                continue;
            }
            if let Some(operation) = &flight.operation {
                operation.running();
            }
            let task = self.fetches.spawn(fetch_once(
                Arc::clone(&self.manager),
                self.store.clone(),
                flight.authorized.clone(),
                if automatic {
                    self.auto_stop.subscribe()
                } else {
                    self.stop.subscribe()
                },
            ));
            self.fetch_ids.insert(task.id(), id);
        }
    }

    fn reconcile(&mut self, subscriptions: Vec<AuthorizedSubscription>) {
        let mut previous = std::mem::take(&mut self.providers);
        let ids: Vec<_> = subscriptions.iter().map(|a| a.subscription.id).collect();
        self.providers = subscriptions
            .into_iter()
            .map(|authorized| {
                let id = authorized.subscription.id;
                let provider = match previous.remove(&id) {
                    Some(mut provider) if provider.authorized.revision == authorized.revision => {
                        provider.authorized = authorized;
                        provider
                    }
                    _ => Provider::new(authorized),
                };
                (id, provider)
            })
            .collect();
        if let Some(store) = &self.store {
            store.set_enabled(
                self.providers
                    .values()
                    .map(|provider| &provider.authorized.subscription),
            );
        }
        {
            let mut observations = self.observations.loads.write();
            observations.retain(|id, _| self.providers.contains_key(id));
            for (id, provider) in &self.providers {
                let authorized = &provider.authorized;
                let keep = observations
                    .get(id)
                    .is_some_and(|old| old.authorized.revision == authorized.revision);
                if !keep {
                    observations.insert(
                        *id,
                        ObservedProvider {
                            authorized: authorized.clone(),
                            load: ProviderLoad::default(),
                        },
                    );
                }
            }
        }
        let mut pending = std::mem::take(&mut self.pending);
        while let Some(id) = pending.pop_front() {
            let current = self.providers.get(&id).is_some_and(|provider| {
                provider.authorized.revision == self.flights[&id].authorized.revision
            });
            if current {
                self.pending.push_back(id);
            } else {
                self.finish(id, Err("provider_replaced"));
            }
        }
        // Existing work keeps its captured revision until the control owner fences its result.
        // Do not abort a task that may already have committed a runtime publication.
        for id in ids {
            self.schedule(id);
        }
    }

    fn finish(&mut self, id: uuid::Uuid, result: Result<SubscriptionMergeReply, &'static str>) {
        let Some(flight) = self.take_flight(id) else {
            return;
        };
        let current = self
            .providers
            .get(&id)
            .is_some_and(|provider| provider.authorized.revision == flight.authorized.revision);
        let result = match result {
            Ok(reply) if reply.outcome.accepted() => Ok(reply),
            result if current => result,
            _ => Err("provider_replaced"),
        };
        let mut observations = self.observations.loads.write();
        let result = result.and_then(|reply| {
            if reply.outcome.accepted()
                && !reply
                    .authorized
                    .iter()
                    .any(|a| a.subscription.id == id && a.revision == flight.authorized.revision)
            {
                Err("provider_replaced")
            } else {
                Ok(reply)
            }
        });
        let observed = observations.get_mut(&id).filter(|_| current);
        let fallback;
        let load = match (&result, observed) {
            (Ok(reply), Some(observed)) if reply.outcome.accepted() => {
                info!(
                    nodes = reply.node_count,
                    restored = observed.load.cached,
                    "Subscription runtime publication acknowledged"
                );
                observed.load.updated_at = Some(SystemTime::now());
                observed.load.userinfo = flight.userinfo;
                observed.load.format = flight.format;
                observed.load.cached = false;
                observed.load.error =
                    matches!(reply.outcome, ReloadOutcome::CommittedDegraded { .. })
                        .then_some("publication_degraded");
                observed.load.rejection = None;
                observed.load.fetch = None;
                &observed.load
            }
            (Err("supervisor_stopped"), Some(observed)) => &observed.load,
            (_, Some(observed)) => {
                observed.load.error = Some(
                    result
                        .as_ref()
                        .err()
                        .copied()
                        .unwrap_or("publication_rejected"),
                );
                observed.load.rejection = result.as_ref().ok().and_then(|reply| reply.rejection);
                observed.load.fetch = flight.failure;
                &observed.load
            }
            (Ok(reply), None) if reply.outcome.accepted() => {
                fallback = ProviderLoad {
                    updated_at: Some(SystemTime::now()),
                    userinfo: flight.userinfo,
                    format: flight.format,
                    cached: false,
                    error: matches!(reply.outcome, ReloadOutcome::CommittedDegraded { .. })
                        .then_some("publication_degraded"),
                    rejection: None,
                    fetch: None,
                    refresh: None,
                };
                &fallback
            }
            _ => {
                fallback = ProviderLoad::default();
                &fallback
            }
        };
        let report = flight.operation.map(|operation| (operation, load.clone()));
        drop(observations);
        if current {
            self.providers
                .get_mut(&id)
                .unwrap()
                .finished(Instant::now(), result.as_ref().err().copied());
        }
        if let Some((operation, load)) = report {
            operation.finish(&flight.authorized.subscription, load, result);
        }
        if !current {
            self.schedule(id);
        }
    }

    fn fetched(&mut self, completion: FetchCompletion, command_tx: &mpsc::Sender<ControlCommand>) {
        let id = completion.authorized.subscription.id;
        match completion.result {
            Some(Ok((ParsedSubscription { nodes, format }, userinfo))) => {
                let flight = self.flights.get_mut(&id).unwrap();
                flight.userinfo = userinfo;
                flight.format = Some(format);
                let command_tx = command_tx.clone();
                let task = self.publications.spawn(async move {
                    let (result, wait) = oneshot::channel();
                    let command = ControlCommand::MergeSubscription {
                        subscription_id: id,
                        revision: completion.authorized.revision,
                        nodes,
                        diagnostics: completion.diagnostics,
                        result,
                    };
                    let reply = if command_tx.send(command).await.is_ok() {
                        wait.await.map_err(|_| ())
                    } else {
                        Err(())
                    };
                    (id, reply)
                });
                self.publication_ids.insert(task.id(), id);
            }
            Some(Err(error)) => {
                let subscription = &completion.authorized.subscription;
                let code = super::failure_code(&error);
                let failure = super::failure_stage(&error);
                if self
                    .providers
                    .get(&id)
                    .is_some_and(|provider| provider.failures == 0)
                {
                    log_fetch_failure(&subscription.name, &error, code, failure.as_ref());
                } else {
                    debug!(
                        subscription = %subscription.name,
                        %error,
                        "Subscription refresh retry failed; keeping active nodes"
                    );
                }
                self.finish_fetch_failure(id, failure, code);
            }
            None => self.finish(id, Err("supervisor_stopped")),
        }
    }

    fn finish_fetch_failure(
        &mut self,
        id: uuid::Uuid,
        failure: Option<FetchFailure>,
        code: &'static str,
    ) {
        if let Some(flight) = self.flights.get_mut(&id) {
            flight.failure = failure;
        }
        self.finish(id, Err(code));
    }

    fn refresh(&mut self, subscription: Subscription, operation: Box<dyn RefreshReport>) {
        let id = subscription.id;
        let Some(provider) = self.providers.get_mut(&id) else {
            operation.reject(RefreshRefusal::NotRefreshable);
            return;
        };
        if !same_worker_spec(&provider.authorized.subscription, &subscription) {
            operation.reject(RefreshRefusal::Busy(None));
            return;
        }
        if let Some(flight) = self.flights.get(&id) {
            let operation_id = flight
                .operation
                .as_ref()
                .filter(|_| flight.authorized.revision == provider.authorized.revision)
                .map(|op| op.operation_id());
            operation.reject(RefreshRefusal::Busy(operation_id));
            return;
        }
        if self.pending.len() >= MAX_REFRESH_QUEUE {
            operation.reject(RefreshRefusal::Unavailable);
            return;
        }
        if matches!(provider.schedule, ProviderSchedule::Deferred) {
            provider.schedule = ProviderSchedule::RefreshEligible(None);
            provider.reset_deadline(Instant::now());
        }
        let authorized = provider.authorized.clone();
        self.enqueue(Flight {
            authorized,
            userinfo: SubscriptionUserinfo::default(),
            format: None,
            failure: None,
            operation: Some(operation),
        });
    }

    async fn set_active(&mut self, active: bool, merges: &mpsc::Sender<ControlCommand>) {
        if self.auto_schedule_active == active {
            return;
        }
        self.auto_schedule_active = active;
        self.auto_stop.send_replace(!active);
        if active {
            if !self.observations.auto_update.load(Ordering::Acquire) {
                return;
            }
            let now = Instant::now();
            let due: Vec<_> = self
                .providers
                .iter_mut()
                .filter_map(|(id, provider)| provider.due_on_resume(now).then_some(*id))
                .collect();
            for id in due {
                self.schedule(id);
            }
            return;
        }
        let mut pending = std::mem::take(&mut self.pending);
        pending.retain(|id| {
            if self.flights[id].automatic() {
                self.take_flight(*id);
                false
            } else {
                true
            }
        });
        self.pending = pending;
        // A published merge can be waiting on the very plane parking us. It does not dial.
        while self
            .fetch_ids
            .values()
            .any(|id| self.flights[id].automatic())
        {
            match self
                .fetches
                .join_next_with_id()
                .await
                .expect("registered subscription fetch")
            {
                Ok((task, completion)) => {
                    self.fetch_ids.remove(&task);
                    self.fetched(completion, merges);
                }
                Err(error) => {
                    if let Some(id) = self.fetch_ids.remove(&error.id()) {
                        self.finish(id, Err("fetch_failed"));
                    }
                }
            }
        }
    }

    async fn stop_fetches(&mut self) -> anyhow::Result<()> {
        self.stop.send_replace(true);
        self.auto_stop.send_replace(true);
        while let Some(id) = self.pending.pop_front() {
            self.finish(id, Err("supervisor_stopped"));
        }
        if let Err(error) = self.manager.pause_network().await {
            self.pause_failure.get_or_insert_with(|| error.to_string());
        }
        while let Some(result) = self.fetches.join_next_with_id().await {
            match result {
                Ok((task, completion)) => {
                    self.fetch_ids.remove(&task);
                    let id = completion.authorized.subscription.id;
                    match completion.result {
                        Some(Err(error)) => {
                            let failure = super::failure_stage(&error);
                            log_fetch_failure(
                                &completion.authorized.subscription.name,
                                &error,
                                "fetch_failed",
                                failure.as_ref(),
                            );
                            self.finish_fetch_failure(id, failure, "fetch_failed");
                        }
                        Some(Ok(_)) | None => self.finish(id, Err("supervisor_stopped")),
                    }
                }
                Err(error) => {
                    if let Some(id) = self.fetch_ids.remove(&error.id()) {
                        self.finish(id, Err("fetch_failed"));
                    }
                }
            }
        }
        self.pause_result()
    }

    fn pause_result(&self) -> anyhow::Result<()> {
        match &self.pause_failure {
            Some(error) => Err(anyhow::anyhow!(error.clone())),
            None => Ok(()),
        }
    }

    async fn shutdown(&mut self) -> anyhow::Result<()> {
        let result = self.stop_fetches().await;
        // An admitted merge may already have committed; retain its acknowledgement owner.
        while let Some(result) = self.publications.join_next_with_id().await {
            match result {
                Ok((task, (id, reply))) => {
                    self.publication_ids.remove(&task);
                    self.finish(id, reply.map_err(|_| "publication_unavailable"));
                }
                Err(error) => {
                    if let Some(id) = self.publication_ids.remove(&error.id()) {
                        self.finish(id, Err("publication_unavailable"));
                    }
                }
            }
        }
        self.providers.clear();
        self.pending.clear();
        for (_, flight) in self.flights.drain() {
            Self::mark_refresh(&self.observations, &flight.authorized, None);
            if let Some(operation) = flight.operation {
                operation.finish(
                    &flight.authorized.subscription,
                    ProviderLoad::default(),
                    Err("supervisor_stopped"),
                );
            }
        }
        self.fetch_ids.clear();
        result
    }

    fn owned_task_count(&self) -> usize {
        self.fetches.len() + self.publications.len()
    }

    async fn run(
        mut self,
        mut commands: mpsc::Receiver<SupervisorCommand>,
        merge_tx: mpsc::Sender<ControlCommand>,
    ) {
        let observations = Arc::clone(&self.observations);
        loop {
            self.start_pending(MAX_ACTIVE_FETCHES);
            let next = (self.auto_schedule_active
                && self.observations.auto_update.load(Ordering::Acquire))
            .then(|| {
                self.providers
                    .values()
                    .filter_map(|provider| match provider.schedule {
                        ProviderSchedule::RefreshEligible(next) => next,
                        ProviderSchedule::Deferred => None,
                    })
                    .min()
            })
            .flatten();
            tokio::select! {
                command = commands.recv() => match command {
                    Some(SupervisorCommand::SetActive(active, done)) => {
                        self.set_active(active, &merge_tx).await;
                        let _ = done.send(());
                    }
                    Some(SupervisorCommand::Reconcile { authorized, done }) => {
                        self.reconcile(authorized);
                        let _ = done.send(());
                    }
                    Some(SupervisorCommand::DeferredSubscriptions { done }) => {
                        let deferred = self.providers.values()
                            .filter(|provider| matches!(provider.schedule, ProviderSchedule::Deferred))
                            .map(|provider| provider.authorized.subscription.clone())
                            .collect();
                        let _ = done.send(deferred);
                    }
                    Some(SupervisorCommand::ReconcileManaged { authorized, deferred, done }) => {
                        let result = if let Some(provider) = authorized.iter().find(|a| a.subscription.id == deferred) {
                            if self.providers.contains_key(&deferred) || self.flights.contains_key(&deferred) {
                                Err(anyhow::anyhow!("managed provider identity was already scheduled"))
                            } else {
                                self.providers.insert(deferred, Provider {
                                    authorized: provider.clone(),
                                    schedule: ProviderSchedule::Deferred,
                                    failures: 0,
                                    needs_first_fetch: false,
                                });
                                self.reconcile(authorized);
                                Ok(())
                            }
                        } else { Err(anyhow::anyhow!("managed provider was not authorized")) };
                        let _ = done.send(result);
                    }
                    Some(SupervisorCommand::Refresh { subscription, operation }) => self.refresh(subscription, operation),
                    Some(SupervisorCommand::Shutdown { done }) => {
                        commands.close();
                        let result = self.shutdown().await.map(|()| self.owned_task_count());
                        // Dropping queued reservations wakes every admission waiter.
                        drop(commands);
                        let _ = done.send(result);
                        return;
                    }
                    None => {
                        if let Err(error) = self.shutdown().await { warn!(%error, "Subscription shutdown failed"); }
                        return;
                    }
                },
                result = self.fetches.join_next_with_id(), if !self.fetches.is_empty() => match result {
                    Some(Ok((task, completion))) => {
                        self.fetch_ids.remove(&task);
                        self.fetched(completion, &merge_tx);
                    }
                    Some(Err(error)) => if let Some(id) = self.fetch_ids.remove(&error.id()) {
                        self.finish(id, Err("fetch_failed"));
                    },
                    None => {}
                },
                result = self.publications.join_next_with_id(), if !self.publications.is_empty() => match result {
                    Some(Ok((task, (id, reply)))) => {
                        self.publication_ids.remove(&task);
                        self.finish(id, reply.map_err(|_| "publication_unavailable"));
                    }
                    Some(Err(error)) => if let Some(id) = self.publication_ids.remove(&error.id()) {
                        self.finish(id, Err("publication_unavailable"));
                    },
                    None => {}
                },
                _ = observations.schedule_changed.notified() => {},
                _ = async { if let Some(at) = next { tokio::time::sleep_until(at).await; } }, if next.is_some() => {
                    #[cfg(test)]
                    crate::test_support::autonomous_turn();
                    if !self.observations.auto_update.load(Ordering::Acquire) { continue; }
                    let now = Instant::now();
                    let due: Vec<_> = self.providers.iter_mut().filter_map(|(id, provider)| {
                        match provider.schedule {
                            ProviderSchedule::RefreshEligible(Some(next)) if next <= now => {
                                provider.reset_deadline(now);
                                Some(*id)
                            }
                            _ => None,
                        }
                    }).collect();
                    for id in due { self.enqueue_automatic(id); }
                }
            }
        }
    }
}

// ponytail: only 16 commands can queue; box refresh payloads if this bound grows.
#[allow(clippy::large_enum_variant)]
pub(crate) enum SupervisorCommand {
    SetActive(bool, oneshot::Sender<()>),
    Reconcile {
        authorized: Vec<AuthorizedSubscription>,
        done: oneshot::Sender<()>,
    },
    ReconcileManaged {
        authorized: Vec<AuthorizedSubscription>,
        deferred: uuid::Uuid,
        done: oneshot::Sender<anyhow::Result<()>>,
    },
    DeferredSubscriptions {
        done: oneshot::Sender<Vec<Subscription>>,
    },
    Refresh {
        subscription: Subscription,
        operation: Box<dyn RefreshReport>,
    },
    Shutdown {
        done: oneshot::Sender<anyhow::Result<usize>>,
    },
}

impl From<oneshot::Sender<Vec<Subscription>>> for SupervisorCommand {
    fn from(done: oneshot::Sender<Vec<Subscription>>) -> Self {
        Self::DeferredSubscriptions { done }
    }
}

impl From<(Subscription, Box<dyn RefreshReport>)> for SupervisorCommand {
    fn from((subscription, operation): (Subscription, Box<dyn RefreshReport>)) -> Self {
        Self::Refresh {
            subscription,
            operation,
        }
    }
}

#[derive(Clone)]
pub(crate) struct SubscriptionSupervisorHandle {
    pub(crate) command_tx: mpsc::Sender<SupervisorCommand>,
    observations: Observations,
}

impl AsRef<ProviderStatus> for SubscriptionSupervisorHandle {
    fn as_ref(&self) -> &ProviderStatus {
        &self.observations
    }
}

impl SubscriptionSupervisorHandle {
    pub(crate) async fn set_active(&self, active: bool) -> anyhow::Result<()> {
        let (done, wait) = oneshot::channel();
        self.command_tx
            .send(SupervisorCommand::SetActive(active, done))
            .await
            .map_err(|_| anyhow::anyhow!("subscription supervisor stopped before transition"))?;
        Ok(wait.await?)
    }

    pub(crate) async fn reconcile(
        &self,
        authorized: Vec<AuthorizedSubscription>,
    ) -> anyhow::Result<()> {
        let (done, wait) = oneshot::channel();
        self.command_tx
            .send(SupervisorCommand::Reconcile { authorized, done })
            .await
            .map_err(|_| anyhow::anyhow!("subscription supervisor stopped before reconcile"))?;
        wait.await
            .map_err(|_| anyhow::anyhow!("subscription supervisor stopped during reconcile"))
    }

    pub(crate) async fn reconcile_managed(
        &self,
        authorized: Vec<AuthorizedSubscription>,
        deferred: uuid::Uuid,
    ) -> anyhow::Result<()> {
        let (done, wait) = oneshot::channel();
        self.command_tx
            .send(SupervisorCommand::ReconcileManaged {
                authorized,
                deferred,
                done,
            })
            .await
            .map_err(|_| anyhow::anyhow!("subscription supervisor stopped before reconcile"))?;
        wait.await
            .map_err(|_| anyhow::anyhow!("subscription supervisor stopped during reconcile"))?
    }
}

pub(crate) struct SubscriptionSupervisor {
    prepared: Option<SupervisorState>,
    startup_diagnostics: Option<DiagnosticBuckets>,
    observations: Observations,
    command_tx: Option<mpsc::Sender<SupervisorCommand>>,
    task: Option<JoinHandle<()>>,
}

impl SubscriptionSupervisor {
    #[cfg(test)]
    pub(crate) async fn prepare(
        config: &mut Config,
        store: Option<SubscriptionStore>,
        static_diagnostics: Vec<honk_config::diagnostic::DetailedDiagnostic>,
    ) -> anyhow::Result<Self> {
        Self::prepare_with_auto_update(
            config,
            store,
            static_diagnostics,
            Arc::new(AtomicBool::new(true)),
        )
        .await
    }

    pub(crate) async fn prepare_with_auto_update(
        config: &mut Config,
        store: Option<SubscriptionStore>,
        static_diagnostics: Vec<honk_config::diagnostic::DetailedDiagnostic>,
        auto_update: Arc<AtomicBool>,
    ) -> anyhow::Result<Self> {
        let owned = config.experimental.native_api.enabled;
        Self::prepare_owned(config, store, static_diagnostics, auto_update, true, owned).await
    }
    pub(crate) async fn prepare_owned(
        config: &mut Config,
        store: Option<SubscriptionStore>,
        static_diagnostics: Vec<honk_config::diagnostic::DetailedDiagnostic>,
        auto_update: Arc<AtomicBool>,
        auto_schedule_active: bool,
        owned: bool,
    ) -> anyhow::Result<Self> {
        let authorizations = SubscriptionAuthorizations::new(&config.subscriptions)?;
        let initial = authorizations.committed(&config.subscriptions);
        let manager = if owned {
            SubscriptionManager::new_owned().await?
        } else {
            SubscriptionManager::new()?
        };
        let mut state = SupervisorState::with_auto_update(Arc::new(manager), store, auto_update);
        state.auto_schedule_active = false;
        state.reconcile(initial);
        let startup_diagnostics = state
            .prepare_startup_for(config, static_diagnostics, auto_schedule_active)
            .await;

        Ok(Self {
            observations: Arc::clone(&state.observations),
            prepared: Some(state),
            startup_diagnostics: Some(startup_diagnostics),
            command_tx: None,
            task: None,
        })
    }
    /// Routed fetches wait for this, so it hands over routing before `start`.
    pub(crate) fn route_through(&self, routing: crate::download_route::SharedOutbounds) {
        self.prepared
            .as_ref()
            .expect("subscription supervisor already started")
            .manager
            .route_through(routing);
    }

    pub(crate) fn take_startup_diagnostics(&mut self) -> DiagnosticBuckets {
        self.startup_diagnostics
            .take()
            .expect("startup diagnostics already taken")
    }

    /// Returns whether the running supervisor owns a subscription cache.
    pub(crate) fn start(&mut self, merge_tx: mpsc::Sender<ControlCommand>) -> bool {
        assert!(
            self.task.is_none(),
            "subscription supervisor already started"
        );
        let (command_tx, commands) = mpsc::channel(MAX_REFRESH_QUEUE);
        let mut state = self
            .prepared
            .take()
            .expect("subscription startup state missing");
        let now = Instant::now();
        for provider in state.providers.values_mut() {
            provider.restart_deadline(now);
        }
        self.command_tx = Some(command_tx);
        let caches = state.store.is_some();
        self.task = Some(tokio::spawn(state.run(commands, merge_tx)));
        caches
    }

    pub(crate) fn handle(&self) -> SubscriptionSupervisorHandle {
        SubscriptionSupervisorHandle {
            observations: Arc::clone(&self.observations),
            command_tx: self
                .command_tx
                .as_ref()
                .expect("subscription supervisor not started")
                .clone(),
        }
    }

    pub(crate) async fn shutdown(mut self) -> anyhow::Result<usize> {
        let remaining = if let Some(command_tx) = self.command_tx.take() {
            let (done, wait) = oneshot::channel();
            if command_tx
                .send(SupervisorCommand::Shutdown { done })
                .await
                .is_ok()
            {
                wait.await.map_err(|_| {
                    anyhow::anyhow!("subscription supervisor stopped during shutdown")
                })?
            } else {
                Err(anyhow::anyhow!(
                    "subscription supervisor stopped before shutdown"
                ))
            }
        } else {
            self.prepared
                .as_mut()
                .expect("subscription startup state missing")
                .shutdown()
                .await
                .map(|()| 0)
        };
        if let Some(task) = self.task.take() {
            task.await
                .map_err(|error| anyhow::anyhow!("subscription supervisor task failed: {error}"))?;
        }
        remaining
    }
}

mod schedule;
mod startup;

#[cfg(test)]
mod tests;
