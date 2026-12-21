//! Runtime selection caches and callbacks fired when they change.

use super::*;

/// Per-group URLTest selection entry. `tag` is the selected member tag: a
/// direct node name or a sub-group tag. It is the selection identity used
/// for hysteresis and display.
#[derive(Debug, Clone)]
pub(super) struct UrlTestEntry {
    pub(super) tag: String,
    pub(super) latency: Duration,
}

/// Per-network URLTest caches. UDP affinity never overwrites the TCP entry.
#[derive(Debug, Default, Clone)]
pub(super) struct UrlTestSelections {
    pub(super) tcp: Option<UrlTestEntry>,
    udp: Option<UrlTestEntry>,
}

impl UrlTestSelections {
    pub(super) fn get(&self, network: SelectionNetwork) -> Option<&UrlTestEntry> {
        match network {
            SelectionNetwork::Tcp => self.tcp.as_ref(),
            SelectionNetwork::Udp => self.udp.as_ref(),
        }
    }

    fn set(&mut self, network: SelectionNetwork, entry: UrlTestEntry) {
        match network {
            SelectionNetwork::Tcp => self.tcp = Some(entry),
            SelectionNetwork::Udp => self.udp = Some(entry),
        }
    }
}

/// Exact direct-member identity, also used by the per-network persistence cache.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SelectorMember {
    Node(uuid::Uuid),
    Group(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectorNetworks {
    Tcp,
    Udp,
    Both,
}

impl SelectorNetworks {
    pub fn contains(self, network: SelectionNetwork) -> bool {
        matches!(
            (self, network),
            (Self::Both, _)
                | (Self::Tcp, SelectionNetwork::Tcp)
                | (Self::Udp, SelectionNetwork::Udp)
        )
    }
}

impl From<SelectionNetwork> for SelectorNetworks {
    fn from(network: SelectionNetwork) -> Self {
        match network {
            SelectionNetwork::Tcp => Self::Tcp,
            SelectionNetwork::Udp => Self::Udp,
        }
    }
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectorChoices {
    pub tcp: Option<SelectorMember>,
    pub udp: Option<SelectorMember>,
    pub revision: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SelectorError {
    #[error("group not found")]
    GroupNotFound,
    #[error("group is not a selector")]
    NotSelector,
    #[error("group is a selector")]
    IsSelector,
    #[error("choice is not a direct group member")]
    NotMember,
    #[error("selector revision exhausted")]
    RevisionExhausted,
}

#[derive(Default, Clone)]
pub(super) struct SelectorState {
    pub(super) choices: HashMap<String, [Option<SelectorMember>; 2]>,
    /// Runtime pins on automatic groups; never persisted or migrated, so the
    /// next configuration activation drops them.
    pub(super) overrides: HashMap<String, [Option<SelectorMember>; 2]>,
    pub(super) revision: u64,
}

/// Routed plans can outlive a Selector write inside a synchronous policy callback.
pub(super) enum SelectorStorage {
    Inline(SelectorState),
    Shared(Arc<SelectorState>),
}

impl SelectorStorage {
    pub(super) fn new(has_exits: bool) -> Self {
        if has_exits {
            Self::Shared(Arc::default())
        } else {
            Self::Inline(SelectorState::default())
        }
    }

    fn make_mut(&mut self) -> &mut SelectorState {
        match self {
            Self::Inline(state) => state,
            Self::Shared(state) => Arc::make_mut(state),
        }
    }

    pub(super) fn replace(&mut self, state: SelectorState) {
        match self {
            Self::Inline(current) => *current = state,
            Self::Shared(current) => match Arc::get_mut(current) {
                Some(slot) => *slot = state,
                None => *current = Arc::new(state),
            },
        }
    }
}

impl std::ops::Deref for SelectorStorage {
    type Target = SelectorState;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Inline(state) => state,
            Self::Shared(state) => state,
        }
    }
}

/// Invoked for each network whose explicit runtime choice changed.
pub type PersistCallback = Arc<dyn Fn(&str, SelectionNetwork, &SelectorMember) + Send + Sync>;

/// Callback invoked after an effective Selector choice write. The callback
/// is deliberately argument-free: the warm coordinator re-reads the whole
/// deduplicated selector set, which handles shared and nested selections.
pub type SelectorChangeCallback = Arc<dyn Fn() + Send + Sync>;

/// Invoked for the changed network of a group opting into interruption.
pub type InterruptCallback = Arc<dyn Fn(&str, SelectionNetwork) + Send + Sync>;

/// Newly added fixed probe targets awaiting wakeup outside publication guards.
#[must_use = "wake newly selected idle nodes after releasing publication guards"]
pub struct SelectedProbeWake {
    alive: Option<Arc<AliveDialerSet>>,
    nodes: Vec<uuid::Uuid>,
    url_pins: Vec<(String, String)>,
}

impl SelectedProbeWake {
    fn empty() -> Self {
        Self {
            alive: None,
            nodes: Vec::new(),
            url_pins: Vec::new(),
        }
    }

    pub fn wake(self) {
        let Some(alive) = self.alive else {
            return;
        };
        alive.wake_idle_nodes(&self.nodes);
        alive.wake_pinned_url_members(&self.url_pins);
    }
}

/// Committed selection and callbacks deferred until the caller drops its guards.
#[must_use = "run callbacks after releasing the publication guards"]
pub struct SelectorUpdate {
    pub revision: u64,
    pub changed_networks: Vec<SelectionNetwork>,
    persisted_networks: [bool; 2],
    group: String,
    member: Option<SelectorMember>,
    persist: Option<PersistCallback>,
    changed: Option<SelectorChangeCallback>,
    interrupt: Option<InterruptCallback>,
    probe_wake: SelectedProbeWake,
}

impl SelectorUpdate {
    /// Suppress immediate probe wakeups (used during startup state restore so
    /// initial probing follows the health loop's stagger).
    pub fn without_probe_wake(mut self) -> Self {
        self.probe_wake = SelectedProbeWake::empty();
        self
    }

    /// The control owner already captured the exact pre-transition close set.
    pub fn run_callbacks_without_interrupt(mut self) {
        self.interrupt = None;
        self.run_callbacks();
    }

    pub fn run_callbacks(self) {
        for (network, stored) in [SelectionNetwork::Tcp, SelectionNetwork::Udp]
            .into_iter()
            .zip(self.persisted_networks)
        {
            if stored
                && let Some(callback) = &self.persist
                && let Some(member) = &self.member
            {
                callback(&self.group, network, member);
            }
        }
        if !self.changed_networks.is_empty()
            && let Some(callback) = self.changed
        {
            callback();
        }
        for network in self.changed_networks {
            if let Some(callback) = &self.interrupt {
                callback(&self.group, network);
            }
        }
        self.probe_wake.wake();
    }
}

impl GroupManager {
    /// Name-based callers retain first-declared-member tie breaking.
    pub fn set_selector_choice(
        &self,
        group_name: &str,
        member_name: &str,
        networks: SelectorNetworks,
    ) -> Result<u64, SelectorError> {
        let member = self.selector_member_by_name(group_name, member_name)?;
        let update = self.publish_selector_choice(group_name, &member, networks)?;
        let revision = update.revision;
        update.run_callbacks();
        Ok(revision)
    }

    pub fn selector_member_by_name(
        &self,
        group_name: &str,
        member_name: &str,
    ) -> Result<SelectorMember, SelectorError> {
        let group = self.selector_group(group_name)?;
        self.members(group)
            .find(|member| member.tag() == member_name)
            .map(GroupMember::identity)
            .ok_or(SelectorError::NotMember)
    }

    pub(super) fn selector_group(&self, group_name: &str) -> Result<&Group, SelectorError> {
        let group = self
            .groups
            .get(group_name)
            .map(|entry| &entry.group)
            .ok_or(SelectorError::GroupNotFound)?;
        if group.policy != GroupPolicy::Selector {
            return Err(SelectorError::NotSelector);
        }
        Ok(group)
    }

    /// Validate once and publish both networks atomically. Control-plane callers
    /// serialize this with manager replacement, then run effects outside guards.
    pub fn publish_selector_choice(
        &self,
        group_name: &str,
        member: &SelectorMember,
        networks: SelectorNetworks,
    ) -> Result<SelectorUpdate, SelectorError> {
        let group = self.selector_group(group_name)?;
        let selected = self
            .member_by_identity(group, member)
            .ok_or(SelectorError::NotMember)?;
        let mut state = self.selector_choice.write();
        let changed_networks: Vec<_> = [SelectionNetwork::Tcp, SelectionNetwork::Udp]
            .into_iter()
            .filter(|network| networks.contains(*network))
            .filter(|network| {
                self.selector_member_in(group, *network, &state)
                    .is_none_or(|current| !Self::same_member(current, selected))
            })
            .collect();
        let persisted_networks = [SelectionNetwork::Tcp, SelectionNetwork::Udp].map(|network| {
            networks.contains(network)
                && state
                    .choices
                    .get(group_name)
                    .and_then(|choices| choices[network.slot()].as_ref())
                    != Some(member)
        });
        if persisted_networks.into_iter().any(|stored| stored) {
            let revision = state
                .revision
                .checked_add(1)
                .ok_or(SelectorError::RevisionExhausted)?;
            let state = state.make_mut();
            let choices = state.choices.entry(group_name.to_owned()).or_default();
            for network in [SelectionNetwork::Tcp, SelectionNetwork::Udp] {
                if persisted_networks[network.slot()] {
                    choices[network.slot()] = Some(member.clone());
                }
            }
            state.revision = revision;
        }
        let revision = state.revision;
        let probe_wake = if !changed_networks.is_empty() {
            self.publish_fixed_probe_targets_in(&state)
        } else {
            SelectedProbeWake::empty()
        };
        drop(state);
        Ok(SelectorUpdate {
            revision,
            changed_networks,
            persisted_networks,
            group: group_name.to_owned(),
            member: Some(member.clone()),
            persist: self.persist_callback.read().clone(),
            changed: self.selector_change_callback.read().clone(),
            interrupt: group
                .interrupt_connections
                .then(|| self.interrupt_callback.read().clone())
                .flatten(),
            probe_wake,
        })
    }

    /// Pin a member of an automatic group, which then behaves like a Selector
    /// choice until cleared or until the next configuration activation.
    pub fn publish_override(
        &self,
        group_name: &str,
        member: &SelectorMember,
        networks: SelectorNetworks,
    ) -> Result<SelectorUpdate, SelectorError> {
        let group = self.automatic_group(group_name)?;
        self.member_by_identity(group, member)
            .ok_or(SelectorError::NotMember)?;
        self.publish_override_change(group, Some(member), networks)
    }

    /// Return the requested networks of an automatic group to its policy.
    pub fn clear_override(
        &self,
        group_name: &str,
        networks: SelectorNetworks,
    ) -> Result<SelectorUpdate, SelectorError> {
        let group = self.automatic_group(group_name)?;
        self.publish_override_change(group, None, networks)
    }

    pub fn has_override(&self, group_name: &str, network: SelectionNetwork) -> bool {
        self.selector_choice
            .read()
            .overrides
            .get(group_name)
            .is_some_and(|pins| pins[network.slot()].is_some())
    }

    fn automatic_group(&self, group_name: &str) -> Result<&Group, SelectorError> {
        let group = self
            .groups
            .get(group_name)
            .map(|entry| &entry.group)
            .ok_or(SelectorError::GroupNotFound)?;
        if group.policy == GroupPolicy::Selector {
            return Err(SelectorError::IsSelector);
        }
        Ok(group)
    }

    fn publish_override_change(
        &self,
        group: &Group,
        member: Option<&SelectorMember>,
        networks: SelectorNetworks,
    ) -> Result<SelectorUpdate, SelectorError> {
        let mut state = self.selector_choice.write();
        let pins = state
            .overrides
            .get(&group.name)
            .cloned()
            .unwrap_or_default();
        let changed_networks: Vec<_> = [SelectionNetwork::Tcp, SelectionNetwork::Udp]
            .into_iter()
            .filter(|network| {
                networks.contains(*network) && pins[network.slot()].as_ref() != member
            })
            .collect();
        if !changed_networks.is_empty() {
            let revision = state
                .revision
                .checked_add(1)
                .ok_or(SelectorError::RevisionExhausted)?;
            let mut pins = pins;
            let fence_udp =
                group.tcp_udp_affinity && changed_networks.contains(&SelectionNetwork::Tcp);
            for network in [SelectionNetwork::Tcp, SelectionNetwork::Udp] {
                let changed = changed_networks.contains(&network);
                if changed {
                    pins[network.slot()] = member.cloned();
                } else if network != SelectionNetwork::Udp || !fence_udp {
                    continue;
                }
                let Some(shard) = self.shard(&group.name, network) else {
                    continue;
                };
                let mut s = shard.lock();
                if s.current(&self.score_authority) {
                    s.fence_pressure(Instant::now());
                    if changed {
                        s.reset_epoch();
                        s.pin = match member {
                            None => ScorePin::Unpinned,
                            Some(SelectorMember::Node(id)) => ScorePin::Node(*id),
                            Some(SelectorMember::Group(_)) => ScorePin::Subgroup,
                        };
                    }
                }
            }
            let state = state.make_mut();
            if pins.iter().any(Option::is_some) {
                state.overrides.insert(group.name.clone(), pins);
            } else {
                state.overrides.remove(&group.name);
            }
            state.revision = revision;
        }
        let revision = state.revision;
        let probe_wake = if !changed_networks.is_empty() {
            self.publish_fixed_probe_targets_in(&state)
        } else {
            SelectedProbeWake::empty()
        };
        drop(state);
        Ok(SelectorUpdate {
            revision,
            changed_networks,
            persisted_networks: [false; 2],
            group: group.name.clone(),
            member: member.cloned(),
            persist: None,
            changed: self.selector_change_callback.read().clone(),
            interrupt: group
                .interrupt_connections
                .then(|| self.interrupt_callback.read().clone())
                .flatten(),
            probe_wake,
        })
    }

    #[cfg(test)]
    /// Both effective identities and their revision from one publication read.
    pub fn selector_choices(&self, group_name: &str) -> Option<SelectorChoices> {
        let group = self.selector_group(group_name).ok()?;
        let state = self.selector_choice.read();
        Some(SelectorChoices {
            tcp: self
                .selector_member_in(group, SelectionNetwork::Tcp, &state)
                .map(GroupMember::identity),
            udp: self
                .selector_member_in(group, SelectionNetwork::Udp, &state)
                .map(GroupMember::identity),
            revision: state.revision,
        })
    }

    #[cfg(test)]
    pub fn selector_member_choice(
        &self,
        group_name: &str,
        network: SelectionNetwork,
    ) -> Option<SelectorMember> {
        self.selector_member(&self.groups.get(group_name)?.group, network)
            .map(GroupMember::identity)
    }

    /// Explicit runtime choice, or an automatic group's pin, projected to its
    /// display tag for legacy readers.
    pub fn get_selector_choice(
        &self,
        group_name: &str,
        network: SelectionNetwork,
    ) -> Option<String> {
        let group = &self.groups.get(group_name)?.group;
        let state = self.selector_choice.read();
        let choices = if group.policy == GroupPolicy::Selector {
            &state.choices
        } else {
            &state.overrides
        };
        let member = choices.get(group_name)?[network.slot()].as_ref()?;
        self.member_by_identity(group, member)
            .map(|member| member.tag().to_owned())
    }

    /// Install the callback for each changed (group, network, member).
    pub fn set_persist_callback(&self, cb: Option<PersistCallback>) {
        *self.persist_callback.write() = cb;
    }

    /// Install the callback that wakes Selector warm reconciliation.
    pub fn set_selector_change_callback(&self, cb: Option<SelectorChangeCallback>) {
        *self.selector_change_callback.write() = cb;
    }

    /// Install the callback invoked when a group's selected node changes
    /// and the group has `interrupt_connections = true`. Re-callable;
    /// pass `None` to remove.
    pub fn set_interrupt_callback(&self, cb: Option<InterruptCallback>) {
        *self.interrupt_callback.write() = cb;
    }
    /// Whether any group needs connection tracking for selection changes.
    pub fn has_interrupt_connections(&self) -> bool {
        self.groups
            .values()
            .any(|entry| entry.group.interrupt_connections)
    }

    /// Wake idle-suspended health checks when a group serves traffic.
    #[inline]
    pub(super) fn mark_used(
        &self,
        group_name: &str,
        cached: Option<&std::sync::OnceLock<Arc<crate::alive::IdleActivitySlot>>>,
    ) {
        let Some(alive) = &self.alive_set else {
            return;
        };
        let cell = cached.or_else(|| {
            self.groups
                .get(group_name)
                .map(|entry| &entry.idle_activity)
        });
        if let Some(cell) = cell
            && let Some(slot) = cell.get()
            && alive.try_touch_activity_slot(slot)
        {
            return;
        }
        self.mark_used_slow(alive, group_name, cell);
    }

    #[cold]
    #[inline(never)]
    fn mark_used_slow(
        &self,
        alive: &AliveDialerSet,
        group_name: &str,
        cell: Option<&std::sync::OnceLock<Arc<crate::alive::IdleActivitySlot>>>,
    ) {
        if let Some(slot) = alive.mark_group_active_slot(group_name)
            && let Some(cell) = cell
        {
            let _ = cell.set(slot);
        }
    }

    fn collect_fixed_probe_targets(
        &self,
        state: &SelectorState,
    ) -> (HashSet<uuid::Uuid>, HashMap<String, HashSet<String>>) {
        let mut nodes = HashSet::new();
        let mut pinned_urls: HashMap<String, HashSet<String>> = HashMap::new();
        for group in self.groups.values().map(|managed| &managed.group) {
            for network in [SelectionNetwork::Tcp, SelectionNetwork::Udp] {
                if let Some(member) = self.selector_member_in(group, network, state) {
                    if let GroupMember::Node(node) = member
                        && node.id != honk_config::config::BLOCK_NODE_ID
                    {
                        nodes.insert(node.id);
                    }
                    if network == SelectionNetwork::Tcp
                        && group.policy != GroupPolicy::Selector
                        && group.check_url.is_some()
                    {
                        pinned_urls
                            .entry(group.name.clone())
                            .or_default()
                            .insert(member.tag().to_owned());
                    }
                }
            }
            if let Some(GroupMember::Node(node)) = self.final_member(group)
                && !matches!(
                    node.protocol(),
                    honk_config::types::NodeProtocol::Direct
                        | honk_config::types::NodeProtocol::Block
                )
            {
                nodes.insert(node.id);
            }
        }
        (nodes, pinned_urls)
    }

    fn publish_fixed_probe_targets_in(&self, state: &SelectorState) -> SelectedProbeWake {
        let Some(alive) = &self.alive_set else {
            return SelectedProbeWake::empty();
        };
        let (nodes, pinned_urls) = self.collect_fixed_probe_targets(state);
        let added_nodes = alive.replace_selected_nodes(nodes);
        let added_pins = alive.replace_pinned_url_members(pinned_urls);
        SelectedProbeWake {
            alive: Some(Arc::clone(alive)),
            nodes: added_nodes,
            url_pins: added_pins,
        }
    }

    /// Publish the nodes groups hold fixed to the alive set: every Selector's
    /// current TCP and UDP member, an automatic group's pin (including
    /// custom-`check_url` pins), and any non-builtin node `final`.
    pub fn publish_selected_probe_nodes(&self) {
        let _ = self.stage_selected_probe_wake();
    }

    /// Publish fixed probe targets atomically under `selector_choice` and
    /// defer immediate wakeups until the caller releases publication guards.
    pub fn stage_selected_probe_wake(&self) -> SelectedProbeWake {
        let state = self.selector_choice.read();
        self.publish_fixed_probe_targets_in(&state)
    }

    /// Fire the interrupt callback when the group opted into connection
    /// interruption on selection changes (`interrupt_connections`).
    pub(super) fn maybe_interrupt(&self, group_name: &str, network: SelectionNetwork) {
        let interrupt = self
            .groups
            .get(group_name)
            .map(|entry| entry.group.interrupt_connections)
            .unwrap_or(false);
        if !interrupt {
            return;
        }
        let callback = self.interrupt_callback.read().clone();
        if let Some(callback) = callback {
            callback(group_name, network);
        }
    }

    /// Get the current URLTest selected node name for TCP.
    ///
    /// This is the pre-split single-network view kept for API
    /// compatibility; new callers should use
    /// [`GroupManager::get_urltest_selection_for_network`].
    pub fn get_urltest_selection(&self, group_name: &str) -> Option<String> {
        self.get_urltest_selection_for_network(group_name, SelectionNetwork::Tcp)
    }

    /// Get the current URLTest selected member tag for the given network
    /// (a direct member's node name, or a sub-group's tag — this is what
    /// the clash `now` field displays).
    pub fn get_urltest_selection_for_network(
        &self,
        group_name: &str,
        network: SelectionNetwork,
    ) -> Option<String> {
        let cache = self.urltest_cache.read();
        cache
            .get(group_name)
            .and_then(|sel| sel.get(network))
            .map(|entry| entry.tag.clone())
    }

    /// Get the current TCP Fallback pinned member tag (for API/display).
    pub fn get_fallback_selection(&self, group_name: &str) -> Option<String> {
        self.get_fallback_selection_for_network(group_name, SelectionNetwork::Tcp)
    }

    pub fn get_fallback_selection_for_network(
        &self,
        group_name: &str,
        network: SelectionNetwork,
    ) -> Option<String> {
        self.fallback_cache
            .read()
            .get(group_name)
            .and_then(|pins| pins[network.slot()].clone())
    }

    /// Carry incumbents, not overrides, across a membership refresh. A display
    /// tag alone cannot identify a replacement or disambiguate two members.
    pub(super) fn migrate_automatic_selections_from(&self, old: &Self) {
        let retained = |name: &str, tag: &str| {
            let (Some(before), Some(after)) = (old.group(name), self.group(name)) else {
                return false;
            };
            let unique = |manager: &Self| {
                let mut matches = manager.group_members(name).filter(|m| m.tag() == tag);
                let member = matches.next()?;
                matches.next().is_none().then(|| member.identity())
            };
            before.policy == after.policy
                && before.check_url == after.check_url
                && before.exit == after.exit
                && unique(old).is_some_and(|id| unique(self) == Some(id))
        };
        let mut urltest = old.urltest_cache.read().clone();
        urltest.retain(|name, entries| {
            for entry in [&mut entries.tcp, &mut entries.udp] {
                entry.take_if(|e| !retained(name, &e.tag));
            }
            entries.tcp.is_some() || entries.udp.is_some()
        });
        *self.urltest_cache.write() = urltest;
        let mut fallback = old.fallback_cache.read().clone();
        fallback.retain(|name, pins| {
            for pin in &mut *pins {
                pin.take_if(|tag| !retained(name, tag));
            }
            pins.iter().any(Option::is_some)
        });
        *self.fallback_cache.write() = fallback;
    }

    /// Record `candidate` as the group's URLTest selection for `network`.
    /// Returns true when the selection actually changed (the first-ever
    /// selection is not a change — nothing to interrupt). Change is
    /// detected by member tag: a sub-group swapping its internal leaf
    /// keeps the parent's selection (and its connections) stable.
    pub(super) fn cache_urltest_selection(
        &self,
        group: &Group,
        network: SelectionNetwork,
        candidate: &Candidate,
        latency: Duration,
    ) -> bool {
        let mut cache = self.urltest_cache.write();
        let selections = cache.entry(group.name.clone()).or_default();
        let changed = selections
            .get(network)
            .map(|entry| entry.tag != candidate.tag())
            .unwrap_or(false);
        selections.set(
            network,
            UrlTestEntry {
                tag: candidate.tag().to_string(),
                latency,
            },
        );
        changed
    }

    /// Pin `candidate` as the group's Fallback selection. Returns true
    /// when the pin actually changed (the first-ever pin is not a change).
    /// The pin is by member tag — a sub-group stays pinned while it has
    /// any alive leaf to offer.
    pub(super) fn cache_fallback_selection(
        &self,
        group: &Group,
        network: SelectionNetwork,
        candidate: &Candidate,
    ) -> bool {
        let mut cache = self.fallback_cache.write();
        let pins = cache.entry(group.name.clone()).or_default();
        let pin = &mut pins[network.slot()];
        let changed = pin
            .as_deref()
            .map(|old| old != candidate.tag())
            .unwrap_or(false);
        *pin = Some(candidate.tag().to_owned());
        changed
    }
}
