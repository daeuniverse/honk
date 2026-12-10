//! Per-policy picks over an already-flattened, already-filtered candidate
//! set: Selector precedence, URLTest lowest-latency with tolerance
//! hysteresis and separate TCP/UDP selections, LoadBalance round-robin,
//! Fallback first-alive pinning, plus the latency ranking they share.

use super::*;
use score::selection::TcpFallbackMode;
use std::sync::atomic::Ordering;

impl GroupManager {
    /// Resolve the configured member, or an automatic group's pin, before
    /// health filtering, so an unavailable choice cannot redirect traffic to
    /// a sibling member.
    pub(super) fn selector_member<'a>(
        &'a self,
        group: &'a Group,
        network: SelectionNetwork,
    ) -> Option<GroupMember<'a>> {
        self.selector_member_in(group, network, &self.selector_choice.read())
    }

    pub(super) fn plan_selector_member<'a>(
        &'a self,
        group: &'a Group,
        network: SelectionNetwork,
        snapshot: Option<&SelectorState>,
    ) -> Option<GroupMember<'a>> {
        match snapshot {
            Some(state) => self.selector_member_in(group, network, state),
            None => self.selector_member(group, network),
        }
    }

    pub(super) fn selector_member_in<'a>(
        &'a self,
        group: &'a Group,
        network: SelectionNetwork,
        state: &SelectorState,
    ) -> Option<GroupMember<'a>> {
        if group.policy != GroupPolicy::Selector {
            return state
                .overrides
                .get(&group.name)
                .and_then(|pins| pins[network.slot()].as_ref())
                .and_then(|identity| self.member_by_identity(group, identity));
        }
        state
            .choices
            .get(&group.name)
            .and_then(|choices| choices[network.slot()].as_ref())
            .and_then(|identity| self.member_by_identity(group, identity))
            .or_else(|| {
                group
                    .default
                    .as_deref()
                    .and_then(|tag| self.members(group).find(|member| member.tag() == tag))
            })
            .or_else(|| self.members(group).next())
    }

    pub(super) fn member_by_identity<'a>(
        &'a self,
        group: &'a Group,
        identity: &SelectorMember,
    ) -> Option<GroupMember<'a>> {
        self.members(group).find(|member| match (identity, member) {
            (SelectorMember::Node(id), GroupMember::Node(node)) => *id == node.id,
            (SelectorMember::Group(name), GroupMember::Group(group)) => *name == group.name,
            _ => false,
        })
    }

    pub(super) fn same_member(left: GroupMember<'_>, right: GroupMember<'_>) -> bool {
        match (left, right) {
            (GroupMember::Node(left), GroupMember::Node(right)) => left.id == right.id,
            (GroupMember::Group(left), GroupMember::Group(right)) => left.name == right.name,
            _ => false,
        }
    }

    /// Allocation-free selector fast path for a group with direct members
    /// only. It preserves selector precedence and liveness/custom-URL
    /// eligibility while the recursive path retains nested cycle guards.
    pub(super) fn pick_direct_selector<'a>(
        &'a self,
        group: &'a Group,
        domain: ProbeDomain,
        ipver: IpVersion,
    ) -> Option<&'a Node> {
        let GroupMember::Node(node) =
            self.selector_member(group, SelectionNetwork::from_probe_domain(domain))?
        else {
            return None;
        };
        let selectable = if domain == ProbeDomain::Tcp
            && let Some(url) = group.check_url.as_deref()
            && let Some(alive) = &self.alive_set
        {
            alive.is_alive_for_url(&node.name, url)
        } else {
            self.is_node_selectable_for_domain(node.id, domain, ipver)
        };
        selectable.then_some(node)
    }

    /// Require the configured member's candidate; a nested choice delegates
    /// to that group's own policy without escaping its membership.
    pub(super) fn pick_selector<'a>(
        candidates: &[Candidate<'a>],
        member: GroupMember<'a>,
    ) -> Option<Candidate<'a>> {
        candidates
            .iter()
            .find(|candidate| Self::same_member(member, candidate.member()))
            .cloned()
    }

    /// Rate-limited warning when every candidate was health-filtered and
    /// the sole TCP leaf is served as a last resort: traffic still flows,
    /// but every health signal voted no.
    pub(super) fn warn_selector_last_resort(
        &self,
        group: &Group,
        picked: &str,
        effects: SelectionEffects,
    ) {
        if !effects.applies() {
            return;
        }
        const LOG_COOLDOWN: Duration = Duration::from_secs(60);
        let now = Instant::now();
        let mut last = self.last_resort_log.write();
        if last
            .get(&group.name)
            .is_some_and(|previous| now.duration_since(*previous) < LOG_COOLDOWN)
        {
            return;
        }
        last.insert(group.name.clone(), now);
        drop(last);
        tracing::warn!(
            group = %group.name,
            picked = %picked,
            "no alive member for this network; serving the sole TCP leaf as last resort"
        );
    }

    pub(super) fn pick_score<'a>(
        &self,
        view: ScoreView<'_, 'a>,
        group: &'a Group,
        context: &ScoreSelectionContext,
        (effects, trace): (SelectionEffects, Option<&mut GroupTrace>),
    ) -> Option<Candidate<'a>> {
        self.choose_hot(view.origins, view, group, context, effects, trace)
    }
    pub(super) fn pick_packet_score<'a>(
        &self,
        candidates: &[Candidate<'a>],
        group: &'a Group,
        context: &ScoreSelectionContext,
        bootstrap: Option<(ScoreSelectionContext, Vec<Candidate<'a>>)>,
        (commit, trace): (bool, Option<&mut GroupTrace>),
    ) -> Option<Candidate<'a>> {
        let view = ScoreView {
            origins: bootstrap.as_ref().map_or(candidates, |(_, rows)| rows),
            tcp_fallback: TcpFallbackMode::NoFallback,
            ..Default::default()
        };
        self.choose_hot(
            candidates,
            view,
            group,
            context,
            if commit && bootstrap.is_some() {
                SelectionEffects::Apply
            } else {
                SelectionEffects::Peek
            },
            trace,
        )
    }
    fn choose_hot<'a>(
        &self,
        rows: &[Candidate<'a>],
        view: ScoreView<'_, 'a>,
        group: &'a Group,
        context: &ScoreSelectionContext,
        effects: SelectionEffects,
        trace: Option<&mut GroupTrace>,
    ) -> Option<Candidate<'a>> {
        use std::borrow::Cow;
        let mut shard = self.shard(&group.name, context.network)?.lock();
        if !shard.current(&self.score_authority) {
            return None;
        }
        let now = Instant::now();
        let slots = if effects.prepares_score() || shard.hot.is_empty() {
            shard.pool(view.origins, view.withdrawn, view.health_filtered)
        } else {
            Cow::Borrowed(shard.hot.as_slice())
        };
        let mut keys = [uuid::Uuid::nil(); score::HOT_MAX];
        let mut len = 0;
        for s in slots
            .iter()
            .filter(|s| rows.iter().any(|c| c.node.id == s.node))
        {
            keys[len] = s.node;
            len += 1;
        }
        let keys = &keys[..len];
        let projected = !effects.applies() && matches!(slots, Cow::Owned(_));
        if effects.applies()
            && let Cow::Owned(owned) = slots
            && (context.network != SelectionNetwork::Tcp
                || view.tcp_fallback != TcpFallbackMode::Standard
                || view.retry
                || keys.iter().any(|id| {
                    shard
                        .members
                        .get(id)
                        .is_some_and(|m| m.closed() || m.due(now))
                }))
        {
            shard.install(owned, now);
        }
        let normal = shard.rank(keys, context, now);
        let id = normal.or_else(|| {
            (view.tcp_fallback == TcpFallbackMode::TrippedFallback)
                .then(|| shard.rank_tripped_tcp_fallback(keys))
                .flatten()
        });
        if let Some(d) = trace.and_then(GroupTrace::row) {
            d.previous_leaf_node_id = shard.winner;
            d.metric = Some("score");
            d.reason = "score_hot_pool";
            d.scores(rows.iter().map(|c| {
                let m = shard.members.get(&c.node.id);
                (
                    c.node.id,
                    keys.contains(&c.node.id) && m.is_some_and(|m| m.closed()),
                    m.and_then(|m| m.rtt).map(|r| r.as_secs_f64() * 1000.0),
                )
            }));
        }
        if effects.applies() {
            if view.tcp_fallback != TcpFallbackMode::TrippedFallback {
                shard.counts.fail_streak_excluded +=
                    keys.iter().filter(|id| !shard.members[id].closed()).count() as u64;
            }
            if let Some(id) = id {
                if shard.members[&id].replied {
                    shard.coverage.usable_selections += 1
                } else {
                    shard.coverage.provisional_selections += 1
                }
            }
        }
        let id = id?;
        let mut candidate = rows.iter().find(|r| r.node.id == id)?.clone();
        candidate.attribution.insert(
            0,
            (
                group.name.as_str(),
                if projected {
                    score::PoolBinding::Projected
                } else {
                    score::PoolBinding::Member
                },
                normal.is_none(),
            ),
        );
        Some(candidate)
    }

    /// URLTest policy: lowest-latency alive candidate with tolerance-based
    /// stable selection. TCP and UDP keep independent selections (sing-box
    /// `selectedOutboundTCP` / `selectedOutboundUDP`); TCP ranks by TCP
    /// probes, UDP by DataUDP → DnsUDP → TCP probe latency. A sub-group
    /// candidate ranks by its representative leaf's latency, and selection
    /// identity is the member tag (so a sub-group's internal leaf change
    /// does not by itself switch the parent's selection).
    pub(super) fn pick_urltest<'a>(
        &self,
        candidates: &[Candidate<'a>],
        group: &Group,
        network: SelectionNetwork,
        ipver: IpVersion,
        (effects, mut trace): (SelectionEffects, Option<&mut GroupTrace>),
    ) -> Candidate<'a> {
        let tolerance = Duration::from_millis(group.tolerance.max(1));
        if let Some(d) = trace.as_deref_mut().and_then(GroupTrace::row) {
            d.metric = Some("sorting_latency");
            d.tolerance_ms = Some(tolerance.as_secs_f64() * 1000.0);
            d.reason = "lowest_latency";
        };

        // Without real UDP ranking evidence, keep the TCP-chosen member.
        // Synthetic dial failures alone must not disable this mirror.
        if network == SelectionNetwork::Udp
            && !self.alive_set.as_ref().is_some_and(|alive| {
                candidates.iter().any(|c| {
                    alive
                        .store()
                        .get_moving_average(c.node.id, ProbeDomain::DataUdp, ipver)
                        .is_some()
                        || alive
                            .store()
                            .get_moving_average(c.node.id, ProbeDomain::DnsUdp, ipver)
                            .is_some()
                })
            })
        {
            let tcp_entry = {
                let cache = self.urltest_cache.read();
                cache.get(&group.name).and_then(|sel| sel.tcp.clone())
            };
            if let Some(entry) = tcp_entry
                && let Some(c) = candidates.iter().find(|c| c.tag() == entry.tag)
            {
                if let Some(d) = trace.as_deref_mut().and_then(GroupTrace::row) {
                    d.reason = "udp_tcp_mirror";
                    d.metric = Some("tcp_selection");
                    d.tolerance_ms = None;
                };
                if let Some(t) = trace.as_deref_mut() {
                    t.previous_tag(self, group, &entry.tag);
                };
                if effects.applies()
                    && self.cache_urltest_selection(group, network, c, entry.latency)
                {
                    self.maybe_interrupt(&group.name, network);
                }
                return c.clone();
            }
            // No usable TCP selection yet — fall through to the normal
            // evaluation (which ranks by the latency fallback chain).
        }

        let best =
            self.pick_best_by_latency(candidates, group, network, (ipver, trace.as_deref_mut()));

        {
            let cache = self.urltest_cache.read();
            if let Some(current) = cache
                .get(&group.name)
                .and_then(|sel| sel.get(network))
                .inspect(|current| {
                    if let Some(t) = trace.as_deref_mut() {
                        t.previous_tag(self, group, &current.tag);
                    }
                })
                && let Some(pos) = candidates.iter().position(|c| c.tag() == current.tag)
            {
                let best_latency = self.node_latency(
                    best.node,
                    network,
                    ipver,
                    group.check_url.as_deref(),
                    best.sample(trace.as_deref_mut()),
                );
                // Hysteresis baseline is the incumbent's *current* measured
                // latency, not the latency recorded when it was selected
                // (sing-box `Select()` / mihomo `fast()` parity): with the
                // stale baseline a degraded incumbent could never be
                // displaced. An incumbent with no current measurement gets
                // no hysteresis; neither does one carrying failure strikes
                // — a just-failed incumbent is replaced immediately.
                let current_latency = self.node_latency(
                    candidates[pos].node,
                    network,
                    ipver,
                    group.check_url.as_deref(),
                    candidates[pos].sample(trace.as_deref_mut()),
                );
                if current_latency != Duration::MAX
                    && !self.failure_demoted(
                        candidates[pos].node,
                        network,
                        ipver,
                        group.check_url.as_deref(),
                    )
                    && best_latency.saturating_add(tolerance) >= current_latency
                {
                    if let Some(d) = trace.as_deref_mut().and_then(GroupTrace::row) {
                        d.reason = "tolerance_held";
                    };
                    return candidates[pos].clone();
                }
            }
        }

        let latency = self.node_latency(
            best.node,
            network,
            ipver,
            group.check_url.as_deref(),
            best.sample(trace),
        );
        if effects.applies() && self.cache_urltest_selection(group, network, &best, latency) {
            self.maybe_interrupt(&group.name, network);
        }

        best
    }

    /// LoadBalance policy: round-robin over the alive candidates in member
    /// order. Dead members never enter `candidates`, so the rotation skips
    /// them automatically. Each group/network counter is independent
    /// (`lb_counters`), and the pick never fires the interrupt callback:
    /// rotation is per-connection by design, so there is no stable
    /// group-level selection whose change would justify closing every
    /// tracked connection of the group (that would defeat load balancing).
    /// Connections to a node that actually dies are reaped by the alive
    /// set's traffic-failure reporting instead.
    pub(super) fn pick_load_balance(
        &self,
        candidates: &[Candidate<'_>],
        group: &Group,
        network: SelectionNetwork,
        (effects, mut trace): (SelectionEffects, Option<&mut GroupTrace>),
    ) -> usize {
        if let Some(d) = trace.as_deref_mut().and_then(GroupTrace::row) {
            d.reason = "round_robin";
        };
        let Some(counter) = self
            .lb_counters
            .get(&group.name)
            .map(|counters| &counters[network.slot()])
        else {
            if let Some(d) = trace.and_then(GroupTrace::row) {
                d.reason = "first_member";
            };
            return 0;
        };
        let cursor = if effects.applies() {
            counter.fetch_add(1, Ordering::Relaxed)
        } else {
            counter.load(Ordering::Relaxed)
        };
        cursor % candidates.len()
    }

    /// Fallback policy: first alive candidate in member order, pinned.
    ///
    /// The pinned member tag is kept while it remains in the alive
    /// candidate set; only its death triggers re-evaluation (next alive in
    /// member order). A recovered higher-preference member does NOT
    /// immediately win the pin back — deliberate hysteresis: failback
    /// flapping (a marginally-preferred member oscillating alive/dead
    /// would yank every connection twice) costs more than staying on a
    /// working lower-preference member until it actually fails.
    pub(super) fn pick_fallback(
        &self,
        candidates: &[Candidate<'_>],
        group: &Group,
        network: SelectionNetwork,
        (effects, mut trace): (SelectionEffects, Option<&mut GroupTrace>),
    ) -> usize {
        if let Some(d) = trace.as_deref_mut().and_then(GroupTrace::row) {
            d.reason = "first_alive";
        };
        {
            let cache = self.fallback_cache.read();
            if let Some(pinned) = cache
                .get(&group.name)
                .and_then(|pins| pins[network.slot()].as_deref())
                .inspect(|pinned| {
                    if let Some(t) = trace.as_deref_mut() {
                        t.previous_tag(self, group, pinned);
                    }
                })
                && let Some(index) = candidates.iter().position(|c| c.tag() == pinned)
            {
                if let Some(d) = trace.and_then(GroupTrace::row) {
                    d.reason = "pinned_alive";
                };
                return index;
            }
        }
        if effects.applies() && self.cache_fallback_selection(group, network, &candidates[0]) {
            self.maybe_interrupt(&group.name, network);
        }
        0
    }

    /// Pick the candidate with the lowest probe latency from alive_set.
    ///
    /// Two tiers: a failure-demoted candidate (recent probe/dial failure,
    /// strikes not yet cleared by consecutive real successes) ranks below
    /// every non-demoted candidate; within a tier the (real-only) moving
    /// average decides.
    pub(super) fn pick_best_by_latency<'a>(
        &self,
        candidates: &[Candidate<'a>],
        group: &Group,
        network: SelectionNetwork,
        (ipver, mut trace): (IpVersion, Option<&mut GroupTrace>),
    ) -> Candidate<'a> {
        candidates
            .iter()
            .min_by_key(|c| {
                let demoted =
                    self.failure_demoted(c.node, network, ipver, group.check_url.as_deref());
                if let Some(facts) = c.sample(trace.as_deref_mut()).1 {
                    facts.reason = if demoted {
                        "failure_demoted"
                    } else {
                        "latency_ranked"
                    };
                };
                (
                    demoted,
                    self.node_latency(
                        c.node,
                        network,
                        ipver,
                        group.check_url.as_deref(),
                        c.sample(trace.as_deref_mut()),
                    ),
                )
            })
            .cloned()
            .unwrap_or_else(|| candidates[0].clone())
    }

    /// Whether the node carries pending failure strikes. UDP checks both
    /// UDP domains; the per-(node, url) TCP path tracks no strikes and
    /// always reports not demoted.
    fn failure_demoted(
        &self,
        node: &Node,
        network: SelectionNetwork,
        ipver: IpVersion,
        check_url: Option<&str>,
    ) -> bool {
        let Some(alive) = self.alive_set.as_ref() else {
            return false;
        };
        match network {
            SelectionNetwork::Tcp => {
                check_url.is_none() && alive.is_failure_demoted(node.id, ProbeDomain::Tcp, ipver)
            }
            SelectionNetwork::Udp => {
                alive.is_failure_demoted(node.id, ProbeDomain::DataUdp, ipver)
                    || alive.is_failure_demoted(node.id, ProbeDomain::DnsUdp, ipver)
            }
        }
    }

    /// Effective selection latency for a node on the given network.
    ///
    /// Ranking uses the **halving moving average** (`(prev + sample) / 2`,
    /// dae `min_moving_avg` semantics) over real measurements: recent
    /// samples weigh exponentially more, so a degraded node is displaced
    /// within a few probe cycles while single-sample jitter stays smoothed.
    /// Synthetic failure samples never feed the average — their demotion is
    /// handled by the failure-strike tier in `pick_best_by_latency`.
    /// TCP ranks by the TCP-probe average — or, when the
    /// group has a custom `check_url`, by the per-(node, url) probe average
    /// (sing-box urltest `url` option). UDP ranks by the DataUDP then
    /// DNS-UDP averages only — a node with no UDP measurement ranks
    /// `Duration::MAX` (never its TCP latency), so UDP-proven nodes always
    /// beat UDP-unproven ones; the all-no-UDP-data case is handled
    /// separately by the TCP mirror in [`GroupManager::pick_urltest`].
    pub(super) fn node_latency(
        &self,
        node: &Node,
        network: SelectionNetwork,
        ipver: IpVersion,
        check_url: Option<&str>,
        (tag, sample): (&str, Option<&mut observation::CandidateFacts>),
    ) -> Duration {
        let latency = match network {
            SelectionNetwork::Tcp => match check_url {
                Some(url) => self
                    .alive_set
                    .as_ref()
                    .and_then(|a| a.get_avg_latency_for_url(tag, url)),
                None => self.alive_set.as_ref().and_then(|a| {
                    a.store()
                        .get_moving_average(node.id, ProbeDomain::Tcp, ipver)
                }),
            },
            SelectionNetwork::Udp => self
                .alive_set
                .as_ref()
                .and_then(|a| {
                    a.store()
                        .get_moving_average(node.id, ProbeDomain::DataUdp, ipver)
                })
                .or_else(|| {
                    self.alive_set.as_ref().and_then(|a| {
                        a.store()
                            .get_moving_average(node.id, ProbeDomain::DnsUdp, ipver)
                    })
                }),
        };
        let latency = latency.unwrap_or(Duration::MAX);
        if let Some(sample) = sample {
            sample.sorting_latency_ms =
                (latency != Duration::MAX).then_some(latency.as_secs_f64() * 1000.0);
        }
        latency
    }

    /// Order candidates by (network-aware) latency, lowest first.
    pub(super) fn order_by_latency<'a>(
        &self,
        mut candidates: Vec<Candidate<'a>>,
        network: SelectionNetwork,
        ipver: IpVersion,
        (check_url, mut trace): (Option<&str>, Option<&mut GroupTrace>),
    ) -> Vec<Candidate<'a>> {
        candidates.sort_by_key(|c| {
            self.node_latency(
                c.node,
                network,
                ipver,
                check_url,
                c.sample(trace.as_deref_mut()),
            )
        });
        if let Some(d) = trace.and_then(GroupTrace::row) {
            d.ordered(&mut candidates);
        };
        candidates
    }
}
