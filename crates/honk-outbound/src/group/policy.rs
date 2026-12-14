//! Policy picks over filtered rows. TCP preference cannot authorize a route
//! or substitute an unoffered child representative.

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

    pub(super) fn score_tcp_affinity_target<'a>(
        &self,
        group: &Group,
        rows: &[Candidate<'a>],
        selector: Option<&SelectorState>,
    ) -> (Option<uuid::Uuid>, Option<&'a str>) {
        if !group.tcp_udp_affinity {
            return (None, None);
        }
        match self.plan_selector_member(group, SelectionNetwork::Tcp, selector) {
            Some(GroupMember::Node(n)) => (Some(n.id), None),
            Some(GroupMember::Group(g)) => rows
                .iter()
                .find(|r| Self::same_member(r.member(), GroupMember::Group(g)))
                .map_or((None, None), |r| {
                    (Some(r.node.id), r.via.map(|v| v.name.as_str()))
                }),
            None => {
                let winner = self
                    .shard(&group.name, SelectionNetwork::Tcp)
                    .and_then(|tcp| {
                        let tcp = tcp.lock();
                        tcp.affinity_winner(Instant::now())
                            .filter(|_| tcp.current(&self.score_authority))
                    });
                (winner, None)
            }
        }
    }

    pub(super) fn choose_hot<'a>(
        &self,
        rows: &[Candidate<'a>],
        view: ScoreView<'_, 'a>,
        group: &'a Group,
        context: &ScoreSelectionContext,
        (effects, trace): (SelectionEffects, Option<&mut GroupTrace>),
        v4_available: impl FnOnce(uuid::Uuid, Option<&str>) -> bool,
    ) -> Option<Candidate<'a>> {
        use std::borrow::Cow;
        let cell = self.shard(&group.name, context.network)?;
        let mut shard = cell.lock();
        if !shard.current(&self.score_authority) {
            return None;
        }
        let prepare = effects.prepares_score() || shard.hot.is_empty();
        let pref = if prepare && let Some(p) = view.preferred {
            if view.canonical {
                PoolPreferred::Admit(p)
            } else if let Some(hint) = shard.v4_probe(view, p) {
                // Child previews can acquire selector, health and other shard locks.
                drop(shard);
                let retain = v4_available(p, hint.as_deref());
                shard = cell.lock();
                if !shard.current(&self.score_authority) {
                    return None;
                }
                if retain {
                    PoolPreferred::Retain(p)
                } else {
                    PoolPreferred::Defer(p)
                }
            } else {
                PoolPreferred::None
            }
        } else {
            PoolPreferred::None
        };
        let now = Instant::now();
        if effects.applies() {
            shard.settle_expired_canary(now);
        }
        let previous_winner = shard.winner;
        let slots = if prepare {
            shard.pool(view, pref, now)
        } else {
            Cow::Borrowed(shard.hot.as_slice())
        };
        let (keys, len) = shard.request_keys(&slots, rows, context, now);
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
            let preferred = view
                .preferred
                .filter(|&p| !view.retry && shard.eligible_preference(p, keys, context, now));
            shard.install(owned, preferred, now);
        }
        let (normal, used_affinity) = shard.rank_with_preferred(keys, context, now, view.preferred);
        if (effects.applies() || view.commit_affinity_only && !projected)
            && !view.retry
            && used_affinity
            && let Some(p) = normal
            && shard.contains(p)
            && shard.winner != Some(p)
        {
            shard.align_winner(p, now);
        }
        let id = normal.or_else(|| {
            (view.tcp_fallback == TcpFallbackMode::TrippedFallback)
                .then(|| shard.rank_tripped_tcp_fallback(keys))
                .flatten()
        });
        if let Some(d) = trace.and_then(GroupTrace::row) {
            d.previous_leaf_node_id = previous_winner;
            d.metric = Some("score");
            d.reason = if used_affinity {
                "udp_tcp_affinity"
            } else {
                "score_hot_pool"
            };
            d.scores(rows.iter().map(|c| {
                let m = shard.members.get(&c.node.id);
                (
                    c.node.id,
                    keys.contains(&c.node.id) && m.is_some_and(|m| m.closed()),
                    m.and_then(|m| m.rtt).map(|r| r.as_secs_f64() * 1000.0),
                )
            }));
        }
        if effects.applies() && view.tcp_fallback != TcpFallbackMode::TrippedFallback {
            shard.counts.fail_streak_excluded +=
                keys.iter().filter(|id| !shard.members[id].closed()).count() as u64;
        }
        let id = id?;
        let direct = |id| {
            rows.iter().find(|r| r.node.id == id).is_some_and(|r| {
                r.via.is_none()
                    && !r.ephemeral_pick
                    && r.node.protocol() != honk_config::types::NodeProtocol::Block
            })
        };
        let relay = view.relay && effects.applies() && Some(id) == shard.winner && direct(id);
        let candidates = keys.iter().copied().filter(|&k| direct(k));
        let pick = relay
            .then(|| shard.preview_calibration(candidates, context, now))
            .flatten();
        let id = pick.map_or(id, |p| p.0);
        use score::PoolBinding::*;
        let via = view.pinned_via.filter(|_| used_affinity);
        // A direct alias elsewhere in the group cannot lend its identity to a detour.
        let (row, binding) = rows
            .iter()
            .filter(|r| r.matches_leaf(id, via))
            .find_map(|r| {
                let binding = if let Some(anchor) = shard.hot.iter().find(|s| s.aliases(r)) {
                    if !shard.permits_alias(anchor, id, context, now) {
                        return None;
                    }
                    Anchored(anchor.clone())
                } else if projected {
                    Projected
                } else if shard.contains(id) {
                    if relay {
                        Relay(pick.map(|p| p.1))
                    } else {
                        Member
                    }
                } else {
                    return None;
                };
                Some((r, binding))
            })?;
        let mut candidate = row.clone();
        if effects.applies() {
            if shard.members[&id].replied {
                shard.coverage.usable_selections += 1
            } else {
                shard.coverage.provisional_selections += 1
            }
        }
        candidate.ephemeral_pick |= !view.retry
            && !used_affinity
            && shard.members[&id].healthy()
            && shard.winner.is_some_and(|w| {
                w != id
                    && keys.contains(&w)
                    && shard.members[&w].healthy()
                    && shard.avoids(w, context, now)
            })
            && !shard.avoids(id, context, now);
        candidate
            .attribution
            .insert(0, (group.name.as_str(), binding, normal.is_none()));
        Some(candidate)
    }

    /// A manual choice has exact identity; automatic caches only carry tags.
    pub(super) fn member_affinity(
        &self,
        group: &Group,
        rows: &[Candidate<'_>],
        selector: Option<&SelectorState>,
        family: IpVersion,
    ) -> Option<(usize, Duration)> {
        if !group.tcp_udp_affinity {
            return None;
        }
        let tcp = SelectionNetwork::Tcp;
        let by_tag = |tag: &str| rows.iter().position(|c| c.tag() == tag);
        let (index, latency) = if let Some(m) = self.plan_selector_member(group, tcp, selector) {
            (
                rows.iter().position(|r| Self::same_member(m, r.member()))?,
                Duration::MAX,
            )
        } else if group.policy == GroupPolicy::URLTest {
            let cache = self.urltest_cache.read();
            let entry = cache.get(&group.name)?.get(tcp)?;
            (by_tag(&entry.tag)?, entry.latency)
        } else {
            let cache = self.fallback_cache.read();
            (
                by_tag(cache.get(&group.name)?[tcp.slot()].as_deref()?)?,
                Duration::MAX,
            )
        };
        let demoted =
            |r: &Candidate<'_>| self.failure_demoted(r.node, SelectionNetwork::Udp, family, None);
        if group.policy == GroupPolicy::URLTest
            && demoted(&rows[index])
            && !rows.iter().all(demoted)
        {
            return None;
        }
        Some((index, latency))
    }

    fn pick_affinity(
        &self,
        group: &Group,
        c: &Candidate<'_>,
        latency: Duration,
        effects: SelectionEffects,
        mut trace: Option<&mut GroupTrace>,
    ) {
        let udp = SelectionNetwork::Udp;
        let urltest = group.policy == GroupPolicy::URLTest;
        if let Some(d) = trace.as_deref_mut().and_then(GroupTrace::row) {
            d.reason = "udp_tcp_affinity";
            if urltest {
                d.metric = Some("tcp_selection");
                d.tolerance_ms = None;
            }
        }
        let mut unchanged = |previous: &str| {
            if let Some(t) = trace.as_deref_mut() {
                t.previous_tag(self, group, previous);
            }
            previous == c.tag()
        };
        let same = if urltest {
            self.urltest_cache
                .read()
                .get(&group.name)
                .and_then(|s| s.get(udp))
                .is_some_and(|entry| unchanged(&entry.tag))
        } else {
            self.fallback_cache
                .read()
                .get(&group.name)
                .and_then(|s| s[udp.slot()].as_deref())
                .is_some_and(unchanged)
        };
        if effects.applies()
            && !same
            && if urltest {
                self.cache_urltest_selection(group, udp, c, latency)
            } else {
                self.cache_fallback_selection(group, udp, c)
            }
        {
            self.maybe_interrupt(&group.name, udp);
        }
    }

    pub(super) fn pick_urltest<'a>(
        &self,
        candidates: &[Candidate<'a>],
        group: &Group,
        network: SelectionNetwork,
        ipver: IpVersion,
        affinity: Option<(usize, Duration)>,
        (effects, mut trace): (SelectionEffects, Option<&mut GroupTrace>),
    ) -> Candidate<'a> {
        if let Some((index, latency)) = affinity {
            self.pick_affinity(group, &candidates[index], latency, effects, trace);
            return candidates[index].clone();
        }
        let tolerance = Duration::from_millis(group.tolerance.max(1));
        if let Some(d) = trace.as_deref_mut().and_then(GroupTrace::row) {
            d.metric = Some("sorting_latency");
            d.tolerance_ms = Some(tolerance.as_secs_f64() * 1000.0);
            d.reason = "lowest_latency";
        };

        // Opt-out retains the legacy mirror only without real UDP evidence.
        // Synthetic dial failures alone must not disable this mirror.
        if network == SelectionNetwork::Udp
            && !group.tcp_udp_affinity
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

    /// Fallback keeps a live selection unless UDP can rejoin TCP.
    pub(super) fn pick_fallback(
        &self,
        candidates: &[Candidate<'_>],
        group: &Group,
        network: SelectionNetwork,
        affinity: Option<(usize, Duration)>,
        (effects, mut trace): (SelectionEffects, Option<&mut GroupTrace>),
    ) -> usize {
        if let Some((index, latency)) = affinity {
            self.pick_affinity(group, &candidates[index], latency, effects, trace);
            return index;
        }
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
    /// `Duration::MAX` (never its TCP latency). Affinity precedes ranking.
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
