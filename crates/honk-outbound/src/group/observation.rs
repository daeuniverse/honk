//! Source-time policy facts; no target keys, scorer cells, or later state reads.

use uuid::Uuid;

use super::{Candidate, Group, GroupMember, IpVersion, SelectionEffects};

#[derive(Clone, Debug, Default)]
pub struct SelectionObservation {
    pub decisions: Vec<GroupDecision>,
    pub truncated: bool,
}

#[derive(Clone, Debug)]
pub struct GroupDecision {
    pub group_name: String,
    pub policy: &'static str,
    pub reason: &'static str,
    pub health_family: IpVersion,
    pub applied: bool,
    pub selected_member: Option<ObservedMember>,
    pub previous_member: Option<ObservedMember>,
    pub previous_leaf_node_id: Option<Uuid>,
    pub metric: Option<&'static str>,
    pub tolerance_ms: Option<f64>,
    pub candidates: Vec<ObservedCandidate>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObservedMember {
    Node { id: Uuid, name: Option<String> },
    Group { name: String },
}

#[derive(Clone, Debug)]
pub struct ObservedCandidate {
    pub member: ObservedMember,
    pub facts: CandidateFacts,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct CandidateFacts {
    pub leaf_node_id: Option<Uuid>,
    pub leaf_node_name: Option<String>,
    pub eligible: Option<bool>,
    pub sorting_latency_ms: Option<f64>,
    pub score: Option<f64>,
    pub selected: bool,
    pub reason: &'static str,
}

const MAX_ROWS: usize = 256;

#[derive(Default)]
pub(super) struct GroupTrace {
    pub(super) captured: SelectionObservation,
    current: Option<usize>,
    rows: usize,
}

#[derive(Clone, Copy)]
pub(super) struct TraceCheckpoint {
    pub(super) decisions_len: usize,
    rows: usize,
    truncated: bool,
}

impl GroupTrace {
    pub(super) fn checkpoint(&self) -> TraceCheckpoint {
        TraceCheckpoint {
            decisions_len: self.captured.decisions.len(),
            rows: self.rows,
            truncated: self.captured.truncated,
        }
    }

    pub(super) fn restore(&mut self, cp: TraceCheckpoint) -> Vec<GroupDecision> {
        self.rows = cp.rows;
        self.captured.truncated = cp.truncated;
        self.captured.decisions.split_off(cp.decisions_len)
    }

    pub(super) fn replay(&mut self, decisions: &[GroupDecision], truncated: bool) {
        self.captured.truncated |= truncated;
        for d in decisions {
            if self.captured.decisions.len() == 64 {
                self.captured.truncated = true;
                break;
            }
            let mut d = d.clone();
            let room = MAX_ROWS - self.rows;
            self.captured.truncated |= d.candidates.len() > room;
            d.candidates.truncate(room);
            self.rows += d.candidates.len();
            self.captured.decisions.push(d);
        }
    }

    pub(super) fn decision<T>(
        trace: Option<&mut Self>,
        group: &Group,
        health_family: IpVersion,
        effects: SelectionEffects,
        build: impl FnOnce(Option<&mut Self>) -> T,
    ) -> T {
        let Some(trace) = trace else {
            return build(None);
        };
        let parent = trace.current;
        trace.current = if trace.captured.decisions.len() == 64 || !safe_name(&group.name) {
            trace.captured.truncated = true;
            None
        } else {
            let i = trace.captured.decisions.len();
            trace.captured.decisions.push(GroupDecision {
                group_name: group.name.clone(),
                policy: match group.policy {
                    super::GroupPolicy::LoadBalance => "load_balance",
                    policy => policy.as_str(),
                },
                reason: "no_eligible_candidate",
                health_family,
                applied: effects.applies(),
                selected_member: None,
                previous_member: None,
                previous_leaf_node_id: None,
                metric: None,
                tolerance_ms: None,
                candidates: Vec::new(),
            });
            Some(i)
        };
        let value = build(Some(trace));
        trace.current = parent;
        value
    }

    pub(super) fn row(&mut self) -> Option<&mut GroupDecision> {
        Some(&mut self.captured.decisions[self.current?])
    }

    fn identity(&mut self, member: GroupMember<'_>) -> Option<ObservedMember> {
        match member {
            GroupMember::Node(node) => Some(ObservedMember::Node {
                id: node.id,
                name: self.name(&node.name),
            }),
            GroupMember::Group(group) => {
                let name = self.name(&group.name);
                self.captured.truncated |= name.is_none();
                name.map(|name| ObservedMember::Group { name })
            }
        }
    }

    fn name(&mut self, value: &str) -> Option<String> {
        self.captured.truncated |= value.len() > 512;
        safe_name(value).then(|| value.to_owned())
    }

    pub(super) fn member(
        &mut self,
        member: GroupMember<'_>,
        leaf: Option<&honk_config::node::Node>,
        eligible: Option<bool>,
        reason: &'static str,
    ) -> Option<u8> {
        let decision = self.current?;
        if self.rows == MAX_ROWS {
            self.captured.truncated = true;
            return None;
        }
        let member = self.identity(member)?;
        let leaf_node_name = leaf.and_then(|node| self.name(&node.name));
        let rows = &mut self.captured.decisions[decision].candidates;
        let index = rows.len() as u8;
        rows.push(ObservedCandidate {
            member,
            facts: CandidateFacts {
                leaf_node_id: leaf.map(|node| node.id),
                leaf_node_name,
                eligible,
                sorting_latency_ms: None,
                score: None,
                selected: false,
                reason,
            },
        });
        self.rows += 1;
        Some(index)
    }

    pub(super) fn chosen(&mut self, candidate: Option<&Candidate<'_>>) {
        let selected = candidate.and_then(|c| self.identity(c.member()));
        if let Some(row) = self.row() {
            for c in &mut row.candidates {
                c.facts.selected = selected.as_ref() == Some(&c.member)
                    && c.facts.leaf_node_id == candidate.map(|c| c.node.id);
            }
            row.selected_member = selected;
        }
    }

    pub(super) fn previous(&mut self, member: GroupMember<'_>) {
        let member = self.identity(member);
        if let Some(row) = self.row() {
            row.previous_member = member;
        }
    }

    pub(super) fn previous_tag(&mut self, manager: &super::GroupManager, group: &Group, tag: &str) {
        if self.current.is_some() {
            let mut matching = manager.members(group).filter(|m| m.tag() == tag);
            match (matching.next(), matching.next()) {
                (Some(member), None) => self.previous(member),
                _ => self.captured.truncated = true,
            }
        }
    }
}

fn safe_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && !value
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | '@'))
}

impl GroupDecision {
    pub(super) fn scores(&mut self, scores: impl Iterator<Item = (Uuid, bool, Option<f64>)>) {
        // Score ranks unique leaves. Only eligible source rows receive their leaf's measurement.
        let mut by_leaf = [0u8; MAX_ROWS];
        let mut count = 0;
        for (i, row) in self.candidates.iter().enumerate() {
            if row.facts.eligible == Some(true) && row.facts.leaf_node_id.is_some() {
                by_leaf[count] = i as u8;
                count += 1;
            }
        }
        let by_leaf = &mut by_leaf[..count];
        by_leaf.sort_unstable_by_key(|&i| self.candidates[usize::from(i)].facts.leaf_node_id);
        for (id, eligible, score) in scores {
            let start = by_leaf.partition_point(|&i| {
                self.candidates[usize::from(i)].facts.leaf_node_id < Some(id)
            });
            for &i in &by_leaf[start..] {
                let row = &mut self.candidates[usize::from(i)].facts;
                if row.leaf_node_id != Some(id) {
                    break;
                }
                row.reason = if eligible {
                    "score_ordinary_eligible"
                } else {
                    "score_ordinary_ineligible"
                };
                if eligible {
                    row.score = score.filter(|s| s.is_finite());
                }
            }
        }
    }

    pub(super) fn ordered(&mut self, candidates: &mut [Candidate<'_>]) {
        // Ranked candidates first, followed by rejected rows in their original order.
        let mut to = [u16::MAX; MAX_ROWS];
        let mut next = 0;
        for i in candidates.iter_mut().filter_map(|c| c.trace_row.as_mut()) {
            to[usize::from(*i)] = next;
            *i = next as u8;
            next += 1;
        }
        let to = &mut to[..self.candidates.len()];
        for rank in to.iter_mut().filter(|rank| **rank == u16::MAX) {
            *rank = next;
            next += 1;
        }
        for i in 0..to.len() {
            while usize::from(to[i]) != i {
                let j = usize::from(to[i]);
                self.candidates.swap(i, j);
                to.swap(i, j);
            }
        }
    }
}
