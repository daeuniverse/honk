//! The validator's walk for routes through group exits that are too long.

use std::collections::HashMap;
use std::ops::ControlFlow;

use uuid::Uuid;

use crate::group::MAX_GROUP_DEPTH;
use crate::group_graph::{Composed, GroupGraph, Leaf, Step, Visitor, compose};
use crate::types::NodeProtocol;

/// Walks all declared groups, including shadowed namesakes, and counts exit
/// stacks even in groups with no leaf.
///
/// Cache the ordered exit stack, not just its length: equal-depth paths can require different carriers.
pub(super) struct Overlong<'g, 'a> {
    graph: &'g GroupGraph<'a>,
    within: HashMap<(usize, [Uuid; crate::node::MAX_CHAIN_HOPS]), usize>,
    pub(super) incompatible: bool,
    frames: Vec<usize>,
}

impl<'g, 'a> Overlong<'g, 'a> {
    pub(super) fn new(graph: &'g GroupGraph<'a>) -> Self {
        Self {
            graph,
            within: HashMap::new(),
            incompatible: false,
            frames: Vec::new(),
        }
    }

    pub(super) fn overlong(&mut self, root: usize) -> bool {
        self.frames.clear();
        let graph = self.graph;
        graph.visit(root, self).is_break()
    }
}

fn exit_key(exits: &[Uuid]) -> [Uuid; crate::node::MAX_CHAIN_HOPS] {
    let mut key = [Uuid::nil(); crate::node::MAX_CHAIN_HOPS];
    let distinct = exits
        .iter()
        .enumerate()
        .filter_map(|(i, &id)| (i == 0 || exits[i - 1] != id).then_some(id));
    for (slot, id) in key.iter_mut().zip(distinct) {
        *slot = id;
    }
    key
}

impl Overlong<'_, '_> {
    fn check(&mut self, route: Composed) -> ControlFlow<()> {
        match route {
            Composed::TooLong => ControlFlow::Break(()),
            Composed::Routed(route) if !route.compatible(|id| self.graph.node(*id)) => {
                self.incompatible = true;
                ControlFlow::Break(())
            }
            _ => ControlFlow::Continue(()),
        }
    }
}

impl Visitor for Overlong<'_, '_> {
    fn enter(&mut self, group: usize, depth: usize, outer_exits: &[Uuid]) -> ControlFlow<(), Step> {
        if let Some(&height) = self.within.get(&(group, exit_key(outer_exits)))
            && depth + height < MAX_GROUP_DEPTH
        {
            if let Some(parent) = self.frames.last_mut() {
                *parent = (*parent).max(depth + height);
            }
            return ControlFlow::Continue(Step::Skip);
        }
        // A group's exit stack counts even when the group has no leaf.
        let own = match self.graph.exit(group) {
            Some(crate::group_graph::ExitEdge::Node(exit)) => Some(exit),
            _ => None,
        };
        self.check(compose(
            Uuid::nil(),
            &[],
            own.into_iter().chain(outer_exits.iter().rev().copied()),
        ))?;
        self.frames.push(depth);
        ControlFlow::Continue(Step::Descend)
    }

    fn leaf(&mut self, leaf: Leaf, exits: &[Uuid]) -> ControlFlow<()> {
        let Leaf::Node(id) = leaf else {
            return self.check(compose(Uuid::nil(), &[], exits.iter().rev().copied()));
        };
        let Some(node) = self.graph.node(id) else {
            return ControlFlow::Continue(());
        };
        let hops = match node.protocol() {
            NodeProtocol::Direct | NodeProtocol::Block => &[],
            NodeProtocol::Chain => node.resolved_chain_hops().unwrap_or_default(),
            _ => std::slice::from_ref(&node.id),
        };
        self.check(compose(id, hops, exits.iter().rev().copied()))
    }

    fn leave(&mut self, group: usize, depth: usize, outer_exits: &[Uuid], complete: bool) {
        let Some(frame) = self.frames.pop() else {
            return;
        };
        if let Some(parent) = self.frames.last_mut() {
            *parent = (*parent).max(frame);
        }
        if !complete {
            return;
        }
        self.within
            .entry((group, exit_key(outer_exits)))
            .and_modify(|height| *height = (*height).max(frame - depth))
            .or_insert(frame - depth);
    }
}

#[cfg(test)]
mod tests;
