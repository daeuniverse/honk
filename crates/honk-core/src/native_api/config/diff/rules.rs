use super::MAX_ITEMS;
use honk_config::{
    dns::{
        DnsCond, DnsRequestAction, DnsRequestRouting, DnsRequestRule, DnsResponseAction,
        DnsResponseRouting, DnsResponseRule,
    },
    routing::{RoutingConfig, RoutingRule},
};
use serde::Serialize;
use std::{
    collections::{BinaryHeap, HashMap, VecDeque},
    hash::Hash,
};

#[derive(Default, Serialize)]
pub(super) struct Rules {
    added_count: usize,
    removed_count: usize,
    order_changed: bool,
    fallback_changed: bool,
    pub(super) changed: bool,
    pub(super) truncated: bool,
    items: Vec<Item>,
}
#[derive(Serialize)]
struct Item {
    kind: &'static str,
    before: Option<usize>,
    after: Option<usize>,
}
impl Rules {
    fn item(&mut self, kind: &'static str, before: Option<usize>, after: Option<usize>) {
        if self.items.len() < MAX_ITEMS {
            self.items.push(Item {
                kind,
                before,
                after,
            });
        } else {
            self.truncated = true;
        }
    }
}

// Match the nth occurrence on each side, even when identical rules repeat. An
// inversion among retained occurrences is a reorder; insertions alone are not.
fn ordered<K: Eq + Hash>(
    before: impl Iterator<Item = K>,
    after: impl Iterator<Item = K>,
    fallback_changed: bool,
) -> Rules {
    let mut positions: HashMap<K, VecDeque<usize>> = HashMap::new();
    for (i, k) in before.enumerate() {
        positions.entry(k).or_default().push_back(i);
    }
    let mut result = Rules {
        fallback_changed,
        ..Default::default()
    };
    let mut high = None;
    for (i, k) in after.enumerate() {
        if let Some(previous) = positions.get_mut(&k).and_then(VecDeque::pop_front) {
            if high.is_some_and(|h| previous < h) {
                result.order_changed = true;
                result.item("reordered", Some(previous), Some(i));
            }
            high = Some(high.map_or(previous, |h: usize| h.max(previous)));
        } else {
            result.added_count += 1;
            result.item("added", None, Some(i));
        }
    }
    let mut removed = BinaryHeap::new();
    let room = MAX_ITEMS - result.items.len();
    for pending in positions.into_values() {
        result.removed_count += pending.len();
        for i in pending.into_iter().take(room) {
            if removed.len() < room {
                removed.push(i);
            } else if let Some(mut largest) = removed.peek_mut() {
                if i >= *largest {
                    break;
                }
                *largest = i;
            }
        }
    }
    result.truncated |= result.removed_count > room;
    for i in removed.into_sorted_vec() {
        result.item("removed", Some(i), None);
    }
    result.changed = result.added_count != 0
        || result.removed_count != 0
        || result.order_changed
        || fallback_changed;
    result
}

pub(super) fn traffic(a: &RoutingConfig, b: &RoutingConfig) -> Rules {
    fn keys(c: &RoutingConfig) -> impl Iterator<Item = Vec<u8>> + '_ {
        let mut rules: Vec<&RoutingRule> = c.rules.iter().collect();
        rules.sort_by_key(|r| r.priority);
        rules.into_iter().map(|r| {
            serde_json::to_vec(&(&r.condition, &r.outbound, r.must, r.mark))
                .expect("routing condition and action serialize")
        })
    }
    let fallback = (&a.default_outbound, a.default_must, a.default_mark)
        != (&b.default_outbound, b.default_must, b.default_mark);
    if a.rules == b.rules {
        return Rules {
            changed: fallback,
            fallback_changed: fallback,
            ..Default::default()
        };
    }
    ordered(keys(a), keys(b), fallback)
}

// The DNS model deliberately does not serialize rules. Intern their typed
// conditions and actions privately; equality, not the hash, decides identity.
#[derive(PartialEq, Eq)]
struct DnsKey<'a, A>(&'a [DnsCond], &'a A);
impl<A: std::fmt::Debug> Hash for DnsKey<'_, A> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        use std::fmt::Write;
        struct Sink<'a, H>(&'a mut H);
        impl<H: std::hash::Hasher> Write for Sink<'_, H> {
            fn write_str(&mut self, s: &str) -> std::fmt::Result {
                self.0.write(s.as_bytes());
                Ok(())
            }
        }
        write!(Sink(state), "{:?}{:?}", self.0, self.1).expect("hash sink is infallible");
    }
}

pub(super) fn request(a: &DnsRequestRouting, b: &DnsRequestRouting) -> Rules {
    fn key(r: &DnsRequestRule) -> DnsKey<'_, DnsRequestAction> {
        DnsKey(&r.conditions, &r.action)
    }
    let fallback = a.fallback != b.fallback;
    if a.rules == b.rules {
        return Rules {
            changed: fallback,
            fallback_changed: fallback,
            ..Default::default()
        };
    }
    ordered(a.rules.iter().map(key), b.rules.iter().map(key), fallback)
}
pub(super) fn response(a: &DnsResponseRouting, b: &DnsResponseRouting) -> Rules {
    fn key(r: &DnsResponseRule) -> DnsKey<'_, DnsResponseAction> {
        DnsKey(&r.conditions, &r.action)
    }
    let fallback = a.fallback != b.fallback;
    if a.rules == b.rules {
        return Rules {
            changed: fallback,
            fallback_changed: fallback,
            ..Default::default()
        };
    }
    ordered(a.rules.iter().map(key), b.rules.iter().map(key), fallback)
}
