use crate::routing::PredicateInput;
use crate::routing::{
    Router,
    native::{EvaluatedRule, MatchResult},
};
use std::time::Instant;

pub(crate) struct Evaluation<'a> {
    pub(crate) outbound: Option<&'a str>,
    pub(crate) rules: Vec<EvaluatedRule>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TraceError {
    Steps,
    Deadline,
}

impl Router {
    /// Steps `simulate` charges for the whole policy: the fallback plus every route and its conditions.
    pub(crate) fn trace_steps(&self) -> usize {
        1 + self
            .compiled_routes()
            .iter()
            .map(|route| 1 + route.conditions.len())
            .sum::<usize>()
    }

    pub(crate) fn simulate(
        &self,
        input: PredicateInput<'_>,
        max_steps: usize,
        deadline: Instant,
    ) -> Result<Evaluation<'_>, TraceError> {
        // Charge skipped evidence too: the response must never hide a suffix of the policy.
        let mut remaining = max_steps.checked_sub(1).ok_or(TraceError::Steps)?;
        for route in self.compiled_routes().iter() {
            check_deadline(deadline)?;
            remaining = remaining
                .checked_sub(1)
                .and_then(|n| n.checked_sub(route.conditions.len()))
                .ok_or(TraceError::Steps)?;
        }
        let mut rules = Vec::with_capacity(self.compiled_routes().len() + 1);
        let mut stopped = false;
        let mut candidate = None;
        let mut disagreement = false;
        for route in self.compiled_routes().iter() {
            check_deadline(deadline)?;
            let mut result = if stopped {
                MatchResult::Skipped
            } else if route.conditions.is_empty() {
                MatchResult::NotMatched
            } else {
                MatchResult::Matched
            };
            let mut conditions = Vec::with_capacity(route.conditions.len());
            for condition in &route.conditions {
                check_deadline(deadline)?;
                let next = if matches!(result, MatchResult::NotMatched | MatchResult::Skipped) {
                    MatchResult::Skipped
                } else {
                    match self.evaluate_predicate::<true>(
                        &condition.predicate,
                        input,
                        None,
                        Some(deadline),
                    ) {
                        Some(value) if value != condition.not => MatchResult::Matched,
                        Some(_) => MatchResult::NotMatched,
                        None => MatchResult::Indeterminate,
                    }
                };
                check_deadline(deadline)?;
                conditions.push(next);
                match next {
                    MatchResult::NotMatched => result = MatchResult::NotMatched,
                    MatchResult::Indeterminate => result = MatchResult::Indeterminate,
                    MatchResult::Matched | MatchResult::Skipped => {}
                }
            }
            if matches!(result, MatchResult::Matched | MatchResult::Indeterminate) {
                add_candidate(&mut candidate, &mut disagreement, &route.action.outbound);
            }
            stopped |= result == MatchResult::Matched;
            rules.push(EvaluatedRule { result, conditions });
        }
        if !stopped {
            add_candidate(&mut candidate, &mut disagreement, &self.fallback().outbound);
        }
        rules.push(EvaluatedRule {
            result: if stopped {
                MatchResult::Skipped
            } else {
                MatchResult::Matched
            },
            conditions: Vec::new(),
        });
        check_deadline(deadline)?;
        Ok(Evaluation {
            outbound: if disagreement { None } else { candidate },
            rules,
        })
    }
}

fn add_candidate<'a>(candidate: &mut Option<&'a str>, disagreement: &mut bool, next: &'a str) {
    if let Some(previous) = candidate {
        *disagreement |= *previous != next;
    } else {
        *candidate = Some(next);
    }
}

pub(crate) fn check_deadline(deadline: Instant) -> Result<(), TraceError> {
    if Instant::now() >= deadline {
        Err(TraceError::Deadline)
    } else {
        Ok(())
    }
}
