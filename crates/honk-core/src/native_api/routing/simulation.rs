use crate::routing::PredicateInput;
use crate::routing::{Router, native::EvaluatedRule};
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
        let (mut rules, _) = self.trace_slots(max_steps);
        let mut candidate = None;
        let mut disagreement = false;
        let winner = self.evaluate_routes(
            rules.as_mut_slice(),
            |predicate| {
                check_deadline(deadline)?;
                Ok(self.evaluate_predicate::<true>(predicate, input, None, Some(deadline)))
            },
            |route| add_candidate(&mut candidate, &mut disagreement, &route.action.outbound),
        )?;
        let terminal = winner.map_or_else(|| self.fallback(), |route| &route.action);
        add_candidate(&mut candidate, &mut disagreement, &terminal.outbound);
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
