//! `None` is unknown. Skipped conditions are evidence slots, not truth values.

pub trait TraceSink<C> {
    fn begin_rule(&mut self, _index: Option<usize>, _conditions: &[C]) {}
    fn condition(&mut self, _rule: usize, _index: usize, _value: Option<bool>) {}
    fn rule_result(&mut self, _rule: usize, _value: Option<bool>) {}
}

pub struct NoopTraceSink;

impl<C> TraceSink<C> for NoopTraceSink {}

/// False decides a conjunction; true decides a disjunction. Neither short-circuits on unknown.
#[inline]
pub fn kleene<const DECISIVE: bool, E>(
    values: impl Iterator<Item = Result<Option<bool>, E>>,
) -> Result<Option<bool>, E> {
    let mut result = Some(!DECISIVE);
    for value in values {
        match value? {
            Some(v) if v == DECISIVE => return Ok(Some(v)),
            None => result = None,
            _ => {}
        }
    }
    Ok(result)
}

#[inline]
pub fn eval_table<'a, R, C, E, S: TraceSink<C> + ?Sized>(
    rules: &'a [R],
    sink: &mut S,
    mut evaluate: impl FnMut(usize, &R, &mut S) -> Result<Option<bool>, E>,
    mut unknown: impl FnMut(&'a R),
) -> Result<Option<&'a R>, E> {
    let mut winner = None;
    let matched = kleene::<true, E>(rules.iter().enumerate().map(|(index, rule)| {
        let value = evaluate(index, rule, sink)?;
        sink.rule_result(index, value);
        match value {
            Some(true) => winner = Some(rule),
            None => unknown(rule),
            Some(false) => {}
        }
        Ok(value)
    }))?;
    if matched != Some(true) {
        sink.begin_rule(None, &[]);
        sink.rule_result(rules.len(), Some(true));
    }
    Ok(winner)
}

// The untimed production specialization has no clock reads or per-alternative budget branch.
pub fn bounded_any<const BOUNDED: bool, T>(
    values: &[T],
    deadline: Option<std::time::Instant>,
    mut matches: impl FnMut(&T) -> bool,
) -> bool {
    values
        .iter()
        .take_while(|_| !BOUNDED || deadline.is_some_and(|end| std::time::Instant::now() < end))
        .any(&mut matches)
}

#[cfg(test)]
mod tests {
    use super::kleene;
    use std::convert::Infallible;

    #[test]
    fn unknown_yields_only_to_a_decisive_operand() {
        for a in [Some(false), None, Some(true)] {
            for b in [Some(false), None, Some(true)] {
                let inputs = || [a, b].into_iter().map(Ok::<_, Infallible>);
                let and = if [a, b].contains(&Some(false)) {
                    Some(false)
                } else {
                    a.and(b)
                };
                let or = if [a, b].contains(&Some(true)) {
                    Some(true)
                } else {
                    a.and(b)
                };
                assert_eq!(kleene::<false, _>(inputs()), Ok(and));
                assert_eq!(kleene::<true, _>(inputs()), Ok(or));
            }
        }
    }
}
