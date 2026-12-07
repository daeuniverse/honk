use crate::dns::query::QueryContext;
pub(crate) use crate::dns::response::presentation::{
    DnsAnswer, DnsQuestion, ProjectionError,
    answers::{project, status},
    question, record_type,
};

pub(crate) const MAX_JSON_BYTES: usize = 262_144;

pub(crate) fn parse_type(value: &str) -> Option<u16> {
    crate::dns::response::presentation::RECORD_TYPES
        .iter()
        .find(|(_, name)| *name == value)
        .map(|(code, _)| *code)
        .or_else(|| {
            let digits = value.strip_prefix("TYPE").unwrap_or(value);
            (1..=5).contains(&digits.len()).then_some(())?;
            digits
                .bytes()
                .all(|byte| byte.is_ascii_digit())
                .then_some(())?;
            digits.parse().ok()
        })
}

/// Projects one row of a listing page; `None` ends a page that already holds rows. The first row of a page is
/// always served, past the budget if it must, because its 65535-byte wire bounds the expansion and refusing it
/// would strand every row after it. The budget is then spent, so the page ends with that row.
pub(super) fn page_row(
    query: &QueryContext,
    response: &[u8],
    budget: &mut usize,
    first: bool,
) -> Result<Option<Vec<DnsAnswer>>, ProjectionError> {
    use crate::dns::response::presentation::answers::project_parsed;
    match project_parsed(query, response, budget) {
        Ok(answers) => Ok(Some(answers)),
        Err(ProjectionError::Budget) if first => {
            *budget = 0;
            let mut unbounded = usize::MAX;
            project_parsed(query, response, &mut unbounded).map(Some)
        }
        Err(ProjectionError::Budget) => Ok(None),
        Err(error) => Err(error),
    }
}
