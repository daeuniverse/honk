use serde::{Serialize, Serializer};

pub(crate) const MAX_SAFE_UINT: u64 = (1 << 53) - 1;

pub(crate) fn elapsed_us<S: Serializer>(
    elapsed: &std::time::Duration,
    s: S,
) -> Result<S::Ok, S::Error> {
    let us = elapsed.as_micros();
    (us <= u128::from(MAX_SAFE_UINT))
        .then_some(us as u64)
        .serialize(s)
}
