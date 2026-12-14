//! Fixed FP-relative allocations, nearest FP first. Overlays are checked against
//! their parent allocations separately; these checks do not prove liveness.
use super::*;

// Each entry is (offset, extent, required alignment). Use i32 for the end so
// malformed test inputs cannot wrap during the bounds check.
pub(super) const fn fits(base: i16, bytes: i16, slots: &[(i16, i16, i16)]) -> bool {
    let mut end = base as i32 + bytes as i32;
    if base < -512 || bytes <= 0 || end > 0 {
        return false;
    }
    let mut i = 0;
    while i < slots.len() {
        let (offset, size, align) = slots[i];
        if !matches!(align, 1 | 2 | 4 | 8)
            || offset % align != 0
            || size <= 0
            || offset < base
            || offset as i32 + size as i32 > end
        {
            return false;
        }
        end = offset as i32;
        i += 1;
    }
    true
}

// Declare each slot once so its checked extent cannot disappear from the layout.
macro_rules! slots {
    ($base:expr, $bytes:expr; $($name:ident = $offset:expr, $size:expr, $align:expr;)+) => {
        $(const $name: i16 = $offset;)+
        const _: () = assert!(stack::fits($base, $bytes, &[$(($name, $size, $align)),+]));
    };
}
pub(super) use slots;

const _: () = {
    // After local lookup the guarded path can use LOCAL. CT releases before
    // DNS stages its key; on a retry CT can overwrite TUPLE again.
    assert!(fits(
        LOCAL,
        20,
        &[(ownership::PENDING, 4, 4), (ownership::DNS_EPOCH, 8, 8)]
    ));
    assert!(fits(TUPLE, 36, &[(DNS_KEY, 24, 8)]));
};

#[test]
fn rejects_bad_extents_alignment_and_overlapping_live_slots() {
    assert!(fits(-512, 512, &[(-4, 4, 4), (-512, 8, 8)]));
    for slot in [
        (-513, 1, 1),
        (-4, 8, 4),
        (-12, 8, 8),
        (-16, 0, 4),
        (-16, 4, 0),
    ] {
        assert!(!fits(-512, 512, &[slot]));
    }
    assert!(!fits(-16, 16, &[(-8, 8, 8), (-12, 8, 4)]));
    assert!(!fits(TUPLE, 36, &[(DNS_KEY, 40, 8)]));
}
