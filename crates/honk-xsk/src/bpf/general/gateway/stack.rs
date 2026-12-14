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

const _: () = {
    assert!(fits(
        -512,
        512,
        &[
            (REALM, 16, 4),
            (KEY, 48, 8),
            (FRAGMENT, 48, 4),
            (VALUE, 16, 8),
            (META, 32, 8),
            (INDEX, 4, 4),
            (LOCAL, 20, 4),
            (TUPLE, 36, 8),
            (OPTS, 16, 4),
            (FRAG_STATE, 4, 4),
            (REMAIN, 4, 4),
            (DSCP, 4, 4),
            (TCP_FLAGS, 4, 4),
            (EXT_BYTES, 4, 4),
            (L2_LEN, 4, 4),
            (FULL_LEN, 4, 4),
            (IS_QUOTE, 4, 4),
            (HOP_LIMIT, 4, 4),
            (auxiliary::TARGET_IFINDEX, 4, 4),
            (CT_OPEN_FLAGS, 4, 4),
            (REASON, 4, 4),
            (VERDICT, 4, 4),
            (MAC, 8, 2),
            (INNER_FRAG, 4, 4),
            (INNER_REMAIN, 4, 4),
            (CURSOR, 4, 4),
            (QUOTE_AVAILABLE, 4, 4),
        ]
    ));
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
