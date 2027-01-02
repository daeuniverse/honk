//! Checked peak backing sizes for shared memory admission.

/// Three power-of-two capacities cover simultaneous old and doubled new vector backing.
/// Empty vectors have no backing. The caller bounds the aggregate allocation.
pub fn vector_peak(elements: usize, width: usize) -> Option<usize> {
    if elements == 0 {
        return Some(0);
    }
    elements
        .max(4)
        .checked_next_power_of_two()?
        .checked_mul(width)?
        .checked_mul(3)
}

/// Collections reserve at least four slots, even when empty.
pub fn collection_peak<T>(len: usize) -> Option<usize> {
    vector_peak(len.max(4), size_of::<T>()).filter(|&bytes| bytes <= isize::MAX as usize)
}

/// Cold map backing with twice the live capacity, control bytes and rehash headroom.
pub fn map_peak<K, V>(len: usize) -> Option<usize> {
    let buckets = len.checked_mul(2)?.max(4).checked_next_power_of_two()?;
    buckets
        .checked_mul(size_of::<(K, V)>().checked_add(1)?)?
        .checked_add(16)?
        .checked_mul(3)
        .filter(|&bytes| bytes <= isize::MAX as usize)
}

/// Unlike [`map_peak`], bound a churning hashbrown table at half its usable load
/// (7/8, with at least one bucket free), including the previous generation during rehash.
pub fn churn_table_peak<T>(entries: usize) -> Option<usize> {
    let mut buckets = 4usize;
    while entries > (buckets - buckets.div_ceil(8)) / 2 {
        buckets = buckets.checked_mul(2)?;
    }
    let table = |b: usize| {
        b.checked_mul(size_of::<T>())?
            .checked_next_multiple_of(align_of::<T>().max(16))?
            .checked_add(b)?
            .checked_add(16)
    };
    table(buckets)?.checked_add(table((buckets / 2).max(4))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_floors_and_capacity_steps() {
        let table = |b: usize| b.max(16) + b + 16;
        for (n, cells, buckets, current, old) in [
            (0, 4, 4, 4, 4),
            (1, 4, 4, 4, 4),
            (2, 4, 4, 8, 4),
            (3, 4, 8, 8, 4),
            (4, 4, 8, 16, 8),
            (5, 8, 16, 16, 8),
            (7, 8, 16, 16, 8),
            (8, 8, 16, 32, 16),
            (896, 1024, 2048, 2048, 1024),
            (897, 1024, 2048, 4096, 2048),
        ] {
            let bytes = cells * 6;
            assert_eq!(vector_peak(n, 2), Some(if n == 0 { 0 } else { bytes }));
            assert_eq!(collection_peak::<u16>(n), Some(bytes));
            assert_eq!(map_peak::<u8, u8>(n), Some((3 * buckets + 16) * 3));
            assert_eq!(churn_table_peak::<u8>(n), Some(table(current) + table(old)));
        }
        assert_eq!(vector_peak(0, usize::MAX), Some(0));
        assert_eq!(collection_peak::<()>(0), Some(0));
        #[repr(align(64))]
        struct Aligned;
        assert_eq!(churn_table_peak::<Aligned>(4), Some(16 + 8 + 32));
        assert_eq!(
            churn_table_peak::<[u8; 3]>(2),
            Some((32 + 8 + 16) + (16 + 4 + 16))
        );
    }

    #[test]
    fn checked_arithmetic_distinguishes_allocation_limits_from_aggregate_peaks() {
        let quarter = 1usize << (usize::BITS - 2);
        assert_eq!(vector_peak(quarter, 1), Some(3 * quarter));
        assert_eq!(collection_peak::<u8>(quarter), None);
        assert_eq!(map_peak::<(), ()>(quarter / 2), None);
        assert_eq!(churn_table_peak::<()>(quarter / 2), Some(3 * quarter + 32));
        assert_eq!(vector_peak(4, usize::MAX), None);
        for n in [isize::MAX as usize, usize::MAX] {
            assert_eq!(vector_peak(n, 1), None);
            assert_eq!(collection_peak::<u8>(n), None);
            assert_eq!(map_peak::<u8, u8>(n), None);
            assert_eq!(churn_table_peak::<u8>(n), None);
        }
    }
}
