use super::*;
use crate::budget::CHARGE_CALLS;

const C: usize = TRANSPARENT_CHUNK;

fn append(ring: &mut SendRing, pool: &mut Pool, data: &[u8], loan: bool) -> usize {
    if !loan {
        return ring.write(pool, data);
    }
    ring.with_spare::<STREAM_PARTS>(pool, data.len(), |parts| {
        let mut n = 0;
        for part in parts {
            let end = n + part.len();
            part.copy_from_slice(&data[n..end]);
            n = end;
        }
        Ok(n)
    })
    .transpose()
    .unwrap()
    .unwrap_or(0)
}

#[test]
fn full_write_and_loan_each_charge_and_refund_once() {
    let input = pattern(64 << 10, 9);
    let indices = (16 - KEEP_SLOTS) * size_of::<Chunk>();
    let mut operations = [(0, 0); 2];
    for (counts, loan) in operations.iter_mut().zip([false, true]) {
        let budget = MemoryBudget::new(floor(C) + 15 * C + indices);
        let mut pool = Pool::with_limits(15 * C, 16 * C)
            .with_chunk(C)
            .with_budget(Some(budget.clone()))
            .with_index_accounting();
        assert!(pool.admit_floor());
        let mut ring = SendRing::default();
        let charges = CHARGE_CALLS.get();
        assert_eq!(append(&mut ring, &mut pool, &input, loan), input.len());
        counts.0 = CHARGE_CALLS.get() - charges;
        assert_eq!(budget.used(), budget.limit());
        assert!(ring.chunks.iter().flat_map(|c| c.iter()).eq(input.iter()));
        let refunds = budget.release_epoch();
        ring.consume(&mut pool, input.len());
        counts.1 = budget.release_epoch() - refunds;
        assert_eq!(budget.used(), floor(C));
        pool.release_floor();
        assert_eq!(budget.used(), 0);
    }
    assert_eq!(
        operations,
        [(1, 1); 2],
        "write/loan budget calls (charge, refund)"
    );
}

#[test]
fn denied_batch_keeps_the_funded_prefix_and_the_floor() {
    // At four shared chunks the fifth payload fits by itself, but the larger index does not.
    for (free, filled) in [(0, C), (C, 2 * C), (4 * C, 4 * C)] {
        for loan in [false, true] {
            let budget = MemoryBudget::new(floor(C) + free);
            let mut pool = Pool::with_limits(32 * C, 64 * C)
                .with_chunk(C)
                .with_budget(Some(budget.clone()))
                .with_index_accounting();
            assert!(pool.admit_floor());
            let mut ring = SendRing::default();
            assert_eq!(ring.write(&mut pool, b"x"), 1);
            let input = pattern(6 * C, 21);
            assert_eq!(append(&mut ring, &mut pool, &input, loan), filled - 1);
            let mut parts = [&[][..]; 6];
            assert_eq!(
                ring.slices_into(1, filled - 1, &mut parts).concat(),
                input[..filled - 1]
            );
            assert_eq!(budget.used(), floor(C) + filled - C);
            let epoch = budget.release_epoch();
            ring.consume(&mut pool, filled - C);
            assert_eq!(budget.used(), floor(C));
            assert_eq!(budget.release_epoch() - epoch, u64::from(filled > C));
            let epoch = budget.release_epoch();
            ring.consume(&mut pool, C);
            assert_eq!(
                budget.release_epoch(),
                epoch,
                "final ACK refunded the floor"
            );
            pool.release_floor();
            assert_eq!(budget.used(), 0);
        }
    }
}

#[test]
fn short_loan_refunds_only_unused_payload_and_index_growth() {
    let budget = MemoryBudget::new(32 * C);
    let mut pool = Pool::with_limits(32 * C, 64 * C)
        .with_chunk(C)
        .with_budget(Some(budget.clone()))
        .with_index_accounting();
    assert!(pool.admit_floor());
    let mut ring = SendRing::default();
    let before = budget.release_epoch();
    let length = 4 * C + 1;
    let n = ring
        .with_spare::<STREAM_PARTS>(&mut pool, 16 * C, |parts| {
            assert_eq!(parts.len(), 16);
            parts[4][0] = 73;
            Ok(length)
        })
        .unwrap()
        .unwrap();
    assert_eq!(n, length);
    assert_eq!(budget.release_epoch() - before, 1);
    let index_bytes = (8 - KEEP_SLOTS) * size_of::<Chunk>();
    assert_eq!(budget.used(), floor(C) + 4 * C + index_bytes);
    let before = budget.release_epoch();
    ring.consume(&mut pool, length - 1);
    assert_eq!(budget.release_epoch() - before, 1);
    assert_eq!(budget.used(), floor(C) + index_bytes);
    assert_eq!(ring.slices_into(0, 1, &mut [&[][..]; 1])[0], &[73]);
    ring.clear(&mut pool);
    assert_eq!(budget.used(), floor(C));
    drop(pool);
    assert_eq!(budget.used(), 0);
}
