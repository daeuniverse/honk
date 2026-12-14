use super::*;
use honk_netstack::MemoryReservation;
use std::ops::Range;

pub(super) const INITIAL_BATCH: usize = 256;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HoldSweepOutcome {
    pub removed: usize,
    pub scanned: usize,
    pub complete: bool,
    pub live_entries: Option<usize>,
}

#[derive(Default)]
pub(super) struct Cursor<K, V> {
    bucket: u32,
    next_probe_ns: u64,
    pending: Range<usize>,
    pass_rows: usize,
    pass_removed: usize,
    keys: Box<[K]>,
    values: Box<[V]>,
    _memory: Option<MemoryReservation>,
}

impl<K: Copy + Default, V: Copy + Default> Cursor<K, V> {
    pub(super) fn prepare(&mut self, budget: &Arc<MemoryBudget>) -> io::Result<()> {
        if self.keys.is_empty() {
            self.resize(INITIAL_BATCH, budget)?;
        }
        Ok(())
    }

    pub(super) fn resize(&mut self, len: usize, budget: &Arc<MemoryBudget>) -> io::Result<()> {
        let bytes = len
            .checked_mul(size_of::<K>() + size_of::<V>())
            .ok_or_else(|| invalid_data("gateway batch scan size overflow"))?;
        let memory = budget.reserve(bytes).ok_or_else(|| {
            io::Error::new(io::ErrorKind::OutOfMemory, "gateway flow batch memory")
        })?;
        fn array<T: Copy + Default>(len: usize) -> io::Result<Box<[T]>> {
            let mut items = Vec::new();
            items.try_reserve_exact(len).map_err(io::Error::other)?;
            items.resize(len, T::default());
            Ok(items.into_boxed_slice())
        }
        let keys = array(len)?;
        let values = array(len)?;
        self.keys = keys;
        self.values = values;
        self._memory = Some(memory);
        Ok(())
    }

    pub(super) fn reset_pass(&mut self) {
        self.bucket = 0;
        self.pending = 0..0;
        self.pass_rows = 0;
        self.pass_removed = 0;
    }

    pub(super) fn turn(
        &mut self,
        fd: BorrowedFd<'_>,
        entries: u32,
        budget: &Arc<MemoryBudget>,
        remaining: usize,
        empty_probe: Option<(u64, u64)>,
        visit: impl FnMut(&K, V) -> io::Result<bool>,
    ) -> io::Result<(usize, bool)> {
        let outcome = self.turn_sweep(fd, entries, budget, remaining, empty_probe, visit)?;
        Ok((outcome.removed, outcome.complete))
    }

    pub(super) fn turn_sweep(
        &mut self,
        fd: BorrowedFd<'_>,
        entries: u32,
        budget: &Arc<MemoryBudget>,
        remaining: usize,
        empty_probe: Option<(u64, u64)>,
        visit: impl FnMut(&K, V) -> io::Result<bool>,
    ) -> io::Result<HoldSweepOutcome> {
        self.turn_with(
            entries,
            budget,
            remaining,
            empty_probe,
            |cursor, keys, values| lookup_hash_batch(fd, entries, cursor, keys, values),
            visit,
        )
    }

    fn turn_with(
        &mut self,
        entries: u32,
        budget: &Arc<MemoryBudget>,
        mut remaining: usize,
        empty_probe: Option<(u64, u64)>,
        mut lookup: impl FnMut(u32, &mut [K], &mut [V]) -> io::Result<HashBatch>,
        mut visit: impl FnMut(&K, V) -> io::Result<bool>,
    ) -> io::Result<HoldSweepOutcome> {
        if empty_probe.is_some_and(|(now, _)| now < self.next_probe_ns) {
            return Ok(HoldSweepOutcome {
                removed: 0,
                scanned: 0,
                complete: true,
                live_entries: None,
            });
        }
        self.prepare(budget)?;
        let mut batch = INITIAL_BATCH.min(entries as usize);
        let mut removed = 0;
        let mut scanned = 0;
        loop {
            while remaining != 0 && !self.pending.is_empty() {
                let i = self.pending.start;
                let deleted = visit(&self.keys[i], self.values[i])?;
                self.pending.start += 1;
                remaining -= 1;
                scanned += 1;
                self.pass_rows += 1;
                if deleted {
                    removed += 1;
                    self.pass_removed += 1;
                }
            }
            if self.pending.is_empty() && self.bucket == entries {
                // Even an empty table is visited at most once this turn.
                let live_entries = self.pass_rows.saturating_sub(self.pass_removed);
                self.reset_pass();
                return Ok(HoldSweepOutcome {
                    removed,
                    scanned,
                    complete: true,
                    live_entries: Some(live_entries),
                });
            }
            if remaining == 0 {
                return Ok(HoldSweepOutcome {
                    removed,
                    scanned,
                    complete: false,
                    live_entries: None,
                });
            }
            match lookup(
                self.bucket,
                &mut self.keys[..batch],
                &mut self.values[..batch],
            )? {
                HashBatch::Rows { count, next } => {
                    // No newly-created row can yet meet this table's retirement age.
                    if self.bucket == 0
                        && count == 0
                        && next == entries
                        && let Some((now, idle)) = empty_probe
                    {
                        self.next_probe_ns = now.saturating_add(idle);
                    }
                    self.bucket = next;
                    self.pending = 0..count;
                    batch = INITIAL_BATCH.min(entries as usize);
                }
                HashBatch::ShortBucket(next) => {
                    // Never split a kernel bucket. Keep its snapshot across turns when it
                    // exceeds the visit budget, and revalidate each candidate before deletion.
                    let grown = (batch * 2).min(entries as usize);
                    if grown <= batch {
                        return Err(invalid_data(
                            "gateway batch scan bucket exceeds map entries",
                        ));
                    }
                    batch = grown;
                    if self.keys.len() < batch {
                        self.resize(batch, budget)?;
                    }
                    self.bucket = next;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_lookup(
        buckets: &[Vec<(u32, u64)>],
    ) -> impl FnMut(u32, &mut [u32], &mut [u64]) -> io::Result<HashBatch> + '_ {
        let entries = buckets.len() as u32;
        move |mut cursor, keys, values| {
            let cap = keys.len();
            let mut count = 0;
            while (cursor as usize) < buckets.len() {
                let rows = &buckets[cursor as usize];
                if rows.len() > cap && count == 0 {
                    return Ok(HashBatch::ShortBucket(cursor));
                }
                if count + rows.len() > cap {
                    return Ok(HashBatch::Rows {
                        count,
                        next: cursor,
                    });
                }
                for &(k, v) in rows {
                    keys[count] = k;
                    values[count] = v;
                    count += 1;
                }
                cursor += 1;
            }
            Ok(HashBatch::Rows {
                count,
                next: entries,
            })
        }
    }

    #[test]
    fn cursor_advances_across_turns_and_reports_exact_live_entries_on_wrap() {
        let budget = MemoryBudget::new(1 << 20);
        let mut cursor = Cursor::<u32, u64>::default();
        let entries = 1024u32;
        let mut buckets: Vec<Vec<(u32, u64)>> = (0..entries).map(|_| Vec::new()).collect();
        for i in 0..500u32 {
            buckets[(i % 16) as usize].push((i, u64::from(i)));
        }
        let mut seen = Vec::new();
        let mut visit = |k: &u32, _v: u64| {
            seen.push(*k);
            Ok((*k).is_multiple_of(5))
        };

        let first = cursor
            .turn_with(
                entries,
                &budget,
                200,
                None,
                fake_lookup(&buckets),
                &mut visit,
            )
            .unwrap();
        assert_eq!(first.scanned, 200);
        assert!(!first.complete);
        assert_eq!(first.live_entries, None);

        let second = cursor
            .turn_with(
                entries,
                &budget,
                200,
                None,
                fake_lookup(&buckets),
                &mut visit,
            )
            .unwrap();
        assert_eq!(second.scanned, 200);
        assert!(!second.complete);
        assert_eq!(second.live_entries, None);

        let third = cursor
            .turn_with(
                entries,
                &budget,
                200,
                None,
                fake_lookup(&buckets),
                &mut visit,
            )
            .unwrap();
        assert_eq!(third.scanned, 100);
        assert!(third.complete);
        let total_removed = first.removed + second.removed + third.removed;
        assert_eq!(total_removed, 100);
        assert_eq!(third.live_entries, Some(400));
        assert_eq!(seen.len(), 500);

        // Next pass starts cleanly from bucket 0 with reset counters.
        let mut next_seen = 0;
        let fourth = cursor
            .turn_with(
                entries,
                &budget,
                1000,
                None,
                fake_lookup(&buckets),
                |_, _| {
                    next_seen += 1;
                    Ok(false)
                },
            )
            .unwrap();
        assert_eq!(
            fourth,
            HoldSweepOutcome {
                removed: 0,
                scanned: 500,
                complete: true,
                live_entries: Some(500),
            }
        );
        assert_eq!(next_seen, 500);
    }

    #[test]
    fn cursor_expands_on_short_bucket_under_budget_and_fails_on_oom() {
        let entries = 1024u32;
        let mut buckets: Vec<Vec<(u32, u64)>> = (0..entries).map(|_| Vec::new()).collect();
        for i in 0..300u32 {
            buckets[0].push((i, 1));
        }
        buckets[5].push((999, 2));

        let tight = MemoryBudget::new(INITIAL_BATCH * (size_of::<u32>() + size_of::<u64>()));
        let mut oom_cursor = Cursor::<u32, u64>::default();
        let err = oom_cursor
            .turn_with(entries, &tight, 512, None, fake_lookup(&buckets), |_, _| {
                Ok(false)
            })
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::OutOfMemory);

        let budget = MemoryBudget::new(1 << 20);
        let mut cursor = Cursor::<u32, u64>::default();
        let turn1 = cursor
            .turn_with(
                entries,
                &budget,
                150,
                None,
                fake_lookup(&buckets),
                |k, _| Ok(*k < 50),
            )
            .unwrap();
        assert_eq!(
            turn1,
            HoldSweepOutcome {
                removed: 50,
                scanned: 150,
                complete: false,
                live_entries: None,
            }
        );
        assert_eq!(cursor.keys.len(), INITIAL_BATCH * 2);

        let turn2 = cursor
            .turn_with(
                entries,
                &budget,
                200,
                None,
                fake_lookup(&buckets),
                |_, _| Ok(false),
            )
            .unwrap();
        assert_eq!(
            turn2,
            HoldSweepOutcome {
                removed: 0,
                scanned: 151,
                complete: true,
                live_entries: Some(251),
            }
        );
        assert_eq!(
            budget.used(),
            INITIAL_BATCH * 2 * (size_of::<u32>() + size_of::<u64>())
        );
    }

    #[test]
    fn cursor_handles_empty_table_probe_and_zero_row_limit() {
        let budget = MemoryBudget::new(1 << 20);
        let mut cursor = Cursor::<u32, u64>::default();
        let empty: Vec<Vec<(u32, u64)>> = vec![Vec::new(); 4];

        let zero = cursor
            .turn_with(4, &budget, 0, None, fake_lookup(&empty), |_, _| Ok(false))
            .unwrap();
        assert_eq!(
            zero,
            HoldSweepOutcome {
                removed: 0,
                scanned: 0,
                complete: false,
                live_entries: None,
            }
        );

        let probed = cursor
            .turn_with(
                4,
                &budget,
                64,
                Some((100, 50)),
                fake_lookup(&empty),
                |_, _| Ok(false),
            )
            .unwrap();
        assert_eq!(
            probed,
            HoldSweepOutcome {
                removed: 0,
                scanned: 0,
                complete: true,
                live_entries: Some(0),
            }
        );

        let skipped = cursor
            .turn_with(
                4,
                &budget,
                64,
                Some((120, 50)),
                |_, _, _| panic!("empty probe backoff must skip lookup"),
                |_, _| Ok(false),
            )
            .unwrap();
        assert_eq!(
            skipped,
            HoldSweepOutcome {
                removed: 0,
                scanned: 0,
                complete: true,
                live_entries: None,
            }
        );
    }
}
