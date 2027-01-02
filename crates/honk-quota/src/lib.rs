//! Shared byte limits and ownership of capacity charges.

#![forbid(unsafe_code)]

pub mod sizing;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

#[cfg(test)]
thread_local! {
    static CHARGE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static REFUND_ORDER: std::cell::Cell<[usize; 2]> = const { std::cell::Cell::new([0; 2]) };
}

/// A shared limit on outstanding reservations and aggregate commitments.
#[derive(Debug)]
pub struct MemoryBudget {
    limit: usize,
    used: AtomicUsize,
    release_epoch: AtomicU64,
    backing: Option<MemoryReservation>,
}

/// A capacity charge. Keep it until the storage or commitment it funds is released.
#[derive(Debug)]
#[must_use = "the reservation must outlive the storage it funds"]
pub struct MemoryReservation {
    budget: Arc<MemoryBudget>,
    bytes: usize,
}

impl MemoryReservation {
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Reserves additional capacity from the same budget, leaving this charge intact on failure.
    pub fn try_grow(&mut self, additional: usize) -> bool {
        if additional != 0 {
            if !self.budget.try_charge(additional) {
                return false;
            }
            self.bytes += additional;
        }
        true
    }

    /// Refund the excess after a kernel or allocator reports the actual size of a commitment.
    pub fn shrink_to(&mut self, bytes: usize) {
        if bytes < self.bytes {
            self.budget.refund(self.bytes - bytes);
            self.bytes = bytes;
        }
    }

    /// Transfers another live charge from the same budget without refunding either one.
    pub fn absorb(&mut self, mut other: Self) {
        assert!(Arc::ptr_eq(&other.budget, &self.budget));
        self.bytes += std::mem::take(&mut other.bytes);
    }

    /// Includes ancestor budgets backing the reservation, not sibling shares.
    pub fn belongs_to(&self, budget: &Arc<MemoryBudget>) -> bool {
        let mut current = &self.budget;
        loop {
            if Arc::ptr_eq(current, budget) {
                return true;
            }
            let Some(backing) = &current.backing else {
                return false;
            };
            current = &backing.budget;
        }
    }
}

impl Drop for MemoryReservation {
    fn drop(&mut self) {
        self.budget.refund(self.bytes);
    }
}

impl MemoryBudget {
    pub fn new(limit_bytes: usize) -> Arc<MemoryBudget> {
        Arc::new(MemoryBudget {
            limit: limit_bytes,
            used: AtomicUsize::new(0),
            release_epoch: AtomicU64::new(0),
            backing: None,
        })
    }

    /// A fixed share held against this budget until the last child reservation is gone.
    pub fn child(self: &Arc<Self>, bytes: usize) -> Option<Arc<Self>> {
        let overhead = size_of::<Self>() + 2 * size_of::<usize>();
        let limit = bytes.checked_sub(overhead)?;
        Some(Arc::new(Self {
            limit,
            used: AtomicUsize::new(0),
            release_epoch: AtomicU64::new(0),
            backing: Some(self.reserve(bytes)?),
        }))
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Bytes currently charged by all owners.
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    /// Reserves capacity before allocation or publication. Dropping the returned owner refunds it.
    pub fn reserve(self: &Arc<Self>, bytes: usize) -> Option<MemoryReservation> {
        self.try_charge(bytes).then(|| MemoryReservation {
            budget: Arc::clone(self),
            bytes,
        })
    }

    /// A snapshot, not a guarantee that a subsequent reservation will succeed.
    pub fn available(&self) -> usize {
        self.limit.saturating_sub(self.used())
    }

    fn try_charge(&self, bytes: usize) -> bool {
        #[cfg(test)]
        CHARGE_CALLS.set(CHARGE_CALLS.get() + 1);
        self.used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(bytes).filter(|&n| n <= self.limit)
            })
            .is_ok()
    }

    /// Changes on every nonempty refund, so blocked writers can retry.
    pub fn release_epoch(&self) -> u64 {
        self.release_epoch.load(Ordering::Acquire)
    }

    fn refund(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        #[cfg(test)]
        REFUND_ORDER.set([REFUND_ORDER.get()[1], self.limit]);
        let before = self.used.fetch_sub(bytes, Ordering::Relaxed);
        debug_assert!(bytes <= before, "budget refunded more than it holds");
        self.release_epoch.fetch_add(1, Ordering::Release);
    }
}

/// One balance charged to each configured slot. Declare this after the storage it funds
/// so dropping the owner frees the storage before returning credit.
#[must_use = "the account must outlive the storage it funds"]
pub struct MemoryAccount<const N: usize> {
    budgets: [Option<Arc<MemoryBudget>>; N],
    bytes: usize,
}

impl<const N: usize> MemoryAccount<N> {
    pub fn new(budgets: [Option<Arc<MemoryBudget>>; N]) -> Self {
        Self { budgets, bytes: 0 }
    }

    pub fn budgets(&self) -> &[Option<Arc<MemoryBudget>>; N] {
        &self.budgets
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Charge in slot order. Refusal returns just this attempt's successful prefix.
    pub fn try_grow(&mut self, additional: usize) -> bool {
        if additional == 0 {
            return true;
        }
        let Some(total) = self.bytes.checked_add(additional) else {
            return false;
        };
        for (i, slot) in self.budgets.iter().enumerate() {
            if slot.as_ref().is_some_and(|b| !b.try_charge(additional)) {
                Self::refund(&self.budgets[..i], additional);
                return false;
            }
        }
        self.bytes = total;
        true
    }

    /// Return excess credit after learning the actual storage size. Never grow the charge.
    pub fn shrink_to(&mut self, bytes: usize) {
        if bytes < self.bytes {
            self.release(self.bytes - bytes);
        }
    }

    /// Refund in reverse slot order. Releasing more than the balance is a bug.
    pub fn release(&mut self, bytes: usize) {
        self.bytes = self.bytes.checked_sub(bytes).expect("account over-release");
        Self::refund(&self.budgets, bytes);
    }

    fn refund(slots: &[Option<Arc<MemoryBudget>>], bytes: usize) {
        for budget in slots.iter().rev().flatten() {
            budget.refund(bytes);
        }
    }
}

impl<const N: usize> Drop for MemoryAccount<N> {
    fn drop(&mut self) {
        self.release(self.bytes);
    }
}

/// A root charge and an optional simultaneous ceiling, retained as one owner.
pub type MemoryCharge = MemoryAccount<2>;

/// Check the ceiling first so a local refusal never consumes shared capacity.
#[must_use]
pub fn reserve_with_cap(
    budget: &Arc<MemoryBudget>,
    cap: Option<&Arc<MemoryBudget>>,
    bytes: usize,
) -> Option<MemoryCharge> {
    let mut charge = MemoryAccount::new([cap.cloned(), Some(Arc::clone(budget))]);
    charge.try_grow(bytes).then_some(charge)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_payload_retains_its_exact_root_grant() {
        let root = MemoryBudget::new(8192);
        let child = root.child(4096).unwrap();
        let other = root.child(4096).unwrap();
        let payload = child.reserve(child.limit()).unwrap();
        assert!(payload.belongs_to(&root));
        assert!(!payload.belongs_to(&other));
        assert!(child.reserve(1).is_none());
        assert!(root.reserve(1).is_none());
        drop((child, other));
        assert_eq!(root.used(), 4096);
        drop(payload);
        assert_eq!(root.used(), 0);
    }

    #[test]
    fn charges_are_atomic_and_refund_in_reverse_order() {
        let root = MemoryBudget::new(6);
        let cap = MemoryBudget::new(8);
        let charge = |n| reserve_with_cap(&root, Some(&cap), n);
        let balances = || (root.used(), cap.used());
        CHARGE_CALLS.set(0);
        assert!(charge(9).is_none());
        assert_eq!(CHARGE_CALLS.get(), 1);
        let mut held = charge(5).unwrap();
        assert!(charge(2).is_none());
        assert_eq!(balances(), (5, 5));
        assert_eq!((root.release_epoch(), cap.release_epoch()), (0, 1));
        assert_eq!(CHARGE_CALLS.get(), 5);
        assert!(held.try_grow(1));
        assert!(!held.try_grow(1));
        CHARGE_CALLS.set(0);
        let mut empty = charge(0).unwrap();
        assert!(held.try_grow(0));
        assert!(!held.try_grow(usize::MAX));
        assert_eq!(CHARGE_CALLS.get(), 0);
        assert_eq!(balances(), (6, 6));
        held.shrink_to(4);
        assert_eq!(balances(), (4, 4));
        assert_eq!(REFUND_ORDER.replace([0; 2]), [6, 8]);
        drop(held);
        assert_eq!(REFUND_ORDER.get(), [6, 8]);
        assert_eq!(balances(), (0, 0));
        assert!(empty.try_grow(2));
        assert_eq!(balances(), (2, 2));
    }
    #[test]
    fn account_and_reservation_limits() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let b = MemoryBudget::new(8);
        let mut r = b.reserve(3).unwrap();
        assert!(!r.try_grow(6));
        assert_eq!((r.bytes(), b.used()), (3, 3));
        r.absorb(b.reserve(5).unwrap());
        assert_eq!((r.bytes(), b.used(), b.release_epoch()), (8, 8, 0));
        drop(r);
        assert_eq!((b.used(), b.release_epoch()), (0, 1));
        for slots in [[Some(b.clone()), None], [None, Some(b.clone())]] {
            let mut a = MemoryAccount::new(slots);
            CHARGE_CALLS.set(0);
            assert!(a.try_grow(8));
            assert_eq!(CHARGE_CALLS.get(), 1);
            assert!(catch_unwind(AssertUnwindSafe(|| a.release(9))).is_err());
            assert_eq!((a.bytes(), b.used()), (8, 8));
            a.release(4);
            assert_eq!(b.used(), 4);
        }
        let mut local = MemoryAccount::new([None]);
        assert!(local.try_grow(usize::MAX) && !local.try_grow(1));
    }
}
