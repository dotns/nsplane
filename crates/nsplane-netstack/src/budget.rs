//! Shared admission and growth budget for TCP socket rings.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A TCP ring budget shared by all stacks configured with this handle.
#[derive(Debug)]
pub struct TcpMemoryBudget {
    limit: usize,
    admission_reserve: usize,
    used: AtomicUsize,
    peak: AtomicUsize,
}

impl TcpMemoryBudget {
    /// Create a shared byte budget. Only initial rings may use the admission reserve.
    /// Returns `InvalidInput` when the total is zero or the reserve exceeds it.
    pub fn new(limit: usize, admission_reserve: usize) -> io::Result<Arc<Self>> {
        if limit == 0 || admission_reserve > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TCP memory budget",
            ));
        }
        Ok(Arc::new(Self {
            limit,
            admission_reserve,
            used: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
        }))
    }

    /// Total ring capacity allowed across all participating stacks.
    pub const fn limit(&self) -> usize {
        self.limit
    }

    /// Currently charged ring bytes, including active reservations.
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    /// Peak charged ring bytes across all participating stacks.
    pub fn peak(&self) -> usize {
        self.peak.load(Ordering::Relaxed)
    }

    pub(crate) const fn growth_limit(&self) -> usize {
        self.limit - self.admission_reserve
    }

    pub(crate) fn reserve(&self, bytes: usize, limit: usize) -> bool {
        let found = self
            .used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(bytes).filter(|&total| total <= limit)
            });
        if let Ok(before) = found {
            self.peak.fetch_max(before + bytes, Ordering::Relaxed);
        }
        found.is_ok()
    }

    pub(crate) fn release(&self, bytes: usize) {
        self.used.fetch_sub(bytes, Ordering::Relaxed);
    }
}
