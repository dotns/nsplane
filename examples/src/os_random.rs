//! Random bytes from the operating system.
//!
//! The examples have nothing to fall back on when the system random source fails, so
//! these functions panic then.

/// Fills `dest` with random bytes.
///
/// # Panics
///
/// When the system random source fails.
#[allow(
    clippy::expect_used,
    reason = "INVARIANT: the system random source is available"
)]
pub fn fill(dest: &mut [u8]) {
    getrandom::fill(dest).expect("INVARIANT: the system random source is available");
}

/// A random `u64`.
#[must_use]
pub fn u64() -> u64 {
    let mut bytes = [0; 8];
    fill(&mut bytes);
    u64::from_ne_bytes(bytes)
}
