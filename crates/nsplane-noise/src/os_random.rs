//! Random bytes from the operating system.
//!
//! A failing system random source leaves no safe way to go on: keys and cookie secrets
//! would be predictable. These functions panic then, as the generator used before did.

/// Fills `dest` with random bytes.
#[allow(
    clippy::expect_used,
    reason = "INVARIANT: the system random source is available"
)]
pub(crate) fn fill(dest: &mut [u8]) {
    getrandom::fill(dest).expect("INVARIANT: the system random source is available");
}

/// A random `u32`.
pub(crate) fn u32() -> u32 {
    let mut bytes = [0; 4];
    fill(&mut bytes);
    u32::from_ne_bytes(bytes)
}
