//! Packet buffers with reserved headroom, a buffer pool, and fixed-size batches.

use std::fmt;
use std::num::NonZeroU64;

use bytes::{Bytes, BytesMut};
use smallvec::SmallVec;

/// Bytes reserved in front of every packet: 16 for the WireGuard data header
/// (`DATA_HEADER_SZ`) plus 16 spare bytes for future transports.
pub const HEADROOM: usize = 32;

/// Bytes sealing needs behind a packet: up to 15 bytes of padding to a multiple of 16 and
/// the 16-byte AEAD tag. A buffer with this much room behind the packet is sealed in place
/// without reallocating.
pub const TAILROOM: usize = 15 + 16;

/// Maximum number of packets in a [`PacketBatch`].
pub const MAX_BATCH: usize = 64;

/// The packet offsets are `u32`, which keeps a [`PacketBuf`] at 56 bytes with its tag: a
/// packet ends at most this many bytes into its buffer.
const MAX_END: usize = u32::MAX as usize;

/// [`HEADROOM`] as a packet offset.
const HEADROOM_OFFSET: u32 = 32;
const _: () = assert!(HEADROOM_OFFSET as usize == HEADROOM);

/// `n` as a packet offset, at most [`MAX_END`].
#[allow(
    clippy::cast_possible_truncation,
    reason = "the value is at most u32::MAX after the check"
)]
const fn to_offset(n: usize) -> u32 {
    if n > MAX_END { u32::MAX } else { n as u32 }
}

/// A requested range does not fit the packet or its headroom.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundsError;

impl fmt::Display for BoundsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("range out of bounds")
    }
}

impl std::error::Error for BoundsError {}

/// An IP packet with reserved headroom in front of it.
///
/// Fresh buffers start with [`HEADROOM`] zeroed bytes of headroom; [`advance`](Self::advance)
/// and [`reserve_front`](Self::reserve_front) move the packet start in O(1).
///
/// A packet also carries two properties of the caller's that never reach the wire: an
/// opaque [`tag`](Self::tag) and the [receipt marker](Self::is_tracked). A new buffer, and
/// every buffer a [`PacketPool`] hands out, has neither. nsplane keeps both wherever it
/// moves a packet into another buffer for the same packet, and clears them where a buffer
/// stops being that packet.
///
/// A packet ends at most `u32::MAX` bytes into its buffer, far beyond any IP packet:
/// [`set_len`](Self::set_len), [`extend_from_slice`](Self::extend_from_slice) and
/// [`PacketPool::get_len`] stop there instead of panicking, and
/// [`from_shared`](Self::from_shared) and [`reserve_front`](Self::reserve_front) refuse a
/// range past it.
///
/// Invariant: `start <= end <= buf.len()` and `end <= u32::MAX`; bytes `[0, start)` are
/// headroom, bytes `[start, end)` are the packet, and bytes `[end, buf.len())` are initialized
/// bytes a pooled buffer kept from earlier use, so growing over them needs no zero-fill.
#[derive(Debug)]
pub struct PacketBuf {
    buf: BytesMut,
    start: u32,
    end: u32,
    /// The caller's tag; see [`tag`](Self::tag).
    tag: Option<NonZeroU64>,
    /// Created by [`from_shared`](Self::from_shared); never returned to a [`PacketPool`].
    shared: bool,
    /// The receipt marker; see [`is_tracked`](Self::is_tracked).
    tracked: bool,
    explicit: bool,
}

impl Clone for PacketBuf {
    /// Copies the packet and its tag; the clone is never tracked.
    fn clone(&self) -> Self {
        Self {
            buf: self.buf.clone(),
            start: self.start,
            end: self.end,
            tag: self.tag,
            shared: self.shared,
            tracked: false,
            explicit: false,
        }
    }
}

impl PacketBuf {
    /// Creates an empty packet able to hold `capacity` bytes without reallocating.
    pub fn with_capacity(capacity: usize) -> Self {
        Self::from_storage(BytesMut::with_capacity(HEADROOM + capacity))
    }

    /// Creates a packet holding a copy of `packet`.
    pub fn from_packet(packet: &[u8]) -> Self {
        let mut buf = Self::with_capacity(packet.len());
        buf.extend_from_slice(packet);
        buf
    }

    /// Wraps an allocation as an empty packet behind zeroed headroom; bytes the allocation
    /// already initialized behind the headroom are kept for [`set_len`](Self::set_len).
    fn from_storage(mut buf: BytesMut) -> Self {
        if buf.len() < HEADROOM {
            buf.resize(HEADROOM, 0);
        }
        buf[..HEADROOM].fill(0);
        Self {
            buf,
            start: HEADROOM_OFFSET,
            end: HEADROOM_OFFSET,
            tag: None,
            shared: false,
            tracked: false,
            explicit: false,
        }
    }

    /// A packet that is `buf[offset..offset + len]` of a buffer that may share its
    /// allocation with others (e.g. one split of a GRO read), without copying.
    ///
    /// No headroom is guaranteed: [`headroom()`](Self::headroom) is `offset`, and bytes
    /// after `offset + len` are truncated away. Opening (decrypting in place; the output
    /// only shrinks) works directly; sealing in place needs headroom the caller must check
    /// with [`headroom()`](Self::headroom). A [`PacketPool`] drops such buffers instead of
    /// pooling them, so they never pin the larger shared allocation.
    ///
    /// # Errors
    ///
    /// Returns [`BoundsError`] if `offset + len` overflows or exceeds `buf.len()` or
    /// `u32::MAX`.
    pub fn from_shared(mut buf: BytesMut, offset: usize, len: usize) -> Result<Self, BoundsError> {
        let end = offset.checked_add(len).ok_or(BoundsError)?;
        if end > buf.len() || end > MAX_END {
            return Err(BoundsError);
        }
        buf.truncate(end);
        Ok(Self {
            buf,
            start: to_offset(offset),
            end: to_offset(end),
            tag: None,
            shared: true,
            tracked: false,
            explicit: false,
        })
    }

    /// The caller's tag, or `None`.
    ///
    /// nsplane never interprets it and never writes it to the wire: transports and sinks
    /// see the [`as_packet`](Self::as_packet) bytes only. It moves with the buffer through
    /// every queue, batch and filter, and is copied wherever nsplane moves the packet into
    /// a new buffer: a buffer grown or laid out for sealing, a translated packet, each
    /// fragment of a split packet, a reassembled datagram whose fragments all carried it
    /// ([`Reassembler::push_tagged`](crate::reassembly::Reassembler::push_tagged)). New
    /// buffers, pooled ones and buffers handed back for recycling carry none.
    pub const fn tag(&self) -> Option<NonZeroU64> {
        self.tag
    }

    /// Sets or clears the tag.
    pub const fn set_tag(&mut self, tag: Option<NonZeroU64>) {
        self.tag = tag;
    }

    /// Returns the tag and clears it.
    pub const fn take_tag(&mut self) -> Option<NonZeroU64> {
        self.tag.take()
    }

    /// Whether the packet is tracked: the receipt marker, a property of the caller's that
    /// takes no bits of the [`tag`](Self::tag).
    ///
    /// Clones, new, pooled and recycled buffers are never tracked. The marker moves with the
    /// buffer and with the copies nsplane makes of the same packet, never to the fragments of
    /// a split packet. The engine clears it on every packet it takes in (from its source, the
    /// inject calls and its plaintext ingress) and on every packet it hands out.
    pub const fn is_tracked(&self) -> bool {
        self.tracked
    }

    /// Marks or unmarks the packet; see [`is_tracked`](Self::is_tracked).
    pub const fn set_tracked(&mut self, tracked: bool) {
        self.tracked = tracked;
        self.explicit = false;
    }

    /// Whether the tracked tag belongs to the explicit receipt namespace.
    #[doc(hidden)]
    pub const fn is_explicitly_tracked(&self) -> bool {
        self.explicit
    }

    /// Marks this packet with an explicit receipt index.
    #[doc(hidden)]
    pub const fn set_explicitly_tracked(&mut self) {
        self.tracked = true;
        self.explicit = true;
    }

    /// The packet bytes.
    pub fn as_packet(&self) -> &[u8] {
        &self.buf[self.start as usize..self.end as usize]
    }

    /// The packet bytes, mutably.
    pub fn as_packet_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.start as usize..self.end as usize]
    }

    /// The headroom followed by the packet; `headroom() + len()` bytes.
    pub fn with_headroom_mut(&mut self) -> &mut [u8] {
        &mut self.buf[..self.end as usize]
    }

    /// Packet length in bytes.
    pub const fn len(&self) -> usize {
        (self.end - self.start) as usize
    }

    /// Bytes in front of the packet.
    pub const fn headroom(&self) -> usize {
        self.start as usize
    }

    /// Drops the first `n` packet bytes by moving the packet start forward, without
    /// copying: the headroom grows by `n` and the packet shrinks by `n`.
    ///
    /// # Errors
    ///
    /// Returns [`BoundsError`] if `n > len()`; the packet is left unchanged.
    pub const fn advance(&mut self, n: usize) -> Result<(), BoundsError> {
        if n > self.len() {
            return Err(BoundsError);
        }
        // At most `len()`, which fits.
        self.start += to_offset(n);
        Ok(())
    }

    /// Grows the packet at the front by `n` bytes taken from the headroom, without
    /// copying; the exposed bytes keep whatever they held.
    ///
    /// # Errors
    ///
    /// Returns [`BoundsError`] if `n > headroom()`; the packet is left unchanged.
    pub fn reserve_front(&mut self, n: usize) -> Result<(), BoundsError> {
        let n = u32::try_from(n).map_err(|_| BoundsError)?;
        self.start = self.start.checked_sub(n).ok_or(BoundsError)?;
        Ok(())
    }

    /// Whether the packet is empty.
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Packet bytes that fit without reallocating.
    pub fn capacity(&self) -> usize {
        self.buf.capacity() - self.start as usize
    }

    /// Resizes the packet; shrinking truncates.
    ///
    /// Growing exposes the bytes the buffer already initialized (unspecified: a buffer
    /// reused by a [`PacketPool`] keeps what it held) and zero-fills only the bytes it
    /// never initialized, so the new bytes are to be written before they are read. The
    /// packet ends at most `u32::MAX` bytes into the buffer.
    pub fn set_len(&mut self, len: usize) {
        let end = to_offset((self.start as usize).saturating_add(len));
        if end as usize > self.buf.len() {
            self.buf.resize(end as usize, 0);
        }
        self.end = end;
    }

    /// Appends `bytes` to the packet without zero-filling first; the headroom is kept.
    ///
    /// Reallocates only if the packet grows past [`capacity`](Self::capacity). Appends no
    /// bytes past `u32::MAX` bytes into the buffer.
    pub fn extend_from_slice(&mut self, bytes: &[u8]) {
        let end = self.end as usize;
        let bytes = bytes.get(..MAX_END - end).unwrap_or(bytes);
        // Overwrite the initialized bytes behind the packet, then append the rest.
        let kept = (self.buf.len() - end).min(bytes.len());
        let (over, rest) = bytes.split_at(kept);
        self.buf[end..end + kept].copy_from_slice(over);
        self.buf.extend_from_slice(rest);
        // Within `MAX_END`, so it fits.
        self.end += to_offset(bytes.len());
    }

    /// The packet bytes without the headroom, without copying; the tag and the marker are
    /// dropped.
    pub fn into_bytes(self) -> BytesMut {
        let mut buf = self.buf;
        buf.truncate(self.end as usize);
        buf.split_off(self.start as usize)
    }

    /// The packet bytes as immutable [`Bytes`], without copying; the tag and the marker are
    /// dropped.
    pub fn freeze(self) -> Bytes {
        self.into_bytes().freeze()
    }
}

/// A single-owner pool that reuses packet allocations.
#[derive(Debug, Default)]
pub struct PacketPool {
    free: Vec<BytesMut>,
    max_free: usize,
}

impl PacketPool {
    /// Creates a pool that keeps at most `max_free` idle buffers.
    pub const fn new(max_free: usize) -> Self {
        Self {
            free: Vec::new(),
            max_free,
        }
    }

    /// Returns an empty packet with `capacity() >= capacity`, reusing an idle buffer if any.
    ///
    /// A reused buffer keeps the bytes it already initialized behind the packet, so a later
    /// [`PacketBuf::set_len`] zero-fills only the bytes it never initialized.
    pub fn get(&mut self, capacity: usize) -> PacketBuf {
        let needed = HEADROOM + capacity;
        let storage = self.free.pop().map_or_else(
            || BytesMut::with_capacity(needed),
            |mut buf| {
                // `reserve` counts from the initialized length, which is kept.
                buf.reserve(needed.saturating_sub(buf.len()));
                buf
            },
        );
        PacketBuf::from_storage(storage)
    }

    /// Returns a packet of `len` bytes, reusing an idle buffer if any.
    ///
    /// The packet bytes are unspecified: a reused buffer keeps the bytes it already held
    /// and zero-fills only the bytes it never initialized, so getting the same length again
    /// writes nothing. Use it for a buffer that is written to before it is read, e.g. one a
    /// handshake message is formatted into. The packet ends at most `u32::MAX` bytes into
    /// the buffer.
    pub fn get_len(&mut self, len: usize) -> PacketBuf {
        let end = to_offset(HEADROOM.saturating_add(len));
        let needed = end as usize;
        let mut buf = self
            .free
            .pop()
            .unwrap_or_else(|| BytesMut::with_capacity(needed));
        // Shrinking truncates, growing zero-fills only the new bytes.
        buf.resize(needed, 0);
        PacketBuf {
            buf,
            start: HEADROOM_OFFSET,
            end,
            tag: None,
            shared: false,
            tracked: false,
            explicit: false,
        }
    }

    /// Returns a buffer to the pool, or drops it if the pool already holds `max_free`.
    ///
    /// Buffers created by [`PacketBuf::from_shared`] are always dropped. A pooled buffer keeps
    /// its bytes for [`get`](Self::get) and [`get_len`](Self::get_len).
    pub fn put(&mut self, buf: PacketBuf) {
        if !buf.shared && self.free.len() < self.max_free {
            self.free.push(buf.buf);
        }
    }

    /// Number of idle buffers held by the pool.
    pub const fn free_len(&self) -> usize {
        self.free.len()
    }
}

/// Up to [`MAX_BATCH`] packets, stored inline.
#[derive(Debug, Default)]
pub struct PacketBatch {
    packets: SmallVec<[PacketBuf; MAX_BATCH]>,
}

impl PacketBatch {
    /// Creates an empty batch.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a packet, or hands it back if the batch is full.
    pub fn push(&mut self, packet: PacketBuf) -> Result<(), PacketBuf> {
        if self.is_full() {
            return Err(packet);
        }
        self.packets.push(packet);
        Ok(())
    }

    /// Number of packets in the batch.
    pub fn len(&self) -> usize {
        self.packets.len()
    }

    /// Whether the batch holds no packets.
    pub fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    /// Whether the batch holds [`MAX_BATCH`] packets.
    pub fn is_full(&self) -> bool {
        self.packets.len() == MAX_BATCH
    }

    /// Removes all packets.
    pub fn clear(&mut self) {
        self.packets.clear();
    }

    /// Iterates over the packets in push order.
    pub fn iter(&self) -> impl Iterator<Item = &PacketBuf> {
        self.packets.iter()
    }

    /// Iterates mutably over the packets in push order.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut PacketBuf> {
        self.packets.iter_mut()
    }

    /// Removes and yields all packets in push order.
    pub fn drain(&mut self) -> impl Iterator<Item = PacketBuf> + '_ {
        self.packets.drain(..)
    }
}

impl IntoIterator for PacketBatch {
    type Item = PacketBuf;
    type IntoIter = smallvec::IntoIter<[PacketBuf; MAX_BATCH]>;

    fn into_iter(self) -> Self::IntoIter {
        self.packets.into_iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headroom_precedes_packet() {
        let packet = [1u8, 2, 3, 4, 5];
        let mut buf = PacketBuf::from_packet(&packet);
        let sealer = buf.with_headroom_mut();
        assert_eq!(sealer.len(), HEADROOM + packet.len());
        assert_eq!(&sealer[HEADROOM..], packet);
        sealer[..HEADROOM].fill(0xAA);
        assert_eq!(buf.as_packet(), packet);
        assert_eq!(buf.len(), packet.len());
    }

    #[test]
    fn as_packet_mut_writes_packet() {
        let mut buf = PacketBuf::from_packet(&[0; 4]);
        buf.as_packet_mut()[1] = 9;
        assert_eq!(buf.as_packet(), [0, 9, 0, 0]);
        assert_eq!(buf.with_headroom_mut()[HEADROOM + 1], 9);
    }

    #[test]
    fn set_len_grows_and_shrinks() {
        let mut buf = PacketBuf::from_packet(&[7, 7]);
        buf.set_len(5);
        assert_eq!(buf.as_packet(), [7, 7, 0, 0, 0]);
        buf.set_len(1);
        assert_eq!(buf.as_packet(), [7]);
        buf.set_len(0);
        assert!(buf.is_empty());
        assert_eq!(buf.with_headroom_mut().len(), HEADROOM);
    }

    #[test]
    fn with_capacity_is_empty() {
        let buf = PacketBuf::with_capacity(1500);
        assert_eq!(buf.len(), 0);
        assert!(buf.is_empty());
        assert!(buf.capacity() >= 1500);
    }

    #[test]
    fn freeze_and_into_bytes_yield_packet() {
        let packet = b"hello packet";
        assert_eq!(&PacketBuf::from_packet(packet).freeze()[..], packet);
        assert_eq!(&PacketBuf::from_packet(packet).into_bytes()[..], packet);
        assert!(PacketBuf::with_capacity(8).freeze().is_empty());
    }

    #[test]
    fn pool_reuses_allocation() {
        let mut pool = PacketPool::new(4);
        let mut buf = pool.get(1500);
        let ptr = buf.with_headroom_mut().as_ptr();
        let capacity = buf.capacity();
        buf.set_len(100);
        pool.put(buf);
        assert_eq!(pool.free_len(), 1);

        let mut buf = pool.get(1500);
        assert_eq!(pool.free_len(), 0);
        assert_eq!(buf.with_headroom_mut().as_ptr(), ptr);
        assert_eq!(buf.capacity(), capacity);
        assert!(buf.is_empty());
    }

    #[test]
    fn pool_drops_beyond_max_free() {
        let mut pool = PacketPool::new(2);
        for _ in 0..3 {
            pool.put(PacketBuf::with_capacity(16));
        }
        assert_eq!(pool.free_len(), 2);

        let mut empty = PacketPool::default();
        empty.put(PacketBuf::with_capacity(16));
        assert_eq!(empty.free_len(), 0);
    }

    #[test]
    fn pool_grows_small_buffer() {
        let mut pool = PacketPool::new(1);
        pool.put(PacketBuf::with_capacity(16));
        let buf = pool.get(9000);
        assert!(buf.capacity() >= 9000);
        assert!(buf.is_empty());
        assert_eq!(pool.free_len(), 0);
    }

    #[test]
    fn pool_allocates_when_empty() {
        let mut pool = PacketPool::new(1);
        let buf = pool.get(1500);
        assert!(buf.capacity() >= 1500);
        assert!(buf.is_empty());
    }

    #[test]
    fn advance_and_reserve_front_round_trip() {
        let packet = [1u8, 2, 3, 4, 5, 6];
        let mut buf = PacketBuf::from_packet(&packet);
        assert_eq!(buf.headroom(), HEADROOM);
        let ptr = buf.as_packet().as_ptr();

        buf.advance(2).unwrap();
        assert_eq!(buf.as_packet(), [3, 4, 5, 6]);
        assert_eq!(buf.len(), 4);
        assert_eq!(buf.headroom(), HEADROOM + 2);
        assert_eq!(buf.as_packet().as_ptr(), ptr.wrapping_add(2));

        buf.reserve_front(2).unwrap();
        assert_eq!(buf.as_packet(), packet);
        assert_eq!(buf.headroom(), HEADROOM);
        assert_eq!(buf.as_packet().as_ptr(), ptr);

        buf.reserve_front(HEADROOM).unwrap();
        assert_eq!(buf.headroom(), 0);
        assert_eq!(buf.len(), HEADROOM + packet.len());
        assert_eq!(&buf.as_packet()[HEADROOM..], packet);
        assert_eq!(buf.as_packet().as_ptr(), ptr.wrapping_sub(HEADROOM));
    }

    #[test]
    fn advance_whole_packet_is_empty() {
        let mut buf = PacketBuf::from_packet(&[1, 2, 3]);
        buf.advance(3).unwrap();
        assert!(buf.is_empty());
        assert_eq!(buf.headroom(), HEADROOM + 3);
    }

    #[test]
    fn advance_beyond_len_fails_unchanged() {
        let mut buf = PacketBuf::from_packet(&[1, 2, 3]);
        assert_eq!(buf.advance(4), Err(BoundsError));
        assert_eq!(buf.as_packet(), [1, 2, 3]);
        assert_eq!(buf.headroom(), HEADROOM);
    }

    #[test]
    fn reserve_front_beyond_headroom_fails_unchanged() {
        let mut buf = PacketBuf::from_packet(&[1]);
        assert_eq!(buf.reserve_front(HEADROOM + 1), Err(BoundsError));
        assert_eq!(buf.as_packet(), [1]);
        assert_eq!(buf.headroom(), HEADROOM);
        assert_eq!(BoundsError.to_string(), "range out of bounds");
    }

    #[test]
    fn set_len_into_bytes_freeze_after_advance() {
        let mut buf = PacketBuf::from_packet(&[1, 2, 3, 4]);
        buf.advance(1).unwrap();
        assert!(buf.capacity() >= 3);
        buf.set_len(5);
        assert_eq!(buf.as_packet(), [2, 3, 4, 0, 0]);
        buf.set_len(2);
        assert_eq!(buf.as_packet(), [2, 3]);
        assert_eq!(buf.with_headroom_mut().len(), buf.headroom() + buf.len());
        assert_eq!(&buf.clone().into_bytes()[..], [2, 3]);
        assert_eq!(&buf.freeze()[..], [2, 3]);
    }

    #[test]
    fn with_headroom_mut_after_advance() {
        let mut buf = PacketBuf::from_packet(&[1, 2, 3, 4]);
        buf.advance(3).unwrap();
        let headroom = buf.headroom();
        let whole = buf.with_headroom_mut();
        assert_eq!(whole.len(), headroom + 1);
        assert_eq!(&whole[HEADROOM..], [1, 2, 3, 4]);
    }

    #[test]
    fn from_shared_shares_allocation() {
        let mut whole = BytesMut::with_capacity(64);
        whole.extend(0..64u8);
        let base = whole.as_ptr();
        let first = whole.split_to(40);

        let buf = PacketBuf::from_shared(first, 8, 16).unwrap();
        assert_eq!(buf.headroom(), 8);
        assert_eq!(buf.len(), 16);
        assert_eq!(buf.as_packet(), (8..24u8).collect::<Vec<_>>());
        assert_eq!(buf.as_packet().as_ptr(), base.wrapping_add(8));
        assert_eq!(&buf.freeze()[..], (8..24u8).collect::<Vec<_>>());

        let mut second = PacketBuf::from_shared(whole, 0, 10).unwrap();
        assert_eq!(second.headroom(), 0);
        assert_eq!(second.as_packet(), (40..50u8).collect::<Vec<_>>());
        assert_eq!(second.as_packet().as_ptr(), base.wrapping_add(40));
        assert_eq!(second.with_headroom_mut().len(), 10);
    }

    #[test]
    fn from_shared_out_of_bounds_fails() {
        let mut whole = BytesMut::new();
        whole.extend_from_slice(&[0; 8]);
        assert!(PacketBuf::from_shared(whole.clone(), 4, 4).is_ok());
        assert_eq!(
            PacketBuf::from_shared(whole.clone(), 4, 5).unwrap_err(),
            BoundsError
        );
        assert_eq!(
            PacketBuf::from_shared(whole.clone(), usize::MAX, 1).unwrap_err(),
            BoundsError
        );
        assert_eq!(
            PacketBuf::from_shared(whole, 1, usize::MAX).unwrap_err(),
            BoundsError
        );
    }

    #[test]
    fn pool_drops_shared_and_reuses_normal() {
        let mut pool = PacketPool::new(4);
        let mut whole = BytesMut::new();
        whole.extend_from_slice(&[0; 64]);
        pool.put(PacketBuf::from_shared(whole, 0, 64).unwrap());
        assert_eq!(pool.free_len(), 0);

        let mut buf = pool.get(1500);
        let ptr = buf.with_headroom_mut().as_ptr();
        buf.set_len(10);
        buf.advance(4).unwrap();
        pool.put(buf);
        assert_eq!(pool.free_len(), 1);

        let mut buf = pool.get(1500);
        assert_eq!(buf.headroom(), HEADROOM);
        assert!(buf.is_empty());
        assert_eq!(buf.with_headroom_mut(), [0; HEADROOM]);
        assert_eq!(buf.with_headroom_mut().as_ptr(), ptr);
    }

    #[test]
    fn get_len_keeps_initialized_bytes() {
        let mut pool = PacketPool::new(1);
        let mut buf = pool.get_len(100);
        assert_eq!(buf.len(), 100);
        assert_eq!(buf.headroom(), HEADROOM);
        assert!(buf.as_packet().iter().all(|&b| b == 0));
        let ptr = buf.as_packet().as_ptr();
        buf.as_packet_mut().fill(7);
        buf.advance(10).unwrap();
        pool.put(buf);

        // Same allocation, packet start reset, old bytes kept.
        let buf = pool.get_len(50);
        assert_eq!(buf.as_packet().as_ptr(), ptr);
        assert_eq!(buf.headroom(), HEADROOM);
        assert_eq!(buf.as_packet(), [7; 50]);
        pool.put(buf);

        // Truncated bytes count as never initialized: growing zero-fills them.
        let buf = pool.get_len(60);
        assert_eq!(&buf.as_packet()[..50], [7; 50]);
        assert_eq!(&buf.as_packet()[50..], [0; 10]);
        pool.put(buf);

        // `get` still hands out an empty packet with zeroed headroom.
        let mut buf = pool.get(16);
        assert!(buf.is_empty());
        assert_eq!(buf.with_headroom_mut(), [0; HEADROOM]);
        assert_eq!(pool.free_len(), 0);
    }

    #[test]
    fn get_len_drops_shared_and_allocates_when_empty() {
        let mut pool = PacketPool::new(2);
        let mut whole = BytesMut::new();
        whole.extend_from_slice(&[0; 64]);
        pool.put(PacketBuf::from_shared(whole, 0, 64).unwrap());
        assert_eq!(pool.free_len(), 0);

        let buf = pool.get_len(2048);
        assert_eq!(buf.len(), 2048);
        assert!(buf.capacity() >= 2048);
    }

    #[test]
    fn extend_from_slice_appends_behind_headroom() {
        let mut buf = PacketBuf::with_capacity(8);
        let capacity = buf.capacity();
        let ptr = buf.with_headroom_mut().as_ptr();
        buf.extend_from_slice(&[1, 2, 3]);
        buf.extend_from_slice(&[]);
        buf.extend_from_slice(&[4, 5]);
        assert_eq!(buf.as_packet(), [1, 2, 3, 4, 5]);
        assert_eq!(buf.headroom(), HEADROOM);
        assert_eq!(buf.with_headroom_mut()[..HEADROOM], [0; HEADROOM]);
        // Within the capacity: no reallocation.
        assert_eq!(buf.capacity(), capacity);
        assert_eq!(buf.with_headroom_mut().as_ptr(), ptr);

        // Past the capacity it grows like a `Vec`.
        let more = vec![9; capacity];
        buf.extend_from_slice(&more);
        assert_eq!(buf.len(), 5 + capacity);
        assert_eq!(&buf.as_packet()[5..], more);
        assert_eq!(buf.headroom(), HEADROOM);
    }

    #[test]
    fn extend_from_slice_overwrites_kept_bytes() {
        let mut pool = PacketPool::new(1);
        let mut buf = pool.get(16);
        buf.extend_from_slice(&[7; 10]);
        pool.put(buf);

        // The reused buffer kept ten bytes; appending overwrites them and goes past them.
        let mut buf = pool.get(16);
        assert!(buf.is_empty());
        buf.extend_from_slice(&[1, 2, 3]);
        assert_eq!(buf.as_packet(), [1, 2, 3]);
        buf.extend_from_slice(&[4; 9]);
        assert_eq!(buf.as_packet(), [1, 2, 3, 4, 4, 4, 4, 4, 4, 4, 4, 4]);
        assert_eq!(&buf.clone().freeze()[..], buf.as_packet());

        // After an advance the packet still ends where it ended.
        buf.advance(2).unwrap();
        buf.extend_from_slice(&[5]);
        assert_eq!(buf.as_packet(), [3, 4, 4, 4, 4, 4, 4, 4, 4, 4, 5]);
    }

    #[test]
    fn set_len_on_a_reused_buffer_zero_fills_only_new_bytes() {
        let mut pool = PacketPool::new(1);
        let mut buf = pool.get(16);
        buf.set_len(8);
        buf.as_packet_mut().fill(7);
        buf.set_len(2);
        // Shrinking keeps the bytes behind the packet initialized.
        buf.set_len(4);
        assert_eq!(buf.as_packet(), [7; 4]);
        pool.put(buf);

        let mut buf = pool.get(16);
        assert!(buf.is_empty());
        assert_eq!(buf.with_headroom_mut(), [0; HEADROOM]);
        buf.set_len(12);
        assert_eq!(&buf.as_packet()[..8], [7; 8]);
        assert_eq!(&buf.as_packet()[8..], [0; 4]);
        let bytes = buf.into_bytes();
        assert_eq!(bytes[..8], [7; 8]);
        assert_eq!(bytes[8..], [0; 4]);

        // A fresh buffer still zero-fills.
        let mut fresh = PacketBuf::with_capacity(4);
        fresh.set_len(4);
        assert_eq!(fresh.as_packet(), [0; 4]);
    }

    #[test]
    fn get_reserves_from_the_kept_length() {
        let mut pool = PacketPool::new(1);
        let mut buf = pool.get(64);
        buf.set_len(64);
        pool.put(buf);
        // The kept bytes do not count against the requested capacity.
        let buf = pool.get(2000);
        assert!(buf.capacity() >= 2000);
        assert!(buf.is_empty());
    }

    #[test]
    fn batch_caps_at_max() {
        let mut batch = PacketBatch::new();
        assert!(batch.is_empty());
        for i in 0..MAX_BATCH {
            batch
                .push(PacketBuf::from_packet(&[u8::try_from(i).unwrap()]))
                .unwrap();
        }
        assert!(batch.is_full());
        assert_eq!(batch.len(), MAX_BATCH);

        let rejected = batch.push(PacketBuf::from_packet(&[0xEE])).unwrap_err();
        assert_eq!(rejected.as_packet(), [0xEE]);
        assert_eq!(batch.len(), MAX_BATCH);

        assert_eq!(batch.drain().count(), MAX_BATCH);
        assert!(batch.is_empty());
    }

    #[test]
    fn batch_iterates_in_push_order() {
        let mut batch = PacketBatch::new();
        for i in 0..3u8 {
            batch.push(PacketBuf::from_packet(&[i])).unwrap();
        }
        for packet in batch.iter_mut() {
            packet.as_packet_mut()[0] += 10;
        }
        let seen: Vec<u8> = batch.iter().map(|p| p.as_packet()[0]).collect();
        assert_eq!(seen, [10, 11, 12]);

        let drained: Vec<u8> = batch.into_iter().map(|p| p.as_packet()[0]).collect();
        assert_eq!(drained, [10, 11, 12]);
    }

    fn tag(value: u64) -> Option<NonZeroU64> {
        NonZeroU64::new(value)
    }

    /// A packet with `tag` and the receipt marker set.
    fn tagged(packet: &[u8], value: u64) -> PacketBuf {
        let mut buf = PacketBuf::from_packet(packet);
        buf.set_tag(tag(value));
        buf.set_tracked(true);
        buf
    }

    #[test]
    fn new_buffers_are_untagged_and_untracked() {
        let mut whole = BytesMut::new();
        whole.extend_from_slice(&[0; 16]);
        let mut pool = PacketPool::new(1);
        for buf in [
            PacketBuf::with_capacity(16),
            PacketBuf::from_packet(&[1, 2, 3]),
            PacketBuf::from_shared(whole, 4, 8).unwrap(),
            pool.get(16),
            pool.get_len(16),
        ] {
            assert_eq!(buf.tag(), None);
            assert!(!buf.is_tracked());
        }
    }

    #[test]
    fn tag_set_take_and_marker() {
        let mut buf = PacketBuf::from_packet(&[1]);
        buf.set_tag(tag(7));
        assert_eq!(buf.tag(), tag(7));
        assert!(!buf.is_tracked());
        buf.set_tracked(true);
        assert!(buf.is_tracked());
        assert_eq!(buf.tag(), tag(7));
        assert_eq!(buf.take_tag(), tag(7));
        assert_eq!(buf.tag(), None);
        assert_eq!(buf.take_tag(), None);
        assert!(buf.is_tracked());
        buf.set_tag(tag(9));
        buf.set_tag(None);
        assert_eq!(buf.tag(), None);
        buf.set_tracked(false);
        assert!(!buf.is_tracked());
        // Neither is part of the packet bytes.
        assert_eq!(buf.as_packet(), [1]);
    }

    #[test]
    fn clone_copies_the_tag_and_clears_the_marker() {
        let buf = tagged(&[1, 2], 5);
        let clone = buf.clone();
        assert_eq!(clone.tag(), tag(5));
        assert!(!clone.is_tracked());
        assert_eq!(clone.as_packet(), [1, 2]);
        // The original keeps both.
        assert_eq!(buf.tag(), tag(5));
        assert!(buf.is_tracked());
    }

    #[test]
    fn pool_hands_out_untagged_untracked_buffers() {
        let mut pool = PacketPool::new(2);
        pool.put(tagged(&[1; 8], 3));
        let buf = pool.get(16);
        assert_eq!((buf.tag(), buf.is_tracked()), (None, false));
        pool.put(buf);
        pool.put(tagged(&[1; 8], 4));
        for _ in 0..2 {
            let buf = pool.get_len(8);
            assert_eq!((buf.tag(), buf.is_tracked()), (None, false));
        }
        assert_eq!(pool.free_len(), 0);
    }

    #[test]
    fn batch_preserves_tags_and_markers() {
        let mut batch = PacketBatch::new();
        for i in 1..=3u8 {
            batch.push(tagged(&[i], u64::from(i))).unwrap();
        }
        batch.push(PacketBuf::from_packet(&[4])).unwrap();
        let seen: Vec<_> = batch.iter().map(|p| (p.tag(), p.is_tracked())).collect();
        let expected = [
            (tag(1), true),
            (tag(2), true),
            (tag(3), true),
            (None, false),
        ];
        assert_eq!(seen, expected);
        let drained: Vec<_> = batch.drain().map(|p| (p.tag(), p.is_tracked())).collect();
        assert_eq!(drained, expected);

        let mut batch = PacketBatch::new();
        let full = tagged(&[0], 8);
        while !batch.is_full() {
            batch.push(full.clone()).unwrap();
        }
        // A packet handed back keeps its tag and marker.
        let rejected = batch.push(tagged(&[1], 9)).unwrap_err();
        assert_eq!((rejected.tag(), rejected.is_tracked()), (tag(9), true));
        assert!(batch.into_iter().all(|p| p.tag() == tag(8)));
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn offsets_past_u32_are_refused() {
        let mut buf = PacketBuf::from_packet(&[1]);
        let past = usize::try_from(u64::from(u32::MAX) + 1).unwrap();
        assert_eq!(buf.reserve_front(past), Err(BoundsError));
        assert_eq!(buf.advance(past), Err(BoundsError));
        assert_eq!(buf.as_packet(), [1]);
        let mut whole = BytesMut::new();
        whole.extend_from_slice(&[0; 8]);
        assert_eq!(
            PacketBuf::from_shared(whole, past, 0).unwrap_err(),
            BoundsError
        );
        assert_eq!(to_offset(past), u32::MAX);
        assert_eq!(to_offset(1500), 1500);
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn packet_buf_is_56_bytes() {
        assert_eq!(size_of::<PacketBuf>(), 56);
    }

    #[test]
    fn batch_clear() {
        let mut batch = PacketBatch::new();
        batch.push(PacketBuf::with_capacity(0)).unwrap();
        batch.clear();
        assert!(batch.is_empty());
    }
}
