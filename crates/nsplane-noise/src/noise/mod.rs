// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

/// Errors of the protocol state machine.
pub mod errors;
/// The `Noise_IKpsk2` handshake.
pub mod handshake;
/// `mac1`/`mac2` verification and cookie replies under load.
pub mod rate_limiter;

mod session;
mod timers;
mod wire;

pub use session::{OpenTicket, SealTicket};
pub use timers::ExpiryCause;

use crate::noise::errors::WireGuardError;
use crate::noise::handshake::Handshake;
use crate::noise::rate_limiter::{RateLimiter, Rejection};
use crate::noise::timers::{TimerName, Timers};
use crate::x25519;

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

/// The default value to use for rate limiting, when no other rate limiter is defined
const PEER_HANDSHAKE_RATE_LIMIT: u64 = 10;

const IPV4_MIN_HEADER_SIZE: usize = 20;
const IPV4_LEN_OFF: usize = 2;
const IPV4_SRC_IP_OFF: usize = 12;
const IPV4_DST_IP_OFF: usize = 16;
const IPV4_IP_SZ: usize = 4;

const IPV6_MIN_HEADER_SIZE: usize = 40;
const IPV6_LEN_OFF: usize = 4;
const IPV6_SRC_IP_OFF: usize = 8;
const IPV6_DST_IP_OFF: usize = 24;
const IPV6_IP_SZ: usize = 16;

const IP_LEN_SZ: usize = 2;

const MAX_QUEUE_DEPTH: usize = 256;
/// number of sessions in the ring, better keep a `PoT`
const N_SESSIONS: usize = 8;

#[derive(Debug)]
/// What the caller has to do after feeding a packet to a [`Tunn`].
pub enum TunnResult<'a> {
    /// Nothing to do.
    Done,
    /// The packet was rejected.
    Err(WireGuardError),
    /// Send the buffer to the peer.
    WriteToNetwork(&'a mut [u8]),
    /// Write the IPv4 packet with the given source to the TUN interface.
    WriteToTunnelV4(&'a mut [u8], Ipv4Addr),
    /// Write the IPv6 packet with the given source to the TUN interface.
    WriteToTunnelV6(&'a mut [u8], Ipv6Addr),
}

impl From<WireGuardError> for TunnResult<'_> {
    fn from(err: WireGuardError) -> Self {
        TunnResult::Err(err)
    }
}

/// What [`Tunn::reserve_in_place`] leaves to do with a packet.
#[derive(Debug)]
pub enum Reservation<'a> {
    /// Seal the packet with this ticket, on any thread.
    Seal(SealTicket),
    /// Done at once, as [`Tunn::encapsulate_in_place`] would have: e.g. the packet was queued
    /// and a handshake initiation is to be sent.
    Done(TunnResult<'a>),
}

#[derive(Debug)]
struct QueuedPacket {
    plaintext: Vec<u8>,
    tag: Option<NonZeroU64>,
}

/// Tunnel represents a point-to-point WireGuard connection
#[derive(Debug)]
pub struct Tunn {
    /// The handshake currently in progress
    handshake: handshake::Handshake,
    /// The `N_SESSIONS` most recent sessions, index is session id modulo `N_SESSIONS`
    sessions: [Option<session::Session>; N_SESSIONS],
    /// Index of most recently used session
    current: usize,
    /// Queue to store blocked packets
    packet_queue: VecDeque<QueuedPacket>,
    /// Queued packets discarded by expiries and not yet taken by
    /// [`Tunn::take_expired_packets`].
    expired_packets: usize,
    /// Keeps tabs on the expiring timers
    timers: timers::Timers,
    tx_bytes: usize,
    rx_bytes: usize,
    rate_limiter: Arc<RateLimiter>,
    /// The padding of transport data does not take a plaintext past this length.
    pad_limit: usize,
}

use wire::{
    COOKIE_REPLY, CookieReplyMsg, DATA, DataHeader, HANDSHAKE_INIT, HANDSHAKE_RESP,
    HandshakeInitMsg, HandshakeRespMsg,
};
use zerocopy::FromBytes;

const HANDSHAKE_INIT_SZ: usize = size_of::<HandshakeInitMsg>();
const HANDSHAKE_RESP_SZ: usize = size_of::<HandshakeRespMsg>();
const COOKIE_REPLY_SZ: usize = size_of::<CookieReplyMsg>();
/// Size of the header in front of the encrypted packet of a data message.
pub const DATA_HEADER_SZ: usize = size_of::<DataHeader>();
/// Size of the AEAD tag behind the encrypted packet of a data message.
const AEAD_TAG_SZ: usize = 16;
const DATA_OVERHEAD_SZ: usize = DATA_HEADER_SZ + AEAD_TAG_SZ;

#[derive(Debug)]
/// A parsed handshake initiation message.
pub struct HandshakeInit<'a> {
    sender_idx: u32,
    unencrypted_ephemeral: &'a [u8; 32],
    encrypted_static: &'a [u8],
    encrypted_timestamp: &'a [u8],
}

#[derive(Debug)]
/// A parsed handshake response message.
pub struct HandshakeResponse<'a> {
    sender_idx: u32,
    /// Index of the initiator's handshake this message answers.
    pub receiver_idx: u32,
    unencrypted_ephemeral: &'a [u8; 32],
    encrypted_nothing: &'a [u8],
}

#[derive(Debug)]
/// A parsed cookie reply message.
pub struct PacketCookieReply<'a> {
    /// Index of the handshake this cookie belongs to.
    pub receiver_idx: u32,
    nonce: &'a [u8],
    encrypted_cookie: &'a [u8],
}

#[derive(Debug)]
/// A parsed transport data message.
pub struct PacketData<'a> {
    /// Index of the receiving session.
    pub receiver_idx: u32,
    counter: u64,
    encrypted_encapsulated_packet: &'a [u8],
}

/// Describes a packet from network
#[derive(Debug)]
pub enum Packet<'a> {
    /// Handshake initiation.
    HandshakeInit(HandshakeInit<'a>),
    /// Handshake response.
    HandshakeResponse(HandshakeResponse<'a>),
    /// Cookie reply.
    PacketCookieReply(PacketCookieReply<'a>),
    /// Transport data.
    PacketData(PacketData<'a>),
}

/// Borrows `N` bytes of `src` starting at `offset`.
fn array_at<const N: usize>(src: &[u8], offset: usize) -> Option<&[u8; N]> {
    src.get(offset..offset.checked_add(N)?)?.try_into().ok()
}

/// Views all of `src` as a message of type `T`.
fn message<T: FromBytes + zerocopy::KnownLayout + zerocopy::Immutable>(
    src: &[u8],
) -> Result<&T, WireGuardError> {
    T::ref_from_bytes(src).map_err(|_| WireGuardError::InvalidPacket)
}

impl Tunn {
    #[inline]
    /// Parses a datagram into a WireGuard message without copying.
    pub fn parse_incoming_packet(src: &[u8]) -> Result<Packet<'_>, WireGuardError> {
        // Checks the type, as well as the reserved zero fields
        let packet_type = array_at::<4>(src, 0)
            .map(|b| u32::from_le_bytes(*b))
            .ok_or(WireGuardError::InvalidPacket)?;

        Ok(match (packet_type, src.len()) {
            (HANDSHAKE_INIT, HANDSHAKE_INIT_SZ) => {
                let msg: &HandshakeInitMsg = message(src)?;
                Packet::HandshakeInit(HandshakeInit {
                    sender_idx: msg.sender_index.get(),
                    unencrypted_ephemeral: &msg.unencrypted_ephemeral,
                    encrypted_static: &msg.encrypted_static,
                    encrypted_timestamp: &msg.encrypted_timestamp,
                })
            }
            (HANDSHAKE_RESP, HANDSHAKE_RESP_SZ) => {
                let msg: &HandshakeRespMsg = message(src)?;
                Packet::HandshakeResponse(HandshakeResponse {
                    sender_idx: msg.sender_index.get(),
                    receiver_idx: msg.receiver_index.get(),
                    unencrypted_ephemeral: &msg.unencrypted_ephemeral,
                    encrypted_nothing: &msg.encrypted_nothing,
                })
            }
            (COOKIE_REPLY, COOKIE_REPLY_SZ) => {
                let msg: &CookieReplyMsg = message(src)?;
                Packet::PacketCookieReply(PacketCookieReply {
                    receiver_idx: msg.receiver_index.get(),
                    nonce: &msg.nonce,
                    encrypted_cookie: &msg.encrypted_cookie,
                })
            }
            (DATA, DATA_OVERHEAD_SZ..) => {
                let (header, encrypted) =
                    DataHeader::ref_from_prefix(src).map_err(|_| WireGuardError::InvalidPacket)?;
                Packet::PacketData(PacketData {
                    receiver_idx: header.receiver_index.get(),
                    counter: header.counter.get(),
                    encrypted_encapsulated_packet: encrypted,
                })
            }
            _ => return Err(WireGuardError::InvalidPacket),
        })
    }

    /// Returns whether the tunnel gave up on handshakes and needs to be recreated.
    pub const fn is_expired(&self) -> bool {
        self.handshake.is_expired()
    }

    /// The packets queued behind a handshake that expiries discarded since the last call.
    pub const fn take_expired_packets(&mut self) -> usize {
        std::mem::replace(&mut self.expired_packets, 0)
    }

    /// Why the tunnel expired, while it is expired ([`Tunn::is_expired`]); `None` otherwise.
    ///
    /// The next handshake initiation, which leaves the expired state, clears it.
    pub const fn expiry_cause(&self) -> Option<ExpiryCause> {
        if self.handshake.is_expired() {
            self.timers.expiry_cause
        } else {
            None
        }
    }

    /// Returns the destination address of an IP packet.
    pub fn dst_address(packet: &[u8]) -> Option<IpAddr> {
        match packet.first()? >> 4 {
            4 if packet.len() >= IPV4_MIN_HEADER_SIZE => {
                array_at::<IPV4_IP_SZ>(packet, IPV4_DST_IP_OFF).map(|a| IpAddr::from(*a))
            }
            6 if packet.len() >= IPV6_MIN_HEADER_SIZE => {
                array_at::<IPV6_IP_SZ>(packet, IPV6_DST_IP_OFF).map(|a| IpAddr::from(*a))
            }
            _ => None,
        }
    }

    /// Create a new tunnel using own private key and the peer public key
    pub fn new(
        static_private: x25519::StaticSecret,
        peer_static_public: x25519::PublicKey,
        preshared_key: Option<[u8; 32]>,
        persistent_keepalive: Option<u16>,
        index: u32,
        rate_limiter: Option<Arc<RateLimiter>>,
    ) -> Self {
        let static_public = x25519::PublicKey::from(&static_private);

        Self {
            handshake: Handshake::new(
                static_private,
                static_public,
                peer_static_public,
                index << 8,
                preshared_key,
            ),
            sessions: Default::default(),
            current: Default::default(),
            tx_bytes: Default::default(),
            rx_bytes: Default::default(),

            packet_queue: VecDeque::new(),
            expired_packets: 0,
            timers: Timers::new(persistent_keepalive, rate_limiter.is_none()),

            rate_limiter: rate_limiter.unwrap_or_else(|| {
                Arc::new(RateLimiter::new(&static_public, PEER_HANDSHAKE_RATE_LIMIT))
            }),
            pad_limit: usize::MAX,
        }
    }

    /// Update the private key and clear existing sessions
    ///
    /// The public key is derived from `static_private`; the one passed is not used.
    pub fn set_static_private(
        &mut self,
        static_private: x25519::StaticSecret,
        _static_public: x25519::PublicKey,
        rate_limiter: Option<Arc<RateLimiter>>,
    ) {
        let static_public = self.handshake.set_static_private(static_private);
        self.timers.should_reset_rr = rate_limiter.is_none();
        self.rate_limiter = rate_limiter.unwrap_or_else(|| {
            Arc::new(RateLimiter::new(&static_public, PEER_HANDSHAKE_RATE_LIMIT))
        });
        for s in &mut self.sessions {
            *s = None;
        }
    }

    /// Replaces the preshared key. Established sessions keep working; the next handshake
    /// uses the new key.
    pub const fn set_preshared_key(&mut self, preshared_key: Option<[u8; 32]>) {
        self.handshake.set_preshared_key(preshared_key);
    }

    /// Sets the persistent keepalive interval in seconds; `None` or `Some(0)` disables it.
    pub fn set_persistent_keepalive(&mut self, interval: Option<u16>) {
        self.timers.set_persistent_keepalive(interval);
    }

    /// Caps the padding of transport data at `limit` bytes of plaintext, as the kernel pads
    /// to the interface MTU: a packet is padded to the lower of the next multiple of 16 bytes
    /// and `limit`, and a packet of at least `limit` bytes is not padded. Set it to the
    /// peer's inner MTU so that a packet at that MTU makes a datagram of exactly the MTU plus
    /// 32 bytes. `None` (the default) pads to the next multiple of 16 bytes as far as the
    /// buffer has room. The receiver strips the padding either way.
    pub const fn set_pad_limit(&mut self, limit: Option<usize>) {
        self.pad_limit = match limit {
            Some(limit) => limit,
            None => usize::MAX,
        };
    }

    /// Encapsulate a single packet from the tunnel interface.
    /// Returns `TunnResult`.
    ///
    /// Size of dst should be at least `src.len()` + 32, and no less than 148 bytes,
    /// otherwise `WireGuardError::DestinationBufferTooSmall` is returned. The plaintext is
    /// padded to a multiple of 16 bytes when dst has room for up to 15 more bytes, and not
    /// past [`Tunn::set_pad_limit`].
    pub fn encapsulate<'a>(&mut self, src: &[u8], dst: &'a mut [u8]) -> TunnResult<'a> {
        self.encapsulate_with_tag(src, dst, None)
    }

    fn encapsulate_with_tag<'a>(
        &mut self,
        src: &[u8],
        dst: &'a mut [u8],
        tag: Option<NonZeroU64>,
    ) -> TunnResult<'a> {
        let Some(payload) = dst.get_mut(DATA_HEADER_SZ..DATA_HEADER_SZ + src.len()) else {
            return TunnResult::Err(WireGuardError::DestinationBufferTooSmall);
        };
        payload.copy_from_slice(src);
        self.encapsulate_in_place_with_tag(dst, src.len(), tag)
    }

    /// Whether the tunnel can send transport data now: it has a current session whose
    /// sending key is not worn out (Reject-After-Messages). Without one,
    /// [`Tunn::encapsulate_in_place`] queues the packet and starts a handshake.
    pub fn has_session(&self) -> bool {
        self.sessions[self.current % N_SESSIONS]
            .as_ref()
            .is_some_and(|session| !session.is_exhausted())
    }

    /// Our receiver index for the current sending session, if it can send data.
    pub fn sending_session_index(&self) -> Option<u32> {
        self.sessions[self.current % N_SESSIONS]
            .as_ref()
            .filter(|session| !session.is_exhausted())
            .and_then(|session| u32::try_from(session.local_index()).ok())
    }

    /// The receiver index of the transport data messages the current session sends (the
    /// index the peer assigned to it); `None` without a current session.
    pub fn remote_index(&self) -> Option<u32> {
        self.sessions[self.current % N_SESSIONS]
            .as_ref()
            .map(session::Session::remote_index)
    }

    /// Encapsulates the IP packet in `buf[DATA_HEADER_SZ..DATA_HEADER_SZ + len]` without
    /// copying it: the packet is sealed where it lies and the data header is written in front.
    ///
    /// Read packets from the TUN interface directly into `buf[DATA_HEADER_SZ..]`. `buf` needs
    /// `DATA_HEADER_SZ + len + 16` bytes, plus up to 15 bytes of padding room, and at least
    /// 148 bytes in case a handshake initiation is returned instead (the packet is then
    /// queued until the handshake completes). The padding stops at [`Tunn::set_pad_limit`].
    pub fn encapsulate_in_place<'a>(&mut self, buf: &'a mut [u8], len: usize) -> TunnResult<'a> {
        self.encapsulate_in_place_with_tag(buf, len, None)
    }

    /// Like [`Tunn::encapsulate_in_place`], retaining the local tag if the packet is queued.
    /// [`Tunn::send_queued_packet`] returns the tag when it seals the queued data packet.
    pub fn encapsulate_in_place_with_tag<'a>(
        &mut self,
        buf: &'a mut [u8],
        len: usize,
        tag: Option<NonZeroU64>,
    ) -> TunnResult<'a> {
        let current = self.current % N_SESSIONS;
        // A sending key that is worn out (Reject-After-Messages) is dropped, so the packet is
        // queued and a handshake starts, as if there were no session.
        if self.sessions[current]
            .as_ref()
            .is_some_and(session::Session::is_exhausted)
        {
            self.sessions[current] = None;
        }

        if let Some(session) = &self.sessions[current] {
            // Send the packet using an established session
            let packet = match session.seal_in_place(buf, len, self.pad_limit) {
                Ok(packet) => packet,
                Err(e) => return TunnResult::Err(e),
            };
            self.timer_tick(TimerName::TimeLastPacketSent);
            // Exclude Keepalive packets from timer update.
            if len > 0 {
                self.timer_tick(TimerName::TimeLastDataPacketSent);
            }
            self.tx_bytes = self.tx_bytes.saturating_add(len);
            return TunnResult::WriteToNetwork(packet);
        }

        // If there is no session, queue the packet for future retry
        let Some(packet) = buf.get(DATA_HEADER_SZ..DATA_HEADER_SZ + len) else {
            return TunnResult::Err(WireGuardError::DestinationBufferTooSmall);
        };
        self.queue_packet(packet, tag);
        // Initiate a new handshake if none is in progress
        self.format_handshake_initiation(buf, false)
    }

    /// Like [`Tunn::encapsulate_in_place`], but instead of sealing the packet, reserves the
    /// next counter (nonce) of the current session for it and returns a ticket that seals it
    /// anywhere ([`SealTicket::seal`]); timers and counters are updated as if it was sealed.
    /// Without a session the packet is queued and a handshake starts, as with
    /// [`Tunn::encapsulate_in_place`].
    ///
    /// Reserve on the thread that owns the tunnel, in the order the packets are to be sent;
    /// a reserved counter is never handed out again, so a ticket that is never sealed only
    /// skips its counter. Before sending a sealed datagram, check [`Tunn::is_live`].
    pub fn reserve_in_place<'a>(&mut self, buf: &'a mut [u8], len: usize) -> Reservation<'a> {
        self.reserve_in_place_with_tag(buf, len, None)
    }

    /// Like [`Tunn::reserve_in_place`], retaining the local tag if the packet is queued.
    /// [`Tunn::send_queued_packet`] returns the tag when it seals the queued data packet.
    pub fn reserve_in_place_with_tag<'a>(
        &mut self,
        buf: &'a mut [u8],
        len: usize,
        tag: Option<NonZeroU64>,
    ) -> Reservation<'a> {
        let current = self.current % N_SESSIONS;
        // A sending key that is worn out (Reject-After-Messages) is dropped, so the packet is
        // queued and a handshake starts, as if there were no session.
        if self.sessions[current]
            .as_ref()
            .is_some_and(session::Session::is_exhausted)
        {
            self.sessions[current] = None;
        }

        if let Some(session) = &self.sessions[current] {
            let ticket = match session.reserve(current, buf.len(), len, self.pad_limit) {
                Ok(ticket) => ticket,
                Err(e) => return Reservation::Done(TunnResult::Err(e)),
            };
            self.timer_tick(TimerName::TimeLastPacketSent);
            // Exclude Keepalive packets from timer update.
            if len > 0 {
                self.timer_tick(TimerName::TimeLastDataPacketSent);
            }
            self.tx_bytes = self.tx_bytes.saturating_add(len);
            return Reservation::Seal(ticket);
        }

        // If there is no session, queue the packet for future retry
        let Some(packet) = buf.get(DATA_HEADER_SZ..DATA_HEADER_SZ + len) else {
            return Reservation::Done(TunnResult::Err(WireGuardError::DestinationBufferTooSmall));
        };
        self.queue_packet(packet, tag);
        // Initiate a new handshake if none is in progress
        Reservation::Done(self.format_handshake_initiation(buf, false))
    }

    /// Whether the session `ticket` was reserved in is still in the tunnel: a datagram it
    /// sealed may be sent. A session that expired or was replaced by a newer one in its slot
    /// fails.
    pub fn is_live(&self, ticket: &SealTicket) -> bool {
        self.sessions[ticket.slot() % N_SESSIONS]
            .as_ref()
            .is_some_and(|session| ticket.of(session))
    }

    /// Checks the transport data message `datagram` like [`Tunn::decapsulate_in_place`]
    /// before decrypting it (its session, and its counter against the replay window), and
    /// returns a ticket that opens it anywhere ([`OpenTicket::open`]). Hand the opened
    /// message to [`Tunn::commit_open`] on the thread that owns the tunnel.
    pub fn open_ticket(&self, datagram: &[u8]) -> Result<OpenTicket, WireGuardError> {
        let Packet::PacketData(data) = Self::parse_incoming_packet(datagram)? else {
            return Err(WireGuardError::InvalidPacket);
        };
        let r_idx = data.receiver_idx as usize;
        let session = self.sessions[r_idx % N_SESSIONS].as_ref().ok_or_else(|| {
            tracing::trace!(message = "No current session available", remote_idx = r_idx);
            WireGuardError::NoCurrentSession
        })?;
        session.open_ticket(data.receiver_idx, data.counter)
    }

    /// Finishes a message opened with `ticket` in `datagram`, its `plain_len` bytes of
    /// plaintext behind the data header: marks its counter as received (rejecting a replay,
    /// e.g. a duplicate opened at the same time) and does everything else
    /// [`Tunn::decapsulate_in_place`] does after decrypting. Fails if the ticket's session
    /// is no longer in the tunnel (expired or replaced).
    ///
    /// Commit messages in the order they were received to keep them in order.
    pub fn commit_open<'a>(
        &mut self,
        ticket: &OpenTicket,
        datagram: &'a mut [u8],
        plain_len: usize,
    ) -> TunnResult<'a> {
        let r_idx = ticket.receiver_index() as usize;
        let Some(session) = self.sessions[r_idx % N_SESSIONS]
            .as_ref()
            .filter(|session| ticket.of(session))
        else {
            return TunnResult::Err(WireGuardError::NoCurrentSession);
        };
        if let Err(e) = session.commit(ticket.counter()) {
            return TunnResult::Err(e);
        }
        let Some(plaintext) = datagram.get_mut(DATA_HEADER_SZ..DATA_HEADER_SZ + plain_len) else {
            return TunnResult::Err(WireGuardError::InvalidPacket);
        };

        self.set_current_session(r_idx);
        self.timer_tick_session_confirmed(r_idx);

        self.timer_tick(TimerName::TimeLastPacketReceived);

        self.validate_decapsulated_packet(plaintext)
    }

    /// Decapsulates the datagram in `buf[..len]`. Transport data is decrypted in place, so the
    /// returned IP packet is a slice of `buf`; handshake messages are answered into `buf`.
    ///
    /// `buf` should be at least 148 bytes long. As with [`Tunn::decapsulate`], call again with
    /// `len == 0` after `TunnResult::WriteToNetwork` to flush queued packets.
    pub fn decapsulate_in_place<'a>(
        &mut self,
        src_addr: Option<SocketAddr>,
        buf: &'a mut [u8],
        len: usize,
    ) -> TunnResult<'a> {
        let Some(datagram) = buf.get(..len) else {
            return TunnResult::Err(WireGuardError::InvalidPacket);
        };
        if datagram.is_empty() {
            // Indicates a repeated call
            return self.send_queued_packet(buf).0;
        }

        // Transport data: decrypt where it lies.
        if let Ok(Packet::PacketData(data)) = Self::parse_incoming_packet(datagram) {
            let (receiver_idx, counter) = (data.receiver_idx, data.counter);
            return self
                .handle_data_in_place(receiver_idx, counter, &mut buf[DATA_HEADER_SZ..len])
                .unwrap_or_else(TunnResult::from);
        }

        // Handshake messages are small: copy them out, so the reply can be written to `buf`.
        let mut message = [0u8; HANDSHAKE_INIT_SZ];
        let Some(message) = message.get_mut(..len) else {
            return TunnResult::Err(WireGuardError::InvalidPacket);
        };
        message.copy_from_slice(datagram);
        self.decapsulate(src_addr, message, buf)
    }

    /// Receives a UDP datagram from the network and parses it.
    /// Returns `TunnResult`.
    ///
    /// Decrypted IPv4 requires IHL >= 5 and header length <= total length <= buffer length;
    /// IPv6 requires its 40-byte header plus declared payload to fit. Padding is trimmed.
    /// Invalid IP bounds return [`WireGuardError::InvalidPacket`] without increasing
    /// received data bytes or the data-received timer. Authenticated transport timers,
    /// session confirmation and replay state still advance. Empty plaintext is a keepalive.
    ///
    /// If the result is of type `TunnResult::WriteToNetwork`, should repeat the call with empty datagram,
    /// until `TunnResult::Done` is returned. If batch processing packets, it is OK to defer until last
    /// packet is processed.
    pub fn decapsulate<'a>(
        &mut self,
        src_addr: Option<SocketAddr>,
        datagram: &[u8],
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        if datagram.is_empty() {
            // Indicates a repeated call
            return self.send_queued_packet(dst).0;
        }

        let mut cookie = [0u8; COOKIE_REPLY_SZ];
        let packet = match self.rate_limiter.verify(src_addr, datagram, &mut cookie) {
            Ok(packet) => packet,
            Err(Rejection::Cookie(cookie)) => {
                let Some(reply) = dst.get_mut(..cookie.len()) else {
                    return TunnResult::Err(WireGuardError::DestinationBufferTooSmall);
                };
                reply.copy_from_slice(cookie);
                return TunnResult::WriteToNetwork(reply);
            }
            Err(Rejection::Err(e)) => return TunnResult::Err(e),
        };

        self.handle_verified_packet(packet, dst)
    }

    /// Handles a datagram that already passed the mac1/mac2 (and cookie) checks, e.g. a
    /// [`Packet`] returned by [`RateLimiter::verify_packet`] on the caller's limiter.
    ///
    /// This entry point does no rate limiting and never answers with a cookie reply: a
    /// caller that has not verified the datagram must use [`Tunn::decapsulate`] instead.
    /// Repeat calls to drain queued packets go through [`Tunn::decapsulate`] with an empty
    /// datagram.
    pub fn handle_verified_packet<'a>(
        &mut self,
        packet: Packet<'_>,
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        match packet {
            Packet::HandshakeInit(p) => {
                return self.handle_verified_handshake_init(&p, dst, || true);
            }
            Packet::HandshakeResponse(p) => self.handle_handshake_response(&p, dst),
            Packet::PacketCookieReply(p) => self.handle_cookie_reply(&p),
            Packet::PacketData(p) => self.handle_data(&p, dst),
        }
        .unwrap_or_else(TunnResult::from)
    }

    /// Handles an initiation that passed the caller's handshake gate.
    ///
    /// Calls `allow` once after authenticating the peer and checking its timestamp, but before
    /// committing the timestamp or creating the response and its session. Returns
    /// [`TunnResult::Done`] if the callback declines the initiation.
    pub fn handle_verified_handshake_init<'a>(
        &mut self,
        p: &HandshakeInit<'_>,
        dst: &'a mut [u8],
        allow: impl FnOnce() -> bool,
    ) -> TunnResult<'a> {
        tracing::debug!(
            message = "Received handshake_initiation",
            remote_idx = p.sender_idx
        );

        let (packet, session) =
            match self
                .handshake
                .receive_handshake_initialization(p, self.current, dst, allow)
            {
                Ok(Some(response)) => response,
                Ok(None) => return TunnResult::Done,
                Err(error) => return TunnResult::Err(error),
            };

        // Store new session in ring buffer. Its index is never in the slot of the current
        // session: nothing is sent on it before the initiator confirms it.
        let index = session.local_index();
        self.sessions[index % N_SESSIONS] = Some(session);

        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick(TimerName::TimeLastPacketSent);
        self.timer_tick_session_established(false, index); // New session established, we are not the initiator

        tracing::debug!(message = "Sending handshake_response", local_idx = index);

        TunnResult::WriteToNetwork(packet)
    }

    fn handle_handshake_response<'a>(
        &mut self,
        p: &HandshakeResponse<'_>,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        tracing::debug!(
            message = "Received handshake_response",
            local_idx = p.receiver_idx,
            remote_idx = p.sender_idx
        );

        let session = self.handshake.receive_handshake_response(p)?;

        let keepalive_packet = session.format_packet_data(&[], dst)?;
        // Store new session in ring buffer
        let l_idx = session.local_index();
        let index = l_idx % N_SESSIONS;
        self.sessions[index] = Some(session);

        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick_session_established(true, index); // New session established, we are the initiator
        self.set_current_session(l_idx);

        tracing::debug!("Sending keepalive");

        Ok(TunnResult::WriteToNetwork(keepalive_packet)) // Send a keepalive as a response
    }

    fn handle_cookie_reply<'a>(
        &mut self,
        p: &PacketCookieReply<'_>,
    ) -> Result<TunnResult<'a>, WireGuardError> {
        tracing::debug!(
            message = "Received cookie_reply",
            local_idx = p.receiver_idx
        );

        self.handshake.receive_cookie_reply(p)?;
        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick(TimerName::TimeCookieReceived);

        tracing::debug!("Did set cookie");

        Ok(TunnResult::Done)
    }

    /// Update the index of the currently used session, if needed
    fn set_current_session(&mut self, new_idx: usize) {
        let cur_idx = self.current;
        if cur_idx == new_idx {
            // There is nothing to do, already using this session, this is the common case
            return;
        }
        if self.sessions[cur_idx % N_SESSIONS].is_none()
            || self.timers.session_timers[new_idx % N_SESSIONS]
                >= self.timers.session_timers[cur_idx % N_SESSIONS]
        {
            self.current = new_idx;
            tracing::debug!(message = "New session", session = new_idx);
        }
    }

    /// Decrypts a data packet, and stores the decapsulated packet in dst.
    fn handle_data<'a>(
        &mut self,
        packet: &PacketData<'_>,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        let ciphertext = dst
            .get_mut(..packet.encrypted_encapsulated_packet.len())
            .ok_or(WireGuardError::DestinationBufferTooSmall)?;
        ciphertext.copy_from_slice(packet.encrypted_encapsulated_packet);
        self.handle_data_in_place(packet.receiver_idx, packet.counter, ciphertext)
    }

    /// Decrypts the encrypted packet and tag in `ciphertext` in place.
    fn handle_data_in_place<'a>(
        &mut self,
        receiver_idx: u32,
        counter: u64,
        ciphertext: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        let r_idx = receiver_idx as usize;
        let idx = r_idx % N_SESSIONS;

        // Get the (probably) right session
        let decapsulated_packet = {
            let session = self.sessions[idx].as_ref();
            let session = session.ok_or_else(|| {
                tracing::trace!(message = "No current session available", remote_idx = r_idx);
                WireGuardError::NoCurrentSession
            })?;
            session.open_in_place(receiver_idx, counter, ciphertext)?
        };

        self.set_current_session(r_idx);
        self.timer_tick_session_confirmed(r_idx);

        self.timer_tick(TimerName::TimeLastPacketReceived);

        Ok(self.validate_decapsulated_packet(decapsulated_packet))
    }

    /// Formats a new handshake initiation message and store it in dst. If `force_resend` is true will send
    /// a new handshake, even if a handshake is already in progress (for example when a handshake times out).
    /// An initiation of ours stays in progress when one of the peer's is answered, until either
    /// handshake completes.
    pub fn format_handshake_initiation<'a>(
        &mut self,
        dst: &'a mut [u8],
        force_resend: bool,
    ) -> TunnResult<'a> {
        if !force_resend && (self.handshake.is_in_progress() || self.awaits_response()) {
            return TunnResult::Done;
        }

        if self.handshake.is_expired() {
            self.timers.clear();
            self.timers.expiry_cause = None;
        }

        let starting_new_handshake = !(self.handshake.is_in_progress() || self.awaits_response());

        match self.handshake.format_handshake_initiation(dst) {
            Ok(packet) => {
                tracing::debug!("Sending handshake_initiation");

                if starting_new_handshake {
                    self.timer_tick(TimerName::TimeLastHandshakeStarted);
                }
                self.timers.handshake_attempt_open = true;
                self.timers.new_handshake_jitter();
                self.timers.handshake_init_sent = self.timers[TimerName::TimeCurrent];
                self.timer_tick(TimerName::TimeLastPacketSent);
                TunnResult::WriteToNetwork(packet)
            }
            Err(e) => TunnResult::Err(e),
        }
    }

    /// Validates IP header bounds and trims padding to the declared packet length.
    /// IPv4 requires IHL >= 5 and header length <= total length <= buffer length.
    /// IPv6 requires its fixed header plus declared payload to fit the buffer.
    /// Empty plaintext is a keepalive; invalid packets do not count as received data.
    fn validate_decapsulated_packet<'a>(&mut self, packet: &'a mut [u8]) -> TunnResult<'a> {
        let (computed_len, src_ip_address) = match packet.len() {
            0 => return TunnResult::Done, // This is keepalive, and not an error
            _ if packet[0] >> 4 == 4 && packet.len() >= IPV4_MIN_HEADER_SIZE => match (
                array_at::<IP_LEN_SZ>(packet, IPV4_LEN_OFF),
                array_at::<IPV4_IP_SZ>(packet, IPV4_SRC_IP_OFF),
            ) {
                (Some(len), Some(addr)) => {
                    let total_len = usize::from(u16::from_be_bytes(*len));
                    let header_len = usize::from(packet[0] & 0x0f) * 4;
                    if header_len < IPV4_MIN_HEADER_SIZE || header_len > total_len {
                        return TunnResult::Err(WireGuardError::InvalidPacket);
                    }
                    (total_len, IpAddr::from(*addr))
                }
                _ => return TunnResult::Err(WireGuardError::InvalidPacket),
            },
            _ if packet[0] >> 4 == 6 && packet.len() >= IPV6_MIN_HEADER_SIZE => match (
                array_at::<IP_LEN_SZ>(packet, IPV6_LEN_OFF),
                array_at::<IPV6_IP_SZ>(packet, IPV6_SRC_IP_OFF),
            ) {
                (Some(len), Some(addr)) => (
                    usize::from(u16::from_be_bytes(*len)) + IPV6_MIN_HEADER_SIZE,
                    IpAddr::from(*addr),
                ),
                _ => return TunnResult::Err(WireGuardError::InvalidPacket),
            },
            _ => return TunnResult::Err(WireGuardError::InvalidPacket),
        };

        if computed_len > packet.len() {
            return TunnResult::Err(WireGuardError::InvalidPacket);
        }

        self.timer_tick(TimerName::TimeLastDataPacketReceived);
        self.rx_bytes = self.rx_bytes.saturating_add(computed_len);

        match src_ip_address {
            IpAddr::V4(addr) => TunnResult::WriteToTunnelV4(&mut packet[..computed_len], addr),
            IpAddr::V6(addr) => TunnResult::WriteToTunnelV6(&mut packet[..computed_len], addr),
        }
    }

    /// Encapsulates the next queued packet, returning its local tag only for transport data.
    /// If encapsulation fails, retains the packet for retry and returns [`TunnResult::Done`].
    pub fn send_queued_packet<'a>(
        &mut self,
        dst: &'a mut [u8],
    ) -> (TunnResult<'a>, Option<NonZeroU64>) {
        let Some(packet) = self.packet_queue.pop_front() else {
            return (TunnResult::Done, None);
        };
        // Only a sending session and nonempty plaintext can produce a data packet.
        let tag = packet
            .tag
            .filter(|_| self.has_session() && !packet.plaintext.is_empty());
        match self.encapsulate_with_tag(&packet.plaintext, dst, packet.tag) {
            TunnResult::Err(_) => {
                self.requeue_packet(packet);
                (TunnResult::Done, None)
            }
            result => (result, tag),
        }
    }

    /// Push packet to the back of the queue
    fn queue_packet(&mut self, plaintext: &[u8], tag: Option<NonZeroU64>) {
        if self.packet_queue.len() < MAX_QUEUE_DEPTH {
            // Drop if too many are already in queue
            self.packet_queue.push_back(QueuedPacket {
                plaintext: plaintext.to_vec(),
                tag,
            });
        }
    }

    /// Push packet to the front of the queue
    fn requeue_packet(&mut self, packet: QueuedPacket) {
        if self.packet_queue.len() < MAX_QUEUE_DEPTH {
            // Drop if too many are already in queue
            self.packet_queue.push_front(packet);
        }
    }

    #[allow(
        clippy::cast_precision_loss,
        reason = "the loss estimate is approximate"
    )]
    fn estimate_loss(&self) -> f32 {
        let session_idx = self.current;

        let mut weight = 9.0;
        let mut cur_avg = 0.0;
        let mut total_weight = 0.0;

        for i in 0..N_SESSIONS {
            if let Some(ref session) = self.sessions[(session_idx.wrapping_sub(i)) % N_SESSIONS] {
                let (expected, received) = session.current_packet_cnt();

                let loss = if expected == 0 {
                    0.0
                } else {
                    1.0 - received as f32 / expected as f32
                };

                cur_avg = f32::mul_add(loss, weight, cur_avg);
                total_weight += weight;
                weight /= 3.0;
            }
        }

        if total_weight == 0.0 {
            0.0
        } else {
            cur_avg / total_weight
        }
    }

    /// Return stats from the tunnel:
    /// * Time since last handshake in seconds
    /// * Data bytes sent
    /// * Data bytes received
    /// * Estimated packet loss
    /// * Round-trip time of the last handshake we initiated, in milliseconds
    ///
    /// The time since the last handshake is measured on the crate clock, like
    /// [`Tunn::time_since_last_handshake`]. The round-trip time is always measured on the
    /// real clock, whatever clock drives [`Tunn::update_timers_at`]. The byte counts stop at
    /// `usize::MAX` instead of wrapping.
    pub fn stats(&self) -> (Option<Duration>, usize, usize, f32, Option<u32>) {
        let time = self.time_since_last_handshake();
        let tx_bytes = self.tx_bytes;
        let rx_bytes = self.rx_bytes;
        let loss = self.estimate_loss();
        let rtt = self.handshake.last_rtt;

        (time, tx_bytes, rx_bytes, loss, rtt)
    }

    /// Data bytes sent: the second field of [`Tunn::stats`], without computing the others.
    pub const fn tx_bytes(&self) -> usize {
        self.tx_bytes
    }

    /// Round-trip time of the last handshake we initiated, in milliseconds: the last field of
    /// [`Tunn::stats`], without computing the others.
    pub const fn last_handshake_rtt(&self) -> Option<u32> {
        self.handshake.last_rtt
    }
}

#[cfg(test)]
mod property_tests;

#[cfg(test)]
mod tests {
    use crate::noise::timers::{
        REJECT_AFTER_TIME, REKEY_AFTER_TIME, REKEY_ATTEMPT_TIME, REKEY_TIMEOUT,
    };

    use super::*;
    use std::time::Instant;

    fn create_two_tuns() -> (Tunn, Tunn) {
        let my_secret_key = x25519_dalek::StaticSecret::random();
        let my_public_key = x25519_dalek::PublicKey::from(&my_secret_key);
        let my_idx = crate::os_random::u32();

        let their_secret_key = x25519_dalek::StaticSecret::random();
        let their_public_key = x25519_dalek::PublicKey::from(&their_secret_key);
        let their_idx = crate::os_random::u32();

        let my_tun = Tunn::new(my_secret_key, their_public_key, None, None, my_idx, None);

        let their_tun = Tunn::new(their_secret_key, my_public_key, None, None, their_idx, None);

        (my_tun, their_tun)
    }

    fn create_handshake_init(tun: &mut Tunn) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let handshake_init = tun.format_handshake_initiation(&mut dst, false);
        assert!(matches!(handshake_init, TunnResult::WriteToNetwork(_)));
        let TunnResult::WriteToNetwork(sent) = handshake_init else {
            unreachable!();
        };
        let handshake_init = sent;

        handshake_init.into()
    }

    fn create_handshake_response(tun: &mut Tunn, handshake_init: &[u8]) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let handshake_resp = tun.decapsulate(None, handshake_init, &mut dst);
        assert!(matches!(handshake_resp, TunnResult::WriteToNetwork(_)));

        let TunnResult::WriteToNetwork(sent) = handshake_resp else {
            unreachable!();
        };
        let handshake_resp = sent;

        handshake_resp.into()
    }

    fn parse_handshake_resp(tun: &mut Tunn, handshake_resp: &[u8]) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let keepalive = tun.decapsulate(None, handshake_resp, &mut dst);
        assert!(matches!(keepalive, TunnResult::WriteToNetwork(_)));

        let TunnResult::WriteToNetwork(sent) = keepalive else {
            unreachable!();
        };
        let keepalive = sent;

        keepalive.into()
    }

    fn parse_keepalive(tun: &mut Tunn, keepalive: &[u8]) {
        let mut dst = vec![0u8; 2048];
        let keepalive = tun.decapsulate(None, keepalive, &mut dst);
        assert!(matches!(keepalive, TunnResult::Done));
    }

    fn create_two_tuns_and_handshake() -> (Tunn, Tunn) {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);

        (my_tun, their_tun)
    }

    #[test]
    fn byte_counters_saturate() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        my_tun.tx_bytes = usize::MAX - 1;
        their_tun.rx_bytes = usize::MAX - 1;
        let packet = create_ipv4_udp_packet();
        let mut sealed = vec![0u8; 2048];
        let mut opened = vec![0u8; 2048];

        let TunnResult::WriteToNetwork(datagram) = my_tun.encapsulate(&packet, &mut sealed) else {
            panic!("the packet is sealed");
        };
        assert!(matches!(
            their_tun.decapsulate(None, datagram, &mut opened),
            TunnResult::WriteToTunnelV4(..)
        ));
        let mut buf = vec![0u8; 2048];
        buf[DATA_HEADER_SZ..DATA_HEADER_SZ + packet.len()].copy_from_slice(&packet);
        assert!(matches!(
            my_tun.reserve_in_place(&mut buf, packet.len()),
            Reservation::Seal(_)
        ));

        assert_eq!(my_tun.stats().1, usize::MAX);
        assert_eq!(their_tun.stats().2, usize::MAX);
    }

    #[test]
    fn single_counters_match_the_stats() {
        let (mut my_tun, their_tun) = create_two_tuns_and_handshake();
        let packet = create_ipv4_udp_packet();
        let mut sealed = vec![0u8; 2048];
        assert!(matches!(
            my_tun.encapsulate(&packet, &mut sealed),
            TunnResult::WriteToNetwork(_)
        ));

        let (_, tx_bytes, _, _, rtt) = my_tun.stats();
        assert!(tx_bytes > 0);
        assert_eq!(my_tun.tx_bytes(), tx_bytes);
        assert!(rtt.is_some());
        assert_eq!(my_tun.last_handshake_rtt(), rtt);
        // The responder initiated no handshake.
        assert_eq!(their_tun.last_handshake_rtt(), None);
    }

    #[test]
    fn set_static_private_derives_the_public_key() {
        let their_secret_key = x25519_dalek::StaticSecret::random();
        let their_public_key = x25519_dalek::PublicKey::from(&their_secret_key);
        let old_secret_key = x25519_dalek::StaticSecret::random();
        let new_secret_key = x25519_dalek::StaticSecret::random();
        let new_public_key = x25519_dalek::PublicKey::from(&new_secret_key);
        let mut my_tun = Tunn::new(old_secret_key, their_public_key, None, None, 1, None);
        let mut their_tun = Tunn::new(their_secret_key, new_public_key, None, None, 2, None);

        // A public key that does not belong to the private key is not used.
        let unrelated = x25519_dalek::PublicKey::from([9u8; 32]);
        my_tun.set_static_private(new_secret_key, unrelated, None);

        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        parse_handshake_resp(&mut my_tun, &resp);
        assert_eq!(my_tun.handshake_count(), 1);
    }

    fn create_ipv4_udp_packet() -> Vec<u8> {
        let header =
            etherparse::PacketBuilder::ipv4([192, 168, 1, 2], [192, 168, 1, 3], 5).udp(5678, 23);
        let payload = [0, 1, 2, 3];
        let mut packet = Vec::<u8>::with_capacity(header.size(payload.len()));
        header.write(&mut packet, &payload).unwrap();
        packet
    }

    #[test]
    fn decapsulated_ipv4_rejects_invalid_header_bounds() {
        let (mut sender, mut receiver) = create_two_tuns_and_handshake();
        let mut cases = Vec::new();
        for ihl in 0..5 {
            cases.push((ihl, 20_u16));
        }
        cases.extend([(5, 0), (5, 19), (6, 20), (15, 59), (5, 65)]);
        for mode in 0..3 {
            for &(ihl, total) in &cases {
                let mut packet = [0_u8; 64];
                packet[0] = 0x40 | ihl;
                packet[2..4].copy_from_slice(&total.to_be_bytes());
                let mut wire = [0_u8; 256];
                let TunnResult::WriteToNetwork(data) = sender.encapsulate(&packet, &mut wire)
                else {
                    panic!("expected encrypted data");
                };
                let len = data.len();
                let mut output = [0_u8; 256];
                receiver.timers[TimerName::TimeCurrent] = std::time::Duration::from_secs(7);
                let before = receiver.timers[TimerName::TimeLastDataPacketReceived];
                let rx_before = receiver.rx_bytes;
                let result = match mode {
                    0 => receiver.decapsulate(None, &wire[..len], &mut output),
                    1 => receiver.decapsulate_in_place(None, &mut wire, len),
                    _ => {
                        let ticket = receiver.open_ticket(&wire[..len]).unwrap();
                        let plain_len = ticket.open(&mut wire[..len]).unwrap();
                        receiver.commit_open(&ticket, &mut wire[..len], plain_len)
                    }
                };
                assert!(
                    matches!(result, TunnResult::Err(WireGuardError::InvalidPacket)),
                    "mode={mode}, IHL={ihl}, total={total}: {result:?}"
                );
                assert_eq!(receiver.rx_bytes, rx_before);
                assert_eq!(
                    receiver.timers[TimerName::TimeLastDataPacketReceived],
                    before
                );
                assert_eq!(
                    receiver.timers[TimerName::TimeLastPacketReceived],
                    receiver.timers[TimerName::TimeCurrent]
                );
            }
        }
    }

    #[test]
    fn decapsulated_ipv4_accepts_options_and_trims_padding() {
        let (mut receiver, _) = create_two_tuns();
        for (ihl, total) in [(5, 20_u16), (6, 24), (6, 28), (15, 60)] {
            let mut packet = [0_u8; 64];
            packet[0] = 0x40 | ihl;
            packet[2..4].copy_from_slice(&total.to_be_bytes());
            packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
            // Zero-filled options are End of Option List and padding.
            let before = receiver.rx_bytes;
            receiver.timers[TimerName::TimeCurrent] = std::time::Duration::from_secs(7);
            let TunnResult::WriteToTunnelV4(delivered, src) =
                receiver.validate_decapsulated_packet(&mut packet)
            else {
                panic!("expected IPv4 delivery");
            };
            assert_eq!(delivered.len(), usize::from(total));
            assert_eq!(src, Ipv4Addr::new(192, 0, 2, 1));
            assert_eq!(receiver.rx_bytes, before + usize::from(total));
            assert_eq!(
                receiver.timers[TimerName::TimeLastDataPacketReceived],
                receiver.timers[TimerName::TimeCurrent]
            );
        }
    }

    #[test]
    fn decapsulated_keepalive_and_ipv6_bounds_are_unchanged() {
        let (mut receiver, _) = create_two_tuns();
        receiver.timers[TimerName::TimeCurrent] = std::time::Duration::from_secs(7);
        assert!(matches!(
            receiver.validate_decapsulated_packet(&mut []),
            TunnResult::Done
        ));
        assert_eq!(receiver.rx_bytes, 0);
        assert_eq!(
            receiver.timers[TimerName::TimeLastDataPacketReceived],
            std::time::Duration::ZERO
        );
        let mut packet = [0_u8; 48];
        packet[0] = 0x60;
        for payload_len in [0_u16, 8] {
            packet[4..6].copy_from_slice(&payload_len.to_be_bytes());
            let TunnResult::WriteToTunnelV6(delivered, _) =
                receiver.validate_decapsulated_packet(&mut packet)
            else {
                panic!("expected IPv6 delivery");
            };
            assert_eq!(delivered.len(), 40 + usize::from(payload_len));
        }
        packet[4..6].copy_from_slice(&9_u16.to_be_bytes());
        assert!(matches!(
            receiver.validate_decapsulated_packet(&mut packet),
            TunnResult::Err(WireGuardError::InvalidPacket)
        ));
        assert_eq!(receiver.rx_bytes, 88);
    }

    fn update_timer_results_in_handshake(tun: &mut Tunn, now: Instant) {
        let mut dst = vec![0u8; 2048];
        let result = tun.update_timers_at(now, &mut dst);
        assert!(matches!(result, TunnResult::WriteToNetwork(_)));
        let TunnResult::WriteToNetwork(data) = result else {
            unreachable!();
        };
        let packet_data = data;
        let packet = Tunn::parse_incoming_packet(packet_data).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));
    }

    #[test]
    fn create_two_tunnels_linked_to_eachother() {
        let (_my_tun, _their_tun) = create_two_tuns();
    }

    #[test]
    fn handshake_init() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let packet = Tunn::parse_incoming_packet(&init).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));
    }

    #[test]
    fn handshake_init_and_response() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let packet = Tunn::parse_incoming_packet(&resp).unwrap();
        assert!(matches!(packet, Packet::HandshakeResponse(_)));
    }

    #[test]
    fn full_handshake() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        let packet = Tunn::parse_incoming_packet(&keepalive).unwrap();
        assert!(matches!(packet, Packet::PacketData(_)));
    }

    #[test]
    fn full_handshake_plus_timers() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        // Time has not yet advanced so their is nothing to do
        assert!(matches!(my_tun.update_timers(&mut []), TunnResult::Done));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
    }

    #[test]
    fn new_handshake_after_two_mins() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 1024];
        let mut now = start(&mut [&mut my_tun, &mut their_tun]);

        // Advance time 1 second and "send" 1 packet so that we send a handshake
        // after the timeout
        now += Duration::from_secs(1);
        assert!(matches!(
            their_tun.update_timers_at(now, &mut []),
            TunnResult::Done
        ));
        assert!(matches!(
            my_tun.update_timers_at(now, &mut my_dst),
            TunnResult::Done
        ));
        let sent_packet_buf = create_ipv4_udp_packet();
        let data = my_tun.encapsulate(&sent_packet_buf, &mut my_dst);
        assert!(matches!(data, TunnResult::WriteToNetwork(_)));

        //Advance to timeout
        now += REKEY_AFTER_TIME;
        assert!(matches!(
            their_tun.update_timers_at(now, &mut []),
            TunnResult::Done
        ));
        update_timer_results_in_handshake(&mut my_tun, now);
    }

    #[test]
    fn handshake_no_resp_rekey_timeout() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        let now = start(&mut [&mut my_tun]);

        let init = create_handshake_init(&mut my_tun);
        let packet = Tunn::parse_incoming_packet(&init).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));

        // Retries wait REKEY_TIMEOUT plus up to 333 ms of jitter.
        update_timer_results_in_handshake(
            &mut my_tun,
            now + REKEY_TIMEOUT + Duration::from_millis(334),
        );
    }

    #[test]
    fn one_ip_packet() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 1024];
        let mut their_dst = [0u8; 1024];

        let sent_packet_buf = create_ipv4_udp_packet();

        let data = my_tun.encapsulate(&sent_packet_buf, &mut my_dst);
        assert!(matches!(data, TunnResult::WriteToNetwork(_)));
        let TunnResult::WriteToNetwork(sent) = data else {
            unreachable!();
        };
        let data = sent;

        let data = their_tun.decapsulate(None, data, &mut their_dst);
        assert!(matches!(data, TunnResult::WriteToTunnelV4(..)));
        let TunnResult::WriteToTunnelV4(recv, _addr) = data else {
            unreachable!();
        };
        let recv_packet_buf = recv;
        assert_eq!(sent_packet_buf, recv_packet_buf);
    }

    fn current_session(tun: &Tunn) -> &session::Session {
        tun.sessions[tun.current % N_SESSIONS]
            .as_ref()
            .expect("an established session")
    }

    fn is_handshake_init(result: &TunnResult<'_>) -> bool {
        matches!(
            result,
            TunnResult::WriteToNetwork(p)
                if matches!(Tunn::parse_incoming_packet(p), Ok(Packet::HandshakeInit(_)))
        )
    }

    #[test]
    fn rekey_after_messages_starts_a_handshake() {
        // Both the initiator and the responder rekey once their sending key is worn out.
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut dst = vec![0u8; 2048];
        for tun in [&mut my_tun, &mut their_tun] {
            current_session(tun).set_sending_counter(session::REKEY_AFTER_MESSAGES);
            assert!(is_handshake_init(&tun.update_timers(&mut dst)));
        }
    }

    #[test]
    fn exhausted_session_queues_the_packet_and_handshakes() {
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        current_session(&my_tun).set_sending_counter(session::REJECT_AFTER_MESSAGES);
        let mut dst = vec![0u8; 2048];
        let packet = create_ipv4_udp_packet();
        assert!(is_handshake_init(&my_tun.encapsulate(&packet, &mut dst)));
        assert_eq!(my_tun.packet_queue.len(), 1);
    }

    /// Two tunnels that each sent one initiation nobody answered, then one that crossed the
    /// other's and was answered, and got a local packet after the answer. Returns them with
    /// the response each one sent.
    fn crossed_initiations(now: Instant) -> ((Tunn, Vec<u8>), (Tunn, Vec<u8>)) {
        let secret_a = x25519::StaticSecret::random();
        let secret_b = x25519::StaticSecret::random();
        let public_a = x25519::PublicKey::from(&secret_a);
        let public_b = x25519::PublicKey::from(&secret_b);
        // The indices start at 0, as in a core: the sessions answered with take odd slots,
        // never the slot of the current session.
        let mut tun_a = Tunn::new(secret_a, public_b, None, None, 0, None);
        let mut tun_b = Tunn::new(secret_b, public_a, None, None, 0, None);
        advance(
            &mut now.clone(),
            Duration::ZERO,
            &mut [&mut tun_a, &mut tun_b],
        );

        let mut dst = vec![0u8; 2048];
        let [init_a, init_b] = [&mut tun_a, &mut tun_b].map(|tun| {
            create_handshake_init(tun);
            let TunnResult::WriteToNetwork(init) = tun.format_handshake_initiation(&mut dst, true)
            else {
                panic!("expected an initiation");
            };
            init.to_vec()
        });
        let resp_a = create_handshake_response(&mut tun_a, &init_b);
        let resp_b = create_handshake_response(&mut tun_b, &init_a);

        let packet = create_ipv4_udp_packet();
        for tun in [&mut tun_a, &mut tun_b] {
            // The packets wait for the response to the open initiation.
            assert!(matches!(
                tun.encapsulate(&packet, &mut dst),
                TunnResult::Done
            ));
            let mut buf = in_place_buffer(&packet);
            assert!(matches!(
                tun.reserve_in_place(&mut buf, packet.len()),
                Reservation::Done(TunnResult::Done)
            ));
            assert_eq!(tun.packet_queue.len(), 2);
        }
        ((tun_a, resp_a), (tun_b, resp_b))
    }

    #[test]
    fn crossed_initiations_with_a_local_packet_after_the_answer_connect() {
        let now = Instant::now();
        let ((mut a, resp_a), (mut b, resp_b)) = crossed_initiations(now);

        let keepalive_a = parse_handshake_resp(&mut a, &resp_b);
        let keepalive_b = parse_handshake_resp(&mut b, &resp_a);
        parse_keepalive(&mut a, &keepalive_b);
        parse_keepalive(&mut b, &keepalive_a);
        for tun in [&mut a, &mut b] {
            assert!(tun.has_session());
            let mut dst = vec![0u8; 2048];
            for _ in 0..2 {
                let TunnResult::WriteToNetwork(sent) = tun.send_queued_packet(&mut dst).0 else {
                    panic!("expected the queued packet");
                };
                assert!(matches!(
                    Tunn::parse_incoming_packet(sent),
                    Ok(Packet::PacketData(_))
                ));
            }
        }
        // The attempt is over: no retry follows.
        let mut later = now;
        advance(
            &mut later,
            REKEY_TIMEOUT + Duration::from_secs(4),
            &mut [&mut a, &mut b],
        );
    }

    #[test]
    fn crossed_initiations_with_lost_responses_connect_by_the_retry_timer() {
        let now = Instant::now();
        let ((mut a, _), (mut b, _)) = crossed_initiations(now);
        let mut dst = vec![0u8; 2048];
        advance(
            &mut now.clone(),
            REKEY_TIMEOUT.saturating_sub(Duration::from_millis(1)),
            &mut [&mut a, &mut b],
        );
        let TunnResult::WriteToNetwork(init) =
            a.update_timers_at(now + REKEY_TIMEOUT + Duration::from_millis(334), &mut dst)
        else {
            panic!("expected a retry");
        };
        let init = init.to_vec();
        let resp = create_handshake_response(&mut b, &init);
        let keepalive = parse_handshake_resp(&mut a, &resp);
        parse_keepalive(&mut b, &keepalive);
        assert!(a.has_session());
        assert!(b.has_session());
        // The confirmed session ends the attempt of the responder too.
        advance(
            &mut now.clone(),
            REKEY_TIMEOUT + Duration::from_secs(4),
            &mut [&mut b],
        );
    }

    #[test]
    fn an_attempt_whose_responses_are_all_lost_ends_after_the_attempt_time() {
        let now = Instant::now();
        let ((mut a, _), (mut b, _)) = crossed_initiations(now);
        let mut dst = vec![0u8; 2048];
        // The peer's retries arrive and are answered, the answers are lost.
        for tick in 1..360 {
            let at = now + Duration::from_millis(250) * tick;
            assert!(!matches!(
                a.update_timers_at(at, &mut dst),
                TunnResult::Err(_)
            ));
            if let TunnResult::WriteToNetwork(init) = b.update_timers_at(at, &mut dst) {
                let init = init.to_vec();
                create_handshake_response(&mut a, &init);
            }
        }
        expect_expiry(&mut a, now + REKEY_ATTEMPT_TIME);
        assert_eq!(a.expiry_cause(), Some(ExpiryCause::HandshakeTimeout));

        // A packet starts a new attempt.
        let packet = create_ipv4_udp_packet();
        assert!(is_handshake_init(&a.encapsulate(&packet, &mut dst)));
    }

    /// Two tunnels whose indices start at 0, as in a core.
    fn create_two_tuns_from_index_zero() -> (Tunn, Tunn) {
        let secret_a = x25519::StaticSecret::random();
        let secret_b = x25519::StaticSecret::random();
        let public_a = x25519::PublicKey::from(&secret_a);
        let public_b = x25519::PublicKey::from(&secret_b);
        (
            Tunn::new(secret_a, public_b, None, None, 0, None),
            Tunn::new(secret_b, public_a, None, None, 0, None),
        )
    }

    /// Sends an initiation, also while another one is open.
    fn force_handshake_init(tun: &mut Tunn) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let TunnResult::WriteToNetwork(init) = tun.format_handshake_initiation(&mut dst, true)
        else {
            panic!("expected an initiation");
        };
        init.to_vec()
    }

    /// Completes the handshake of `initiator` with the response `resp`; both ends then send
    /// on the new session.
    fn complete_handshake(initiator: &mut Tunn, responder: &mut Tunn, resp: &[u8]) {
        let Ok(Packet::HandshakeResponse(parsed)) = Tunn::parse_incoming_packet(resp) else {
            panic!("expected a response");
        };
        let index = parsed.sender_idx;
        let keepalive = parse_handshake_resp(initiator, resp);
        assert_ne!(responder.sending_session_index(), Some(index));
        parse_keepalive(responder, &keepalive);
        assert_eq!(responder.sending_session_index(), Some(index));
        send_data(responder, initiator);
        send_data(initiator, responder);
    }

    #[test]
    fn an_answered_session_of_a_new_tunnel_waits_for_its_confirmation() {
        let packet = create_ipv4_udp_packet();
        for unanswered in 0..=8 {
            let (mut a, mut b) = create_two_tuns_from_index_zero();
            for _ in 0..unanswered {
                force_handshake_init(&mut b);
            }
            let init = create_handshake_init(&mut a);
            let resp = create_handshake_response(&mut b, &init);

            assert!(!b.has_session(), "{unanswered} earlier initiations");
            assert_eq!(b.sending_session_index(), None);
            assert_eq!(b.remote_index(), None);
            let mut buf = in_place_buffer(&packet);
            assert!(
                matches!(
                    b.reserve_in_place(&mut buf, packet.len()),
                    Reservation::Done(TunnResult::Done | TunnResult::WriteToNetwork(_))
                ),
                "{unanswered} earlier initiations"
            );
            // The packet above opened an attempt if there was none.
            let mut dst = vec![0u8; 2048];
            assert!(matches!(b.encapsulate(&packet, &mut dst), TunnResult::Done));
            assert_eq!(b.packet_queue.len(), 2);

            complete_handshake(&mut a, &mut b, &resp);
        }
    }

    #[test]
    fn answered_sessions_do_not_replace_the_sending_session() {
        // Each start puts the sending session of the responder into another slot.
        for earlier in 0..N_SESSIONS {
            let (mut a, mut b) = create_two_tuns_from_index_zero();
            for _ in 0..earlier {
                force_handshake_init(&mut b);
            }
            let init = create_handshake_init(&mut a);
            let resp = create_handshake_response(&mut b, &init);
            complete_handshake(&mut a, &mut b, &resp);
            let sending = b.sending_session_index();

            let packet = create_ipv4_udp_packet();
            let mut last = Vec::new();
            for answered in 1..=9 {
                let mut buf = in_place_buffer(&packet);
                let Reservation::Seal(ticket) = b.reserve_in_place(&mut buf, packet.len()) else {
                    panic!("expected a ticket");
                };
                let init = force_handshake_init(&mut a);
                last = create_handshake_response(&mut b, &init);
                assert_eq!(
                    b.sending_session_index(),
                    sending,
                    "{earlier} earlier initiations, {answered} answered"
                );
                assert!(b.is_live(&ticket));
                send_data(&mut b, &mut a);
                send_data(&mut a, &mut b);
            }
            complete_handshake(&mut a, &mut b, &last);
        }
    }

    #[test]
    fn peer_with_a_low_order_static_key_gets_no_handshake() {
        let secret_key = x25519_dalek::StaticSecret::random();
        let peer_public_key = x25519_dalek::PublicKey::from([0u8; 32]);
        let mut tun = Tunn::new(secret_key, peer_public_key, None, None, 1, None);
        let mut dst = vec![0u8; 2048];

        assert!(matches!(
            tun.format_handshake_initiation(&mut dst, true),
            TunnResult::Err(WireGuardError::WrongKey)
        ));
        let packet = create_ipv4_udp_packet();
        assert!(matches!(
            tun.encapsulate(&packet, &mut dst),
            TunnResult::Err(WireGuardError::WrongKey)
        ));
        assert!(!tun.handshake.is_in_progress());
    }

    fn create_ipv4_udp_packet_with_payload(payload: &[u8]) -> Vec<u8> {
        let header =
            etherparse::PacketBuilder::ipv4([192, 168, 1, 2], [192, 168, 1, 3], 5).udp(5678, 23);
        let mut packet = Vec::<u8>::with_capacity(header.size(payload.len()));
        header.write(&mut packet, payload).unwrap();
        packet
    }

    #[test]
    fn data_packets_are_padded_to_a_multiple_of_16() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let sent = create_ipv4_udp_packet_with_payload(&[7]);
        assert_eq!(sent.len(), 29);

        let mut dst = vec![0u8; 2048];
        let TunnResult::WriteToNetwork(encrypted) = my_tun.encapsulate(&sent, &mut dst) else {
            unreachable!();
        };
        // header (16) + plaintext padded to 32 + tag (16)
        assert_eq!(encrypted.len(), 16 + 32 + 16);

        let encrypted = encrypted.to_vec();
        let mut their_dst = vec![0u8; 2048];
        let TunnResult::WriteToTunnelV4(received, _) =
            their_tun.decapsulate(None, &encrypted, &mut their_dst)
        else {
            unreachable!();
        };
        // The receiver strips the padding using the IP length field.
        assert_eq!(received, &sent[..]);
    }

    #[test]
    fn padding_stops_at_the_pad_limit() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let sent = create_ipv4_udp_packet_with_payload(&[7; 11]);
        assert_eq!(sent.len(), 39);

        // (limit, padded plaintext): no limit pads to 48; a limit inside the padding stops
        // it there; a limit at or below the packet pads nothing.
        for (limit, padded) in [
            (None, 48),
            (Some(48), 48),
            (Some(1280), 48),
            (Some(42), 42),
            (Some(39), 39),
            (Some(20), 39),
        ] {
            my_tun.set_pad_limit(limit);
            let mut buf = vec![0u8; 2048];
            buf[DATA_HEADER_SZ..DATA_HEADER_SZ + sent.len()].copy_from_slice(&sent);
            let TunnResult::WriteToNetwork(encrypted) =
                my_tun.encapsulate_in_place(&mut buf, sent.len())
            else {
                unreachable!();
            };
            assert_eq!(encrypted.len(), 16 + padded + 16, "limit {limit:?}");

            let encrypted = encrypted.to_vec();
            let mut their_dst = vec![0u8; 2048];
            let TunnResult::WriteToTunnelV4(received, _) =
                their_tun.decapsulate(None, &encrypted, &mut their_dst)
            else {
                unreachable!();
            };
            assert_eq!(received, &sent[..], "limit {limit:?}");
        }
    }

    #[test]
    fn queued_packets_honor_the_pad_limit() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        my_tun.set_pad_limit(Some(42));
        let sent = create_ipv4_udp_packet_with_payload(&[7; 11]);

        // No session yet: the packet is queued behind a handshake initiation.
        let mut dst = vec![0u8; 2048];
        let TunnResult::WriteToNetwork(init) = my_tun.encapsulate(&sent, &mut dst) else {
            unreachable!();
        };
        let init = init.to_vec();
        let TunnResult::WriteToNetwork(resp) = their_tun.decapsulate(None, &init, &mut dst) else {
            unreachable!();
        };
        let resp = resp.to_vec();
        let TunnResult::WriteToNetwork(keepalive) = my_tun.decapsulate(None, &resp, &mut dst)
        else {
            unreachable!();
        };
        let keepalive = keepalive.to_vec();
        assert!(matches!(
            their_tun.decapsulate(None, &keepalive, &mut dst),
            TunnResult::Done
        ));

        let TunnResult::WriteToNetwork(queued) = my_tun.decapsulate(None, &[], &mut dst) else {
            unreachable!();
        };
        assert_eq!(queued.len(), 16 + 42 + 16);
    }

    /// Runs a full handshake, initiated by `initiator`; returns whether it completed.
    fn rehandshake(initiator: &mut Tunn, responder: &mut Tunn) -> bool {
        let mut dst = vec![0u8; 2048];
        let TunnResult::WriteToNetwork(init) =
            initiator.format_handshake_initiation(&mut dst, true)
        else {
            return false;
        };
        let init = init.to_vec();
        let TunnResult::WriteToNetwork(resp) = responder.decapsulate(None, &init, &mut dst) else {
            return false;
        };
        let resp = resp.to_vec();
        matches!(
            initiator.decapsulate(None, &resp, &mut dst),
            TunnResult::WriteToNetwork(_)
        )
    }

    #[test]
    fn preshared_key_change_applies_to_the_next_handshake() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();

        // Only one side knows the new key: the handshake cannot complete.
        my_tun.set_preshared_key(Some([7; 32]));
        assert!(!rehandshake(&mut my_tun, &mut their_tun));

        their_tun.set_preshared_key(Some([7; 32]));
        assert!(rehandshake(&mut my_tun, &mut their_tun));
    }

    #[test]
    fn handshake_count_grows_by_one_per_completed_handshake() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        assert_eq!(my_tun.handshake_count(), 0);
        assert_eq!(their_tun.handshake_count(), 0);

        for count in 1..=2 {
            assert!(rehandshake(&mut my_tun, &mut their_tun));
            assert_eq!(my_tun.handshake_count(), count);
            // The responder counts the handshake once the initiator confirms it.
            assert_eq!(their_tun.handshake_count(), count - 1);
            send_data(&mut my_tun, &mut their_tun);
            assert_eq!(their_tun.handshake_count(), count);
        }
    }

    #[test]
    fn preshared_key_change_keeps_the_live_session() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        my_tun.set_preshared_key(Some([7; 32]));

        let packet = create_ipv4_udp_packet();
        let mut dst = vec![0u8; 2048];
        let TunnResult::WriteToNetwork(data) = my_tun.encapsulate(&packet, &mut dst) else {
            unreachable!();
        };
        let data = data.to_vec();
        let mut their_dst = vec![0u8; 2048];
        assert!(matches!(
            their_tun.decapsulate(None, &data, &mut their_dst),
            TunnResult::WriteToTunnelV4(..)
        ));
    }

    #[test]
    fn persistent_keepalive_can_be_changed() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        assert_eq!(my_tun.persistent_keepalive(), None);
        my_tun.set_persistent_keepalive(Some(25));
        assert_eq!(my_tun.persistent_keepalive(), Some(25));
        my_tun.set_persistent_keepalive(None);
        assert_eq!(my_tun.persistent_keepalive(), None);
    }

    /// Starts the timers of `tuns` on a test clock, whose current time is returned; nothing may
    /// be due.
    fn start(tuns: &mut [&mut Tunn]) -> Instant {
        let mut now = Instant::now();
        advance(&mut now, Duration::ZERO, tuns);
        now
    }

    /// Advances the test clock `now` and runs the timers, as the device does every 250 ms;
    /// nothing may be due.
    fn advance(now: &mut Instant, d: Duration, tuns: &mut [&mut Tunn]) {
        *now += d;
        let mut dst = vec![0u8; 2048];
        for tun in tuns {
            assert!(matches!(
                tun.update_timers_at(*now, &mut dst),
                TunnResult::Done
            ));
        }
    }

    /// Sends one data packet from `from` to `to`.
    fn send_data(from: &mut Tunn, to: &mut Tunn) {
        let packet = create_ipv4_udp_packet();
        let mut dst = vec![0u8; 2048];
        let TunnResult::WriteToNetwork(data) = from.encapsulate(&packet, &mut dst) else {
            panic!("expected a data packet");
        };
        let data = data.to_vec();
        assert!(matches!(
            to.decapsulate(None, &data, &mut dst),
            TunnResult::WriteToTunnelV4(..)
        ));
    }

    fn is_keepalive(result: &TunnResult<'_>) -> bool {
        matches!(result, TunnResult::WriteToNetwork(p) if p.len() == 32)
    }

    #[test]
    fn passive_keepalive_is_timed_from_the_received_data() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut dst = vec![0u8; 2048];
        let mut now = start(&mut [&mut my_tun, &mut their_tun]);

        // A long idle period, then the peer sends data.
        advance(
            &mut now,
            Duration::from_secs(60),
            &mut [&mut my_tun, &mut their_tun],
        );
        send_data(&mut their_tun, &mut my_tun);

        // The keepalive is due KEEPALIVE_TIMEOUT after the data, not right away.
        advance(&mut now, Duration::from_secs(9), &mut [&mut my_tun]);
        now += Duration::from_secs(1);
        assert!(is_keepalive(&my_tun.update_timers_at(now, &mut dst)));
    }

    #[test]
    fn handshake_after_unanswered_data_is_timed_from_the_sent_data() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut dst = vec![0u8; 2048];
        let mut now = start(&mut [&mut my_tun, &mut their_tun]);

        // A long idle period, then we send data the peer does not answer.
        advance(
            &mut now,
            Duration::from_secs(60),
            &mut [&mut my_tun, &mut their_tun],
        );
        let packet = create_ipv4_udp_packet();
        assert!(matches!(
            my_tun.encapsulate(&packet, &mut dst),
            TunnResult::WriteToNetwork(_)
        ));

        // The handshake is due KEEPALIVE_TIMEOUT + REKEY_TIMEOUT after the data.
        advance(&mut now, Duration::from_secs(14), &mut [&mut my_tun]);
        now += Duration::from_secs(1);
        assert!(is_handshake_init(&my_tun.update_timers_at(now, &mut dst)));
    }

    #[test]
    fn persistent_keepalive_is_sent_when_enabled() {
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        let mut dst = vec![0u8; 2048];
        my_tun.set_persistent_keepalive(Some(25));
        assert!(is_keepalive(&my_tun.update_timers(&mut dst)));
        assert!(matches!(my_tun.update_timers(&mut dst), TunnResult::Done));
    }

    #[test]
    fn persistent_keepalive_is_not_sent_while_traffic_flows() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut dst = vec![0u8; 2048];
        let mut now = Instant::now();
        my_tun.set_persistent_keepalive(Some(25));
        assert!(is_keepalive(&my_tun.update_timers_at(now, &mut dst)));

        // Data out, keepalive back, every 10 s: the 25 s interval never elapses.
        for _ in 0..4 {
            advance(&mut now, Duration::from_secs(10), &mut [&mut my_tun]);
            send_data(&mut my_tun, &mut their_tun);
            let TunnResult::WriteToNetwork(keepalive) = their_tun.encapsulate(&[], &mut dst) else {
                panic!("expected a keepalive");
            };
            let keepalive = keepalive.to_vec();
            assert!(matches!(
                my_tun.decapsulate(None, &keepalive, &mut dst),
                TunnResult::Done
            ));
        }

        // Once the tunnel is idle for the interval, the keepalive is sent.
        advance(&mut now, Duration::from_secs(24), &mut [&mut my_tun]);
        now += Duration::from_secs(1);
        assert!(is_keepalive(&my_tun.update_timers_at(now, &mut dst)));
    }

    #[test]
    fn handshake_retry_jitter_is_at_most_333ms() {
        for _ in 0..1000 {
            assert!(timers::handshake_jitter() <= Duration::from_millis(333));
        }
    }

    /// Reads `packet` into a buffer laid out for `encapsulate_in_place`.
    fn in_place_buffer(packet: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 2048];
        buf[DATA_HEADER_SZ..DATA_HEADER_SZ + packet.len()].copy_from_slice(packet);
        buf
    }

    #[test]
    fn in_place_round_trip_does_not_copy() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let sent = create_ipv4_udp_packet_with_payload(&[1, 2, 3]);

        let mut buf = in_place_buffer(&sent);
        let buf_start = buf.as_ptr();
        let TunnResult::WriteToNetwork(datagram) =
            my_tun.encapsulate_in_place(&mut buf, sent.len())
        else {
            panic!("expected a data packet");
        };
        // Sealed where it was read: the datagram starts at the buffer itself.
        assert_eq!(datagram.as_ptr(), buf_start);
        let len = datagram.len();

        let TunnResult::WriteToTunnelV4(received, _) =
            their_tun.decapsulate_in_place(None, &mut buf, len)
        else {
            panic!("expected an IPv4 packet");
        };
        // Opened where it arrived: the plaintext sits right behind the data header.
        assert_eq!(received.as_ptr(), buf_start.wrapping_add(DATA_HEADER_SZ));
        assert_eq!(received, &sent[..]);
    }

    #[test]
    fn in_place_and_copying_paths_interoperate() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let sent = create_ipv4_udp_packet();

        // in-place -> copying
        let mut buf = in_place_buffer(&sent);
        let TunnResult::WriteToNetwork(datagram) =
            my_tun.encapsulate_in_place(&mut buf, sent.len())
        else {
            unreachable!();
        };
        let datagram = datagram.to_vec();
        let mut dst = vec![0u8; 2048];
        assert!(matches!(
            their_tun.decapsulate(None, &datagram, &mut dst),
            TunnResult::WriteToTunnelV4(p, _) if p == &sent[..]
        ));

        // copying -> in-place
        let TunnResult::WriteToNetwork(datagram) = their_tun.encapsulate(&sent, &mut dst) else {
            unreachable!();
        };
        let len = datagram.len();
        let mut buf = vec![0u8; 2048];
        buf[..len].copy_from_slice(datagram);
        assert!(matches!(
            my_tun.decapsulate_in_place(None, &mut buf, len),
            TunnResult::WriteToTunnelV4(p, _) if p == &sent[..]
        ));
    }

    #[test]
    fn in_place_without_session_queues_and_handshakes() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let sent = create_ipv4_udp_packet();
        let mut buf = in_place_buffer(&sent);
        let TunnResult::WriteToNetwork(init) = my_tun.encapsulate_in_place(&mut buf, sent.len())
        else {
            panic!("expected a handshake initiation");
        };
        assert!(matches!(
            Tunn::parse_incoming_packet(init),
            Ok(Packet::HandshakeInit(_))
        ));
        assert_eq!(my_tun.packet_queue.len(), 1);

        // The responder answers an initiation that arrived in its receive buffer.
        let len = init.len();
        let mut their_buf = vec![0u8; 2048];
        their_buf[..len].copy_from_slice(init);
        assert!(matches!(
            their_tun.decapsulate_in_place(None, &mut their_buf, len),
            TunnResult::WriteToNetwork(p)
                if matches!(Tunn::parse_incoming_packet(p), Ok(Packet::HandshakeResponse(_)))
        ));
    }

    #[test]
    fn in_place_rejects_a_buffer_without_room_for_the_tag() {
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        let sent = create_ipv4_udp_packet();
        let mut buf = in_place_buffer(&sent);
        buf.truncate(DATA_HEADER_SZ + sent.len() + 15);
        assert!(matches!(
            my_tun.encapsulate_in_place(&mut buf, sent.len()),
            TunnResult::Err(WireGuardError::DestinationBufferTooSmall)
        ));
    }

    /// Reserves a ticket for `packet` laid out in `buf`; panics without a session.
    fn reserve(tun: &mut Tunn, buf: &mut [u8], len: usize) -> SealTicket {
        match tun.reserve_in_place(buf, len) {
            Reservation::Seal(ticket) => ticket,
            Reservation::Done(result) => panic!("no ticket: {result:?}"),
        }
    }

    /// Opens `datagram` with a ticket and commits it on `tun`; returns the plaintext.
    fn open_and_commit(tun: &mut Tunn, datagram: &mut [u8]) -> Result<Vec<u8>, WireGuardError> {
        let ticket = tun.open_ticket(datagram)?;
        let plain_len = ticket.open(datagram)?;
        match tun.commit_open(&ticket, datagram, plain_len) {
            TunnResult::WriteToTunnelV4(packet, _) => Ok(packet.to_vec()),
            TunnResult::Err(e) => Err(e),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn tickets_round_trip_with_the_in_place_paths() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let sent = create_ipv4_udp_packet_with_payload(&[7; 33]);

        // Sealed with a ticket, opened in place.
        let mut buf = in_place_buffer(&sent);
        let ticket = reserve(&mut my_tun, &mut buf, sent.len());
        let len = ticket.seal(&mut buf).unwrap().len();
        let TunnResult::WriteToTunnelV4(received, _) =
            their_tun.decapsulate_in_place(None, &mut buf, len)
        else {
            panic!("expected an IPv4 packet");
        };
        assert_eq!(received, &sent[..]);

        // Sealed in place, opened with a ticket.
        let mut buf = in_place_buffer(&sent);
        let TunnResult::WriteToNetwork(datagram) =
            my_tun.encapsulate_in_place(&mut buf, sent.len())
        else {
            panic!("expected a data packet");
        };
        let len = datagram.len();
        assert_eq!(
            open_and_commit(&mut their_tun, &mut buf[..len]).unwrap(),
            sent
        );

        // Both ways with tickets, and the counters went on in order.
        let mut buf = in_place_buffer(&sent);
        let ticket = reserve(&mut my_tun, &mut buf, sent.len());
        // The handshake's keepalive took counter 0.
        assert_eq!(ticket.counter(), 3);
        let len = ticket.seal(&mut buf).unwrap().len();
        assert_eq!(
            open_and_commit(&mut their_tun, &mut buf[..len]).unwrap(),
            sent
        );
        let (_, tx, rx, ..) = my_tun.stats();
        assert_eq!(tx, 3 * sent.len());
        assert_eq!(their_tun.stats().2, 3 * sent.len());
        assert_eq!(rx, 0);
    }

    #[test]
    fn reserved_counters_are_never_handed_out_again() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let sent = create_ipv4_udp_packet();
        let mut counters = Vec::new();
        let mut datagrams = Vec::new();
        for i in 0..6 {
            let mut buf = in_place_buffer(&sent);
            if i % 2 == 0 {
                let ticket = reserve(&mut my_tun, &mut buf, sent.len());
                counters.push(ticket.counter());
                if i == 2 {
                    // Cancelled: its counter is skipped.
                    continue;
                }
                let len = ticket.seal(&mut buf).unwrap().len();
                buf.truncate(len);
            } else {
                let TunnResult::WriteToNetwork(datagram) =
                    my_tun.encapsulate_in_place(&mut buf, sent.len())
                else {
                    panic!("expected a data packet");
                };
                let len = datagram.len();
                counters.push(u64::from_le_bytes(buf[8..16].try_into().unwrap()));
                buf.truncate(len);
            }
            datagrams.push(buf);
        }
        // The handshake's keepalive took counter 0.
        assert_eq!(counters, [1, 2, 3, 4, 5, 6]);
        for mut datagram in datagrams {
            assert_eq!(
                open_and_commit(&mut their_tun, &mut datagram).unwrap(),
                sent
            );
        }
        // A worn-out key hands out nothing: the packet is queued behind a handshake.
        current_session(&my_tun).set_sending_counter(session::REJECT_AFTER_MESSAGES);
        let mut buf = in_place_buffer(&sent);
        assert!(matches!(
            my_tun.reserve_in_place(&mut buf, sent.len()),
            Reservation::Done(ref result) if is_handshake_init(result)
        ));
        assert_eq!(my_tun.packet_queue.len(), 1);
    }

    #[test]
    fn tickets_run_out_of_order_and_commit_in_order() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let packets: Vec<_> = (0..8u8)
            .map(|i| create_ipv4_udp_packet_with_payload(&[i; 5]))
            .collect();
        let mut bufs: Vec<_> = packets.iter().map(|p| in_place_buffer(p)).collect();
        let tickets: Vec<_> = bufs
            .iter_mut()
            .zip(&packets)
            .map(|(buf, p)| reserve(&mut my_tun, buf, p.len()))
            .collect();
        // Sealed in reverse.
        for (buf, ticket) in bufs.iter_mut().zip(&tickets).rev() {
            let len = ticket.seal(buf).unwrap().len();
            buf.truncate(len);
        }
        // Every ticket handed out before any is opened; opened in reverse, committed in order.
        let tickets: Vec<_> = bufs
            .iter()
            .map(|datagram| their_tun.open_ticket(datagram).unwrap())
            .collect();
        let lens: Vec<_> = bufs
            .iter_mut()
            .zip(&tickets)
            .rev()
            .map(|(datagram, ticket)| ticket.open(datagram).unwrap())
            .collect();
        for ((datagram, ticket), (len, packet)) in bufs
            .iter_mut()
            .zip(&tickets)
            .zip(lens.into_iter().rev().zip(&packets))
        {
            let TunnResult::WriteToTunnelV4(received, _) =
                their_tun.commit_open(ticket, datagram, len)
            else {
                panic!("expected an IPv4 packet");
            };
            assert_eq!(received, &packet[..]);
        }
    }

    #[test]
    fn a_duplicate_opened_at_the_same_time_is_rejected_at_commit() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let sent = create_ipv4_udp_packet();
        let mut buf = in_place_buffer(&sent);
        let TunnResult::WriteToNetwork(datagram) =
            my_tun.encapsulate_in_place(&mut buf, sent.len())
        else {
            panic!("expected a data packet");
        };
        let mut first = datagram.to_vec();
        let mut copy = first.clone();
        // Both pass the replay check while neither is committed.
        let tickets = [&first, &copy].map(|d| their_tun.open_ticket(d).unwrap());
        let first_len = tickets[0].open(&mut first).unwrap();
        let copy_len = tickets[1].open(&mut copy).unwrap();
        assert!(matches!(
            their_tun.commit_open(&tickets[0], &mut first, first_len),
            TunnResult::WriteToTunnelV4(..)
        ));
        assert!(matches!(
            their_tun.commit_open(&tickets[1], &mut copy, copy_len),
            TunnResult::Err(WireGuardError::InvalidCounter)
        ));
        // Once committed, a replay fails the check before it is opened.
        assert!(matches!(
            their_tun.open_ticket(&copy),
            Err(WireGuardError::DuplicateCounter)
        ));
    }

    #[test]
    fn tickets_keep_their_session_through_a_rekey_until_it_is_gone() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let sent = create_ipv4_udp_packet();
        let mut buf = in_place_buffer(&sent);
        let ticket = reserve(&mut my_tun, &mut buf, sent.len());
        let mut theirs = in_place_buffer(&sent);
        let TunnResult::WriteToNetwork(datagram) =
            their_tun.encapsulate_in_place(&mut theirs, sent.len())
        else {
            panic!("expected a data packet");
        };
        let len = datagram.len();
        let open = my_tun.open_ticket(&theirs[..len]).unwrap();

        // A rekey keeps the previous session: the jobs in flight finish with its keys.
        assert!(rehandshake(&mut my_tun, &mut their_tun));
        assert!(my_tun.is_live(&ticket));
        let sealed = ticket.seal(&mut buf).unwrap().len();
        assert_eq!(
            open_and_commit(&mut their_tun, &mut buf[..sealed]).unwrap(),
            sent
        );
        let plain_len = open.open(&mut theirs[..len]).unwrap();
        assert!(matches!(
            my_tun.commit_open(&open, &mut theirs[..len], plain_len),
            TunnResult::WriteToTunnelV4(..)
        ));

        // Once a newer session takes its slot, a ticket of the old one is dead.
        let mut buf = in_place_buffer(&sent);
        let ticket = reserve(&mut my_tun, &mut buf, sent.len());
        let mut rekeys = 0;
        while my_tun.is_live(&ticket) {
            assert!(rehandshake(&mut my_tun, &mut their_tun));
            rekeys += 1;
            assert!(rekeys <= N_SESSIONS, "the slot was never reused");
        }
        // The responder sends on the newest session once it is confirmed.
        send_data(&mut my_tun, &mut their_tun);
        let mut theirs = in_place_buffer(&sent);
        let TunnResult::WriteToNetwork(datagram) =
            their_tun.encapsulate_in_place(&mut theirs, sent.len())
        else {
            panic!("expected a data packet");
        };
        let len = datagram.len();
        let open = my_tun.open_ticket(&theirs[..len]).unwrap();
        let plain_len = open.open(&mut theirs[..len]).unwrap();
        // Keys cleared, e.g. on a new private key: the opened message is dropped.
        let private = x25519::StaticSecret::random();
        let public = x25519::PublicKey::from(&private);
        my_tun.set_static_private(private, public, None);
        assert!(matches!(
            my_tun.commit_open(&open, &mut theirs[..len], plain_len),
            TunnResult::Err(WireGuardError::NoCurrentSession)
        ));
    }

    /// Runs the timers of `tun` at `now` and expects the tunnel to expire.
    fn expect_expiry(tun: &mut Tunn, now: Instant) {
        let mut dst = vec![0u8; 2048];
        assert!(matches!(
            tun.update_timers_at(now, &mut dst),
            TunnResult::Err(WireGuardError::ConnectionExpired)
        ));
        assert!(tun.is_expired());
    }

    #[test]
    fn expiry_cause_is_none_on_a_fresh_tunnel_and_after_a_handshake() {
        let (my_tun, their_tun) = create_two_tuns();
        assert_eq!(my_tun.expiry_cause(), None);
        assert_eq!(their_tun.expiry_cause(), None);

        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut now = start(&mut [&mut my_tun, &mut their_tun]);
        advance(
            &mut now,
            Duration::from_secs(1),
            &mut [&mut my_tun, &mut their_tun],
        );
        assert_eq!(my_tun.expiry_cause(), None);
        assert_eq!(their_tun.expiry_cause(), None);
    }

    #[test]
    fn an_unanswered_initiation_expires_for_handshake_timeout() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        let now = start(&mut [&mut my_tun]);
        create_handshake_init(&mut my_tun);

        expect_expiry(&mut my_tun, now + REKEY_ATTEMPT_TIME);
        assert_eq!(my_tun.expiry_cause(), Some(ExpiryCause::HandshakeTimeout));
        // The expired state reports the same cause on later ticks.
        assert!(matches!(
            my_tun.update_timers_at(now + REKEY_ATTEMPT_TIME * 2, &mut []),
            TunnResult::Err(WireGuardError::ConnectionExpired)
        ));
        assert_eq!(my_tun.expiry_cause(), Some(ExpiryCause::HandshakeTimeout));
    }

    #[test]
    fn a_session_left_alone_expires_for_session_age() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let now = start(&mut [&mut my_tun, &mut their_tun]);

        expect_expiry(&mut my_tun, now + REJECT_AFTER_TIME * 3);
        expect_expiry(&mut their_tun, now + REJECT_AFTER_TIME * 3);
        assert_eq!(my_tun.expiry_cause(), Some(ExpiryCause::SessionAge));
        assert_eq!(their_tun.expiry_cause(), Some(ExpiryCause::SessionAge));
    }

    #[test]
    fn a_tunnel_without_a_session_expires_for_session_age() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        let now = start(&mut [&mut my_tun]);

        expect_expiry(&mut my_tun, now + REJECT_AFTER_TIME * 3);
        assert_eq!(my_tun.expiry_cause(), Some(ExpiryCause::SessionAge));
    }

    #[test]
    fn a_handshake_started_before_the_session_age_limit_keeps_its_attempt_time() {
        let (mut my_tun, _their_tun) = create_two_tuns_and_handshake();
        let now = start(&mut [&mut my_tun]);
        let mut dst = vec![0u8; 2048];

        // One second before the session is three times REJECT_AFTER_TIME old, a packet
        // starts a handshake.
        let started = now + (REJECT_AFTER_TIME * 3).saturating_sub(Duration::from_secs(1));
        let _ = my_tun.update_timers_at(started, &mut dst);
        let packet = create_ipv4_udp_packet();
        assert!(is_handshake_init(&my_tun.encapsulate(&packet, &mut dst)));

        // The age limit passes: the attempt goes on, with its packet.
        let result = my_tun.update_timers_at(started + Duration::from_secs(2), &mut dst);
        assert!(!matches!(
            result,
            TunnResult::Err(WireGuardError::ConnectionExpired)
        ));
        assert!(!my_tun.is_expired());
        assert_eq!(my_tun.packet_queue.len(), 1);

        // Unanswered, it ends after its own REKEY_ATTEMPT_TIME.
        expect_expiry(&mut my_tun, started + REKEY_ATTEMPT_TIME);
        assert_eq!(my_tun.expiry_cause(), Some(ExpiryCause::HandshakeTimeout));
    }

    #[test]
    fn an_expiry_counts_the_queued_packets_it_discards() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        let now = start(&mut [&mut my_tun]);
        let mut dst = vec![0u8; 2048];
        let packet = create_ipv4_udp_packet();
        assert!(is_handshake_init(&my_tun.encapsulate(&packet, &mut dst)));
        for _ in 0..2 {
            assert!(matches!(
                my_tun.encapsulate(&packet, &mut dst),
                TunnResult::Done
            ));
        }
        assert_eq!(my_tun.take_expired_packets(), 0);

        expect_expiry(&mut my_tun, now + REKEY_ATTEMPT_TIME);
        assert_eq!(my_tun.take_expired_packets(), 3);
        assert_eq!(my_tun.take_expired_packets(), 0);
    }

    #[test]
    fn a_handshake_initiation_after_the_expiry_clears_the_cause() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let now = start(&mut [&mut my_tun, &mut their_tun]);
        expect_expiry(&mut my_tun, now + REJECT_AFTER_TIME * 3);

        create_handshake_init(&mut my_tun);
        assert!(!my_tun.is_expired());
        assert_eq!(my_tun.expiry_cause(), None);

        // The next expiry reports its own cause.
        expect_expiry(
            &mut my_tun,
            now + REJECT_AFTER_TIME * 3 + REKEY_ATTEMPT_TIME,
        );
        assert_eq!(my_tun.expiry_cause(), Some(ExpiryCause::HandshakeTimeout));
    }

    /// Runs the timers of a tunnel whose peer never answers every 250 ms for 1200 s, after
    /// one handshake initiation at the start. Returns the times of the handshake initiations
    /// the timers sent and the number of expiries (runs of `ConnectionExpired` ticks).
    fn run_unanswered(persistent_keepalive: Option<u16>) -> (Vec<Duration>, usize) {
        let (mut my_tun, _their_tun) = create_two_tuns();
        my_tun.set_persistent_keepalive(persistent_keepalive);
        let start = Instant::now();
        let mut dst = vec![0u8; 2048];
        assert!(matches!(
            my_tun.update_timers_at(start, &mut dst),
            TunnResult::Done | TunnResult::WriteToNetwork(_)
        ));
        if !my_tun.handshake.is_in_progress() {
            create_handshake_init(&mut my_tun);
        }

        let mut initiations = Vec::new();
        let mut expiries = 0;
        let mut expired = false;
        for tick in 1..=4800 {
            let elapsed = Duration::from_millis(250) * tick;
            let result = my_tun.update_timers_at(start + elapsed, &mut dst);
            if is_handshake_init(&result) {
                initiations.push(elapsed);
            }
            let now_expired = matches!(result, TunnResult::Err(WireGuardError::ConnectionExpired));
            assert!(
                now_expired || matches!(result, TunnResult::Done | TunnResult::WriteToNetwork(_)),
                "{result:?}"
            );
            if now_expired && !expired {
                assert_eq!(my_tun.expiry_cause(), Some(ExpiryCause::HandshakeTimeout));
                expiries += 1;
            }
            expired = now_expired;
        }
        (initiations, expiries)
    }

    #[test]
    fn persistent_keepalive_starts_a_new_handshake_cycle_after_each_expiry() {
        let (initiations, expiries) = run_unanswered(Some(25));

        // Every cycle retries for REKEY_ATTEMPT_TIME, expires, and starts again one keepalive
        // interval later: 1200 s hold ten whole cycles of 115 s.
        assert_eq!(expiries, 10);
        let cycle_starts: Vec<Duration> = initiations
            .iter()
            .zip(initiations.iter().skip(1))
            .filter(|(previous, next)| next.saturating_sub(**previous) >= Duration::from_secs(25))
            .map(|(_, next)| *next)
            .collect();
        assert_eq!(cycle_starts.len(), 10);
        assert_eq!(
            cycle_starts.first(),
            Some(&(REKEY_ATTEMPT_TIME + Duration::from_secs(25)))
        );
        assert!(initiations.last() > Some(&Duration::from_secs(1150)));
        // Each cycle sends at most one initiation per REKEY_TIMEOUT: no per-tick resend.
        assert!(
            initiations.len() <= 11 * 18,
            "{} initiations",
            initiations.len()
        );
    }

    #[test]
    fn without_persistent_keepalive_an_expired_tunnel_stays_silent() {
        let (initiations, expiries) = run_unanswered(None);
        assert_eq!(expiries, 1);
        assert!(initiations.last() < Some(&REKEY_ATTEMPT_TIME));
    }
}
