// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! The send path: routing, outbound filters, sealing and transmission.

use std::collections::VecDeque;
use std::mem;
use std::net::IpAddr;
use std::num::NonZeroU64;
use std::time::Instant;

use nsplane_noise::noise::{DATA_HEADER_SZ, Tunn, TunnResult};
use nsplane_packet::{Ecn, HEADROOM, PacketBuf, PacketPool, Path, PeerId, TAILROOM};

use super::route_cache::Lookups;
use super::{BUF_SIZE, Clock, Core, HANDSHAKE_INIT_SZ, message_kind};
use crate::filter::Verdict;
use crate::job::{self, CryptoJob, Outcome};
use crate::peer::Peer;
use crate::policy::{HandshakeEgress, MessageKind, PathPolicy, Roam};
use crate::reasons;
use crate::types::{Event, Output, TrackedOutcome};

impl Core {
    /// Delivers `packet` as if it came from `peer`, bypassing the inbound filters and the
    /// allowed-IP source check.
    ///
    /// Part of the contract: no inbound [`PacketFilter`] sees the packet, so a stateful
    /// filter records nothing about it and a translating filter does not translate it.
    ///
    /// [`PacketFilter`]: crate::PacketFilter
    pub fn inject_inbound(&mut self, peer: PeerId, packet: PacketBuf) {
        self.outputs
            .push_back(Output::Deliver { from: peer, packet });
    }

    /// Runs `packet`, a plaintext IP packet attributed to `peer` that arrived on `from`,
    /// through the checks and filters of a decrypted transport data packet, sharing their
    /// code: the allowed-IP source check ([`reasons::SOURCE_NOT_ALLOWED`]), the peer's inbound
    /// destinations ([`reasons::DESTINATION_NOT_ALLOWED`]), the inbound filters in install
    /// order ([`PacketFilter::inbound_from`] with `from`), then `Output::Deliver`.
    ///
    /// As the tunnel does with decrypted data, the packet is cut to the length its IP header
    /// states. IPv4 requires IHL >= 5 and a header length no greater than the declared total
    /// length, which must fit in the buffer. IPv6 requires a 40-byte header and its declared
    /// payload within the buffer. A packet failing these version, header or length checks
    /// has no readable source and is dropped as [`reasons::SOURCE_NOT_ALLOWED`]. A `peer`
    /// that does not exist or was removed is dropped as [`reasons::UNKNOWN_PLAINTEXT_PEER`],
    /// never delivered; peer ids are never reused.
    ///
    /// Nothing about the packet is authenticated: no handshake accounting, no
    /// [`PathPolicy::on_authenticated`], no roaming and no `Event::Authenticated`; the
    /// peer's path stays as it is and `from` is only what the filters see. A delivered
    /// packet counts in the peer's `data_rx`, not in `rx`.
    ///
    /// [`PacketFilter::inbound_from`]: crate::PacketFilter::inbound_from
    pub fn receive_plaintext(&mut self, peer: PeerId, from: Path, mut packet: PacketBuf) {
        let Some(slot) = self.peers.slot(peer) else {
            self.pool.put(packet);
            return self.dropped(Some(peer), reasons::UNKNOWN_PLAINTEXT_PEER);
        };
        let Some((src, len)) = ip_source(packet.as_packet()) else {
            self.pool.put(packet);
            return self.dropped(Some(peer), reasons::SOURCE_NOT_ALLOWED);
        };
        packet.set_len(len);
        let dst = || Tunn::dst_address(packet.as_packet());
        if !self.addresses_allowed(peer, slot, src, dst, &mut Lookups::default()) {
            return self.pool.put(packet);
        }
        self.deliver_filtered(peer, Some(slot), from, None, packet, len);
    }

    /// Encrypts `packet` like `Input::Local`, bypassing the outbound filters.
    ///
    /// Part of the contract, which will not change silently: no outbound [`PacketFilter`]
    /// sees the packet. A stateful filter (e.g. `nsplane-acl`'s `AclFilter`) records no reply
    /// state for it, so the peer's replies are judged by the inbound rules alone, and a
    /// translating filter does not translate it.
    ///
    /// The packet is routed like a local one, so a packet routed to a peer marked with
    /// [`Core::set_plaintext_egress`] leaves as [`Output::Plaintext`] instead of sealed.
    ///
    /// [`PacketFilter`]: crate::PacketFilter
    pub fn inject_outbound(&mut self, packet: PacketBuf, now: Instant) {
        self.start_schedule(now);
        self.send(packet, false);
    }

    /// Encrypts `packet` for `peer` in its current session and transmits it on `path`
    /// (unmarked ECN), bypassing routing, the outbound filters and [`PathPolicy::select`]:
    /// e.g. a probe on a candidate path while the peer's traffic stays on its path, which is
    /// not changed. The tunnel counts it as sent data like any packet. Without a current
    /// session the packet is dropped as [`reasons::NO_SESSION`], neither queued nor a reason
    /// to start a handshake. Unknown peers are ignored.
    ///
    /// Like [`Core::inject_outbound`], part of the contract: no outbound [`PacketFilter`]
    /// sees the packet, so a stateful filter records no reply state for it (its replies are
    /// judged by the inbound rules alone) and a translating filter does not translate it.
    ///
    /// [`PacketFilter`]: crate::PacketFilter
    pub fn inject_outbound_on(
        &mut self,
        peer: PeerId,
        path: Path,
        packet: PacketBuf,
        now: Instant,
    ) {
        self.inject_on(peer, path, packet, now);
    }

    /// Seals an explicit receipt packet and reports any refusal before transport.
    #[doc(hidden)]
    pub fn inject_on(
        &mut self,
        peer: PeerId,
        path: Path,
        packet: PacketBuf,
        now: Instant,
    ) -> Option<&'static str> {
        self.start_schedule(now);
        let Some(p) = self
            .peers
            .slot(peer)
            .and_then(|slot| self.peers.at_mut(slot))
        else {
            not_sent(&mut self.outputs, token(&packet), None, reasons::NO_ROUTE);
            self.pool.put(packet);
            return Some(reasons::NO_ROUTE);
        };
        if !p.tunnel_mut().has_session() {
            not_sent(
                &mut self.outputs,
                token(&packet),
                Some(peer),
                reasons::NO_SESSION,
            );
            self.pool.put(packet);
            self.dropped(Some(peer), reasons::NO_SESSION);
            return Some(reasons::NO_SESSION);
        }
        let (mut packet, len) = self.layout_for_sealing(packet);
        let Some(p) = self.peers.peer_mut(peer) else {
            not_sent(&mut self.outputs, token(&packet), None, reasons::NO_ROUTE);
            self.pool.put(packet);
            return Some(reasons::NO_ROUTE);
        };
        let outcome = job::seal(&mut p.tunnel_mut(), &mut packet, len);
        let failure = match outcome {
            Outcome::Sealed(len)
                if matches!(
                    message_kind(packet.as_packet().get(..len).unwrap_or_default()),
                    MessageKind::Data | MessageKind::Keepalive
                ) =>
            {
                None
            }
            Outcome::Sealed(_) | Outcome::Queued => Some(reasons::NO_SESSION),
            _ => Some(reasons::ENCAPSULATE_ERROR),
        };
        record_sealed_initiation(p, self.clock, &packet, &outcome);
        let path = Path {
            ecn: Ecn::NotEct,
            ..path
        };
        sealed(
            &mut self.outputs,
            &mut self.pool,
            &Fixed(path),
            peer,
            p,
            packet,
            outcome,
            len,
        );
        failure
    }

    /// Encrypts a local packet in place and transmits it to the peer it is routed to.
    pub(super) fn send(&mut self, packet: PacketBuf, filter: bool) {
        let Some((id, slot, mut packet, len)) = self.prepare_send(packet, filter) else {
            return;
        };
        let Some(peer) = self.peers.at_mut(slot) else {
            not_sent(
                &mut self.outputs,
                token(&packet),
                Some(id),
                reasons::NO_ROUTE,
            );
            return self.pool.put(packet);
        };
        let outcome = job::seal(&mut peer.tunnel_mut(), &mut packet, len);
        record_sealed_initiation(peer, self.clock, &packet, &outcome);
        sealed(
            &mut self.outputs,
            &mut self.pool,
            self.policy.as_ref(),
            id,
            peer,
            packet,
            outcome,
            len,
        );
    }

    /// Hands out the encryption of a local packet as a job.
    pub(super) fn seal_job(&mut self, packet: PacketBuf) -> Option<CryptoJob> {
        let (id, slot, packet, len) = self.prepare_send(packet, true)?;
        let Some(peer) = self.peers.at_mut(slot) else {
            not_sent(
                &mut self.outputs,
                token(&packet),
                Some(id),
                reasons::NO_ROUTE,
            );
            self.pool.put(packet);
            return None;
        };
        let job = CryptoJob::seal(id, &mut peer.tunnel_mut(), packet, len);
        if let Some(outcome) = job.prepared_outcome() {
            record_sealed_initiation(peer, self.clock, &job.buf, outcome);
        }
        Some(job)
    }

    /// Routes a local packet, runs the outbound filters with `filter` and lays the packet out
    /// for sealing in place; returns its peer and the peer's slot, its buffer and its length.
    /// A packet routed to a peer marked for plaintext egress is handed out instead, and a
    /// tracked packet to a peer without a session is not sent.
    fn prepare_send(
        &mut self,
        mut packet: PacketBuf,
        filter: bool,
    ) -> Option<(PeerId, usize, PacketBuf, usize)> {
        let token = tracked_token(&mut packet);
        let route = match Tunn::dst_address(packet.as_packet()) {
            Some(dst) if self.peers.has_sources() => {
                self.routes
                    .route_from(&self.peers, src_address(packet.as_packet()), dst)
            }
            Some(dst) => self.routes.route(&self.peers, dst),
            None => None,
        };
        let Some((id, slot)) = route else {
            self.pool.put(packet);
            self.dropped(None, reasons::NO_ROUTE);
            not_sent(&mut self.outputs, token, None, reasons::NO_ROUTE);
            return None;
        };

        if filter {
            // Onion order: the chain is installed from the wire side to the local side, so
            // local packets meet it in reverse.
            for f in self.filters.iter().rev() {
                match f.outbound(id, &mut packet) {
                    Verdict::Accept => {}
                    Verdict::Drop { reason } => {
                        self.pool.put(packet);
                        self.dropped(Some(id), reason);
                        not_sent(&mut self.outputs, token, Some(id), reason);
                        return None;
                    }
                    Verdict::Handled => {
                        self.pool.put(packet);
                        not_sent(&mut self.outputs, token, Some(id), reasons::FILTER_HANDLED);
                        return None;
                    }
                }
            }
            // The tag of a tracked packet is its token: what a filter did to it or to the
            // marker is undone, and a marker a filter set on an untracked packet is cleared,
            // so it never yields a result (nor takes one of a tracked packet with its tag).
            if let Some(token) = token {
                packet.set_tag(Some(token));
                packet.set_tracked(true);
            } else {
                packet.set_tracked(false);
            }
        }

        if self.plaintext_egress && self.peers.at(slot).is_some_and(|p| p.plaintext_egress) {
            return self.plaintext_egress(id, packet, token);
        }
        if let Some(token) = token
            && self.peers.at(slot).is_some_and(|p| !p.has_session())
        {
            return self.no_session(id, packet, token);
        }

        let (packet, len) = self.layout_for_sealing(packet);
        Some((id, slot, packet, len))
    }

    /// Hands out a local packet routed to `id`, a peer marked for plaintext egress, untracked.
    #[cold]
    fn plaintext_egress(
        &mut self,
        id: PeerId,
        mut packet: PacketBuf,
        token: Option<NonZeroU64>,
    ) -> Option<(PeerId, usize, PacketBuf, usize)> {
        packet.set_tracked(false);
        not_sent(
            &mut self.outputs,
            token,
            Some(id),
            reasons::PLAINTEXT_EGRESS,
        );
        self.outputs.push_back(Output::Plaintext { to: id, packet });
        None
    }

    /// Drops a tracked local packet to `id`, which has no session, instead of queueing it,
    /// and starts the handshake that queueing it would start.
    #[cold]
    fn no_session(
        &mut self,
        id: PeerId,
        packet: PacketBuf,
        token: NonZeroU64,
    ) -> Option<(PeerId, usize, PacketBuf, usize)> {
        self.pool.put(packet);
        self.dropped(Some(id), reasons::NO_SESSION);
        not_sent(
            &mut self.outputs,
            Some(token),
            Some(id),
            reasons::NO_SESSION,
        );
        let peer = self.peers.peer_mut(id)?;
        let mut buf = self.pool.get_len(BUF_SIZE);
        let initiation = peer
            .tunnel_mut()
            .format_handshake_initiation(&mut buf.with_headroom_mut()[HEADROOM..], false);
        match initiation {
            TunnResult::WriteToNetwork(initiation) => {
                let len = initiation.len();
                peer.record_initiation(self.clock.initiation_time());
                buf.set_len(len);
                transmit(
                    &mut self.outputs,
                    &mut self.pool,
                    self.policy.as_ref(),
                    id,
                    peer,
                    MessageKind::HandshakeInit,
                    buf,
                );
            }
            // A handshake is in progress already.
            _ => self.pool.put(buf),
        }
        None
    }

    /// Lays a local packet out for sealing in place; returns its buffer and its length.
    pub(super) fn layout_for_sealing(&mut self, mut packet: PacketBuf) -> (PacketBuf, usize) {
        let len = packet.len();
        // The datagram is sealed in place with its data header in the headroom, so it starts
        // where it is written. The tail needs room for the tag and the padding, or for a
        // handshake initiation if the packet is queued instead.
        if packet.reserve_front(DATA_HEADER_SZ).is_err() {
            // E.g. a slice of a shared buffer: copy it behind the data header of a pooled
            // buffer, with its tag and receipt marker.
            let mut copy = self.pool.get((len + TAILROOM).max(HANDSHAKE_INIT_SZ));
            copy.set_len(DATA_HEADER_SZ + len);
            copy.as_packet_mut()[DATA_HEADER_SZ..].copy_from_slice(packet.as_packet());
            copy.set_tag(packet.tag());
            if packet.is_explicitly_tracked() {
                copy.set_explicitly_tracked();
            } else {
                copy.set_tracked(packet.is_tracked());
            }
            self.pool.put(mem::replace(&mut packet, copy));
        }
        packet.set_len((DATA_HEADER_SZ + len + TAILROOM).max(HANDSHAKE_INIT_SZ));
        (packet, len)
    }

    /// Transmits the packets the tunnel of `peer` queued while it had no session.
    pub(super) fn flush_queue(&mut self, id: PeerId) {
        let Some(peer) = self.peers.peer_mut(id) else {
            return;
        };
        loop {
            let mut buf = self.pool.get_len(BUF_SIZE);
            let (queued, tag) = peer
                .tunnel_mut()
                .send_queued_packet(&mut buf.with_headroom_mut()[HEADROOM..]);
            let TunnResult::WriteToNetwork(packet) = queued else {
                return self.pool.put(buf);
            };
            // Without a session the tunnel answers with a handshake initiation instead.
            let kind = message_kind(packet);
            if kind == MessageKind::HandshakeInit {
                peer.record_initiation(self.clock.initiation_time());
            }
            let len = packet.len();
            buf.set_len(len);
            buf.set_tag(tag);
            transmit(
                &mut self.outputs,
                &mut self.pool,
                self.policy.as_ref(),
                id,
                peer,
                kind,
                buf,
            );
        }
    }

    /// Transmits a message of `kind` to `peer` on the explicit egress or the chosen path.
    pub(super) fn transmit(
        &mut self,
        id: PeerId,
        kind: MessageKind,
        mut data: PacketBuf,
        egress: Option<HandshakeEgress>,
    ) {
        let Some(peer) = self.peers.peer_mut(id) else {
            return self.pool.put(data);
        };
        let fixed;
        let policy: &dyn PathPolicy = if let Some(egress) = egress {
            data.set_tag(egress.tag);
            fixed = Fixed(Path {
                ecn: Ecn::NotEct,
                ..egress.path
            });
            &fixed
        } else {
            self.policy.as_ref()
        };
        transmit(
            &mut self.outputs,
            &mut self.pool,
            policy,
            id,
            peer,
            kind,
            data,
        );
    }
}

/// A policy that sends everything on one path, for [`Core::inject_outbound_on`].
pub(super) struct Fixed(pub(super) Path);

impl PathPolicy for Fixed {
    fn select(&self, _peer: PeerId, _kind: MessageKind) -> Option<Path> {
        Some(self.0)
    }

    fn on_authenticated(&self, _peer: PeerId, _from: &Path, _kind: MessageKind) -> Roam {
        Roam::Keep
    }
}

/// Records an initiation formatted in the local packet's buffer.
fn record_sealed_initiation(peer: &mut Peer, clock: Clock, buf: &PacketBuf, outcome: &Outcome) {
    if matches!(outcome, Outcome::Sealed(HANDSHAKE_INIT_SZ))
        && let Some(datagram) = buf.as_packet().get(..HANDSHAKE_INIT_SZ)
        && message_kind(datagram) == MessageKind::HandshakeInit
    {
        peer.record_initiation(clock.initiation_time());
    }
}

/// Transmits the local packet of `plain_len` bytes that peer `id`'s tunnel sealed in `packet`
/// with `outcome`. A data message keeps the packet's tag and receipt marker, and a tracked one
/// is reported sealed right before it; any other message clears both.
#[allow(
    clippy::too_many_arguments,
    reason = "the parts of the core it needs, borrowed apart"
)]
pub(super) fn sealed(
    outputs: &mut VecDeque<Output>,
    pool: &mut PacketPool,
    policy: &dyn PathPolicy,
    id: PeerId,
    peer: &mut Peer,
    mut packet: PacketBuf,
    outcome: Outcome,
    plain_len: usize,
) {
    let sealed_len = match outcome {
        Outcome::Sealed(len) => len,
        // Queued behind a handshake in progress; a tracked packet never is, the send path
        // checks for a session first.
        Outcome::Queued => {
            not_sent(outputs, token(&packet), Some(id), reasons::NO_SESSION);
            return pool.put(packet);
        }
        Outcome::Failed(e) => {
            tracing::debug!(message = "Encapsulate error", error = ?e);
            let token = token(&packet);
            pool.put(packet);
            outputs.push_back(Output::Event(Event::Dropped {
                peer: Some(id),
                reason: reasons::ENCAPSULATE_ERROR,
            }));
            return not_sent(outputs, token, Some(id), reasons::ENCAPSULATE_ERROR);
        }
        Outcome::Opened { .. } | Outcome::Unexpected => {
            tracing::debug!("Unexpected result from encapsulate");
            not_sent(
                outputs,
                token(&packet),
                Some(id),
                reasons::ENCAPSULATE_ERROR,
            );
            return pool.put(packet);
        }
    };
    packet.set_len(sealed_len);
    let kind = message_kind(packet.as_packet());
    let tracked = if kind == MessageKind::Data {
        token(&packet).map(|token| (token, plain_len))
    } else {
        // A handshake initiation written into the buffer of a packet queued behind it: the
        // buffer is no longer that packet.
        not_sent(outputs, token(&packet), Some(id), reasons::NO_SESSION);
        if kind != MessageKind::Keepalive || !packet.is_explicitly_tracked() {
            packet.set_tag(None);
            packet.set_tracked(false);
        }
        None
    };
    transmit_tracked(outputs, pool, policy, id, peer, kind, packet, tracked);
}

/// Queues `data` for peer `id` on the path the policy selects for `kind`, or on the peer's
/// current path, and counts it as sent; drops it if there is neither.
pub(super) fn transmit(
    outputs: &mut VecDeque<Output>,
    pool: &mut PacketPool,
    policy: &dyn PathPolicy,
    id: PeerId,
    peer: &mut Peer,
    kind: MessageKind,
    data: PacketBuf,
) {
    transmit_tracked(outputs, pool, policy, id, peer, kind, data, None);
}

/// [`transmit`], reporting the datagram of a tracked packet (its token and plaintext length)
/// sealed right before it, or not sent.
#[allow(
    clippy::too_many_arguments,
    reason = "the parts of the core it needs, borrowed apart"
)]
fn transmit_tracked(
    outputs: &mut VecDeque<Output>,
    pool: &mut PacketPool,
    policy: &dyn PathPolicy,
    id: PeerId,
    peer: &mut Peer,
    kind: MessageKind,
    data: PacketBuf,
    tracked: Option<(NonZeroU64, usize)>,
) {
    let current = peer.path();
    if let Some(path) = policy.select(id, kind).or(current) {
        peer.add_tx(data.len() as u64);
        if kind == MessageKind::HandshakeInit {
            peer.initiation_sent();
        }
        if let Some((tag, bytes)) = tracked {
            outputs.push_back(Output::Tracked {
                tag,
                peer: Some(id),
                outcome: TrackedOutcome::Sealed { bytes },
            });
        }
        outputs.push_back(Output::Transmit { path, data });
    } else {
        pool.put(data);
        outputs.push_back(Output::Event(Event::Dropped {
            peer: Some(id),
            reason: reasons::NO_PATH,
        }));
        not_sent(
            outputs,
            tracked.map(|(tag, _)| tag),
            Some(id),
            reasons::NO_PATH,
        );
    }
}

/// The token of a tracked packet: its tag, if its receipt marker is set.
pub(super) const fn token(packet: &PacketBuf) -> Option<NonZeroU64> {
    if packet.is_tracked() && !packet.is_explicitly_tracked() {
        packet.tag()
    } else {
        None
    }
}

/// The token of a local packet entering the send path; clears the receipt marker of an
/// untagged packet, which is not tracked.
const fn tracked_token(packet: &mut PacketBuf) -> Option<NonZeroU64> {
    if !packet.is_tracked() {
        return None;
    }
    let token = packet.tag();
    if token.is_none() {
        packet.set_tracked(false);
    }
    token
}

/// Reports the tracked packet with `token`, if any, as not sent to `peer` for `reason`.
pub(super) fn not_sent(
    outputs: &mut VecDeque<Output>,
    token: Option<NonZeroU64>,
    peer: Option<PeerId>,
    reason: &'static str,
) {
    if let Some(tag) = token {
        outputs.push_back(Output::Tracked {
            tag,
            peer,
            outcome: TrackedOutcome::NotSent { reason },
        });
    }
}

/// The source address of an IP packet.
fn src_address(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let src: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
            Some(IpAddr::from(src))
        }
        6 if packet.len() >= 40 => {
            let src: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
            Some(IpAddr::from(src))
        }
        _ => None,
    }
}

/// The source address of a whole IPv4 or IPv6 packet at the start of `packet` and the length
/// its header states. IPv4 includes its options; IPv6 includes its fixed header and payload.
fn ip_source(packet: &[u8]) -> Option<(IpAddr, usize)> {
    let (src, len) = match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let src: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
            let len: [u8; 2] = packet.get(2..4)?.try_into().ok()?;
            let len = usize::from(u16::from_be_bytes(len));
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            if header_len < 20 || header_len > len {
                return None;
            }
            (IpAddr::from(src), len)
        }
        6 if packet.len() >= 40 => {
            let src: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
            let len: [u8; 2] = packet.get(4..6)?.try_into().ok()?;
            (IpAddr::from(src), usize::from(u16::from_be_bytes(len)) + 40)
        }
        _ => return None,
    };
    (len <= packet.len()).then_some((src, len))
}
