// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! The timers and forced handshakes.

use std::mem;
use std::time::Instant;

use nsplane_noise::noise::errors::WireGuardError;
use nsplane_noise::noise::{Tunn, TunnResult};
use nsplane_packet::{HEADROOM, Path, PeerId};

use super::send::transmit;
use super::{BUF_SIZE, Core, RATE_LIMITER_RESET, TICK, handshakes_completed, message_kind};
use crate::policy::{HandshakeEgress, MessageKind};
use crate::reasons;
use crate::types::{Event, HandshakeRearm, Output};

impl Core {
    /// Runs the timers that are due at `now`: handshake retries, keepalives, session expiry,
    /// rate limiter resets and periodic `Event::PeerStats`.
    pub fn handle_timeout(&mut self, now: Instant) {
        let schedule = self.start_schedule(now);
        if now < schedule.tick {
            return;
        }

        let mut buf = self.pool.get_len(BUF_SIZE);
        for (id, peer) in self.peers.iter_mut() {
            let result = peer.update_timers(now, &mut buf.with_headroom_mut()[HEADROOM..]);
            let completed = peer.take_completed_handshakes();
            if completed > 0 {
                peer.expired = false;
                peer.initiation_answered();
                self.policy.on_session_installed(id);
                handshakes_completed(&mut self.outputs, id, completed, None, None);
            }
            match result {
                TunnResult::Done => peer.expired = false,
                TunnResult::Err(WireGuardError::ConnectionExpired) => {
                    // Without a cause the tunnel did not expire: a keepalive was not sealed.
                    if let Some(cause) = peer.with_tunnel(Tunn::expiry_cause) {
                        if peer.tunnel_expired(cause) {
                            self.outputs.push_back(Output::Event(Event::SessionExpired {
                                peer: id,
                                cause,
                            }));
                        }
                        // The packets that waited for the handshake went with the tunnel.
                        for _ in 0..peer.take_expired_packets() {
                            self.outputs.push_back(Output::Event(Event::Dropped {
                                peer: Some(id),
                                reason: reasons::SESSION_EXPIRED,
                            }));
                        }
                    } else {
                        peer.expired = false;
                        tracing::debug!("Keepalive not sealed: connection expired");
                    }
                }
                TunnResult::Err(e) => {
                    peer.expired = false;
                    tracing::debug!(message = "Timer error", error = ?e);
                }
                TunnResult::WriteToNetwork(packet) => {
                    peer.expired = false;
                    let kind = message_kind(packet);
                    if kind == MessageKind::HandshakeInit {
                        peer.record_initiation(self.clock.initiation_time());
                    }
                    let len = packet.len();
                    buf.set_len(len);
                    let data = mem::replace(&mut buf, self.pool.get_len(BUF_SIZE));
                    transmit(
                        &mut self.outputs,
                        &mut self.pool,
                        self.policy.as_ref(),
                        id,
                        peer,
                        kind,
                        data,
                    );
                }
                TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..) => {
                    tracing::debug!("Unexpected result from update_timers");
                }
            }
        }
        self.pool.put(buf);

        let mut schedule = schedule;
        if now >= schedule.rate_limiter_reset {
            self.peers.reset_handshake_budget(now);
            schedule.rate_limiter_reset = now + RATE_LIMITER_RESET;
        }
        if let (Some(due), Some(interval)) = (schedule.stats, self.stats_interval)
            && now >= due
        {
            for (peer, p) in self.peers.iter() {
                self.outputs.push_back(Output::Event(Event::PeerStats {
                    peer,
                    rx: p.rx(),
                    tx: p.tx(),
                    data_rx: p.data_rx(),
                    data_tx: p.data_tx(),
                    expirations: p.expirations(),
                    last_handshake: p.time_since_last_handshake(now),
                }));
            }
            schedule.stats = Some(now + interval);
        }
        schedule.tick = now + TICK;
        self.schedule = Some(schedule);
    }

    /// Starts a handshake with `peer` now, even if one is in progress. A `path` becomes the
    /// peer's path first, without an `Event::PathAdopted`. Unknown peers are ignored.
    pub fn force_handshake(&mut self, peer: PeerId, path: Option<Path>, now: Instant) {
        self.start_schedule(now);
        if let (Some(p), Some(path)) = (self.peers.peer_mut(peer), path) {
            p.set_path(path);
        }
        self.initiate(peer, None);
    }

    /// Sends a handshake initiation to `peer` on `path` now, even if a handshake is in
    /// progress, without changing the peer's path: e.g. to open a session through a
    /// candidate path. The rest of the handshake (retries included) follows the policy and
    /// the peer's path. Unknown peers are ignored.
    pub fn force_handshake_on(&mut self, peer: PeerId, path: Path, now: Instant) {
        self.force_handshake_on_egress(peer, HandshakeEgress { path, tag: None }, now);
    }

    /// Force an initiation as in [`Self::force_handshake_on`] and carry the
    /// egress tag on that datagram's output buffer. Later retries use the peer's
    /// ordinary path selection and metadata.
    pub fn force_handshake_on_egress(
        &mut self,
        peer: PeerId,
        egress: HandshakeEgress,
        now: Instant,
    ) {
        self.start_schedule(now);
        self.initiate(peer, Some(egress));
    }

    /// Conditionally repeats a pending first contact on the supplied egress.
    ///
    /// `confirmed_at` and `now` use the core's monotonic clock. A contact starts with a
    /// formatted initiation. The newest initiation's timestamp must be strictly before
    /// `confirmed_at`, the peer must lack a sending session and the contact may use this
    /// command once. See [`HandshakeRearm`] for decision precedence. Ordinary retries and explicit initiations keep the budget and update
    /// the time. A completed handshake, tunnel expiry, local key replacement or peer removal
    /// ends the contact. The peer's stored path is unchanged.
    pub fn rearm_handshake_on(
        &mut self,
        peer: PeerId,
        confirmed_at: Instant,
        egress: HandshakeEgress,
        now: Instant,
    ) -> HandshakeRearm {
        let Some(p) = self.peers.peer_mut(peer) else {
            return HandshakeRearm::UnknownPeer;
        };
        if p.has_session() {
            return HandshakeRearm::SessionEstablished;
        }
        let Some(contact) = &p.pending_contact else {
            return HandshakeRearm::NoPendingInitiation;
        };
        if contact.latest >= confirmed_at {
            return HandshakeRearm::Superseded;
        }
        if contact.rearmed {
            return HandshakeRearm::AlreadyRearmed;
        }
        self.start_schedule(now);
        if !self.initiate(peer, Some(egress)) {
            return HandshakeRearm::FormatFailed;
        }
        if let Some(contact) = self
            .peers
            .peer_mut(peer)
            .and_then(|p| p.pending_contact.as_mut())
        {
            contact.rearmed = true;
        }
        HandshakeRearm::Initiated
    }

    /// Formats a handshake initiation for `peer` and queues it on the given or selected path.
    fn initiate(&mut self, peer: PeerId, egress: Option<HandshakeEgress>) -> bool {
        let Some(p) = self.peers.peer_mut(peer) else {
            return false;
        };

        let mut buf = self.pool.get_len(BUF_SIZE);
        let initiation = p
            .tunnel_mut()
            .format_handshake_initiation(&mut buf.with_headroom_mut()[HEADROOM..], true);
        match initiation {
            TunnResult::WriteToNetwork(packet) => {
                p.record_initiation(self.clock.initiation_time());
                let len = packet.len();
                buf.set_len(len);
                self.transmit(peer, MessageKind::HandshakeInit, buf, egress);
                true
            }
            result => {
                tracing::debug!(message = "Handshake initiation failed", ?result);
                self.pool.put(buf);
                false
            }
        }
    }
}
