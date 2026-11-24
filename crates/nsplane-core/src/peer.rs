// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use std::mem;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nsplane_noise::noise::{ExpiryCause, Tunn, TunnResult};
use nsplane_noise::x25519::PublicKey;
use nsplane_packet::{Path, TransportId};

use crate::core::same_route;
use crate::types::LocalIdentityId;

/// Where a peer keeps its tunnel, chosen once by the core.
enum Tunnel {
    /// Owned by the peer, reached without a lock: the core hands out no [`CryptoJob`]s.
    ///
    /// [`CryptoJob`]: crate::CryptoJob
    // Boxed, so that a peer stays as small as with a shared tunnel.
    Owned(Box<Tunn>),
    /// Behind a lock, in a core that hands out [`CryptoJob`]s. The jobs carry the session
    /// keys they need and never touch the tunnel, so the lock is uncontended.
    ///
    /// [`CryptoJob`]: crate::CryptoJob
    Shared(Arc<Mutex<Tunn>>),
}

/// Exclusive access to a peer's tunnel: a plain borrow of an owned tunnel, or the lock of a
/// shared one.
pub(crate) enum TunnelMut<'a> {
    Owned(&'a mut Tunn),
    Locked(MutexGuard<'a, Tunn>),
}

impl Deref for TunnelMut<'_> {
    type Target = Tunn;

    fn deref(&self) -> &Tunn {
        match self {
            Self::Owned(tunnel) => tunnel,
            Self::Locked(guard) => guard,
        }
    }
}

impl DerefMut for TunnelMut<'_> {
    fn deref_mut(&mut self) -> &mut Tunn {
        match self {
            Self::Owned(tunnel) => tunnel,
            Self::Locked(guard) => guard,
        }
    }
}

/// Locks a shared tunnel. A job that panicked while sealing or opening leaves a usable tunnel
/// behind.
fn lock(tunnel: &Mutex<Tunn>) -> MutexGuard<'_, Tunn> {
    tunnel.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The newest formatted initiation and remaining budget for a pending contact.
pub(crate) struct PendingContact {
    pub(crate) latest: Instant,
    pub(crate) rearmed: bool,
}

/// A peer of the core: its tunnel and current path. Allowed IPs live in the peer table.
pub(crate) struct Peer {
    /// The associated tunnel struct.
    tunnel: Tunnel,
    public_key: PublicKey,
    /// The local identity the peer belongs to, fixed at creation.
    local_identity: LocalIdentityId,
    /// The transports its identity is restricted to; `None` for any transport.
    transports: Option<Arc<[TransportId]>>,
    /// The index the tunnel uses
    index: u32,
    path: Option<Path>,
    /// The off-path source last reported in an `Event::Authenticated`; cleared when the
    /// path is set or a handshake completes, so the next off-path message reports again.
    last_reported_from: Option<Path>,
    preshared_key: Option<[u8; 32]>,
    /// Bytes received on the wire: the full datagram of every handshake initiation, handshake
    /// response and transport data message (keepalives included) accepted from this peer.
    /// Cookie replies and datagrams dropped before authentication are not counted.
    rx: u64,
    /// Bytes sent on the wire: the full datagram of every handshake initiation, handshake
    /// response and transport data message (keepalives included) transmitted to this peer.
    /// Cookie replies are not counted.
    tx: u64,
    /// Decrypted payload bytes delivered from this peer.
    data_rx: u64,
    /// Whether the core handled the current expiry of the tunnel (reported or not).
    pub(crate) expired: bool,
    /// `handshakes` when the core last reported an expiry (or when the peer was added): the
    /// peer is up while `handshakes` is above it.
    handshakes_at_expiry: u64,
    /// Expiries the core reported as `Event::SessionExpired`.
    expirations: u64,
    /// The tunnel's handshake count when the core last reported completed handshakes.
    handshakes: u64,
    /// Whether a handshake initiation was transmitted and no handshake completed since.
    initiation_outstanding: bool,
    pub(crate) pending_contact: Option<PendingContact>,
    /// Handshake initiations transmitted to this peer that got no response.
    unanswered_handshakes: u64,
    /// Its routed local packets leave as plaintext instead of being sealed.
    pub(crate) plaintext_egress: bool,
}

impl std::fmt::Debug for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Peer")
            .field("index", &self.index)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl Peer {
    /// Creates a peer of the default identity around `tunnel`, accepting messages on any
    /// transport; a `shared` tunnel goes behind a lock, for a core that hands out
    /// [`CryptoJob`]s.
    ///
    /// [`CryptoJob`]: crate::CryptoJob
    pub(crate) fn new(
        tunnel: Tunn,
        shared: bool,
        public_key: PublicKey,
        index: u32,
        path: Option<Path>,
        preshared_key: Option<[u8; 32]>,
    ) -> Self {
        let handshakes = tunnel.handshake_count();
        let tunnel = if shared {
            Tunnel::Shared(Arc::new(Mutex::new(tunnel)))
        } else {
            Tunnel::Owned(Box::new(tunnel))
        };
        Self {
            tunnel,
            public_key,
            local_identity: LocalIdentityId::DEFAULT,
            transports: None,
            index,
            path,
            last_reported_from: None,
            preshared_key,
            rx: 0,
            tx: 0,
            data_rx: 0,
            expired: false,
            handshakes_at_expiry: handshakes,
            expirations: 0,
            handshakes,
            initiation_outstanding: false,
            pending_contact: None,
            unanswered_handshakes: 0,
            plaintext_egress: false,
        }
    }

    pub(crate) fn has_session(&self) -> bool {
        match &self.tunnel {
            Tunnel::Owned(tunnel) => tunnel.has_session(),
            Tunnel::Shared(tunnel) => lock(tunnel).has_session(),
        }
    }

    /// The tunnel; a shared one is locked (uncontended).
    pub(crate) fn tunnel_mut(&mut self) -> TunnelMut<'_> {
        match &mut self.tunnel {
            Tunnel::Owned(tunnel) => TunnelMut::Owned(tunnel),
            Tunnel::Shared(tunnel) => TunnelMut::Locked(lock(tunnel)),
        }
    }

    /// Reads the tunnel with `f`; a shared one is locked meanwhile.
    pub(crate) fn with_tunnel<R>(&self, f: impl FnOnce(&Tunn) -> R) -> R {
        match &self.tunnel {
            Tunnel::Owned(tunnel) => f(tunnel),
            Tunnel::Shared(tunnel) => f(&lock(tunnel)),
        }
    }

    /// The shared tunnel; `None` if the peer owns its tunnel.
    #[cfg(test)]
    pub(crate) fn shared_tunnel(&self) -> Option<Arc<Mutex<Tunn>>> {
        match &self.tunnel {
            Tunnel::Owned(_) => None,
            Tunnel::Shared(tunnel) => Some(Arc::clone(tunnel)),
        }
    }

    /// Replaces the preshared key; the next handshake uses it.
    pub(crate) fn set_preshared_key(&mut self, preshared_key: Option<[u8; 32]>) {
        self.preshared_key = preshared_key;
        self.tunnel_mut().set_preshared_key(preshared_key);
    }

    /// Sets the persistent keepalive interval in seconds; `0` disables it.
    pub(crate) fn set_persistent_keepalive(&mut self, interval: u16) {
        self.tunnel_mut()
            .set_persistent_keepalive((interval > 0).then_some(interval));
    }

    /// Runs the timers of the tunnel at `now`; see [`Tunn::update_timers_at`].
    pub(crate) fn update_timers<'a>(&mut self, now: Instant, dst: &'a mut [u8]) -> TunnResult<'a> {
        self.tunnel_mut().update_timers_at(now, dst)
    }

    /// The queued packets the tunnel's expiries discarded since the last call.
    pub(crate) fn take_expired_packets(&mut self) -> usize {
        self.tunnel_mut().take_expired_packets()
    }

    /// The current path.
    pub(crate) const fn path(&self) -> Option<Path> {
        self.path
    }

    /// Replaces the current path; the next off-path source is reported again.
    pub(crate) const fn set_path(&mut self, path: Path) {
        self.path = Some(path);
        self.last_reported_from = None;
    }

    /// Records `from` as the reported off-path source; `false` if it already was (compared
    /// on transport and address only).
    pub(crate) fn report_from(&mut self, from: Path) -> bool {
        if self
            .last_reported_from
            .is_some_and(|last| same_route(&last, &from))
        {
            return false;
        }
        self.last_reported_from = Some(from);
        true
    }

    /// Forgets the reported off-path source: the next one is reported again.
    pub(crate) const fn forget_reported_from(&mut self) {
        self.last_reported_from = None;
    }

    /// Counts a datagram of `bytes` accepted from this peer.
    pub(crate) const fn add_rx(&mut self, bytes: u64) {
        self.rx = self.rx.saturating_add(bytes);
    }

    /// Counts a datagram of `bytes` transmitted to this peer.
    pub(crate) const fn add_tx(&mut self, bytes: u64) {
        self.tx = self.tx.saturating_add(bytes);
    }

    /// Bytes received on the wire from this peer.
    pub(crate) const fn rx(&self) -> u64 {
        self.rx
    }

    /// Bytes sent on the wire to this peer.
    pub(crate) const fn tx(&self) -> u64 {
        self.tx
    }

    /// Counts `bytes` of decrypted payload delivered from this peer.
    pub(crate) const fn add_data_rx(&mut self, bytes: u64) {
        self.data_rx = self.data_rx.saturating_add(bytes);
    }

    /// Decrypted payload bytes delivered from this peer.
    pub(crate) const fn data_rx(&self) -> u64 {
        self.data_rx
    }

    /// Plaintext payload bytes sealed for this peer, as counted by the tunnel.
    pub(crate) fn data_tx(&self) -> u64 {
        self.with_tunnel(|t| t.tx_bytes() as u64)
    }

    /// Handshakes the tunnel completed since the last call; the core reports each of them.
    pub(crate) fn take_completed_handshakes(&mut self) -> u64 {
        let count = self.with_tunnel(Tunn::handshake_count);
        self.take_handshakes_up_to(count)
    }

    /// Handshakes up to the tunnel's handshake count `count` that were not reported yet. The
    /// count of a [`CryptoJob`] may lag behind one already taken: it then reports none.
    ///
    /// [`CryptoJob`]: crate::CryptoJob
    pub(crate) fn take_handshakes_up_to(&mut self, count: u64) -> u64 {
        let completed = count.saturating_sub(self.handshakes);
        self.handshakes = self.handshakes.max(count);
        completed
    }

    /// Records the admission time of a formatted initiation, regardless of its route.
    pub(crate) fn record_initiation(&mut self, now: Option<Instant>) {
        if let Some(now) = now {
            self.pending_contact
                .get_or_insert(PendingContact {
                    latest: now,
                    rearmed: false,
                })
                .latest = now;
        }
    }

    /// Records a handshake initiation transmitted to this peer: the previous one, if still
    /// outstanding, got no response.
    pub(crate) const fn initiation_sent(&mut self) {
        if self.initiation_outstanding {
            self.unanswered_handshakes = self.unanswered_handshakes.saturating_add(1);
        }
        self.initiation_outstanding = true;
    }

    /// Records a completed handshake: the outstanding initiation, if any, was answered.
    pub(crate) const fn initiation_answered(&mut self) {
        self.initiation_outstanding = false;
        self.pending_contact = None;
    }

    /// Records that the tunnel is expired for `cause`, on every timer tick while it is; returns
    /// whether the core reports this expiry. It reports each expiry once, and one for
    /// [`ExpiryCause::SessionAge`] only if the peer was up (a completed handshake was
    /// reported since the peer was added or since its last reported expiry).
    pub(crate) fn tunnel_expired(&mut self, cause: ExpiryCause) -> bool {
        self.initiation_abandoned();
        self.pending_contact = None;
        let up = self.handshakes > self.handshakes_at_expiry;
        if mem::replace(&mut self.expired, true) || (!up && cause == ExpiryCause::SessionAge) {
            return false;
        }
        self.handshakes_at_expiry = self.handshakes;
        self.expirations = self.expirations.saturating_add(1);
        true
    }

    /// Records that the tunnel gave up its handshake attempt: the outstanding initiation, if
    /// any, got no response.
    pub(crate) const fn initiation_abandoned(&mut self) {
        if self.initiation_outstanding {
            self.unanswered_handshakes = self.unanswered_handshakes.saturating_add(1);
        }
        self.initiation_outstanding = false;
    }

    /// Expiries the core reported as `Event::SessionExpired`.
    pub(crate) const fn expirations(&self) -> u64 {
        self.expirations
    }

    /// Handshake initiations transmitted to this peer that got no response.
    pub(crate) const fn unanswered_handshakes(&self) -> u64 {
        self.unanswered_handshakes
    }

    /// Time from the establishment of the current session to `now`.
    pub(crate) fn time_since_last_handshake(&self, now: Instant) -> Option<Duration> {
        self.with_tunnel(|t| t.time_since_last_handshake_at(now))
    }

    /// The persistent keepalive interval in seconds.
    pub(crate) fn persistent_keepalive(&self) -> Option<u16> {
        self.with_tunnel(Tunn::persistent_keepalive)
    }

    /// The preshared key, if set.
    pub(crate) const fn preshared_key(&self) -> Option<&[u8; 32]> {
        self.preshared_key.as_ref()
    }

    /// The public key of the peer.
    pub(crate) const fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Binds a new peer to `local_identity`, accepting messages on `transports` only, or on
    /// any transport with `None`.
    pub(crate) fn with_identity(
        mut self,
        local_identity: LocalIdentityId,
        transports: Option<Arc<[TransportId]>>,
    ) -> Self {
        self.local_identity = local_identity;
        self.transports = transports;
        self
    }

    /// The local identity the peer belongs to.
    pub(crate) const fn local_identity(&self) -> LocalIdentityId {
        self.local_identity
    }

    /// Whether the peer accepts messages arriving on `transport`: any transport unless its
    /// identity is restricted to a set.
    pub(crate) fn accepts(&self, transport: TransportId) -> bool {
        self.transports
            .as_deref()
            .is_none_or(|set| set.contains(&transport))
    }

    /// The receiver index of the current session's transport data messages, if any.
    pub(crate) fn remote_index(&self) -> Option<u32> {
        self.with_tunnel(Tunn::remote_index)
    }

    /// The index the tunnel uses for its sessions.
    pub(crate) const fn index(&self) -> u32 {
        self.index
    }
}
