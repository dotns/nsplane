//! Inputs, outputs, events and configuration of the core.

use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroU64;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use nsplane_noise::noise::ExpiryCause;
use nsplane_noise::x25519;
use nsplane_packet::{PacketBuf, Path, PeerId, TransportId};

use crate::filter::PacketFilter;
use crate::policy::{PathPolicy, StandardRoaming};

/// A network in CIDR notation.
#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Debug)]
pub struct AllowedIp {
    /// Network address.
    pub addr: IpAddr,
    /// Prefix length.
    pub cidr: u8,
}

impl FromStr for AllowedIp {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let ip: Vec<&str> = s.split('/').collect();
        if ip.len() != 2 {
            return Err("Invalid IP format".to_owned());
        }

        let (addr, cidr) = (ip[0].parse::<IpAddr>(), ip[1].parse::<u8>());
        match (addr, cidr) {
            (Ok(addr @ IpAddr::V4(_)), Ok(cidr)) if cidr <= 32 => Ok(Self { addr, cidr }),
            (Ok(addr @ IpAddr::V6(_)), Ok(cidr)) if cidr <= 128 => Ok(Self { addr, cidr }),
            _ => Err("Invalid IP format".to_owned()),
        }
    }
}

/// A local identity of the core: one of its own static keys.
///
/// Every peer belongs to one local identity, which answers and initiates its handshakes with
/// its key. [`LocalIdentityId::DEFAULT`] always exists and holds the key set by
/// [`CoreConfig::private_key`] and [`ConfigChange::SetPrivateKey`] (possibly none); the
/// others are added with [`Core::add_local_identity`]. Ids are handed out in ascending order
/// and never reused.
///
/// [`Core::add_local_identity`]: crate::Core::add_local_identity
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct LocalIdentityId(u32);

impl LocalIdentityId {
    /// The default identity, always present.
    pub const DEFAULT: Self = Self(0);

    /// The identity with this number.
    pub(crate) const fn new(id: u32) -> Self {
        Self(id)
    }
}

/// A local identity as reported by [`Core::local_identities`].
///
/// [`Core::local_identities`]: crate::Core::local_identities
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct LocalIdentityInfo {
    /// The identity.
    pub id: LocalIdentityId,
    /// Its public key; `None` for the default identity before a private key is set.
    pub public_key: Option<x25519::PublicKey>,
    /// Number of peers bound to it.
    pub peers: usize,
    /// The transports it answers handshakes on; `None` for any transport.
    pub transports: Option<Vec<TransportId>>,
    /// Its source set, see [`Core::set_local_sources`]; empty without one.
    ///
    /// [`Core::set_local_sources`]: crate::Core::set_local_sources
    pub sources: Vec<AllowedIp>,
}

/// A peer to add, or the changes to apply to an existing peer.
///
/// On update, `None` leaves the preshared key, keepalive, path and inbound destinations
/// unchanged, and an all-zero preshared key removes it.
#[derive(Clone)]
pub struct PeerConfig {
    /// Public key identifying the peer.
    pub public_key: x25519::PublicKey,
    /// Networks routed to the peer; added to the existing ones unless `replace_allowed_ips`.
    pub allowed_ips: Vec<AllowedIp>,
    /// Drop the existing allowed IPs of the peer before adding `allowed_ips`.
    pub replace_allowed_ips: bool,
    /// Preshared key; `Some([0; 32])` removes it.
    pub preshared_key: Option<[u8; 32]>,
    /// Persistent keepalive interval in seconds; `Some(0)` disables it.
    pub persistent_keepalive: Option<u16>,
    /// Path to reach the peer on.
    pub path: Option<Path>,
    /// Networks the peer's decrypted packets may be addressed to; a packet to any other
    /// destination is dropped as [`reasons::DESTINATION_NOT_ALLOWED`]. A new peer without
    /// them is unchecked; `Some(vec![])` allows no destination. Independent of
    /// `allowed_ips`: they add no routes.
    ///
    /// [`ConfigChange::SetInboundDestinationSource`] replaces them with a caller-updated
    /// source, and they replace a source.
    ///
    /// [`reasons::DESTINATION_NOT_ALLOWED`]: crate::reasons::DESTINATION_NOT_ALLOWED
    pub inbound_destinations: Option<Vec<AllowedIp>>,
    /// The local identity the peer belongs to; `None` is [`LocalIdentityId::DEFAULT`].
    ///
    /// Fixed when the peer is added: the peer is keyed by its identity and public key, so a
    /// config naming another identity addresses another peer (possibly with the same public
    /// key). A peer of an unknown identity is not added.
    pub local_identity: Option<LocalIdentityId>,
}

/// A caller-updated source of a peer's inbound destinations, consulted per packet.
///
/// Set with [`ConfigChange::SetInboundDestinationSource`] instead of an owned list, it is
/// asked once per decrypted data packet of that peer, so a change the caller makes takes
/// effect on the next packet, without a configuration change.
///
/// Called on the core's task (or its owner's), so it must be cheap and must not block: back
/// it with whatever lock-free snapshot the caller has. Implemented for closures.
pub trait InboundDestinations: Send + Sync {
    /// Whether the peer's decrypted packets may be addressed to `dst`; a packet to a
    /// destination it does not allow is dropped as [`reasons::DESTINATION_NOT_ALLOWED`].
    ///
    /// [`reasons::DESTINATION_NOT_ALLOWED`]: crate::reasons::DESTINATION_NOT_ALLOWED
    fn allows(&self, dst: IpAddr) -> bool;
}

impl<F: Fn(IpAddr) -> bool + Send + Sync> InboundDestinations for F {
    fn allows(&self, dst: IpAddr) -> bool {
        self(dst)
    }
}

impl PeerConfig {
    /// A config that adds `public_key` without settings, or changes nothing about it.
    pub const fn new(public_key: x25519::PublicKey) -> Self {
        Self {
            public_key,
            allowed_ips: Vec::new(),
            replace_allowed_ips: false,
            preshared_key: None,
            persistent_keepalive: None,
            path: None,
            inbound_destinations: None,
            local_identity: None,
        }
    }
}

impl fmt::Debug for PeerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerConfig")
            .field("public_key", &self.public_key)
            .field("allowed_ips", &self.allowed_ips)
            .field("replace_allowed_ips", &self.replace_allowed_ips)
            .field("preshared_key", &self.preshared_key.map(|_| "<redacted>"))
            .field("persistent_keepalive", &self.persistent_keepalive)
            .field("path", &self.path)
            .field("inbound_destinations", &self.inbound_destinations)
            .field("local_identity", &self.local_identity)
            .finish()
    }
}

/// A configuration change applied by the core.
///
/// Changes that name a peer by public key address the peer of the default identity
/// ([`LocalIdentityId::DEFAULT`]); wrap them in [`ConfigChange::InLocalIdentity`] for a peer
/// of another identity.
pub enum ConfigChange {
    /// Replaces the default identity's private key; only its peers are re-keyed and
    /// their sessions cleared. A key already held by any identity leaves state unchanged.
    SetPrivateKey(x25519::StaticSecret),
    /// Adds a peer, or updates it in place if its public key is known.
    AddOrUpdatePeer(PeerConfig),
    /// Removes a peer.
    RemovePeer(x25519::PublicKey),
    /// Removes all peers.
    RemoveAllPeers,
    /// Replaces the allowed IPs of a peer.
    SetAllowedIps {
        /// Public key of the peer.
        peer: x25519::PublicKey,
        /// The new allowed IPs.
        allowed_ips: Vec<AllowedIp>,
    },
    /// Sets or removes the preshared key of a peer.
    SetPresharedKey {
        /// Public key of the peer.
        peer: x25519::PublicKey,
        /// The new preshared key; `None` removes it.
        key: Option<[u8; 32]>,
    },
    /// Sets or disables the persistent keepalive of a peer.
    SetKeepalive {
        /// Public key of the peer.
        peer: x25519::PublicKey,
        /// Interval in seconds; `None` disables it.
        interval: Option<u16>,
    },
    /// Sets the path of a peer.
    SetPath {
        /// Public key of the peer.
        peer: x25519::PublicKey,
        /// The new path.
        path: Path,
    },
    /// Sets or removes the inbound destinations of a peer (see
    /// [`PeerConfig::inbound_destinations`]).
    SetInboundDestinations {
        /// Public key of the peer.
        peer: x25519::PublicKey,
        /// The new destinations; `None` removes them, leaving the peer unchecked.
        destinations: Option<Vec<AllowedIp>>,
    },
    /// Sets or removes the caller-updated source of a peer's inbound destinations, consulted
    /// per packet; it replaces an owned list ([`PeerConfig::inbound_destinations`]) and a
    /// later owned list replaces it.
    SetInboundDestinationSource {
        /// Public key of the peer.
        peer: x25519::PublicKey,
        /// The new source; `None` removes it, leaving the peer unchecked.
        source: Option<Arc<dyn InboundDestinations>>,
    },
    /// Applies `change` to the peer of `identity` with the public key it names, instead of
    /// the peer of the default identity.
    ///
    /// Only peer-keyed changes apply: [`ConfigChange::RemovePeer`],
    /// [`ConfigChange::SetAllowedIps`], [`ConfigChange::SetPresharedKey`],
    /// [`ConfigChange::SetKeepalive`], [`ConfigChange::SetPath`],
    /// [`ConfigChange::SetInboundDestinations`] and
    /// [`ConfigChange::SetInboundDestinationSource`]; any other change is ignored. Add or
    /// update a peer of another identity with [`ConfigChange::AddOrUpdatePeer`] and
    /// [`PeerConfig::local_identity`].
    InLocalIdentity {
        /// The identity of the peer.
        identity: LocalIdentityId,
        /// The change to apply to that identity's peer.
        change: Box<Self>,
    },
}

impl fmt::Debug for ConfigChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SetPrivateKey(_) => f.debug_tuple("SetPrivateKey").field(&"<redacted>").finish(),
            Self::AddOrUpdatePeer(config) => {
                f.debug_tuple("AddOrUpdatePeer").field(config).finish()
            }
            Self::RemovePeer(key) => f.debug_tuple("RemovePeer").field(key).finish(),
            Self::RemoveAllPeers => f.write_str("RemoveAllPeers"),
            Self::SetAllowedIps { peer, allowed_ips } => f
                .debug_struct("SetAllowedIps")
                .field("peer", peer)
                .field("allowed_ips", allowed_ips)
                .finish(),
            Self::SetPresharedKey { peer, key } => f
                .debug_struct("SetPresharedKey")
                .field("peer", peer)
                .field("key", &key.map(|_| "<redacted>"))
                .finish(),
            Self::SetKeepalive { peer, interval } => f
                .debug_struct("SetKeepalive")
                .field("peer", peer)
                .field("interval", interval)
                .finish(),
            Self::SetPath { peer, path } => f
                .debug_struct("SetPath")
                .field("peer", peer)
                .field("path", path)
                .finish(),
            Self::SetInboundDestinations { peer, destinations } => f
                .debug_struct("SetInboundDestinations")
                .field("peer", peer)
                .field("destinations", destinations)
                .finish(),
            Self::SetInboundDestinationSource { peer, source } => f
                .debug_struct("SetInboundDestinationSource")
                .field("peer", peer)
                .field("source", &source.as_ref().map(|_| "<source>"))
                .finish(),
            Self::InLocalIdentity { identity, change } => f
                .debug_struct("InLocalIdentity")
                .field("identity", identity)
                .field("change", change)
                .finish(),
        }
    }
}

/// Input to the core.
#[derive(Debug)]
pub enum Input {
    /// A datagram from a transport, with the path it arrived on.
    Datagram {
        /// Path the datagram arrived on.
        path: Path,
        /// The datagram, consumed by the core: a packet it carries is decrypted in place and
        /// delivered in the same buffer; otherwise the buffer goes to the core's pool.
        data: PacketBuf,
    },
    /// A local packet (TUN read, netstack egress, injection) to encrypt.
    Local {
        /// The IP packet.
        packet: PacketBuf,
    },
    /// A configuration change.
    Config(ConfigChange),
}

/// Output of the core.
///
/// Drivers match it with a wildcard arm: variants are added as the core gains outputs.
#[derive(Debug)]
#[non_exhaustive]
pub enum Output {
    /// Send this datagram on this path (ECN included).
    Transmit {
        /// Path to send the datagram on.
        path: Path,
        /// The datagram.
        data: PacketBuf,
    },
    /// Deliver this decrypted packet to the local side.
    Deliver {
        /// Peer the packet came from.
        from: PeerId,
        /// The IP packet.
        packet: PacketBuf,
    },
    /// Something the driver may want to report.
    Event(Event),
    /// Hand this local packet to the local side's plaintext egress instead of sealing it:
    /// it was routed to `to`, a peer marked with [`Core::set_plaintext_egress`], and passed
    /// the outbound filters. The packet keeps its tag; its receipt marker is cleared.
    ///
    /// [`Core::set_plaintext_egress`]: crate::Core::set_plaintext_egress
    Plaintext {
        /// The peer the packet was routed to.
        to: PeerId,
        /// The IP packet.
        packet: PacketBuf,
    },
    /// What became of a tracked local packet: one whose receipt marker is set
    /// ([`PacketBuf::is_tracked`]) and that carries a tag. Exactly one is emitted for each
    /// tracked packet the send path takes.
    Tracked {
        /// The packet's tag when it entered the core.
        tag: NonZeroU64,
        /// The peer it was routed to; `None` without a route.
        peer: Option<PeerId>,
        /// Sealed, or not sent and why.
        outcome: TrackedOutcome,
    },
}

/// What the core did with a tracked local packet; see [`Output::Tracked`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TrackedOutcome {
    /// Sealed into the datagram of the `Output::Transmit` that comes next, which keeps the
    /// tag and the receipt marker.
    Sealed {
        /// The plaintext bytes handed to sealing, without padding or the data message
        /// header: what the peer's `data_tx` counts.
        bytes: usize,
    },
    /// Not sent, for this reason (one of [`crate::reasons`]).
    NotSent {
        /// Why.
        reason: &'static str,
    },
}

/// An event reported by the core.
///
/// Events name peers by [`PeerId`]; the peer's identity is resolvable from its `PeerId`
/// ([`PeerStats::local_identity`], through [`Core::peer_stats`]).
///
/// The enum is non-exhaustive: a `match` on it needs a wildcard arm.
///
/// [`Core::peer_stats`]: crate::Core::peer_stats
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// A handshake with `peer` completed: a new session was established.
    ///
    /// Emitted exactly once per completed handshake, on both sides, also when several
    /// handshakes complete between two timer ticks: on the initiator when it accepts the
    /// handshake response, on the responder when the initiator confirms the new session with
    /// its first data message (usually the keepalive answering the response).
    HandshakeCompleted {
        /// The peer.
        peer: PeerId,
        /// Path the message that completed the handshake arrived on, as received (ECN mark
        /// included); `None` if the completion was noticed outside a received message.
        path: Option<Path>,
        /// Round-trip time from sending the handshake initiation to receiving its response;
        /// only the initiator measures it (always `None` on the responder). Measured on the
        /// real clock, not on the `now` passed to the core.
        rtt: Option<Duration>,
    },
    /// An authenticated message from `peer` arrived on a path that is not the peer's current
    /// path (or the peer has none); paths are compared on transport and address only.
    ///
    /// Emitted once per off-path source change, not per message: a source is reported again
    /// only after another one was, or after the peer's path was set (by configuration,
    /// [`Core::force_handshake`] or adoption) or a handshake completed. A message whose path
    /// the [`PathPolicy`] adopts is always reported. The policy is still told about every
    /// message.
    ///
    /// Authenticated messages are handshake initiations and responses the peer's tunnel
    /// accepted and transport data (keepalives included) that decrypted, even if its source
    /// address is then not allowed. Cookie replies never count. Messages on the current path
    /// emit nothing.
    ///
    /// [`Core::force_handshake`]: crate::Core::force_handshake
    Authenticated {
        /// The peer.
        peer: PeerId,
        /// Path the message arrived on, as received (ECN mark included).
        from: Path,
    },
    /// `path` became the current path of `peer` by roaming.
    ///
    /// Emitted right after an [`Event::Authenticated`] when the [`PathPolicy`] adopts its
    /// path; the peer then sends on it. Path changes by configuration or
    /// [`Core::force_handshake`] emit nothing.
    ///
    /// [`PathPolicy`]: crate::PathPolicy
    /// [`Core::force_handshake`]: crate::Core::force_handshake
    PathAdopted {
        /// The peer.
        peer: PeerId,
        /// The new path: the arrival path with its ECN mark replaced by [`Ecn::NotEct`], as
        /// stored for the peer.
        ///
        /// [`Ecn::NotEct`]: crate::Ecn::NotEct
        path: Path,
    },
    /// The tunnel with `peer` expired: its sessions and queued packets were discarded and the
    /// next packet to the peer starts a new handshake. An [`Event::Dropped`] with
    /// [`reasons::SESSION_EXPIRED`](crate::reasons::SESSION_EXPIRED) follows for each
    /// queued packet.
    ///
    /// Emitted by the timers once per expiry: again only after the peer sent a handshake
    /// initiation or completed a handshake since. An expiry for [`ExpiryCause::SessionAge`] is
    /// emitted only if a handshake completed (an [`Event::HandshakeCompleted`] was emitted)
    /// since the peer was added or since its previous `SessionExpired`. Counted in
    /// [`PeerStats::expirations`].
    SessionExpired {
        /// The peer.
        peer: PeerId,
        /// Why the tunnel expired.
        cause: ExpiryCause,
    },
    /// Periodic counters of `peer`.
    PeerStats {
        /// The peer.
        peer: PeerId,
        /// Bytes received on the wire (handshakes, keepalives, data); see [`PeerStats::rx`].
        rx: u64,
        /// Bytes sent on the wire (handshakes, keepalives, data); see [`PeerStats::tx`].
        tx: u64,
        /// Decrypted payload bytes delivered.
        data_rx: u64,
        /// Plaintext payload bytes sealed for the peer.
        data_tx: u64,
        /// Expiries reported for the peer; see [`PeerStats::expirations`].
        expirations: u64,
        /// Time since the last completed handshake.
        last_handshake: Option<Duration>,
    },
    /// A packet was dropped.
    Dropped {
        /// The peer the packet came from or was routed to, if known.
        peer: Option<PeerId>,
        /// Static description of why the packet was dropped: one of [`crate::reasons`], or
        /// a reason of a [`PacketFilter`](crate::PacketFilter).
        reason: &'static str,
    },
    /// The driver suspended the engine: no I/O runs and no timers fire until
    /// [`Event::Resumed`]. Emitted by the driver (`nsplane`), never by the core.
    Suspended,
    /// The driver resumed the engine after [`Event::Suspended`]. Emitted by the driver
    /// (`nsplane`), never by the core.
    Resumed,
    /// The MTU of the local packet source changed. Emitted by the driver (`nsplane`), never
    /// by the core.
    MtuChanged {
        /// The new MTU of the packet source, in bytes.
        mtu: u16,
    },
}

/// A snapshot of one peer: its configuration and counters.
///
/// The struct is non-exhaustive: other crates build one with [`PeerStats::new`] (or take a
/// snapshot) and assign the fields.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerStats {
    /// The peer.
    pub peer: PeerId,
    /// Public key of the peer.
    pub public_key: x25519::PublicKey,
    /// The local identity the peer belongs to.
    pub local_identity: LocalIdentityId,
    /// Current path of the peer.
    pub path: Option<Path>,
    /// Networks routed to the peer.
    pub allowed_ips: Vec<AllowedIp>,
    /// Preshared key, if set.
    pub preshared_key: Option<[u8; 32]>,
    /// Persistent keepalive interval in seconds, if enabled.
    pub persistent_keepalive: Option<u16>,
    /// Bytes received on the wire (handshakes, keepalives, data): the full datagram of every
    /// handshake initiation, handshake response and transport data message accepted from the
    /// peer. Cookie replies and datagrams dropped before authentication are not counted.
    pub rx: u64,
    /// Bytes sent on the wire (handshakes, keepalives, data): the full datagram of every
    /// handshake initiation, handshake response and transport data message transmitted to the
    /// peer. Cookie replies are not counted.
    pub tx: u64,
    /// Decrypted payload bytes delivered: IP packets that passed the inbound filters.
    pub data_rx: u64,
    /// Plaintext payload bytes sealed for the peer: IP packets before encapsulation, after the
    /// outbound filters.
    pub data_tx: u64,
    /// Expiries of the peer's tunnel the core reported as [`Event::SessionExpired`], any
    /// cause; monotonic since the peer was added.
    pub expirations: u64,
    /// Time since the last completed handshake.
    pub last_handshake: Option<Duration>,
}

impl PeerStats {
    /// A snapshot of `peer` with key `public_key` and nothing else: default identity, no
    /// path, no allowed IPs, no preshared key, no keepalive, zero counters, no handshake.
    /// For tests and consumers that build snapshots; assign the other fields.
    #[must_use]
    pub const fn new(peer: PeerId, public_key: x25519::PublicKey) -> Self {
        Self {
            peer,
            public_key,
            local_identity: LocalIdentityId::DEFAULT,
            path: None,
            allowed_ips: Vec::new(),
            preshared_key: None,
            persistent_keepalive: None,
            rx: 0,
            tx: 0,
            data_rx: 0,
            data_tx: 0,
            expirations: 0,
            last_handshake: None,
        }
    }
}

impl fmt::Debug for PeerStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerStats")
            .field("peer", &self.peer)
            .field("public_key", &self.public_key)
            .field("local_identity", &self.local_identity)
            .field("path", &self.path)
            .field("allowed_ips", &self.allowed_ips)
            .field("preshared_key", &self.preshared_key.map(|_| "<redacted>"))
            .field("persistent_keepalive", &self.persistent_keepalive)
            .field("rx", &self.rx)
            .field("tx", &self.tx)
            .field("data_rx", &self.data_rx)
            .field("data_tx", &self.data_tx)
            .field("expirations", &self.expirations)
            .field("last_handshake", &self.last_handshake)
            .finish()
    }
}

/// Configuration of the core.
pub struct CoreConfig {
    /// Own private key, of the default identity ([`LocalIdentityId::DEFAULT`]); its peers can
    /// only be added once it is set.
    pub private_key: Option<x25519::StaticSecret>,
    /// Path selection and roaming decisions.
    pub policy: Box<dyn PathPolicy>,
    /// Filters run on every plaintext packet, installed from the wire side to the local side:
    /// in this order on decrypted packets, in reverse on local packets.
    pub filters: Vec<Box<dyn PacketFilter>>,
    /// Handshakes per second tolerated before replying with cookies.
    pub handshake_rate_limit: u64,
    /// Interval of `Event::PeerStats`; `None` disables them.
    pub stats_interval: Option<Duration>,
    /// Maximum number of free packet buffers kept for reuse.
    pub pool_size: usize,
    /// Whether [`Core::handle_input_deferred`] hands out [`CryptoJob`]s: then every peer keeps
    /// its tunnel behind a lock, which the jobs never take (they carry the session keys they
    /// need), so it is uncontended. Otherwise (the default) every peer owns
    /// its tunnel, the data path takes no lock, and [`Core::handle_input_deferred`] processes
    /// every input at once like [`Core::handle_input`].
    ///
    /// [`Core::handle_input`]: crate::Core::handle_input
    /// [`Core::handle_input_deferred`]: crate::Core::handle_input_deferred
    /// [`CryptoJob`]: crate::CryptoJob
    pub crypto_jobs: bool,
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            private_key: None,
            policy: Box::new(StandardRoaming),
            filters: Vec::new(),
            handshake_rate_limit: 100,
            stats_interval: None,
            pool_size: 64,
            crypto_jobs: false,
        }
    }
}

impl fmt::Debug for CoreConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreConfig")
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "<redacted>"),
            )
            .field("filters", &self.filters.len())
            .field("handshake_rate_limit", &self.handshake_rate_limit)
            .field("stats_interval", &self.stats_interval)
            .field("pool_size", &self.pool_size)
            .field("crypto_jobs", &self.crypto_jobs)
            .finish_non_exhaustive()
    }
}

/// Result of a conditional first-contact handshake re-arm.
///
/// Checks run in this order: [`Self::UnknownPeer`], [`Self::SessionEstablished`],
/// [`Self::NoPendingInitiation`], [`Self::Superseded`], [`Self::AlreadyRearmed`].
/// If none applies, formatting yields [`Self::Initiated`] or [`Self::FormatFailed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HandshakeRearm {
    /// A tagged initiation was queued for the explicit egress.
    Initiated,
    /// The peer is no longer installed.
    UnknownPeer,
    /// The peer already has a sending session.
    SessionEstablished,
    /// There is no outstanding first contact.
    NoPendingInitiation,
    /// An initiation was formatted at or after the confirmation.
    Superseded,
    /// The current contact has already used its re-arm.
    AlreadyRearmed,
    /// The tunnel could not format a new initiation.
    FormatFailed,
}
