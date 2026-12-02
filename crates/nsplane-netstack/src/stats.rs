//! Stack statistics.

use std::sync::atomic::{AtomicU64, Ordering};

/// A snapshot of the stack's live gauges and counters.
///
/// Every packet, datagram or connection the stack discards is counted in exactly one
/// field, except that a packet counted in [`rejected_prefix`](Self::rejected_prefix) is
/// also counted in [`no_address`](Self::no_address); with
/// [`NetStackConfig::reassembly`](crate::NetStackConfig::reassembly) the reassembly
/// counters also count datagrams completed. The admission counters from
/// [`pending`](Self::pending) on belong to
/// [`NetStackConfig::transparent`](crate::NetStackConfig::transparent) and
/// [`Admission::Decide`](crate::Admission::Decide): on a stack with neither they are
/// always 0, and without `transparent` only `pending`, `accepted`, `rejected_hook`,
/// `rejected_timeout` and `rejected_table_full` count. The exception is
/// [`rejected_connection_limit`](Self::rejected_connection_limit), which counts on every
/// stack with [`NetStackConfig::max_connections`](crate::NetStackConfig::max_connections). [`events_emitted`](Self::events_emitted) and
/// [`events_dropped`](Self::events_dropped) count admission events, not packets. Counters
/// only grow, except the gauges [`pending`](Self::pending) and [`tcp_buffer_bytes`](Self::tcp_buffer_bytes).
///
/// Fields may be added in any release: read the fields, or compare against
/// [`Default::default`] with the expected fields assigned.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetStackStats {
    /// Total TCP ring capacity in use by an auto-tuned stack, including handshakes.
    /// Includes in-progress reservations. Zero in fixed mode.
    pub tcp_buffer_bytes: u64,
    /// High-water mark of live charges for this stack, including reservations.
    pub tcp_buffer_bytes_peak: u64,
    /// Largest receive capacity reached by tuning, in bytes. Zero until first growth.
    pub tcp_rx_capacity_peak: u64,
    /// Largest send capacity reached by tuning, in bytes. Zero until first growth.
    pub tcp_tx_capacity_peak: u64,

    /// Ingress packets that are not a parseable IPv4/IPv6 packet, or whose TCP/UDP header
    /// is truncated or inconsistent.
    pub malformed: u64,
    /// Ingress packets whose destination is not one of the stack's addresses.
    pub no_address: u64,
    /// Ingress packets of a protocol other than TCP or UDP (ICMP and `ICMPv6` included,
    /// except the messages counted in [`icmp_ignored`](Self::icmp_ignored) and those
    /// applied), and (without
    /// [`NetStackConfig::reassembly`](crate::NetStackConfig::reassembly)) IPv4 fragments
    /// and IPv6 Fragment-header packets.
    pub unsupported: u64,
    /// Bare SYNs beyond the listener pool; the stack answers them with RST.
    pub syn_refused: u64,
    /// Bare SYNs of a source that held its share of the listener pool
    /// ([`NetStackConfig::listener_pool_per_source`](crate::NetStackConfig::listener_pool_per_source));
    /// the stack answers them with RST. Always 0 without a share.
    pub syn_refused_source: u64,
    /// Accepted TCP connections dropped because `incoming_tcp` was full or not consumed
    /// (without `accept_backpressure`), or gone.
    pub tcp_not_accepted: u64,
    /// Bare SYNs left unanswered because `incoming_tcp` was full, with
    /// `NetStackConfig::accept_backpressure`; the peer retransmits them.
    pub syn_deferred: u64,
    /// Inbound TCP handshakes that ended before the connection was established: the
    /// peer reset the socket in SYN-RECEIVED, sent nothing for 60 s after its SYN (the
    /// stack then resets the handshake), or the connection closed before the stack took
    /// it.
    pub handshake_failed: u64,
    /// Datagrams dropped because their UDP flow or bound socket queue was full.
    pub udp_queue_full: u64,
    /// Datagrams dropped because opening their flow would exceed the flow limit.
    pub udp_flow_limit: u64,
    /// New UDP flows dropped because `incoming_udp` was full or not consumed.
    pub udp_not_accepted: u64,
    /// Packets the stack produced while its egress backlog was full.
    pub egress_full: u64,
    /// Datagrams reassembled from fragments and handed on as one packet. Always 0 without
    /// [`NetStackConfig::reassembly`](crate::NetStackConfig::reassembly).
    pub reassembled: u64,
    /// Incomplete datagrams discarded with their fragments after the reassembly timeout.
    /// Always 0 without [`NetStackConfig::reassembly`](crate::NetStackConfig::reassembly).
    pub reassembly_timeout: u64,
    /// Fragments dropped at the reassembly bounds: a fragment of a further datagram once
    /// `max_datagrams` are held, or one that grows its datagram beyond `max_bytes` (the
    /// datagram's held fragments go with it). Fragments the reassembler rejects as
    /// invalid or overlapping count as [`malformed`](Self::malformed). Also counts the
    /// fragments dropped after
    /// [`NetStackHandle::discard_fragments`](crate::NetStackHandle::discard_fragments).
    /// Always 0 without [`NetStackConfig::reassembly`](crate::NetStackConfig::reassembly).
    pub reassembly_overflow: u64,
    /// ICMP Fragmentation Needed and `ICMPv6` Packet Too Big messages the stack did not
    /// apply to one of its TCP connections: the quote is not a TCP segment the stack sent
    /// within the unacknowledged range of a live connection, or the MTU is 0, below the
    /// family's minimum (576 for IPv4, 1280 for IPv6), or not below the configured MTU
    /// and the connection's current path MTU. Applied messages are not counted.
    pub icmp_ignored: u64,
    /// A gauge, not a counter: the TCP connections and UDP flows held for the
    /// application's decision under [`Admission::Decide`](crate::Admission::Decide) now.
    /// Each leaves it accepted, counted in one of the `rejected_` fields, or revoked
    /// with [`FlowControl::revoke`](crate::FlowControl::revoke) (counted nowhere).
    pub pending: u64,
    /// Bare SYNs and UDP flows' first datagrams admitted in transparent mode, to the
    /// stack's own addresses and to in-prefix destinations. A retransmitted SYN of a
    /// handshake in progress is not counted again. A SYN admitted here may still be
    /// refused by the listener pool ([`syn_refused`](Self::syn_refused)), and a datagram
    /// by the flow limit or the accept queue. Under
    /// [`Admission::Decide`](crate::Admission::Decide) a connection or flow is counted
    /// when the application accepts it, on every stack.
    pub accepted: u64,
    /// Connections and flows the application rejected under
    /// [`Admission::Decide`](crate::Admission::Decide), or whose pending item it dropped.
    pub rejected_hook: u64,
    /// Connections and flows rejected because no decision came within the
    /// [`Admission::Decide`](crate::Admission::Decide) timeout.
    pub rejected_timeout: u64,
    /// Connections and flows rejected because the pending table of
    /// [`Admission::Decide`](crate::Admission::Decide) was full.
    pub rejected_table_full: u64,
    /// Bare SYNs answered with RST because the stack held
    /// [`NetStackConfig::max_connections`](crate::NetStackConfig::max_connections) or
    /// [`TransparentConfig::max_connections`](crate::TransparentConfig::max_connections)
    /// TCP connections.
    pub rejected_connection_limit: u64,
    /// Ingress packets to a destination outside
    /// [`TransparentConfig::prefixes`](crate::TransparentConfig::prefixes) that is not one
    /// of the stack's addresses; each is also counted in
    /// [`no_address`](Self::no_address).
    pub rejected_prefix: u64,
    /// Admission events delivered to the channel of
    /// [`TransparentConfig::events`](crate::TransparentConfig::events).
    pub events_emitted: u64,
    /// Admission events dropped: beyond the token bucket of
    /// [`TransparentConfig::events`](crate::TransparentConfig::events), or finding its
    /// channel full or its receiver gone.
    pub events_dropped: u64,
    /// Ingress input dropped because its ingress label (the [`PacketBuf`] tag) differs
    /// from the label of the lifetime it belongs to: a TCP segment, a retransmitted SYN or
    /// a handshake ACK of an accepted connection, a datagram of a UDP flow from
    /// [`incoming_udp`](crate::NetStackHandle::incoming_udp), the further SYNs and
    /// datagrams of a lifetime held under [`Admission::Decide`](crate::Admission::Decide),
    /// a datagram reassembled from fragments with different labels, and an ICMP error
    /// with a label that quotes a connection of another label (ignored, not applied).
    ///
    /// [`PacketBuf`]: nsplane_packet::PacketBuf
    pub label_mismatch: u64,
    /// Ingress input dropped because its label was revoked with
    /// [`NetStackHandle::revoke_label`](crate::NetStackHandle::revoke_label) and its
    /// tombstone is still held (see
    /// [`max_revoked_labels`](crate::NetStackConfig::max_revoked_labels)): input sent after
    /// the call. Input of the label still queued in the stack at the call is dropped as
    /// part of the revoke and counted in
    /// [`retired_drops`](crate::NetStackHandle::retired_drops).
    pub label_revoked: u64,
}

/// The live counters behind [`NetStackStats`].
#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub(crate) tcp_tx_capacity_peak: AtomicU64,
    pub(crate) tcp_rx_capacity_peak: AtomicU64,
    pub(crate) tcp_buffer_bytes: AtomicU64,
    pub(crate) tcp_buffer_bytes_peak: AtomicU64,
    pub(crate) malformed: AtomicU64,
    pub(crate) no_address: AtomicU64,
    pub(crate) unsupported: AtomicU64,
    pub(crate) syn_refused: AtomicU64,
    pub(crate) syn_refused_source: AtomicU64,
    pub(crate) tcp_not_accepted: AtomicU64,
    pub(crate) syn_deferred: AtomicU64,
    pub(crate) handshake_failed: AtomicU64,
    pub(crate) udp_queue_full: AtomicU64,
    pub(crate) udp_flow_limit: AtomicU64,
    pub(crate) udp_not_accepted: AtomicU64,
    pub(crate) egress_full: AtomicU64,
    pub(crate) reassembled: AtomicU64,
    pub(crate) reassembly_timeout: AtomicU64,
    pub(crate) reassembly_overflow: AtomicU64,
    pub(crate) icmp_ignored: AtomicU64,
    pub(crate) pending: AtomicU64,
    pub(crate) accepted: AtomicU64,
    pub(crate) rejected_hook: AtomicU64,
    pub(crate) rejected_timeout: AtomicU64,
    pub(crate) rejected_table_full: AtomicU64,
    pub(crate) rejected_connection_limit: AtomicU64,
    pub(crate) rejected_prefix: AtomicU64,
    pub(crate) events_emitted: AtomicU64,
    pub(crate) events_dropped: AtomicU64,
    pub(crate) label_mismatch: AtomicU64,
    pub(crate) label_revoked: AtomicU64,
    /// Behind [`NetStackHandle::retired_drops`](crate::NetStackHandle::retired_drops), not
    /// part of [`NetStackStats`].
    pub(crate) retired: AtomicU64,
    /// Driver turns taken.
    #[cfg(test)]
    pub(crate) turns: AtomicU64,
}

/// Adds `n` to `counter`.
pub(crate) fn add(counter: &AtomicU64, n: u64) {
    counter.fetch_add(n, Ordering::Relaxed);
}

impl Counters {
    /// The current values.
    pub(crate) fn snapshot(&self) -> NetStackStats {
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        NetStackStats {
            tcp_tx_capacity_peak: get(&self.tcp_tx_capacity_peak),
            tcp_rx_capacity_peak: get(&self.tcp_rx_capacity_peak),
            tcp_buffer_bytes: get(&self.tcp_buffer_bytes),
            tcp_buffer_bytes_peak: get(&self.tcp_buffer_bytes_peak),
            malformed: get(&self.malformed),
            no_address: get(&self.no_address),
            unsupported: get(&self.unsupported),
            syn_refused: get(&self.syn_refused),
            syn_refused_source: get(&self.syn_refused_source),
            tcp_not_accepted: get(&self.tcp_not_accepted),
            syn_deferred: get(&self.syn_deferred),
            handshake_failed: get(&self.handshake_failed),
            udp_queue_full: get(&self.udp_queue_full),
            udp_flow_limit: get(&self.udp_flow_limit),
            udp_not_accepted: get(&self.udp_not_accepted),
            egress_full: get(&self.egress_full),
            reassembled: get(&self.reassembled),
            reassembly_timeout: get(&self.reassembly_timeout),
            reassembly_overflow: get(&self.reassembly_overflow),
            icmp_ignored: get(&self.icmp_ignored),
            pending: get(&self.pending),
            accepted: get(&self.accepted),
            rejected_hook: get(&self.rejected_hook),
            rejected_timeout: get(&self.rejected_timeout),
            rejected_table_full: get(&self.rejected_table_full),
            rejected_connection_limit: get(&self.rejected_connection_limit),
            rejected_prefix: get(&self.rejected_prefix),
            events_emitted: get(&self.events_emitted),
            events_dropped: get(&self.events_dropped),
            label_mismatch: get(&self.label_mismatch),
            label_revoked: get(&self.label_revoked),
        }
    }
}
