//! Bounded flow and fragment state, sharded by peer.
//!
//! Expiry is lazy: an expired entry is dropped when it is looked up, and a
//! shard (or every shard) is swept only when a limit would be hit, so a
//! capacity verdict is reached only after expired entries were reclaimed.
//!
//! Sweeps are paced, so packets refused at a limit do not each walk the
//! state: after a sweep that reclaimed nothing, the next sweep of the same
//! kind (that shard's, or every shard's) waits [`SWEEP_PAUSE`]. An entry
//! that expires therefore makes room at a limit at most [`SWEEP_PAUSE`]
//! after its expiry.

use std::hash::{Hash, Hasher};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nsplane_packet::PeerId;

use super::addr::GateAddr;
use super::config::{GateConfig, GateTimeouts};
use super::hash::FastMap;
use super::policy::Slot;
use super::{PacketDirection, TcpFlowId};
use crate::rules::{RuleId, Transport};

/// How long a sweep that reclaimed nothing keeps the next one of the same
/// kind (one shard's, or every shard's) from running.
pub(super) const SWEEP_PAUSE: Duration = Duration::from_millis(100);

/// Number of state shards.
pub(super) const SHARD_COUNT: usize = 64;

#[cfg(test)]
std::thread_local! {
    pub(super) static FLOW_LOOKUP_PROBES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FlowKey<A: GateAddr> {
    pub(super) slot: Slot,
    pub(super) peer: PeerId,
    pub(super) remote_ip: A,
    pub(super) local_ip: A,
    pub(super) protocol: u8,
    pub(super) remote_port: u16,
    pub(super) local_port: u16,
}

impl<A: GateAddr> Hash for FlowKey<A> {
    /// Two words: the peer and the remote address; the local address, the
    /// ports, the scope slot and the protocol folded together (an IPv6
    /// address folded to 32 bits). Hashing a subset of the key's bits keeps
    /// equal keys equal.
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64((u64::from(self.peer.get()) << 32) | u64::from(self.remote_ip.fold()));
        state.write_u64(
            (u64::from(self.local_ip.fold()) << 32)
                ^ (u64::from(self.remote_port) << 16)
                ^ u64::from(self.local_port)
                ^ (u64::from(self.slot) << 40)
                ^ (u64::from(self.protocol) << 56),
        );
    }
}

/// What a live flow lookup found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Lookup<T> {
    /// No live flow; an expired one was dropped.
    Missing,
    /// The live flow, mapped.
    Found(T),
}

/// FIN/RST progress of a TCP flow.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct TcpClose {
    pub(super) fin_initiator: bool,
    pub(super) fin_responder: bool,
    pub(super) reset: bool,
}

impl TcpClose {
    pub(super) const fn closing(self) -> bool {
        self.fin_initiator || self.fin_responder || self.reset
    }

    const fn terminal(self) -> bool {
        self.reset || (self.fin_initiator && self.fin_responder)
    }
}

#[derive(Debug, Clone)]
pub(super) struct FlowState {
    pub(super) initiator: PacketDirection,
    /// The transport of the packet that opened the flow, to re-authorize it.
    pub(super) opened: Transport,
    /// The grant that admitted the flow.
    pub(super) rule: RuleId,
    pub(super) enforced: bool,
    pub(super) close: TcpClose,
    /// Set when a scoped evaluator requests an identity for this inbound flow.
    /// The flow's connection then reports its close progress; FIN and RST
    /// flags of packets matching the tuple no longer change it.
    pub(super) tcp_flow: Option<TcpFlowId>,
    pub(super) expires_at: Instant,
}

impl FlowState {
    /// Refresh the idle lifetime after a packet of an existing flow of the
    /// family `A`.
    pub(super) fn touch<A: GateAddr>(
        &mut self,
        protocol: u8,
        now: Instant,
        timeouts: &GateTimeouts,
    ) {
        if self.close.terminal() && protocol == 6 {
            // A final ACK may arrive after FIN/RST. It is valid tail traffic,
            // but must not turn a closed TCP entry back into the normal two-hour
            // lifetime and exhaust the per-peer state quota.
            self.expires_at = self.expires_at.min(now + timeouts.tcp_closed);
        } else if self.close.closing() && protocol == 6 {
            // A half-closed flow may continue carrying data in the remaining
            // direction, but uses a bounded idle lifetime instead of two hours.
            self.expires_at = now + timeouts.tcp_half_closed;
        } else {
            self.expires_at = now + protocol_timeout::<A>(protocol, timeouts);
        }
    }

    pub(super) fn observe_tcp_close(
        &mut self,
        direction: PacketDirection,
        tcp_flags: u8,
        now: Instant,
        timeouts: &GateTimeouts,
    ) {
        let fin = tcp_flags & 0x01 != 0;
        self.record_tcp_close(
            TcpClose {
                fin_initiator: fin && direction == self.initiator,
                fin_responder: fin && direction != self.initiator,
                reset: tcp_flags & 0x04 != 0,
            },
            now,
            timeouts,
        );
    }

    /// Add `close` to the flow's progress and shorten its lifetime to match.
    pub(super) fn record_tcp_close(
        &mut self,
        close: TcpClose,
        now: Instant,
        timeouts: &GateTimeouts,
    ) {
        self.close.fin_initiator |= close.fin_initiator;
        self.close.fin_responder |= close.fin_responder;
        self.close.reset |= close.reset;
        if self.close.terminal() {
            self.expires_at = self.expires_at.min(now + timeouts.tcp_closed);
        } else if self.close.closing() {
            self.expires_at = self.expires_at.min(now + timeouts.tcp_half_closed);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct FragmentKey<A: GateAddr> {
    pub(super) slot: Slot,
    pub(super) direction: PacketDirection,
    pub(super) peer: PeerId,
    pub(super) source: A,
    pub(super) destination: A,
    /// The upper-layer protocol (for IPv6, the Fragment header's next header).
    pub(super) protocol: u8,
    pub(super) identification: A::FragmentId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FragmentDisposition {
    /// The first fragment opened or matched a flow.
    Allow,
    /// The first fragment passed under an unbound rule.
    Pass,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct FragmentState {
    pub(super) disposition: FragmentDisposition,
    pub(super) expires_at: Instant,
}

/// Outcome of an attempt to create state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Admission {
    Admitted,
    /// A limit holds after reclaiming expired entries: fail closed.
    Full,
    /// A global limit was hit; sweep every shard and evaluate again.
    SweepAll,
}

/// Paces the sweeps of one shard or of every shard.
#[derive(Debug, Default)]
pub(super) struct SweepPace {
    /// When the last sweep ran, if it reclaimed nothing.
    idle_at: Option<Instant>,
}

impl SweepPace {
    /// Whether a sweep may run at `now`: not within [`SWEEP_PAUSE`] after
    /// one that reclaimed nothing.
    fn due(&self, now: Instant) -> bool {
        !self.idle_at.is_some_and(|idle_at| {
            now.checked_duration_since(idle_at)
                .is_some_and(|since| since < SWEEP_PAUSE)
        })
    }

    /// Record a sweep at `now` that reclaimed `freed` entries.
    fn ran(&mut self, now: Instant, freed: usize) {
        self.idle_at = (freed == 0).then_some(now);
    }
}

/// Global entry counts, the configured limits and the timeouts.
#[derive(Debug)]
pub(super) struct Counts {
    pub(super) flows: AtomicUsize,
    pub(super) fragments: AtomicUsize,
    pub(super) global_limit: usize,
    pub(super) peer_limit: usize,
    pub(super) fragment_limit: usize,
    /// Fragments one peer may hold; set at any time.
    pub(super) peer_fragment_limit: AtomicUsize,
    /// Fragments refused by the per-peer limit.
    pub(super) peer_fragment_refusals: AtomicU64,
    pub(super) timeouts: GateTimeouts,
}

impl Counts {
    /// Take one slot of `counter` unless it is at `limit`.
    fn reserve(counter: &AtomicUsize, limit: usize) -> bool {
        let mut count = counter.load(Ordering::Acquire);
        while count < limit {
            match counter.compare_exchange_weak(
                count,
                count + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => count = actual,
            }
        }
        false
    }

    fn reserve_flow(&self) -> bool {
        Self::reserve(&self.flows, self.global_limit)
    }

    fn reserve_fragment(&self) -> bool {
        Self::reserve(&self.fragments, self.fragment_limit)
    }

    fn release_flows(&self, count: usize) {
        if count != 0 {
            self.flows.fetch_sub(count, Ordering::AcqRel);
        }
    }

    fn release_fragments(&self, count: usize) {
        if count != 0 {
            self.fragments.fetch_sub(count, Ordering::AcqRel);
        }
    }
}

/// One shard: the flows and fragments of the remote peers hashed to it, one
/// map of each per address family, and the flow and fragment counts of each
/// peer over both families.
#[derive(Debug, Default)]
pub(super) struct Shard {
    /// Epoch of the snapshot this shard's state was last migrated to.
    pub(super) epoch: u64,
    pub(super) flows: FastMap<FlowKey<Ipv4Addr>, FlowState>,
    pub(super) fragments: FastMap<FragmentKey<Ipv4Addr>, FragmentState>,
    pub(super) flows6: FastMap<FlowKey<Ipv6Addr>, FlowState>,
    pub(super) fragments6: FastMap<FragmentKey<Ipv6Addr>, FragmentState>,
    pub(super) peer_flows: FastMap<PeerId, usize>,
    pub(super) peer_fragments: FastMap<PeerId, usize>,
    /// Paces the sweeps a per-peer limit asks of this shard.
    sweep_pace: SweepPace,
}

impl Shard {
    /// The state of the family `A`.
    #[inline]
    pub(super) fn family<A: GateAddr>(&mut self) -> FamilyShard<'_, A> {
        A::shard(self)
    }

    /// Remove every expired entry of this shard; returns how many.
    pub(super) fn sweep(&mut self, now: Instant, counts: &Counts) -> usize {
        self.family::<Ipv4Addr>().sweep(now, counts) + self.family::<Ipv6Addr>().sweep(now, counts)
    }

    /// [`sweep`](Self::sweep) for a per-peer limit, unless the last such
    /// sweep reclaimed nothing less than [`SWEEP_PAUSE`] ago.
    fn sweep_at_limit(&mut self, now: Instant, counts: &Counts) {
        if self.sweep_pace.due(now) {
            let freed = self.sweep(now, counts);
            self.sweep_pace.ran(now, freed);
        }
    }

    /// Insert a new flow and, for a first fragment, its fragment authority,
    /// both or neither. `swept` is set once every shard has been swept for
    /// this packet, so a global limit then fails closed. The per-peer limits
    /// count the peer's flows and fragments of both families.
    pub(super) fn insert_flow_with_fragment<A: GateAddr>(
        &mut self,
        key: FlowKey<A>,
        state: FlowState,
        fragment: Option<FragmentKey<A>>,
        now: Instant,
        counts: &Counts,
        swept: bool,
    ) -> Admission {
        let mut family = self.family::<A>();
        if family
            .flows
            .get(&key)
            .is_some_and(|flow| flow.expires_at <= now)
        {
            family.remove_flow(&key, counts);
        }
        if let Some(fragment) = &fragment
            && family
                .fragments
                .get(fragment)
                .is_some_and(|existing| existing.expires_at <= now)
        {
            family.remove_fragment(fragment, counts);
        }

        let new_flow = !family.flows.contains_key(&key);
        let new_fragment = match fragment
            .as_ref()
            .map(|fragment| family.fragments.get(fragment))
        {
            Some(Some(existing)) if existing.disposition != FragmentDisposition::Allow => {
                return Admission::Full;
            }
            Some(existing) => existing.is_none(),
            None => false,
        };
        if new_flow && family.peer_flow_count(key.peer) >= counts.peer_limit {
            self.sweep_at_limit(now, counts);
            if self.family::<A>().peer_flow_count(key.peer) >= counts.peer_limit {
                return Admission::Full;
            }
        }
        if new_fragment && !self.peer_fragment_room(key.peer, now, counts) {
            return Admission::Full;
        }
        let full = if swept {
            Admission::Full
        } else {
            Admission::SweepAll
        };
        if new_flow && !counts.reserve_flow() {
            return full;
        }
        if new_fragment && !counts.reserve_fragment() {
            if new_flow {
                counts.release_flows(1);
            }
            return full;
        }

        let mut family = self.family::<A>();
        if new_flow {
            *family.peer_flows.entry(key.peer).or_default() += 1;
        }
        family.flows.insert(key, state);
        if let Some(fragment) = fragment {
            family.insert_fragment(
                fragment,
                FragmentState {
                    disposition: FragmentDisposition::Allow,
                    expires_at: now + counts.timeouts.fragment,
                },
            );
        }
        Admission::Admitted
    }

    /// Whether `peer` may hold one more fragment, after reclaiming the
    /// shard's expired entries when it is at its limit; a refusal is counted.
    fn peer_fragment_room(&mut self, peer: PeerId, now: Instant, counts: &Counts) -> bool {
        let limit = counts.peer_fragment_limit.load(Ordering::Relaxed);
        if self.peer_fragment_count(peer) < limit {
            return true;
        }
        self.sweep_at_limit(now, counts);
        if self.peer_fragment_count(peer) < limit {
            return true;
        }
        counts
            .peer_fragment_refusals
            .fetch_add(1, Ordering::Relaxed);
        false
    }

    fn peer_fragment_count(&self, peer: PeerId) -> usize {
        self.peer_fragments.get(&peer).copied().unwrap_or(0)
    }

    /// Remember a first fragment's disposition for its later fragments.
    pub(super) fn remember_fragment<A: GateAddr>(
        &mut self,
        key: FragmentKey<A>,
        disposition: FragmentDisposition,
        now: Instant,
        counts: &Counts,
        swept: bool,
    ) -> Admission {
        let mut family = self.family::<A>();
        match family.fragments.get(&key) {
            Some(existing) if existing.expires_at <= now => family.remove_fragment(&key, counts),
            Some(existing) if existing.disposition != disposition => return Admission::Full,
            _ => {}
        }
        if !family.fragments.contains_key(&key) {
            if !self.peer_fragment_room(key.peer, now, counts) {
                return Admission::Full;
            }
            if !counts.reserve_fragment() {
                return if swept {
                    Admission::Full
                } else {
                    Admission::SweepAll
                };
            }
        }
        self.family::<A>().insert_fragment(
            key,
            FragmentState {
                disposition,
                expires_at: now + counts.timeouts.fragment,
            },
        );
        Admission::Admitted
    }
}

/// The flows and fragments of one family in a shard, with the shard's
/// per-peer flow and fragment counts.
#[derive(Debug)]
pub(super) struct FamilyShard<'a, A: GateAddr> {
    pub(super) flows: &'a mut FastMap<FlowKey<A>, FlowState>,
    pub(super) fragments: &'a mut FastMap<FragmentKey<A>, FragmentState>,
    pub(super) peer_flows: &'a mut FastMap<PeerId, usize>,
    pub(super) peer_fragments: &'a mut FastMap<PeerId, usize>,
}

impl<A: GateAddr> FamilyShard<'_, A> {
    fn forget_peer_flow(&mut self, peer: PeerId) {
        if let Some(count) = self.peer_flows.get_mut(&peer) {
            *count -= 1;
            if *count == 0 {
                self.peer_flows.remove(&peer);
            }
        }
    }

    pub(super) fn remove_flow(&mut self, key: &FlowKey<A>, counts: &Counts) {
        if self.flows.remove(key).is_some() {
            self.forget_peer_flow(key.peer);
            counts.release_flows(1);
        }
    }

    fn remove_fragment(&mut self, key: &FragmentKey<A>, counts: &Counts) {
        if self.fragments.remove(key).is_some() {
            forget_peer_entry(self.peer_fragments, key.peer);
            counts.release_fragments(1);
        }
    }

    /// Insert or replace the fragment `key`, whose slot the caller reserved
    /// if it is new.
    fn insert_fragment(&mut self, key: FragmentKey<A>, state: FragmentState) {
        let peer = key.peer;
        if self.fragments.insert(key, state).is_none() {
            *self.peer_fragments.entry(peer).or_default() += 1;
        }
    }

    /// `with` applied to the live flow for `key` (one lookup), dropping the
    /// flow when expired.
    pub(super) fn with_live_flow<T>(
        &mut self,
        key: &FlowKey<A>,
        now: Instant,
        counts: &Counts,
        with: impl FnOnce(&mut FlowState) -> T,
    ) -> Lookup<T> {
        #[cfg(test)]
        FLOW_LOOKUP_PROBES.with(|probes| probes.set(probes.get() + 1));
        let Some(state) = self.flows.get_mut(key) else {
            return Lookup::Missing;
        };
        if state.expires_at > now {
            return Lookup::Found(with(state));
        }
        self.remove_flow(key, counts);
        Lookup::Missing
    }

    pub(super) fn fragment_disposition(
        &mut self,
        key: &FragmentKey<A>,
        now: Instant,
        counts: &Counts,
    ) -> Option<FragmentDisposition> {
        let state = *self.fragments.get(key)?;
        if state.expires_at <= now {
            self.remove_fragment(key, counts);
            return None;
        }
        Some(state.disposition)
    }

    /// Remove every expired entry of this family; returns how many.
    fn sweep(&mut self, now: Instant, counts: &Counts) -> usize {
        let before = self.flows.len() + self.fragments.len();
        self.retain_flows(counts, |_, state| state.expires_at > now);
        self.retain_fragments(counts, |_, state| state.expires_at > now);
        before - (self.flows.len() + self.fragments.len())
    }

    pub(super) fn retain_flows(
        &mut self,
        counts: &Counts,
        mut keep: impl FnMut(&FlowKey<A>, &mut FlowState) -> bool,
    ) {
        let before = self.flows.len();
        let peer_flows = &mut *self.peer_flows;
        self.flows.retain(|key, state| {
            #[cfg(test)]
            FLOW_LOOKUP_PROBES.with(|probes| probes.set(probes.get() + 1));
            let kept = keep(key, state);
            if !kept && let Some(count) = peer_flows.get_mut(&key.peer) {
                *count -= 1;
                if *count == 0 {
                    peer_flows.remove(&key.peer);
                }
            }
            kept
        });
        counts.release_flows(before - self.flows.len());
    }

    pub(super) fn retain_fragments(
        &mut self,
        counts: &Counts,
        mut keep: impl FnMut(&FragmentKey<A>, &FragmentState) -> bool,
    ) {
        let before = self.fragments.len();
        let peer_fragments = &mut *self.peer_fragments;
        self.fragments.retain(|key, state| {
            let kept = keep(key, state);
            if !kept {
                forget_peer_entry(peer_fragments, key.peer);
            }
            kept
        });
        counts.release_fragments(before - self.fragments.len());
    }

    fn peer_flow_count(&self, peer: PeerId) -> usize {
        self.peer_flows.get(&peer).copied().unwrap_or(0)
    }
}

/// Take one entry of `peer` out of a per-peer count.
fn forget_peer_entry(counts: &mut FastMap<PeerId, usize>, peer: PeerId) {
    if let Some(count) = counts.get_mut(&peer) {
        *count -= 1;
        if *count == 0 {
            counts.remove(&peer);
        }
    }
}

/// The sharded state table.
#[derive(Debug)]
pub(super) struct StateTable {
    shards: Box<[Mutex<Shard>]>,
    pub(super) counts: Counts,
    /// Paces [`sweep_all`](Self::sweep_all); held for the whole sweep, so
    /// concurrent callers wait for one sweep instead of each running one.
    sweep_pace: Mutex<SweepPace>,
}

impl StateTable {
    pub(super) fn new(config: &GateConfig) -> Self {
        Self {
            shards: (0..SHARD_COUNT).map(|_| Mutex::default()).collect(),
            counts: Counts {
                flows: AtomicUsize::new(0),
                fragments: AtomicUsize::new(0),
                global_limit: config.limits.flows,
                peer_limit: config.limits.flows_per_peer,
                fragment_limit: config.limits.fragments,
                peer_fragment_limit: AtomicUsize::new(default_peer_fragment_limit(
                    config.limits.fragments,
                )),
                peer_fragment_refusals: AtomicU64::new(0),
                timeouts: config.timeouts,
            },
            sweep_pace: Mutex::default(),
        }
    }

    /// Lock the shard holding `peer`'s state.
    pub(super) fn lock(&self, peer: PeerId) -> MutexGuard<'_, Shard> {
        self.shards[shard_index(peer)]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Every shard in index order, each locked only while the iterator's
    /// item is alive.
    pub(super) fn each(&self) -> impl Iterator<Item = MutexGuard<'_, Shard>> {
        self.shards
            .iter()
            .map(|shard| shard.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Lock every shard in index order (the only order any thread uses when
    /// holding more than one shard).
    pub(super) fn lock_all(&self) -> Vec<MutexGuard<'_, Shard>> {
        self.shards
            .iter()
            .map(|shard| shard.lock().unwrap_or_else(PoisonError::into_inner))
            .collect()
    }

    /// Reclaim every expired entry, unless the last such sweep reclaimed
    /// nothing less than [`SWEEP_PAUSE`] ago. The caller holds no shard
    /// lock.
    pub(super) fn sweep_all(&self, now: Instant) {
        let mut pace = self
            .sweep_pace
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !pace.due(now) {
            return;
        }
        let mut freed = 0;
        for mut shard in self.lock_all() {
            freed += shard.sweep(now, &self.counts);
        }
        pace.ran(now, freed);
    }
}

/// The default per-peer fragment limit: half of the fragment table, rounded
/// up.
pub(super) const fn default_peer_fragment_limit(fragments: usize) -> usize {
    fragments.div_ceil(2)
}

/// Shard of a peer: its id multiplied by an odd constant, top bits.
pub(super) fn shard_index(peer: PeerId) -> usize {
    let hash = u64::from(peer.get()).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    usize::try_from(hash >> 58).unwrap_or(0)
}

/// The idle timeout of a flow of `protocol` in the family `A`.
pub(super) const fn protocol_timeout<A: GateAddr>(
    protocol: u8,
    timeouts: &GateTimeouts,
) -> Duration {
    match protocol {
        6 => timeouts.tcp,
        17 => timeouts.udp,
        _ if protocol == A::ICMP => timeouts.icmp,
        _ => timeouts.other,
    }
}
