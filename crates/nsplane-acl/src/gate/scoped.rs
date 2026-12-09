//! Scope-qualified decisions: [`FlowGate::evaluate_inbound_in`] and
//! [`FlowGate::evaluate_outbound_in`], and exact scoped flow lookup.

use std::cell::{Cell, OnceCell, RefCell};
use std::net::IpAddr;
use std::sync::atomic::Ordering;

use nsplane_packet::{FiveTuple, PeerId, protocol};
use thiserror::Error;

use super::addr::GateAddr;
use super::config::ScopeId;
use super::state::{FlowKey, FlowState, Lookup};
use super::{FlowGate, GateDecision, GateReason, LiveFlow, PacketDirection, TcpFlowId};
use crate::rules::RuleId;

/// One scope, or a non-empty set of scopes, a scoped decision is valid for.
///
/// Built from scope ids, which need not be in the published policy: a scope
/// the policy does not have never decides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeSelection {
    /// Sorted, without repeats, never empty.
    scopes: Box<[ScopeId]>,
}

/// [`ScopeSelection::any_of`] was given no scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
#[error("a scope selection needs at least one scope")]
pub struct EmptySelection;

impl ScopeSelection {
    /// The selection of `scope` alone.
    #[must_use]
    pub fn one(scope: ScopeId) -> Self {
        Self {
            scopes: Box::new([scope]),
        }
    }

    /// The selection of every scope in `scopes`, in any order, repeats
    /// ignored.
    ///
    /// # Errors
    /// [`EmptySelection`] when `scopes` is empty.
    pub fn any_of(scopes: impl IntoIterator<Item = ScopeId>) -> Result<Self, EmptySelection> {
        let mut scopes: Vec<_> = scopes.into_iter().collect();
        if scopes.is_empty() {
            return Err(EmptySelection);
        }
        scopes.sort_unstable();
        scopes.dedup();
        Ok(Self {
            scopes: scopes.into(),
        })
    }

    /// The position of `scope` in the selection.
    fn position(&self, scope: &ScopeId) -> Option<usize> {
        self.scopes.binary_search(scope).ok()
    }
}

/// The decision of [`FlowGate::evaluate_inbound_in`] or
/// [`FlowGate::evaluate_outbound_in`] for a [`ScopeSelection`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScopedDecision {
    /// The decision; always enforced outside the selection, never
    /// [`GateDecision::Pass`].
    pub decision: GateDecision,
    /// The deciding scope, when it is in the selection.
    pub scope: Option<ScopeId>,
    /// The grant: admitting or suspended for a new flow, the flow's grant for
    /// a packet of a live flow or an ICMP error quoting one. `None` for a
    /// later fragment and for every other decision.
    pub rule: Option<RuleId>,
    /// The policy generation the decision was taken under.
    pub generation: u64,
}

/// An enforced denial with `reason` and no rule.
pub(super) const fn enforced_denial(reason: GateReason) -> GateDecision {
    GateDecision::Enforce {
        allow: false,
        reason,
        rule: None,
    }
}

/// The selection of a scoped evaluation and what one attempt found beside
/// the decision.
#[derive(Debug)]
pub(super) struct Scoping<'a> {
    selection: &'a ScopeSelection,
    /// The position in `selection` of the deciding scope.
    position: Cell<Option<usize>>,
    /// The grant of the live flow a packet belongs to or an ICMP error quotes.
    flow_rule: RefCell<Option<RuleId>>,
    /// The generation of the snapshot the decision was taken under.
    generation: Cell<u64>,
    pub(super) tcp_flow: Option<&'a RefCell<Option<TcpFlowId>>>,
}

impl<'a> Scoping<'a> {
    const fn new(
        selection: &'a ScopeSelection,
        tcp_flow: Option<&'a RefCell<Option<TcpFlowId>>>,
    ) -> Self {
        Self {
            selection,
            position: Cell::new(None),
            flow_rule: RefCell::new(None),
            generation: Cell::new(0),
            tcp_flow,
        }
    }

    /// Forget what an earlier attempt found.
    pub(super) fn reset(&self) {
        self.position.set(None);
        self.flow_rule.replace(None);
        if let Some(tcp_flow) = self.tcp_flow {
            tcp_flow.replace(None);
        }
    }

    /// Whether `scope` is selected; if so it is the deciding scope.
    pub(super) fn select(&self, scope: &ScopeId) -> bool {
        let position = self.selection.position(scope);
        self.position.set(position);
        position.is_some()
    }

    /// Remember the generation the decision is taken under.
    pub(super) fn taken_under(&self, generation: u64) {
        self.generation.set(generation);
    }

    /// Remember the grant of `flow`, which the packet belongs to or quotes.
    pub(super) fn found_flow(&self, flow: &FlowState) {
        self.flow_rule.replace(Some(flow.rule.clone()));
    }

    /// The scoped decision of `decision`.
    fn finish(&self, decision: GateDecision) -> ScopedDecision {
        let rule = match &decision {
            GateDecision::Observe {
                reason: GateReason::ValidState,
                ..
            }
            | GateDecision::Enforce {
                reason: GateReason::ValidState,
                ..
            } => self.flow_rule.take(),
            GateDecision::Observe { rule, .. } | GateDecision::Enforce { rule, .. } => rule.clone(),
            GateDecision::Pass => None,
        };
        ScopedDecision {
            decision,
            scope: self
                .position
                .get()
                .map(|position| self.selection.scopes[position].clone()),
            rule,
            generation: self.generation.get(),
        }
    }
}

impl FlowGate {
    /// Evaluate a packet received from `peer` for `selection`: the decision
    /// [`evaluate_inbound`](Self::evaluate_inbound) takes when the packet's
    /// scope is in the selection, using that scope's state only; otherwise an
    /// enforced denial that reads and writes no state (see
    /// [`ScopedDecision`] and the reference's decision table).
    #[must_use]
    pub fn evaluate_inbound_in(
        &self,
        peer: PeerId,
        packet: &[u8],
        selection: &ScopeSelection,
    ) -> ScopedDecision {
        self.evaluate_in(PacketDirection::Inbound, peer, packet, selection, None)
    }

    /// Evaluate as in [`Self::evaluate_inbound_in`], also capturing the
    /// exact authorization of an enforced, unfragmented initial TCP SYN.
    /// An allowed retransmission of that SYN reports the same identity.
    /// From then on the flow's FIN and RST progress comes only from
    /// [`Self::close_inbound_tcp`], reported by the connection that owns the
    /// identity; FIN and RST flags of packets on the tuple leave it unchanged.
    #[must_use]
    pub fn evaluate_inbound_in_with_tcp_flow(
        &self,
        peer: PeerId,
        packet: &[u8],
        selection: &ScopeSelection,
    ) -> (ScopedDecision, Option<TcpFlowId>) {
        let tcp_flow = RefCell::new(None);
        let decision = self.evaluate_in(
            PacketDirection::Inbound,
            peer,
            packet,
            selection,
            Some(&tcp_flow),
        );
        (decision, tcp_flow.into_inner())
    }

    /// Evaluate a packet to be sent to `peer` for `selection`, like
    /// [`evaluate_inbound_in`](Self::evaluate_inbound_in).
    #[must_use]
    pub fn evaluate_outbound_in(
        &self,
        peer: PeerId,
        packet: &[u8],
        selection: &ScopeSelection,
    ) -> ScopedDecision {
        self.evaluate_in(PacketDirection::Outbound, peer, packet, selection, None)
    }

    /// Evaluate as in [`Self::evaluate_outbound_in`], also returning the
    /// identity of the lifetime an enforced, unfragmented initial TCP SYN
    /// the local side sends (SYN without ACK, FIN or RST) creates.
    ///
    /// Only the evaluation that creates the lifetime receives its identity,
    /// and that caller is its one owner. A later SYN matching a live
    /// lifetime, whoever sends it and with any sequence number, the owner's
    /// own retransmission included, reports `None` and leaves the lifetime's
    /// identity unchanged. A live flow opened without an identity is never
    /// adopted. Every other packet and every other decision report `None`.
    ///
    /// One lifetime exists per five-tuple: while it is closing, a new SYN on
    /// the tuple is denied [`GateReason::ReverseNewFlow`] until
    /// [`Self::retire_outbound_tcp`] or expiry releases it. The flow's FIN and
    /// RST progress comes only from [`Self::close_outbound_tcp`]; FIN and RST
    /// flags of packets on the tuple leave it unchanged, so the owner must end
    /// the lifetime with [`Self::retire_outbound_tcp`] or let it expire.
    #[must_use]
    pub fn evaluate_outbound_in_with_tcp_flow(
        &self,
        peer: PeerId,
        packet: &[u8],
        selection: &ScopeSelection,
    ) -> (ScopedDecision, Option<TcpFlowId>) {
        let tcp_flow = RefCell::new(None);
        let decision = self.evaluate_in(
            PacketDirection::Outbound,
            peer,
            packet,
            selection,
            Some(&tcp_flow),
        );
        (decision, tcp_flow.into_inner())
    }

    /// Find and refresh the live TCP or UDP flow for the exact `scope` and
    /// `peer`. The tuple is oriented as an inbound packet (remote source,
    /// local destination), regardless of which side initiated the flow.
    ///
    /// Looks up one key in the peer's shard and retries across a concurrent
    /// policy publication. A missing or expired flow yields `None`, without
    /// admitting new state or evaluating whether a packet is allowed.
    #[must_use]
    pub fn find_flow_in(
        &self,
        scope: &ScopeId,
        peer: PeerId,
        tuple: FiveTuple,
    ) -> Option<LiveFlow> {
        if !matches!(tuple.protocol, protocol::TCP | protocol::UDP) {
            return None;
        }
        match (tuple.src, tuple.dst) {
            (IpAddr::V4(remote), IpAddr::V4(local)) => {
                self.find_flow_in_family(scope, peer, tuple, remote, local)
            }
            (IpAddr::V6(remote), IpAddr::V6(local)) => {
                self.find_flow_in_family(scope, peer, tuple, remote, local)
            }
            _ => None,
        }
    }

    fn find_flow_in_family<A: GateAddr>(
        &self,
        scope: &ScopeId,
        peer: PeerId,
        tuple: FiveTuple,
        remote_ip: A,
        local_ip: A,
    ) -> Option<LiveFlow> {
        let now = (self.clock)();
        let counts = &self.state.counts;
        loop {
            let found = self.snapshot.read(|snapshot| {
                let mut shard = self.lock_shard(snapshot, peer)?;
                let Some(&slot) = snapshot.slots.get(scope) else {
                    return Some(None);
                };
                let key = FlowKey {
                    slot,
                    peer,
                    remote_ip,
                    local_ip,
                    protocol: tuple.protocol,
                    remote_port: tuple.src_port,
                    local_port: tuple.dst_port,
                };
                let flow = shard
                    .family::<A>()
                    .with_live_flow(&key, now, counts, |flow| {
                        flow.touch::<A>(key.protocol, now, &counts.timeouts);
                        LiveFlow {
                            scope: scope.clone(),
                            rule: flow.rule.clone(),
                            enforced: flow.enforced,
                        }
                    });
                Some(match flow {
                    Lookup::Found(live) => Some(live),
                    Lookup::Missing => None,
                })
            });
            if let Some(found) = found {
                return found;
            }
        }
    }

    /// Evaluate, count and report one packet for `selection`. A packet of
    /// another version is out of scope.
    fn evaluate_in(
        &self,
        direction: PacketDirection,
        peer: PeerId,
        packet: &[u8],
        selection: &ScopeSelection,
        tcp_flow: Option<&RefCell<Option<TcpFlowId>>>,
    ) -> ScopedDecision {
        let scoping = Scoping::new(selection, tcp_flow);
        let decision = if matches!(packet.first().map(|byte| byte >> 4), Some(4 | 6)) {
            self.evaluate_with(direction, peer, packet, OnceCell::new(), Some(&scoping))
        } else {
            scoping.taken_under(self.generation());
            enforced_denial(GateReason::OutOfScope)
        };
        let scoped = scoping.finish(decision);
        self.record_decision(&scoped.decision);
        if self.events_on.load(Ordering::Relaxed) {
            self.emit_event(peer, packet, &scoped.decision);
        }
        scoped
    }
}
