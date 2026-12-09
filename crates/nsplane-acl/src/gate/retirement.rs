//! Close progress and compare-and-retire for an exact TCP flow.

use std::net::IpAddr;
use std::sync::Arc;

use nsplane_packet::{FiveTuple, PeerId};

use super::addr::GateAddr;
use super::policy::Slot;
use super::state::{FlowKey, TcpClose};
use super::{FlowGate, PacketDirection, ScopeId};
use PacketDirection::{Inbound, Outbound};

/// Opaque identity of a single TCP flow lifetime, even across policy
/// publications that preserve it. A subsequent flow has a different identity.
///
/// Issued by [`FlowGate::evaluate_inbound_in_with_tcp_flow`] for a flow the
/// remote side opened and by [`FlowGate::evaluate_outbound_in_with_tcp_flow`]
/// for one the local side opened.
#[derive(Clone, Debug)]
pub struct TcpFlowId(Arc<()>);

impl TcpFlowId {
    pub(super) fn new() -> Self {
        Self(Arc::new(()))
    }
}

impl PartialEq for TcpFlowId {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for TcpFlowId {}

/// Close progress the local connection of a TCP flow has established
/// itself, after its TCP state machine accepted or produced the segment.
///
/// FINs are named by role: the initiator sent the flow's first SYN. For an
/// inbound flow the remote side is the initiator; for an outbound flow the
/// local side is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpCloseEvidence {
    /// The initiator's FIN: accepted from the remote side of an inbound
    /// flow, sent by the local side of an outbound flow.
    InitiatorFin,
    /// The responder's FIN: sent by the local side of an inbound flow,
    /// accepted from the remote side of an outbound flow.
    ResponderFin,
    /// The connection accepted or sent a reset.
    Reset,
}

#[derive(Clone, Copy)]
enum Exact {
    Close(TcpCloseEvidence),
    RetireFin,
    RetireReset,
    /// Release whatever the close progress.
    Retire,
}

impl FlowGate {
    /// Record close progress reported by the connection of the exact live
    /// inbound TCP flow `flow`. A flow with an identity takes its close
    /// progress only from these reports, so a segment of an earlier connection
    /// on the same tuple cannot close its replacement. A stale identity or a
    /// different scope, peer or tuple leaves every flow untouched.
    pub fn close_inbound_tcp(
        &self,
        scope: &ScopeId,
        peer: PeerId,
        tuple: FiveTuple,
        flow: &TcpFlowId,
        evidence: TcpCloseEvidence,
    ) -> bool {
        self.exact_tcp(Inbound, scope, peer, tuple, flow, Exact::Close(evidence))
    }

    /// Retire the exact live inbound TCP authorization once both FINs have
    /// been reported. The caller must already have retired its own connection
    /// and drained its output. Any new SYN is evaluated against current policy.
    /// A stale identity, different scope/peer/tuple, half-close or reset leaves
    /// the flow untouched. Reset retirement uses [`Self::retire_reset_inbound_tcp`].
    pub fn retire_inbound_tcp(
        &self,
        scope: &ScopeId,
        peer: PeerId,
        tuple: FiveTuple,
        flow: &TcpFlowId,
    ) -> bool {
        self.exact_tcp(Inbound, scope, peer, tuple, flow, Exact::RetireFin)
    }

    /// Retire the exact live inbound TCP authorization with reset evidence
    /// recorded through [`Self::close_inbound_tcp`].
    ///
    /// Call this after proving that the stack retired the connection and
    /// fencing any old terminal output for that lifetime. The next SYN on
    /// the tuple is evaluated against current policy and receives a new flow
    /// ID if admitted. When left in place, the reset follows the closed tail.
    ///
    /// Returns `false` for an unmarked, stale or mismatched lifetime.
    pub fn retire_reset_inbound_tcp(
        &self,
        scope: &ScopeId,
        peer: PeerId,
        tuple: FiveTuple,
        flow: &TcpFlowId,
    ) -> bool {
        self.exact_tcp(Inbound, scope, peer, tuple, flow, Exact::RetireReset)
    }

    /// Record close progress reported by the local connection of the exact
    /// live outbound TCP flow `flow`, as [`Self::close_inbound_tcp`] does for
    /// an inbound flow. `tuple` is oriented as the flow's SYN was sent (local
    /// source, remote destination). Applies in either mode the flow's scope
    /// has since been published in.
    pub fn close_outbound_tcp(
        &self,
        scope: &ScopeId,
        peer: PeerId,
        tuple: FiveTuple,
        flow: &TcpFlowId,
        evidence: TcpCloseEvidence,
    ) -> bool {
        self.exact_tcp(Outbound, scope, peer, tuple, flow, Exact::Close(evidence))
    }

    /// Release the exact live outbound TCP flow `flow` at once, whatever its
    /// close progress: after a clean close or when the owner abandons the
    /// flow without one. `tuple` is oriented as the flow's SYN was sent.
    ///
    /// The owner calls this only after it has drained or permanently fenced
    /// every output of the lifetime (a queued SYN, a final ACK or RST): a
    /// later SYN on the tuple is evaluated against current policy as a new
    /// flow and receives a new identity if admitted, and other later
    /// unfragmented packets and first fragments on the tuple are denied as
    /// [`GateReason::ReverseNewFlow`]. Retirement releases the flow, not a
    /// remembered first fragment: later fragments of a datagram whose first
    /// fragment was admitted before retirement still pass until that
    /// fragment entry expires.
    ///
    /// Scope, peer, tuple, initiator, identity and expiry are matched in one
    /// critical section that also releases the per-peer and global counts.
    /// Returns `false` for a stale identity, a different scope, peer or
    /// tuple, or an expired or already retired flow, and then leaves every
    /// flow, deadline and count untouched. Applies in either mode the flow's
    /// scope has since been published in.
    ///
    /// [`GateReason::ReverseNewFlow`]: super::GateReason::ReverseNewFlow
    pub fn retire_outbound_tcp(
        &self,
        scope: &ScopeId,
        peer: PeerId,
        tuple: FiveTuple,
        flow: &TcpFlowId,
    ) -> bool {
        self.exact_tcp(Outbound, scope, peer, tuple, flow, Exact::Retire)
    }

    fn exact_tcp(
        &self,
        initiator: PacketDirection,
        scope: &ScopeId,
        peer: PeerId,
        tuple: FiveTuple,
        flow: &TcpFlowId,
        operation: Exact,
    ) -> bool {
        if tuple.protocol != 6 {
            return false;
        }
        // The key takes the tuple as an inbound packet (remote source).
        let tuple = match initiator {
            Inbound => tuple,
            Outbound => FiveTuple {
                src: tuple.dst,
                dst: tuple.src,
                src_port: tuple.dst_port,
                dst_port: tuple.src_port,
                protocol: tuple.protocol,
            },
        };
        match (tuple.src, tuple.dst) {
            (IpAddr::V4(remote), IpAddr::V4(local)) => {
                self.exact_tcp_family(initiator, scope, peer, flow, operation, |slot| {
                    tcp_key(slot, peer, remote, local, tuple)
                })
            }
            (IpAddr::V6(remote), IpAddr::V6(local)) => {
                self.exact_tcp_family(initiator, scope, peer, flow, operation, |slot| {
                    tcp_key(slot, peer, remote, local, tuple)
                })
            }
            _ => false,
        }
    }

    fn exact_tcp_family<A: GateAddr>(
        &self,
        initiator: PacketDirection,
        scope: &ScopeId,
        peer: PeerId,
        flow: &TcpFlowId,
        operation: Exact,
        key: impl Fn(Slot) -> FlowKey<A>,
    ) -> bool {
        loop {
            let done = self.snapshot.read(|snapshot| {
                let mut shard = self.lock_shard(snapshot, peer)?;
                let Some(&slot) = snapshot.slots.get(scope) else {
                    return Some(false);
                };
                let key = key(slot);
                let now = (self.clock)();
                let mut family = shard.family::<A>();
                let Some(state) = family.flows.get_mut(&key).filter(|state| {
                    // An inbound identity acts only while enforced; an
                    // outbound owner can also clean up a downgraded flow.
                    state.initiator == initiator
                        && (state.enforced || initiator == Outbound)
                        && state.tcp_flow.as_ref() == Some(flow)
                        && state.expires_at > now
                }) else {
                    return Some(false);
                };
                Some(match operation {
                    Exact::Close(evidence) => {
                        let close = TcpClose {
                            fin_initiator: evidence == TcpCloseEvidence::InitiatorFin,
                            fin_responder: evidence == TcpCloseEvidence::ResponderFin,
                            reset: evidence == TcpCloseEvidence::Reset,
                        };
                        state.record_tcp_close(close, now, &self.state.counts.timeouts);
                        true
                    }
                    Exact::Retire => {
                        family.remove_flow(&key, &self.state.counts);
                        true
                    }
                    Exact::RetireFin | Exact::RetireReset => {
                        let closed = if matches!(operation, Exact::RetireReset) {
                            state.close.reset
                        } else {
                            state.close.fin_initiator
                                && state.close.fin_responder
                                && !state.close.reset
                        };
                        if closed {
                            family.remove_flow(&key, &self.state.counts);
                        }
                        closed
                    }
                })
            });
            if let Some(done) = done {
                return done;
            }
        }
    }
}

/// The key of a TCP tuple oriented as an inbound packet.
const fn tcp_key<A: GateAddr>(
    slot: Slot,
    peer: PeerId,
    remote_ip: A,
    local_ip: A,
    tuple: FiveTuple,
) -> FlowKey<A> {
    FlowKey {
        slot,
        peer,
        remote_ip,
        local_ip,
        protocol: 6,
        remote_port: tuple.src_port,
        local_port: tuple.dst_port,
    }
}
