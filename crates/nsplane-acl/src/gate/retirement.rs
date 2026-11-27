//! Close progress and compare-and-retire for an exact inbound TCP flow.

use std::net::IpAddr;
use std::sync::Arc;

use nsplane_packet::{FiveTuple, PeerId};

use super::addr::GateAddr;
use super::policy::Slot;
use super::state::{FlowKey, TcpClose};
use super::{FlowGate, PacketDirection, ScopeId};

/// Opaque identity of a single inbound TCP flow, even across policy
/// publications that preserve it. A subsequent flow has a different identity.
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

/// Close progress the connection of an inbound TCP flow has established
/// itself, after its TCP state machine accepted or produced the segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpCloseEvidence {
    /// The connection accepted the remote initiator's FIN.
    InitiatorFin,
    /// The connection sent its own FIN.
    ResponderFin,
    /// The connection accepted or sent a reset.
    Reset,
}

#[derive(Clone, Copy)]
enum Exact {
    Close(TcpCloseEvidence),
    RetireFin,
    RetireReset,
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
        self.exact_inbound_tcp(scope, peer, tuple, flow, Exact::Close(evidence))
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
        self.exact_inbound_tcp(scope, peer, tuple, flow, Exact::RetireFin)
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
        self.exact_inbound_tcp(scope, peer, tuple, flow, Exact::RetireReset)
    }

    fn exact_inbound_tcp(
        &self,
        scope: &ScopeId,
        peer: PeerId,
        tuple: FiveTuple,
        flow: &TcpFlowId,
        operation: Exact,
    ) -> bool {
        if tuple.protocol != 6 {
            return false;
        }
        match (tuple.src, tuple.dst) {
            (IpAddr::V4(remote), IpAddr::V4(local)) => {
                self.exact_tcp_family(scope, peer, flow, operation, |slot| {
                    inbound_key(slot, peer, remote, local, tuple)
                })
            }
            (IpAddr::V6(remote), IpAddr::V6(local)) => {
                self.exact_tcp_family(scope, peer, flow, operation, |slot| {
                    inbound_key(slot, peer, remote, local, tuple)
                })
            }
            _ => false,
        }
    }

    fn exact_tcp_family<A: GateAddr>(
        &self,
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
                    state.initiator == PacketDirection::Inbound
                        && state.enforced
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

const fn inbound_key<A: GateAddr>(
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
