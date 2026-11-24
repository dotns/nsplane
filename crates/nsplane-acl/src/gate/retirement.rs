//! Compare-and-retire for an exact inbound TCP authorization.

use std::net::IpAddr;
use std::sync::Arc;

use nsplane_packet::{FiveTuple, PeerId};

use super::addr::GateAddr;
use super::state::FlowKey;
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

impl FlowGate {
    /// Retire the exact live inbound TCP authorization once both FINs have
    /// been observed. The caller must already have retired its own connection
    /// and drained its output. Any new SYN is evaluated against current policy.
    /// A stale identity, different scope/peer/tuple, half-close or reset leaves
    /// the flow untouched.
    pub fn retire_inbound_tcp(
        &self,
        scope: &ScopeId,
        peer: PeerId,
        tuple: FiveTuple,
        flow: &TcpFlowId,
    ) -> bool {
        if tuple.protocol != 6 {
            return false;
        }
        match (tuple.src, tuple.dst) {
            (IpAddr::V4(remote), IpAddr::V4(local)) => {
                self.retire_tcp_family(scope, peer, remote, local, tuple, flow)
            }
            (IpAddr::V6(remote), IpAddr::V6(local)) => {
                self.retire_tcp_family(scope, peer, remote, local, tuple, flow)
            }
            _ => false,
        }
    }

    fn retire_tcp_family<A: GateAddr>(
        &self,
        scope: &ScopeId,
        peer: PeerId,
        remote_ip: A,
        local_ip: A,
        tuple: FiveTuple,
        flow: &TcpFlowId,
    ) -> bool {
        loop {
            let retired = self.snapshot.read(|snapshot| {
                let mut shard = self.lock_shard(snapshot, peer)?;
                let Some(&slot) = snapshot.slots.get(scope) else {
                    return Some(false);
                };
                let key = FlowKey {
                    slot,
                    peer,
                    remote_ip,
                    local_ip,
                    protocol: 6,
                    remote_port: tuple.src_port,
                    local_port: tuple.dst_port,
                };
                let mut family = shard.family::<A>();
                if family.flows.get(&key).is_some_and(|state| {
                    state.initiator == PacketDirection::Inbound
                        && state.enforced
                        && state.tcp_flow.as_ref() == Some(flow)
                        && state.close.fin_initiator
                        && state.close.fin_responder
                        && !state.close.reset
                        && state.expires_at > (self.clock)()
                }) {
                    family.remove_flow(&key, &self.state.counts);
                    return Some(true);
                }
                Some(false)
            });
            if let Some(retired) = retired {
                return retired;
            }
        }
    }
}
