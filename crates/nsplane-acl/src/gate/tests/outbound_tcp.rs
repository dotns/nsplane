//! Exact identity, close progress and retirement of outbound TCP flows.

use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::Instant;

use super::super::TcpCloseEvidence::{InitiatorFin, Reset, ResponderFin};
use super::super::TcpFlowId;
use super::*;
use nsplane_packet::FiveTuple;

const SCOPE: &str = "scope-1";
const OTHER_REMOTE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 3);

fn syn(port: u16) -> Vec<u8> {
    tcp(LOCAL, REMOTE, port, 443, 0x02)
}

/// The five-tuple of an outbound segment from `port`, as the SYN was sent.
fn tuple(port: u16) -> FiveTuple {
    nsplane_packet::IpPacket::parse(&syn(port))
        .unwrap()
        .five_tuple()
        .unwrap()
}

fn selection() -> ScopeSelection {
    ScopeSelection::one(SCOPE.into())
}

fn scope_id() -> ScopeId {
    SCOPE.into()
}

/// [`open_scope`] in `mode`, also binding [`OTHER_PEER`] at
/// [`OTHER_REMOTE`] and granting outbound flows to it.
fn two_peer_scope(mode: GateMode) -> GateScope {
    let mut scope = open_scope(mode);
    scope
        .bindings
        .push(binding(OTHER_PEER, OTHER_REMOTE, &["remote"]));
    for grant in &mut scope.grants {
        if grant.direction == Direction::Outbound {
            grant.destinations.push(host(OTHER_REMOTE));
        }
    }
    scope
}

/// A gate with `limits` and [`two_peer_scope`] in `mode`, whose clock is
/// the returned manual time.
fn manual(limits: GateLimits, mode: GateMode) -> (Arc<FlowGate>, Arc<Mutex<Instant>>) {
    let clock = Arc::new(Mutex::new(Instant::now()));
    let read = Arc::clone(&clock);
    let gate = FlowGate::with_clock(
        GateConfig {
            limits,
            ..GateConfig::default()
        },
        move || *read.lock().unwrap(),
    );
    gate.replace(policy(vec![two_peer_scope(mode)])).unwrap();
    (gate, clock)
}

fn default_gate() -> (Arc<FlowGate>, Arc<Mutex<Instant>>) {
    manual(GateLimits::default(), GateMode::Enforce)
}

fn advance(clock: &Mutex<Instant>, seconds: u64) {
    *clock.lock().unwrap() += Duration::from_secs(seconds);
}

fn open(gate: &FlowGate, packet: &[u8]) -> (ScopedDecision, Option<TcpFlowId>) {
    gate.evaluate_outbound_in_with_tcp_flow(PEER, packet, &selection())
}

fn opened(gate: &FlowGate, port: u16) -> TcpFlowId {
    let (decision, id) = open(gate, &syn(port));
    assert_eq!(decision.decision, granted("out"));
    id.expect("an admitted outbound SYN has an identity")
}

fn retire(gate: &FlowGate, port: u16, id: &TcpFlowId) -> bool {
    gate.retire_outbound_tcp(&scope_id(), PEER, tuple(port), id)
}

fn close(gate: &FlowGate, port: u16, id: &TcpFlowId, evidence: TcpCloseEvidence) -> bool {
    gate.close_outbound_tcp(&scope_id(), PEER, tuple(port), id, evidence)
}

/// Every flow: its peer, local port, deadline and identity.
fn flows(gate: &FlowGate) -> Vec<(PeerId, u16, Instant, Option<TcpFlowId>)> {
    let shards = gate.state.lock_all();
    let mut flows: Vec<_> = shards
        .iter()
        .flat_map(|shard| shard.flows.iter())
        .map(|(key, flow)| {
            (
                key.peer,
                key.local_port,
                flow.expires_at,
                flow.tcp_flow.clone(),
            )
        })
        .collect();
    flows.sort_by_key(|(peer, port, ..)| (*peer, *port));
    flows
}

#[test]
fn an_admitted_outbound_syn_and_its_retransmission_share_one_identity() {
    let (gate, _) = default_gate();
    let id = opened(&gate, 40_000);
    let (again, same) = open(&gate, &syn(40_000));
    assert_eq!(again.decision, valid());
    assert_eq!(again.rule, Some(RuleId::from("out")));
    assert_eq!(same, Some(id.clone()));
    assert_eq!(flows(&gate)[0].3, Some(id));

    // Continuation packets in either direction report no identity.
    let ack = tcp(LOCAL, REMOTE, 40_000, 443, 0x10);
    let (decision, none) = open(&gate, &ack);
    assert_eq!((decision.decision, none), (valid(), None));
    let syn_ack = tcp(REMOTE, LOCAL, 443, 40_000, 0x12);
    let (reply, none) = gate.evaluate_inbound_in_with_tcp_flow(PEER, &syn_ack, &selection());
    assert_eq!((reply.decision, none), (valid(), None));
    // A plain outbound evaluation of the same tuple still works.
    assert_eq!(gate.evaluate_outbound(PEER, &syn(40_000)), valid());
    assert_eq!(audit(&gate), (1, 0));
}

#[test]
fn only_an_enforced_allow_of_a_clean_unfragmented_syn_has_an_identity() {
    // Denied: no outbound grant for this destination.
    let (gate, _) = default_gate();
    let ungranted = tcp(LOCAL, Ipv4Addr::new(100, 64, 0, 9), 40_000, 443, 0x02);
    assert_eq!(open(&gate, &ungranted).1, None);

    // SYN with FIN or RST: the ordinary decision, no identity.
    for flags in [0x03, 0x06] {
        let (decision, id) = open(
            &gate,
            &tcp(LOCAL, REMOTE, 41_000 + u16::from(flags), 443, flags),
        );
        assert_eq!((decision.decision, id), (granted("out"), None));
    }

    // A fragmented SYN.
    let (decision, id) = open(&gate, &first_fragment(syn(42_000), 7));
    assert_eq!((decision.decision, id), (granted("out"), None));

    // Capacity.
    let (gate, _) = manual(
        GateLimits {
            flows: 16,
            flows_per_peer: 1,
            fragments: 16,
        },
        GateMode::Enforce,
    );
    let _id = opened(&gate, 40_000);
    let (full, id) = open(&gate, &syn(40_001));
    assert_eq!(
        (full.decision, id),
        (denied(GateReason::StateCapacity), None)
    );

    // Observe only.
    let (gate, _) = manual(GateLimits::default(), GateMode::Observe);
    let (decision, id) = open(&gate, &syn(40_000));
    assert_eq!(
        (decision.decision, id),
        (observe(true, GateReason::Granted, Some("out")), None)
    );

    // Held.
    let gate = gate_with(GatePolicy {
        scopes: vec![open_scope(GateMode::Enforce)],
        holds: GateHolds {
            outbound: vec![HoldRule {
                remote: vec![host(REMOTE)],
                ..HoldRule::default()
            }],
            ..GateHolds::default()
        },
    });
    let (decision, id) = open(&gate, &syn(40_000));
    assert_eq!((decision.decision, id), (denied(GateReason::Held), None));
}

#[test]
fn an_identity_requesting_syn_adopts_an_untracked_live_flow() {
    let (gate, _) = default_gate();
    assert_eq!(
        gate.evaluate_outbound_in(PEER, &syn(40_000), &selection())
            .decision,
        granted("out")
    );
    assert_eq!(flows(&gate)[0].3, None);
    let (again, id) = open(&gate, &syn(40_000));
    assert_eq!(again.decision, valid());
    let id = id.unwrap();
    assert_eq!(flows(&gate)[0].3, Some(id.clone()));
    assert!(retire(&gate, 40_000, &id));
    assert_eq!(audit(&gate), (0, 0));
}

#[test]
fn retirement_frees_the_slot_at_once() {
    let (gate, _) = manual(
        GateLimits {
            flows: 16,
            flows_per_peer: 1,
            fragments: 16,
        },
        GateMode::Enforce,
    );
    let id = opened(&gate, 40_000);
    assert_eq!(
        open(&gate, &syn(40_001)).0.decision,
        denied(GateReason::StateCapacity)
    );
    assert!(retire(&gate, 40_000, &id));
    assert!(!retire(&gate, 40_000, &id), "the count is released once");
    assert_eq!(audit(&gate), (0, 0));
    let next = opened(&gate, 40_001);
    assert_ne!(next, id);
    assert_eq!(audit(&gate), (1, 0));
}

#[test]
fn a_mismatched_call_changes_nothing() {
    let (gate, clock) = default_gate();
    let id = opened(&gate, 40_000);
    let other_id = gate
        .evaluate_outbound_in_with_tcp_flow(
            OTHER_PEER,
            &tcp(LOCAL, OTHER_REMOTE, 40_000, 443, 0x02),
            &selection(),
        )
        .1
        .unwrap();
    let unrelated = TcpFlowId::new();
    let before = flows(&gate);
    advance(&clock, 10);

    let mut wrong_port = tuple(40_000);
    wrong_port.src_port += 1;
    let mut reversed = tuple(40_000);
    std::mem::swap(&mut reversed.src, &mut reversed.dst);
    std::mem::swap(&mut reversed.src_port, &mut reversed.dst_port);
    let mut udp = tuple(40_000);
    udp.protocol = 17;
    for (scope, peer, tuple, flow) in [
        (scope_id(), PEER, tuple(40_000), &unrelated),
        (scope_id(), PEER, tuple(40_000), &other_id),
        ("other".into(), PEER, tuple(40_000), &id),
        (scope_id(), OTHER_PEER, tuple(40_000), &id),
        (scope_id(), PEER, wrong_port, &id),
        (scope_id(), PEER, reversed, &id),
        (scope_id(), PEER, udp, &id),
    ] {
        assert!(!gate.retire_outbound_tcp(&scope, peer, tuple, flow));
        assert!(!gate.close_outbound_tcp(&scope, peer, tuple, flow, Reset));
    }
    // The inbound operations do not act on an outbound flow.
    assert!(!gate.retire_inbound_tcp(&scope_id(), PEER, reversed, &id));
    assert!(!gate.close_inbound_tcp(&scope_id(), PEER, reversed, &id, Reset));
    assert_eq!(flows(&gate), before);
    assert_eq!(audit(&gate), (2, 0));
}

#[test]
fn an_expired_flow_is_neither_closed_nor_retired() {
    let (gate, clock) = default_gate();
    let id = opened(&gate, 40_000);
    advance(&clock, timeouts().tcp.as_secs());
    assert!(!close(&gate, 40_000, &id, InitiatorFin));
    assert!(!retire(&gate, 40_000, &id));
    assert_eq!(
        audit(&gate),
        (1, 0),
        "the sweep, not the owner, reclaims it"
    );
}

#[test]
fn a_replacement_gets_a_new_identity_the_old_one_cannot_touch() {
    let (gate, _) = default_gate();
    let old = opened(&gate, 40_000);
    assert!(retire(&gate, 40_000, &old));
    let replacement = opened(&gate, 40_000);
    assert_ne!(old, replacement);
    let before = flows(&gate);
    assert!(!close(&gate, 40_000, &old, Reset));
    assert!(!retire(&gate, 40_000, &old));
    assert_eq!(flows(&gate), before);
    assert_eq!(open(&gate, &syn(40_000)).1, Some(replacement.clone()));
    assert!(retire(&gate, 40_000, &replacement));
}

/// Reported evidence, the packets (outbound?, flags) that show the same
/// progress on an untracked flow, and the resulting tail.
type CloseCase = (&'static [TcpCloseEvidence], &'static [(bool, u8)], Duration);

#[test]
fn reported_close_progress_matches_packet_observation() {
    let t = timeouts();
    let cases: [CloseCase; 4] = [
        (&[InitiatorFin], &[(true, 0x11)], t.tcp_half_closed),
        (&[ResponderFin], &[(false, 0x11)], t.tcp_half_closed),
        (
            &[InitiatorFin, ResponderFin],
            &[(true, 0x11), (false, 0x11)],
            t.tcp_closed,
        ),
        (&[Reset], &[(false, 0x04)], t.tcp_closed),
    ];
    for (evidence, packets, tail) in cases {
        let (gate, clock) = default_gate();
        let id = opened(&gate, 40_000);
        assert_eq!(gate.evaluate_outbound(PEER, &syn(40_001)), granted("out"));
        advance(&clock, 5);
        for &evidence in evidence {
            assert!(close(&gate, 40_000, &id, evidence));
        }
        for &(outbound, flags) in packets {
            let packet = if outbound {
                gate.evaluate_outbound(PEER, &tcp(LOCAL, REMOTE, 40_001, 443, flags))
            } else {
                gate.evaluate_inbound(PEER, &tcp(REMOTE, LOCAL, 443, 40_001, flags))
            };
            assert_eq!(packet, valid());
        }
        let now = *clock.lock().unwrap();
        let deadlines: Vec<_> = flows(&gate).iter().map(|flow| flow.2).collect();
        assert_eq!(deadlines, vec![now + tail, now + tail], "{evidence:?}");

        // A SYN on the closing tuple stays denied until expiry.
        assert_eq!(
            open(&gate, &syn(40_000)),
            (
                ScopedDecision {
                    decision: denied(GateReason::ReverseNewFlow),
                    scope: Some(scope_id()),
                    rule: None,
                    generation: 1,
                },
                None
            )
        );
        advance(&clock, tail.as_secs());
        assert_ne!(opened(&gate, 40_000), id);
    }
}

#[test]
fn a_closing_flow_denies_a_new_syn_until_retired() {
    let (gate, _) = default_gate();
    let id = opened(&gate, 40_000);
    assert!(close(&gate, 40_000, &id, InitiatorFin));
    assert_eq!(
        open(&gate, &syn(40_000)).0.decision,
        denied(GateReason::ReverseNewFlow)
    );
    assert!(retire(&gate, 40_000, &id));
    let next = opened(&gate, 40_000);
    assert_ne!(next, id);
}

#[test]
fn packet_flags_do_not_close_an_identified_flow() {
    let (gate, _) = default_gate();
    let id = opened(&gate, 40_000);
    let before = flows(&gate);
    for (outbound, flags) in [(true, 0x11), (false, 0x11), (false, 0x04), (true, 0x14)] {
        let decision = if outbound {
            gate.evaluate_outbound(PEER, &tcp(LOCAL, REMOTE, 40_000, 443, flags))
        } else {
            gate.evaluate_inbound(PEER, &tcp(REMOTE, LOCAL, 443, 40_000, flags))
        };
        assert_eq!(decision, valid());
    }
    assert_eq!(flows(&gate), before);
    assert_eq!(open(&gate, &syn(40_000)).1, Some(id));
}

#[test]
fn identities_survive_a_publication_that_keeps_the_flow() {
    let (gate, _) = default_gate();
    let id = opened(&gate, 40_000);
    let id2 = opened(&gate, 40_001);
    // Unchanged, then changed but still granting the flow.
    gate.replace(policy(vec![two_peer_scope(GateMode::Enforce)]))
        .unwrap();
    let mut changed = two_peer_scope(GateMode::Enforce);
    changed.grants.push(tcp_grant("extra"));
    gate.replace(policy(vec![changed])).unwrap();
    assert_eq!(open(&gate, &syn(40_000)).1, Some(id.clone()));
    assert!(close(&gate, 40_001, &id2, ResponderFin));
    assert!(retire(&gate, 40_000, &id));
    assert!(retire(&gate, 40_001, &id2));
    assert_eq!(audit(&gate), (0, 0));
}

fn tcp_grant(id: &str) -> GateGrant {
    grant(
        id,
        Direction::Inbound,
        &["remote"],
        Vec::new(),
        vec![tcp_port(22)],
    )
}

#[test]
fn a_publication_without_the_grant_or_scope_drops_the_flow_once() {
    for keep_scope in [true, false] {
        let (gate, _) = default_gate();
        let id = opened(&gate, 40_000);
        let scopes = if keep_scope {
            let mut scope = two_peer_scope(GateMode::Enforce);
            scope.grants.retain(|grant| grant.id != RuleId::from("out"));
            vec![scope]
        } else {
            vec![scope("unrelated", GateMode::Enforce, Vec::new())]
        };
        gate.replace(policy(scopes)).unwrap();
        assert_eq!(audit(&gate), (0, 0));
        assert!(!retire(&gate, 40_000, &id));
        assert!(!close(&gate, 40_000, &id, Reset));
        assert_eq!(audit(&gate), (0, 0));
        // Granting again admits a new lifetime.
        gate.replace(policy(vec![two_peer_scope(GateMode::Enforce)]))
            .unwrap();
        assert_ne!(opened(&gate, 40_000), id);
    }
}

#[test]
fn a_downgraded_flow_keeps_its_identity_for_owner_cleanup() {
    let (gate, _) = default_gate();
    let id = opened(&gate, 40_000);
    let id2 = opened(&gate, 40_001);
    gate.replace(policy(vec![two_peer_scope(GateMode::Observe)]))
        .unwrap();
    assert_eq!(audit(&gate), (2, 0));
    let (observed, none) = open(&gate, &syn(40_000));
    assert_eq!(
        (observed.decision, none),
        (observe(true, GateReason::ValidState, None), None),
        "observe-only results report no identity"
    );
    // Packet flags still leave the identified flow alone.
    assert_eq!(
        gate.evaluate_inbound(PEER, &tcp(REMOTE, LOCAL, 443, 40_000, 0x04)),
        observe(true, GateReason::ValidState, None)
    );
    assert!(close(&gate, 40_000, &id, Reset));
    assert!(retire(&gate, 40_000, &id));
    assert_eq!(audit(&gate), (1, 0));

    // Enforcing again keeps the surviving identity.
    gate.replace(policy(vec![two_peer_scope(GateMode::Enforce)]))
        .unwrap();
    assert_eq!(open(&gate, &syn(40_001)).1, Some(id2.clone()));
    assert!(retire(&gate, 40_001, &id2));
    assert_eq!(audit(&gate), (0, 0));
}

#[test]
fn the_global_limit_is_shared_and_released_across_peers() {
    let (gate, _) = manual(
        GateLimits {
            flows: 2,
            flows_per_peer: 2,
            fragments: 16,
        },
        GateMode::Enforce,
    );
    let other_syn = tcp(LOCAL, OTHER_REMOTE, 40_000, 443, 0x02);
    let other = gate
        .evaluate_outbound_in_with_tcp_flow(OTHER_PEER, &other_syn, &selection())
        .1
        .unwrap();
    let id = opened(&gate, 40_000);
    assert_eq!(
        open(&gate, &syn(40_001)),
        (
            ScopedDecision {
                decision: denied(GateReason::StateCapacity),
                scope: Some(scope_id()),
                rule: None,
                generation: 1,
            },
            None
        )
    );
    let other_tuple = nsplane_packet::IpPacket::parse(&other_syn)
        .unwrap()
        .five_tuple()
        .unwrap();
    assert!(!gate.retire_outbound_tcp(&scope_id(), OTHER_PEER, other_tuple, &id));
    assert!(gate.retire_outbound_tcp(&scope_id(), OTHER_PEER, other_tuple, &other));
    assert_eq!(audit(&gate), (1, 0));
    let next = opened(&gate, 40_001);
    assert_eq!(audit(&gate), (2, 0));
    assert!(retire(&gate, 40_000, &id) && retire(&gate, 40_001, &next));
    assert_eq!(audit(&gate), (0, 0));
}

#[test]
fn retirement_and_evaluation_on_one_tuple_in_either_order() {
    // Retired first: the SYN opens a fresh lifetime.
    let (gate, _) = default_gate();
    let old = opened(&gate, 40_000);
    assert!(retire(&gate, 40_000, &old));
    let (fresh, new) = open(&gate, &syn(40_000));
    assert_eq!(fresh.decision, granted("out"));
    let new = new.unwrap();
    assert_ne!(new, old);
    assert_eq!(flows(&gate).len(), 1);
    assert_eq!(flows(&gate)[0].3, Some(new));
    assert_eq!(audit(&gate), (1, 0));
    assert!(!retire(&gate, 40_000, &old) && !close(&gate, 40_000, &old, Reset));
    assert_eq!(audit(&gate), (1, 0));

    // Evaluated first: the SYN matches the old lifetime, which then retires.
    let (gate, _) = default_gate();
    let old = opened(&gate, 40_000);
    assert_eq!(open(&gate, &syn(40_000)).1, Some(old.clone()));
    assert!(retire(&gate, 40_000, &old));
    assert_eq!(flows(&gate), Vec::new());
    assert_eq!(audit(&gate), (0, 0));
}

/// Owners open and retire lifetimes on shared tuples while stale owners
/// retire and close with old identities and a writer republishes the policy
/// (unchanged, changed, downgraded): no counted ghost entry remains.
#[test]
fn retirement_racing_evaluation_and_publication_leaves_no_ghost() {
    const PORTS: u16 = 4;
    const ROUNDS: usize = 400;
    let gate = FlowGate::new(GateConfig {
        limits: GateLimits {
            flows: 6,
            flows_per_peer: 3,
            fragments: 16,
        },
        ..GateConfig::default()
    });
    gate.replace(policy(vec![two_peer_scope(GateMode::Enforce)]))
        .unwrap();
    let stale = Arc::new(Mutex::new(Vec::<(PeerId, u16, TcpFlowId)>::new()));
    let done = Arc::new(AtomicBool::new(false));
    let target = |peer: PeerId| if peer == PEER { REMOTE } else { OTHER_REMOTE };
    let tuple_of = move |peer: PeerId, port: u16| {
        nsplane_packet::IpPacket::parse(&tcp(LOCAL, target(peer), port, 443, 0x02))
            .unwrap()
            .five_tuple()
            .unwrap()
    };
    let owners: Vec<_> = [PEER, OTHER_PEER, PEER, OTHER_PEER]
        .into_iter()
        .enumerate()
        .map(|(index, peer)| {
            let (gate, stale) = (Arc::clone(&gate), Arc::clone(&stale));
            thread::spawn(move || {
                for round in 0..ROUNDS {
                    let port =
                        40_000 + u16::try_from((round + index) % usize::from(PORTS)).unwrap();
                    let packet = tcp(LOCAL, target(peer), port, 443, 0x02);
                    let (decision, id) =
                        gate.evaluate_outbound_in_with_tcp_flow(peer, &packet, &selection());
                    let Some(id) = id else {
                        assert!(
                            !matches!(decision.decision, GateDecision::Enforce { allow: true, .. }),
                            "an enforced allow of a SYN has an identity: {decision:?}"
                        );
                        continue;
                    };
                    let scope = scope_id();
                    let tuple = tuple_of(peer, port);
                    if round % 3 == 0 {
                        gate.close_outbound_tcp(&scope, peer, tuple, &id, InitiatorFin);
                    }
                    // Another owner may have retired the shared lifetime.
                    gate.retire_outbound_tcp(&scope, peer, tuple, &id);
                    assert!(!gate.retire_outbound_tcp(&scope, peer, tuple, &id));
                    stale.lock().unwrap().push((peer, port, id));
                }
            })
        })
        .collect();
    let stale_owner = {
        let (gate, stale, done) = (Arc::clone(&gate), Arc::clone(&stale), Arc::clone(&done));
        thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                let old = stale.lock().unwrap().pop();
                if let Some((peer, port, id)) = old {
                    let tuple = tuple_of(peer, port);
                    assert!(!gate.close_outbound_tcp(&scope_id(), peer, tuple, &id, Reset));
                    assert!(!gate.retire_outbound_tcp(&scope_id(), peer, tuple, &id));
                }
            }
        })
    };
    let writer = {
        let (gate, done) = (Arc::clone(&gate), Arc::clone(&done));
        thread::spawn(move || {
            let mut changed = two_peer_scope(GateMode::Enforce);
            changed.grants.push(tcp_grant("extra"));
            let variants = [
                two_peer_scope(GateMode::Enforce),
                changed,
                two_peer_scope(GateMode::Observe),
            ];
            let mut round = 0;
            while !done.load(Ordering::Relaxed) {
                gate.replace(policy(vec![variants[round % variants.len()].clone()]))
                    .unwrap();
                round += 1;
                audit(&gate);
            }
        })
    };
    for owner in owners {
        owner.join().unwrap();
    }
    done.store(true, Ordering::Relaxed);
    stale_owner.join().unwrap();
    writer.join().unwrap();

    // Every lifetime was retired by its owner or a fellow owner of the tuple
    // with the same identity; downgraded flows were opened without one and
    // remain only as untracked entries.
    let left = flows(&gate);
    assert!(left.iter().all(|flow| flow.3.is_none()), "{left:?}");
    assert_eq!(audit(&gate).0, left.len());
    for (peer, port, id) in stale.lock().unwrap().drain(..) {
        assert!(!gate.retire_outbound_tcp(&scope_id(), peer, tuple_of(peer, port), &id));
    }
}
