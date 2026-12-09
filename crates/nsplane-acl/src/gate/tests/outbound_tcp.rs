//! Exact identity, close progress and retirement of outbound TCP flows.

use std::sync::atomic::{AtomicBool, AtomicU64};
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

/// A SYN from `port` with the initial sequence number `isn`.
fn syn_isn(port: u16, isn: u32) -> Vec<u8> {
    let mut packet = syn(port);
    packet[24..28].copy_from_slice(&isn.to_be_bytes());
    packet
}

/// The identity recorded for the flow from `port` of [`PEER`].
fn recorded(gate: &FlowGate, port: u16) -> Option<TcpFlowId> {
    flows(gate)
        .into_iter()
        .find(|flow| flow.0 == PEER && flow.1 == port)
        .and_then(|flow| flow.3)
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
fn only_the_creating_syn_receives_the_identity() {
    let (gate, _) = default_gate();
    let id = opened(&gate, 40_000);
    // The owner's retransmission matches the lifetime; the identity it holds
    // stays the flow's identity and is not handed out again.
    let (again, none) = open(&gate, &syn(40_000));
    assert_eq!(again.decision, valid());
    assert_eq!(again.rule, Some(RuleId::from("out")));
    assert_eq!(none, None);
    assert_eq!(recorded(&gate, 40_000), Some(id.clone()));
    assert!(close(&gate, 40_000, &id, InitiatorFin));
    assert!(retire(&gate, 40_000, &id));
    let _owner = opened(&gate, 40_000);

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
fn an_untracked_live_flow_is_never_adopted() {
    let (gate, clock) = default_gate();
    assert_eq!(
        gate.evaluate_outbound_in(PEER, &syn_isn(40_000, 1), &selection())
            .decision,
        granted("out")
    );
    for isn in [1, 2, 3] {
        let (again, none) = open(&gate, &syn_isn(40_000, isn));
        assert_eq!((again.decision, none), (valid(), None));
    }
    assert_eq!(recorded(&gate, 40_000), None);
    // The untracked flow keeps closing on packet flags.
    advance(&clock, 1);
    assert_eq!(
        gate.evaluate_inbound(PEER, &tcp(REMOTE, LOCAL, 443, 40_000, 0x04)),
        valid()
    );
    let now = *clock.lock().unwrap();
    assert_eq!(flows(&gate)[0].2, now + timeouts().tcp_closed);
    assert_eq!(audit(&gate), (1, 0));
}

#[test]
fn a_second_caller_never_obtains_or_uses_the_owners_identity() {
    let (gate, _) = default_gate();
    let (first, owner) = open(&gate, &syn_isn(40_000, 1000));
    assert_eq!(first.decision, granted("out"));
    let owner = owner.unwrap();
    // A different caller's SYN on the same key, with any sequence number,
    // the owner's own retransmission included, gets no identity.
    for isn in [1000, 2000, 0, u32::MAX] {
        let (decision, none) = open(&gate, &syn_isn(40_000, isn));
        assert_eq!((decision.decision, none), (valid(), None));
        assert_eq!(recorded(&gate, 40_000), Some(owner.clone()));
    }
    // Whatever the second caller holds cannot close or retire the flow.
    let second = opened(&gate, 40_001);
    let before = flows(&gate);
    for id in [&second, &TcpFlowId::new()] {
        assert!(!close(&gate, 40_000, id, Reset));
        assert!(!retire(&gate, 40_000, id));
    }
    assert_eq!(flows(&gate), before);
    assert!(retire(&gate, 40_000, &owner));
    assert!(retire(&gate, 40_001, &second));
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
    assert_eq!(open(&gate, &syn(40_000)).1, None);
    assert_eq!(recorded(&gate, 40_000), Some(replacement.clone()));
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
    assert_eq!(recorded(&gate, 40_000), Some(id));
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
    assert_eq!(recorded(&gate, 40_000), Some(id.clone()));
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
    assert_eq!(recorded(&gate, 40_001), Some(id2.clone()));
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
    assert_eq!(
        open(&gate, &syn(40_000)),
        (open(&gate, &syn(40_000)).0, None)
    );
    assert_eq!(recorded(&gate, 40_000), Some(old.clone()));
    assert!(retire(&gate, 40_000, &old));
    assert_eq!(flows(&gate), Vec::new());
    assert_eq!(audit(&gate), (0, 0));
}

const RACE_PORTS: u16 = 4;
const RACE_ROUNDS: usize = 400;
const RACE_EVIDENCE: u64 = 10;

/// State shared by the threads of the race test.
struct Race {
    gate: Arc<FlowGate>,
    clock: Arc<Mutex<Instant>>,
    /// Owners hold it shared from opening to retirement; time jumps take it
    /// exclusively, so only flows outside an owner's window expire.
    window: std::sync::RwLock<()>,
    stale: Mutex<Vec<(PeerId, u16, TcpFlowId)>>,
    issued: Mutex<Vec<TcpFlowId>>,
    done: AtomicBool,
    started: Instant,
    publications: AtomicU64,
    /// Owner operations a publication landed between.
    overlapped: AtomicU64,
    /// SYNs that matched another owner's lifetime.
    contended: AtomicU64,
    /// Stale calls refused.
    refused: AtomicU64,
}

impl Race {
    fn new() -> Self {
        let clock = Arc::new(Mutex::new(Instant::now()));
        let read = Arc::clone(&clock);
        let gate = FlowGate::with_clock(
            GateConfig {
                limits: GateLimits {
                    flows: 6,
                    flows_per_peer: 3,
                    fragments: 16,
                },
                ..GateConfig::default()
            },
            move || *read.lock().unwrap(),
        );
        gate.replace(policy(vec![two_peer_scope(GateMode::Enforce)]))
            .unwrap();
        Self {
            gate,
            clock,
            window: std::sync::RwLock::new(()),
            stale: Mutex::new(Vec::new()),
            issued: Mutex::new(Vec::new()),
            done: AtomicBool::new(false),
            started: Instant::now(),
            publications: AtomicU64::new(0),
            overlapped: AtomicU64::new(0),
            contended: AtomicU64::new(0),
            refused: AtomicU64::new(0),
        }
    }

    fn counters(&self) -> [(&str, u64); 3] {
        [
            ("overlapped", self.overlapped.load(Ordering::Relaxed)),
            ("contended", self.contended.load(Ordering::Relaxed)),
            ("refused", self.refused.load(Ordering::Relaxed)),
        ]
    }

    fn evidence(&self) -> bool {
        self.counters()
            .iter()
            .all(|(_, count)| *count >= RACE_EVIDENCE)
    }

    fn target(peer: PeerId) -> Ipv4Addr {
        if peer == PEER { REMOTE } else { OTHER_REMOTE }
    }

    fn tuple(peer: PeerId, port: u16) -> FiveTuple {
        nsplane_packet::IpPacket::parse(&tcp(LOCAL, Self::target(peer), port, 443, 0x02))
            .unwrap()
            .five_tuple()
            .unwrap()
    }

    /// Open, close and retire lifetimes as owner `index` of `peer`, with its
    /// own sequence numbers.
    fn owner(&self, index: usize, peer: PeerId) {
        let gate = &self.gate;
        let mut round = 0;
        while round < RACE_ROUNDS
            || (!self.evidence() && self.started.elapsed() < Duration::from_secs(30))
        {
            let port = 40_000 + u16::try_from(round % usize::from(RACE_PORTS)).unwrap();
            let isn = u32::try_from(index * 1_000_000 + round).unwrap();
            round += 1;
            let mut packet = tcp(LOCAL, Self::target(peer), port, 443, 0x02);
            packet[24..28].copy_from_slice(&isn.to_be_bytes());
            let _window = self.window.read().unwrap();
            let before = self.publications.load(Ordering::SeqCst);
            let (decision, id) =
                gate.evaluate_outbound_in_with_tcp_flow(peer, &packet, &selection());
            let Some(id) = id else {
                assert!(
                    !matches!(decision.decision, GateDecision::Enforce { allow: true, .. })
                        || decision.decision == valid(),
                    "an admitted SYN has an identity: {decision:?}"
                );
                if decision.decision == valid() {
                    self.contended.fetch_add(1, Ordering::Relaxed);
                }
                continue;
            };
            self.issued.lock().unwrap().push(id.clone());
            let (scope, tuple) = (scope_id(), Self::tuple(peer, port));
            if round % 3 == 0 {
                assert!(gate.close_outbound_tcp(&scope, peer, tuple, &id, InitiatorFin));
            }
            assert!(gate.retire_outbound_tcp(&scope, peer, tuple, &id));
            if self.publications.load(Ordering::SeqCst) != before {
                self.overlapped.fetch_add(1, Ordering::Relaxed);
            }
            assert!(!gate.retire_outbound_tcp(&scope, peer, tuple, &id));
            self.stale.lock().unwrap().push((peer, port, id));
        }
    }

    /// Close and retire with retired identities; every call is refused.
    fn stale_owner(&self) {
        while !self.done.load(Ordering::Relaxed) {
            let old = self.stale.lock().unwrap().pop();
            if let Some((peer, port, id)) = old {
                let tuple = Self::tuple(peer, port);
                assert!(
                    !self
                        .gate
                        .close_outbound_tcp(&scope_id(), peer, tuple, &id, Reset)
                );
                assert!(!self.gate.retire_outbound_tcp(&scope_id(), peer, tuple, &id));
                self.refused.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Republish the policy unchanged, changed and downgraded, auditing the
    /// counts each time.
    fn writer(&self) {
        let mut changed = two_peer_scope(GateMode::Enforce);
        changed.grants.push(tcp_grant("extra"));
        let variants = [
            two_peer_scope(GateMode::Enforce),
            changed,
            two_peer_scope(GateMode::Observe),
        ];
        let mut round = 0;
        while !self.done.load(Ordering::Relaxed) {
            self.gate
                .replace(policy(vec![variants[round % variants.len()].clone()]))
                .unwrap();
            self.publications.fetch_add(1, Ordering::SeqCst);
            round += 1;
            audit(&self.gate);
            if round % variants.len() == 0 {
                // Expire the untracked flows opened while observing.
                let _window = self.window.write().unwrap();
                *self.clock.lock().unwrap() += timeouts().tcp;
            }
        }
    }
}

/// Owners with distinct sequence numbers open, close and retire lifetimes on
/// shared tuples while a stale owner reuses retired identities and a writer
/// republishes the policy (unchanged, changed, downgraded). Each identity
/// reaches one owner only, every owner retires its own lifetime, no counted
/// ghost entry remains, and counters prove the operations overlapped.
#[test]
fn retirement_racing_evaluation_and_publication_leaves_no_ghost() {
    let race = Arc::new(Race::new());
    let owners: Vec<_> = [PEER, OTHER_PEER, PEER, OTHER_PEER]
        .into_iter()
        .enumerate()
        .map(|(index, peer)| {
            let race = Arc::clone(&race);
            thread::spawn(move || race.owner(index, peer))
        })
        .collect();
    let stale_owner = {
        let race = Arc::clone(&race);
        thread::spawn(move || race.stale_owner())
    };
    let writer = {
        let race = Arc::clone(&race);
        thread::spawn(move || race.writer())
    };
    for owner in owners {
        owner.join().unwrap();
    }
    race.done.store(true, Ordering::Relaxed);
    stale_owner.join().unwrap();
    writer.join().unwrap();

    assert!(race.evidence(), "{:?}", race.counters());
    let issued = race.issued.lock().unwrap();
    for (position, id) in issued.iter().enumerate() {
        assert!(
            !issued[position + 1..].contains(id),
            "an identity reached two owners"
        );
    }
    // Every identified lifetime was retired by its owner; flows opened while
    // observing remain only as untracked entries.
    let left = flows(&race.gate);
    assert!(left.iter().all(|flow| flow.3.is_none()), "{left:?}");
    assert_eq!(audit(&race.gate).0, left.len());
    for (peer, port, id) in race.stale.lock().unwrap().drain(..) {
        let tuple = Race::tuple(peer, port);
        assert!(!race.gate.retire_outbound_tcp(&scope_id(), peer, tuple, &id));
    }
}

#[test]
fn ipv6_outbound_flows_retire_exactly() {
    let (gate, _) = {
        let clock = Arc::new(Mutex::new(Instant::now()));
        let read = Arc::clone(&clock);
        let gate = FlowGate::with_clock(GateConfig::default(), move || *read.lock().unwrap());
        gate.replace(policy(vec![open_scope6(GateMode::Enforce)]))
            .unwrap();
        (gate, clock)
    };
    let syn6 = tcp6(LOCAL6, REMOTE6, 40_000, 443, 0x02);
    let tuple6 = nsplane_packet::IpPacket::parse(&syn6)
        .unwrap()
        .five_tuple()
        .unwrap();
    let (opened, id) = gate.evaluate_outbound_in_with_tcp_flow(PEER, &syn6, &selection());
    assert_eq!(opened.decision, granted("out"));
    let id = id.unwrap();
    assert_eq!(
        gate.evaluate_outbound_in_with_tcp_flow(PEER, &syn6, &selection()),
        (
            ScopedDecision {
                decision: valid(),
                scope: Some(scope_id()),
                rule: Some(RuleId::from("out")),
                generation: 1,
            },
            None
        )
    );
    let mut reversed = tuple6;
    std::mem::swap(&mut reversed.src, &mut reversed.dst);
    std::mem::swap(&mut reversed.src_port, &mut reversed.dst_port);
    assert!(!gate.retire_outbound_tcp(&scope_id(), PEER, reversed, &id));
    assert!(!gate.retire_inbound_tcp(&scope_id(), PEER, reversed, &id));
    assert!(gate.close_outbound_tcp(&scope_id(), PEER, tuple6, &id, ResponderFin));
    assert_eq!(audit_families(&gate), (1, 0));
    assert!(gate.retire_outbound_tcp(&scope_id(), PEER, tuple6, &id));
    assert!(!gate.retire_outbound_tcp(&scope_id(), PEER, tuple6, &id));
    assert_eq!(audit_families(&gate), (0, 0));
    let replacement = gate
        .evaluate_outbound_in_with_tcp_flow(PEER, &syn6, &selection())
        .1
        .unwrap();
    assert_ne!(replacement, id);
}

#[test]
fn a_reupgrade_without_the_grant_denies_and_invalidates_the_identity() {
    let (gate, _) = default_gate();
    let id = opened(&gate, 40_000);
    let mut ungranted = two_peer_scope(GateMode::Observe);
    ungranted
        .grants
        .retain(|grant| grant.id != RuleId::from("out"));
    gate.replace(policy(vec![ungranted.clone()])).unwrap();
    assert_eq!(audit(&gate), (0, 0));
    let (observed, none) = open(&gate, &syn(40_000));
    assert_eq!(
        (observed.decision, none),
        (observe(false, GateReason::NoGrant, None), None)
    );
    ungranted.mode = GateMode::Enforce;
    gate.replace(policy(vec![ungranted])).unwrap();
    let (denied_syn, none) = open(&gate, &syn(40_000));
    assert_eq!(
        (denied_syn.decision, none),
        (denied(GateReason::NoGrant), None)
    );
    assert!(!retire(&gate, 40_000, &id) && !close(&gate, 40_000, &id, Reset));
    assert_eq!(audit(&gate), (0, 0));
    gate.replace(policy(vec![two_peer_scope(GateMode::Enforce)]))
        .unwrap();
    assert_ne!(opened(&gate, 40_000), id);
}

/// Retirement releases the flow, not a remembered first fragment: later
/// fragments of a datagram admitted before retirement pass until that
/// fragment entry expires.
#[test]
fn later_fragments_outlive_retirement_until_their_own_deadline() {
    let (gate, clock) = default_gate();
    let id = opened(&gate, 40_000);
    let data = first_fragment(tcp(LOCAL, REMOTE, 40_000, 443, 0x18), 9);
    assert_eq!(gate.evaluate_outbound(PEER, &data), valid());
    assert!(retire(&gate, 40_000, &id));
    assert_eq!(audit(&gate), (0, 1));
    assert_eq!(
        gate.evaluate_outbound(PEER, &tcp(LOCAL, REMOTE, 40_000, 443, 0x18)),
        denied(GateReason::ReverseNewFlow)
    );
    let later = later_fragment(LOCAL, REMOTE, 6, 9);
    assert_eq!(gate.evaluate_outbound(PEER, &later), valid());
    advance(&clock, timeouts().fragment.as_secs());
    assert_eq!(
        gate.evaluate_outbound(PEER, &later),
        denied(GateReason::OrphanFragment)
    );
}
