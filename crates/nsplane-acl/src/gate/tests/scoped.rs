//! Scoped decisions: the selection, the decision table, and that a scoped
//! call reads and writes no state of a scope outside its selection.

use std::time::Instant;

use super::*;

const OTHER_REMOTE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 3);
const UNBOUND_SOURCE: Ipv4Addr = Ipv4Addr::new(100, 127, 0, 1);

fn select(id: &str) -> ScopeSelection {
    ScopeSelection::one(id.into())
}

fn any_of(ids: &[&str]) -> ScopeSelection {
    ScopeSelection::any_of(ids.iter().map(|id| ScopeId::from(*id))).unwrap()
}

/// Scope `id` in `mode` governing [`LOCAL`] and binding `peer` at
/// [`REMOTE`], whose grants `in-<id>` and `out-<id>` open every protocol.
fn peer_scope(id: &str, mode: GateMode, peer: PeerId) -> GateScope {
    GateScope {
        bindings: vec![binding(peer, REMOTE, &["remote"])],
        ..scope(
            id,
            mode,
            vec![
                inbound_any(&format!("in-{id}"), "remote"),
                outbound_any(&format!("out-{id}"), "remote"),
            ],
        )
    }
}

/// Scope `a` binding [`PEER`] and scope `b` binding [`OTHER_PEER`], both at
/// [`REMOTE`] and governing [`LOCAL`]: the same five-tuple may have a flow
/// in each.
fn two_scopes() -> GatePolicy {
    policy(vec![
        peer_scope("a", GateMode::Enforce, PEER),
        peer_scope("b", GateMode::Enforce, OTHER_PEER),
    ])
}

/// A gate with `policy` whose clock is the returned manual time.
fn manual_gate(policy: GatePolicy) -> (Arc<FlowGate>, Arc<Mutex<Instant>>) {
    let clock = Arc::new(Mutex::new(Instant::now()));
    let read = Arc::clone(&clock);
    let gate = FlowGate::with_clock(GateConfig::default(), move || *read.lock().unwrap());
    gate.replace(policy).expect("the policy is valid");
    (gate, clock)
}

fn advance(clock: &Mutex<Instant>, seconds: u64) {
    *clock.lock().unwrap() += Duration::from_secs(seconds);
}

fn scoped(
    decision: GateDecision,
    scope: Option<&str>,
    rule: Option<&str>,
    generation: u64,
) -> ScopedDecision {
    ScopedDecision {
        decision,
        scope: scope.map(ScopeId::from),
        rule: rule.map(RuleId::from),
        generation,
    }
}

fn out_of_scope(generation: u64) -> ScopedDecision {
    scoped(denied(GateReason::OutOfScope), None, None, generation)
}

/// The deadlines of `peer`'s IPv4 flows and fragments in scope `id`.
fn state_of(gate: &FlowGate, id: &str, peer: PeerId) -> (Vec<Instant>, Vec<Instant>) {
    let slot = gate.snapshot.load().slots[&ScopeId::from(id)];
    let shards = gate.state.lock_all();
    let flows = shards
        .iter()
        .flat_map(|shard| shard.flows.iter())
        .filter(|(key, _)| key.slot == slot && key.peer == peer)
        .map(|(_, flow)| flow.expires_at)
        .collect();
    let fragments = shards
        .iter()
        .flat_map(|shard| shard.fragments.iter())
        .filter(|(key, _)| key.slot == slot && key.peer == peer)
        .map(|(_, fragment)| fragment.expires_at)
        .collect();
    (flows, fragments)
}

#[test]
fn a_selection_is_never_empty_and_ignores_order_and_repeats() {
    assert_eq!(
        ScopeSelection::any_of(Vec::<ScopeId>::new()),
        Err(EmptySelection)
    );
    assert_eq!(any_of(&["b", "a", "b"]), any_of(&["a", "b"]));
    assert_eq!(any_of(&["a"]), select("a"));
    assert_ne!(any_of(&["a", "b"]), select("a"));
}

#[test]
fn a_flow_in_the_selection_reports_its_scope_grant_and_generation() {
    let gate = gate_with(two_scopes());
    let syn = tcp(REMOTE, LOCAL, 40_000, 22, 0x02);
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &syn, &select("a")),
        scoped(granted("in-a"), Some("a"), Some("in-a"), 1)
    );
    let ack = tcp(REMOTE, LOCAL, 40_000, 22, 0x10);
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &ack, &select("a")),
        scoped(valid(), Some("a"), Some("in-a"), 1),
        "a packet of a live flow reports the flow's grant"
    );
    assert_eq!(
        gate.evaluate_outbound_in(PEER, &tcp(LOCAL, REMOTE, 22, 40_000, 0x10), &select("a")),
        scoped(valid(), Some("a"), Some("in-a"), 1)
    );
    assert_eq!(
        gate.evaluate_inbound(PEER, &ack),
        valid(),
        "the unscoped decision is unchanged"
    );
    assert_eq!(
        gate.evaluate_outbound_in(PEER, &tcp(LOCAL, REMOTE, 50_000, 80, 0x02), &select("a")),
        scoped(granted("out-a"), Some("a"), Some("out-a"), 1)
    );
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &tcp(REMOTE, LOCAL, 40_001, 22, 0x10), &select("a")),
        scoped(denied(GateReason::ReverseNewFlow), Some("a"), None, 1)
    );
}

#[test]
fn a_suspended_grant_is_reported() {
    let mut scope = peer_scope("a", GateMode::Enforce, PEER);
    scope.grants[0].suspended = true;
    let gate = gate_with(policy(vec![scope]));
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &tcp(REMOTE, LOCAL, 40_000, 22, 0x02), &select("a")),
        scoped(
            enforce(false, GateReason::Suspended, Some("in-a")),
            Some("a"),
            Some("in-a"),
            1
        )
    );
}

#[test]
fn another_scopes_flow_is_out_of_scope_and_untouched() {
    let (gate, clock) = manual_gate(two_scopes());
    let datagram = udp(REMOTE, LOCAL, 40_000, 53);
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &datagram, &select("a"))
            .decision,
        granted("in-a")
    );
    assert_eq!(
        gate.evaluate_inbound_in(OTHER_PEER, &datagram, &select("b"))
            .decision,
        granted("in-b")
    );
    let opened = state_of(&gate, "b", OTHER_PEER);
    assert_eq!(opened.0.len(), 1);

    advance(&clock, 60);
    assert_eq!(
        gate.evaluate_inbound_in(OTHER_PEER, &datagram, &select("a")),
        out_of_scope(1)
    );
    assert_eq!(
        gate.evaluate_outbound_in(OTHER_PEER, &udp(LOCAL, REMOTE, 53, 40_000), &select("a")),
        out_of_scope(1)
    );
    assert_eq!(
        state_of(&gate, "b", OTHER_PEER),
        opened,
        "b's flow is not refreshed"
    );
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &datagram, &select("a")),
        scoped(valid(), Some("a"), Some("in-a"), 1)
    );

    let entries = audit(&gate);
    assert_eq!(
        gate.evaluate_inbound_in(OTHER_PEER, &udp(REMOTE, LOCAL, 40_001, 53), &select("a")),
        out_of_scope(1)
    );
    assert_eq!(audit(&gate), entries, "no flow is created outside");

    // b's flow expires on its original deadline; a's was refreshed.
    advance(&clock, 61);
    assert_eq!(
        gate.evaluate_inbound_in(OTHER_PEER, &datagram, &select("b")),
        scoped(granted("in-b"), Some("b"), Some("in-b"), 1)
    );
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &datagram, &select("a")),
        scoped(valid(), Some("a"), Some("in-a"), 1)
    );
}

#[test]
fn later_fragments_follow_their_scope_and_report_no_grant() {
    let (gate, clock) = manual_gate(two_scopes());
    let first = first_fragment(udp(REMOTE, LOCAL, 40_000, 53), 9);
    assert_eq!(
        gate.evaluate_inbound_in(OTHER_PEER, &first, &select("b")),
        scoped(granted("in-b"), Some("b"), Some("in-b"), 1)
    );
    let opened = state_of(&gate, "b", OTHER_PEER);
    assert_eq!(opened.1.len(), 1);
    advance(&clock, 10);

    let later = later_fragment(REMOTE, LOCAL, 17, 9);
    assert_eq!(
        gate.evaluate_inbound_in(OTHER_PEER, &later, &select("a")),
        out_of_scope(1)
    );
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &later, &select("a")),
        scoped(denied(GateReason::OrphanFragment), Some("a"), None, 1),
        "a holds no first fragment of that id"
    );
    assert_eq!(
        gate.evaluate_inbound_in(OTHER_PEER, &later, &select("b")),
        scoped(valid(), Some("b"), None, 1)
    );
    assert_eq!(state_of(&gate, "b", OTHER_PEER), opened);

    // An expired fragment of b is not reclaimed by a lookup under a.
    advance(&clock, 30);
    assert_eq!(
        gate.evaluate_inbound_in(OTHER_PEER, &later, &select("a")),
        out_of_scope(1)
    );
    assert_eq!(state_of(&gate, "b", OTHER_PEER).1, opened.1);
}

#[test]
fn an_icmp_error_quoting_another_scopes_flow_is_out_of_scope() {
    let (gate, clock) = manual_gate(two_scopes());
    let request = udp(LOCAL, REMOTE, 50_000, 53);
    assert_eq!(
        gate.evaluate_outbound_in(OTHER_PEER, &request, &select("b")),
        scoped(granted("out-b"), Some("b"), Some("out-b"), 1)
    );
    let opened = state_of(&gate, "b", OTHER_PEER);
    advance(&clock, 60);

    let error = icmp_error(REMOTE, LOCAL, &request);
    assert_eq!(
        gate.evaluate_inbound_in(OTHER_PEER, &error, &select("a")),
        out_of_scope(1)
    );
    assert_eq!(state_of(&gate, "b", OTHER_PEER), opened);
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &error, &select("a")),
        scoped(denied(GateReason::ReverseNewFlow), Some("a"), None, 1),
        "a has no flow of the quoted tuple"
    );
    assert_eq!(
        gate.evaluate_inbound_in(OTHER_PEER, &error, &select("b")),
        scoped(valid(), Some("b"), Some("out-b"), 1),
        "an error quoting a flow reports the flow's grant"
    );
    assert_ne!(state_of(&gate, "b", OTHER_PEER), opened);
}

#[test]
fn the_peer_keyed_fallback_decides_only_without_an_exact_binding() {
    let mut keyed = peer_scope("keyed", GateMode::Enforce, PEER);
    keyed.bindings = vec![GateBinding {
        peer: PEER,
        addresses: Vec::new(),
        labels: labels(&["remote"]),
    }];
    let gate = gate_with(policy(vec![
        peer_scope("exact", GateMode::Enforce, PEER),
        keyed,
    ]));
    let exact = tcp(REMOTE, LOCAL, 40_000, 22, 0x02);
    let other = tcp(OTHER_REMOTE, LOCAL, 40_000, 22, 0x02);
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &exact, &select("keyed")),
        out_of_scope(1),
        "the exact binding takes precedence"
    );
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &other, &select("keyed")),
        scoped(granted("in-keyed"), Some("keyed"), Some("in-keyed"), 1)
    );
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &exact, &select("exact")),
        scoped(granted("in-exact"), Some("exact"), Some("in-exact"), 1)
    );
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &other, &select("exact")),
        out_of_scope(1)
    );
    assert_eq!(
        gate.evaluate_outbound_in(
            PEER,
            &tcp(LOCAL, OTHER_REMOTE, 22, 40_000, 0x12),
            &select("exact")
        ),
        out_of_scope(1)
    );
}

#[test]
fn ambiguity_is_enforced_whatever_the_modes() {
    let gate = gate_with(policy(vec![
        peer_scope("a", GateMode::Observe, PEER),
        peer_scope("b", GateMode::Observe, PEER),
    ]));
    let syn = tcp(REMOTE, LOCAL, 40_000, 22, 0x02);
    assert_eq!(
        gate.evaluate_inbound(PEER, &syn),
        observe(false, GateReason::Ambiguous, None)
    );
    for selection in [select("a"), any_of(&["a", "b"]), select("c")] {
        assert_eq!(
            gate.evaluate_inbound_in(PEER, &syn, &selection),
            scoped(denied(GateReason::Ambiguous), None, None, 1)
        );
    }
}

#[test]
fn unbound_packets_are_out_of_scope_and_record_no_pass_disposition() {
    let mut scope = peer_scope("a", GateMode::Enforce, PEER);
    scope.unbound = vec![UnboundRule {
        id: "pass".into(),
        peers: vec![CARRIER],
        action: UnboundAction::Pass,
        protocols: vec![ProtocolMatch::Udp(PortSet::Any)],
    }];
    let gate = gate_with(policy(vec![scope]));
    let first = first_fragment(udp(UNBOUND_SOURCE, LOCAL, 40_000, 53), 3);
    let later = later_fragment(UNBOUND_SOURCE, LOCAL, 17, 3);
    assert_eq!(
        gate.evaluate_inbound_in(CARRIER, &first, &select("a")),
        out_of_scope(1)
    );
    assert_eq!(audit(&gate), (0, 0), "no pass disposition is recorded");
    assert_eq!(
        gate.evaluate_inbound(CARRIER, &later),
        denied(GateReason::OrphanFragment)
    );

    assert_eq!(gate.evaluate_inbound(CARRIER, &first), GateDecision::Pass);
    assert_eq!(
        gate.evaluate_inbound_in(CARRIER, &later, &select("a")),
        out_of_scope(1),
        "a pass disposition is not followed"
    );
    assert_eq!(gate.evaluate_inbound(CARRIER, &later), GateDecision::Pass);

    let syn = tcp(REMOTE, LOCAL, 40_000, 22, 0x02);
    assert_eq!(
        gate.evaluate_inbound(OTHER_PEER, &syn),
        denied(GateReason::Unbound)
    );
    assert_eq!(
        gate.evaluate_inbound_in(OTHER_PEER, &syn, &select("a")),
        out_of_scope(1)
    );
    let outbound = tcp(LOCAL, UNBOUND_SOURCE, 22, 40_000, 0x12);
    assert_eq!(gate.evaluate_outbound(PEER, &outbound), GateDecision::Pass);
    assert_eq!(
        gate.evaluate_outbound_in(PEER, &outbound, &select("a")),
        out_of_scope(1)
    );
}

#[test]
fn held_packets_are_denied_held() {
    let hold = HoldRule {
        peers: None,
        local: vec![host(LOCAL)],
        remote: vec![host(REMOTE)],
    };
    let gate = gate_with(GatePolicy {
        scopes: vec![peer_scope("a", GateMode::Observe, PEER)],
        holds: GateHolds {
            inbound: vec![hold.clone()],
            outbound: vec![hold],
            release: Vec::new(),
        },
    });
    let held = scoped(denied(GateReason::Held), None, None, 1);
    let mut truncated = tcp(REMOTE, LOCAL, 40_000, 22, 0x02);
    truncated.truncate(30);
    truncated[2..4].copy_from_slice(&30_u16.to_be_bytes());
    for packet in [tcp(REMOTE, LOCAL, 40_000, 22, 0x02), truncated] {
        assert_eq!(gate.evaluate_inbound_in(PEER, &packet, &select("a")), held);
    }
    assert_eq!(
        gate.evaluate_outbound_in(PEER, &tcp(LOCAL, REMOTE, 22, 40_000, 0x12), &select("a")),
        held
    );
}

#[test]
fn malformed_packets_are_denied_malformed() {
    let gate = gate_with(policy(vec![
        peer_scope("a", GateMode::Observe, PEER),
        peer_scope("b", GateMode::Observe, OTHER_PEER),
    ]));
    let mut truncated = tcp(REMOTE, LOCAL, 40_000, 22, 0x02);
    truncated.truncate(30);
    truncated[2..4].copy_from_slice(&30_u16.to_be_bytes());
    assert_eq!(
        gate.evaluate_inbound(PEER, &truncated),
        observe(false, GateReason::Malformed, None)
    );
    let unreadable = vec![0x45, 0, 0];
    assert_eq!(gate.evaluate_inbound(PEER, &unreadable), GateDecision::Pass);
    let off_scope = tcp(REMOTE, UNBOUND_SOURCE, 40_000, 22, 0x02)[..30].to_vec();
    assert_eq!(gate.evaluate_inbound(PEER, &off_scope), GateDecision::Pass);
    for packet in [truncated, unreadable, off_scope] {
        assert_eq!(
            gate.evaluate_inbound_in(PEER, &packet, &select("a")),
            scoped(denied(GateReason::Malformed), None, None, 1),
            "enforced whatever the modes"
        );
    }

    // A packet that binds a scope before it is found malformed takes the
    // scope's decision.
    let port_zero = tcp(REMOTE, LOCAL, 0, 22, 0x02);
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &port_zero, &select("a")),
        scoped(
            observe(false, GateReason::Malformed, None),
            Some("a"),
            None,
            1
        )
    );
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &port_zero, &select("b")),
        out_of_scope(1)
    );
}

#[test]
fn an_inert_gate_and_other_versions_are_out_of_scope() {
    let inert = FlowGate::new(GateConfig::default());
    let syn = tcp(REMOTE, LOCAL, 40_000, 22, 0x02);
    assert_eq!(inert.evaluate_inbound(PEER, &syn), GateDecision::Pass);
    assert_eq!(
        inert.evaluate_inbound_in(PEER, &syn, &select("a")),
        out_of_scope(0)
    );

    let gate = gate_with(two_scopes());
    let mut other_version = syn.clone();
    other_version[0] = 0x55;
    assert_eq!(
        gate.evaluate_inbound(PEER, &other_version),
        GateDecision::Pass
    );
    let empty: &[u8] = &[];
    for packet in [&other_version[..], empty] {
        assert_eq!(
            gate.evaluate_inbound_in(PEER, packet, &select("a")),
            out_of_scope(1)
        );
        assert_eq!(
            gate.evaluate_outbound_in(PEER, packet, &select("a")),
            out_of_scope(1)
        );
    }

    gate.replace(policy(Vec::new())).unwrap();
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &syn, &select("a")),
        out_of_scope(2)
    );
}

#[test]
fn a_selection_of_several_scopes_decides_in_each() {
    let gate = gate_with(policy(vec![
        peer_scope("a", GateMode::Enforce, PEER),
        peer_scope("b", GateMode::Observe, OTHER_PEER),
        peer_scope("c", GateMode::Enforce, CARRIER),
    ]));
    let selection = any_of(&["a", "b"]);
    let syn = tcp(REMOTE, LOCAL, 40_000, 22, 0x02);
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &syn, &selection),
        scoped(granted("in-a"), Some("a"), Some("in-a"), 1)
    );
    assert_eq!(
        gate.evaluate_inbound_in(OTHER_PEER, &syn, &selection),
        scoped(
            observe(true, GateReason::Granted, Some("in-b")),
            Some("b"),
            Some("in-b"),
            1
        )
    );
    assert_eq!(
        gate.evaluate_inbound_in(
            OTHER_PEER,
            &tcp(REMOTE, LOCAL, 40_000, 22, 0x10),
            &selection
        ),
        scoped(
            observe(true, GateReason::ValidState, None),
            Some("b"),
            Some("in-b"),
            1
        )
    );
    assert_eq!(
        gate.evaluate_inbound_in(CARRIER, &syn, &selection),
        out_of_scope(1)
    );
}

#[test]
fn a_replace_between_calls_reports_the_new_generation() {
    let gate = gate_with(two_scopes());
    let syn = tcp(REMOTE, LOCAL, 40_000, 22, 0x02);
    let ack = tcp(REMOTE, LOCAL, 40_000, 22, 0x10);
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &syn, &select("a")),
        scoped(granted("in-a"), Some("a"), Some("in-a"), 1)
    );

    let renamed = scope(
        "a",
        GateMode::Enforce,
        vec![
            inbound_any("in-a2", "remote"),
            outbound_any("out-a", "remote"),
        ],
    );
    let b = peer_scope("b", GateMode::Enforce, OTHER_PEER);
    assert_eq!(gate.replace(policy(vec![renamed, b.clone()])), Ok(2));
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &ack, &select("a")),
        scoped(valid(), Some("a"), Some("in-a2"), 2),
        "the flow was re-authorized under the changed scope"
    );

    assert_eq!(gate.replace(policy(vec![b])), Ok(3));
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &ack, &select("a")),
        out_of_scope(3)
    );
}

#[test]
fn ipv6_flows_are_scoped_like_ipv4() {
    let scope6_for = |id: &str, peer: PeerId| {
        let mut scope = open_scope6(GateMode::Enforce);
        scope.id = id.into();
        scope.bindings = vec![binding6(peer, REMOTE6, &["remote"])];
        scope
    };
    let gate = gate_with(policy(vec![
        scope6_for("a", PEER),
        scope6_for("b", OTHER_PEER),
    ]));
    let datagram = udp6(REMOTE6, LOCAL6, 40_000, 53);
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &datagram, &select("a")),
        scoped(granted("in"), Some("a"), Some("in"), 1)
    );
    assert_eq!(
        gate.evaluate_inbound_in(OTHER_PEER, &datagram, &select("a")),
        out_of_scope(1)
    );
    assert_eq!(
        gate.evaluate_outbound_in(PEER, &udp6(LOCAL6, REMOTE6, 53, 40_000), &select("a")),
        scoped(valid(), Some("a"), Some("in"), 1)
    );
    assert_eq!(
        gate.evaluate_outbound_in(
            OTHER_PEER,
            &tcp6(LOCAL6, REMOTE6, 53, 40_000, 0x12),
            &select("b")
        ),
        scoped(denied(GateReason::ReverseNewFlow), Some("b"), None, 1)
    );
}

#[test]
fn out_of_scope_denials_count_and_emit_like_any_denial() {
    let (gate, _clock) = manual_gate(two_scopes());
    let events = gate.enable_events(GateEventsConfig::default());
    let syn = tcp(REMOTE, LOCAL, 40_000, 22, 0x02);
    assert_eq!(
        gate.evaluate_inbound_in(OTHER_PEER, &syn, &select("a")),
        out_of_scope(1)
    );
    let counters = gate.counters();
    assert_eq!(
        (
            counters.enforced_allowed,
            counters.enforced_denied,
            counters.unbound_denied,
            counters.events_emitted
        ),
        (0, 1, 0, 1)
    );
    let event = events.try_recv().unwrap();
    assert_eq!(
        (
            event.peer,
            event.allow,
            event.enforced,
            event.reason,
            event.rule
        ),
        (OTHER_PEER, false, true, GateReason::OutOfScope, None)
    );

    assert_eq!(
        gate.evaluate_inbound_in(PEER, &syn, &select("a")).decision,
        granted("in-a")
    );
    assert_eq!(gate.counters().enforced_allowed, 1);
    assert_eq!(events.try_recv().unwrap().reason, GateReason::Granted);

    // A denial without readable addresses has no event.
    assert_eq!(
        gate.evaluate_inbound_in(PEER, &[0x45, 0, 0], &select("a")),
        scoped(denied(GateReason::Malformed), None, None, 1)
    );
    let counters = gate.counters();
    assert_eq!(
        (
            counters.enforced_denied,
            counters.events_emitted,
            counters.events_dropped
        ),
        (2, 2, 1)
    );
    assert_eq!(events.try_recv(), None);
}

#[test]
fn out_of_scope_has_stable_names() {
    assert_eq!(GateReason::OutOfScope.as_str(), "out_of_scope");
    assert_eq!(
        GateReason::OutOfScope.drop_reason(),
        "flow gate: out of scope"
    );
}

#[test]
fn tcp_retirement_compares_the_exact_closed_inbound_flow() {
    use super::super::TcpCloseEvidence::{InitiatorFin, Reset, ResponderFin};
    let a = open_scope6(GateMode::Enforce);
    let scope = a.id.clone();
    let mut b = a.clone();
    b.id = "other".into();
    b.bindings[0].peer = OTHER_PEER;
    let (gate, clock) = manual_gate(policy(vec![a, b]));
    let selection = ScopeSelection::one(scope.clone());
    let syn = tcp6(REMOTE6, LOCAL6, 40_000, 443, 0x02);
    let remote_fin = tcp6(REMOTE6, LOCAL6, 40_000, 443, 0x11);
    let local_fin = tcp6(LOCAL6, REMOTE6, 443, 40_000, 0x11);
    let tuple = nsplane_packet::IpPacket::parse(&syn)
        .unwrap()
        .five_tuple()
        .unwrap();
    let evaluate = || gate.evaluate_inbound_in_with_tcp_flow(PEER, &syn, &selection);
    let retire = |id: &super::super::TcpFlowId| gate.retire_inbound_tcp(&scope, PEER, tuple, id);
    let close = |id: &super::super::TcpFlowId, evidence| {
        gate.close_inbound_tcp(&scope, PEER, tuple, id, evidence)
    };
    let (opened, original) = evaluate();
    assert_eq!(opened.decision, granted("in"));
    let original = original.unwrap();
    let open = (
        scoped(valid(), Some("scope-1"), Some("in"), 1),
        Some(original.clone()),
    );
    assert_eq!(evaluate(), open);
    // FIN flags on the tuple are traffic; the connection reports its close.
    assert_eq!(gate.evaluate_outbound(PEER, &local_fin), valid());
    assert_eq!(gate.evaluate_inbound(PEER, &remote_fin), valid());
    assert_eq!(evaluate(), open);
    assert!(close(&original, ResponderFin));
    assert!(!retire(&original));
    assert_eq!(evaluate().0.decision, denied(GateReason::ReverseNewFlow));
    assert!(close(&original, InitiatorFin));

    advance(&clock, 19);
    assert_eq!(evaluate().0.decision, denied(GateReason::ReverseNewFlow));
    let fresh_syn = tcp6(REMOTE6, LOCAL6, 40_001, 443, 0x02);
    assert_eq!(gate.evaluate_inbound(PEER, &fresh_syn), granted("in"));
    let other = gate
        .evaluate_inbound_in_with_tcp_flow(OTHER_PEER, &syn, &select("other"))
        .1
        .unwrap();
    assert!(!gate.retire_inbound_tcp(&scope, OTHER_PEER, tuple, &original));
    assert!(!gate.retire_inbound_tcp(&"other".into(), OTHER_PEER, tuple, &original));
    assert!(!gate.close_inbound_tcp(&"other".into(), OTHER_PEER, tuple, &original, Reset));
    assert!(!close(&other, Reset));
    assert!(!retire(&other));
    let mut wrong_tuple = tuple;
    wrong_tuple.src_port += 1;
    assert!(!gate.retire_inbound_tcp(&scope, PEER, wrong_tuple, &original));
    assert!(!gate.close_inbound_tcp(&scope, PEER, wrong_tuple, &original, Reset));
    assert!(retire(&original));

    let (reopened, replacement) = evaluate();
    assert_eq!(reopened.decision, granted("in"));
    let replacement = replacement.unwrap();
    assert_ne!(original, replacement);
    assert!(
        !close(&original, Reset) && !close(&original, InitiatorFin),
        "a stale connection cannot report close for the replacement"
    );
    assert!(
        !retire(&original),
        "a delayed receipt cannot retire the replacement"
    );
    assert_eq!(evaluate().1, Some(replacement.clone()));
    assert!(close(&replacement, InitiatorFin) && close(&replacement, ResponderFin));
    assert_eq!(evaluate().0.decision, denied(GateReason::ReverseNewFlow));
    assert!(retire(&replacement));

    // A flow without an identity keeps closing on packet flags.
    let reverse_syn = tcp6(LOCAL6, REMOTE6, 443, 40_000, 0x02);
    assert_eq!(gate.evaluate_outbound(PEER, &reverse_syn), granted("out"));
    assert_eq!(gate.evaluate_outbound(PEER, &local_fin), valid());
    assert_eq!(gate.evaluate_inbound(PEER, &remote_fin), valid());
    assert!(!retire(&replacement));
    assert_eq!(
        evaluate(),
        (
            scoped(denied(GateReason::ReverseNewFlow), Some("scope-1"), None, 1),
            None
        )
    );
}

#[test]
fn reset_retirement_requires_the_exact_marked_inbound_flow() {
    use super::super::TcpCloseEvidence::Reset;

    let (gate, _) = manual_gate(two_scopes());
    let scope = ScopeId::from("a");
    let other_scope = ScopeId::from("b");
    let selection = select("a");
    let syn = tcp(REMOTE, LOCAL, 40_000, 443, 0x02);
    let tuple = nsplane_packet::IpPacket::parse(&syn)
        .unwrap()
        .five_tuple()
        .unwrap();
    let evaluate = || gate.evaluate_inbound_in_with_tcp_flow(PEER, &syn, &selection);
    let (opened, original) = evaluate();
    assert_eq!(opened.decision, granted("in-a"));
    let original = original.unwrap();

    assert!(!gate.retire_reset_inbound_tcp(&scope, PEER, tuple, &original));
    assert_eq!(evaluate().1, Some(original.clone()));
    assert!(gate.close_inbound_tcp(&scope, PEER, tuple, &original, Reset));

    let other = gate
        .evaluate_inbound_in_with_tcp_flow(OTHER_PEER, &syn, &select("b"))
        .1
        .unwrap();
    assert!(gate.close_inbound_tcp(&other_scope, OTHER_PEER, tuple, &other, Reset));
    let mut wrong_tuple = tuple;
    wrong_tuple.src_port += 1;
    assert!(!gate.retire_reset_inbound_tcp(&other_scope, PEER, tuple, &original));
    assert!(!gate.retire_reset_inbound_tcp(&scope, OTHER_PEER, tuple, &original));
    assert!(!gate.retire_reset_inbound_tcp(&scope, PEER, wrong_tuple, &original));
    assert!(!gate.retire_reset_inbound_tcp(&other_scope, OTHER_PEER, tuple, &original));
    assert_eq!(evaluate().0.decision, denied(GateReason::ReverseNewFlow));
    assert!(gate.retire_reset_inbound_tcp(&scope, PEER, tuple, &original));

    let (reopened, replacement) = evaluate();
    assert_eq!(reopened.decision, granted("in-a"));
    let replacement = replacement.unwrap();
    assert_ne!(original, replacement);
    assert!(gate.close_inbound_tcp(&scope, PEER, tuple, &replacement, Reset));
    assert!(!gate.retire_reset_inbound_tcp(&scope, PEER, tuple, &original));
    assert_eq!(evaluate().0.decision, denied(GateReason::ReverseNewFlow));
    assert!(gate.retire_reset_inbound_tcp(&scope, PEER, tuple, &replacement));
    assert!(gate.retire_reset_inbound_tcp(&other_scope, OTHER_PEER, tuple, &other));
}

#[test]
fn a_reported_reset_closes_without_retirement() {
    use super::super::TcpCloseEvidence::{InitiatorFin, Reset, ResponderFin};
    let scope = open_scope6(GateMode::Enforce);
    let id = scope.id.clone();
    let (gate, clock) = manual_gate(policy(vec![scope]));
    let selection = ScopeSelection::one(id.clone());
    let syn = tcp6(REMOTE6, LOCAL6, 40_000, 443, 0x02);
    let tuple = nsplane_packet::IpPacket::parse(&syn)
        .unwrap()
        .five_tuple()
        .unwrap();
    let evaluate = || gate.evaluate_inbound_in_with_tcp_flow(PEER, &syn, &selection);
    let flow = evaluate().1.unwrap();
    assert!(gate.close_inbound_tcp(&id, PEER, tuple, &flow, Reset));
    assert!(gate.close_inbound_tcp(&id, PEER, tuple, &flow, InitiatorFin));
    assert!(gate.close_inbound_tcp(&id, PEER, tuple, &flow, ResponderFin));
    assert!(!gate.retire_inbound_tcp(&id, PEER, tuple, &flow));
    assert_eq!(evaluate().0.decision, denied(GateReason::ReverseNewFlow));
    // The reset keeps its short tail, after which a new SYN opens a new flow.
    advance(&clock, 31);
    assert!(!gate.close_inbound_tcp(&id, PEER, tuple, &flow, Reset));
    let (reopened, replacement) = evaluate();
    assert_eq!(reopened.decision, granted("in"));
    assert_ne!(replacement, Some(flow));
}

#[test]
fn delayed_fin_does_not_close_replacement_tcp_flow() {
    delayed_tcp_segment(0x11);
}

#[test]
fn delayed_reset_does_not_close_replacement_tcp_flow() {
    delayed_tcp_segment(0x04);
}

fn delayed_tcp_segment(flags: u8) {
    use super::super::TcpCloseEvidence::{InitiatorFin, ResponderFin};
    let scope = open_scope6(GateMode::Enforce);
    let id = scope.id.clone();
    let (gate, _) = manual_gate(policy(vec![scope]));
    let selection = ScopeSelection::one(id.clone());
    let old_syn = tcp6(REMOTE6, LOCAL6, 40_000, 443, 0x02);
    let tuple = nsplane_packet::IpPacket::parse(&old_syn)
        .unwrap()
        .five_tuple()
        .unwrap();
    let evaluate = |syn: &[u8]| gate.evaluate_inbound_in_with_tcp_flow(PEER, syn, &selection);
    let old = evaluate(&old_syn).1.unwrap();
    let old_fin = tcp6(REMOTE6, LOCAL6, 40_000, 443, 0x11);
    let local_fin = tcp6(LOCAL6, REMOTE6, 443, 40_000, 0x11);
    assert_eq!(gate.evaluate_inbound(PEER, &old_fin), valid());
    assert!(gate.close_inbound_tcp(&id, PEER, tuple, &old, InitiatorFin));
    assert_eq!(gate.evaluate_outbound(PEER, &local_fin), valid());
    assert!(gate.close_inbound_tcp(&id, PEER, tuple, &old, ResponderFin));
    assert!(gate.retire_inbound_tcp(&id, PEER, tuple, &old));

    let mut replacement_syn = old_syn;
    replacement_syn[44..48].copy_from_slice(&1234_u32.to_be_bytes());
    let (opened, replacement) = evaluate(&replacement_syn);
    assert_eq!(opened.decision, granted("in"));
    let replacement = replacement.unwrap();
    assert_ne!(old, replacement);
    let delayed = tcp6(REMOTE6, LOCAL6, 40_000, 443, flags);
    assert_eq!(gate.evaluate_inbound(PEER, &delayed), valid());
    assert_eq!(
        evaluate(&replacement_syn),
        (
            scoped(valid(), Some("scope-1"), Some("in"), 1),
            Some(replacement.clone()),
        ),
        "terminal traffic from the old connection must leave its replacement SYN retryable"
    );
    assert!(!gate.close_inbound_tcp(&id, PEER, tuple, &old, InitiatorFin));
    assert!(
        !gate.retire_inbound_tcp(&id, PEER, tuple, &replacement),
        "the replacement stays open"
    );
}

#[test]
fn scoped_flow_lookup_checks_one_key_at_any_table_size() {
    use super::super::state::FLOW_LOOKUP_PROBES;
    use nsplane_packet::{FiveTuple, protocol};

    let gate = limited(50_000, 50_000, GateLimits::default().fragments);
    let scope = open_scope(GateMode::Enforce);
    let scope_id = scope.id.clone();
    gate.replace(policy(vec![scope])).unwrap();
    let tuple = FiveTuple {
        src: REMOTE.into(),
        dst: LOCAL.into(),
        protocol: protocol::UDP,
        src_port: 1,
        dst_port: 53,
    };
    let mut measurements = Vec::new();
    let mut ports = 1..=50_000;
    let mut admitted = 0;
    for count in [1_000, 10_000, 50_000] {
        for port in ports.by_ref().take(count - admitted) {
            assert_eq!(
                gate.evaluate_inbound(PEER, &udp(REMOTE, LOCAL, port, 53)),
                granted("in")
            );
        }
        admitted = count;
        FLOW_LOOKUP_PROBES.set(0);
        assert!(gate.find_flow_in(&scope_id, PEER, tuple).is_some());
        let hit = FLOW_LOOKUP_PROBES.replace(0);
        let absent = FiveTuple {
            src_port: 60_000,
            ..tuple
        };
        assert!(gate.find_flow_in(&scope_id, PEER, absent).is_none());
        measurements.push((count, hit, FLOW_LOOKUP_PROBES.get()));
    }
    assert_eq!(
        measurements,
        [(1_000, 1, 1), (10_000, 1, 1), (50_000, 1, 1)]
    );
}

#[test]
fn scoped_flow_lookup_refreshes_only_the_exact_flow() {
    let (gate, clock) = manual_gate(two_scopes());
    let packet = udp(REMOTE, LOCAL, 40_000, 53);
    let tuple = nsplane_packet::IpPacket::parse(&packet)
        .unwrap()
        .five_tuple()
        .unwrap();
    let a = ScopeId::from("a");
    let b = ScopeId::from("b");
    assert_eq!(gate.find_flow_in(&a, PEER, tuple), None);
    assert_eq!(gate.evaluate_inbound(PEER, &packet), granted("in-a"));
    assert_eq!(gate.evaluate_inbound(OTHER_PEER, &packet), granted("in-b"));

    advance(&clock, 100);
    assert_eq!(gate.find_flow_in(&a, OTHER_PEER, tuple), None);
    assert_eq!(gate.find_flow_in(&b, PEER, tuple), None);
    assert_eq!(
        gate.find_flow_in(&a, PEER, tuple),
        Some(LiveFlow {
            scope: a.clone(),
            rule: "in-a".into(),
            enforced: true
        })
    );
    advance(&clock, 20);
    assert_eq!(gate.find_flow_in(&b, OTHER_PEER, tuple), None);
    assert_eq!(audit(&gate), (1, 0));
    assert!(gate.find_flow_in(&a, PEER, tuple).is_some());
    gate.replace(GatePolicy::default()).unwrap();
    assert_eq!(gate.find_flow_in(&a, PEER, tuple), None);
}

#[test]
fn scoped_flow_lookup_finds_ipv6_tcp_in_the_inbound_orientation() {
    let scope = open_scope6(GateMode::Observe);
    let id = scope.id.clone();
    let gate = gate_with(policy(vec![scope]));
    let request = tcp6(LOCAL6, REMOTE6, 40_000, 443, 0x02);
    assert_eq!(
        gate.evaluate_outbound(PEER, &request),
        observe(true, GateReason::Granted, Some("out"))
    );
    let reply = tcp6(REMOTE6, LOCAL6, 443, 40_000, 0x12);
    let tuple = nsplane_packet::IpPacket::parse(&reply)
        .unwrap()
        .five_tuple()
        .unwrap();
    assert_eq!(
        gate.find_flow_in(&id, PEER, tuple),
        Some(LiveFlow {
            scope: id.clone(),
            rule: "out".into(),
            enforced: false
        })
    );
    let wrong_port = nsplane_packet::FiveTuple {
        src_port: 444,
        ..tuple
    };
    assert_eq!(gate.find_flow_in(&id, PEER, wrong_port), None);
}
