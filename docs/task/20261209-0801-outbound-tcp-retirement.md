# 20261209-0801-outbound-tcp-retirement Exact close and retirement of outbound TCP gate flows

- **status**: completed
- **priority**: P2
- **owner**: eleven/outbound-tcp-retirement
- **createdAt**: 2026-12-09 08:01

## Description

Issue #23: `FlowGate` can identify, close and retire an inbound TCP flow exactly, but an
outbound (locally opened) TCP flow has no identity. An owner that stops a flow without a FIN
or RST crossing the gate (local abort, permit revocation, carrier or relay custody loss, a
lost final segment) leaves the entry at the 2 h open-TCP lifetime, and a full per-peer table
fails closed. Add the outbound identity, exact close reporting and exact retirement for TCP,
following the maintainer review of the issue. UDP is deferred.

## ActiveForm

Adding exact outbound TCP close and retirement to the flow gate

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Base: nsplane main `a0aa3bf`. The review was made against `a9e6e906`. Main has moved, but
`crates/nsplane-acl` is unchanged since then.

### Step 0: answers to the review questions

The answers were checked read-only against ns main `4828a4a03`, which contains the reviewed
`d0fe5e1a`. The load-test build `848d88ce0` is an ancestor. Between `848d88ce0` and main,
nothing changed in the consumer gate code (the membership filters, the node Service route,
`service_admission`). The nsplane pin moved from `d611da7` to `a9e6e906` with no
`nsplane-acl` change.

1. **Egress path, limits and trace.** The maintainer is right about the code. The Egress test
   (client ns -> nsgw Egress gateway as the publisher peer -> backend ns) used the ordinary
   consumer Service route (`ConsumerRoute` / `ConsumerStack`). Its refusals were logged by the
   ordinary opening projection and by the ordinary `output_policy` opening failure. The proxy
   variant also sends through `ConsumerRoute::send` / `receive`. No Egress path checks only
   the opening.
   - On that route, outbound data, FIN and RST go through `send_packet` ->
     `AccountGate::service_packet` -> `evaluate_outbound_in`.
   - Inbound replies, FIN and RST included, go through the dispatcher's consumer branch ->
     `allows_policy` -> `service_packet` -> `evaluate_inbound_in_with_tcp_flow`.
   - Both directions use the same per-Network entry, scope, peer and direction-neutral key as
     the opening check.
   - The gate issues an identity only to an inbound initial SYN, so consumer flows carry none,
     and `established` records their close from the packet flags (30 s closed tail).

   The gate ran with the default limits: 16,384 flows in all, 2,048 per peer, 2 h for open TCP.
   The task doc of the ns branch `fix/consumer-gate-tcp-close` has no trace showing both
   terminal directions reaching the same entry. Its root-cause claim that `select_with` and
   replies do not touch the gate is contradicted by the code. As the review notes, 2,051 is a
   cumulative count of successful connections, not simultaneous occupancy. The quiet-period
   rows show no gate refusals, and the doc itself records 2,048 `flow_ended` at the gateway.

   **ns PR #2091** (`fix/consumer-gate-tcp-close`, merge base `d0fe5e1a`, merges cleanly) adds
   a `consumer_tcp_close` hook that evaluates each FIN and RST through the same gate a second
   time. On main this is redundant: no new lifetime is covered, and every FIN and RST costs an
   extra clone and lookup. It does no harm, because close flags OR together and the deadline
   takes the minimum. Its tests call the hook directly and would also pass without it.
   Recommendation: do not merge #2091 as a fix. The load-test ceiling needs a reproduction on
   unpatched main with the original protocol, and a per-entry trace, before it is attributed
   to the gate.
2. **Immediate release after fencing.** Yes, for both clean teardown and abandonment. One
   operation, `retire_outbound_tcp`, releases at once whatever the close progress. The owner
   calls it only after it has drained or permanently fenced every output of the lifetime
   (queued SYN, final ACK or RST). Late packets of the old lifetime are then denied as
   `ReverseNewFlow`, and a late SYN is re-authorized as a new flow. A separate `abandon`
   variant would differ only in name, so there is none.
3. **Close reporting with retirement.** Ship `close_outbound_tcp` together with retirement.
   It is cheap and mirrors the inbound API. The consumer has no trusted close-evidence hook
   today: it sees its own FIN and RST only as packets, and those already reach the gate. Once
   the consumer requests an identity, packet flags no longer move close progress, so an ns
   adopter must always end an identified lifetime with `retire_outbound_tcp`, or with close
   reports from its stack. Otherwise the entry keeps the open lifetime. ns can adopt
   retirement first and add close reports later.
4. **Owner end on permanent carrier or relay custody loss.** ns main has no dedicated owner
   deadline for this case. A packet without an output path is dropped silently and a
   confirmed packet fails with `NotConnected`. The owner ends on permit cancellation or
   expiry (checked every 100 ms), on the netstack's own retransmission give-up, on the 5 min
   TCP idle limit (`TCP_IDLE_LIMIT`), or on the 10 s connect timeout during the handshake.
   The ns follow-up should name an explicit custody-loss deadline. Whichever event ends the
   `ConsumerStack` owner calls `retire_outbound_tcp`.

### Result

- complete: `evaluate_outbound_in_with_tcp_flow`, `close_outbound_tcp` and
  `retire_outbound_tcp` follow the review. The gate tests cover issuance and `None` cases,
  immediate release with one slot, mismatches, expiry, replacement, close
  equivalence with packet observation, republication, the downgrade, the global limit
  across peers, and both orders of retirement against evaluation. A threaded race of
  owners, stale owners and a publishing writer leaves no counted ghost entry. The
  workspace Clippy gate, fmt, the docs, terms and typos checks, the MSRV check and the
  crate tests pass.

### PR review rework

The PR review found that one lifetime could hand its identity to two callers. An untracked
flow was adopted by a later identity-requesting SYN, every further SYN on the key received
the same identity, and the race test accepted owners sharing an identity.

- Rule chosen (no adoption): only the evaluation whose SYN creates the outbound lifetime
  receives its identity. A later SYN matching the live lifetime reports `None` and leaves
  the identity unchanged, whoever sends it and with any sequence number, the owner's
  retransmission included; the owner keeps the identity from the creating call. An
  untracked live flow is never adopted and keeps closing on packet flags. An owner proof by
  initial sequence number was rejected: a sequence number is not a secret between local
  callers, and the owner already holds the identity, so the gate needs no extra per-flow
  state. Inbound issuance is unchanged.
- Tests: a second caller with any sequence number neither obtains nor uses the owner's
  identity. No adoption of an untracked flow. The race test gives each owner its own
  sequence numbers, requires every owner to retire its own lifetime, checks that no identity
  reached two owners, and asserts counters showing that publications landed inside owner
  windows, that SYNs contended for another owner's lifetime, and that stale calls were
  refused. A lock-guarded manual clock expires the untracked flows opened while observing.
  New cases cover exact IPv6 retirement and denial after a re-upgrade from Observe to
  Enforce without the grant.
- Later fragments: retirement releases the flow, not a remembered first fragment. Later
  fragments of a datagram admitted before retirement pass until the fragment entry expires.
  This is documented on `retire_outbound_tcp` and in the reference, and covered by a test.

### ns follow-up (out of scope here)

- Capture the identity at the first stateful check; only the creating evaluation returns it. The opening path
  (`consumer_opening_policy` / `perform_consumer_write`) can create gate state before the
  carrier write (readiness preflight, timeout, cancellation, backpressure), so the first
  check must use `evaluate_outbound_in_with_tcp_flow` and keep the id with the flow owner.
- Fence queued openings of a retired owner. In `Route::guarded`, the opening write closure
  runs before `flow.perform_opening`, so a queued SYN of a retired permit whose route is
  still live can recreate gate state. Retire under the same publication fence, and check
  the owner's liveness before the gate evaluation.
- Call `retire_outbound_tcp` from every owner end (permit revocation, stack drop, local
  abort, idle limit, custody-loss deadline). Report `close_outbound_tcp` once the stack
  exposes trusted close evidence.
- Bump the nsplane dependency after release.
