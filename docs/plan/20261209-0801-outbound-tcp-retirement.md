# 20261209-0801-outbound-tcp-retirement Exact close and retirement of outbound TCP gate flows

- **status**: completed
- **createdAt**: 2026-12-09 08:01
- **approvedAt**: 2026-12-09 08:01
- **relatedTask**: 20261209-0801-outbound-tcp-retirement

## Context

The flow gate identifies only inbound TCP flows. An outbound flow whose owner stops
without a FIN or RST crossing the gate keeps the 2 h open lifetime, and a full per-peer
table denies new flows with `StateCapacity`. The issue's maintainer review accepted an
outbound identity for TCP only.

## Proposal

- Issue the identity from `evaluate_outbound_in_with_tcp_flow`, through the shared
  identity slot, only for an enforced allow of an unfragmented SYN without ACK, FIN or
  RST that creates the lifetime, inside the shard critical section of the insertion. A
  later SYN on a live lifetime gets `None`, and an untracked flow is never adopted (PR
  review rework).
- Generalize the exact operation by initiator. `close_outbound_tcp` records close
  evidence by role, and `retire_outbound_tcp` removes the matched flow whatever its
  close progress.
- Outbound owners may act on a downgraded (observe) flow. Inbound keeps its
  enforced-only rule.
- Migration is unchanged. Kept flows keep their identity, and dropped flows release
  their counts.

## Risks

- An owner that requests an identity but never retires it keeps the open lifetime,
  because packet flags no longer close it. This is documented on the API.
- SYN+FIN or SYN+RST keeps its ordinary decision and gets no identity.

## Scope

`crates/nsplane-acl/src/gate` (decisions, scoped, retirement, state, tests), the
crate reference, the changelogs. Out of scope: UDP, and ns adoption.

## Alternatives

- A separate `abandon_outbound_tcp`. Rejected: it would be identical to
  `retire_outbound_tcp`.
- Dropping identified flows on downgrade. Rejected: a later upgrade would lose the
  owner's handle, while owner cleanup keeps it deterministic.
