# 20261202-1620-tcp-window-review Qualify TCP tuning for shared deployment

- **status**: completed
- **createdAt**: 2026-12-02 16:20 UTC
- **approvedAt**: 2026-12-02 16:20 UTC
- **relatedTask**: 20261202-1620-tcp-window-review

## Context

Scaled window rounding can advertise past a full ring. Ingress gated on output
room can deadlock matching carriers. Service stacks need a shared budget and
an RTT signal from receive-only traffic.

## Proposal

Bound rounding by free space and intake independently of egress. Measure the
round trip from new receive credit to data that uses it. Account for ring
allocations across stacks with separate admission headroom, reclaim idle
capacity where the wire permits it, and derive packet queues from the
per-direction maximum. Compare fixed and tuned goodput over seeded loss and
a tail-drop queue.

## Risks

A receive ring must honor credit already sent to its peer. Sender-side recovery
still has to cope with multiple losses without selective retransmission.

## Scope

Netstack and its TCP dependency. Service adoption and host deployment are separate.

## Alternatives

The old per-stack-only budget cannot bound one-stack-per-flow workloads.

## Verification

The grown receiver advertises zero when it runs out of space and starts
acknowledging new bytes within 392 ms after reading resumes. Receive-only
RTT feedback supports growth after a delayed handshake and after a live
path delay change. Both stacks make TCP and UDP progress through the blocking
carrier. A shared admission reserve admits two new sockets under growth
pressure. Idle send capacity is returned while the connection remains open.

At 80 ms RTT, no-loss goodput was 6.55 Mbit/s fixed and 217.35 Mbit/s tuned.
All six seeded loss comparisons and the rate-limited tail-drop comparison
beat their fixed controls. Both feature runs and both Clippy gates passed.
