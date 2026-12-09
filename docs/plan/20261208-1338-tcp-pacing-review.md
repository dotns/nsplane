# 20261208-1338-tcp-pacing-review Preserve paced send fairness and RTT freshness

- **status**: completed
- **createdAt**: 2026-12-08 13:38
- **approvedAt**: 2026-12-08 13:38
- **relatedTask**: 20261208-1338-tcp-pacing-review

## Context

A paced batch can use all device tokens before a later socket is visited.
The precise ACK RTT has no freshness bound and ignores validated probe RTT
updates.

## Proposal

Resume socket scans at the stalled socket, or after it if it already sent
during that scan. Keep the existing poll delay. Track precise RTT freshness
over the current retransmission timeout, account for validated probe RTT
evidence, and use individually paced sends with the conservative estimate
when precise evidence has expired.

## Risks

The resume position needs to handle socket removal and empty storage.
Recovery RTT samples must keep their existing ambiguity rules.

## Scope

Local fork scheduling, pacing RTT handling, and deterministic regressions.

## Alternatives

A full first pass before batching adds another socket traversal to ready
egress. A separate socket-local cap does not guarantee fairness on an
arbitrary device.

## Annotations

The follow-up authorizes implementation of both review fixes.

## Verification

The two-socket case served the later SYN on the first replenished token.
The idle and late-probe cases restored individual deadlines until clean ACK
feedback. The fork library and netstack suites passed. Memory medians met
the throughput and CPU thresholds at 0% and 0.1% loss. The five direct
Egress pairs retained 97.9% of unpaced goodput with 0.9% higher CPU per
delivered Gbit. The 40 ms relay model retained the pacing benefit.
