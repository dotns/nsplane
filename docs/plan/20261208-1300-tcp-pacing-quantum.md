# 20261208-1300-tcp-pacing-quantum Improve high-rate TCP pacing

- **status**: completed
- **createdAt**: 2026-12-08 13:04
- **approvedAt**: 2026-12-08 13:05
- **relatedTask**: 20261208-1300-tcp-pacing-quantum

## Context

The fixed-buffer sender paces new data by congestion window and RTT. The
driver feeds a combined socket deadline into a millisecond-resolution timer,
and each egress scan visits a TCP socket once. A 128 MiB in-memory pilot at
0.1% link loss delivered 316 Mbit/s with pacing and 9,034 Mbit/s without it.
On the sending stack, 2,775 completed short sleeps requested 20 microseconds
on average and took 1,095 microseconds. Egress backpressure counters were zero.

## Proposal

Maintain a microsecond ACK RTT estimate for pacing. Use the ACK clock when
one congestion window fits within the 1 ms timer quantum. At higher RTT,
when four or more MSS fit in a quantum at the current pacing rate, round
eligibility to the start of a quantum and dispatch its eligible packets
at one timestamp. Limit the burst per socket and expire unused credit
from earlier quanta.

The fork owns the pacing schedule and dispatch. The application continues
to use the same driver callback with the local dependency override during
verification.

## Risks

An oversized burst can consume a shallow policing bucket. A stalled device
or limited receiver window must still stop transmission immediately.
Selective recovery must continue to use its existing send budget.

## Scope

Fixed-buffer TCP pacing, fork dispatch, and deterministic regression tests.

## Alternatives

Keep individual sleeps or use more precise operating-system timers. Neither
would batch eligible sends, and the latter would add platform integration.

## Annotations

The owner authorized the local implementation and verification in the request.

## Verification

The fixed sender retained at least 92% of unpaced throughput and used at
most 7% more CPU per delivered bit in the in-memory trials. It recovered
the Egress direct floor and delivered 15.19 Mbit/s through the 20 Mbit/s
ingress policer at 40 ms. The deterministic pacing tests failed on the
original implementation and passed with the fork patch.
