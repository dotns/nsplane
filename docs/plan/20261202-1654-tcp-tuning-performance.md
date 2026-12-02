# 20261202-1654-tcp-tuning-performance Qualify TCP tuning startup and receive reclaim

- **status**: completed
- **createdAt**: 2026-12-02 16:54 UTC
- **approvedAt**: 2026-12-02 16:54 UTC
- **relatedTask**: 20261202-1654-tcp-tuning-performance

## Context

The independent pacing ramp suppresses startup goodput. A high receive-credit
RTT sample can overstate BDP, while replenishing the entire receive window
prevents capacity reclaim on a live socket.

## Proposal

Pace from the congestion window and use multiple RTT samples to qualify
startup queueing. Filter receive-credit samples and cap future grants
during reclaim so the peer can spend outstanding credit first.

## Risks

Early pacing changes must preserve tail-drop goodput. Receive reclaim must
keep sequence space usable while previously granted credit is outstanding.

## Scope

The TCP dependency and netstack tuning. Packet queues retain their documented
per-stack bounds. Publish no refs and reuse the staged dependency tag.

## Alternatives

The separate geometric pacing ramp favors steady-state results over short flows.

## Verification

At 80 ms RTT, the first 1 MB took 1.012 s tuned against 1.640 s fixed,
and 1.251 s against 2.088 s with jitter. No-loss goodput was 187.61 Mbit/s
and tail-drop goodput was 19.14 Mbit/s. The six seeded loss tests beat their
fixed controls.

The 5 Mbit/s receive-only case stayed at 64 KiB for 60 simulated seconds.
A second open connection reclaimed its grown receive ring to 64 KiB after
its traffic slowed. The fork tests cover startup jitter and old receive
credit, and both zero-retry workspace dependency suites passed.
