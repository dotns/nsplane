# 20261202-1547-tcp-window-autotuning Tune TCP socket buffers on demand

- **status**: completed
- **createdAt**: 2026-12-02 15:47 UTC
- **approvedAt**: 2026-12-02
- **relatedTask**: 20261202-1547-tcp-window-autotuning

## Context

A fixed 64 KiB socket buffer permits about 6.5 Mbit/s at 80 ms RTT. Allocating based
on peak path bandwidth would multiply memory use by the concurrent socket count.

## Proposal

Sample application receive progress once per measured RTT. Grow receive storage for
a draining connection and send storage for a backlogged writer based on congestion
window. Derive the receive scale from the configured maximum before the handshake.
Bound both rings together on each stack, and size the packet channels for that budget.

## Risks

Preserve unread segments during ring growth, including out-of-order bytes. Count
handshake sockets in the budget. Verify scaled-window and fixed-mode behavior, and
measure the separate goodput cost of packet loss.

## Scope

The netstack configuration and driver, socket resizing in the TCP dependency, and
in-process qualification. Selective loss recovery and Service adoption follow separately.

## Alternatives

Fixed peak buffers charge every connection for the largest configured path.

## Verification

At 80 ms RTT, fixed 64 KiB rings yielded 6.55 Mbit/s and tuned rings yielded
197.08 Mbit/s without loss. The receive ring stayed at 64 KiB for a stopped
reader, and four streams saturated but stayed within a 640 KiB per-stack
budget. With warm windows, 0.5% and 1% packet loss yielded 8.78 and 10.60
Mbit/s for the seeded traces. Both feature runs and both Clippy gates passed.
