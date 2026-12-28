# 20261227-2018-answered-session-slot Keep answered sessions out of the sending slot

- **status**: completed
- **createdAt**: 2026-12-27 20:18
- **approvedAt**: 2026-12-27 20:18
- **relatedTask**: 20261227-2018-answered-session-slot

## Context

A tunnel keeps its sessions in a ring of 8, by index modulo 8, and sends on the slot of
`current`. `current` moves to an answered session only once the initiator's first transport
message arrives on it. The answered session was stored at its slot whatever was there, so
one whose index is `current` plus a multiple of 8 was sent on at once.

The WireGuard protocol description requires the responder to wait for that message (key
confirmation) and to queue or use the previous session until then. The kernel
implementation keeps the new session as `next_keypair` for the same reason.

## Proposal

An answered session takes the next index when its own falls into the slot of `current`,
also when that slot is empty. Everything that sends reads that slot, so `has_session`,
`sending_session_index`, `remote_index` and the encapsulate and reserve paths agree without
a change. Sessions this side initiated may still take the slot: they send at once.

Alternative: the previous, current and next roles of the kernel implementation. Rejected
for this fix: it changes the lookup of every received message and the tickets, and the
number of sessions that stay readable.

## Risks

Seven slots instead of eight hold answered sessions, and the 8-bit index wraps after fewer
handshakes (224 answered ones instead of 256).

## Scope

nsplane-noise handshake indices, regression tests, reference documentation and the
changelog. No change of the public API.

## Annotations

Approved with the task: fix on a branch, no push or release.
