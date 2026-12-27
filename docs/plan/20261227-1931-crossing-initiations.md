# 20261227-1931-crossing-initiations Keep the open initiation when handshakes cross

- **status**: completed
- **createdAt**: 2026-12-27 19:31
- **approvedAt**: 2026-12-27 19:31
- **relatedTask**: 20261227-1931-crossing-initiations

## Context

Answering an initiation moves the tunnel's own open initiation to `previous` and leaves
the handshake state empty. The guard against a second initiation and the retry timer look
at that state alone. A local packet before the session is confirmed therefore starts
another handshake, which drops the open initiation, and the response to it is refused.
The peer does the same, and the new initiations cross again.

The loop ends only by accident: a responder session that lands in the slot of the current
session (slot 0 in a new tunnel) is used before it is confirmed. With an odd number of
earlier initiations the responder sessions only take odd slots.

## Proposal

Track the handshake attempt in the timers. It starts with an initiation and ends when a
response to one arrives, when the initiator confirms the session this side answered with,
or when the tunnel expires. While it is open:

- a packet without a session is queued and starts no other initiation;
- the initiation is retried after `REKEY_TIMEOUT` plus jitter, also after the peer's
  initiation was answered;
- the retries belong to the same attempt, so `REKEY_ATTEMPT_TIME` ends them.

The kernel implementation behaves the same way: its retransmit timer runs until the
handshake completes, whichever side completes it.

Alternative: a condition on `previous` and the age of the initiation in the guard, and one
on the queue in the timer. Rejected: `previous` can outlive its attempt, and the retry
would still count as a new attempt.

## Risks

A pair whose response is lost waits for the retry timer instead of the next local packet.
Forced initiations are not limited.

## Scope

nsplane-noise timers and the initiation guard, regression tests in nsplane-noise and
nsplane-core, reference documentation and the changelog.

## Annotations

Approved with the task: fix on a branch, no push or release.
