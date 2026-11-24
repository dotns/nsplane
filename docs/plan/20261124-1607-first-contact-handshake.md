# 20261124-1607-first-contact-handshake Authorize and re-arm first-contact handshakes

- **status**: implementing
- **createdAt**: 2026-11-24 16:07
- **approvedAt**: 2026-11-24 16:07
- **relatedTask**: 20261124-1607-first-contact-handshake

## Context

The core discards the initiation's buffer metadata before authentication. Selecting no
reply path permits current-path fallback. An unconditional force command races both
normal retries and other route changes when its caller inspects the peer separately.

## Proposal

Expose the ingress path and opaque tag after initiation authentication and replay
validation, before any responder state or roaming is changed. Permit the existing
routing, a tagged explicit egress, or a counted refusal.

Compare a monotonic confirmation time with the newest formatted initiation in the
engine. Consume one re-arm per pending contact. Clear that state on session completion
or the tunnel giving up. Keep peer IDs scoped to the existing engine and preserve
the stored path when using an explicit egress.

## Risks

The persistent and deferred paths must record the same initiation order. A refusal
must leave replay and session state intact. Both control messages must carry their
explicit tag without setting a tracked-send receipt.

## Scope

Noise, the core, the engine facade, focused regression tests, reference documentation
and release metadata. Verify the workspace gate and the gateway workspace build.

## Annotations

Option A approved on 2026-11-24.
