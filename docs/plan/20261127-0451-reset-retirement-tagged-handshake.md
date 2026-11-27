# 20261127-0451-reset-retirement-tagged-handshake Retire reset flows and tag forced handshakes

- **status**: in-progress
- **createdAt**: 2026-11-27 04:51
- **approvedAt**: 2026-11-27
- **relatedTask**: 20261127-0451-reset-retirement-tagged-handshake

## Context

A reset leaves an inbound TCP authorization in the short closing tail.
The caller that owns the connection needs to retire that exact lifetime
once it has fenced old output and proved stack retirement. Forced
explicit-path handshake initiations need the same opaque transport
metadata available for explicit replies and first-contact re-arms.

## Implementation

Add an exact reset retirement operation to the flow gate. Require live
enforced inbound TCP state, the selected scope, peer and tuple, the
current flow ID and recorded reset evidence. Apply current policy to
subsequent SYNs. Keep automatic expiry and FIN retirement behavior.

Add a forced initiation method on the core and engine handle accepting
the existing explicit handshake egress. Use the existing formatting and
transmit path. Existing force-on-path calls supply an empty tag. The
egress is specific to that initiation. The configured peer path, current
sending session and retry behavior follow the existing force operation.
The tag stays in local packet metadata and the wire frame stays unchanged.

## Verification

Exercise exact reset scoping, wrong flow IDs, marked and unmarked flows,
same-tuple reallocation and the ordinary reset tail. Check forced
initiations at transport admission during first contact and while a
sending session exists. Compare path, session and datagram framing with
the path-only API. Run the workspace gate in the approved window.
