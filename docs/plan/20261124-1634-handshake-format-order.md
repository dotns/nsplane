# 20261124-1634-handshake-format-order Order handshake re-arms by successful formatting

- **status**: implementing
- **createdAt**: 2026-11-24 16:34
- **approvedAt**: 2026-11-24 16:34
- **relatedTask**: 20261124-1634-handshake-format-order

## Context

The engine samples batch time before outbound filters or cryptographic formatting.
A confirmation observed within that interval can pass the re-arm check against
an initiation that was actually formatted afterward.

## Proposal

Read the engine clock at successful initiation formatting, before routing the
result or completing a deferred job. Retain the supplied time for standalone
core callers. Prefer a superseded confirmation over an exhausted budget when
both apply. Describe how a queued tag is revalidated on a replacement transport.

## Risks

All formatting paths must use the same clock domain. An equal timestamp is
superseded. The re-arm budget and existing timer scheduling retain their lifecycle.

## Scope

Core timestamp recording, engine clock wiring, focused regression tests and
the associated API and transport documentation.

## Annotations

The review follow-up was approved with all three findings in scope.
