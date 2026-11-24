# 20261124-1634-handshake-format-order Order handshake re-arms by successful formatting

- **status**: in_progress
- **priority**: P1
- **owner**: first-contact-review
- **createdAt**: 2026-11-24 16:34

## Description

Stamp successful initiations at formatting, define refusal precedence, and
document permit binding across transport replacement.

## ActiveForm

Verifying and correcting handshake initiation ordering.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

See the [implementation plan](../plan/20261124-1634-handshake-format-order.md).

The RED runs observed an extra initiation for a confirmation captured inside the outbound
filter and the exhausted-budget decision on an equally timed retry. GREEN covers synchronous
and deferred batches, release of the budget for a later confirmation, and equality at
a sampled format timestamp.
