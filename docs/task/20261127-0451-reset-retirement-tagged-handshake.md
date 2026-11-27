# 20261127-0451-reset-retirement-tagged-handshake Retire reset flows and tag forced handshakes

- **status**: completed
- **priority**: P1
- **owner**: flow-and-handshake-apis
- **createdAt**: 2026-11-27 04:51

## Description

Expose exact retirement of an inbound TCP lifetime with reset evidence.
Carry optional caller metadata on an explicit forced handshake initiation
through transport admission.

## ActiveForm

Implement the two approved APIs and verify the existing and new behaviors.

## Dependencies

- **blocked by**: none
- **blocks**: none

## Notes

[Implementation plan](../plan/20261127-0451-reset-retirement-tagged-handshake.md).

## Verification

The new tests require the new entry points and pass with their
implementations. Five focused tests passed. They cover exact reset
retirement, same-tuple renewal, the unchanged reset tail and FIN path,
tagged forced handshakes and the existing reply and re-arm metadata
path. The workspace gate passed with 2,809 tests passed and 38
configured skips. Documentation examples and checks also passed.
