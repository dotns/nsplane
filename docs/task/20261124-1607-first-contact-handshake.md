# 20261124-1607-first-contact-handshake Authorize and re-arm first-contact handshakes

- **status**: completed
- **priority**: P1
- **owner**: first-contact
- **createdAt**: 2026-11-24 16:07

## Description

Add an authenticated initiation reply decision and an owner-serialized, one-shot
re-arm with tagged output. Keep existing path policy and force-handshake calls compatible.

## ActiveForm

Implementing authenticated handshake routing and conditional re-arm.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

See the [implementation plan](../plan/20261124-1607-first-contact-handshake.md).

The focused RED run failed refusal, tagged routing and conditional admission while
the default roaming case passed. The focused GREEN run passed all seven core cases.

- complete: The workspace gate passed, with 2,793 Nextest cases passing and 38 skipped. The gateway workspace compiled against the candidate with a temporary path patch.
