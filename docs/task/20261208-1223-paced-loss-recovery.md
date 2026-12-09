# 20261208-1223-paced-loss-recovery Cover paced TCP loss recovery

- **status**: completed
- **priority**: P1
- **owner**: paced-loss-validation
- **createdAt**: 2026-12-08 12:23

## Description

Restore the unpaced heavy-loss tail probe regression test. Exercise paced fixed-buffer
loss recovery with deterministic packet loss and a simulated deadline.

## ActiveForm

Verifying paced TCP loss recovery under deterministic loss.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

The heavy-loss test combined fixed-buffer pacing with the real-time deadline for
unpaced tail loss recovery. Restore the original fixture and use the netstack's
paused-clock, delayed carrier to test paced recovery with an explicit loss
schedule. Check payload integrity and observe pacing and recovery at egress.

- complete: Both affected integration suites passed (21 tests, one ignored) and the delayed-retransmission fault failed the recovery assertion.
