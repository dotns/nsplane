# 20261208-1300-tcp-pacing-quantum Improve high-rate TCP pacing

- **status**: completed
- **priority**: P1
- **owner**: tcp-pacing
- **createdAt**: 2026-12-08 13:00

## Description

Measure fixed-buffer TCP pacing at high rate, isolate the sender cost, and validate a local fix against the low-rate policer.

## ActiveForm

Measuring and improving high-rate TCP pacing

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

The investigation starts at the fixed-buffer pacing merge.

The pilot recorded short sleeps averaging 20 microseconds requested and 1,095 microseconds actual at 0.1% loss, with zero egress-full events.

The fork tracks microsecond ACK RTT for pacing and coalesces eligible sends within a millisecond. Verification uses a local dependency override.

- complete: The fork patch passed the throughput and CPU floors and retained the policed-path gain.
