# 20261202-1547-tcp-window-autotuning Tune TCP socket buffers on demand

- **status**: completed
- **priority**: P1
- **owner**: tcp-window-delivery
- **createdAt**: 2026-12-02 15:47 UTC
- **relatedPlan**: [20261202-1547-tcp-window-autotuning](../plan/20261202-1547-tcp-window-autotuning.md)

## Description

Measure the fixed-window bottleneck and provide opt-in window tuning for delayed paths.

## ActiveForm

Implementing and qualifying budgeted TCP socket growth.

## Dependencies

- **blocked by**: TCP socket resize support
- **blocks**: Service stack adoption

## Notes

The owner approved Stage A implementation. Qualification uses two local stacks with an
80 ms round trip, a stopped reader, concurrent flows, and two seeded loss rates.

- complete: Qualified at 80 ms RTT. The fixed control measured 6.55 Mbit/s and auto-tuning measured 197.08 Mbit/s. Receive and send rings reached 2.5 MB on draining flows, the stopped reader held 128 KiB total, and four streams stayed within 640 KiB per stack. Both zero-retry feature runs passed.
