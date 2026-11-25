# 20261125-1604-classify-explicit-path-refusals Classify explicit-path send failures

- **status**: completed
- **priority**: P1
- **owner**: direct-path/5qn07bus
- **createdAt**: 2026-11-25 16:04

## Description

Local resource pressure and path-specific socket refusals share the same explicit-path disposition.

## ActiveForm

Classify permission and reachability errors at transport completion. Report their timestamp and sealing session on explicit-path receipts. Preserve the existing tracked-packet and drop reasons.

## Dependencies

- **blocked by**: none
- **blocks**: none

## Notes

[Implementation plan](../plan/20261125-1604-classify-explicit-path-refusals.md).

## Verification

The initial receipt test reproduced identical results for permission denial
and buffer exhaustion. The corrected test exercises the inline and queued
transport modes with permission and network reachability errors and buffer
exhaustion. A path refusal carries the observed failure time and the sealing
receiver index. Buffer exhaustion keeps the generic transport error.

Formatting, both engine lint configurations, product terminology and
reference documentation checks passed. All 29 focused transport tests and
2,807 workspace tests passed. The workspace selected 38 configured skips
and used zero retries.
