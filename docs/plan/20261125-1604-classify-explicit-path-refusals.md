# 20261125-1604-classify-explicit-path-refusals Classify explicit-path send failures

- **status**: completed
- **createdAt**: 2026-11-25 16:04
- **approvedAt**: 2026-11-25 16:04
- **relatedTask**: 20261125-1604-classify-explicit-path-refusals

## Context

Local resource pressure and path-specific socket refusals share the same explicit-path disposition.

## Implementation

Classify permission and reachability errors at transport completion. Report their timestamp and sealing session on explicit-path receipts. Preserve the existing tracked-packet and drop reasons.

## Verification

Drive explicit-path sends through inline and queued transports with permission and buffer exhaustion errors. Run engine tests and quality checks.
