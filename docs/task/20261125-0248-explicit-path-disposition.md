# 20261125-0248-explicit-path-disposition Report explicit-path transport results

- **status**: completed
- **priority**: P1
- **owner**: explicit-path/r1cwp3tp
- **createdAt**: 2026-11-25 02:48

## Description

A path checker needs a distinct local refusal and transport acceptance result
for a packet sent to a specified peer and endpoint. It also needs the
receiver index of the session that authenticated the response.

## ActiveForm

Qualify explicit-path receipts and authenticated session metadata.

## Dependencies

- **blocked by**: none
- **blocks**: none

## Notes

[Implementation plan](../plan/20261125-0248-explicit-path-disposition.md).

## Verification

The engine gate passed formatting, default-feature and all-feature linting,
and 2,798 workspace tests with 38 skips. The transport tests cover an absent
session, a refusal after sealing, and the acceptance instant after a stalled
transport. The accepted receipt matches the session identity delivered by
the inbound filter with and without crypto workers.
