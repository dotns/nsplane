# 20261202-1654-tcp-tuning-performance Qualify TCP tuning startup and receive reclaim

- **status**: completed
- **priority**: P1
- **owner**: tcp-tuning-performance
- **createdAt**: 2026-12-02 16:54 UTC
- **relatedPlan**: [20261202-1654-tcp-tuning-performance](../plan/20261202-1654-tcp-tuning-performance.md)

## Description

Close the performance findings for sender startup and receiver ring retention.

## ActiveForm

Qualifying short transfers, jitter, and ring reclaim on a live connection.

## Dependencies

- **blocked by**: companion TCP socket changes
- **blocks**: publishing the staged TCP dependency

## Notes

The approved rework extends both existing branches before publication.

- complete: Startup beats both fixed controls at 1 MB. Moderately paced receive traffic remains at the initial size or returns to it after a bulk phase. Tail-drop goodput exceeds the previous tuned result.
