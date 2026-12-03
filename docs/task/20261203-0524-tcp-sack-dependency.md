# 20261203-0524-tcp-sack-dependency Ship TCP window tuning with selective recovery

- **status**: completed
- **priority**: P1
- **owner**: tcp-sack-dependency
- **createdAt**: 2026-12-03 05:24 UTC
- **relatedPlan**: [20261203-0524-tcp-sack-dependency](../plan/20261203-0524-tcp-sack-dependency.md)

## Description

Pin the smoltcp fork tag that carries window tuning together with selective recovery and
publish the netstack tuning with it.

## ActiveForm

Switching the fork source and tag, and requalifying throughput on the final head.

## Dependencies

- **blocked by**: 20261202-1654-tcp-tuning-performance
- **blocks**: the 0.25.0-rc.7 release

## Notes

- complete: `nsplane-netstack` uses fork tag `v0.14.0-nsplane.15` from the private fork
  repository; `deny.toml` allows that source. Netstack tests pass unchanged.
- observation (measured on `.14`): with the default fixed buffers (512 segments) and no pacing, a 20 Mbit/s
  path with a 64-packet tail-drop queue went from 0.73 to 11.99 Mbit/s with SACK. With a
  150 KiB queue, the same buffers reached 0.28 Mbit/s without SACK and 0.09 Mbit/s with
  it, paced or not. Such paths need a window below the queue or auto-tuning.
