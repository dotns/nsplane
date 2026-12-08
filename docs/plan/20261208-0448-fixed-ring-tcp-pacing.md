# 20261208-0448-fixed-ring-tcp-pacing Expose fixed-ring TCP pacing

- **status**: completed
- **createdAt**: 2026-12-08 04:48
- **approvedAt**: 2026-12-08 04:48
- **relatedTask**: 20261208-0448-fixed-ring-tcp-pacing

## Context

Listener and active-connect sockets share the factory that currently enables pacing together with TCP window autotuning.

## Proposal

Add a default-off TCP pacing flag to stack configuration and pass its effective value to the shared socket factory. Keep autotuned sockets paced. Exercise the wire behavior for passive and active handshakes, pending writes and control traffic.

## Risks

Pacing can defer new data to a later driver wake. Check that ACK output and egress progress continue during that wait.

## Scope

Stack configuration, socket construction, and regression tests. Keep the existing congestion controller, rings, MSS, and recovery policy.

## Annotations

The implementation request authorizes local work within the approved design.
