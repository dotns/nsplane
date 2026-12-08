# 20261208-0448-fixed-ring-tcp-pacing Expose fixed-ring TCP pacing

- **status**: completed
- **priority**: P1
- **owner**: local-validation
- **createdAt**: 2026-12-08 04:48

## Description

Add a default-off TCP pacing flag to stack configuration and pass its effective value to the shared socket factory. Keep autotuned sockets paced. Exercise the wire behavior for passive and active handshakes, pending writes and control traffic.

## Notes

- complete: Formatting, changed-crate Clippy, and the full netstack and end-to-end test suites passed.
