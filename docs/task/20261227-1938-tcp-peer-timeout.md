# 20261227-1938-tcp-peer-timeout Keep idle TCP connections whose peer answers

- **status**: completed
- **priority**: P1
- **owner**: bkd/yslqc9ur
- **createdAt**: 2026-12-27 19:38

## Description

The netstack resets every TCP connection without application bytes for 5 minutes, also when
its peer is alive, and the limit is a constant. Tell a silent peer from a dead one, make the
limits configurable, and make the 20 s connect timeout a setting. Requested by ns.

Acceptance:

- A connection whose peer answers stays open past 5 minutes with the defaults; one whose
  peer is gone is released.
- The docs of `TcpConnection` and of the settings say what ends an idle connection and what
  counts as activity.
- The changelog names the changed default. `just check` passes.

## ActiveForm

Keeping idle TCP connections whose peer answers

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Plan: `docs/plan/20261227-1938-tcp-peer-timeout.md`.

Verification (2026-12-27):

- `just check`, recipe by recipe: all pass, 2862 tests. The two new tests of a live quiet
  peer failed before the change.
- ns fault harness built against this branch. `zero-window-330` completes with every byte in
  334 s (`BrokenPipe` at 300 s before). `zero-window-drop` ends the read with `TimedOut` after
  the sender's process is gone. `syn-burst-5` still fails at 20 s with the default connect
  timeout and connects after 31.0 s with 60 s configured.

- complete: Focused and relevant suites passed.
