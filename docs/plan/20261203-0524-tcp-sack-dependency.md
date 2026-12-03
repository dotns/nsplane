# 20261203-0524-tcp-sack-dependency Ship TCP window tuning with selective recovery

- **status**: completed
- **createdAt**: 2026-12-03 05:24 UTC
- **approvedAt**: 2026-12-03 05:24 UTC
- **relatedTask**: 20261203-0524-tcp-sack-dependency

## Context

Window auto-tuning depends on the fork's paced startup and receive RTT work. The tuned
windows lose throughput under burst loss without selective recovery, so the tuning tag
alone must not ship.

## Proposal

Move `nsplane-netstack` to fork tag `v0.14.0-nsplane.15`, which carries the reviewed
tuning commits, SACK recovery with the pacing deferral, and the reviewed recovery
follow-ups: undo of needless recovery with a bounded reordering wait, proportional rate
reduction, Nagle and FIN handling in recovery. Fetch the fork from its private
repository and allow that git source in `deny.toml`. Keep pacing on for tuned sockets, as
measured in the reviewed evidence.

## Risks

SACK is negotiated by every socket, including those with fixed buffers, which run
without pacing. Builds and consumers need read access to the private fork.

## Scope

The dependency source, tag, lockfile, source policy and documentation. No netstack code
changes.

## Alternatives

Enabling pacing for fixed-buffer sockets as well. A comparison with the default fixed
buffers did not show a consistent gain, so the reviewed configuration is kept.

## Verification

The full repository gate on the final head, and the window tuning and selective recovery
throughput harness compared with the reviewed results.
