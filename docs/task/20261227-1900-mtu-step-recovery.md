# 20261227-1900-mtu-step-recovery Repair losses of the data resent for a new path MTU

- **status**: in progress
- **priority**: P3
- **owner**: roy
- **createdAt**: 2026-12-27 19:00

## Description

A TCP flow of `nsplane-netstack` crawled for seconds after the path MTU dropped in
mid-flow (reported from a downstream fault check, 32 MiB at 50 Mbit/s with a 20 ms round
trip, 1500 to 1280 after 2 s).

## Cause

A trace of every packet at the sender's carrier across the step, IPv6, times from the first
datagram refused as too big:

| Time | Sender |
| --- | --- |
| 0 to 4 ms | `reduce_mss` applies; the whole flight (about 690 KB) is resent in 1,220-byte segments |
| 0 to 4 ms | 11 of those segments, each 1,280 bytes as a packet and small enough, fail with `EMSGSIZE` and are lost |
| 0.24 to 0.34 s | the remote holds about 700 KB above the first hole and reports it by SACK |
| 0.48 to 6.0 s | one segment resent every 0.3 to 0.36 s (the probe timeout), nothing else to repair the holes |
| 6.1 s | an ACK passes the old SND.NXT; full rate |

- The flight is resent at once in the new size, as documented. The crawl is the repair of
  losses among the resent segments: `reduce_mss` sets `recover = SND.NXT`, and no
  recovery, selective recovery included, starts while `recover` is set.
- The losses come from the harness's carrier: each ICMP message for an old, too large
  datagram leaves an error on the UDP socket, and the next `send` returns it whatever its
  own size. Any other loss in that window has the same effect.

## Fix

smoltcp fork, branch `fix/mtu-step-recovery` on `v0.14.0-nsplane.16`, commit
`664be0c16f4fa889c36bd32cefda0fa71a6beaab`: a loss the scoreboard shows in the resent data
starts selective recovery after one smoothed RTT. Regression test
`test_reduce_mss_repairs_losses_of_the_resent_data_by_sack`.

| Time to complete | Before, 3 runs | After, 3 runs | Linux kernel |
| --- | --- | --- | --- |
| IPv4 | 7.25, 10.19, 8.21 s | 6.11, 6.12, 6.11 s | 5.84 s |
| IPv6 | 12.33, 12.53, 12.04 s | 6.29, 6.33, 6.32 s | 5.93 s |

The remaining 0.3 to 0.4 s is mostly the wait of one RTT (about 115 ms with the queue)
before a hole counts as lost, and the drained queue that follows it.

## Remaining

- Tag the fork commit, move the tag in `crates/nsplane-netstack/Cargo.toml` and
  `Cargo.lock`, add the `CHANGELOG.md` entry and the tag's record in the ADR
  `2026-10-03-smoltcp-fork`. The owner decides the release.
- Not changed: a remote without SACK, and losses among the data resent after a
  retransmission timeout, are still repaired by probes.
