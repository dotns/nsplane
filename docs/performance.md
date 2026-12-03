# Performance

How nsplane's performance is measured and the current numbers. Each table states its method
and the run it comes from; a new measurement replaces the row it supersedes. What a component
does is in the [reference](reference/); this page holds only measured results.

## Method

- Host: x86-64, 32 CPUs (two CCDs), the `ai-agent/nstun-dev` image, release or bench
  profile. The host is shared, so every comparison is an interleaved A/B (A, B, A, B) inside
  one `scripts/bench/slot.sh` invocation, and the 1-minute load is recorded with each run.
- `scripts/bench/slot.sh <command>` runs a command on one CCD's physical cores (slot 0: CPUs
  1-7, slot 1: CPUs 8-15) and exports `BENCH_CPUS_A`, `BENCH_CPUS_B` and `BENCH_CPUS`; one A/B
  per invocation, 120 s between invocations.
- Criterion benches report means; the tables give the mean of the rounds, or the range when
  the rounds spread.
- `scripts/bench/wg-compare.sh` runs two tunnel endpoints in containers pinned to
  `BENCH_CPUS_A` / `BENCH_CPUS_B` and measures iperf3 TCP and UDP, ping, and CPU per GB
  (`scripts/bench/README.md`).

```text
scripts/bench/slot.sh scripts/bench/wg-compare.sh
cargo bench -p nsplane-core --bench data_path
cargo bench -p nsplane --bench worker_pool
cargo bench -p nsplane --bench local_graph
cargo bench -p nsplane-acl --bench namespaces
cargo bench -p nsplane-acl --bench gate
cargo bench -p nsplane-nat --bench translate
cargo bench -p nsplane-netstack --bench send_stream
cargo test --release -p nsplane-e2e --test netstack_lossy -- --ignored --nocapture
cargo test --release -p nsplane-e2e --test netstack_buffers -- --ignored --nocapture
cargo test --release -p nsplane-e2e --test latency -- --ignored --nocapture
cargo test --release -p nsplane-e2e --test netstack_held -- --ignored --nocapture
scripts/bench/slot.sh scripts/bench/netem.sh
```

## WireGuard implementations

`wg-compare.sh` at de521e5 (0.14.1), 2026-10-16, CPU sets 1-3 / 4-7, 30 s x 3 repetitions,
medians, MTU 1420, load 1.6-3.7. Throughput is the receiver-side sum; loaded ping runs next
to one saturating TCP stream; CPU s/GB includes iperf3's own CPU.

| Pair (a -> b) | TCP P1 Gbit/s | TCP P4 Gbit/s | UDP loss 1G / 3G % | ping p50 / p99 idle ms | ping p50 / p99 loaded ms | CPU s/GB a / b |
| --- | --- | --- | --- | --- | --- | --- |
| kernel-kernel | 4.73 | 4.65 | 0.00 / 0.02 | 0.591 / 1.310 | 1.340 / 1.630 | 0.08 † / 0.74 † |
| nsplane-nsplane | 11.00 | 11.81 | 0.00 / 0.00 | 0.192 / 0.280 | 2.370 / 4.710 | 0.91 / 0.94 |
| nsplane-nsplane (2 crypto workers) | 14.05 | 14.75 | 0.00 / 0.01 | 0.223 / 0.338 | 2.040 / 4.240 | 1.02 / 1.13 |
| nsplane-nsplane (no offload) | 3.76 | 3.70 | 0.00 / 0.00 | 0.189 / 0.281 | 1.080 / 1.950 | 2.90 / 3.11 |
| nsplane-nsplane (no offload, 2 workers) | 5.41 | 5.52 | 0.00 / 0.02 | 0.210 / 0.342 | 0.891 / 1.840 | 2.52 / 3.26 |
| nsplane-kernel | 7.59 | 7.14 | 0.00 / 0.01 | 0.517 / 1.380 | 3.260 / 5.390 | 1.91 / 0.31 † |
| kernel-nsplane | 7.17 | 7.17 | 0.00 / 0.02 | 0.484 / 1.020 | 2.050 / 5.590 | 0.12 † / 1.63 |
| wireguard-go | 11.08 | 11.06 | 0.01 / 0.11 | 0.227 / 0.342 | 2.190 / 5.710 | 1.38 / 1.55 |
| netstack (user-space) | 8.25 | 10.59 | 0.00 / 0.00 | 0.028 / 0.066 | 0.130 / 0.893 | 1.60 / 1.40 |

† Kernel WireGuard encrypts in kernel threads that are not charged to the container cgroup,
so its side is an undercount. The netstack pair runs the engine and an in-process load
generator (`netstack_bench`) in one process per side, without TUN; its ping columns are 1-byte
TCP request/response round trips.

## Core data path

`cargo bench -p nsplane-core --bench data_path` (0.14.2): one encrypt plus decrypt round trip
through `Core`, criterion means.

| Case | 64 B | 1420 B |
| --- | --- | --- |
| `core_round_trip`, one packet per call | 417.1 ns | 1.22 µs |
| `core_round_trip_batch32`, per batch of 32 | 13.1 µs | 39.2 µs |
| `flows256`, 256 destinations | 430.5 ns | 1.25 µs |
| `two_identities`, two local identities | 421.2 ns | 1.23 µs |

## Handshake dispatch

`data_path`'s handshake group with several local identities (0.14.0): a handshake initiation
is tried against each identity's static key until one matches.

| Case | Time |
| --- | --- |
| initiation, 1 identity | 129.11 µs |
| initiation, 4 identities | 130.14 µs |
| initiation, 16 identities | 132.25 µs |
| no match, 16 identities | 3.10 µs (about 0.2 µs per identity tried) |

## Allowed-IP writes

Writes to a 10,000-entry allowed-IP table (0.14.2), IPv4 / IPv6:

| Operation | IPv4 | IPv6 |
| --- | --- | --- |
| insert plus remove, each its own change | 0.25 µs | 0.31 µs |
| remove by value, per change (either family) | 52 µs | 52 µs |
| drain a peer's networks (10k / 1k peers), per change | 8 µs | 10 µs |
| rebuild of one family | 0.9 ms | 1.5 ms |
| load 10k networks in one change | 1.9 ms | 2.5 ms |
| 10k separate changes | 3.0 ms | 5.5 ms |
| memory per network | ≤ 0.6 KB | ≤ 0.75 KB |

## Crypto worker pool

`cargo bench -p nsplane --bench worker_pool`, 2026-10-03, bench profile with LTO,
multi-threaded runtime, two runs. Hub case: a hub engine with 8 peers on in-memory links
sends 120 packets to every peer while every peer sends 120 to it (1920 packets per
iteration). One-peer case (`worker_pool_one_peer`, 2026-10-05, load below 4.2): the hub
linked to one spoke with as many workers, the same packets per iteration.

| Case | Pool off (0 or 1) | 2 workers | 4 workers |
| --- | --- | --- | --- |
| hub, 64 B | 1.49-1.55 Mpps | 1.64-1.68 Mpps | 1.61-1.64 Mpps |
| hub, 1420 B | 869-906 kpps (9.9-10.3 Gbit/s) | 0.94-1.20 Mpps (10.6-13.6 Gbit/s) | 1.17-1.26 Mpps (13.3-14.3 Gbit/s) |
| one peer, 1420 B | 792 kpps | 1.30 Mpps | 1.41 Mpps |

## Engine latency

`cargo test --release -p nsplane-e2e --test latency`, 2026-10-03: two engines over UDP
loopback with builder defaults, 2000 pings, two runs.

| Case | p50 | p99 | lost pings |
| --- | --- | --- | --- |
| idle | 11.2-11.3 µs | 36.0-40.3 µs | 0 |
| next to a saturating bulk flow | 2.13-2.15 ms | 4.69-5.16 ms | 13-18 |

## Queue depths

High-water marks (`EngineHandle::queue_stats`) with the default capacity of 1024, two
engines linked in process, release, 4-thread runtime, the highest mark of either engine over
three runs (2026-10-02). These runs predate the owner's inline output; without crypto
workers, `transmit`, `deliver` and `recycle` now stay lower while the tasks keep up.

| Load | local | datagrams | deliver | recycle | transmit | backlog | Drops |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Ping-pong, 1300 B, one packet in flight | 1 | 1 | 1 | 1 | 1 | 0 | none |
| UDP paced, 64 x 1300 B per ms, channel link | 64 | 41 | 53 | 64 | 64 | 0 | none |
| UDP paced, 64 x 1300 B per ms, loopback `UdpTransport` | 103 | 43 | 64 | 107 | 107 | 0 | none |
| UDP flood, 100k x 1300 B, channel link | 1024 | 341 | 866 | 1023 | 1024 | 449 | none |
| UDP flood, 100k x 1300 B, loopback `UdpTransport` | 1024 | 120 | 239 | 1013 | 1024 | 280 | none (the kernel drops ~25 %) |
| Netstack TCP, 1 connection, 32 MiB echoed | 668 | 642 | 212 | 247 | 665 | 0 | none |
| Netstack TCP, 4 connections, 32 MiB echoed | 1024 | 1024 | 1024 | 469 | 1024 | 1024 | `DROP_SINK_FULL` in 3 of 6 runs |
| Netstack TCP, 8-16 connections, 32 MiB echoed | 1024 | 1024 | 1024 | 896 | 1024 | 1024 | `DROP_SINK_FULL` in every run |

The command and event queues never passed 1 and 0. With capacity 2048, 8 and 16 netstack
connections ran without a drop; with 512 and 256, 4 connections dropped at the deliver queue.

## Local-side graph

`cargo bench -p nsplane --bench local_graph`, per packet, 1024 packets per iteration,
2026-10-03 (load 10-30).

| Case | 64 B | 1420 B |
| --- | --- | --- |
| `pipe`: send plus `recv_batch`, current-thread runtime | ~68 ns | ~68 ns |
| `pipe` with `PipeSink::alloc` and `recycle` | about +14 ns over plain `pipe` | about +14 ns |
| `pump` pipe to pipe, two spawned tasks | ~146 ns | ~170 ns |

`pump` into a device-like sink, per 1024 packets (slot 0, load 9.3): a sink that returns its
buffers (`send_batch_spent`) 99.40 / 98.37 µs at 64 / 1420 B, against 106.86 / 129.53 µs for
one that drops them.

## ACL

`cargo bench -p nsplane-acl --bench namespaces`, IPv6 TCP ("new flow": the source port
changes with every packet; "established": one five-tuple repeated), 2026-10-07, slot 0,
load 1.0-2.2, mean of three interleaved rounds.

| Scenario | New flow | Established | Outbound |
| --- | --- | --- | --- |
| No namespaces (default policy, 3 rules, not cached) | 50 ns | 50 ns | 82 ns |
| 8 namespaces x 64 members, 4 grants, 16 pinholes: local rule | 172 ns | 51 ns | 100 ns |
| same, through a grant (peer to peer) | 353 ns | 244 ns | |
| same, through an inbound pinhole | 213 ns | | |
| same, outbound-restricted peer (outbound rule) | | | 135 ns |
| Bypass (a namespace accepting everything) | 39 ns | 39 ns | 82 ns |
| Default policy, by-source peer | 74 ns | 73 ns | |
| Stateless options, by-source peer, IPv4 TCP | 53 ns | 52 ns | |
| same, non-first fragment after an accepted first fragment | | 26 ns | |

Re-measured on 0.14.1 (2026-10-15, interleaved A/B, slot.sh): `floor/snapshot` (the engine
snapshot read every packet pays) 3.10 ns, `default/inbound` 44.22 ns, `default/outbound`
74.84 ns, `stateless/inbound_fragment` 27.07 ns.

## Flow gate

`cargo bench -p nsplane-acl --bench gate` on 0.14.1, 2026-10-15, interleaved A/B, slot.sh.

| Case | Time |
| --- | --- |
| `established/gate` | 40.34 ns |
| `established/outbound` | 40.57 ns |
| `established/filter` (`GateFilter` with an `AclFilter`) | 45.73 ns |
| `baseline/acl_established` (`AclFilter` alone) | 30.19 ns |
| `baseline/pass_filter` (inert gate in front of the ACL) | 35.46 ns |
| `baseline/pass_gate` (inert gate alone) | 0.80 ns |

Scoped decisions (`evaluate_inbound_in`, 0.20.0, slot 0, 2026-10-27, load 0.9-1.0):
`scoped/established` 58.2-58.5 ns, `scoped/out_of_scope` 25.5-26.0 ns.

## Translator

`cargo bench -p nsplane-nat --bench translate` on 0.14.1, 2026-10-15, interleaved A/B,
slot.sh: `Translator::outbound` of IPv4 to a peer's `eam4` (`eam4_out`) and `inbound` of the
IPv6 reply (`eam4_in`), one peer in the table (1000 peers cost the same), in a buffer with
the TUN reader's room.

| Case | 64 B | 1400 B (TCP) / 1420 B (UDP) |
| --- | --- | --- |
| `eam4_out`, TCP | 39.15 ns | 81.05 ns |
| `eam4_out`, UDP | 39.39 ns | 81.75 ns |
| `eam4_in`, TCP | 53.00 ns | 76.07 ns |
| `eam4_in`, UDP | 52.19 ns | 74.90 ns |

## Netstack

`tests/netstack_lossy.rs` `throughput`, smoltcp `v0.14.0-nsplane.7`, 2026-10-24: two
netstacks over two engines on an in-process `ChannelTransport` pair, one TCP connection, MTU
1420; `LossyTransport` drops a deterministic fraction of the data messages, `Bottleneck` is
25 MB/s behind a 64-datagram drop-tail buffer. Median [range] of 10 interleaved runs, slot 0,
load 0.1-5.9. The lossy rows are bimodal: about 0.1 s, or about 1.1 s when a retransmission
timeout at the 1 s minimum RTO fires.

| Case | Time |
| --- | --- |
| TCP, 64 MiB, no loss | 0.161 s [0.117-0.169] |
| TCP, 16 MiB, 1 % loss | 0.12 s [0.08-1.09] |
| TCP, 16 MiB, 3 % loss | 0.83 s [0.29-3.27] |
| TCP, 16 MiB, bottleneck | 0.79 s [0.78-0.80] |

With `NetStackConfig::tcp_min_rto` at 20 ms on both stacks (one run, interleaved with the
default, load 0.4): no loss 0.159 s (default 0.158 s), 1 % loss 0.106 s (1.100 s), 3 % loss
0.300 s (0.356 s), bottleneck 0.796 s (0.793 s); the `parallel_echo_with_loss` test (eight
echoes through 256-packet engine queues, 2 % loss) 133 ms (1073 ms).

`tests/netstack_multistream.rs` (1 GiB per run split between the streams, default
configuration, release, 12 pairs, load 3.2-5.5, 2026-10-05): one stream 669-782 MB/s, four
streams 689-841 MB/s (1.00-1.11x the one stream), with 251-577 `DROP_SINK_FULL` per
four-stream run.

UDP queue: between two `netstack_bench` nodes (the harness pair, 2026-10-06), 1380-byte
datagrams lost 1.24 % at 1 Gbit/s and 5.21 % at 3 Gbit/s with a `datagram_capacity` of 128,
and 0.00 % and 2.62 % with 256; the rest at 3 Gbit/s is the receiving engine's full sink.

### Socket buffers

`tests/netstack_buffers.rs` `throughput`, 64 MiB, three runs, release, load 17-31
(2026-10-03, smoltcp `.3`):

| Buffers on both stacks | MB/s, median [range] | `DROP_SINK_FULL` per run |
| --- | --- | --- |
| Default, 512 segments (about 690 KiB) | 287 [200-336] | 0 |
| 1 MiB | 315 [298-334] | 0 |
| 4 MiB, about 3000 segments | 52 [37-53] | 101-312 |

A window of more segments than the receiving engine's 1024-packet sink queue holds loses its
tail there; 4 MiB ran without drops once the engine and stack queues held 8192 packets.

#### Opt-in window auto-tuning

The `window_autotuning` integration tests connect two stacks over a bounded in-process
carrier with 40 ms of delay in each direction. In simulated time, fixed 64 KiB
buffers delivered 6.55 Mbit/s and tuned stacks delivered 187.61 Mbit/s without loss.
Tuned stacks use 64 KiB initial rings, a 2.5 MB directional maximum and a 5 MB
shared ring budget. On a 20 Mbit/s link with a 128 KiB tail-drop queue, fixed
and tuned goodput were 6.29 and 19.14 Mbit/s. Tuned senders pace from the
congestion window and select conservative startup after repeated RTT samples show queueing.

| Startup from connect | Fixed 64 KiB | Tuned |
| --- | ---: | ---: |
| First 1 MB, no jitter | 1.640 s | 1.012 s |
| First 1 MB, periodic 24 ms return-path jitter | 2.088 s | 1.251 s |

A 5 Mbit/s flow at 20 ms RTT held a 64 KiB receive ring for 60 seconds. Another
connection grew beyond 1 MB under load, then reclaimed down to 64 KiB during
a 5 Mbit/s phase while remaining open.

### Shaped links

`scripts/bench/netem.sh` (`scripts/bench/README.md`, Shaped links), 2026-11-18, 0.24.0 with
smoltcp `v0.14.0-nsplane.11`, slot 0, load 0.5-2.4, one run per cell: 4 MiB from a to b
through a router container that shapes with `tc netem`. "Late" opens the connection on the
unshaped link and applies the shaping before the transfer starts. Kernel TCP is iperf3 on
the same shaped link without a tunnel; iperf3 reports less than a second as 1 s, and its
time is scaled by sent over received bytes because it stops when the sender has written. A run that
is not done after 90 s is stalled.

| Profile | netstack | netstack, late | kernel TCP |
|---|---|---|---|
| `none` | 0.01 s | 0.01 s | 1 s |
| `delay20` | 0.61 s | 0.61 s | 1.04 s |
| `delay100` | 3.21 s | 2.81 s | 2.2 s |
| `jitter20` | 0.65 s | 0.67 s | 1.04 s |
| `jitter100` | 3.2 s | 3.22 s | 2.21 s |
| `loss1` | 0.02 s | 0.01 s | 1 s |
| `loss5` | 4.4 s | 3.35 s | 1 s |
| `reorder` | 0.13 s | 0.11 s | 1.01 s |
| `rate10` | 3.67 s | 3.69 s | 3.61 s |
| `burst-queue` | 0.04 s | 0.04 s | 1 s |
| `held100` | 3.22 s | 3.02 s | 2.2 s |
| `held1000` | 40.02 s | 39.92 s | 45.7 s |
| `held-ack100` | 1.41 s | 1.51 s | 1.1 s |
| `held-ack300` | 4.51 s | 4.51 s | 3.3 s |
| `held-ack1000` | 20.02 s | 19.02 s | 10.29 s |
| `held-data300` | 4.53 s | 4.53 s | 4.18 s |

Against smoltcp `v0.14.0-nsplane.8` (0.23.0, same script and host):

- Late transfers on a held or delayed link stalled beyond 90 s (`held100`, `held1000`,
  `held-ack300`, `held-ack1000`) or took ten times as long (`delay20` 8.5 s, `delay100`
  25.7 s, `held-ack100` 70 s). The sender had measured a round trip of well under a
  millisecond, so its tail loss probe fired before any acknowledgement could arrive, and the
  probe was handled as a loss. They now take what the same link takes from the start.
- Jitter (`delay 20ms 2ms`, `delay 100ms 10ms`) reorders packets: `jitter20` took 8.6 s and
  `jitter100` 43 s. Three further runs of each now: 0.62 to 0.73 s and 3.2 s.
- `loss5` was unchanged with `.11`: 0.2 to 10 s over eight runs, each second of it a retransmission
  timeout (a lost retransmission whose one probe, or the answer to it, was lost as well).
  Kernel TCP repairs these from its SACK scoreboard.
  With `v0.14.0-nsplane.12` (2026-11-19, eight runs): 1.0 to 2.9 s (median 1.3 s),
  and 0.15 to 1.5 s (median 0.54 s) late, where no SYN is lost; kernel TCP in the same runs
  1 to 6 s. No retransmission timeout fired after the handshake: the probe is repeated.

`crates/nsplane-e2e/tests/netstack_held.rs` and `netstack_jitter.rs` assert both in process:
a link (`HeldTransport`) that passes a connection's first four data messages at once and
then releases in 100 ms slots, and one (`JitterTransport`) of 10 to 14 ms per message. 4 MiB
complete with at most 6 % more full-size segments than the data needs. Their `report` tests,
in release: acknowledgements held in 100, 300 and 1000 ms slots 1.1, 3.3 and 11 s (both
directions held: 2.6, 7.8 and 26 s); 50 ms with up to 10 ms of jitter 1.7 to 2.1 s over six
runs.

On a Wi-Fi link (macOS 26 on 11ax, 5 GHz, to a wired Linux host, 2026-11-17 and -18,
`netstack_bench` on both ends): TCP 205 to 441 Mbit/s from the Mac and 532 to 540 Mbit/s
towards it over 10 s, 4 MiB took 0.12 to 0.15 s and 64 MiB 1.06 to 1.37 s in both
directions, no UDP loss at 50 and 300 Mbit/s paced, 1-byte round trips p50 2.9 to 3.1 ms
back to back and, 1 s apart, p50 3.4 ms (max 7.8 ms) from the Mac and p50 8.3 ms (max
61.9 ms) towards it. The raw link under the same conditions lost nothing at 10 Mbit/s paced
and 1.5 % towards the Mac at 50 Mbit/s; a ping every second took 50 ms on average against
2.8 ms at 20 per second.

## Across hosts and networks

`scripts/bench/cross-host.sh` (`scripts/bench/README.md`, Across hosts), 2026-11-18, 0.24.0
with smoltcp `v0.14.0-nsplane.11`: `netstack_bench` in a container on the Linux bench host
and on a second host, and `net_probe` on the same path without a tunnel, taken in the same
run. "Up" is from the remote host to the Linux host. Median of 3 runs, slot 0, load 0.7-2.2.

Criteria: no tunnel loss at a rate where the raw path loses nothing; a 4 MiB transfer within
5 s plus 20 round trips of a shaped delay; TUN throughput at least 60 % of the reference
implementation's in the same run.

macOS 26.5 (arm64) on Wi-Fi (11ax, 5 GHz) to the wired Linux host:

| Measurement | up | down |
|---|---|---|
| Raw UDP, 3227 x 1300 B unpaced, loss | 4.5 % | 88 % |
| Raw UDP, paced at 10, 50 and 200 Mbit/s, loss | 0 % | 0 % |
| Raw UDP, 200 Mbit/s paced, reordered of 38461 | 25 | 45 |
| Tunnel TCP, 1 stream, 10 s | 412 Mbit/s | 562 Mbit/s |
| Tunnel TCP, 4 streams, 10 s | 517 Mbit/s | 594 Mbit/s |
| Tunnel, 4 MiB at once | 0.13 s | 0.09 s |
| Tunnel, 64 MiB at once | 1.31 s | 0.99 s |
| Tunnel UDP, 50 Mbit/s paced, loss | 0 % | 0 % |
| Tunnel, 1-byte round trip, p50 / p99 | 3.0 / 4.8 ms | 3.1 / 4.8 ms |
| Tunnel, 1-byte round trip 1 s apart, p50 / max | 3.9 / 7.3 ms | 3.6 / 4.8 ms |

A ping every 50 ms took 2.8 ms on average (max 4.1 ms), one every second 26 ms (max 82 ms):
the access point holds deliveries to an idle client. The unpaced burst is 4 MiB within about
30 ms; what it loses is the path's queue and not a loss rate of the link, which loses
nothing at 200 Mbit/s paced.

Windows 11 (x86-64, a VM on the bench host, behind its NAT, so the raw path is probed
towards the Linux host only):

| Measurement | up | down |
|---|---|---|
| Raw UDP, unpaced and paced at 10, 50 and 200 Mbit/s, loss | 0 % | - |
| Tunnel TCP, 1 stream, 10 s | 1171 Mbit/s | 611 Mbit/s |
| Tunnel TCP, 4 streams, 10 s | 1550 Mbit/s | 680 Mbit/s |
| Tunnel, 4 MiB at once | 0.05 s | 0.12 s |
| Tunnel, 64 MiB at once | 0.51 s | 1.33 s |
| Tunnel UDP, 50 Mbit/s paced, loss | 0 % | 0 % |
| Tunnel, 1-byte round trip, p50 / p99 | 0.8 / 1.3 ms | 0.7 / 1.2 ms |
| Tunnel, 1-byte round trip 1 s apart, p50 / max | 1.7 / 2.5 ms | 1.7 / 2.4 ms |

The VM's network is virtual: the rows describe the stack on Windows, not a physical NIC.

The Wi-Fi link with the Linux end's egress held in 300 ms slots (`BENCH_NETEM='slot 300ms'`,
`BENCH_RR_COUNT=20`, median of 2 runs). Up, the Mac sends and its acknowledgements are
held; down, the data is held and released in bursts towards the access point:

| Measurement | up | down |
|---|---|---|
| Raw UDP, paced at 10 / 50 / 200 Mbit/s, loss | 0 / 0 / 0 % | 0 / 41 / 86 % |
| Tunnel TCP, 1 stream, 10 s | 10 Mbit/s | 1 Mbit/s |
| Tunnel TCP, 4 streams, 10 s | 28 Mbit/s | 1 Mbit/s |
| Tunnel, 4 MiB at once | 5.0 s | 39 s |
| Tunnel, 64 MiB at once | 35 s | not within 120 s |
| Tunnel, 1-byte round trip, p50 / p99 | 305 / 413 ms | 306 / 412 ms |

Up meets the criterion (5.0 and 5.1 s against 5 s plus 6 s) and matches `held-ack300` of
Shaped links. Down is the shaping point: netem's queue of 1000 packets drops whatever a slot
adds beyond it, and each released burst overruns the Wi-Fi path as the unpaced burst above
does. Kernel TCP (iperf3 from the same container to the Mac, no tunnel) took 212 s for
4 MiB there and moved 131 KiB in 10 s; with the data held on a wired lab link
(`netem.sh held-data300`) the netstack took 4.5 s and kernel TCP 4.2 s.

TUN on macOS: `tun_node` (nsplane on a utun device) and wireguard-go 0.0.20250522 on the
Mac in turn, each against kernel WireGuard in a container on the Linux host over the same
Wi-Fi link, iperf3 3.19.1 from the Mac for 10 s, three interleaved runs (wireguard-go: two;
its first start found the utun device of the node before it not yet released):

| Mac side | TCP up | TCP down | 4 streams up | 4 streams down |
|---|---|---|---|---|
| nsplane, utun | 589 [586-640] Mbit/s | 769 [767-789] Mbit/s | 578 [566-625] Mbit/s | 786 [784-795] Mbit/s |
| wireguard-go | 559, 592 Mbit/s | 752, 755 Mbit/s | 583, 596 Mbit/s | 741, 745 Mbit/s |

Neither lost a datagram of 50 Mbit/s UDP in either direction. Both are at what the link
carries (iperf3 without a tunnel from the container: 804 Mbit/s towards the Mac).

TUN on Windows: `tun_node` (nsplane on a Wintun adapter, the `wintun.dll` of `wintun-bindings` 0.7.40, MTU 1420) in the
Windows 11 VM against kernel WireGuard in a container on the bench host, iperf3 3.22 from
the VM for 10 s, 2026-11-21, median of three runs with the range. No WireGuard for Windows
reference: it installs a service on the VM.

| VM side | TCP up | TCP down | 4 streams up | 4 streams down |
|---|---|---|---|---|
| nsplane, Wintun | 604 [493-614] Mbit/s | 197 [194-197] Mbit/s | 556 [525-566] Mbit/s | 189 [188-232] Mbit/s |
| no tunnel | 161 [158-193] Mbit/s | 733 [729-754] Mbit/s | - | - |

No datagram of 50 Mbit/s UDP was lost in either direction (48 000 per run). The row
without a tunnel is no ceiling for the tunnel: the VM's NAT carries TCP and the tunnel's
UDP on different paths, and up the tunnel is faster than plain TCP. Down, the Wintun node
reaches a third of what the netstack node does on the same VM (611 Mbit/s above); where
the rest goes was not measured.

## Netstack ingress labels

`send_stream` with netstack ingress labels on the 0.21.0 build, 2026-10-27 and 2026-10-28, slot
0, `BENCH_CPUS`, each `slot.sh` invocation started at a 1-minute load below 3, criterion means.
Labeled against unlabeled on the same build: the wire into the receiving stack sets the label
on every packet, so each data segment or datagram is checked against its connection's or
flow's label; the two cases of a count run back to back, the unlabeled one first. The bar is
the noise plus 3 %. Six invocations (one of three rounds, five of one); the table has the five
rounds that started below load 3 and ended below load 4.9 (one more ended at 6.0, every case
of it 0 % to 23 % off).

| Case | Change per round | Median |
| --- | --- | --- |
| `netstack_send/streams_1` | +1.4 / (unlabeled run disturbed) / +0.1 / +1.4 / +3.7 % | +1.4 % |
| `netstack_send/streams_4` | +1.5 / -6.2 / +5.1 / +4.0 / +0.2 % | +1.5 % |
| `netstack_send_1cpu/streams_1` | +1.0 / +0.3 / +0.8 / +0.5 / +0.7 % | +0.7 % |
| `netstack_send_1cpu/streams_4` | +0.7 / +4.8 / +9.5 / +1.6 / +0.7 % | +1.6 % |
| `netstack_udp_flow_send/flows_1` | +0.4 / -2.6 / +5.7 / +2.1 / -0.2 % | +0.4 % |
| `netstack_udp_flow_send/flows_4` | +1.1 / +1.2 / -0.2 / +2.1 / +0.9 % | +1.1 % |
| `netstack_udp_flow_send_1cpu/flows_1` | +0.2 / +0.0 / +1.5 / -0.4 / +1.6 % | +0.2 % |
| `netstack_udp_flow_send_1cpu/flows_4` | -16.2 (unlabeled run disturbed) / +0.2 / -2.3 / -1.3 / +0.2 % | -1.3 % |

Absolute values, unlabeled: `netstack_send/streams_1` 3356-3419 us, `streams_4` 2090-2167 us,
`netstack_send_1cpu/streams_{1,4}` 3461-3573 / 4217-4316 us,
`netstack_udp_flow_send/flows_{1,4}` 586-600 / 481-494 us, `_1cpu` 436-447 / 442-453 us. The
single rounds above +4 % (+4.8 to +9.5 %) come from the two rounds whose load rose from 2.2-2.3
to 3.9 during the run, the labeled case running second; in the round that ended at the load it
started with (2.6), every case is within +4.0 %. Every median is within the bar.

Earlier builds of the TCP check, same method: a lookup per segment (`SocketAddr` pair,
SipHash) cost +5.2 % on `netstack_send/streams_1` (+4.8 % on 1 CPU); a one-entry cache of the
last tuple +2.9 %, but `streams_4` (four interleaved connections) stayed at +8 to +31 %. The
shipped check reads the IPv4 tuple as two words and probes a 64-slot cache: 4 ns per check
in isolation (15 ns per table lookup), against about 340 ns per segment for the whole
four-thread pipeline. A per-socket check after smoltcp's demultiplexing was not needed.

Unlabeled traffic against 0.20.2 is in [0.21.0 against 0.20.2](#0210-against-0202).

## Plaintext egress and send receipts

The costs of plaintext egress (`set_plaintext_egress`, `PlaintextEgress`) and of tracked packets
(`TrackedSender`, `SendResults`) on the 0.21.0 build, 2026-10-27, slot 0, each `slot.sh`
invocation started at a 1-minute load below 3, criterion means per round. `data_path` and
`tracked_send` ran on `BENCH_CPUS_A`. Untracked traffic and peers without the mark against
0.20.2 are in [0.21.0 against 0.20.2](#0210-against-0202).

| Case | Without | With | Change per round |
| --- | --- | --- | --- |
| `data_path` `core_round_trip_tracked/64` against `core_round_trip/64` (every packet tracked: the core reports it sealed before its datagram) | 433.8 / 434.2 / 435.7 ns | 436.5 / 432.5 / 460.0 ns | +0.6 / -0.4 % (third tracked run disturbed, +5.6 %) |
| `data_path` `core_round_trip_tracked/1420` against `core_round_trip/1420` | 1.256 / 1.268 / 1.245 us | 1.265 / 1.258 / 1.252 us | +0.7 / -0.8 / +0.6 % |
| `data_path` `core_plaintext_egress/{64,1420}` against `core_encapsulate/{64,1420}` (routing and the filters, then `Output::Plaintext` instead of sealing) | 225.9 / 221.6 / 222.9, 633.7 / 632.6 / 628.0 ns | 31.7 / 30.7 / 31.7, 37.3 / 35.6 / 35.0 ns | the egress path replaces sealing |
| `worker_pool` `tracked_send/64B`, 256 packets one way through an engine (0 workers, an in-memory link), tracked against untracked | 238.5 us | 242.4 us | +1.7 % |
| `worker_pool` `tracked_send/1420B` | 467.4 us | 462.7 us | -1.0 % |

`data_path` is one invocation of three rounds (load 2.6-9.3 at the start of the runs).
`tracked_send` is the quietest of four invocations (load 1.0); in the others the untracked case,
which runs first, spread from 243 to 333 us at 64 B and 463 to 723 us at 1420 B, so their
changes (-18 % to +26 %) measure the host. A tracked packet pays the receipt table (a map of
outstanding tags under a lock, touched when it is accepted, sealed and decided), its result,
and a transport call of its own: its datagram ends the batch that carries it. An untracked
packet pays one read of the receipt marker in the core's send path and in the transmit path,
one store of the marker after the outbound filters, and one `bool` of the core for the
plaintext egress mark.

## Peer expiry signal

The expiry cause and the `expirations` counter (with `Event` and `PeerStats`
`#[non_exhaustive]`) against the build without them, 2026-10-28, slot 0, `BENCH_CPUS_A`,
interleaved base / build, two `slot.sh` invocations, each started at a 1-minute load below 3
(the shared host rose to 5-10 within both), criterion means per round. The first invocation ran
all 24 `data_path` cases for three rounds, the second the cases below for five rounds.

| Case | Change per round | Median |
| --- | --- | --- |
| `core_round_trip/64` | +1.8 / -0.5 / -6.0; +1.8 / -2.2 / +2.0 / +0.1 / +20.0 % | +1.0 % |
| `core_round_trip/1420` | +2.3 / -1.3 / +7.1; +2.6 / -4.3 / +4.6 / -2.0 / -0.1 % | +1.1 % |
| `core_encapsulate/64` | -0.1 / +1.3 / -3.2; +0.5 / -4.4 / -0.8 / -1.0 / -1.1 % | -0.9 % |
| `core_round_trip_two_identities/64` | +2.8 / +0.5 / +1.8; +3.2 / -5.0 / -2.0 / -1.3 / +0.3 % | +0.4 % |
| `core_decapsulate_batch32/1420` | +1.8 / +10.3 / +2.3; +1.1 / +7.1 / +0.2 / -1.8 / +13.0 % | +2.1 % |
| `tunn_round_trip/64` | +4.4 / +0.4 / +0.1; +0.5 / -2.2 / -0.3 / +0.8 / +1.4 % | +0.5 % |

Every case changes in both directions; the values above +5 % come from runs during which the
load rose to 7-10. The other 18 cases of the first invocation are within -8.5 % to +17.6 %
with both signs in each, except `device_equivalent_round_trip/1420` (+1.8 / +0.3 / +2.8 %) and
`core_encapsulate_batch32/1420` (+0.1 / +1.5 / +2.7 %). The data path does not read the expiry
state: the cause is written once per expiry by the timers and read by `handle_timeout`; the
core's per-peer record grows from 224 to 240 bytes (two `u64` counters), and the size of the
tunnel (9952 bytes), `Output` (96 bytes) and `Event` (64 bytes) is unchanged.

## Binary size

Stripped `x86_64-unknown-linux-gnu` binaries of commit `b05b03d` (0.21.0), built in the
`rust:1.99` image with the workspace release profile (`lto = true`, `codegen-units = 1`) and
the changes each column names. Sizes are in MB (10^6 bytes). The probes are programs that
start an engine with the listed parts and no CLI parsing or log subscriber.

| Parts | `strip` | `strip`, `aws-lc-sys` at `opt-level = "s"` | `strip`, `opt-level = "s"`, `panic = "abort"` |
| --- | --- | --- | --- |
| Engine, UDP, TUN | 1.59 | 1.58 | 1.06 |
| Engine, UDP, netstack | 1.93 | not measured | 1.27 |
| Engine, TUN, `WssDialer` | 5.04 | 3.51 | 2.73 |

The probes spend 0.07 MB on aws-lc without `nsplane-wss` and 2.3 MB with it. A rustls
`CryptoProvider` reduced to ChaCha20-Poly1305, X25519, ECDSA P256 and Ed25519 saves about
0.07 MB, because the C part stays at 2.2 MB; `aws-lc-sys` at `opt-level = "s"` takes it to
0.8 MB by building with `OPENSSL_SMALL` and without the AVX512 assembly.

`nsplane-cli` under other build settings, against 3.02 MB for the workspace release profile:

| Settings | Size |
| --- | --- |
| `strip = "symbols"` (the base of the rows below) | 2.45 |
| `tracing/release_max_level_info` | 2.38 |
| `-z pack-relative-relocs` | 2.37 |
| `panic = "abort"` | 2.16 |
| `opt-level = "s"` | 1.88 |
| `opt-level = "s"`, `panic = "abort"` | 1.65 |
| `opt-level = "z"`, `panic = "abort"` | 1.58 |
| `opt-level = "s"`, `panic = "abort"`, `-Zbuild-std` with `optimize_for_size` | 1.40 |
| `x86_64-unknown-linux-musl`, static | 2.58 |

Speed under the same settings: one `scripts/bench/slot.sh` invocation on slot 0 (load 2.6), two
interleaved rounds in the `rust:1.99` image, 30 samples. The first rows are
`cargo bench -p nsplane-core --bench data_path`, `tunn_round_trip`. The others come from a
single-threaded program over `aws-lc-rs`: sealing 16 KiB buffers, and one key generation with
one agreement per operation.

| Measure | `opt-level = 3` | `aws-lc-sys` at `"s"` | All at `"s"` |
| --- | --- | --- | --- |
| Round trip, 64 bytes | 361.5 ns | 366.1 ns | 365.6 ns |
| Round trip, 1420 bytes | 1.169 µs | 1.189 µs | 1.169 µs |
| ChaCha20-Poly1305 | 3.3 GB/s | 3.3 GB/s | not measured |
| AES-128-GCM | 28.5 GB/s | 6.8 GB/s | not measured |
| AES-256-GCM | 24.6 GB/s | 6.4 GB/s | not measured |
| X25519 | 56.1 k/s | 55.9 k/s | not measured |
| ECDH P256 | 33.9 k/s | 6.1 k/s | not measured |

The round trip spends its time in the aws-lc assembly, so it does not show what
`opt-level = "s"` costs in the engine and TUN offload paths; `scripts/bench/wg-compare.sh` was
not run with these settings.

## Packet tag carrier against 0.20.0

The packet tag and receipt marker on `PacketBuf` (untagged traffic) against `v0.20.0`,
2026-10-27, slot 0, interleaved base / build in one `slot.sh` invocation per bench, each run
started at a 1-minute load below 3 (the shared host rose to 3-7 during some runs), criterion
means of the rounds. `data_path`, `local_graph`, `vnet` and `translate` (the eight one-peer
cases of each direction) ran on `BENCH_CPUS_A`, `send_stream` and `udp_offload` on
`BENCH_CPUS`. Two layouts were built: A, the tag added to the 56-byte `PacketBuf` (64 bytes),
and B, `u32` packet offsets (56 bytes); the shipped build is B.

First run, base / A / B in that order per round (`data_path` and `vnet` three rounds, the
others two):

| Bench / case | 0.20.0 | A (64 B) | B (56 B) |
| --- | --- | --- | --- |
| `data_path` `core_round_trip/64` | 424.9 ns | -1.3 % | -1.3 % |
| `data_path` `core_round_trip_batch32/64` | 13.36 us | -1.1 % | -1.4 % |
| `data_path` `core_round_trip/1420` | 1.243 us | +0.6 % | -0.5 % |
| `send_stream` `netstack_send/streams_{1,4}` | 3.221 / 2.053 ms | -2.7 / -2.5 % | +1.7 / +0.4 % |
| `send_stream` `netstack_udp_send/flows_{1,4}` | 554.6 / 474.5 us | -1.1 / -2.1 % | +1.0 / -0.1 % |
| `local_graph`, 34 cases | | -1.3 % to +22 % (`splitter/*` +10 to +22 %) | -8.7 % to +8.8 % |
| `udp_offload`, 4 cases | | -2.1 % to +3.8 % | -8.9 % to +0.5 % |
| `vnet` `segment_tcpv4_64k` | 3.110 us | +0.5 % | +0.7 % |
| `translate`, 16 cases | | -7.2 % to +0.7 % | -11.1 % to +3.9 % |

`local_graph` again, its 16 pipe, splitter, map and bare swap cases, four rounds with the order
rotated: A against 0.20.0 `splitter/*` +6.5 to +8.3 % in every round, `pipe/send_recv_1420`
+3.4 %, `swap_sink/bare_send_*` +2.5 to +4.4 %, the rest -2.5 % to +2.2 %; B -5.5 % to -12.6 %
in every case. A is outside the noise on the local graph, so B ships.

The shipped build (B, with the bounds at `u32::MAX`) against 0.20.0:

| Bench / case | 0.20.0 | B | Change |
| --- | --- | --- | --- |
| `data_path` `core_round_trip/64` | 421.9 ns | 424.2 ns | +0.5 % |
| `data_path` `core_round_trip_batch32/64` | 13.18 us | 13.23 us | +0.4 % |
| `data_path` `core_round_trip/1420` | 1.239 us | 1.248 us | +0.8 % |
| `data_path` `core_round_trip_batch32/1420` | 39.73 us | 39.77 us | +0.1 % |
| `data_path`, the other 16 cases | | | -4.6 % to +1.7 % |
| `local_graph`, 34 cases | | | -12.0 % to -1.2 % |
| `send_stream` `netstack_send/streams_{1,4}` | 3.226 / 2.217 ms | 3.325 / 2.144 ms | +3.1 / -3.3 % |
| `send_stream` `netstack_send_1cpu/streams_{1,4}` | 3.385 / 4.107 ms | 3.437 / 4.191 ms | +1.5 / +2.1 % |
| `send_stream` `netstack_udp_send/flows_{1,4}` | 566.4 / 479.3 us | 591.5 / 681.9 us | +4.4 / +42 % (disturbed, below) |
| `send_stream` `netstack_udp_send_1cpu/flows_{1,4}` | 425.3 / 427.8 us | 429.6 / 428.2 us | +1.0 / +0.1 % |
| `udp_offload`, 4 cases | | | -2.3 % to +2.1 % |
| `vnet` `segment_tcpv4_64k` | 3.112 us | 3.170 / 3.167 us | +1.7 % (a third run at 5.2 us disturbed) |
| `translate`, 16 cases | | | -3.1 % to +4.8 %, both signs per round |

The B runs of `netstack_udp_send/flows_4` had wide intervals ([725, 862] us and [523, 597] us,
the load rising to 5.2) where the base runs were tight ([476, 488] us, [473, 479] us); the same
layout before the bounds measured 475.4 / 472.6 us against 473.9 / 475.2 us. Both cases were
measured again against 0.20.2 on a quieter host, in [0.21.0 against 0.20.2](#0210-against-0202).
`vnet` segments a 64 KiB packet into 45
buffers through `set_len` and `extend_from_slice`, where the bound adds a compare: +53 ns per
packet, about 1 ns per segment.

## 0.21.0 against 0.20.2

The integrated 0.21.0 head (the packet tag carrier, netstack ingress labels, plaintext egress
and send receipts), untagged traffic and no peer marked, against `v0.20.2` (`af5d41c`),
2026-10-27 and 2026-10-28, slot 0, interleaved 0.20.2 / 0.21.0 in each `slot.sh` invocation,
each invocation started at a 1-minute load below 3 (the shared host rose to 4-13 within some
of them; the load at the start of every run is in the logs), criterion means per round.
`data_path` and `local_graph` ran on `BENCH_CPUS_A`, `send_stream`, `udp_offload` and
`worker_pool` on `BENCH_CPUS`. `engine_one_way` is the same bench code built on both trees.

| Bench / case | 0.20.2 | 0.21.0 | Change per round |
| --- | --- | --- | --- |
| `data_path` `core_round_trip/64` | 423.4 / 427.0 / 426.5 ns | 433.8 / 434.2 / 435.7 ns | +2.4 / +1.7 / +2.2 % |
| `data_path` `core_round_trip_batch32/64` | 13.20 / 13.43 / 13.17 us | 13.57 / 13.20 / 14.91 us | +2.8 / -1.7 % (third 0.21.0 run disturbed) |
| `data_path` `core_round_trip/1420` | 1.243 / 1.241 / 1.239 us | 1.256 / 1.268 / 1.245 us | +1.0 / +2.1 / +0.5 % |
| `data_path` `core_round_trip_batch32/1420` | 39.84 / 40.22 / 39.82 us | 53.70 / 40.04 / 40.07 us | -0.4 / +0.6 % (first 0.21.0 run disturbed) |
| `data_path` `core_encapsulate/64` | 217.3 / 216.7 / 215.2 ns | 225.9 / 221.6 / 222.9 ns | +4.0 / +2.3 / +3.6 % |
| `data_path`, the other 15 cases | | | -3.6 % to +3.6 % in the first round (both runs started below load 3.4), apart from `device_equivalent_round_trip/64` +12.3 % (-1.3 / +0.2 % in the other rounds); the 64-byte round trips with two identities and with 256 flows +0.9 % to +5.1 % in every round |
| `send_stream` `netstack_send/streams_1` | 3234 / 3270 / 3266 us | 3275 / 3401 / 3383 us | +1.3 / +4.0 / +3.6 % |
| `send_stream` `netstack_send/streams_4` | 2234 / 2082 / 2105 us | 2112 / 2127 / 2127 us | -5.5 / +2.2 / +1.0 % |
| `send_stream` `netstack_send_1cpu/streams_1` | 3381 / 3452 / 3498 us | 3466 / 3550 / 3525 us | +2.5 / +2.9 / +0.8 % |
| `send_stream` `netstack_send_1cpu/streams_4` | 4109 / 4227 / 4184 us | 4183 / 4250 / 4242 us | +1.8 / +0.6 / +1.4 % |
| `send_stream` `netstack_udp_send/flows_1` | 561.1 / 583.0 / 575.0 us | 559.8 / 576.7 / 575.3 us | -0.2 / -1.1 / +0.0 % |
| `send_stream` `netstack_udp_send/flows_4` | 479.8 / 488.1 / 481.5 us | 476.9 / 486.4 / 478.8 us | -0.6 / -0.3 / -0.6 % |
| `send_stream` `netstack_udp_send_1cpu/flows_1` | 423.0 / 434.8 / 431.3 us | 424.9 / 437.4 / 426.6 us | +0.4 / +0.6 / -1.1 % |
| `send_stream` `netstack_udp_send_1cpu/flows_4` | 427.6 / 437.6 / 436.9 us | 430.2 / 441.3 / 432.4 us | +0.6 / +0.9 / -1.0 % |
| `local_graph`, 36 cases | | | 29 cases faster in every round, per-case means -14.6 % to -1.0 % (`splitter/*` -11 %, `pipe/send_recv_*` -8 %); `pump/pipe_to_writer{,_spent}_1420` +3.6 / +8.9 % from one round each (+16.7 / +25.8 %, the other rounds -3.1 to +3.9 %), `pump/pipe_to_wrapped_writer_spent_64` +0.3 % |
| `udp_offload` `udp_loopback/batch_64x1420_*`, 4 cases | | | -10.7 % to +4.8 %, both signs in every case |
| `worker_pool` `engine_one_way/64B` (256 untracked packets one way through an engine, 0 workers, in-memory link) | 301.9 / 267.2 / 262.6 us | 276.7 / 274.2 / 308.9 us | -8.4 / +2.6 / +17.6 % |
| `worker_pool` `engine_one_way/1420B` | 549.1 / 507.1 / 503.3 us | 480.3 / 503.3 / 640.0 us | -12.5 / -0.8 / +27.2 % |

`data_path` is one invocation of three rounds (load 2.6-9.3 at the start of the runs; the
second 0.20.2 round started at 9.3). The `send_stream` rows are the three of nine rounds in
which both runs started below load 3 (six single-round invocations and a first one of three
rounds; the load rose to 4-13 in the others, every case of such a run 5 % to 35 % off in
either direction). `local_graph`, `udp_offload` and `engine_one_way` are one invocation of
three rounds each (load 1.9-5.1, 1.9-4.5 and 2.8-3.3).

`netstack_udp_send/flows_4` is not bimodal when the host is quiet: in the three clean rounds
both binaries ran at 477-488 us. Its high values (561-877 us) came in the six disturbed rounds,
on both binaries (0.20.2: 577, 606, 670, 672, 723, 803 us; 0.21.0: 493, 560, 572, 598, 782,
877 us), so they measure the host, not the release.

Two costs sit at or above the edge of the noise in these runs, and both come with the packet
tag carrier's step. `core_round_trip/64` and `core_encapsulate/64` (the single-packet send path) by step, the
change of the mean against 0.20.2 in the rounds whose four runs started below load 2.3 (one
`slot.sh` invocation each, `BENCH_CPUS_A`):

| Build | `core_round_trip/64` | `core_encapsulate/64` | `core_round_trip_batch32/64` |
| --- | --- | --- | --- |
| the packet tag carrier merged on 0.20.2 | +2.6 / +1.2 % | +2.6 / +1.7 % | +1.7 / -0.0 % |
| all three merged on 0.20.2 | +3.2 / +0.7 %; +1.0 % | +3.8 / +2.2 %; +2.0 % | +2.4 / -1.5 %; +1.5 % |
| the core marker fix of the integration, version 0.20.2 | -0.1 % | +1.9 % | +1.5 % |
| the 0.21.0 head | +4.1 / +0.2 %; +1.7 % | +4.5 / +1.0 %; +1.9 % | +2.5 / -1.3 %; +1.4 % |

(The values after the semicolon are the first round of a three-round invocation, load 1.3-1.6.)
Over all eight rounds of the 0.21.0 head against 0.20.2, `core_round_trip/64` is +0.2 % to
+5.3 %, about +9 ns in the median; the batched round trip and the 1420-byte cases stay within
the noise. `netstack_send/streams_1` by step, three single-round invocations started below load 3
(0.20.2, the tag carrier merged, the ingress labels merged, the 0.21.0 head in that order; the
head's runs started at load 3.8-3.9 and only the third is undisturbed): the tag carrier +1.8 /
+3.9 / -0.7 %, with the ingress labels +3.4 / +3.9 / +0.7 %, the head -0.3 % in the third
(`netstack_send_1cpu/streams_1`: +0.7 / +2.1 / -0.7 %, +2.8 / +3.1 / +2.5 %, the head +3.0 %);
the bench links no engine or core, so plaintext egress and send receipts cannot add to it. The packet tag carrier's own measurement against 0.20.0 gave
+0.5 % and +3.1 % on the same two cases (below).

## 0.20.0 against 0.19.3

The integrated 0.20.0 head (netstack control from the first input, scoped flow gate
decisions, local barrier and plaintext ingress, the 0.19.4 fixes) against `fb67db9` (0.19.3
with the large module split), 2026-10-27, interleaved A/B in one `slot.sh` invocation per
bench, slot 0, criterion means of the rounds. `data_path`, `gate` and `local_graph` ran on
`BENCH_CPUS_A`, `send_stream` on `BENCH_CPUS` (its four runtime workers and both stacks need
more than three CPUs). The 1-minute load per round: `data_path` 0.9-1.5 (two runs, five rounds
a side), `gate` 0.7-1.0 (a first run at 3.8-5.3 was discarded), `send_stream` 1.4-2.4,
`local_graph` 0.4-1.3.

| Bench / case | 0.19.3 | 0.20.0 | Change |
| --- | --- | --- | --- |
| `data_path` `core_round_trip/64` | 417.1 ns | 416.5 ns | -0.1 % |
| `data_path` `core_round_trip_batch32/64` | 13.02 us | 13.04 us | +0.1 % |
| `data_path` `core_round_trip/1420` | 1.227 us | 1.247 us | +1.7 % |
| `data_path` `core_round_trip_batch32/1420` | 39.11 us | 39.24 us | +0.3 % |
| `gate` `established/gate` | 42.73 / 40.92 ns | 41.74 / 41.40 ns | +1.2 % in round 2 |
| `gate` `established/outbound` | 42.88 / 40.78 ns | 41.98 / 41.58 ns | +2.0 % in round 2 |
| `gate` `established/filter` | 45.59 / 45.54 ns | 45.97 / 45.59 ns | +0.5 % |
| `gate` `baseline/pass_gate` | 0.62 ns | 0.62 ns | 0 |
| `send_stream` `netstack_send/streams_1` | 3.268 ms | 3.240 ms | -0.9 % |
| `send_stream` `netstack_send/streams_4` | 2.082 ms | 2.128 ms | +2.2 % (one wide B round) |
| `send_stream` `netstack_send_1cpu/streams_1` | 3.406 ms | 3.400 ms | -0.2 % |
| `send_stream` `netstack_send_1cpu/streams_4` | 4.152 ms | 4.131 ms | -0.5 % |
| `send_stream` `netstack_udp_send/flows_1` | 563.7 us | 552.9 us | -1.9 % |
| `send_stream` `netstack_udp_send/flows_4` | 479.1 us | 472.0 us | -1.5 % |
| `send_stream` `netstack_udp_send_1cpu/flows_1` | 428.8 us | 423.7 us | -1.2 % |
| `send_stream` `netstack_udp_send_1cpu/flows_4` | 430.4 us | 427.0 us | -0.8 % |
| `local_graph`, all 34 cases | | | -1.3 % to +1.1 %, and `swap_sink/bare_send_batch_*` +3.4 % from one B round (equal in the other) |

The gate's first A round had wide intervals (`pass_gate` 2.34 ns), so the changes on the
established paths are taken from the second round: the scoped check costs about 0.5-0.8 ns
there, as measured on its branch (+0.5 to +1 ns). `core_round_trip/1420` is +20 ns in each of
five rounds with tight intervals, while the 64-byte and batched round trips are unchanged; this
is code placement, not added work (below). The other changes
stay within the noise. Per workstream, each against `52eb983` on its branch before the rebase:

- Netstack control from the first input, default configuration: `netstack_send/streams_{1,4}`
  and `netstack_udp_send/flows_{1,4}` within the noise over four runs (the `Decide` path is
  not on these benches).
- Scoped flow gate decisions: `established/gate` +0.5 to +1 ns, new flows, later fragments and
  ICMP errors +1.5 to +2.5 ns, the inert gate unchanged; a const-generic variant was rejected
  for outlining shared helpers (+6 ns on `icmp_error/v6`).
- Local barrier and plaintext ingress: `core_round_trip/64` 423.5 / 423.3 ns,
  `core_round_trip_batch32/64` +0.7 %; `local_graph` -1.7 % to +1.3 % on a quiet host.
- The 0.19.4 fixes: `vnet/segment_tcpv4_64k` 3.185 / 3.183 us, the coalescer unchanged, the
  gate's IPv6 cases within the noise.

`core_round_trip/1420` by step (2026-10-27, slot 0, three interleaved rounds per build, load
1.2-2.0, change of the mean against `fb67db9`):

| Build | Code | Version | `/1420` | `/64` |
| --- | --- | --- | --- | --- |
| `fb67db9` | 0.19.3 | 0.19.3 | reference | reference |
| the 0.19.4 fixes, the scoped gate decisions, the first-input control (each alone) | binary identical to `fb67db9` | 0.19.3 | +0.1 % (the 0.19.4 fixes) | -0.3 % |
| the local barrier and plaintext ingress alone, and the integration before the version commit (binary identical to it) | 0.20.0 | 0.19.3 | +0.0 % / -0.1 % | -0.6 % |
| `fb67db9` with the version set to 0.20.0 | 0.19.3 | 0.20.0 | -0.0 % | -0.1 % |
| 0.20.0 head | 0.20.0 | 0.20.0 | +1.8 % / +0.8 % | -0.4 % / -0.5 % |
| 0.20.0 head with the version set to 0.20.1 | 0.20.0 | 0.20.1 | -1.0 % | -0.1 % |

Only `nsplane-core`, `nsplane-packet` and `nsplane-noise` reach this bench, so the binaries of
the 0.19.4 fixes, the scoped gate decisions and the first-input control equal `fb67db9`'s, and
the merges from the local barrier on up to the version commit equal the local barrier's.
The cost appears with the version change alone, and the same source at 0.20.1 is faster than
0.19.3. The version is part of every crate's symbol hash, so it moves functions in the binary:
`objdump` of the local barrier and the 0.20.0 builds shows the same instruction count (526,948) with every
function body of equal length, the 81 bodies that differ differing only in RIP-relative data
offsets, and the round-trip routines of the bench (the criterion closures the core path is
inlined into, `encapsulate_batch`, `decapsulate_batch`) starting at another 16-byte offset of a
cache line. The 0.20.0 and 0.20.1 builds agree in every hot function's instructions as well. The
AEAD code is at the same alignment in all of them. A per-packet cost of this size that depends on
the version string is placement; nothing is added on the 1420-byte path.
