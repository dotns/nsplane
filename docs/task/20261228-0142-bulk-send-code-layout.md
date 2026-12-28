# 20261228-0142-bulk-send-code-layout Explain the slower bulk TCP send of 0.26.0

- **status**: completed
- **priority**: P3
- **owner**: bkd/jisvdo9k
- **createdAt**: 2026-12-28 01:42

## Description

`send_stream` measured a bulk TCP send 2 to 5 % slower in v0.26.0 (c9dac20f) than in v0.25.1
(b4191479). Find out whether that is work or code layout, and fix it if a small fix exists.

## ActiveForm

Explaining the slower bulk TCP send of 0.26.0

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Result: code layout. No code change.

Method: each version was linked with its default function order and with 12 random ones
(`cargo rustc --profile bench -p nsplane-netstack --bench send_stream -- -C
link-arg=-Wl,--shuffle-sections=.text*=<seed>`), both built at the same path. The machine
code of the functions stays, only their addresses change. `perf stat` counted user
instructions, cycles and L1 instruction cache misses of each process, divided by the bytes
sent. All runs through `scripts/bench/slot.sh`, slot 0, interleaved, 2 rounds, 20 samples in
2 s (`measurement_time` lowered from 10 s in both versions).

v0.26.0 against v0.25.1, plus means slower or more. Mean of the 13 orders with its standard
error; the last two columns are the pairs with the same order:

| Case | Time | Cycles | Instructions | Default order | Range of the 13 pairs |
|---|---|---|---|---|---|
| `netstack_send_1cpu/streams_1` | -0.8 ± 1.1 % | -0.1 ± 0.7 % | +0.20 % | +1.3 % | -4.9 to +3.7 % |
| `netstack_send_1cpu/streams_4` | +0.4 ± 0.5 % | +0.2 ± 0.4 % | +0.18 % | +3.2 % | -2.3 to +3.2 % |
| `netstack_send/streams_1` | -0.2 ± 0.9 % | -0.0 ± 0.5 % | +0.11 % | -1.0 % | -5.7 to +6.3 % |
| `netstack_send/streams_4` | -0.3 ± 0.6 % | -0.1 ± 0.3 % | +0.27 % | +2.3 % | -5.6 to +3.2 % |

- One version alone varies by 3 to 9 % between its fastest and slowest order, without one
  disturbed binary (v0.25.1 with seed 4 in `netstack_send_1cpu/streams_1`, whose two rounds
  differ by 15 %; the table includes it, without that seed the mean is -0.4 ± 0.7 %). Cycles follow
  the L1 instruction cache misses (correlation 0.56 to 0.77 over the 26 binaries of a case).
  In the unmodified bench, `netstack_send_1cpu/streams_1`, v0.26.0 took 3.5 % longer with
  0.2 % more instructions and twice the misses (0.0172 against 0.0079 a byte).
- #409 alone and fork `.17` alone, 7 orders each: -0.1 ± 0.7 % and -0.8 ± 0.8 % in
  `netstack_send_1cpu/streams_1`, +0.1 ± 0.9 % and +0.5 ± 0.7 % in `netstack_send/streams_4`.
- `tcp_peer_timeout = None`, switched at run time in one binary of v0.26.0, 3 rounds: time
  +1.3 % and +0.6 %, instructions -0.04 % and -0.17 % (one and four streams on one CPU). The
  timers cost nothing measurable.
- Real transfer, the `netstack` pair of `wg-compare.sh`, 5 s runs, 3 orders and 3 rounds a
  version: 7.28 against 7.25 Gbit/s with one stream (-0.4 %), 8.87 against 8.86 with four
  (-0.2 %), CPU time per GB +0.5 % on both sides; the spread within a version is 0.4 to 1.0 %.

Limits: a real slowdown below about 1 to 2 % cannot be excluded. The misses explain part of
the variation between orders; branch and micro-op cache effects were not separated.
