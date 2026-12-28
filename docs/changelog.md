# nstun - Development Changelog

Project-level history for PMA task and plan tracking. Release notes for the crates live in
the root `CHANGELOG.md`.

## 2026-10-01 19:05 [decision]

Forked cloudflare/boringtun `6dcc889` as `dotns/nstun`. Approved plan
`20261001-1859-fork-baseline`: remove upstream CI, adopt the pma-rust baseline, switch the
crypto backend from `ring` to `aws-lc-rs`, re-implement gotatun fixes F1-F10, add a
zero-copy data path and Windows support. gotatun code is not copied (MPL-2.0).

## 2026-10-01 19:34 [progress]

Phase B (pma-rust baseline) done: edition 2024, MSRV 1.95, toolchain 1.99.0,
`[workspace.lints]`, `missing_docs` on the library, `unsafe` confined to platform/FFI
modules with SAFETY comments (ADR `2026-10-01-unsafe-code-in-boringtun`), no CI
(ADR `2026-10-01-no-ci`), `daemonize` advisory waived (ADR `2026-10-01-daemonize-advisory`).
`just check` and `just cross` (macOS via zig, Windows via mingw-w64 + nasm) pass.

## 2026-10-01 19:34 [pitfall]

- `cargo clippy --fix` rewrote `Duration` subtraction into `checked_sub(..).unwrap()`;
  replaced with `saturating_sub`.
- Building `aws-lc-sys` for `x86_64-pc-windows-*` requires NASM on the build host.
- `kqueue.rs`/`tun_darwin.rs` are invisible to Linux builds; use `just cross`.

## 2026-10-01 19:48 [progress]

Phase D done: F1-F10 re-implemented with failing tests first (no gotatun code copied).
`device::PeerTable` extracted to make peer updates testable. `just check` and `just cross` pass.

## 2026-10-01 19:48 [pitfall]

- With `mock-instant`, timer ticks use the time of the last `update_timers` call; tests must
  call `update_timers` after advancing the clock, as the device does every 250 ms.
- Re-handshake tests need the mock clock to advance, or the responder rejects the initiation
  timestamp as a replay.

## 2026-10-01 20:19 [progress]

Phase F done (Windows). Plan `20261001-1859-fork-baseline` completed: all phases A-F landed,
`just check`, `just cross`, `just test-windows` and `just e2e` pass. Not verified on a real
Windows host with the Wintun driver.

## 2026-10-01 20:19 [pitfall]

- A clap derive `bool` flag only accepts `true`/`false` from its env var; use
  `BoolishValueParser` to keep `WG_SUDO=1` working.
- Under wine, `wintun.dll` cannot load, so the Windows device stops at adapter creation.

## 2026-10-02 10:20 [decision]

ns consumes nstun as a library; the CLI is a Linux/macOS development tool. Task
`20261002-1008-cli-dev-tool`: the CLI runs in the foreground only and no longer builds on
other targets; `daemonize` and its advisory waiver are gone (ADR superseded). The Windows
`device` layer stays in the library as a fallback.

## 2026-10-02 10:50 [decision]

Plan `20261002-1024-data-plane-core` approved: nstun becomes the complete data plane with
a sans-I/O core (`nstun-core`), a tokio driver (`nstun`), platform I/O (`nstun-tun`), an
in-process netstack, and the ACL; `boringtun::device` is deleted after Phase 1. Architecture
reviewed against firezone connlib, tailscale tstun/wgengine, gotatun, NepTUN, wireguard-go,
netbird, EasyTier and the userspace-stack crates. Phase 1 is executed as a BKD campaign.

## 2026-10-02 13:10 [progress]

Added `docs/design.md`, the one-page design overview (position in the NS architecture,
non-goals, principles, crate map, engine model, roadmap, decisions). Plan
`20261002-1024-data-plane-core` aligned with the NS next-architecture page: 4↔6
translation and fragmentation in Phase 5, both ns data planes in Phase 6, workstream E.

## 2026-10-02 14:40 [decision]

The project is renamed **nsplane**: it is the node's underlying data plane, not a TUN.
ADR `2026-10-02-rename-nsplane` records the candidates checked, the crate scheme
(`nsplane-noise`, `nsplane-core`, `nsplane`, `nsplane-tun`, ...) and the timing: executed
as its own task after the Phase 1 BKD campaign merges D and E. The docs-site nstun pages
were rewritten from `docs/design.md`.

## 2026-10-02 14:50 [progress]

Phase 1 workstream D done: the `nstun` Engine facade (`EngineBuilder`, `Engine`,
`EngineHandle`, broadcast events, bounded transmit backlog and engine drop counters),
`nstun-uapi` (the `wg` UAPI over an engine, Unix socket listener), `boringtun-cli` on the
engine (tokio runtime, `--tun-fd`, `--uapi-fd`, `--disable-connected-udp` and
`--disable-multi-queue` removed, privilege drop via `SUDO_UID`/`SUDO_GID`), and the deletion
of `boringtun::device`, the `device` feature, its dependencies and `just integration`.
`just e2e` passes unchanged against kernel WireGuard. README, CHANGELOG, architecture and
the unsafe/Wintun ADRs updated; ADR `2026-10-02-async-engine-replaces-sync-device` added.

## 2026-10-02 15:36 [progress]

Task `20261002-1529-repo-cleanup-layout` done together with the rename (ADR
`2026-10-02-rename-nsplane`): the crates moved under `crates/` with their nsplane names
(`nsplane-noise`, `nsplane-cli`, `nsplane`, `nsplane-core`, `nsplane-packet`,
`nsplane-tun`, `nsplane-uapi`, `nsplane-e2e`), identifiers, test interface names, e2e env
vars and container prefixes follow. The FFI/JNI bindings, the upstream crypto benches and
the banner/logo images are deleted. Attribution (Cloudflare copyright, dotns copyright,
origin, WireGuard trademark) lives only in `LICENSE.md`; README and the living docs use the
new names.

## 2026-10-03 15:35 [decision]

Plan `20261003-1630-perf-and-wss` PW widened by the user: the WsFrame terminate leg (ns
`tunnel-ws` `WsTunnel`) moves into `nsplane-wss` now as PW (c), with OPEN resolution behind an
embedder trait, so ns can delete `tunnel-ws` whole. ADR
`2026-10-03-data-channel-protocols-in-nsplane` consequence updated (both legs move).

## 2026-10-04 06:00 [progress]

Campaigns since the Phase 5 follow-ups, all merged into `main` with their final gates and
the full e2e suites green: traffic counters and `EngineHandle::status`; the ns M4 engine hooks
(`inject_outbound_on`, `PacketFilter::inbound_from`, `observe_every_message`,
`force_handshake_on`, netstack accept backpressure and ports); the ns data-plane moves (plan
`20261003-1600`: netstack ownership, reassembly, send progress; UDP side channel and
`LinkTransport`; `Nat64Lan` and `Redirect`); throughput and WSS (plan `20261003-1630`:
benchmark harness, engine fast path +17 % / +19 %, netstack fixes, `nsplane-wss`); the ACL and
node L3 gate (plan `20261003-2300`, differential fixtures against ns); the local side (plan
`20261003-2330`: graph primitives, `Masquerade`, Echo reply, `TunSlot`, `host_tun`). ADR
`2026-10-03-data-channel-protocols-in-nsplane`: every data-channel protocol lives in nsplane.

## 2026-10-04 11:00 [release]

Release 0.8.0 (tag `v0.8.0`), the first release under the nsplane name. Quiet-host comparison
on main: nsplane <-> nsplane 8.1 / 8.9 Gbit/s (1 / 4 TCP streams), kernel WireGuard ->
nsplane 7.0, nsplane -> kernel 7.7, wireguard-go 10.0 / 10.1.

## 2026-10-04 15:30 [release]

Release 0.9.0 (tag `v0.9.0`): the remaining ns requests (plan `20261004-1100-ns-requests`,
campaigns RN, RW, RA, RS, RX), all additive. Next: the optimization round (quiet-host
re-measure, multi-stream throughput against wireguard-go, netstack 4-stream anomaly).

## 2026-10-05 20:30 [release]

Release 0.10.0 (tag `v0.10.0`): the optimization round (plan `20261004-1730-optimization`,
campaigns OE, ON, OH). Quiet harness against 0.9.0 main: default 9.60 / 10.39 -> 10.33 /
11.38 Gbit/s (1 / 4 TCP streams), two crypto workers 8.39 / 8.58 -> 11.67 / 12.65, sender CPU
1.24 -> 0.94 s/GB; netstack 6.21 / 2.48 -> 6.85 / 7.29. Next: the deferred ns requests (MF-4,
MF-5, MW-7, MB-x7, MQ-17) and the round's follow-ups.

## 2026-10-06 13:00 [decision]

ADR `2026-10-06-business-agnostic-scope` (owner): nsplane stays a business-agnostic data
plane that ns and other products use. The ACL works on flows, opaque labels and rule IDs, and
product policy is compiled above it. nsgw's requests (docs site `nsgw/next.md` L2, L4, L5, L6)
are recorded in generic form in task `20261006-1300-nsgw-requests`, with what is not planned
and why.

## 2026-10-06 08:00 [release]

Release 0.10.1 (tag `v0.10.1`, branch `release/0.10.x` from v0.10.0). It carries one fix: with
`crypto_workers >= 2`, seals in flight count against the local room, so a full transmit queue
holds back the source instead of dropping. Found by QE-6, campaign `nsplane-q2-202610060900`.

## 2026-10-08 06:00 [release]

Release 0.11.0 (tag `v0.11.0`). It is breaking: nsplane is business-agnostic (ADR
`2026-10-06-business-agnostic-scope`), and the products implement the removed concepts from
`docs/specs/`. The release table is in README Performance. A F1 re-check against 0.10.1 shows
nsplane -> kernel WireGuard at par.

## 2026-10-08 07:00 [decision]

Feature freeze at 0.11.x (ADR `2026-10-08-feature-freeze-0-11`, owner): only bug fixes until
ns and nsgw are integrated.

## 2026-10-12 [release]

Release 0.12.0 (tag `v0.12.0`): local identities, the one feature the owner exempted from the
0.11 freeze. The freeze applies again: bug fixes only.

## 2026-10-12 [release]

Release 0.13.0 (tag `v0.13.0`):
- a peer-keyed, address-family-agnostic flow gate, the second feature the owner exempted from
  the freeze;
- the removal of `arc-swap`, a soundness fix.

The quiet performance pass of both items is pending. The freeze applies again: bug fixes only.

## 2026-10-13 [release]

Release 0.14.0 (tag `v0.14.0`):
- LAN prefix mappings and cryptokey routing per local identity, the third exemption from the
  freeze;
- the fix of the 0.13.0 snapshot-cell read cost.

The remaining performance residuals are tracked in task `20261013-1600-perf-residuals`, to be
fixed as bugs. The freeze applies again: bug fixes only.

## 2026-10-15 [release]

Release 0.14.1 (tag `v0.14.1`), bug fixes only:
- the snapshot cell calls the read closure from one site, so the gate and translator bodies
  inline into their callers again: gate `established/*` 13-20 % and translate 0-9 % below
  0.12.0;
- the later-fragment early return of the inbound ACL path is back to its 0.13.0 cost;
- rustls 0.23.46 in `Cargo.lock` for RUSTSEC-2026-0346 to -0349.

Task `20261013-1600-perf-residuals` keeps PR-3 (two-identity routing cost) open. The freeze
applies: bug fixes only.

## 2026-10-17 [release]

Release 0.14.2 (tag `v0.14.2`), the fourth exception to the freeze (plan
`20261016-1800-route-lookup`), with the public API unchanged:
- allowed-IP tables run a binary search on the prefix lengths in use: one lookup on 10 k
  networks drops from 48 to 16 ns (IPv4) and from 175 to 26 ns (IPv6);
- a per-core route cache of 64 entries, invalidated by every routing change;
- writes at prefix lengths in use update in place; a new or emptied length rebuilds its family
  once per change.

`core_round_trip` 64 B drops from 531 to 417 ns, and the two-identity case from 594 to 421 ns,
which closes PR-3 of task `20261013-1600-perf-residuals`. The freeze applies again: bug fixes
only.

## 2026-10-17 [release] 0.15.0

Release 0.15.0 (tag `v0.15.0`), the fifth exception to the freeze (plan
`20261017-1300-nested-lan-prefixes`, from the ns gateway-as-node plan), additive:
- `TranslationTableBuilder::nested_lans` lets LAN prefixes nest, so a default `0.0.0.0/0`
  behind one peer coexists with more specific prefixes; the longest prefix wins and exact
  addresses (self `eam4`, `eam4`, `peer6_eam4`) win over every prefix;
- a reply under a shorter prefix's /96 that claims a more specific or exact address is dropped;
- `Nat64LanConfig::nested_routes` does the same for `Nat64Lan` routes.

Strict mode stays the default and unchanged. The freeze applies again: bug fixes only.

## 2026-10-17 [release] 0.16.0

Release 0.16.0 (tag `v0.16.0`), the sixth exception to the freeze (plan
`20261017-1800-flow-retirement`, R1 and R2 of task `20261017-1700-flow-lifecycle-request`),
additive:
- `control()` on `TcpConnection`, `UdpFlow`, `UdpReply` and `UdpSocket` returns a `FlowControl`;
  `revoke` is idempotent, sends no FIN or RST, fails the flow's handles and removes only that
  flow's state and queued output from a shared stack;
- `RetirementReceipt` reports `Retired`, `Failed` or `Unknown`, with a cancellation-safe,
  repeatable `wait`; the proof boundary is the stack;
- `bind_context(domain)` attaches an opaque `FlowContext` whose instance is never handed out twice;
- `NetStackHandle::retired_drops` counts output discarded for revoked flows.

Accepted residual: multi-flow UDP send +4.1 % in the netstack micro bench, every other path at
par. R3 (delivery gates) is deferred. The freeze applies again: bug fixes only.

## 2026-10-18 [docs] Documentation standard

Plan `20261018-1000-doc-system` (owner: "可以一起做，完成到D5，不需要L2，你直接做就可以了"),
executed by L1 directly on branch `doc-system`:
- `docs/README.md`: index, document classes, writing rules, templates, delivery table;
- `scripts/check-docs.sh` in `just check` (`just docs`): wording, links, reference coverage;
- usage guide in English and Chinese; its complete program runs as a doctest of
  `nsplane-examples`, fragments are `rust ignore`;
- `docs/reference/<crate>.md` for the eleven published crates, `docs/performance.md` with the
  current numbers, `docs/architecture.md` reduced to the cross-crate design;
  `docs/design.md` removed;
- specs in present tense with the spec header; the generic ACL API design note moved to
  `docs/plan/20261007-0900-business-agnostic-acl-api.md`; eleven ADRs on one header format;
- code comments without plan ids, versions or intentions.

The removed measurement history stays in git and in the plans that produced it.

## 2026-10-18 [release] 0.16.1

Release 0.16.1 (tag `v0.16.1`) on the owner's "合并推送发新版本": the documentation standard of
plan `20261018-1000-doc-system` (merge 24be670). Docs and comments only; no API or behavior
change, so the freeze is not affected.

## 2026-10-20 11:54 [progress]

The owner approved task `20261020-1000-macos-quality-gates` after the UDP repair review.
Plan `20261020-1154-macos-quality-gates` repairs the native macOS gate fixtures and
documentation checker on `fix/udp-icmp-isolation`, without merging or releasing.
The CLI tests use a valid platform interface name and require descriptor validation;
the slot fixture still checks MTU + 1 and truncated oversized reads, exact drop counts,
and subsequent valid packets. The checker supports system Bash 3.2 and native awk,
including empty source and decision-document arrays.

Validation: native macOS `just check` exited 0 (1909 tests passed, 8 configured skips);
the focused CLI/TUN suites passed 85 tests. Documentation self-tests passed with system
Bash 3.2/native awk, the installed Bash, and Linux Bash/awk. The task and plan are
completed; runtime and dependency files are unchanged.

## 2026-10-20 12:24 [progress]

The owner approved task `20261020-1224-darwin-utun-name` for the v0.16.2 release.
The Darwin backend checks the peer address family and registered utun controller
before reading UTUN_OPT_IFNAME. Unix datagram and stream regressions failed on the
old code and pass after the fix; connected UDP is also rejected. Adopted descriptors
retain packet transport and their supplied MTU when interface lookup is unavailable.
A privileged smoke test covers real utun creation, adoption and split.

Validation completed: native macOS just check passed with 1912 tests and 9 configured
skips. The new privileged real-utun smoke passed separately with system authentication.
The task and plan are complete; the reviewed patch has no additional findings.

## 2026-10-20 [release]

Prepare 0.16.2 (tag `v0.16.2`) after the owner merged the UDP repair branch and
approved release. This patch includes UDP asynchronous error isolation, Darwin
utun descriptor validation, synchronized replay/WSS fixtures, and native macOS
quality-gate portability fixes. Workspace versions, internal requirements and
guide examples are updated together; there is no public API change.
The owner explicitly approved the historical `release: 0.16.2` commit title as a
one-time exception to the local cog type allowlist; hooks and permanent rules
remain unchanged.

## 2026-10-24 [release]

Prepare 0.17.0 (tag `v0.17.0`), the seventh freeze exception (plan
`20261024-1600-egress-0-17`, task `20261024-1500-gino-egress-requests`). Three workstreams ran
as an auto-mode BKD campaign (`l1-7f5cstru-20261024-egress017`) and were merged by L1 after
review and a green full gate each:

- W1: transparent termination in nsplane-netstack (prefixes, immediate or decided
  admission with a bounded pending table, RST / ICMP rejects from the dialed address,
  connection limit, counters) and opt-in rate-limited flow decision events from the stack
  and from `FlowGate`. Two A/B rounds found and fixed off-path regressions (FlowGate event
  emission inlined into the hot path; LTO outlining checksum and payload helpers once the
  transparent paths added callers). The remaining multi-threaded four-stream TCP send delta
  (about 4.5 %, fewer instructions at equal IPC, single-CPU at par) was accepted as
  scheduling and layout noise.
- W2: nsplane-ether, an ethernet adapter for one guest with ARP, IPv6 ND / RA and a
  single-lease DHCPv4 server over a length-prefixed stream or a Linux TAP device, verified
  with a real QEMU/KVM guest.
- W3: nsplane-dns, generic DNS serving (codec, `Resolver` trait, static records, fake-address
  pool with reverse lookup, forwarder, UDP/TCP server on sockets or netstack flows). The codec
  is `simple-dns` from `github.com/dotns/simple-dns`, an independent copy maintained by
  dotns with only the protocol crate (tag `v0.12.0-nsplane.3`; ADR
  `2026-10-24-simple-dns-fork`). This partly reverses the 2026-10-15 decision: resolution
  policy stays with the consumer.

Baseline fixes on the way: `rustls-webpki` and `tokio` updated for RUSTSEC-2026-0382 and
RUSTSEC-2026-0386, and nsplane-tun moved to `AsyncFd::register` for tokio 1.54. R5 and R6 of
the request are not done. Known flaky timing tests (`netstack_flow_retirement`,
`netstack_lossy`) failed once each under host load during subtask gates and passed on re-run.

## 2026-10-24 [release]

Prepare 0.18.0 (tag `v0.18.0`), the eighth freeze exception. Four single-issue BKD
workstreams reported to L1, which reviewed each branch and merged it after a green full gate:

- DNS transparent forwarding (plan `20261024-1304-dns-passthrough`): messages nsplane-dns does
  not answer itself (other opcodes, other question counts, records it cannot parse) go to a
  `Forwarder` byte for byte under a `PassthroughPolicy`; the codec parses leniently
  (`simple-dns` tag `v0.12.0-nsplane.4`). The upstream OPT TTL layout is a recorded
  follow-up.
- DNS policy routing (plan `20261024-1313-dns-policy`): `PolicyResolver` with exact, suffix,
  wildcard and default rules, local actions, bounded CNAME chains, `NXDOMAIN` fallback,
  hosts-format text and atomic replacement.
- VM to WireGuard example (plan `20261024-1329-vm-wireguard-example`): `vm_wireguard`,
  verified in process and with a QEMU/KVM guest against wireguard-go, including the ACL. The
  real-guest run found that an accepted outbound echo request did not allow its reply
  unless other-protocol settings were present; fixed in nsplane-acl.
- AF_PACKET frame transport (plan `20261024-1338-af-packet-transport`): `PacketSocket` and
  `ensure_tap` in nsplane-ether for guests whose TAP another process holds, verified with a
  Firecracker/KVM guest against wireguard-go; the virtio-net segmentation moved to
  `nsplane_packet::vnet`. An interleaved A/B on the bench slots measured the TUN offload
  segment and coalesce paths about 28 % faster.

The `simple-dns` protocol crate moved into this repository (`third_party/simple-dns`, plan
`20261024-1437-simple-dns-in-tree`, ADR `2026-10-24-simple-dns-in-tree`) before the release;
`github.com/dotns/simple-dns` is archived.

One run of the release gate failed in
`udp::tests::icmp_recovery_preserves_partial_batches_and_real_errors` (loopback ICMP error
timing under full parallel load); it passed 50 of 50 stress runs alone and the re-run of the
full gate was green.

## 2026-10-24 [release]

Prepare 0.19.0 (tag `v0.19.0`), freeze exceptions nine and ten. Two single-issue BKD
workstreams reported to L1, which reviewed each branch and merged it after a green full gate:

- Neighbor proxy in nsplane-ether (plan `20261024-1454-ether-proxy-arp`): the adapter answers
  ARP and IPv6 neighbor solicitations for every routable address of the guest's link but the
  guest's own, so hosts of the leased prefix other than the gateway are reachable; duplicate
  address detection is never answered. Verified with QEMU and Firecracker guests against
  wireguard-go.
- smoltcp fork on upstream `main` (plan `20261024-1453-smoltcp-upstream-fixes`): tag
  `v0.14.0-nsplane.7` on upstream `24bda3b`, nine fork patches kept, two dropped in favor of
  upstream's equivalent fixes, the tail loss probe reduced to yield to a lower RTO;
  `NetStackConfig::tcp_min_rto` / `tcp_initial_rto` expose upstream's per-socket RTO settings.
  Interleaved A/B on the bench slots: loss-free and bottleneck throughput unchanged, lossy
  medians better, TCP send microbenchmarks about 1-2 % slower (reproducible, not caused by the
  Cubic change; accepted).

## 2026-10-25 [fix]

Revoke reply allowances of rule-accepted flows (task and plan
`20261024-2224-acl-rule-reply-revocation`, GitHub issue #8). A reply allowance recorded for an
inbound flow accepted by an ordinary rule had no dependency and survived policy and identity
changes. Such allowances now carry the flow as their dependency and are re-evaluated after any
generation change; new inbound allowances without a pending dependency derive it once from the
inbound policy. A first version that recorded the dependency on every inbound packet cost up
to +50 ns per packet and was replaced; the shipped version measured (slot 0, interleaved A/B
against main) +1.5 to +3 ns on established inbound flows, +4 to +10 % on new flows and -17 %
on repeated outbound packets.

## 2026-10-25 [release]

Prepare 0.19.1 (tag `v0.19.1`) at the owner's request: the reply allowance revocation fix
(task `20261024-2224-acl-rule-reply-revocation`, GitHub issue #8) and two additive queries
merged from the peer session readiness branch (`peer_has_session`, `NetStackSource::tcp_egress_drained`).
Workspace versions, internal requirements and guide tags synchronized.

## 2026-10-26 [release]

Prepare 0.19.2 (tag `v0.19.2`) at the owner's request: nsplane-tun and nsplane-ether declare
`tokio` 1.54.0, the first release with `AsyncFd::register` (a consumer locked to 1.53 failed to
compile them), and nsplane-noise logs the routine handshake timer events at debug instead of
warn / error (a server with about 110 clients logged some 380 such lines per 30 minutes at the
info level). Workspace versions, internal requirements and guide tags synchronized.

## 2026-10-26 [release]

Prepare 0.19.3 (tag `v0.19.3`) at the owner's request: nsplane-ether and nsplane-tun build for
Linux musl targets (`msg_iovlen` and the `ioctl` request type differ between glibc and musl), and
`just cross` runs clippy for `x86_64-unknown-linux-musl`. Also carries the module splits of
nsplane-core `core.rs` and nsplane-netstack `stack.rs` (pure moves, no API change). Workspace
versions, internal requirements and guide tags synchronized.

## 2026-10-26 08:34 [decision]

Owner decisions on plan `20261026-0822-node-gateway-requests` (task
`20261026-0819-node-gateway-requests`): release A (0.19.3, the vnet IPv4 IHL 10 and `walk_v6`
later-fragment fixes, including the latter's behaviour change) approved as a bug-fix release;
release B (0.20.0: netstack control from the first input, scoped flow-gate decisions, the local
barrier and validated plaintext ingress) approved as the eleventh freeze exception with the
plan's shapes and the recommended answers to O1-O7; release C (0.21.0: netstack ingress labels,
plaintext egress, send receipts) is designed first as one carrier, the packet tag, in a design
note for owner and consumer review, and is not implemented.

## 2026-10-26 [fix]

Fix the two defects of release A (0.19.4), plan `20261026-0822-node-gateway-requests`
(task `20261026-0851-vnet-walk-v6-fixes`), each with its regression test first:

- `vnet::segment` segmented an IPv4 super-packet with IHL 10 as IPv6, because `fix_segment` and
  `pseudo_sum` chose by header length; they now take the IP version. `nsplane-tun`'s coalescer
  keeps the version per group for the same choice (unreachable before: it merges only
  option-less IPv4 headers).
- The flow gate's `walk_v6` ran nine iterations and returned on a later Fragment header, so a
  ninth header passed; the ninth extension header of any kind is now malformed.

Slot A/B against `main`, interleaved, slot 1: `vnet/segment_tcpv4_64k` 3.185 vs 3.183 us (mean
of 3 rounds); `offload/coalesce_tcpv4_48` no regression (B at or below A in all 5 rounds, the
spread too wide to claim a gain); gate `established/*`, `baseline/pass_gate` and the IPv6 cases
within the round-to-round noise. A first `walk_v6` that left the loop with `break` and checked
the next header after it cost `icmp_error/v6` +4 ns (48 to 53 ns, two rounds); the shipped
version keeps the original loop and adds one bound check per header (48.0 / 48.3 ns against
48.9 / 47.9 ns).

## 2026-10-27 [decision]

Owner decision on plan `20261026-0822-node-gateway-requests`: `main` moved to `fb67db9` (0.19.3
released upstream, then the large module split), so release A becomes 0.19.4, and the plan,
release A and the release B workstreams are rebased onto `fb67db9` as new branches and release
B is integrated again.

## 2026-10-27 [release]

Prepare 0.20.0 (not tagged) on `fb67db9`, release B of plan
`20261026-0822-node-gateway-requests` under the eleventh freeze exception (ADR
`2026-10-08-feature-freeze-0-11` amended): scope-qualified flow gate decisions (task
`20261026-0837-scoped-flowgate`), the engine's local barrier and validated plaintext ingress
(task `20261026-0836-local-barrier-plaintext-ingress`), netstack control from the first input
with admission on every stack (task `20261026-0838-first-input-flow-control`), and the fixes of
release A, 0.19.4 (task `20261026-0851-vnet-walk-v6-fixes`). Each branch was rebased onto
`fb67db9` first, its changes moved into the modules of the split; merged in the order plan, A,
W2, W3, W1 on `release/0.20.0-v2`, where the conflicts were the changelogs and the task index
only. Breaking: `NetStackConfig`, `NetStackStats`, `TransparentConfig`, `FlowEventsConfig` and
`PendingProtocol` are `#[non_exhaustive]`. The 0.19.4 section of `CHANGELOG.md` stays as
prepared, unreleased; 0.20.0 lists its fixes under Fixed. Slot A/B of the integrated head
against `fb67db9` (`docs/performance.md`, "0.20.0 against 0.19.3"): the gate's established paths
+1.2 % / +2.0 % (the scoped check, as on its branch); `core_round_trip/1420` +1.7 % (+20 ns,
reproducible; 64-byte and batched round trips unchanged), open; `send_stream` and `local_graph`
within the noise.

## 2026-10-27 [investigation]

`core_round_trip/1420` +20 ns at 0.20.0 against 0.19.3: code placement, not added work. Bisected
by workstream on a quiet host: the bench binaries of release A, W2 and W1 equal `fb67db9`'s, W3
alone and every merge before the version commit measure as `fb67db9`, and the cost appears with
the version commit only; the same source at version 0.20.1 is 1 % faster than 0.19.3, and
`fb67db9` at version 0.20.0 is unchanged. The version enters every symbol hash and moves the
code: `objdump` shows the same instructions (526,948, equal function lengths, differences only
in RIP-relative offsets) and the bench's round-trip routines at another 16-byte offset. No
change made (`docs/performance.md`, "0.20.0 against 0.19.3"). `perf` and `valgrind` are not
available on the host, so instruction counts come from the disassembly, not from counters.

## 2026-10-27 [release]

Release 0.20.0 (tag `v0.20.0`) at the owner's request: release B of plan
`20261026-0822-node-gateway-requests` (netstack control from the first input with admission on
every stack, scope-qualified flow gate decisions, the engine's local barrier and validated
plaintext ingress; five netstack types `#[non_exhaustive]`) and release A, whose two fixes (IPv4
GSO segmentation with IHL 10, the `walk_v6` later-fragment header limit) ship in 0.20.0; 0.19.4
is not released separately and its changelog section is folded into 0.20.0. `main` fast-forwards
to the release head. Workspace versions, internal requirements and guide tags were synchronized
in the version commit.

## 2026-10-27 [decision]

Release C of plan `20261026-0822-node-gateway-requests` approved for implementation as the
twelfth freeze exception (ADR `2026-10-08-feature-freeze-0-11` amended): the packet tag carrier,
netstack ingress labels, plaintext egress and send receipts, with the answers to O8-O14 recorded
in the design note, which is now approved. Tasks for W4, W5 and W6 written; W4 goes first.
Implementation has not started.

## 2026-10-27 [decision]

O15 of the release C design note (plan `20261026-0822-node-gateway-requests`): the
`local_barrier` count window is fixed in nsplane and released as 0.20.1,
implemented and released by the release B barrier's workstream; it is not part of
release C.

## 2026-10-27 [decision]

Release C's labeled-path acceptance allowance (plan `20261026-0822-node-gateway-requests`, W5):
the noise plus 3 %; if TCP misses it, the per-socket label checked after smoltcp's
demultiplexing is measured instead. No owner item of the design note remains open.

## 2026-10-27 [decision]

The owner lifted the 0.11 feature freeze: normal maintenance, with breaking public API changes
called out in the plan and in the CHANGELOG (ADR `2026-10-27-normal-maintenance`, superseding
`2026-10-08-feature-freeze-0-11`).

## 2026-10-27 [fix]

Fix the count window of `EngineHandle::local_barrier` for 0.20.1 (owner decision; task
`20261027-0349-barrier-count-window`, from the gateway-side review of the release C note). The
source task added a read's packets to the shared count only after `PacketSource::recv_batch`
returned, so a barrier taken between the source handing out a packet and the `fetch_add` left
the packet out. Now the source task publishes twice the count plus one while it polls
`recv_batch`, and the barrier yields while that bit is set before it takes its position. The
regression test holds the source task inside the read that hands out a packet with a
controlled source; it fails on 0.20.0 (the barrier passes in 4 ms) and passes with the fix.
Packets of a future `TrackedSender` can be counted at acceptance in a second counter the
barrier reads with the source position. Slot A/B against `v0.20.0`, interleaved, quiet host:
`data_path` (`core_round_trip` and `_batch32`, 64 and 1420 bytes; byte-identical bench
binaries, the fix is outside `nsplane-core`) -0.6 % .. +0.3 %, load 1.2-1.6; `local_graph`,
all 34 cases (no engine in this bench) -1.6 % .. +3.2 %, 31 within 1 %, load 1.2-2.9.
`cargo semver-checks` against `v0.20.0`: no semver update required. A bug fix under normal
maintenance (ADR `2026-10-27-normal-maintenance`): no freeze exception needed.

## 2026-10-27 [release]

Release 0.20.1 (tag `v0.20.1`, as the owner decided): the `local_barrier` count fix
alone (task `20261027-0349-barrier-count-window`), rebased onto `main` at `9e955ee` (0.20.0 plus
docs only, the freeze lifted, so no exception). `main` fast-forwards to the release head.
Workspace versions, internal requirements and guide tags were synchronized in the version
commit.

## 2026-10-27 [fix]

Task `20261027-0537-tk-cleanup`: owner-approved DNS passthrough fixture and source documentation cleanup
from v0.20.1. Reserve both upstream socket protocols before serving; retry only UDP
allocation conflicts. Reconciled baseline drift entries with current code and corrected
comments/rustdoc/README text without runtime changes. Existing historical records are
preserved. The baseline checkout is untouched; delivery targets a branch only.
Verification: deterministic old-fixture AddrInUse failure, normal and forced-allocation-conflict
passthrough runs each 10/10, one complete `just check` (2,405 tests passed, 34 skipped;
36 doctests passed, 40 ignored), and warning-denied workspace rustdoc all passed. Local
review found no introduced issue. The four other-document drift entries remain in tk #184
outside this comment/README scope.

## 2026-10-27 [docs]

The owner expanded task `20261027-0537-tk-cleanup` to the four remaining Markdown
statements and authorized main integration without a tag. Corrected architecture
clock and replay-lock claims, the NAT address-model summary, and appended a dated
correction to the historical optimization plan's dependency constraint. Original process
records are preserved. This follow-up changes Markdown only; `just docs` and `just typos`
passed, and local diff review found no issue.

## 2026-10-27 [release]

Prepare 0.20.2 (tag `v0.20.2`) at the owner's request: wrapper sinks (`MapSink`, `AbortSink`,
`SwapSink`, `Splitter`, `Nat64LanSink`) forward `send_batch_spent` (task
`20261027-0433-sink-spent-forwarding`), `AclFilter` reply allowances and the default `AclEngine`
clock read the coarse monotonic clock (task `20261027-0433-filter-coarse-clock`), plus the DNS
fixture and documentation cleanup merged after 0.20.1. Workspace versions, internal requirements
and guide tags synchronized.

## 2026-10-27 [implementation]

Release C W4 (task `20261027-0305-packet-tag-carrier`, plan `20261026-0822-node-gateway-requests`)
on `feat/packet-tag-carrier` from `v0.20.0`, rebased onto `v0.20.1`: `PacketBuf` tag and
receipt marker, every carrier site of the design note with a test (each copy and clear site
failing before its change),
`Reassembler::push_tagged` / `discard_tagged`, the translator's mixed-tag drop as a new reason
(`TranslatorStats` kept exhaustive: semver-checks additive only). Layout: variant A (64 bytes)
was outside the noise on `local_graph` (`splitter/*` +6.5 to +8.3 % over four rotated rounds),
so variant B (`u32` offsets, 56 bytes) ships; against 0.20.0 it is within the noise on
`data_path`, `udp_offload` and `translate`, faster on `local_graph`, +1.7 % on `vnet`, and
`send_stream` `streams_1` / `flows_{1,4}` are to be re-measured (disturbed runs); measured
before the rebase, against `v0.20.0`. Not merged, not released.

## 2026-10-27 [implementation]

Release C W5 (task `20261027-0305-netstack-ingress-labels`, plan
`20261026-0822-node-gateway-requests`) on `feat/netstack-ingress-labels` from W4's
`feat/packet-tag-carrier` (`dbee734`): netstack ingress labels on every stack (a lifetime
takes the label of its first input, mismatches dropped and counted in `label_mismatch`,
unlabeled ICMP errors accepted, mixed-label fragment sets dropped), `TcpConnection`,
`UdpFlow` and `PendingFlow::ingress_label`, `NetStackHandle::revoke_label` retiring every
lifetime of a label at every stage with ingress positions, `discard_tagged` and tombstones
(`label_revoked`, `NetStackConfig::max_revoked_labels`), a revoked lifetime skipped in the
accept streams under `Immediate` too. Tests first (17 of 19 unit tests failing before), an
e2e incarnation replacement between two engines, labeled `send_stream` cases and the new
`netstack_udp_flow_send` group. Labeled within the noise plus 3 % (TCP after a 64-slot cache
of recent tuples; a per-segment lookup cost +5 %); untagged within the noise except
`netstack_send_1cpu/streams_1` at the edge (+2.1 % median) and the bimodal
`netstack_udp_send/flows_4` (open for the integration's quiet re-measure). `cargo
semver-checks` against `v0.20.1`: no semver update required. Not merged, not released.

## 2026-10-27 [implementation]

Release C W6 (task `20261027-0305-plaintext-egress-send-receipts`, plan
`20261026-0822-node-gateway-requests`) on `feat/plaintext-egress-send-receipts` from W5's
`feat/netstack-ingress-labels` (`25debab`): plaintext egress (`Core::set_plaintext_egress`
and the engine's, a mark that follows the `PeerId`, `Output::Plaintext`, the bounded
`PlaintextEgress` with `DROP_PLAINTEXT_EGRESS_FULL` / `_CLOSED`; tunnel-queued packets stay
sealed, no handshake for data, handshakes for inbound traffic kept) and send receipts
(`EngineBuilder::tracked_sender`, `TrackedSender` / `SendResults`, token = tag, exactly one
`SendResult` per accepted packet through `Output::Tracked` from the core and a receipt table
in the engine; a tracked datagram ends its transmit batch; `NotSent` at every drop site,
`ENGINE_STOPPED` on stop; the local barrier covers accepted packets). `Output` is
`#[non_exhaustive]` (the one break; `cargo semver-checks` against `v0.20.1` reports exactly
`enum_marked_non_exhaustive` on `Output`). Tests first: core 18 of 19 and engine 23 of 28
failing against API stubs; an e2e between two engines over UDP. Untracked traffic within the
noise against `25debab` on `data_path`, `local_graph`, `udp_offload` and `send_stream`
(`netstack_udp_send/flows_4` bimodal on both binaries, left for the integration's quiet
re-measure); tracked packets cost about +1 % on the core round trip and up to +3 % end to end
through an engine. Not merged, not released.

## 2026-10-27 [integration]

Release C of plan `20261026-0822-node-gateway-requests` integrated as 0.21.0 on
`release/0.21.0` from `v0.20.2`, at the owner's request (merge into `main`, tag and
publication wait for the owner): the plan branch, then W4 (`dbee734`), W5 (`25debab`) and W6
(`dfd8ef3`) merged with their commits unchanged; conflicts in documents only. With 0.20.2's
wrapper sinks forwarding `send_batch_spent`, the buffers of the packets they drop reach the
source through `pump`, which clears the tag and the marker: tested over the four wrappers. The
review of W6's deviations against the design note kept all of them and fixed one gap: a
receipt marker an outbound filter set on an untracked packet now gets cleared (O13). The
CHANGELOG `[0.21.0]` section (with the breaking `Output` and `PacketBuf` items and migration
notes), the architecture's contracts for the tag, the receipt marker, send results, plaintext
egress and netstack ingress labels, the freeze ADR's twelfth exception as shipped, and the
plan and task records are written; versions are 0.21.0.

## 2026-10-28 [measurement]

Quiet re-measure of the 0.21.0 integration against `v0.20.2` on slot 0 (every `slot.sh`
invocation started at a 1-minute load below 3; the shared host rose to 4-21 between and within
runs, so `send_stream`, the labeled path and `tracked_send` were repeated as single-round
invocations). `netstack_udp_send/flows_4` is unchanged and not bimodal on a quiet host (477-488
us on both binaries in the clean rounds; the high values came on both binaries in disturbed
rounds). The labeled path is within the noise plus 3 % by median on every case. `local_graph`
is faster, `udp_offload`, `engine_one_way` and the 1420-byte and batched core cases are within
the noise. At or above the edge of the noise, both arriving with the packet tag carrier's step:
`core_round_trip/64` +0.2 % to +5.3 % (median +2.2 %, about 9 ns) with `core_encapsulate/64`
+1.0 % to +4.5 %, and `netstack_send/streams_1` -0.7 % to +4.0 %; raised with the owner.
Tables in `docs/performance.md`.

## 2026-10-28 [decision]

Owner decisions for 0.21.0: release C as integrated on `release/0.21.0` (`bcb68f1`, the packet
tag carrier's untagged cost accepted) ships together with M3 of plan
`20261027-0433-post-freeze-schedule` and the removal of the deprecated `WsFrame` stream carrier
and `TransparentConfig::admission`. M3's open questions are answered as recommended: O1 no idle
(`SessionAge`) expiry for a peer that was never up, O2 one `expirations` counter, O3
`#[non_exhaustive]` on `Event` and `PeerStats` at enum / struct level only, O4
`PeerStats::new`, O5 both observations as follow-up tasks after 0.21.0
(`20261028-0611-expiry-queued-packets-dropped`,
`20261028-0611-session-age-aborts-fresh-handshake`). Merge into `main`, tag and publication
wait for a separate word.

## 2026-10-28 [progress]

M3 and the two removals on `feat/0.21.0-m3-removals` from `release/0.21.0` (`bcb68f1`), merged
back into `release/0.21.0`. `nsplane-noise` `Tunn::expiry_cause` reports `ExpiryCause`
(`SessionAge`, `HandshakeTimeout`); `nsplane-core` `Event::SessionExpired` carries it,
`PeerStats::expirations` and `Event::PeerStats::expirations` count the reported expiries, the
idle expiry of a peer that was not up is not reported, `Event` and `PeerStats` are
`#[non_exhaustive]` and `PeerStats::new` exists; tests first (noise 4 of 5 and core timer tests
6 of 14 failing against stubs; an e2e lagging-subscriber test). Deviation: `Peer` keeps a
handshake watermark instead of an `up` flag, so `core/receive.rs` is unchanged. Removed:
`nsplane-wss`'s stream carrier (client, server, `frame` module, their tests, `thiserror` and
`rcgen`) and `TransparentConfig::admission`. `cargo semver-checks` against `v0.20.2` lists
`Output` (as integrated) plus exactly the planned breaks. Two `data_path` A/B invocations
against `bcb68f1` are within the noise (`docs/performance.md`, "Peer expiry signal").

## 2026-10-28 [release]

Release 0.21.0 (tag `v0.21.0`) at the owner's request: release C of plan
`20261026-0822-node-gateway-requests` (packet tag carrier, netstack ingress labels with label
revocation, plaintext egress, per-packet send receipts), M3 of plan
`20261027-0433-post-freeze-schedule` (peer expiry cause and `expirations`, `Event` and
`PeerStats` `#[non_exhaustive]`), and the removal of the deprecated `nsplane-wss` stream
carrier and `TransparentConfig::admission`. The owner accepted the unsealed-keepalive deviation
of M3 and the `data_path` A/B as noise. Before the tag: the CHANGELOG date set to the release
date, the normal-maintenance ADR records the removals; `nsplane-wss` keeps tokio's `io-util`
feature, because `tokio-tungstenite`'s `handshake` feature enables it too, so no gate can show
the crate's own need (its library code uses no `io-util` API). Gates on the release head:
`just check` passed; `just cross` ran its Windows line only (passed) and `just test-windows`
was replaced by a build of the same Windows test binaries (passed), because this host has no
`cargo-zigbuild`, `zig`, musl target or `wine`; the owner accepted this. `release/0.21.0`
merged into `main` with a merge commit; plan `20261026-0822-node-gateway-requests` and task
`20261026-0819-node-gateway-requests` completed.

## 2026-10-28 16:38 [progress]

Completed `20261028-1630-plaintext-ipv4-validation` (tk #748/#749): plaintext IPv4 requires a valid IHL
and total length covering its header before address checks and filters. Added three
regression tests for malformed bounds, valid options/header-only packets, IPv6 payload
bounds and padding. RED reproduced zero IHL; all eight plaintext tests passed after the fix.
Changed Cargo repository metadata and documented the padding limit's 1280-byte
inner floor. Rustdoc, reference and release notes match. `just check` passed with six build
jobs: 2,458 tests passed, 34 skipped, and all remaining gates passed. Local diff review found
no remaining issue. The encrypted tunnel's analogous IPv4 check is tracked as tk #754;
baseline follow-ups #743/#744 remain for alignment after integration.

## 2026-10-28 16:51 [progress]

Completed `20261028-1644-decapsulated-ipv4-validation` (tk #754): encrypted IPv4
now requires IHL >= 5 and header length <= declared total length <= buffer.
RED reproduced delivery of zero-IHL IPv4; GREEN passed all 58 noise tests, including
all three receive APIs, unchanged data accounting/timers, options and keepalive/IPv6.
Updated rustdoc, reference and release notes. `just check` passed with six build jobs:
2,461 tests passed, 34 skipped; all other gates passed. Review found no further issue.
Receive-path audit confirmed error logging/drop precedes core accounting and events;
replay/session and authenticated-packet timers retain existing invalid-IP semantics.
Destination extraction is downstream of validation and the packet parser already checks
IPv4 bounds. Baseline alignment after integration is noted on existing tk #743.

## 2026-11-05 [BUG-P1]

Echo requests and replies require code zero before Gate admission or state reuse.
Echo state accepts only the original request direction and the correlated reverse reply.
Other ICMP codes, quoted errors, PMTU and TCP/UDP behavior are preserved. Public APIs
and policy encodings are unchanged.

Prior validation passed all seven focused regressions, all 330 ACL tests and the full
workspace checks, including 2496 tests with 34 existing ignored tests. The independent
reference model retains its seeds and test populations with the corrected direction rule.

## 2026-11-05 [release]

Prepared 0.22.0 workspace versions, internal path requirements, local lockfile package
versions and release notes. Runtime code, tests, external dependencies, compiler settings
and guide URLs are unchanged. The versioned revision requires the complete workspace
checks before publication.

## 2026-11-06 [progress]

Netstack label review follow-ups for 0.22.0: connected UDP keeps checking its label, including
`None`, now pinned by a test and listed as breaking; the device's TCP label table holds labeled
lifetimes only, so an unlabeled stack skips the output lookup; the release notes list the
labeled active APIs and the `mixed_tags` semantics.

## 2026-11-06 [release]

Released 0.22.0: the labeled active netstack APIs, the connected UDP label check (breaking),
`Splitter` runs and `SlotSink` spent buffers, the Echo and IPv4 header validation.

## 2026-11-06 23:38 [BUG-P1]

Accept valid TCP zero checksum fields in both RFC 7915 translation directions and
ICMP quotations. Masquerade accepts valid TCP/ICMPv6 zero fields and preserves zero
when recomputing; UDP keeps its family-specific absent/invalid handling and wire
normalization. Added zero-input, incremental next-hop, quotation, masquerade and
real user-space TCP regressions. The complete `just check` gate passed. An unrelated
DNS fixture port collision was reproduced on the unchanged base and deferred.

## 2026-11-07 [fix]

A bare SYN for a tuple with a socket no longer reaches a free listener: dropped mid handshake,
challenged on a synchronized socket. The challenge is four rewritten copies of the SYN, as
smoltcp ignores a bare SYN there and exposes no sequence numbers; a fork change could replace it.

## 2026-11-07 [release]

Released 0.22.1: NAT accepts valid zero TCP and ICMP checksums, and a repeated SYN stays away
from free listeners, so packet loss no longer resets a client and a client that reuses a port
gets past a stale connection.

## 2026-11-10 [release]

Released 0.22.2: smoltcp fork `v0.14.0-nsplane.8` takes the ACK of an empty segment past a
closed receive window, so a TCP connection whose two windows are both closed no longer stalls
for good (seen as a 60 s stall in about 1 of 25 TUN-to-netstack echoes).

## 2026-11-11 [progress]

Repository audit of `857f34f` (all non-test code of every crate read; examples sampled). Seven
fix tasks from it are completed on branch `fix/audit-20261111`: persistent keepalive after an
expiry and the cookie holder rate limit (noise), the responder queue flush (core), the Splitter
gone sink, the DNS TCP cap and forwarder IDs, CLI and UAPI hardening, NAT64-LAN checksums, and
the DHCP rebind and periodic router advertisement (ether). Left open for the owner: `adopt_fd`
and `Tun::from_raw_fd` are safe functions over `OwnedFd::from_raw_fd` (a fix breaks the API),
and `SwapSink` still forwards the `BrokenPipe` of its current sink.

## 2026-11-11 [progress]

Second batch from the audit of `857f34f`, five tasks: raw descriptor adoption removed from
the `nsplane-tun` API (the CLI adopts the numbers itself, first thing in `main`), noise
hardening (all-zero Diffie-Hellman results, two panics, wiped key material, saturating
counters), the one-pass peer listing, driver and netstack robustness (bounded UDP read
retries, a receive backoff in the engine, limited capacity warnings), and the UAPI socket
mode, path check and connection cap with jitter for the WSS reconnect and the router
advertisement interval. Not changed after a look: the O(N) local port bookkeeping of outbound
netstack connections, which follows the state of the smoltcp sockets.

## 2026-11-12 [progress]

Third batch from the audit of `857f34f`, nine tasks for the remaining P3 items: per-peer and
per-source shares with paced sweeps (acl, nat, the DNS fake pool, the reassembly table),
netstack scaling (signalled connections only per driver turn, no idle timer, connection and
listener limits), WSS write batching and idle sessions, `SwapSink` recovery with a backoff
and a batch contract check in the engine (`DROP_SINK_ERROR`), TUN robustness (Wintun loading
by absolute path, MTU watching, read sizing, utun framing in `TunSlot`), transient transport
errors on ethernet ports, and wiped keys, cheap accessors and a per-peer allowed IP index
(noise, core). Reviewed without a change: DHCP against RFC 2131, NDP against RFC 4861, the
fairness of the shared WSS inbound queue, `SnapshotCell` retention, the timer tick (under
1 ms at 20 000 idle peers). Left open: NAT64-LAN fragment translation, the linear socket walk
of the smoltcp fork per packet, and oldest-first bulk peer removal.

## 2026-11-12 [progress]

Fourth batch from the audit of `857f34f`, with the first runs on real Windows and macOS
hosts: one IPv6 extension header walker in `nsplane-packet` (used by the flow gate and the
netstack ownership check; the NAT and reassembly walks stay, for speed and for their
two-byte read), property tests for the parsers of seven crates (two defects found and
fixed: a UDP super-packet of another IP version, an unchecked IPv6 atomic fragment), the
batch contract in `pump` and `Splitter`, and two sockets for `[::]` on Windows. Tests for a
real Wintun adapter and a real utun interface were added and run on the hosts. Found on the
hosts and fixed: a send marked CE fails on Windows (sent as ECT(0)), and macOS binds
`[::]:port` while another socket holds the IPv4 port (now probed first). Two gaps needed
`unsafe`, a same-user bind of a specific local address on Windows and the supplementary
GIDs kept on macOS: by the owner's decision the new crate `nsplane-sys` holds the two calls
behind safe functions (`20261112-0202-sys-wrapper-crate`). The observations of the property
tests were settled in `20261112-0201-property-test-followups`: six defects fixed, among them
a DNS policy bypass through a dot inside a label, two kept as deliberate.

## 2026-11-12 [release]

Released 0.23.0: the fixes of the audit of `857f34f` in four batches, the new crate
`nsplane-sys`, and the first runs of the tests on real Windows 11 and macOS hosts. Breaking:
`nsplane_tun::adopt_fd` and `Tun::from_raw_fd` are removed.

## 2026-11-18 [release]

Released 0.24.0: fixes from a downstream fault check. A peer reset and the idle timeout end a
`TcpConnection` read with `ConnectionReset` or `TimedOut` (breaking), the idle timeout no
longer leaves a hole in a paused reader's stream, a lost fast retransmission is resent by the
probe, and a Windows exclusive open after a killed holder succeeds. smoltcp fork
`v0.14.0-nsplane.9`, rebased on the current upstream.
## 2026-11-18 00:30 [progress]

Plan `20261117-1556-cross-host-network-perf` approved; work items 1 and 2 done. A consumer's
report of Wi-Fi loss on macOS did not hold (an unpaced-burst artefact; the tunnel ran at 205
to 540 Mbit/s on that link), but its slow transfer led to a defect: `netstack_held.rs`
reproduces a TCP sender that takes late acknowledgements for losses once its first round
trips were fast. Filed as `20261118-0001-probe-timeout-on-held-acks` (smoltcp fork, waits
for approval); a candidate fix was tried on a copy of the fork.

## 2026-11-18 00:30 [pitfall]

- macOS 26: a process detached from its SSH session (`nohup ... &`) got `EHOSTUNREACH` for
  every send to a LAN address; the same binary in the session's foreground did not. Remote
  bench processes must stay in the foreground of an open session.
- A link wrapper that holds packets must let a connection's first messages pass at once,
  or the sender's first RTT sample already contains the delay and the defect above stays
  hidden; with a racy first sample the same test passed in 3.9 s or ran for minutes.

## 2026-11-18 03:00 [progress]

Work item 4 of `20261117-1556-cross-host-network-perf` done: `scripts/bench/netem.sh`
reproduces the late-acknowledgement stall through real kernel paths and showed that any
growth of the round trip after the first measurement triggers it. It also found netstack
TCP 8 to 20 times slower than kernel TCP on a reordering link, filed as
`20261118-0002-reordering-tolerance`.

## 2026-11-18 03:00 [pitfall]

- A router container between two docker networks forwards nothing: the host's bridge
  filtering drops it. One network, host routes through a third container and a `prio` qdisc
  with one band per destination works.
- `tc netem` on a sender's own interface is no stand-in for a remote queue: TCP small queues
  keep a kernel sender at a few packets per slot.
- In bash 5, `wait` without arguments also waits for a `>(tee ...)` process substitution
  and never returns; wait for the job's PID.
- `netem delay` with jitter reorders packets; a pure delay needs no second argument.


## 2026-11-18 19:07 [progress]

Tasks `20261118-0001-probe-timeout-on-held-acks` and `20261118-0002-reordering-tolerance`
done (owner: fix both): smoltcp fork tag `v0.14.0-nsplane.11`, nsplane-netstack on it with
256 assembler ranges, `netstack_held`'s asserted tests enabled, `netstack_jitter` added.
Late transfers on held and delayed links take what the link takes from the start instead of
stalling, `jitter20` 8.6 s to 0.65 s, `jitter100` 43 s to 3.2 s. `loss5` unchanged, filed
as `20261118-1832-timeouts-under-heavy-loss`.

## 2026-11-18 19:07 [pitfall]

- One lab run per cell hid regressions of the first versions of the fix: a self-feeding
  RTT sample on lossy links (`loss5` doubled), a lost record of the window before the first
  of two needless fast retransmits (one run in ten 2 to 5 times slower). Repeat a profile
  several times and compare with the previous fork tag in process before trusting a number.
- A timing test that passes alone can fail in `just check`: under the parallel test run
  the first RTT samples of a connection are a few milliseconds instead of zero, which put
  the probe timeout just below the held link's delay and exposed a state the quiet run
  never reached. Run new timing tests under `cargo nextest run -p nsplane-e2e` as well.
- "Cut the window now, restore it when the peer reports the retransmission as a duplicate"
  needs the reports to match the retransmissions one to one. They do not when a
  retransmission starts at SND.UNA after a partial ACK: it straddles the peer's RCV.NXT and
  is not reported. Waiting for the evidence before the cut needs no count.
- A report of a duplicate (RFC 2883) needs its ACK number at or above the block's right
  edge; a block above the ACK is an ordinary SACK block.
- In zsh `$S:$S:ro` applies history modifiers to `$S`; docker mounts with a `:ro` suffix
  belong in a bash script.

## 2026-11-18 20:45 [progress]

Plan `20261117-1556-cross-host-network-perf` completed: `net_probe`,
`scripts/bench/cross-host.sh` (`just bench-cross`), `netem.sh` profile `held-data300`, and
`docs/performance.md`, Across hosts and networks (macOS on Wi-Fi, the Windows VM, the Wi-Fi
link with held egress, macOS utun against wireguard-go). The netstack tunnel loses nothing
where the raw path loses nothing; the reported Wi-Fi loss is the queue's answer to an
unpaced 4 MiB burst. Open: `20261118-2040-windows-tun-bench-row`.

## 2026-11-18 20:45 [pitfall]

- bash reads a script as it runs: editing `cross-host.sh` during a run ended it with a
  syntax error at the next line read. Do not edit a bench script while it runs.
- `netem slot` keeps the default queue of 1000 packets: at 50 Mbit/s a 300 ms slot collects
  more, and the rest is dropped at the shaping point. A held profile above about 30 Mbit/s
  needs `limit`.
- `pgrep -f PATTERN` in an until-loop matches the loop's own shell; bracket one character.

## 2026-11-19 [release]

Released 0.24.1: the netstack TCP fix for late and overtaken segments (smoltcp fork
`v0.14.0-nsplane.11`, 256 assembler ranges), with `net_probe`, `scripts/bench/netem.sh` and
`scripts/bench/cross-host.sh`.

## 2026-11-19 [progress]

Three open defects fixed (owner: fix them all). `20261118-1832-timeouts-under-heavy-loss`:
smoltcp fork tag `v0.14.0-nsplane.12` repeats the probe; `loss5` 0.2 to 10 s became 1.0 to
2.9 s. `20261028-0611-expiry-queued-packets-dropped`: packets queued behind a handshake
are reported as `reasons::SESSION_EXPIRED` drops when the tunnel expires.
`20261028-0611-session-age-aborts-fresh-handshake`: the 540 s age limit waits for a
handshake attempt under way.

## 2026-11-19 [pitfall]

- A stall with no sign of loss is not always a lost tail: smoltcp answers a burst with one
  ACK, so one lost ACK hides a whole delivered flight. Trace both ends before naming the
  cause; the sender's state alone suggested lost probes in recovery, which was the rarer
  case.
- `netem.sh` discards the containers' stderr; to trace a run, print the lines from
  `/client.log` and `/server.log` before the pair stops.

## 2026-11-20 [release]

Released 0.24.2: the repeated loss probe (smoltcp fork `v0.14.0-nsplane.12`), the idle
expiry that waits for a handshake attempt under way, and `reasons::SESSION_EXPIRED` drops
for the packets an expiry discards.

## 2026-11-21 [progress]

`tun_node` runs on Windows (Wintun). With it, `20261006-1700-windows-smoke-for-ns` was run
on the Windows 11 test VM (steps 1 to 5 pass; step 3 shows no "Not Present" adapter, the
device is a Plug and Play ghost) and `20261118-2040-windows-tun-bench-row` got its row in
`docs/performance.md`. The smoke found a defect in the exclusive open: a `Down` interface
row that outlives the removed adapter was refused as a live holder; it is now replaced.

## 2026-11-21 [pitfall]

- After Wintun logs `Removed orphaned adapter`, the alias can keep converting to an
  interface row (`OperStatus` Down) for minutes. Whether Wintun opens the name tells a held
  adapter from that row; `OperStatus` alone does not.
- On the VM a harness that goes on after a failed first start tracks the wrong process:
  the "second" start becomes the holder. Abort the scenario when step 1 fails.

## 2026-11-22 [release]

Released 0.24.3: the exclusive Wintun open replaces the `Down` interface row a removed
adapter leaves behind, and the `tun_node` example runs on Windows.

## 2026-11-24 16:24 [progress]

Completed the authenticated handshake reply and first-contact re-arm plan
(`20261124-1607-first-contact-handshake`). The affected core and transport tests passed
in the workspace gate, and the gateway built against the local `0.25.0-rc.1` packages.

## 2026-11-24 16:46 [progress]

Completed the handshake formatting order follow-up (`20261124-1634-handshake-format-order`). The engine stamps
initiations with its monotonic clock at successful formatting. The regression
tests confirm that stale and equal-time confirmations do not spend the budget. The workspace gate and gateway build passed.

## 2026-11-27 04:55 [progress]

Added exact reset retirement for inbound TCP authorizations and optional
egress metadata on forced handshake initiations. The focused flow and
transport tests passed. The workspace gate passed with 2,809 tests
passed and 38 configured skips.

## 2026-11-29 06:29 [documentation]

Document the admitted Linux UDP test-runner buffer capacity. All 2,809 original
nonignored cases pass in a matching-kernel owned environment, with 38 original
ignores and every remaining source gate, including the 17-package Rust 1.95 MSRV
check. Original host failures remain retained; no production, test, dependency,
traffic, deadline or host-configuration change is made. PMA task
`20261129-0124-udp-buffer-qualification`.

## 2026-12-02 16:04 [progress]

Completed the opt-in TCP window tuning plan. The controlled 80 ms RTT test
moved from 6.55 to 197.08 Mbit/s without loss. Stopped-reader and concurrent
budget tests passed. The default and all-feature reverse dependency suites
passed with zero retries.

## 2026-12-02 16:42 [progress]

Qualified TCP tuning with shared memory accounting, receive-only RTT
measurement, idle ring reclamation, and ingress independent of egress
capacity. All deterministic loss comparisons beat their fixed-ring
controls. The tagged dependency and lockfile passed review verification.

## 2026-12-02 17:13 [progress]

Qualified TCP tuning without a startup warm-up. The fork paces from the
congestion window and qualifies startup delay over multiple RTT samples.
The receive tuner filters upper bounds and releases excess receive rings
while the connection stays open. The existing dependency tag and lockfile
now select the revised fork.

## 2026-12-03 05:24 [decision]

Window tuning ships with selective recovery: `nsplane-netstack` pins smoltcp fork tag
`v0.14.0-nsplane.15`, fetched from the private fork repository, and `deny.toml` allows
that source. Pacing stays on for tuned sockets; fixed-buffer sockets negotiate SACK
without pacing, since pacing them showed no consistent gain. PMA task
`20261203-0524-tcp-sack-dependency`.

## 2026-12-08 05:00 UTC [progress]

Expose TCP send pacing for fixed socket buffers and retain automatic pacing for tuned buffers.

## 2026-12-08 13:18 [progress]

The paced TCP sender investigation measured the effect of millisecond RTT
rounding and short driver waits. The local dependency patch uses
microsecond ACK RTT and a bounded send quantum. The in-memory throughput
and CPU floors and the 40 ms policer comparison passed. The workspace
dependency tag remains at its released revision.

## 2026-12-08 13:46 [progress]

The local paced send patch resumes socket scans after transmit exhaustion
and requires fresh ACK RTT evidence before enabling the fast pacing paths.
The fairness, idle restart, and late-probe tests passed, and the high-rate
and policed comparisons met their targets.

## 2026-12-09 [dependency]

Move the netstack dependency to fork tag `v0.14.0-nsplane.16` for bounded
TCP pacing, fair transmit resumption and fresh RTT evidence. The controlled
clock regression covers loss recovery with fixed-buffer pacing enabled.

## 2026-12-09 08:01 [progress]

The flow gate issues exact identities for outbound TCP flows and lets the owner record close
progress and retire them. The identity is issued on an enforced initial SYN in the same
critical section that creates or matches the flow. Retirement releases the flow and its
counts at once after the owner fences its output. An identified flow survives an
Enforce-to-Observe downgrade, and its owner can still clean it up. UDP is deferred. The ns
review answers found that main already passes consumer FIN and RST through the same gate
entry.

## 2026-12-09 09:53 [decision]

Outbound TCP identities go only to the evaluation that creates the lifetime. The PR review
showed that adopting an untracked flow let one identity reach several callers. A later SYN
now reports none, whatever its sequence number, and untracked flows are never adopted.
Retirement does not drop remembered first fragments, so later fragments pass until their
own deadline. The race test now proves overlap with counters.

## 2026-12-17 [progress]

`20261217-1000-crypto-deps-curve25519-5`: `x25519-dalek` and `ed25519-dalek` 3.0 on
`curve25519-dalek` 5.1, the RustCrypto crates on their `digest` 0.11 line, `getrandom` 0.4
in place of `rand_core` 0.6, locked dependencies updated. The RUSTSEC-2026-0620 waiver is
gone. Breaking for consumers that generated keys with `random_from_rng(OsRng)`.

## 2026-12-17 [pitfall]

- `rand_core` 0.10 has no `OsRng`; `x25519-dalek` 3.0 offers `random()` behind its
  `getrandom` feature.
- `aead` 0.6 arrays (`hybrid-array`) convert from slices only with `try_from`; the old
  `GenericArray::from_slice` panicked on a wrong length instead.

## 2026-12-18 [release]

Released 0.25.0 after eight release candidates: netstack window auto-tuning with SACK
recovery and pacing, exact TCP flow close and retirement in the ACL gate, explicit path
receipts and handshake reply approval, and the move to `curve25519-dalek` 5.

## 2026-12-19 [release]

Released 0.25.1: the cookie cipher wipes its key material and unused keystream again
(`chacha20poly1305/zeroize`, `cipher/zeroize`), BLAKE2s and Poly1305 wipe their state, and
HMAC-BLAKE2s is computed in the crate with wiped key pads.

## 2026-12-19 [pitfall]

- A major upgrade of a RustCrypto crate can turn wiping from unconditional into a feature
  that is off by default; nothing fails. Compare `cargo tree -e features` before and after
  an upgrade, and assert `ZeroizeOnDrop` at compile time where a type offers it.
- `hmac::SimpleHmac` keeps the padded key and has no wiping of its own; its `zeroize`
  feature only reaches the digest.

## 2026-12-27 [progress]

`20261227-1931-crossing-initiations`: a handshake attempt stays open when the peer's crossing
initiation is answered, until either handshake completes. Local packets no longer replace
the open initiation, and the retry timer and `REKEY_ATTEMPT_TIME` cover it.

## 2026-12-27 [progress]

`20261227-1938-tcp-peer-timeout`: a quiet netstack TCP connection stays open while its peer answers.
`NetStackConfig::tcp_peer_timeout` (default 5 minutes, with keep-alive probes) ends the ones
whose peer is gone, `tcp_idle_timeout` (default off) is the former limit on application
bytes, and `tcp_connect_timeout` replaces the 20 s constant.

## 2026-12-27 [pitfall]

- smoltcp's socket timeout fires on a quiet socket even without unacknowledged data, so it
  needs keep-alive. It closes the socket like a normal end, so the bridge has to tell it
  from the peer's FIN or the reader gets `Ok(0)` for a lost peer.
- `set_keep_alive` on an idle established socket probes at once; set it when the socket is
  created.

## 2026-12-27 [progress]

`20261227-2018-answered-session-slot`: the session of an answered initiation skips the ring slot of the
current session, so it neither sends before its confirmation nor replaces a working session.

## 2026-12-27 [progress]

`20261227-1900-mtu-step-recovery`: smoltcp fork tag `v0.14.0-nsplane.17`. Losses among the data
resent for a new path MTU start selective recovery instead of one probe for each hole.

## 2026-12-28 [release]

Released 0.26.0: quiet netstack TCP connections stay open while their peer answers
(`tcp_peer_timeout`, `tcp_idle_timeout`, `tcp_connect_timeout`), crossing handshakes and
answered sessions in nsplane-noise, ICMPv6 errors in `Masquerade`, smoltcp fork tag
`v0.14.0-nsplane.17`, and `nsplane-tun` on `windows-sys` 0.101.

## 2026-12-28 [pitfall]

- `just check` does not compile for Windows. 0.25.0 and 0.25.1 were released with a
  `nsplane-tun` that does not build there; run `just cross` and `just test-windows` after
  every dependency update and before every release.
- A test that asserts silence on a revoked TCP tuple must allow the stateless RST: the peer
  is not told of a revoke, and its next segment gets one.

## 2026-12-28 [pitfall]

`20261228-0142-bulk-send-code-layout`: the function order alone moves `send_stream` by up to 9 %. A
difference of a few percent between two builds says nothing until it holds over several
orders (`-C link-arg=-Wl,--shuffle-sections=.text*=<seed>`). The 2 to 5 % between 0.25.1 and
0.26.0 did not.
