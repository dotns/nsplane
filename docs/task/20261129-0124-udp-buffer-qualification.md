# 20261129-0124-udp-buffer-qualification Diagnose UDP burst and offload qualification failures

- **status**: completed
- **priority**: P1
- **owner**: worker/udp-qualification-20261129T0124
- **createdAt**: 2026-11-29 01:24 UTC
- **relatedPlan**: [UDP qualification](../plan/20261129-0124-udp-buffer-qualification.md)

## Description

Current default head d079dcac full source gate runs2809tests:2807pass and two UDP tests fail at their original5second bounds. The burst512x1420test sends before receiving; the IPv6 offload worker bulk test reports effective socket buffers425984bytes and misses a packet. Host receive/send caps are212992bytes. Preserve full-run evidence and distinguish a host-capacity precondition from a transport, worker or test-lifecycle defect before repairing anything.

## ActiveForm

Completed the entire original corpus and every remaining gate in the admitted environment; documenting the runner precondition.

## Dependencies

- **blocked by**: owned runtime/compilation budget
- **blocks**: complete shared dataplane qualification

## Notes

Full tier. The user authorizes continuous correct testing, justified repairs and reviewed delivery without waiting for CI. Initial investigation only. Preserve original packet counts, windows, deadlines, ordering and drop assertions. No host sysctl, DNS, route, MTU, service profile or unrelated namespace mutation. A later isolated pass does not erase these original failures. No automatic retry, larger timeout, reduced packet count/window or silent skip is an accepted repair. Any controlled environment must be fully owned and explicitly attributed. No product change has been selected.


The transport contract explicitly permits OS buffer clamping. The retained full-run sockets report425984bytes while the host caps requests at212992. Linux [socket documentation](https://man7.org/linux/man-pages/man7/socket.7.html) explains the doubled bookkeeping value. The [Linux6.12sysctl implementation](https://raw.githubusercontent.com/torvalds/linux/v6.12/net/core/sysctl_net_core.c) leaves receive/send maxima shared and read-only outside the initial network namespace. An owned read-only network-none container sees the same limits and is verified removed. Do not attempt per-container sysctl writes or host tuning. Original traffic/drop diagnostics are still needed; no failure is excused or relabelled.


## Owned diagnostic queued

Use source-context cleaning under both owned locks, then list exact original test identities and verify dep-info points to this worktree before execution. Run each of the two original failed cases once as a causal diagnostic, preserving512windows, counts, offload,5sdeadlines and assertions. Sample only UDP socket inodes held by these child processes through read-only procfs; record receive-queue maxima and kernel drops. No host sysctl or routing changes. Diagnostic completion is separate from business acceptance.


## Corrected observer and guest preparation preflights

The actual original burst and worker-offload cases both fail after verified source preparation; no owned sockets were collected by the earlier observer. Independent readiness probes now establish that the corrected observer sees newly owned IPv4/IPv6 loopback sockets and a child spawned by a non-leader thread. The legacy traversal misses that child; the corrected traversal finds it. No original business case or UDP traffic is executed by these preflights, and the child is verified terminated.

The initial guest image is retired before any host case or guest because its ELF interpreter lost executable mode during staging. The successor verifies the interpreter at0555, uses explicit owned firmware paths, retains the preflighted observer bytes and guarantees child teardown while both resource locks remain held. It keeps the same frozen original test binaries,5sdeadlines and512/4096traffic. It is queued; no guest outcome or whole-source pass is claimed. Host kernel parameters remain unchanged.

## Causal control results and complete-corpus follow-up

The corrected read-only observer records five drops on the original burst test's own receive socket while that unchanged host case fails. In one fully owned KVM guest using the matching host kernel and the same frozen original test binaries, the low-capacity burst fails, then the admitted 4 MiB receive/send capacity passes both the original burst and IPv6 worker-offload bulk cases. All original 512/4096 traffic, ordering, offload, ordinary test UID and five-second deadlines remain unchanged. The guest exits cleanly; the host limits are verified unchanged. This demonstrates the burst test's capacity precondition and a passing original worker-offload case in the admitted environment. There is no low-capacity guest worker control, so the worker's earlier host failure is not attributed solely to capacity. This is not a whole-source pass or a transport behavior repair.

Proceed with explicit disjoint execution shards: run the other 2,807 original nonignored identities on the host and attribute the two kernel-capacity cases to their successful identical-source guest executions. Prove the complete identity union against the unfiltered 2,809-case listing, with exactly the original 38 configured ignores and no duplicates or missing identities. Reuse the guest controls only after verifying source, package/feature configuration and frozen artifact provenance; do not relabel them as new executions. Run all remaining declared formatting, Clippy, documentation, supply-chain, MSRV, examples, terminology and documentation gates. Retain the original literal full-run failure and every diagnostic result. Any further failure remains a failure and is investigated without automatic retry.

## Complete corpus in one admitted environment

The explicit host shard executes all 2807 selected cases:2806pass and one actual IPv4 worker-offload bulk case fails at its original five-second bound. Its sockets report425984bytes. Together with the two separately attributed guest cases, this is still not a complete pass. Preserve this failed shard and its original40reportedskips:38configuredignores plus the two explicitly attributed capacity cases. No remaining declared static gate executes after the failed shard.

Qualify the entire original2809nonignored case set in one fully owned matching-kernel guest, with the original38configuredignores, all workspace features, original four-thread Nextest execution and each original traffic/deadline/assertion. Use2vCPUand2GiB for the full corpus. Admit4MiB socket capacity only in that guest; host settings remain unchanged. The193test executables occupy approximately11GiBon disk, so expose only an owned frozen source/artifact bundle through a read-only virtual filesystem. Never expose host root, credentials or mutable target directories. First run a no-business-case infrastructure preflight for matching kernel modules, the identical static Nextest executable, ordinary UID and verified read-only export/teardown.

[Nextest build reuse](https://nexte.st/docs/ci-features/archiving/) supports separate binary and Cargo metadata, without installing Cargo on the execution machine. Preserve original absolute source/auxiliary-binary paths in the guest to handle compile-time path constants. Record every artifact hash, source provenance and exact identity union before execution. The full guest result and every remaining declared formatting/Clippy/documentation/supply-chain/MSRV/example/terminology/documentation gate are required before whole-source acceptance. This changes the admitted execution environment, not the tests or production buffer contract.


## Completed admitted-environment qualification

The fresh guarded full workspace/all-feature build produces the original 193 test binaries. A read-only immutable source/artifact bundle passes a complete list-only identity check before any business execution. One matching-kernel owned guest then executes all 2,809 original nonignored identities successfully with exactly 38 configured ignores, four Nextest threads, two virtual CPUs, 2 GiB memory, the ordinary test UID and admitted 4 MiB socket-buffer requests. Original packet counts, windows, offload paths, five-second bounds and assertions remain unchanged; no retries or exclusions are added. The complete run takes approximately 91 seconds.

Every remaining declared gate passes: formatting, Clippy, doctests, dependency checks, spelling, all 17 declared-MSRV package checks on actual Rust 1.95, examples, product terms and documentation. The guest exits cleanly and host receive/send maxima remain 212,992 bytes. Initial host failures, the failed host shard, causal burst low/high control and all preparation failures remain retained. The read-only init staging failure executes no business case; its successor resumes the verified immutable bundle without rebuilding or rerunning tests.

The README now documents the test runner capacity precondition. No Rust, test, dependency, timeout, traffic or production buffer behavior changes. The low-capacity worker cause has not been isolated independently, so this records complete qualification in the admitted environment rather than claiming every host worker failure is solely a buffer issue. The broader continuous stack and historical stability investigations remain open. Final changed-document checks and source review accompany delivery.

- complete: The original2809/38corpus and all declared gates pass in the admitted owned environment. Preserve host failures and limited worker-causality claim; deliver only README/PMA documentation.
