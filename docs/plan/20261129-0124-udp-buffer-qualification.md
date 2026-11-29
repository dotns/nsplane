# 20261129-0124-udp-buffer-qualification Diagnose UDP burst and offload qualification failures

- **status**: completed
- **createdAt**: 2026-11-29 01:24 UTC
- **approvedAt**: 2026-11-29 01:24 UTC
- **relatedTask**: 20261129-0124-udp-buffer-qualification

## Context

The full-gate failures are burst_fits_default_buffer and bulk_transfer_ipv6_offload_on_on_workers. The OS grants425984bytes despite the transport's default request. A512datagram burst of1420bytes exceeds that amount in payload alone, while tests deliberately defer receive or send a512packet window. This is a causal hypothesis about admitted capacity, not a demonstrated production repair.

## Proposal

Read transport buffer requests, kernel-limit handling and the original test harness. Capture exact effective capacities and packet/drop observations in a bounded owned diagnostic while preserving original traffic and5sdeadlines. Check current open owners before any implementation. Choose a fixture/environment or production repair only when controls identify the actual failed contract. Run affected UDP and offload tests plus relevant source gates before delivery.

## Risks

Raising global buffers would alter the user's machine. Enlarging waits or reducing windows could hide actual loss. Loopback UDP saturation and crypto worker scheduling are separate hypotheses. Keep all original evidence and require same-source controlled comparisons.

## Scope

UDP socket binding/buffers, burst harness and offload worker test in nsplane and nsplane-e2e. No initial runtime repair or external deployment.

## Alternatives

Do not guess that packet loss is a scheduler flake. First establish which capacity and delivery assumptions hold on the actual environment.


The transport contract explicitly permits OS buffer clamping. The retained full-run sockets report425984bytes while the host caps requests at212992. Linux [socket documentation](https://man7.org/linux/man-pages/man7/socket.7.html) explains the doubled bookkeeping value. The [Linux6.12sysctl implementation](https://raw.githubusercontent.com/torvalds/linux/v6.12/net/core/sysctl_net_core.c) leaves receive/send maxima shared and read-only outside the initial network namespace. An owned read-only network-none container sees the same limits and is verified removed. Do not attempt per-container sysctl writes or host tuning. Original traffic/drop diagnostics are still needed; no failure is excused or relabelled.


## Isolated admitted-capacity guest proposal

Read-only inventory confirms accessible KVM API12and the matching public host kernel image6.12.113+deb13. No guest is created yet. If owned-socket diagnostics confirm receive drops at the clamped capacity, use a bounded local guest with its own kernel, loopback and tunables to admit the original requested buffer capacity. Keep host sysctls, DNS, routes and source bytes unchanged. Preserve the original512traffic and5sdeadlines; use the exact compiled test binaries and record kernel/artifact identities. Compare a low-capacity guest control with the admitted-capacity outcome before claiming a cause. Every original nonignored test identity still requires coverage; explicit host/guest shards or a supported test runner may separate kernel preconditions, never silently skip them.

Prepare QEMU only in an owned private tools directory, using checksum-verified current Debian13packages for ABI compatibility with the host; do not install or change host packages. Limit any later guest to the existing owned runtime/compilation budget,2vCPUand512MiBinitially, and verify teardown plus unchanged host limits. Preparation does not claim a business pass. Existing user authorization covers reversible local testing infrastructure.

[Nextest target runners](https://www.nexte.st/docs/features/target-runners/) preserve the original test executable and arguments through supported runner configuration. [QEMU filesystem documentation](https://www.qemu.org/docs/master/system/qemu-manpage.html) supports a read-only export if a larger corpus needs a scoped test bundle. Do not export the host root or credentials.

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
