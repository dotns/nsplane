# nstun - Plan Index

> Updated: 2026-12-27

## Usage

Each plan is a single line linking to its detail file. All detailed information lives in `docs/plan/<timestamp>-<feature-slug>.md`.

### Format

- [ ] [**20260907-1440-add-endpoint Add endpoint**](20260907-1440-add-endpoint.md) `YYYY-MM-DD`

### Status Markers

| Marker | Meaning |
|--------|---------|
| `[ ]`  | Draft / Pending review |
| `[-]`  | Approved / Implementing |
| `[x]`  | Completed |
| `[~]`  | Rejected / Abandoned |
| `[d]`  | Deleted detail file; index entry retained |

### Rules

- Only update the checkbox marker; never delete the line or change its other content. If the detail file is deleted, mark the entry `[d]`.
- Record change history and deletion reasons in `docs/changelog.md`; update affected task and plan references.
- New plans append to the end.
- See each `<timestamp>-<feature-slug>.md` for full details, except `[d]` entries whose files have been deleted; consult `docs/changelog.md` for their history.

---

## Plans

- [x] [**20261001-1859-fork-baseline Fork baseline: pma-rust, aws-lc-rs, gotatun-inspired fixes**](20261001-1859-fork-baseline.md) `2026-10-01`
- [-] [**20261002-1024-data-plane-core Complete data plane: transport, netstack and ACL inside nstun**](20261002-1024-data-plane-core.md) `2026-10-02`
- [x] [**20261002-1535-phase2-engine Phase 2: multi-transport engine, engine-driven timers, follow-up fixes**](20261002-1535-phase2-engine.md) `2026-10-02`
- [x] [**20261002-1725-phase3-4-netstack-acl Phases 3 and 4: netstack, ACL, transport backpressure**](20261002-1725-phase3-4-netstack-acl.md) `2026-10-02`
- [x] [**20261002-2240-phase5-nat-offload-perf Phase 5: translation and NAT, offload, performance**](20261002-2240-phase5-nat-offload-perf.md) `2026-10-02`
- [x] [**20261003-0715-phase5-followups Fix the open Phase 1-5 follow-ups**](20261003-0715-phase5-followups.md) `2026-10-03`
- [x] [**20261003-1600-ns-dataplane-moves Move the remaining ns data-plane pieces into nsplane**](20261003-1600-ns-dataplane-moves.md) `2026-10-03`
- [x] [**20261003-1630-perf-and-wss Throughput against WireGuard baselines, and the WSS carriers**](20261003-1630-perf-and-wss.md) `2026-10-03`
- [x] [**20261003-2300-acl-l3-gate Move the account ACL and the node L3 gate into nsplane (MD)**](20261003-2300-acl-l3-gate.md) `2026-10-03`
- [x] [**20261003-2330-local-side Local-side graph primitives, masquerade, Echo reply, host TUNs**](20261003-2330-local-side.md) `2026-10-03`
- [-] [**20261004-1100-ns-requests The remaining ns requests: WSS legs, netstack, ACL, MTU, nat**](20261004-1100-ns-requests.md) `2026-10-04`
- [x] [**20261018-1000-doc-system One documentation standard: behavior-only product docs and comments**](20261018-1000-doc-system.md) `2026-10-18`
- [x] [**20261020-0854-udp-icmp-isolation Isolate asynchronous errors on shared UDP sockets**](20261020-0854-udp-icmp-isolation.md) `2026-10-20`
- [x] [**20261020-1026-synchronize-regression-fixtures Synchronize concurrent regression fixtures**](20261020-1026-synchronize-regression-fixtures.md) `2026-10-20`
- [x] [**20261020-1154-macos-quality-gates Restore native macOS quality gates**](20261020-1154-macos-quality-gates.md) `2026-10-20`

- [x] [**20261020-1224-darwin-utun-name Validate Darwin utun descriptors before name queries**](20261020-1224-darwin-utun-name.md) `2026-10-20`
- [x] [**20261024-1430-netstack-any-destination Netstack mode that accepts any destination address**](20261024-1430-netstack-any-destination.md) `2026-10-24`
- [x] [**20261024-1600-egress-0-17 Release 0.17.0: transparent netstack, flow events, ethernet adapter, DNS crate**](20261024-1600-egress-0-17.md) `2026-10-24`
- [x] [**20261024-1304-dns-passthrough DNS transparent forwarding for messages nsplane-dns does not handle**](20261024-1304-dns-passthrough.md) `2026-10-24`
- [x] [**20261024-1313-dns-policy DNS policy routing: per-name rules choose the resolver or a local action**](20261024-1313-dns-policy.md) `2026-10-24`
- [x] [**20261024-1329-vm-wireguard-example Example: a virtual machine reaching a remote WireGuard peer through nsplane**](20261024-1329-vm-wireguard-example.md) `2026-10-24`
- [x] [**20261024-1338-af-packet-transport Ethernet frame transport over an AF_PACKET socket bound to an existing interface**](20261024-1338-af-packet-transport.md) `2026-10-24`
- [x] [**20261024-1437-simple-dns-in-tree Keep the simple-dns protocol crate in this repository**](20261024-1437-simple-dns-in-tree.md) `2026-10-24`
- [x] [**20261024-1453-smoltcp-upstream-fixes smoltcp fork: rebase onto upstream main and reapply the fork patches**](20261024-1453-smoltcp-upstream-fixes.md) `2026-10-24`
- [x] [**20261024-1454-ether-proxy-arp nsplane-ether: answer ARP and NDP for every address of the guest's link but its own**](20261024-1454-ether-proxy-arp.md) `2026-10-24`
- [x] [**20261024-2224-acl-rule-reply-revocation Revoke reply allowances of rule-accepted flows when their authority is gone**](20261024-2224-acl-rule-reply-revocation.md) `2026-10-24`
- [x] [**20261026-1848-split-large-modules Split the largest modules by responsibility and share e2e scenario setup**](20261026-1848-split-large-modules.md) `2026-10-26`
- [x] [**20261026-0822-node-gateway-requests Node and gateway requests at 0.19.2, and two defects: design and release grouping**](20261026-0822-node-gateway-requests.md) `2026-10-26`
- [x] [**20261027-0537-tk-cleanup DNS fixture and source documentation cleanup**](20261027-0537-tk-cleanup.md) `2026-10-27`
- [-] [**20261027-0433-post-freeze-schedule Schedule of the follow-ups the 0.11 freeze left open**](20261027-0433-post-freeze-schedule.md) `2026-10-27`

- [x] [**20261028-1630-plaintext-ipv4-validation Validate plaintext IPv4 and correct metadata**](20261028-1630-plaintext-ipv4-validation.md) `2026-10-28`

- [x] [**20261028-1644-decapsulated-ipv4-validation Validate decapsulated IPv4 header bounds**](20261028-1644-decapsulated-ipv4-validation.md) `2026-10-28`

- [x] [**20261105-1253-echo-code-state Enforce Echo code and state correlation**](20261105-1253-echo-code-state.md) `2026-11-05`

- [x] [**20261105-1420-release-022-metadata Prepare 0.22.0 metadata**](20261105-1420-release-022-metadata.md) `2026-11-05`

- [x] [**20261106-2327-tcp-zero-checksum Accept zero TCP and ICMP checksums**](20261106-2327-tcp-zero-checksum.md) `2026-11-06`
- [ ] [**20261118-0340-udp-buffer-grant-visibility Make the granted UDP socket buffer size visible and reachable**](20261118-0340-udp-buffer-grant-visibility.md) `2026-11-18`

- [ ] [**20261117-1556-cross-host-network-perf Performance tests across systems and networks**](20261117-1556-cross-host-network-perf.md) `2026-11-17`

- [x] [**20261124-1607-first-contact-handshake Authorize and re-arm first-contact handshakes**](20261124-1607-first-contact-handshake.md) `2026-11-24`

- [x] [**20261124-1634-handshake-format-order Order handshake re-arms by successful formatting**](20261124-1634-handshake-format-order.md) `2026-11-24`

- [x] [**20261125-0248-explicit-path-disposition Report explicit-path transport results**](20261125-0248-explicit-path-disposition.md) `2026-11-25`

- [x] [**20261125-1604-classify-explicit-path-refusals Classify explicit-path send failures**](20261125-1604-classify-explicit-path-refusals.md) `2026-11-25`

- [ ] [**20261125-0033-canonical-release-source Verify the canonical release source**](20261125-0033-canonical-release-source.md) `2026-11-25`

- [x] [**20261127-0451-reset-retirement-tagged-handshake Retire reset flows and tag forced handshakes**](20261127-0451-reset-retirement-tagged-handshake.md) `2026-11-27`

- [x] [**20261129-0124-udp-buffer-qualification Diagnose UDP burst and offload qualification failures**](20261129-0124-udp-buffer-qualification.md) `2026-11-29`

- [x] [**20261202-1547-tcp-window-autotuning Tune TCP socket buffers on demand**](20261202-1547-tcp-window-autotuning.md) `2026-12-02`

- [x] [**20261202-1620-tcp-window-review Qualify TCP tuning for shared deployment**](20261202-1620-tcp-window-review.md) `2026-12-02`

- [x] [**20261202-1654-tcp-tuning-performance Qualify TCP tuning startup and receive reclaim**](20261202-1654-tcp-tuning-performance.md) `2026-12-02`

- [x] [**20261203-0524-tcp-sack-dependency Ship TCP window tuning with selective recovery**](20261203-0524-tcp-sack-dependency.md) `2026-12-03`

- [x] [**20261208-0448-fixed-ring-tcp-pacing Expose fixed-ring TCP pacing**](20261208-0448-fixed-ring-tcp-pacing.md) `2026-12-08`

- [x] [**20261208-1300-tcp-pacing-quantum Improve high-rate TCP pacing**](20261208-1300-tcp-pacing-quantum.md) `2026-12-08`

- [x] [**20261208-1338-tcp-pacing-review Preserve paced send fairness and RTT freshness**](20261208-1338-tcp-pacing-review.md) `2026-12-08`

- [x] [**20261209-0801-outbound-tcp-retirement Exact close and retirement of outbound TCP gate flows**](20261209-0801-outbound-tcp-retirement.md) `2026-12-09`

- [x] [**20261227-1931-crossing-initiations Keep the open initiation when handshakes cross**](20261227-1931-crossing-initiations.md) `2026-12-27`
- [x] [**20261227-1938-tcp-peer-timeout Keep idle TCP connections whose peer answers**](20261227-1938-tcp-peer-timeout.md) `2026-12-27`
- [x] [**20261227-2018-answered-session-slot Keep answered sessions out of the sending slot**](20261227-2018-answered-session-slot.md) `2026-12-27`
