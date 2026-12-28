# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.26.0] - 2026-12-28

A quiet netstack TCP connection now stays open while its peer answers, two peers whose
handshakes cross no longer keep replacing each other's initiations without getting a
session, `Masquerade` restores ICMPv6 errors, and `nsplane-tun` compiles for Windows again.

**Behavior change for users of nsplane-netstack.** Up to 0.25.1 every TCP connection without
application bytes was reset after 5 minutes, also when its peer was alive. By default now:

- a quiet connection sends one keep-alive probe a minute, which a live peer answers with an
  ACK, and it stays open for as long as the peer answers;
- it is reset once the peer sent nothing for 5 minutes; reads then fail with `TimedOut`.

| `NetStackConfig` field | Default | Meaning |
|---|---|---|
| `tcp_peer_timeout` | `Some(5 min)` | reset when the peer sends nothing for that long; `None` sends no probes and never resets for this reason |
| `tcp_idle_timeout` | `None` | the former rule: reset without application bytes for that long, whether or not the peer answers |
| `tcp_connect_timeout` | 20 s | how long `connect_tcp` waits for the handshake, a constant before |

To keep the former limit:

```rust
config.tcp_idle_timeout = Some(Duration::from_secs(300));
```

### Added

- nsplane-nat: `Masquerade::reverse` restores the `ICMPv6` errors about a rewritten flow
  (Destination Unreachable, Packet Too Big, Time Exceeded, Parameter Problem): the LAN host
  becomes the destination, and the quoted packet gets back its source address, port or Echo
  identifier and checksum. They passed unchanged to the rewritten source before, so a refused
  UDP datagram timed out and path MTU discovery did not work. The route and the error's
  checksum are checked as for a reply (`route_changed`, `bad_checksum`), restored errors count
  in `MasqueradeStats::reversed`, and an error does not refresh its flow.
- nsplane-netstack: `NetStackConfig::tcp_peer_timeout` (default 5 minutes, `None` turns it
  off) resets a TCP connection whose peer sends nothing for that long. The stack sends
  keep-alive probes on a quiet connection, so a live peer keeps it open.
- nsplane-netstack: `NetStackConfig::tcp_idle_timeout` (default `None`) resets a TCP
  connection without application bytes for that long, whether or not its peer answers.
- nsplane-netstack: `NetStackConfig::tcp_connect_timeout` (default 20 s, the former
  constant) bounds the handshake of `connect_tcp`.

### Changed

- nsplane-netstack: a TCP connection without application bytes is no longer reset after 5
  minutes while its peer answers. This includes a peer that keeps its window closed. The
  stack now sends one keep-alive probe a minute on a quiet connection. Quiet connections of
  live peers are therefore not bounded in time by default: a gateway that relied on the
  former limit sets `tcp_idle_timeout = Some(Duration::from_secs(300))`.
- nsplane-netstack: the 5 minute limit of a dropped connection whose peer does not finish
  the close counts from the drop, so dropping a connection after a long quiet time sends a
  FIN and not an RST.

### Fixed

- nsplane-noise: two peers whose handshake initiations cross no longer replace their own
  open initiation when a local packet follows the answer to the other's. Each refused the
  response to the replaced one, and a pair could repeat that without ever getting a session,
  at up to 75 initiations a second. The packet now waits for the response. An initiation
  whose response is lost after a crossing is retried by the timer (5 s plus jitter), and the
  attempt ends after `REKEY_ATTEMPT_TIME` (90 s) like any other.
- nsplane-noise: a responder no longer sends on a session before the initiator confirmed it.
  One answered initiation in eight put its session in the place of the current one: a new
  tunnel sent on it at once, and a responder whose responses were lost eight times in a row
  replaced a working session with one the peer did not have. The current session now stays
  until the initiator's first transport message on the new one.
- nsplane-netstack: a TCP sender no longer crawls for seconds after the path MTU dropped in
  mid-flow. The data in flight is resent at once in segments of the new size, and a loss
  among them was repaired one segment for each probe timeout. Towards a peer that offers
  SACK such a loss now starts selective recovery after one smoothed RTT; without SACK it is
  still repaired by probes (smoltcp fork tag `v0.14.0-nsplane.17`).
- nsplane-tun: the crate compiles for Windows with `wintun-bindings` 0.7.41, which 0.25.0 and
  0.25.1 lock and do not compile with. That release moved to `windows-sys` 0.101, whose
  `NET_LUID_LH` is another type than that of 0.61; `nsplane-tun` now uses 0.101 too and
  requires `wintun-bindings` 0.7.41.

## [0.25.1] - 2026-12-19

Key material that 0.25.0 stopped wiping is wiped again, and the handshake hashes wipe more
of theirs.

### Fixed

- nsplane-noise: the XChaCha20-Poly1305 cipher of the cookie exchange wipes its key copy,
  its one-time Poly1305 key, its ChaCha20 state and its unused keystream again when
  dropped. `chacha20poly1305` 0.10 did so unconditionally; 0.11 does it only with its
  `zeroize` feature, and the keystream buffer only with that of `cipher`. 0.25.0 enabled
  neither. Transport data is not affected: its keys are held by `aws-lc-rs`.

### Changed

- nsplane-noise: more handshake key material is wiped when it goes out of use. BLAKE2s
  wipes its state and block buffer (`blake2/zeroize`) and Poly1305 its state
  (`poly1305/zeroize`). HMAC-BLAKE2s is computed in the crate with wiped key pads and inner
  hash: the `hmac` crate keeps the padded chaining key in its state, with or without its
  `zeroize` feature. A test compares the result with that crate, which is a
  dev-dependency now. Compile-time assertions fail the build when one of the wiping
  features is lost.

## [0.25.0] - 2026-12-18

Netstack TCP gains opt-in window auto-tuning with SACK recovery and pacing, the ACL gate
tracks exact TCP flows through close and retirement, explicit paths report transmission
receipts and can approve handshake replies, and the crypto dependencies move to
`curve25519-dalek` 5 (breaking for code that generates keys with `rand_core` 0.6).

### Added

- nsplane-netstack: opt-in TCP receive window and send buffer auto-tuning with a shared
  ring memory budget, window-derived packet queues, and buffer usage statistics.
  The budget includes admission headroom and idle
  ring reclamation. Receive RTT uses minimum samples from timestamp echoes or
  receive credit. Startup pacing follows the congestion window and uses multiple
  RTT samples to qualify sustained queueing.
- nsplane-netstack: TCP selective acknowledgment recovery (RFC 2018, RFC 6675) towards
  peers that offer SACK (smoltcp fork tag `v0.14.0-nsplane.16`). The receiver reports
  out-of-order ranges, and the sender repairs several holes per round trip from a bounded
  scoreboard with pipe accounting, spreading its sends over the recovery with
  proportional rate reduction (RFC 9937). A recovery that duplicate reports show to be
  needless is undone, and later reordering waits a bounded time before recovery starts.
  Pacing of tuned sockets defers to the scoreboard during recovery. Window auto-tuning
  ships only together with it.

- nsplane-acl: exact outbound TCP flows. `FlowGate::evaluate_outbound_in_with_tcp_flow`
  returns the `TcpFlowId` to the one evaluation whose enforced, locally sent
  initial SYN creates the flow; later SYNs on the flow report none.
  `close_outbound_tcp` records close evidence by initiator/responder role, and
  `retire_outbound_tcp` releases that exact flow and its per-peer and global
  counts at once after the owner fences its output.
- nsplane-acl: `FlowGate::retire_reset_inbound_tcp` releases an exact inbound
  TCP authorization with recorded reset evidence after the caller fences old
  output and retires its connection.
- nsplane and nsplane-core: `force_handshake_on_egress` carries an opaque tag
  to transport admission on a single forced initiation.

- nsplane-core: `PathPolicy::handshake_reply` can approve an explicit tagged reply or
  refuse an authenticated initiation before the engine changes the peer's route or opens
  a responder session. Refusals count under `reasons::HANDSHAKE_REPLY_REFUSED`.
- nsplane and nsplane-core: `rearm_handshake_on` can repeat a pending first contact once
  on a tagged explicit path when the most recent initiation predates the confirmation.
- nsplane: an explicit-path injection can return a per-command transmission receipt that
  reports transport acceptance with its monotonic instant and the local WireGuard receiver
  index, or a local refusal with its reason (no session, output refused). Receipts share the
  bounded tracked-packet capacity, release their slot when dropped, and use their own
  identifier space. A transport permission or reachability failure returns a path refusal
  with its failure instant and sealing session. Local buffer exhaustion uses the generic
  transport send error.
- nsplane-core: `PathPolicy::on_session_installed` runs on the core owner before the
  authenticated path callback of a completed handshake, and `on_authenticated_session`
  carries the receiver index of the session that decrypted a datagram. Both default to the
  existing behaviour.

### Changed

- **Breaking**, nsplane-noise (and `nsplane::x25519`): the re-exported key types are those
  of `x25519-dalek` 3.0 on `curve25519-dalek` 5.1. `random_from_rng` takes a `rand_core`
  0.10 generator by reference, and `rand_core` no longer has `OsRng`: generate keys with
  `StaticSecret::random()`, which reads the system random source. Key bytes and the wire
  format are unchanged.
- The RustCrypto crates move to their current line: `chacha20poly1305` 0.11, `aead` 0.6,
  `blake2` 0.11, `hmac` 0.13, `sha2` 0.11; the examples use `ed25519-dalek` 3.0. Random
  numbers come from `getrandom` 0.4 in place of `rand_core` 0.6. With `curve25519-dalek`
  4.1.3 gone, the waiver for RUSTSEC-2026-0620 is removed from `deny.toml`.
- Locked dependencies updated to their latest compatible releases, among them `aws-lc-rs`
  1.20.0, `rustls` 0.23.49, `tokio` 1.54.2 and `wintun-bindings` 0.7.41.
- nsplane-netstack: the smoltcp fork is at tag `v0.14.0-nsplane.16`, fetched from the
  public repository `https://github.com/dotns/smoltcp.git`; a build needs no credentials.
  `deny.toml` allows that source.

### Fixed

- nsplane-netstack: high-rate TCP sends share a 1 ms pacing interval, and socket
  scans resume where they stopped when device capacity runs out. ACK-clock pacing
  requires a fresh RTT estimate, so an idle restart or a conflicting recovery
  sample restores individual send deadlines until fresh ACK feedback arrives.
- nsplane-acl: a closed inbound TCP flow admitted through the scoped gate keeps an opaque
  flow identity. `FlowGate::retire_inbound_tcp` removes exactly that flow after both FINs
  and a positive local retirement, so a new connection reusing the 4-tuple is evaluated
  against the current grant at once. `FlowGate::close_inbound_tcp` with `TcpCloseEvidence`
  advances the close state of an identity flow only from its own connection, so a delayed
  FIN or RST of a retired connection cannot close its replacement.

## [0.24.3] - 2026-11-22

A Windows fix: an exclusive Wintun open no longer refuses what Windows keeps of a killed
holder's adapter. The `tun_node` example runs on Windows.

### Added
- examples: `tun_node` builds and runs on Windows, on a Wintun adapter: addresses and peer
  routes through `netsh`, peers from the flags (no UAPI), `--exclusive` for
  `TunOptions::exclusive`.

### Fixed
- nsplane-tun (Windows): `Tun::create_with` with `exclusive(true)` no longer fails with
  `WintunError::AdapterExists` for minutes after the process that held the adapter was
  killed. Windows can keep the alias on an interface that reports `Down` and that Wintun
  cannot open, after Wintun removed the device; the half-second wait did not always
  outlast it. Such an interface is now replaced like an orphan. An adapter another process
  holds is refused as before, and an interface of another kind that is down under the name
  yields `WintunError::OrphanNotReplaced`.

## [0.24.2] - 2026-11-20

Three fixes: netstack TCP under heavy loss repeats its loss probe instead of waiting for
retransmission timeouts (smoltcp fork `v0.14.0-nsplane.12`), the idle expiry leaves a
handshake attempt under way alone, and packets an expiry discards are reported as drops.

### Added
- nsplane-core: `reasons::SESSION_EXPIRED` ("session expired"). When a peer's tunnel expires,
  each packet that was queued behind its handshake is reported as an `Event::Dropped` with
  this reason, after `Event::SessionExpired`, and counted in `EngineHandle::drop_counters`.
  These packets were discarded without a trace.
- nsplane-noise: `Tunn::take_expired_packets`, the queued packets expiries discarded since
  the last call.

### Fixed
- nsplane-netstack: a TCP connection on a path with heavy loss (5 % in both directions) no
  longer waits out retransmission timeouts of at least 1 s (smoltcp fork tag
  `v0.14.0-nsplane.12`). The one probe sent per stall, or the answer to it, was lost one
  time in ten; it is now repeated, up to three times where a loss is known and once where
  the peer's single ACK of a whole flight may have been lost. 4 MiB over a link shaped to
  5 % loss took 0.2 to 10 s and takes 1.0 to 2.9 s (0.15 to 1.5 s on an open connection).
- nsplane-noise: the idle expiry after `REJECT_AFTER_TIME * 3` (540 s) no longer ends a
  handshake that started shortly before it. The attempt keeps its `REKEY_ATTEMPT_TIME` and
  its queued packets, as with the kernel implementation, and a peer that does not answer is
  reported as `ExpiryCause::HandshakeTimeout` instead of `SessionAge`.

## [0.24.1] - 2026-11-19

A netstack TCP connection no longer takes late or overtaken segments for lost ones (smoltcp
fork `v0.14.0-nsplane.11`): transfers on links that hold or reorder packets, such as a Wi-Fi
client in power save, took minutes with nothing lost. With it come the tests and tools that
found it: shaped links, an underlay probe and a cross-host driver.

### Added
- examples: `netstack_bench` takes `--bytes <N>` with `--mode tcp` (one stream writes exactly
  that many bytes at once; the result is the time until the server has them and the writer's
  longest pause), `--start-delay <MS>` with `--bytes` (idle time between connect and the
  first byte) and `--interval <MS>` with `--mode rr` (a pause between round trips). `rr`
  results gain `max_us`; every result line carries the client's nonzero engine drop counters
  (`drops`) and its stack's counters (`netstack`).

- `scripts/bench/netem.sh`: netstack TCP and kernel TCP over a link shaped with `tc netem`
  (delay, loss, reordering, rate, held delivery in either or both directions) in three
  containers.

- examples: `net_probe`, loss and reordering of a UDP path without a tunnel (paced or
  unpaced sequence-numbered datagrams, one JSON line per run).

- `scripts/bench/cross-host.sh`: the netstack tunnel between a local container and a remote
  host over SSH (macOS, Linux, Windows), both directions, next to the path's own loss.

### Fixed
- nsplane-netstack: a TCP connection no longer takes late or overtaken segments for lost
  ones (smoltcp fork tag `v0.14.0-nsplane.11`). A connection whose first round trips were
  fast and whose acknowledgements then arrived 100 ms or more late (a Wi-Fi client in power
  save, a path whose delay grows) resent segments that were only late, cut its window each
  time and never measured the real round trip: 4 MiB could take minutes with nothing lost.
  On a link with jitter every overtaken segment cost a retransmission and a window cut. Now
  the receiver reports duplicate segments (RFC 2883). Towards a peer that does, the tail
  loss probe only resends, and the window is cut once the loss shows: a hole above the next
  acknowledgement, later data acknowledged without a report of the probe, or no report in
  time. The acknowledgements after a probe are round-trip samples. A cut after a fast
  retransmit is taken back once every retransmission was reported as a duplicate, and the
  third duplicate acknowledgement then waits up to one round trip. Slow start counts
  acknowledged bytes (RFC 3465), and a FIN ahead of missing data no longer waits for its
  retransmission. 4 MiB with acknowledgements held in 300 ms slots: 3.3 s (was 210 s or
  stalled); over `delay 100ms 10ms`: 3.2 s (was 43 s).

### Changed
- nsplane-netstack: a TCP socket keeps up to 256 out-of-order ranges of received data
  instead of 4, at 4 KiB more memory per socket. On a link that reorders, the receiver
  dropped every segment that would have opened a fifth hole.

## [0.24.0] - 2026-11-18

Fixes from a downstream fault check of 0.23.0 and the smoltcp fork, with the fork rebased on
the current upstream. Breaking: `TcpConnection` reads end with `ConnectionReset` or `TimedOut`
instead of `Ok(0)` when the stream ended without the peer's FIN (see Changed).

### Changed

#### Breaking
- `TcpConnection` reads end with an error, not `Ok(0)`, when the stream ended without the
  peer's FIN: `io::ErrorKind::ConnectionReset` after the bytes received before the peer's
  reset, and `io::ErrorKind::TimedOut` when the 5-minute idle timeout reset the connection.
  A protocol that frames by the end of the stream could take a reset stream for a complete
  one. Code that treated any end of a read as a close handles the error as well:

  ```rust
  // Before
  let n = conn.read(&mut buf).await?; // Ok(0) after a reset
  // After
  match conn.read(&mut buf).await {
      Ok(0) => { /* the peer closed */ }
      Ok(n) => { /* n bytes */ }
      Err(e) if e.kind() == io::ErrorKind::ConnectionReset => { /* the peer reset */ }
      Err(e) => return Err(e),
  }
  ```

### Fixed
- An idle timeout of a connection whose reader had paused no longer delivers the bytes
  after the unread ones: the unread bytes were discarded and later ones moved in, so the
  reader got a stream with a hole and then `Ok(0)`. It now gets the bytes before the
  discarded ones, then `TimedOut`.
- nsplane-netstack depends on smoltcp fork tag `v0.14.0-nsplane.9`, rebased on the current
  upstream, which reports a reset by the peer (`Socket::reset_received`) and keeps the tail
  loss probe on a lost retransmission while duplicate ACKs let new data out. A lost fast
  retransmission was repaired by the retransmission timeout of at least one second; the
  probe resends it about two round trips later.
- nsplane-tun on Windows: an exclusive open right after the previous holder was killed no
  longer fails with `AdapterExists`. The killed holder's alias stays on a `Down` interface
  Wintun no longer opens until Wintun removes it shortly after the next call; the open waits
  up to half a second for it before refusing.

## [0.23.0] - 2026-11-12

### Added
- nsplane-dns: `ServerConfig::max_tcp_connections` (default 256) caps the connections of
  `Server::serve_tcp`; a connection above the cap is closed at once and counted in
  `ServerStats::rejected_connections`.
- nsplane-ether: `EtherAdapter::periodic_ra` and `adapter::RA_INTERVAL` (600 s). Ports send the
  router advertisement again every interval; an embedder that drives an `EtherAdapter` without
  `spawn_port` calls `periodic_ra` itself. `DhcpServer::release` frees the lease.
- `Core::all_peer_stats` lists every peer in one pass over the allowed IPs; `EngineHandle::peers`
  uses it. Listing 20 000 peers takes about 3 ms instead of 3.5 s.
- `DROP_SINK_ERROR`: a decrypted packet dropped because the sink failed it, or reported it
  delivered, and left it in the batch.
- `LinkSender::send_batch` (with a default that sends one by one) and
  `LinkTransport::SEND_BATCH` (64): a link sends the datagrams already queued in one call.
- `Tunn::tx_bytes`, `Tunn::last_handshake_rtt` and `Core::peer_path` read one value without
  computing the whole statistics.
- nsplane-acl: `FlowGate::set_fragments_per_peer`, `fragments_per_peer` and
  `fragments_per_peer_denied`.
- nsplane-nat: `Masquerade::with_max_flows_per_source`, `max_flows_per_source` and
  `source_quota_drops` with the drop reason `masquerade::reasons::SOURCE_QUOTA`;
  `Nat64Lan::fragment_drops` and `extension_header_drops` with
  `nat64_lan::reasons::{FRAGMENT, EXTENSION_HEADER}`.
- nsplane-packet: `ReassemblyStats::evicted`.
- nsplane-dns: `FakePool::with_client_limit`, `client_limit` and `client_limited`.
- nsplane-netstack: `NetStackConfig::max_connections` limits the TCP connections of any stack,
  and `NetStackConfig::listener_pool_per_source` with `NetStackStats::syn_refused_source`
  bounds one source's share of the listener pool. Both are off by default.
- nsplane-wss: `WssSession::is_closed`.
- nsplane-tun: `TunSink::ring_full_drops` and `MTU_POLL_INTERVAL` on Windows.
- nsplane-ether: `FrameRead::is_transient` and `FrameWrite::is_transient` (default: fatal),
  `TransportErrors` and `EtherHandle::transport_errors`.
- nsplane-packet: `ExtensionWalker`, `ExtensionHeader` and `Ipv6Fragment` step over a chain of
  IPv6 extension headers, with the header numbers as constants in `protocol`. The flow gate
  and the netstack fragment ownership check use it.
- New crate `nsplane-sys`: safe wrappers over the OS calls no safe dependency provides,
  `set_exclusive_address_use` (Windows) and `set_supplementary_groups` (Apple platforms).
### Changed
- `Splitter` drops a packet routed to a gone sink, counts it in `SplitterStats::failed` and
  returns `Ok` while another sink is open; `BrokenPipe` is returned only once every sink is
  gone. A gone sink is not called again.
- A peer with a persistent keepalive whose handshake attempts ran out reports
  `Event::SessionExpired` once per attempt cycle, not once.
- NAT64-LAN drops an IPv6 UDP packet whose checksum field is zero as malformed, like the
  RFC 7915 translator.
- nsplane-ether: the DHCP lease follows the guest MAC the adapter learned; a second MAC behind
  one port is no longer refused.
- nsplane-uapi: a request line is limited to 4096 bytes and a `set` request to 16 MiB. A `set`
  request is read in full before it is applied, so an error in it is answered once the request
  is complete and a read error applies nothing.
- nsplane-cli: `--threads 0` is rejected.
- `Tunn::set_static_private` derives the public key from the private key and ignores the
  `static_public` argument; a mismatched pair no longer panics.
- A peer whose static public key has small order is still accepted by `Tunn::new`, and every
  handshake with it fails with `WireGuardError::WrongKey`.
- The tunnel byte counters of `Tunn::stats` saturate instead of overflowing.
- After a failed `Transport::recv` the engine waits before it calls the transport again, from
  1 ms doubling to 64 ms while the errors last.
- nsplane-netstack logs a table at capacity at most once per second per place, with the number
  of suppressed events.
- nsplane-uapi: the Unix socket is created with mode 0600, `UapiListener::bind_path` replaces
  only a socket and fails with `AlreadyExists` for anything else at the path, and at most 64
  connections are served at a time.
- nsplane-wss: every reconnect wait, `reconnect_delay` included, is uniform between half the
  delay and the delay.
- nsplane-ether: the router advertisement interval of a port is uniform between 450 s and
  `RA_INTERVAL`.
- nsplane-cli: `--tun-fd` and `--uapi-fd` are adopted before anything else in the process
  opens a descriptor, refuse the numbers 0 to 2 and equal numbers, and are set close-on-exec.
- The `fd_bridge` example hands the TUN descriptor to its child as standard input
  (`--child` replaces `--child-fd`).
- `SwapSink` no longer returns the `BrokenPipe` of its current sink while another clone
  exists: it drops and counts the packets and delivers again after `replace`. A `SwapSink`
  that is the last clone with an empty or gone slot returns `BrokenPipe`; alone with an empty
  slot it used to drop packets and return `Ok`. Keep a clone for as long as the local side
  may come back.
- After a source or sink error other than `BrokenPipe` the engine waits before the next call,
  from 1 ms doubling to 64 ms, and logs only the first error in a row at warn.
- A link write error loses the batch being written (up to 64 datagrams), not one datagram.
- nsplane-acl: one peer holds at most half of `GateLimits::fragments` (2048 by default);
  `set_fragments_per_peer(usize::MAX)` restores the old behaviour. At a state limit a sweep
  that freed nothing is not repeated for 100 ms, so an entry may count up to 100 ms past its
  expiry. `FlowGate::find_flow` locks one shard at a time and is no longer one view across
  the shards.
- nsplane-nat: one inside source holds at most half of the masquerade flow table by default
  (2048 of 4096); a deployment with one host that needs more calls
  `with_max_flows_per_source`. A TCP flow that saw FIN or RST expires after 30 s idle.
- nsplane-nat: NAT64-LAN drops fragments and IPv6 packets with extension headers addressed to
  a route (`FRAGMENT`, `EXTENSION_HEADER`) instead of returning `NotOurs`.
- nsplane-packet: a full reassembly table evicts its oldest datagram for a new one instead of
  refusing every new datagram.
- nsplane-dns: one client holds at most half of a `FakePool` by default, a lookup refreshes the
  binding's place in the eviction order, and the forwarder starts at the upstream that
  answered last.
- nsplane-netstack: a driver turn bridges only the connections that were signalled, with a pass
  over all of them every 50 ms, and a stack with nothing timed sets no timer. smoltcp's `async`
  feature is enabled.
- nsplane-netstack: an inbound handshake whose peer went silent is reset after 60 s and
  counted in `handshake_failed`.
- nsplane-wss: both ends write the queued datagrams with one flush. A server session's read
  idle time is refreshed only by a datagram of a valid size, a ping or a pong.
- nsplane-tun on Windows: without `TunOptions::wintun_pin`, `wintun.dll` is loaded by absolute
  path from the executable's directory or the system directory only; a copy reachable only
  through `PATH` or the current directory is `NotFound`. A full send ring drops the packet,
  counts it and returns `Ok`.
- nsplane-tun: `TunSlot` adds and strips the 4-byte header of a utun socket installed in it.
- nsplane-ether: a port stays open across transient transport errors (`EINTR`, `EAGAIN`,
  `ENOBUFS`, `ENOMEM`, `ENETDOWN`). A read is retried after 10 ms doubling to 1 s, a write
  drops its frame.
- nsplane-uapi: replacing all peers removes them from the newest down.
- The relay example's WSS server serves at most 256 connections, closes one after 35 s without
  a valid frame and bounds a send by 10 s.
- `UdpTransport` on Windows binds `[::]:port` as an IPv6-only socket and an IPv4 socket on
  the same port, so nothing else can bind `0.0.0.0:port` and take the IPv4 datagrams. A
  port whose IPv4 side is taken fails with `AddrInUse` (UAPI `listen_port=`: errno 98).
  Arrival order is kept within an address family, not across the two.
- `UdpTransport` on macOS fails a bind of `[::]:port` with `AddrInUse` when another socket
  holds `0.0.0.0:port`; the bind used to succeed and receive no IPv4 datagram.
- `pump` offers a batch until it is empty, and a sink that reports a batch delivered and
  takes nothing loses the front packet.
- `Splitter::send_batch_spent`: a sink that takes nothing out of its run loses the front
  packet, counted in `SplitterStats::failed`.
- nsplane-nat: an IPv6 atomic fragment with a wrong TCP or UDP checksum or UDP length is
  dropped instead of translated.
- nsplane-dns: `Query::name`, `normalize_name` and `FakePool::lookup` return a canonical name
  text: lowercase, no trailing dot, and `\DDD` for every octet that is not printable ASCII
  and for a dot or a backslash inside a label (a space is `\032`).
- nsplane-uapi: a `set=1` request with a malformed `public_key=` line applies the complete
  peer section before that line, then fails with `EINVAL`.
- nsplane-ether: the DHCP server drops a datagram with a wrong IPv4 header checksum or a UDP
  length outside the packet (`drop_malformed`) and reads the message up to the UDP length.
- `UdpTransport` on Windows binds every socket for exclusive use (`SO_EXCLUSIVEADDRUSE`): no
  other socket can bind `127.0.0.1:port` or `[::1]:port` next to a wildcard transport, a
  wildcard bind fails with `AddrInUse` while any socket holds a local address of the port,
  and two transports no longer share a port on different addresses.
### Removed
- `nsplane_tun::adopt_fd` and `Tun::from_raw_fd`: safe functions that took ownership of a
  descriptor number, which safe code could use to close a descriptor it does not own. Build
  an `OwnedFd` where the number enters the process and pass it to `Tun::from_fd`.

### Fixed
- A persistent keepalive keeps trying after the handshake attempts ran out: every keepalive
  interval starts a new attempt cycle. An unreachable peer was given up for good until local
  traffic arrived.
- A responder no longer answers a handshake initiation with an initiation of its own when it
  has packets queued. The queue leaves once the first transport message confirms the session,
  and a flushed handshake message is no longer accounted as data.
- One gone sink of a `Splitter` no longer closes the engine's local side for the sinks that
  are still open.
- Under load a source that holds a valid cookie is limited to 20 handshakes per second with a
  burst of 5, per IPv4 address or IPv6 /64, as kernel WireGuard does. It was not limited at
  all.
- nsplane-dns: `Server::serve_tcp` keeps accepting through descriptor and memory exhaustion
  instead of returning the error.
- nsplane-dns: the forwarder draws its transaction IDs from the OS random source, the raw
  passthrough path compares the question section of a response, and a query no longer zeroes
  a 64 KiB buffer.
- NAT64-LAN updates TCP, UDP and ICMP echo checksums incrementally, so a segment corrupted
  before translation stays detectably corrupted instead of leaving with a valid checksum.
- nsplane-ether: a guest replaced by one with another MAC gets the DHCP lease, and a guest's
  IPv6 default router and DNS servers no longer expire 30 minutes after link-up.
- nsplane-cli drops root's supplementary groups together with the user and group ID.
- nsplane-uapi: a failed accept is retried after 100 ms instead of at once, and a stalled
  `set` request no longer blocks other requests.
- A handshake message with a small-order ephemeral key is rejected, and a peer configured with
  a small-order static public key can no longer be impersonated: every Diffie-Hellman result
  is checked for all zeros, as kernel WireGuard does.
- Handshake chaining keys, derived session keys and the preshared key are wiped when dropped,
  and the debug output of a received initiation no longer prints its chaining key.
- The Linux UDP transport bounds its read retries under path MTU discovery instead of
  spinning on a lasting error.
- nsplane-netstack: a full UDP flow table sweeps for dropped flows only when one was dropped,
  not for every datagram of a new flow.
- A sink that fails a packet, or reports it delivered, and leaves it in the batch no longer
  stalls the sink task or hangs the engine: the packet is dropped (`DROP_SINK_ERROR`).
- A lasting source or sink error no longer spins the engine's tasks.
- Removing or reconfiguring a peer and a single `Core::peer_stats` no longer scan every
  network of the identity: the allowed IPs of each peer are indexed.
- A replaced preshared key and the cookie secrets are wiped.
- nsplane-acl: a full flow table or a full peer quota no longer costs a sweep per refused
  packet, `FlowTracker` evicts in constant time, and the filter's tables use the keyed hasher
  (the old one had collisions that did not depend on its seed).
- nsplane-nat: a full masquerade table no longer scans every flow per refused packet, and an
  ICMP error with padding or an RFC 4884 extension after the quoted packet is translated
  instead of dropped (the extension is not carried over).
- nsplane-dns: a truncated passthrough response keeps its question.
- nsplane-tun: the MTU watcher follows a renamed interface, a packet longer than the known MTU
  is read whole on a plain device, and a host push claims queue room before it takes a buffer.
- nsplane-tun on Windows: the interface MTU is polled, so a change reaches the engine.
- nsplane-ether: an interface name of 16 bytes or more is refused instead of sent without its
  terminator or panicking.
- `Splitter::send_batch_spent` no longer loops on a sink that takes nothing, and no longer
  routes the packets one sink left to the next sink.
- `pump` no longer keeps and grows a batch its sink left, with the packets behind the first
  one never delivered.
- nsplane-packet: a `GSO_UDP_L4` super-packet whose IP version is neither 4 nor 6 is refused
  instead of segmented as IPv4.
- `UdpTransport` on Windows sends a datagram marked CE as ECT(0); the send failed with
  `WSAEINVAL` and the datagram was lost.
- nsplane-dns: a label with a dot inside it no longer matches a policy rule for the dotted
  name, and a name outside host-name syntax is answered under its own name instead of with
  SERVFAIL after a `FakePool` binding was spent on it.
- nsplane-dns: a message with the reserved Z header bit set is no longer refused (a query got
  FORMERR, an upstream response was dropped); the bit is ignored and never sent.
- nsplane-nat: an ICMP error whose quote holds fewer than four bytes of an echo header has the
  quoted echo type translated.
- nsplane-acl: an ICMPv4 error is matched to a flow only through a quote inside its own total
  length; bytes a buffer holds behind the packet no longer count.

## [0.22.2] - 2026-11-10

### Fixed
- A user-space TCP connection no longer stalls for good when both receive windows close.
  A Linux peer fills the window nsplane-netstack rounds up to the window scale, and its
  acknowledgements then carry a sequence number past the closed window, which the stack
  dropped together with their acknowledgement and window update. nsplane-netstack depends on
  smoltcp fork tag `v0.14.0-nsplane.8`, which processes them (RFC 9293 3.10.7.4).

## [0.22.1] - 2026-11-07

### Fixed
- NAT accepts valid TCP checksum fields of `0x0000` in both translation directions
  and ICMP quotations, preventing persistent TCP stalls. Masquerade accepts valid
  TCP/ICMPv6 zero checksums and preserves zero on rewrite. UDP retains its distinct
  absent-checksum and zero-to-`0xffff` rules.
- A retransmitted SYN no longer opens a second socket for one TCP tuple. With packet loss a free
  listener in a lower slot took the SYN of a handshake in progress, both sockets answered, and
  the RST of one ended the client's connection, at `Admission::Decide` and `Immediate`. The
  stack drops such a SYN and the socket's SYN-ACK retransmission completes the handshake.
- A client that reuses a port against a stale connection gets through. A bare SYN on a
  synchronized socket now draws a challenge ACK (RFC 5961) instead of nothing or a second
  socket, so the client's RST ends the stale connection and its next SYN opens a new one.

## [0.22.0] - 2026-11-06

### Added
- `NetStackHandle::{connect_tcp_labeled, connect_tcp_from_labeled, connect_udp_labeled,
  connect_udp_from_labeled}` open a connection or a connected UDP socket with an immutable
  ingress label, fixed before the first send: every output packet carries the label, input
  with another label is dropped and counted in `label_mismatch`, and
  `NetStackHandle::revoke_label` retires the lifetime. A label with a retained revocation
  tombstone fails with `ConnectionAborted`.
- `UdpSocket::ingress_label` and `UdpReply::ingress_label` return the lifetime's label.

### Changed

#### Breaking
- A connected UDP socket checks the label of its input. A socket from `connect_udp` or
  `connect_udp_from` has no label, which is a label of its own: a datagram with a tag is
  dropped and counted in `label_mismatch`, where 0.21.0 delivered it. A consumer that sets no
  tag sees no change. One that tags a connected socket's input opens the socket with its label.

  ```rust
  // Before
  let socket = handle.connect_udp(remote).await?;
  // After
  let socket = handle.connect_udp_labeled(remote, label).await?;
  ```

#### Other
- `ReassemblyStats::mixed_tags` counts a set of fragments at its first differing tag, also
  when the datagram never completes, instead of when it completes.
- `Splitter::send_batch_spent` hands each run of consecutive packets for one sink to that
  sink's `send_batch_spent` as one batch for a `Splitter::new` splitter; the route closure may
  run again for packets left after an error. A `Splitter::new_map` splitter still hands over
  one packet at a time, so each packet is rewritten once. `SlotSink` (`nsplane-tun`)
  overrides `send_batch_spent` and returns the buffer of every packet it wrote, and the
  `hybrid` example's splitter wrapper forwards `send_batch_spent`.

### Fixed
- `FlowGate` rejects nonzero-code IPv4/IPv6 Echo requests and replies before granting or
  reusing state. Echo state accepts only the original request direction and the correlated
  reverse reply; other ICMP error codes and PMTU handling are preserved.
- Encrypted ingress rejects IPv4 packets whose IHL is below five or whose declared total
  length is smaller than their header, before counting or delivering plaintext data.
- Plaintext ingress rejects IPv4 packets with IHL below five or a declared total length
  smaller than their header, before source authorization, filters and delivery.
- The padding-limit comment states the 1280-byte inner MTU floor and its outer-ceiling limit.

## [0.21.0] - 2026-10-28

Feature release: one opaque packet tag carried on `PacketBuf` through the engine, the
translators and the netstack, netstack ingress labels with label revocation, plaintext egress
per peer and per-packet send receipts. Approved as the twelfth exception to the 0.11 feature
freeze, before the freeze was lifted (ADR `2026-10-27-normal-maintenance`). With it, a
peer-level expiry signal: `Event::SessionExpired` carries its cause and `PeerStats` counts the
expiries. Breaking: `nsplane-core` `Output` is `#[non_exhaustive]` with two new variants,
`PacketBuf` packet offsets are `u32`, `Event` and `PeerStats` are `#[non_exhaustive]` with new
fields, and the deprecated `nsplane-wss` stream carrier and `TransparentConfig::admission` are
removed (see Changed). Consumers that set no tag keep today's paths.

### Added
- Packet tag carrier (`nsplane-packet`): `PacketBuf::{tag, set_tag, take_tag}` carry an opaque
  `Option<NonZeroU64>` of the caller's that nsplane never interprets and never writes to the
  wire, and `PacketBuf::{is_tracked, set_tracked}` a receipt marker separate from it. New
  buffers and every buffer `PacketPool` and `SharedPacketPool` hand out carry neither; `Clone`
  copies the tag and clears the marker; `into_bytes` and `freeze` drop both. `PacketBuf` stays
  56 bytes on 64-bit targets (see Changed).
- nsplane keeps the tag where it moves a packet into another buffer on its way to a
  transport or a sink: the core's copy of a packet without headroom for sealing and the
  translators' grown copies (`Translator`, `Nat64Lan::reverse`) take the tag and the marker;
  each fragment of `nsplane`'s fragmentation stage takes the tag, never the marker. A local
  packet's tag reaches the outbound filters (which may read or set it) and the transport
  call's datagram, inline and with crypto workers; an inbound filter's tag reaches the sink.
  Where a buffer stops being the packet both are cleared: a handshake initiation the tunnel
  writes into a packet's buffer, and the buffers the engine and `pump` hand to
  `PacketSource::recycle`. The engine clears the marker on every packet it takes in (source,
  inject calls, `PlaintextIngress`) and on every packet it delivers. A packet queued in the
  tunnel while its peer has no session goes out untagged. Cost for untagged traffic: one
  store per packet at the engine's entries and deliveries and per recycled buffer, one word
  copied at the copy sites.
- `Reassembler::push_tagged` records each fragment's tag and reports the completed datagram's
  `FragmentTags` (`Same(tag)`, no tag included, or `Mixed`), counted in the new
  `ReassemblyStats::mixed_tags`; `Reassembler::discard_tagged` drops the incomplete datagrams
  that may hold a fragment with a tag. `push` is `push_tagged` without a tag.
- `nsplane-nat`: the translator's zero-checksum UDP reassembly keeps the tag its fragments
  share and drops a datagram whose fragments carried different tags (or some a tag and others
  none) as the new `reasons::FRAGMENT_MIXED_TAGS`, counted in `TranslatorStats::dropped_out`.
- Netstack ingress labels (`nsplane-netstack`): the tag of a packet sent into `NetStackSink`
  is its ingress label, on every stack (with or without `Admission`, ordinary or transparent).
  A connection takes the label of its bare SYN, a flow from `incoming_udp` that of its first
  datagram, a lifetime held under `Admission::Decide` that of its held input; `None` is a
  label of its own. `TcpConnection::ingress_label`, `UdpFlow::ingress_label` and
  `PendingFlow::ingress_label` return it. Input with another label than its lifetime's (a
  segment, a retransmitted SYN, a handshake ACK, a datagram, a held lifetime's further input,
  a datagram reassembled from fragments with different labels) is dropped and counted in the
  new `NetStackStats::label_mismatch`; an unlabeled ICMP error applies to a labeled
  connection, one with another label is ignored and counted there too. Connections and
  sockets the application opens carry no label and are not checked.
- `NetStackHandle::revoke_label(label) -> RetirementReceipt` retires every lifetime of a
  label at every stage, handed-out handles included (their control is revoked), drops the
  label's input still queued in the stack and its incomplete reassembled datagrams, and
  keeps a tombstone: later input with the label is dropped and counted in the new
  `NetStackStats::label_revoked` and opens no lifetime. `Failed` when the table of labels
  with queued input (1024) or the egress fences are full; every lifetime found is still
  retired and a later call reports `Retired` once the fences fit. The new
  `NetStackConfig::max_revoked_labels` (default 65 536) bounds the tombstones. After
  `Retired` the same tuple opens a fresh lifetime with its new label.
- `send_stream` bench: every case also with the receiver's input labeled (`_labeled`), and
  the new `netstack_udp_flow_send` / `_1cpu` groups, UDP to flows from `incoming_udp`.
- Plaintext egress (`nsplane-core`, `nsplane`): `Core::set_plaintext_egress(peer, bool)` and
  `EngineHandle::set_plaintext_egress` mark a peer whose local packets routed after the call
  leave after the outbound filters as the new `Output::Plaintext { to, packet }` instead of
  being sealed, tag kept, receipt marker cleared. The mark is runtime state of the `PeerId`:
  kept on an update in place, absent after the peer is removed and added again. Packets
  routed before the mark and those the tunnel queued behind a handshake stay sealed. A
  marked peer starts no handshake for data, and still answers handshakes and starts them for
  inbound sealed traffic. The engine hands the packets to the bounded `PlaintextEgress`
  receiver of `EngineBuilder::plaintext_egress(capacity)`; a full queue drops them under the
  new `DROP_PLAINTEXT_EGRESS_FULL`, a missing or dropped receiver under
  `DROP_PLAINTEXT_EGRESS_CLOSED`. Consumers that learn a `PeerId` only by reading it back add
  the peer closed, read the id, mark it, then open it.
- Send receipts (`nsplane`): `EngineBuilder::tracked_sender(capacity)` returns a
  `TrackedSender` and its `SendResults`. `TrackedSender::send` / `try_send` accept a tagged
  packet (the tag is its token; untagged, outstanding tags and a stopped engine are refused
  with the packet as `TrackedRefused`), mark it and enter it into the local path next to the
  source's packets. Each accepted packet gets exactly one `SendResult { tag, outcome }`:
  `SendOutcome::Sent { peer, bytes }` once the transport call carrying its datagram
  succeeded (`bytes`: the plaintext length handed to sealing, as `data_tx` counts), or
  `SendOutcome::NotSent { reason }` at every drop site, with the drop counters' reason (no
  route, filter drop, handled, no session, oversize with a fragmenter, no path, encapsulate
  error, no transport, transmit full, transport closed, removed, send error, plaintext
  egress, engine stopped). Without a session a tracked packet is not sent at once and the
  handshake starts as for an untracked one; with a fragmenter it is never split; without one
  a tracked packet above the MTU is sealed as usual. A tracked datagram ends its transmit
  batch (the owner's call, the message to the transmit task and the transmit task's call), so
  the call attributes it exactly. At most `capacity` results are outstanding (`send` waits,
  `try_send` refuses with `Full`), so none is ever dropped; on stop every outstanding packet
  is reported `ENGINE_STOPPED`. `EngineHandle::local_barrier` also waits for the packets the
  tracked sender accepted before the call.
- `nsplane-core`: a tracked local packet (tagged, receipt marker set) gets exactly one
  `Output::Tracked { tag, peer, outcome }`: `TrackedOutcome::Sealed { bytes }` right before
  the `Output::Transmit` of its datagram, or `TrackedOutcome::NotSent { reason }` at every
  drop site of the send path. Without a session it is not queued in the tunnel (reported
  `NO_SESSION`, counted as a drop) and the handshake starts as for an untracked packet; what
  an outbound filter does to its tag or marker is undone after the chain, and a marker a
  filter sets on an untracked packet is cleared.
- New reasons: `reasons::PLAINTEXT_EGRESS` and `reasons::FILTER_HANDLED` (results of tracked
  packets, not drops), `reasons::PLAINTEXT_EGRESS_FULL`, `reasons::PLAINTEXT_EGRESS_CLOSED`
  and `reasons::ENGINE_STOPPED`.
- Benches: `data_path` `core_round_trip_tracked` and `core_plaintext_egress`; `worker_pool`
  `tracked_send` (tracked against untracked packets through an engine) and `engine_one_way`
  (untracked packets one way through an engine).
- `Event::SessionExpired` carries `cause: ExpiryCause` (`SessionAge`: no handshake for
  540 s; `HandshakeTimeout`: initiations unanswered for 90 s), also as
  `nsplane_noise::noise::ExpiryCause` and `Tunn::expiry_cause` (re-exported as
  `nsplane_core::ExpiryCause` and `nsplane::ExpiryCause`). `PeerStats::expirations` and the
  `expirations` field of `Event::PeerStats` count the reported expiries per peer, so a
  subscriber that lagged still learns about them. `PeerStats::new` builds a snapshot.

### Changed

#### Breaking
- `nsplane-core` `Output` is `#[non_exhaustive]` and gains `Output::Plaintext` (plaintext
  egress) and `Output::Tracked` (tracked local packets). Code that matches
  `Core::poll_output` exhaustively (a driver of its own) needs a wildcard arm; it handles
  `Plaintext` only if it marks peers with `Core::set_plaintext_egress`, and `Tracked` only if
  it feeds tracked packets. The engine handles both.

  ```rust
  // Before
  while let Some(output) = core.poll_output() {
      match output {
          Output::Transmit { path, data } => transmit(path, data),
          Output::Deliver { from, packet } => deliver(from, packet),
          Output::Event(event) => report(event),
      }
  }
  // After
  while let Some(output) = core.poll_output() {
      match output {
          Output::Transmit { path, data } => transmit(path, data),
          Output::Deliver { from, packet } => deliver(from, packet),
          Output::Event(event) => report(event),
          // Output::Plaintext and Output::Tracked appear only when the driver marks peers
          // for plaintext egress or feeds tracked packets.
          _ => {}
      }
  }
  ```
- `nsplane-packet` `PacketBuf` keeps 56 bytes on 64-bit targets with the tag added: its packet
  offsets are `u32`, so a packet ends at most `u32::MAX` bytes into its buffer.
  `PacketBuf::set_len`, `extend_from_slice` and `PacketPool::get_len` stop there, and
  `PacketBuf::from_shared` and `reserve_front` return `BoundsError` for a range past it. IP
  packets are far below the bound; no source change.
- nsplane-core `Event` and `PeerStats` are `#[non_exhaustive]`, so later variants and fields
  are not breaking again (re-exported by `nsplane`). A `match` on `Event` needs a wildcard
  arm. Other crates can no longer build `PeerStats` with a struct expression, also not with
  `..base`: start from `PeerStats::new(peer, public_key)` or a snapshot and assign the
  fields. Constructing and matching existing `Event` variants, reading fields and comparing
  values are unchanged. In the same release, `Event::SessionExpired` gains `cause` and
  `Event::PeerStats` gains `expirations`, so patterns that name every field need the new
  field or `..`.

  ```rust
  // Before
  match event {
      Event::SessionExpired { peer } => mark_down(peer),
      Event::PeerStats { peer, rx, tx, data_rx, data_tx, last_handshake } => {
          record(peer, rx, tx, data_rx, data_tx, last_handshake)
      }
      Event::HandshakeCompleted { peer, .. } => mark_up(peer),
      Event::Authenticated { .. }
      | Event::PathAdopted { .. }
      | Event::Dropped { .. }
      | Event::Suspended
      | Event::Resumed
      | Event::MtuChanged { .. } => {}
  }
  let zeroed = PeerStats { rx: 0, tx: 0, ..snapshot };
  // After
  match event {
      Event::SessionExpired { peer, cause: ExpiryCause::HandshakeTimeout } => mark_down(peer),
      Event::SessionExpired { peer, .. } => mark_idle(peer),
      Event::PeerStats { peer, rx, tx, data_rx, data_tx, last_handshake, .. } => {
          record(peer, rx, tx, data_rx, data_tx, last_handshake)
      }
      Event::HandshakeCompleted { peer, .. } => mark_up(peer),
      _ => {}
  }
  let mut zeroed = snapshot;
  zeroed.rx = 0;
  zeroed.tx = 0;
  ```
- `nsplane-wss`: the deprecated WebSocket stream carrier is removed: `WssStreamClient`,
  `WssTcpStream`, `WssUdpFlow`, `WssStreamLimits`, `WssStreamStats`, `MAX_DATA_PAYLOAD`,
  `WssStreamServer`, `WssServerLimits`, `WssServerStats`, `WssResolver`, `WssOpen`,
  `Denied`, `WssStreamEvent`, `WssStreamEventKind`, `WssCloseReason` and the `frame` module
  (the `WsFrame` codec). `WssDialer`, `WssConfig`, `WssTls`, `BearerProvider`,
  `WssDialError`, `WssDialEvent`, `WssStats`, the server transport (`WssServerTransport`,
  `WssAcceptor`, `WssServerConfig`, `WssSession` and their stats), `MAX_DATAGRAM` and
  `MAX_MESSAGE` stay. Replacement: a WireGuard peer over `WssDialer` (server side
  `WssServerTransport`), with TCP and UDP to the targets through the engine, e.g. on an
  `nsplane-netstack`.

  ```rust
  // Before
  let client = WssStreamClient::new(config, WssStreamLimits::default())?;
  let stream = client.open_tcp(target).await?;
  // After: the relay is a WireGuard peer reached over WSS
  let dialer = WssDialer::new(config)?;
  let transport = dialer.into_transport(TransportId::new(2), relay_addr, LinkConfig::default());
  // add `transport` and the relay peer to the engine; open TCP through the local side
  let stream = netstack.connect_tcp(target).await?;
  ```
- `nsplane-netstack`: the deprecated `TransparentConfig::admission` is removed; set
  `NetStackConfig::admission`, which applies to every stack, transparent ones included.

  ```rust
  // Before
  let mut transparent = TransparentConfig::default();
  transparent.admission = Admission::Decide { timeout, max_pending };
  config.transparent = Some(transparent);
  // After
  config.transparent = Some(TransparentConfig::default());
  config.admission = Admission::Decide { timeout, max_pending };
  ```

#### Migration
- Every consumer: bump the nsplane crates together. A consumer that sets no tag, marks no peer
  and builds no tracked sender sees no behaviour change; a driver of `Core` adds the wildcard
  arm above. `TranslatorStats` stays exhaustive: the translator's mixed-tag drop is counted in
  `dropped_out` under `reasons::FRAGMENT_MIXED_TAGS`. A consumer coming from 0.19.x also takes
  0.20.0's breaking change (the netstack configuration and statistics structs are
  `#[non_exhaustive]`).
- Ownership epochs on local packets: stamp each packet with `PacketBuf::set_tag` where the
  consumer chooses its destination, as early as its own producers, and drop stale or untagged
  packets in an outbound `PacketFilter` that reads `PacketBuf::tag`; the tag survives the
  consumer's own queues, the engine's queues and the fragmentation stage.
- Netstack ingress labels: set the label on the sink side, after the consumer's own
  classification and before its queue toward `NetStackSink`, with a fresh label per owner
  incarnation (an identical reinstall included). Find the owner of an accepted connection or
  flow by `ingress_label`. To replace or withdraw an owner: cancel its label in the
  consumer's own queue, call `NetStackHandle::revoke_label`, wait for the receipt, and install
  the successor only after `Retired`; on `Failed` keep the owner withdrawn and call again.
  Never reuse a revoked label.
- Plaintext egress: a consumer that learns a `PeerId` only by reading it back adds the peer
  closed (no allowed IPs), reads the id back, calls `set_plaintext_egress`, then opens the
  peer, and reads the packets from the `PlaintextEgress` of
  `EngineBuilder::plaintext_egress`.
- Send receipts: build the engine with `EngineBuilder::tracked_sender`, hand tagged packets
  (the tag is the token, unique while outstanding) to `TrackedSender`, keep a copy if a retry
  may be needed, and read one `SendResult` per accepted packet from `SendResults`; a packet
  `NotSent` with `NO_SESSION` may be sent again once the session is up.

#### Other
- nsplane-core: a peer that never completed a handshake (or none since its last expiry) no
  longer reports `Event::SessionExpired` when its idle timer runs out (540 s after it was
  added); its tunnel still expires. Handshakes that go unanswered are still reported
  (`ExpiryCause::HandshakeTimeout`). A keepalive the timers could not seal (its key at
  Reject-After-Messages) is not reported as an expiry either.
- `nsplane-netstack`: a connection or flow revoked while it waits in `incoming_tcp` or
  `incoming_udp` is skipped by the stream also when it was admitted with
  `Admission::Immediate` (before, only lifetimes held under `Admission::Decide` were).

## [0.20.2] - 2026-10-27

Patch release; no public API change. Wrapper sinks return spent buffers and the ACL filter
reads the coarse clock, under normal maintenance (ADR `2026-10-27-normal-maintenance`).

### Fixed
- DNS passthrough test setup reserves TCP and UDP sockets together, retrying only a
  conflicting UDP bind before serving; independent TCP allocation no longer flakes the tests.

### Changed
- `nsplane-acl`: `AclFilter` reply allowances and the default `AclEngine` clock read the coarse
  monotonic clock (`CLOCK_MONOTONIC_COARSE` on Linux and Android, `Instant::now` elsewhere), as
  the flow gate already did. Expiry of reply allowances, pinholes and fragment entries is
  accurate to one scheduler tick (1-4 ms) instead of nanoseconds. Reply allowances now follow
  the engine clock, so a clock given to `AclEngine::with_clock` also drives their expiry. No
  API change.
- `MapSink`, `AbortSink`, `SwapSink`, `Splitter` and `nsplane-nat`'s `Nat64LanSink` forward
  `PacketSink::send_batch_spent` under the contract of their own `send_batch`, so a `pump`
  into a `TunSink` behind them recycles the written buffers into its source. They also
  append the buffers of the packets they drop themselves (a closure's or translation's drop,
  an aborted batch, an empty swap slot, a misrouted packet). `send`, `send_batch` and
  `try_send_batch` are unchanged.
- Correct source comments, rustdoc, README and reference documentation claims about clocks,
  socket and flow lifetimes, worker ownership, replay locks, routing storage, LAN address
  mappings, protocol limits, offloads and test coverage. Runtime behavior and public API
  are unchanged.

## [0.20.1] - 2026-10-27

Patch release; no public API change. A bug fix under normal maintenance: the 0.11 feature
freeze is lifted (ADR `2026-10-27-normal-maintenance`), so it needs no freeze exception.

### Fixed
- `EngineHandle::local_barrier` covers a packet the source is handing out when the barrier is
  taken. The engine counted a read's packets only after `PacketSource::recv_batch` returned,
  so a barrier taken between the source handing out a packet and that count left the packet
  out and could pass before it was routed and filtered; a consumer could not close the window
  with a fence of its own. The source task now marks each poll of a read and counts what the
  read took in the poll that ends it, and the barrier waits for a read in progress before it
  takes its position. The public API is unchanged.

## [0.20.0] - 2026-10-27

Feature release under the eleventh exception to the 0.11 feature freeze: netstack control of a
lifetime from its first input, scope-qualified flow gate decisions, the engine's local barrier
and a validated plaintext ingress. Breaking: five netstack configuration and statistics types
are `#[non_exhaustive]` (see Changed). Also fixes IPv4 GSO segmentation with 20 option bytes and
the flow gate's IPv6 extension-header limit for later fragments (behaviour change).

### Added
- `nsplane-acl`: scope-qualified flow gate decisions. `FlowGate::evaluate_inbound_in` and
  `evaluate_outbound_in` decide a packet for a `ScopeSelection` (one scope or a non-empty set;
  `ScopeSelection::any_of` refuses an empty set with `EmptySelection`) and return a
  `ScopedDecision` with the decision, the deciding `ScopeId`, the `RuleId` (the flow's grant
  for `ValidState` too, `None` for a later fragment) and the policy generation. A packet whose
  scope is outside the selection, or that binds no scope, is denied with the new
  `GateReason::OutOfScope` without reading or writing any state; held, ambiguous and
  malformed packets are enforced denials whatever the scopes' modes. Out-of-scope denials
  count as enforced denials and emit decision events. The unscoped calls are unchanged.
- `EngineHandle::local_barrier` waits until every packet the engine took from its
  `PacketSource` before the call has been routed and passed or been dropped by the outbound
  filters (or dropped for no route, by the fragmentation stage or by the tunnel's queue),
  including the packets in the local queue and those the source task holds while it is full,
  with the fragmentation stage and with crypto workers. A suspended engine passes it after
  resuming; a stopped one returns `EngineError` and never reports a barrier it did not pass.
  Packets still in the source itself are not covered. Cost: one atomic add per source read.
- Validated plaintext ingress: `Core::receive_plaintext` runs a plaintext IP packet
  attributed to a peer through the post-decryption code of a transport data packet (source
  check, inbound destinations, `PacketFilter::inbound_from` in install order with the given
  path, delivery), shared with it, so both meet the same verdicts and drop reasons. Unknown or
  removed peers are dropped as the new `reasons::UNKNOWN_PLAINTEXT_PEER`; a packet without a
  readable IPv4 or IPv6 source as `SOURCE_NOT_ALLOWED`. Nothing is authenticated (no
  handshake accounting, path policy, roaming or `Event::Authenticated`); delivered bytes
  count in `data_rx`. `EngineBuilder::plaintext_ingress(capacity)` returns a bounded
  `PlaintextIngress` (`send` waits, `try_send` refuses with `PlaintextRefused`) that the
  engine polls next to the received datagrams under the deliver-queue backpressure.
  `inject_inbound` keeps its bypass contract.
- nsplane-netstack: control of a connection's or flow's lifetime from its first input.
  Under `Admission::Decide`, `PendingFlow::control` returns the lifetime's `FlowControl`,
  the same control the `TcpConnection` or `UdpFlow` handed out later carries (a
  `FlowContext` bound on it stays on the handle). Revoking it before the hand-out retires
  the lifetime at its stage (held, accepted before the next driver turn, listener socket in
  SYN-RECEIVED with its queued SYN-ACK, established and waiting for `incoming_tcp`, queued
  in `incoming_tcp` / `incoming_udp`) and sends nothing; the handle is never returned
  afterwards and a later SYN or datagram on the tuple is a new lifetime.
  `RetirementOutcome` keeps its meaning.
- nsplane-netstack: `FlowControl::delivery` returns a `DeliveryReceipt` (`outcome`,
  `wait`) with exactly one `DeliveryOutcome` per lifetime: `Delivered` when the stream takes
  the handle, or `NotDelivered(Undelivered)` with `Rejected`, `TimedOut`,
  `ConnectionLimit`, `NoListener`, `HandshakeFailed`, `AcceptQueueFull`,
  `AcceptQueueGone`, `FlowLimit`, `Revoked` or `Stopped`. Handles admitted with
  `Admission::Immediate` and those the application opens report `Delivered`.
- nsplane-netstack: `NetStackConfig::admission` applies admission to every stack; on a
  stack without `transparent`, `Decide` holds SYNs and first datagrams to the stack's own
  addresses and rejections are sourced from them.
- nsplane-netstack: `NetStackStats::handshake_failed` counts inbound TCP handshakes that
  ended before the connection was established.

### Changed

#### Breaking
- nsplane-netstack `NetStackConfig`, `TransparentConfig`, `FlowEventsConfig`,
  `NetStackStats` and the enum `PendingProtocol` are `#[non_exhaustive]`, so later fields
  and variants are not breaking again. Other crates can no longer build the structs with a
  struct expression, also not with `..Default::default()`: start from
  `NetStackConfig::new` or `Default::default()` and assign the fields (for an expected
  `NetStackStats`, assign the expected counters on a default value). A `match` on
  `PendingProtocol` needs a wildcard arm. Reading fields and comparing values is unchanged.
  `NetStackConfig` gains `admission` and `NetStackStats` gains `handshake_failed` in the same
  release.

  ```rust
  // Before
  let config = NetStackConfig {
      accept_capacity: 256,
      transparent: Some(TransparentConfig { prefixes, ..Default::default() }),
      ..NetStackConfig::new(addresses, mtu)
  };
  let tcp = match item.protocol() {
      PendingProtocol::Tcp => true,
      PendingProtocol::Udp => false,
  };
  // After
  let mut transparent = TransparentConfig::default();
  transparent.prefixes = prefixes;
  let mut config = NetStackConfig::new(addresses, mtu);
  config.accept_capacity = 256;
  config.transparent = Some(transparent);
  let tcp = match item.protocol() {
      PendingProtocol::Tcp => true,
      _ => false,
  };
  ```

#### Other
- nsplane-netstack: under `Admission::Decide`, `incoming_tcp` and `incoming_udp` skip a
  handle whose lifetime ended while it was queued, also when the stack stopped; an accepted
  held datagram opens its flow in the flow table even if a socket bound or connected
  meanwhile claims its tuple.

### Deprecated
- nsplane-netstack: `TransparentConfig::admission`, replaced by
  `NetStackConfig::admission`. A transparent stack honours it while the top-level field is
  `Admission::Immediate`.

### Fixed
- `nsplane-packet` `vnet::segment`: an IPv4 TCP or UDP super-packet whose header carries
  20 option bytes (IHL 10, the length of an IPv6 header) is segmented as IPv4. It took the
  IPv6 branch: every segment kept the super-packet's total length, had its identification
  overwritten, a stale header checksum and invalid transport checksums, so the receiver
  dropped it. This affects `nsplane-tun` offload reads and `nsplane-ether` packet-socket
  reads. The IP version now comes from the GSO type (or the first nibble for `GSO_UDP_L4`);
  `nsplane-tun`'s coalescer, which merges only IPv4 headers without options, uses the
  version the same way.
- `nsplane-acl` flow gate: the IPv6 extension-header walk counts a later fragment's Fragment
  header toward the documented limit of 8 headers. Behaviour change: a later fragment of an
  admitted datagram carried behind 8 other extension headers (9 in all) is now denied
  `Malformed` instead of passing as `ValidState`; without an admitted first fragment it is
  `Malformed` instead of `OrphanFragment`. First fragments and unfragmented packets already
  obeyed the limit; such a fragment never opened a flow.

## [0.19.3] - 2026-10-26

Patch release; no public API change.

### Fixed
- nsplane-ether and nsplane-tun build for Linux musl targets: `msg_iovlen` and the `ioctl`
  request type differ between glibc and musl, and nsplane-ether passed the glibc types, so a
  musl build of nsplane-ether failed to compile. `just cross` now runs clippy for
  `x86_64-unknown-linux-musl`.

## [0.19.2] - 2026-10-26

Patch release; no public API change.

### Fixed
- nsplane-noise logs the routine timer events `HANDSHAKE(REKEY_TIMEOUT)`,
  `HANDSHAKE(KEEPALIVE + REKEY_TIMEOUT)`, the rekey on receive and both `CONNECTION_EXPIRED`
  events at debug instead of warn / error, like the other rekey events: a peer that leaves
  without notice is normal protocol behavior and filled server logs at the info level.
- nsplane-tun and nsplane-ether require `tokio` 1.54.0: they call `AsyncFd::register`, which
  1.53 lacks, but declared 1.53.1, so a consumer locked to tokio 1.53 failed to compile them
  instead of getting a resolver error.

## [0.19.1] - 2026-10-25

Fix release: reply allowances of rule-accepted flows are revoked with their authority
(GitHub issue #8). Also carries two additive queries.

### Added
- `Core::peer_has_session` and `EngineHandle::peer_has_session` query whether a peer has
  a current sending session with an unexhausted key. The engine query settles preceding
  crypto work; a session does not establish transport reachability.
- `NetStackSource::tcp_egress_drained` reports whether the source has taken every queued
  packet through a released TCP connection's final output. It rejects another stack's
  control, non-TCP flows and revoked flows; forwarding returned packets remains the caller's
  responsibility and the query does not establish remote delivery.

### Fixed
- `nsplane-acl`: reply allowances of flows accepted by an ordinary rule (default or
  namespace) or by `NotInstalled::Accept` no longer outlive the authority that accepted
  them. After a policy or identity change the flow is evaluated again on the next lookup of
  its allowance and the allowance is revoked (`AclFilterStats::reply_revoked`) when the flow
  is no longer accepted; flows still accepted and flows the local node opened keep working.
  Behavior change: established flows that the new policy no longer accepts are cut. GitHub
  issue #8.

## [0.19.0] - 2026-10-24

Feature release (additive API); smoltcp fork rebased onto upstream `main`.

### Added
- Neighbor proxy in nsplane-ether: the adapter answers ARP requests and IPv6 neighbor
  solicitations for every routable address except the guest's own with the gateway MAC, so
  the hosts of the guest's on-link prefixes other than the gateway are reached through the
  IP side. On by default; `EtherConfig::proxy_neighbors = false` answers only the gateway
  addresses, as before.
  - The guest's own addresses are the `DHCPv4` lease, the sender addresses of its ARP
    packets, the targets of its duplicate address detection solicitations and neighbor
    advertisements, and its IPv6 sources in the advertised /64 (at most
    `adapter::OWN_ADDRESSES` learned per family, forgotten when the guest MAC changes).
  - ARP probes, gratuitous ARP and duplicate address detection solicitations are never
    answered by the proxy; link-local, loopback, multicast, broadcast and unspecified
    targets neither.
  - `EtherStats::arp_proxied` and `nd_proxied` count the proxied answers (also counted in
    `arp_replies` and `nd_replies`).
  - The `vm_wireguard` example reaches the other hosts of the tunnel prefix; its status
    reports the two counters.
- TCP retransmission timeout bounds in nsplane-netstack: `NetStackConfig::tcp_min_rto` and
  `tcp_initial_rto` set smoltcp's per-socket minimum and initial RTO on every TCP socket,
  in whole milliseconds clamped to 1 ms..=60 s. The defaults are smoltcp's 1 s, so behavior
  is unchanged unless set; a 20 ms minimum cut the in-process 1 % loss transfer from 1.10 s
  to 0.11 s (`docs/performance.md`).

### Changed
- nsplane-netstack depends on smoltcp fork tag `v0.14.0-nsplane.7`, rebased onto upstream
  smoltcp `main` (`24bda3b`). The fork's zero-window and pending fast retransmission fixes
  are replaced by upstream's equivalents, and the tail loss probe yields to a retransmission
  timeout that expires first (ADR `2026-10-03-smoltcp-fork`). A retransmission timeout
  that finds the peer's window closed now arms the zero-window probe one backed-off timeout
  later instead of probing at once. The in-process netstack throughput rows are unchanged;
  the `send_stream` TCP microbenchmarks are 1-2 % slower, not caused by upstream's Cubic
  `no_std` change (reverting it is slower still).

### Fixed
- nsplane-netstack, through upstream smoltcp: the last advertised window saturates at zero
  after a FIN at a zero-window edge instead of underflowing (smoltcp's window-update path
  does not reach that state; the computation is total now).

## [0.18.0] - 2026-10-24

Feature release (additive API) with one behavior fix in nsplane-acl.

### Added
- DNS transparent forwarding in nsplane-dns: `Server::with_passthrough` sends messages the
  codec does not answer (opcodes other than `QUERY`, question counts other than one, a
  malformed question) to a `Forwarder` byte for byte and returns its response under the
  client's ID, with UDP truncation and TCP; `Server::with_passthrough_policy` decides per
  message (`PassthroughPolicy`, `PassthroughRequest`, `PassthroughDecision`), and
  `ServerStats` counts `passed`, `pass_refused` and `pass_failed`.
  - `Forwarder::forward` passes a raw message to the upstreams.
  - `Query::decode` decodes only the header, the question and the OPT record: records of
    unknown types or with RDATA the codec cannot parse elsewhere in a query no longer give
    `FORMERR`, and the forwarder no longer ignores upstream responses carrying them
    (`PacketView` in the in-tree `simple-dns`).
- nsplane-dns policy routing: `PolicyResolver` routes each query by a `PolicyTable` of
  `Rule`s to one of several resolvers registered under ids in a `ResolverSet`, or to a local
  answer.
  - Name matches exact, suffix, hosts-style wildcard (`*.name`, not the name itself) and
    default, with precedence by match kind and length; optional query type and client
    prefix conditions; lookup cost per label of the query name.
  - Actions `Resolve`, `Records`, `Block`, `Sinkhole`, `NoData` and `Cname` (the target
    resolved through the same rules, chain bounded by `MAX_CNAME_CHAIN`, loops cut);
    per-rule `NXDOMAIN` fallback to the default rule or another resolver.
  - Validated tables, atomic replacement of the table and the resolver set at runtime,
    `matching` for diagnostics, counters in `PolicyStats`.
  - `Hosts`: hosts-format text to `StaticRecords` and rules, with per-line errors.
  - Example `dns_policy`.
- nsplane-ether packet socket transport (Linux): `PacketSocket::bind(ifname)` serves a guest
  whose host-side TAP another process holds (a virtual machine monitor such as Firecracker)
  through an `AF_PACKET` socket bound to that interface; `split` gives a `PacketReader` and a
  `PacketWriter` for `spawn_port`. The socket carries a virtio-net header: partial checksums
  are completed and GSO frames (TCP over IPv4 and IPv6, UDP) split before the adapter sees
  them; its own frames are not read back. Needs `CAP_NET_RAW`.
- nsplane-ether `ensure_tap(&TapConfig)` (Linux): creates a persistent TAP interface with an
  owner and group for the monitor to attach to, IPv6, address autoconfiguration and ARP off,
  up, and deleted when the returned `TapInterface` is dropped; an existing interface is used
  as it is and left in place.
- nsplane-packet `vnet` module: `VirtioNetHdr`, `segment` and `OffloadError`, the virtio-net
  header codec and GSO segmentation that nsplane-tun uses for its offload reads.
- Example `vm_wireguard`: a virtual machine's link (QEMU `-netdev stream`, passt, libkrun on a
  Unix socket) as the local side of an engine through `nsplane-ether`, with the tunnel
  address and MTU in the DHCP lease, an optional IPv6 router advertisement and masquerade,
  and a reloadable ACL deciding which flows the guest and the peers may open. Tested in
  process against a second engine and with a Linux guest under QEMU against wireguard-go
  (`crates/nsplane-ether/scripts/vm-wireguard.sh`).

### Changed
- nsplane-dns builds its codec from `third_party/simple-dns`, the `simple-dns` protocol crate
  kept in this repository; the git dependency on `github.com/dotns/simple-dns` is gone.
- nsplane-tun depends on nsplane-packet and splits offload reads with
  `nsplane_packet::vnet::segment`; behavior unchanged.
- The TUN offload paths sum checksums with `nsplane_packet::checksum::sum_words`: segmenting
  a 64 KiB TCP frame and coalescing 48 segments measure about 28 % faster than in 0.17.0.

### Fixed
- nsplane-acl: an accepted outbound ICMP or `ICMPv6` echo request records the reply allowance
  of its echo reply whatever the other-protocol settings, as TCP and UDP replies do. A ping
  an outbound rule accepts towards an outbound-restricted peer (or any ping to an
  unrestricted peer) now gets its reply instead of a `reasons::PROTOCOL` drop; only the echo
  reply with the request's identifier passes.

## [0.17.0] - 2026-10-24

Feature release (additive API).

### Added
- nsplane-ether, an ethernet adapter for one guest: ethernet frames to IP packets and back,
  with the IP side as a `PacketSource` / `PacketSink` pair (`spawn_port`) for a `NetStack`
  or an engine.
  - ARP replies for the gateway address, IPv6 neighbor advertisements for the gateway
    addresses, router advertisements with MTU, prefix and RDNSS options (solicited, and
    once when the guest MAC is first learned), and an optional single-lease `DHCPv4` server.
  - Guest MAC learning from the source address of the guest's frames; per-reason drop
    counters in `EtherStats`.
  - Frame transports: a length-prefixed byte stream (4-byte big-endian length, the framing
    of passt and QEMU's stream netdev) over any Tokio stream or a Unix socket, and a TAP
    device on Linux.
  - Sans-I/O protocol layer: `Frame`, `ArpPacket`, `Ndp`, `DhcpMessage` / `DhcpServer`,
    `MacAddr`.
- nsplane-dns, generic DNS serving: owned message types and a wire codec (one question,
  EDNS OPT echo, truncation for the UDP size with TCP fallback), and the async `Resolver`
  trait with `Fallback` composition; resolution policy stays with the embedder.
  - Resolvers: `StaticRecords` (local records), `FakePool` (A / AAAA addresses handed out
    per name from configured prefixes, TTL/LRU reuse, reverse lookup) and `Forwarder`
    (upstream servers over UDP, TCP retry for truncated responses, no cache).
  - `Server` over tokio UDP and TCP sockets or any byte stream, with a bound on queries in
    flight, resolve and TCP idle timeouts and counters in `ServerStats`; feature `netstack`
    serves the UDP flows and TCP connections of an `nsplane-netstack` stack.
- Transparent termination in nsplane-netstack: `NetStackConfig::transparent` with
  `TransparentConfig` (`prefixes`, `admission`, `max_connections`, `events`) makes the stack
  the endpoint for TCP and UDP to any destination in the prefixes; accepted connections and
  flows report the dialed address as `local_addr()` and answer from it.
- Per-flow admission: `Admission::Decide { timeout, max_pending }` holds each new
  connection or flow as a `PendingFlow` on `NetStackHandle::incoming_pending` until it is
  accepted or rejected; a rejection answers with a RST or an ICMP / `ICMPv6` port
  unreachable from the dialed address. `NetStackStats` counts `pending`, `accepted` and
  `rejected_hook`, `rejected_timeout`, `rejected_table_full`, `rejected_connection_limit`,
  `rejected_prefix`.
- Flow events: bounded, rate-limited, lossy decision events, off by default.
  `TransparentConfig::events` (`FlowEventsConfig`) and `NetStackHandle::flow_events` yield
  `FlowEvent`s with a `FlowEventReason`; `FlowGate::enable_events` (`GateEventsConfig`)
  returns `GateEvents` with a `GateEvent` per new-flow decision, `FlowGate::disable_events`
  turns them off. Drops are counted in `NetStackStats::events_dropped` and
  `GateCounters::events_dropped`, deliveries in `events_emitted`.

### Changed
- nsplane-tun registers its descriptors with `AsyncFd::register`; `AsyncFd::new` is
  deprecated in tokio 1.54.
- With `transparent: None` the netstack hot paths, and `FlowGate` with events off, measure
  at par with 0.16.2, except the multi-threaded four-stream TCP send benchmark: about 4.5 %
  slower with fewer instructions retired at equal IPC (scheduling and code layout; the
  single-CPU variant is at par).

### Security
- `rustls-webpki` 0.103.16 and `tokio` 1.54.1 in `Cargo.lock` (RUSTSEC-2026-0382,
  RUSTSEC-2026-0386).

## [0.16.2] - 2026-10-20

Patch release; no public API change.

### Fixed
- Replay and stalled WSS session regression fixtures synchronize concurrent work.
- Darwin TUN name queries reject non-utun descriptors before reading socket options,
  so Unix socket peer process IDs cannot be mistaken for interface names.
- Native macOS quality gates: CLI fixtures use a valid interface name, the TUN slot
  fixture exercises oversized reads within the host datagram limit, and documentation
  checks support the system Bash and awk.
- UDP sends with path MTU discovery enabled recover queued asynchronous ICMP errors before
  retrying an unaccepted send, so an earlier unreachable destination does not discard the
  next reachable datagram. Transport and side-channel sends share PMTU reports and bounded
  recovery; successful batch prefixes are not repeated and persistent errors still fail.

## [0.16.1] - 2026-10-18

Documentation release; no API or behavior change.

### Changed
- Documentation: a usage guide (English and Chinese), one reference document per crate under
  `docs/reference/`, `docs/performance.md` with the current measurements, and a shorter
  `docs/architecture.md`; `docs/design.md` is removed. `docs/README.md` states the documentation
  standard, and `just check` enforces it with `scripts/check-docs.sh`.

## [0.16.0] - 2026-10-17

Per-flow revoke with a scoped retirement receipt and an opaque flow context in nsplane-netstack;
the API is additive.

### Added
- Per-flow revoke in nsplane-netstack: `TcpConnection::control`, `UdpFlow::control`,
  `UdpReply::control` and `UdpSocket::control` return a `FlowControl` for one connection, flow or
  socket of a shared stack. `FlowControl::revoke` (idempotent, never waits, sends no FIN or RST)
  fails the flow's handles with `ConnectionAborted`, and the next driver turn removes its state
  and drops its output still queued in the stack, without waiting for the peer; `is_revoked`
  tells whether it happened. Multi-flow UDP send +4.1 % in the netstack micro bench, every
  other path at par.
- `RetirementReceipt` (`outcome`, a cancellation-safe and repeatable `wait`) with the
  `#[non_exhaustive]` `RetirementOutcome`: `Retired`, `Failed` (a bound on the held-back output
  or the reassembly barriers was full) or `Unknown` (the stack stopped first). The proof boundary
  is the stack: packets already taken from `NetStackSource` are not covered.
- `FlowControl::bind_context(domain)` and `FlowControl::context`: an opaque `FlowContext`
  (`domain`, `instance`) with a process-wide instance that is never handed out twice; the stack
  never reads it.
- `NetStackHandle::retired_drops`: packets and datagrams discarded because their flow was
  revoked.
- A UDP case in the `send_stream` bench: `netstack_udp_send` and `netstack_udp_send_1cpu`.

## [0.15.0] - 2026-10-17

Opt-in nested LAN prefixes with longest-prefix match in nsplane-nat; the API is additive.

### Added
- Opt-in nested LAN prefixes with longest-prefix match: `TranslationTableBuilder::nested_lans`,
  reported by `TranslationTable::nested_lans`. A default 0.0.0.0/0 prefix behind one peer and a
  more specific prefix behind another may coexist; the longest prefix containing an address owns
  it.
- With nested prefixes the exact addresses (the self `eam4`, every `eam4` and `peer6_eam4`) take
  precedence over every prefix, even inside one.
- A reply under a shorter prefix's /96 base that claims an address of a more specific LAN or an
  exact address is dropped (`reasons::UNMAPPED`), not translated.
- `Nat64LanConfig::nested_routes`: routes of one `mapped` prefix may nest their `real` prefixes;
  the longest `real` prefix containing the destination decides.
- Strict mode stays the default and is unchanged; the API is additive.

## [0.14.2] - 2026-10-17

Faster allowed-IP lookups on the data path; the public API is unchanged.

### Changed
- Faster allowed-IP lookups. Every routing table (an identity's, the merged one, the source sets,
  a peer's allowed IPs) runs a binary search on the prefix lengths in use, per address
  family: at most 6 (IPv4) / 8 (IPv6) hash probes whatever the number of networks. One lookup on
  a 10 k table drops from 48 to 16 ns (IPv4) and from 175 to 26 ns (IPv6).
- Each core keeps a route cache of 64 entries for destinations, (source, destination) pairs with
  source sets, and accepted sources, so lookups are shared across calls, not only within a batch;
  every routing change invalidates it. `data_path` against 0.14.1: `core_round_trip` 531 -> 417 ns
  (64 B) and 1342 -> 1224 ns (1420 B), `core_round_trip_two_identities` 594 -> 421 ns (64 B), and
  with more flows than the cache holds 500 -> 431 ns (64 B); the batch and `tunn` cases are within
  noise. wg-compare `nsplane-nsplane` is at par or up to 1.7 % faster.
- Write cost: a configuration change at prefix lengths already in use updates the tables in
  place (an insert and a remove on 10 k networks: 0.25 / 0.30 µs); a change that adds or empties
  a prefix length rebuilds that family once, about 1 / 1.5 ms for 10 k networks, paid by the
  core thread.
- The public API is unchanged.

## [0.14.1] - 2026-10-15

Bug fixes: the last performance residuals of the snapshot cell, and a dependency advisory.

### Fixed
- `SnapshotCell::read`: the gate and translator read cost is back to 0.12.0 par; the closure is
  called from one site again, so the per-packet body inlines into its caller.
- `AclFilter`: the later-fragment early return on the inbound path is back to its 0.13.0 cost
  (it regressed by about 2.7 ns per packet with the snapshot cell's closure read).

### Security
- `Cargo.lock`: rustls 0.23.46 (RUSTSEC-2026-0346, -0347, -0348, -0349), via `nsplane-wss`.

## [0.14.0] - 2026-10-13

Two consumer requests from ns, and a fix of the 0.13.0 read-cost regression.

LAN prefix mappings (LP, plan `20261013-1310-lan-prefix-and-identity-routing`):
- LAN prefixes map RFC 7757 style, so one remote LAN range can be reached through a local IPv4
  range of its own.
- /96 prefixes are unchanged, bit-identical and at the same cost.

Cryptokey routing per local identity (LR, same plan):
- Allowed IPs are scoped to a peer's identity, and per-identity source sets select the
  identity of an outbound packet.
- The same remote key and addresses can now serve several identities at once.
- An engine with one identity, or without source sets, is unchanged: data_path is within noise.

Snapshot cell read cost (OP, plan `20261013-1330-snapshot-cell-read-cost`):
- `SnapshotCell::read` is a cached closure read: one engine snapshot read drops from 15.8 ns
  (0.13.0) to 2.9 ns (0.12.0: 8.8 ns), and most ACL paths are faster than in 0.12.0.
- Known residuals, tracked in task `20261013-1600-perf-residuals` and to be fixed in a later
  patch:
  - outbound translation is +6..7 % against 0.12.0 (not the cell);
  - the flow gate's established path is +3..7 % against 0.12.0 (probably the 0.13.0 gate);
  - `stateless/inbound_fragment` is +2.7 ns against 0.13.0 (fix in progress);
  - routing with source sets costs about +60 ns per round trip when they are used.

Everything here is additive: there is no breaking change.

### Added
- `nsplane-nat`: LAN prefixes map by prefix (RFC 7757 style). A `LanPrefix`'s `lan6` is either
  the /96 that embeds the whole IPv4 address (unchanged), or a /(96 + `lan4` length) whose low
  bits carry an embedded IPv4 network other than `lan4`, so a remote LAN is reached through a
  local IPv4 range of its own: with `lan4` 10.9.1.0/24 and `lan6` `fd64:c::c0a8:100/120`,
  10.9.1.5 maps to `fd64:c::c0a8:105` and back, and addresses outside the embedded network are
  unmapped. ICMP and `ICMPv6` inner packets map the same way. `LanRoute` is unchanged: it
  resolves the embedded address. Pinned by `nsplane-e2e`'s `translate_lan_prefix` tests (two
  peers with the same remote LAN range answering at once, ICMP errors from the remapped LAN,
  sources outside the embedded network, a `Nat64Lan` gateway in front of the remapped LAN).
- Per-identity routing (LR, task `20261013-1301-per-identity-routing`): allowed IPs are scoped
  to the peer's local identity, so the same remote key with the same allowed IPs can be a peer
  of several identities, each carrying its own traffic.
  - `nsplane-core` `Core::set_local_sources(identity, sources)`: a source set per identity. A
    local packet whose source lies in a set is routed among that identity's peers only (the
    most specific network of all sets wins; no route there drops it as `reasons::NO_ROUTE`).
    Refused for an unknown identity or a network another identity's set holds; removing the
    identity drops its set, `ConfigChange::RemoveAllPeers` keeps it.
  - `nsplane-core` `Core::route_from(src, dst)`: the send path's routing decision.
  - `nsplane-core` `LocalIdentityInfo::sources` (and so `nsplane` `LocalIdentity::sources` in
    `EngineStatus::local_identities`).
  - `nsplane` `EngineHandle::set_local_sources`.

### Changed
- Per-identity routing (LR): the inbound source check uses the allowed IPs of the receiving
  peer's identity only. A local packet whose source lies in no source set is routed as before
  in the engine-wide fallback, now `Core::route`: the default identity's trie, or, while a
  non-default identity's peers hold allowed IPs, a merged trie in which the last insert across
  identities owns a prefix; when that owner loses the prefix, it is re-filled from the lowest-id
  identity still holding it. The fragmentation stage looks up the peer by the packet's source
  and destination, so path-MTU state and ICMP too-big errors follow the selected identity's
  peer. With one identity, or without source sets, routing and its cost are unchanged.

### Fixed
- The 0.13.0 per-packet read regression of the snapshot cell: the ACL engine, the flow gate,
  the `AclFilter` scopes, the `Translator` table and the NAT64 LAN routes now read their
  published value through a cached closure read, with no lock or reference count while it is
  unchanged. `SnapshotCell::read` is added, and `SnapshotCell::store` is now safe to call
  concurrently.

## [0.13.0] - 2026-10-12

A peer-keyed, address-family-agnostic flow gate (plan `20261012-1800-peer-keyed-gate`, GF-1..GF-4),
and the removal of `arc-swap` (plan `20261012-1830-no-arc-swap`, AS-1..AS-2).
- The gate decides by peer for IPv4 and IPv6. A `GateBinding` without addresses binds every
  packet of its peer.
- An `AclFilter`'s scopes are replaced at runtime, one per local identity.
- nsplane no longer depends on `arc-swap`, because of a soundness bug in its 1.9.x releases. A
  std-only sharded snapshot cell replaces it.
- An IPv4-only policy behaves as before.
- Performance:
  - measured so far:
    - the first clean slot A/B round of the gate and unscoped filters is at par;
    - a scoped `other_protocols` filter path is +3.7 %;
    - a NAT64 translation of a 64 B packet costs +1..6 ns;
  - still pending: the full quiet A/B pass, which is scheduled after the release.
- Breaking:
  - `GatePolicyError::Ipv6` is removed;
  - `Nat64Lan::new` and `with_snat_ports` take a `LanRoutes` handle.

Apart from these two items nsplane stays frozen (ADR `2026-10-08-feature-freeze-0-11`).

### Added
- `nsplane-acl` flow gate, IPv6 (GF-1, GF-3): `GatePolicy` scopes, bindings,
  `unbound_addresses`, grants, holds and releases accept IPv6 addresses and prefixes. IPv6
  packets take the IPv4 steps: a bounded extension-header walk (at most 8 headers; AH skipped by
  its length), fragments keyed by the 32-bit identification without reassembly, `ICMPv6` errors
  (types 1-4) refreshing the flow they quote, echo request 128 opening a flow and echo reply 129
  reverse-only. Outbound IPv6 is governed by destination like IPv4. The flow and fragment limits
  count both families together (one budget per peer).
- `nsplane-acl` flow gate, peer-keyed bindings (GF-2): a `GateBinding` with empty `addresses`
  binds every packet of its `PeerId`, of either family and any remote address. Exact
  `(peer, address)` bindings take precedence. Outbound to a peer-keyed peer from a source the
  scope does not govern is `Unbound` under the scope's mode. New
  `GatePolicyError::DuplicatePeerBinding { scope, peer }`: a peer-keyed binding beside another
  binding of the same peer in one scope. Before, an empty `addresses` list bound nothing.
- `nsplane-acl` runtime per-identity scopes (GF-4): `AclFilterScopes` (a default
  `AclFilterScope` plus one per `LocalIdentityId`), `AclFilter::replace_scopes` (atomic, returns
  the new scope generation), `AclFilter::scope_generation`, `AclFilterScopeError::DuplicateIdentity`,
  `PeerIdentity::local_identity` (default `LocalIdentityId::DEFAULT`, forwarded by `Arc<T>`) and
  `PeerLabelMap::set_local_identity`. A packet is judged under its peer's identity's scope, or
  the default one. `with_scope` sets the default (generation 0). An unscoped filter keeps its
  cost (one flag load).
- `nsplane-acl` `benches/gate.rs`: IPv6 cases `established/gate_v6`, `established/outbound_v6`,
  `established/extension_chain_v6` (eight extension headers), `new_flow/any_grant_v6`,
  `fragment/later_v6` and `icmp_error/v6`.
- `nsplane-e2e`: `flow_gate_v6` (an IPv6 flow admitted and denied under a peer-keyed binding,
  outbound IPv6 to an enforced peer denied while its inbound flows arrive, one binding governing
  both families) and `acl_scope_runtime` (per-identity scopes on a second local identity, the
  default fallback, replaces under traffic).
- `nsplane-core`: `cell::SnapshotCell` (`new`, `load`, `load_full`, `store`) and its `Snapshot`
  guard, a std-only sharded cell readers load and a writer replaces; `benches/cell.rs`.
- `nsplane-nat`: `LanRoutes` (`new`, `replace`, `load`), the shared handle of a `Nat64Lan`'s
  routes.

### Changed
- `nsplane-acl`: `FlowGate::find_flow` finds IPv6 flows; it returns `None` for a mixed-family
  pair. Before, every IPv6 lookup returned `None`.
- `nsplane-acl`: IPv6 packets are evaluated by the gate where a scope governs them. A policy
  with IPv4 entries only governs no IPv6 address, so its IPv6 packets still pass.
- `nsplane-nat`: `Nat64Lan::new` and `Nat64Lan::with_snat_ports` take a `LanRoutes` handle
  instead of `Arc<ArcSwap<Vec<LanRoute>>>` (breaking, 0.13.0). Migration: build the routes with
  `LanRoutes::new(routes)`, keep a clone, and replace them with `LanRoutes::replace`.

### Removed
- `nsplane-acl`: `GatePolicyError::Ipv6` (breaking, 0.13.0). `replace` no longer rejects IPv6
  entries, so nothing returned it. Migration: delete match arms on it; a policy that relied on
  the rejection should leave its IPv6 entries out.

### Fixed
- nsplane no longer depends on `arc-swap`, whose 1.9.x hybrid strategy can return another
  instance's value under load (wrong-instance reads, lost updates, an invalid free). The ACL
  engine, the filter scopes, the gate, the translator and the NAT64 LAN routes use a std-only
  sharded snapshot cell (`nsplane_core::cell::SnapshotCell`) instead.

## [0.12.0] - 2026-10-12

Local identities (plan `20261011-0900-local-identities`). One engine holds several static keys,
and every peer is bound to one of them; one remote key may be a peer under two identities.
- Initiations are dispatched by `mac1`, and identities share one engine-wide handshake budget,
  while each identity keeps its own cookie secret.
- An identity can be restricted to a set of transports. Handshakes and data for it on any other
  transport are then dropped silently, which defeats a cross-overlay probe.
- The default identity is today's key: existing callers, UAPI and the CLI are unchanged.
- With one identity the wire is byte-identical to 0.11, and data_path and handshake cost are
  within noise. Initiation costs 129 / 130 / 132 us with 1 / 4 / 16 identities.
- `PeerConfig`, `PeerStats` and `ConfigChange` gain a field or variant each. Full struct literals
  and exhaustive matches need updating.

Apart from this feature nsplane stays frozen (ADR `2026-10-08-feature-freeze-0-11`).

### Added
- Local identities: one engine holds several static keys, and every peer is bound to one of
  them (plan `20261011-0900-local-identities`). An engine with only the default identity
  behaves and costs as before.
  - `nsplane-core`: `LocalIdentityId` (`DEFAULT` is the existing key, ids are never reused),
    `LocalIdentityInfo`, `Core::{add_local_identity, add_local_identity_on,
    remove_local_identity, local_identities, peer_id_in}`, `PeerConfig::local_identity`,
    `PeerStats::local_identity` and `ConfigChange::InLocalIdentity`. Peers are keyed by
    (identity, remote key), so one remote key can be a peer under two identities; removing an
    identity removes its peers.
  - With two or more keyed identities (or a restricted one), a handshake initiation is
    dispatched by its mac1 to the identity it is computed for; one that matches none is
    dropped as the new reason `reasons::UNKNOWN_LOCAL_IDENTITY` without a reply.
  - Cookies per identity (own mac1 and cookie keys, own cookie secret) under one handshake
    budget for the whole engine (`nsplane-noise` `rate_limiter::HandshakeBudget`,
    `RateLimiter::with_budget`, `RateLimiter::mac1_matches`).
  - Transport restriction (`add_local_identity_on`): the identity answers initiations only on
    its transports, and its peers accept handshake responses, cookie replies and data only
    there. Outbound traffic is not restricted.
  - `nsplane`: `EngineHandle::{add_local_identity, add_local_identity_on,
    remove_local_identity, local_identities, peer_id_in, remove_peer_in,
    set_inbound_destinations_in, set_inbound_destination_source_in}`, `LocalIdentity` and
    `EngineStatus::local_identities`; `add_or_update_peer` binds a peer with
    `Peer::local_identity`. The key-addressed methods keep meaning the default identity.
  - The UAPI and the CLI stay on the default identity.
  - `nsplane-core` bench `handshake`: one initiation with 1, 4 and 16 identities, and the drop
    of an initiation matching none of 16.

## [0.11.0] - 2026-10-08

Two rounds since 0.10.0: the remaining ns requests with the optimization follow-ups (plan
`20261006-0900-ns-requests-2`) and the business-agnostic cleanup (plan
`20261007-0900-business-agnostic`, ADR `2026-10-06-business-agnostic-scope`). This release breaks
the public API.

- `nsplane-acl` is now a business-agnostic core: label sets, rule IDs, explicit policy states,
  `Flow` evaluation and a generic stateful flow gate (`gate`). The product identity model, the
  JSON policy document, the `crates_acl()` preset and the node L3 model are removed. They are
  specified for products to implement in `docs/specs/`, together with their parity data.
- `nsplane-nat` translator fields and lookups use generic explicit-address-mapping (EAM) names.
- New features:
  - local-side graph: `Splitter::new_map`, `MapSink::with_after`, `SwapSink` and `AbortSink`;
  - buffer recycling: `SharedPacketPool`, `PacketSink::send_batch_spent`, and `recycle` in the
    pipe, channel, merge and TUN sources;
  - the WSS datagram server transport (`WssServerTransport`);
  - `Event::Authenticated` once per source change, and caller-updated inbound destinations;
  - Windows service TUN checks (Wintun pin, exclusive adapter, orphan replacement, MTU on both
    families) and the created interface name.
- Defaults: without crypto workers a full deliver sink now holds receive back instead of
  dropping. The netstack `datagram_capacity` is 256. netstack TCP handles Packet Too Big for its
  own connections and has a tail loss probe (smoltcp fork `v0.14.0-nsplane.6`).
- The `WsFrame` stream carrier is deprecated.
- Release table (2026-10-07, slot CPU sets, load 2-6, Gbit/s for 1 / 4 TCP streams): nsplane
  11.1 / 11.8, with two crypto workers 14.5 / 15.2, kernel WireGuard -> nsplane 5.5,
  wireguard-go 12.7 / 11.3, netstack 8.6 / 11.0. nsplane -> kernel WireGuard is at par with
  0.10.1 (7.7 / 7.1 for both), so F1 costs nothing there.

### Added
- `nsplane-core`: caller-updated inbound destinations: the `InboundDestinations` trait
  (implemented for closures), consulted once per decrypted data packet of a peer and never
  cached, so a revoked or new grant applies to the next packet;
  `ConfigChange::SetInboundDestinationSource` and `nsplane`
  `EngineHandle::set_inbound_destination_source` set it, replacing an owned list (and an owned
  list replaces it). Owned lists and unchecked peers cost what they did.
- `nsplane-wss`: `WssConfig::ping_interval(Option<Duration>)`; `None` (stored as a zero
  `ping_interval`, as `keepalive(Duration::ZERO, idle)` does) sends no keepalive pings on
  `WssDialer` links, `WssStreamClient` sessions and `WssStreamServer` sessions, with no ping
  task or timer; the read idle still ends a silent link. The default stays a 10 s ping.
- `nsplane`: `Splitter::new_map(route)`, a splitter whose closure
  (`Fn(PeerId, &mut PacketBuf) -> usize`) rewrites each packet in place and then picks the
  sink, e.g. a Redirect or Masquerade decision that routes; otherwise as `Splitter::new`
  (out of range = dropped as misrouted and `Ok`, only the chosen sink awaited).
- `nsplane`: `MapSink::with_after(sink, f, after)`, an after-delivery hook `Fn(&[u8])` called
  with each packet's bytes (after `f`) once the inner sink took it over, never for dropped or
  failed packets. Kept packets are copied into a reused buffer first. `send_batch` reports in
  order exactly the packets taken over (all on success, those before the failed one on an
  error); a cancelled call reports none of its packets; `try_send_batch` keeps the default.
  `MapSink::new` is unchanged and pays nothing.
- `nsplane`: `SwapSink<S>`, a sink whose inner sink is replaced while the engine runs:
  `new(Option<S>)`, `replace(Option<S>) -> Option<Arc<S>>`, `dropped()`; clones share the
  slot. An empty slot drops and counts; a call in flight finishes on the old sink; an error
  from a replaced sink is counted as dropped and returns `Ok`.
- `nsplane`: `AbortSink<S>` and its `SinkAbort` handle (`abort`, `is_aborted`):
  `abort()` cancels a pending inner `send` / `send_batch`, counts the packets it carried in
  `AbortSink::dropped` and returns `Ok` (not `BrokenPipe`, which would tear down the engine's
  local side mid-swap); later calls drop and count at once. A sink rebuilt per generation is
  a `SwapSink<AbortSink<S>>`: `replace(Some(next))`, then abort the old generation.
- `nsplane`: `local_graph` bench groups `splitter` (`new` vs `new_map`), `map_sink` (`new`
  vs `with_after`, `send` and `send_batch`) and `swap_sink` (bare sink vs `SwapSink` vs
  `SwapSink<AbortSink>` before an abort).
- nsplane-tun: `TunSource::name` and `TunSink::name` return the created interface name after
  `split` (MT-4): queried from the device like `Tun::name`, so a `"tun%d"` or `"utun"` pattern
  yields the kernel-assigned name; an adopted fd that is not a TUN device yields the query's
  OS error.
- nsplane-tun (Windows): `Tun::create_with(name, TunOptions)` with the service TUN checks
  (MT-3): `TunOptions::wintun_pin(WintunPin)` hashes `wintun.dll` (SHA-256, at the pin's path,
  default next to the executable) before loading that same path and optionally checks the
  running driver version; `exclusive(true)` refuses an existing adapter or interface of the
  same name; `mtu(n)` sets the interface MTU and `Tun::mtu` reports the read-back value;
  `offload` is accepted and ignored. Refusals are `WintunError` (`HashMismatch`,
  `DriverVersionMismatch`, `AdapterExists`) inside the `io::Error`. `Tun::create` is unchanged.
- `nsplane-nat`: a criterion bench of the `Translator` on the `alias4` path
  (`cargo bench -p nsplane-nat --bench translate`): outbound IPv4 TCP / UDP to an `alias4`
  and the inbound IPv6 reply, 64 B and full-size payloads, 1 and 1000 peers.
- `nsplane-nat`: `checksum::transport_valid(pseudo, segment)` verifies a TCP/UDP/ICMPv6-style
  segment over a pseudo-header, as a full recomputation returning zero would.
- `nsplane-packet`: `SharedPacketPool` (re-exported by `nsplane`), a bounded free list of
  packet buffers shared by producers and a source (MR-1): lossy, never waits (the lock is
  only tried), clones share it. `new(max_free)`; `alloc(len)` returns `len` bytes behind
  `HEADROOM` with `capacity() >= len + TAILROOM`, bytes unspecified (a fresh buffer is
  zero-filled to `len`); `alloc_from(&[u8])` copies without zero-filling; `recycle(&mut
  Vec<PacketBuf>)` takes buffers up to the bound and leaves the rest; `free_len()`;
  `allocated()` counts fresh allocations.
- `nsplane`: pooled producer allocation for the local side (MR-1): `PipeSink::alloc(len)`
  and `PipeSink::recycle(&mut Vec<PacketBuf>)` on the pipe's pool, `ChannelSource::pool()
  -> SharedPacketPool`; both pools keep up to the queue capacity idle buffers.
  `PipeSource` and `ChannelSource` implement `PacketSource::recycle` into that pool, opt-in:
  only after the first `PipeSink::alloc` / `ChannelSource::pool` call; before it they decline
  as before and the engine stops offering. Unused, sends and receives cost nothing more.
- `nsplane`: `MergeSource` implements `PacketSource::recycle` (MR-2): it holds up to 64
  buffers and hands them to the next input whose `recv` completes, which takes what its
  pool allows; ended inputs get none. Round robin and cancel safety are unchanged.
- `nsplane-tun`: `PacketSource::recycle` for `SlotSource` (its pool keeps up to 64 idle
  buffers), `HostTunSource` (a `SharedPacketPool` of the `host_tun` capacity, which
  `HostTunInput::push` copies into without zero-filling) and the Wintun `TunSource` (a
  64-slot hand-back to the reader thread's 64-buffer pool; excess dropped, neither side
  waits) (MR-2). The Wintun path is not run on a real Windows host.
- `nsplane`: `PacketSink::send_batch_spent(&self, packets: &mut VecDeque<(PeerId,
  PacketBuf)>, spent: &mut Vec<PacketBuf>)`, a default method (MR-3): delivers like
  `send_batch` and appends to `spent` the buffers of delivered packets the sink no longer
  references; order, backpressure, errors and cancellation as `send_batch`, and `spent` may
  stay empty. The default calls `send_batch` and appends nothing. `nsplane-tun`'s `TunSink`
  overrides it (Unix plain, vnet and TSO writes; Wintun): a written or dropped packet's
  buffer is appended, a TSO chunk's buffers once the chunk is written, a non-IP packet is
  not. `pump` calls it and hands `spent` to `PacketSource::recycle` before its next
  `recv_batch`; if the source takes none of the first non-empty offer, `pump` uses plain
  `send_batch` for the rest of its run. A pump into a device-like sink that returns its
  buffers runs 7 % (64 B) to 24 % (1420 B) faster; `PumpStats` are unchanged.
- `nsplane-packet`: `checksum::sum_words(acc: u64, data: &[u8]) -> u64`, an unfolded sum of
  big-endian 16-bit words (odd trailing byte padded with zero; only the last slice of a
  chain may be odd), and `const fn checksum::fold(acc: u64) -> u16` (folded, not
  complemented).
- `nsplane-packet`: `hash::KeyedState` (a `BuildHasher`, random per-instance keys from std
  `RandomState`, redacted `Debug`) and its `hash::KeyedHasher`: a keyed multiply-fold hasher
  for maps on per-packet lookup paths whose contents are not chosen by the party driving the
  lookups; not cryptographic.
- nsplane-netstack: `send_stream` criterion bench (MF-5): one and four bulk TCP streams between
  two netstacks wired back to back in process (`cargo bench -p nsplane-netstack --bench
  send_stream`). It rules out a single-stream send cost of smoltcp fork `.4`: +1.5-2.1 % against
  `.3` over 15 pairs (see "Netstack throughput" in `docs/architecture.md`).
- `nsplane-netstack`: path MTU discovery for the stack's own TCP (ns MB-x7). An ICMP
  Fragmentation Needed or `ICMPv6` Packet Too Big that quotes a segment of a live connection
  (tuple and sequence number checked; MTU at least 576 / 1280, below the configured MTU and
  the connection's current one) lowers that connection's MSS and resends the data in flight
  at once in smaller segments, so a stack at 1420 no longer stalls over a 1376 relay path.
  Other such messages are dropped and counted in the new `NetStackStats::icmp_ignored`;
  other ICMP still counts as `unsupported` (a new field: breaking for code that builds
  `NetStackStats` with a struct literal). smoltcp fork `v0.14.0-nsplane.5`
  (`tcp::Socket::reduce_mss`).
- `nsplane-acl`: typed rules (`rules` module): `Label` (opaque, compared by a precomputed
  hash and its text) and `LabelSet` (sorted, `Arc`-backed); `RuleId`; `Rule` (`id`, `labels`,
  `sources`, `destinations`, `protocols`, with `new` and `with_*` builders) matching by label
  (any-match), source and destination prefix and `ProtocolMatch` (`Any`, `Tcp(PortSet)`,
  `Udp(PortSet)`, `Icmp(IcmpTypes)`, `Ip(u8)`); `RuleSet::new` validates (empty protocol
  list, inverted port range, empty `PortSet::Ranges` / `IcmpTypes::Only`, `Ip(1 | 6 | 17 |
  58)` are `Error::InvalidRule`), `matching(&LabelSet, &Flow)` reports the first matching
  rule's id; serde on `Label`, `LabelSet`, `RuleId`, `Rule`, `ProtocolMatch`, `PortSet`,
  `IcmpTypes`.
- `nsplane-acl`: policy states of the default rule set: `PolicyState::{NotInstalled,
  Installed { rules }, Failed}` and `NotInstalled::{Deny, Accept}`. `AclEngine::install`,
  `uninstall`, `fail`, `policy_state`, `with_not_installed`, `rules`; new drop reason
  `reasons::POLICY_FAILED` (`"acl policy failed"`); `AclFilterStats::policy_failed` and
  `AclFilterStats::policy_state` (breaking for code that builds `AclFilterStats` with a struct
  literal).
- `nsplane-acl`: packet-independent evaluation: `AclEngine::evaluate(&LabelSet, &Flow) ->
  Decision`, with `Flow` (`tcp`, `udp`, `icmp`, `ip`), `Transport`, `Decision::{Accept(Matched),
  Deny(&'static str)}` (`is_accept`, `rule_id`, `reason`) and `Matched::{Rule { namespace, id
  }, Grant(RuleId), Pinhole(PinholeId), NotInstalled}`. It equals the filter's decision for
  the first packet of a new inbound flow; every full evaluation logs the rule, grant, pinhole
  or reason at debug level.
- `nsplane-acl`: `Error::InvalidRule`, `Error::InvalidNamespace` and `Error::InvalidGrant`
  (with the offending id and a reason).
- `nsplane-acl`: `NamespaceKind::{Rules, Pinholes}` (`NamespacePolicy::kind`, default
  `Rules`): a `Pinholes` namespace carries no rules or pinhole kinds, no grant may name it,
  and its members get access only through pinholes.
- `nsplane-acl`: `PeerLabelMap::insert_by_source(peer, Vec<(IpNet, LabelSet)>)`: labels per
  remote address, the longest prefix containing it wins (the first listed among equal
  prefixes) and an address outside every prefix is an unknown source (`UNKNOWN_PEER`).
- `nsplane-acl`: the generic stateful flow gate (`gate` module, AG-4): `FlowGate` (`new(GateConfig)`,
  `with_clock`, `replace(GatePolicy) -> Result<u64, GatePolicyError>`, `generation`,
  `evaluate_inbound` / `evaluate_outbound(PeerId, &[u8]) -> GateDecision`, `find_flow(remote,
  local, Protocol) -> Option<LiveFlow>`, `counters`). A `GatePolicy` is `GateScope`s (`ScopeId`,
  `GateMode::{Off, Observe, Enforce}`, local addresses, `GateBinding`s from `PeerId` and remote
  addresses to a `LabelSet`, `unbound_addresses` (remote addresses of the scope without a
  `PeerId` binding: outbound packets to them are denied `Unbound` (malformed ones
  `Malformed`) under the scope's mode and no divert candidate comes from them; default
  empty), accept-only `GateGrant`s with
  direction, labels, destinations,
  `ProtocolMatch`es and `suspended`, and `UnboundRule`s with `UnboundAction::{Pass, Divert}`)
  plus `GateHolds` (`HoldRule`s and `release` pairs), replaced atomically; flows of unchanged
  scopes are kept and those of changed scopes re-authorized. `GateConfig` (`GateLimits`,
  `GateTimeouts`; the defaults are the former constants), `GateDecision::{Pass, Observe,
  Enforce}` with `GateReason` and the admitting `RuleId`, `GateCounters`, `GatePolicyError`
  (IPv6 entries are rejected: the gate handles IPv4 only; `ConflictingAddress` for an unbound
  address listed twice or also bound in its scope). `GateFilter` (`new`, `with_acl`,
  `with_acl_outbound`, `with_divert`, `gate`, `stats` / `GateFilterStats`) composes it with an
  `AclFilter`; `GateDivert` takes the `DivertedPacket`s (`generation`, `peer`, `scope`, `rule`,
  `packet`, `into_packet`) of `UnboundAction::Divert` rules. Bench `cargo bench -p nsplane-acl
  --bench gate`, e2e `nsplane-e2e` `flow_gate`.
- `nsplane-wss`: `WssServerTransport`, the server side of `WssDialer` links (NG-7): a
  `Transport` over WebSocket sessions the embedder accepts (TLS, request checks and the
  upgrade stay the embedder's) and hands to a `WssAcceptor` (`accept`, `ws_config`).
  Same wire as `WssDialer` (one binary message per datagram; text and longer than
  `MAX_DATAGRAM` dropped and counted). Each session gets a never-reused address in
  100::/64 (RFC 6666), port 0; replies follow the engine's roaming path, and a send to a
  closed session fails with `NotConnected`. `WssServerConfig`: per-session queue (256,
  full = `WouldBlock` at once), shared inbound queue (1024, backpressure onto the sessions),
  ping interval (10 s), read idle (35 s), `max_sessions` (4096, refused before any task).
  Counters in `WssServerTransportStats` and, per session, `WssSessionStats` (`WssSession`:
  `addr`, `close`, `stats`; dropping it does not close the session).

### Changed
- nsplane-netstack: `NetStackConfig::datagram_capacity` defaults to 256 instead of 128 (QN-4),
  so a burst the driver routes in one step fits one UDP flow or socket queue. Harness netstack
  pair, server at the stack default: UDP loss at 1 Gbit/s 1.24 % to 0.00 % (old CPU sets) and
  0.07-0.75 % to 0.00 % (slot 0), TCP unchanged. Memory: the queue grows on demand, so an idle
  flow or socket costs the same; a full one pins up to 256 ingress buffers (about 512 KiB,
  256 KiB before).
- nsplane-netstack: smoltcp fork `v0.14.0-nsplane.6` (QN F3) adds a tail loss probe (RFC 8985
  section 7): when no ACK of new data arrives for two smoothed RTTs plus 10 ms, the first
  unacknowledged segment is resent once, also in fast recovery and after a timeout, so a lost
  retransmission or a loss at the end of a window no longer waits for a retransmission timeout
  of at least 1 s. `netstack_lossy` 16 MiB at 3 % loss: median 12.7 s to 1.0 s (worst of 10
  29.2 s to 3.4 s), at 1 % 1.1 s to 0.1 s; loss-free, bottleneck and harness rows unchanged.
- `nsplane-nat`: faster `Translator` on the `alias4` path, byte-identical output (MF-4):
  transport checksums are verified with 32-bit word sums (`checksum::sum` and `valid` use
  them too, about 4x faster on a full-size packet), the reassembly clock is read only for
  fragments, IPv6 to IPv4 writes the IPv4 header in front of the payload and moves the
  packet start instead of the payload (the headroom grows by 20 or 28 bytes), and a
  `TranslationTable` address lookup is one hash instead of two. Per packet, 2026-10-06, load
  2.3-5.2: outbound 64 B 72-86 to 42-43 ns, full size 197-228 to 79-93 ns; inbound 64 B
  69-74 to 62-73 ns, full size 191-210 to 88-102 ns.
- `nsplane-core`: `Event::Authenticated` is emitted once per off-path source change (since the
  peer's path was last set or a handshake completed), not per message; `PathPolicy::on_authenticated`
  is still called per message.
- `nsplane`: without crypto workers a full deliver sink now holds back receive instead of
  dropping: the owner reads received datagrams only while the deliver queue has room for
  them, as with workers since 0.10.0, so they wait in the transport (for UDP, the socket
  buffer) and `DROP_SINK_FULL` (the sink-full drop counter) stays at 0 in that case; only a
  packet injected with a handle call into a full queue still counts there. A stalled sink
  also delays the handshakes and keepalives queued behind them; a closed sink holds nothing
  back. The tests that expected sink-full drops from received traffic,
  `crates/nsplane-e2e/tests/fast_path.rs` and `crates/nsplane-e2e/tests/queues.rs`, now
  expect none.
- `nsplane-packet`: `internet_checksum` and the other checksum helpers sum 32-bit words
  (one implementation, `checksum::sum_words`; `nsplane-nat`'s `checksum::sum` delegates to
  it), bit-identical and about 1.3x / 2.6x / 4.6x faster at 20 / 64 / 1420 B
  (`cargo bench -p nsplane-packet --bench checksum`).
- `nsplane-nat`: the `Translator`'s grown-copy slow path allocates `len + TAILROOM`, so
  sealing a grown translated packet does not reallocate again; output byte-identical.
- `nsplane-nat` and `nsplane-acl`: `TranslationTable`'s IPv6 indexes (`u128` keys) and the
  flow gate's maps hash with `hash::KeyedState`; the ACL's private copy is removed.
  Inbound `alias4` translation 4-5 ns faster at 64 B and 10-11 ns at 1400/1420 B.
- `nsplane-tun`: `host_tun`'s private free list is a `SharedPacketPool`; a `push` without
  recycling costs about 1.5 ns more.
- `nsplane-acl` (behaviour change): inbound packets that are neither TCP nor UDP now reach
  the rules after the reply allowances, `allow_other_protocols` and the scope rules: a
  default rule, namespace rule or grant with an `Icmp`, `Ip` or `Any` entry accepts them
  (pinholes stay TCP and UDP only); every other one is still dropped with
  `reasons::PROTOCOL`. Outbound such packets to an outbound-restricted peer are also
  accepted by a matching outbound rule. Rule sets without such entries behave as before.
- `nsplane-acl` (behaviour change): `AclEngine::clear_all` leaves the default rules in
  `PolicyState::Failed`: every inbound packet is dropped with `reasons::POLICY_FAILED` (was
  `NO_POLICY`), also on an engine built with `NotInstalled::Accept`; `uninstall` returns to
  `NotInstalled`.
- `nsplane-acl`: an invalid namespace (a pinhole namespace with rules or pinhole kinds, an
  invalid outbound rule) is `Error::InvalidNamespace`, an invalid grant `Error::InvalidGrant`
  (both were `Error::InvalidPolicy`); `Error` is `#[non_exhaustive]`.
- `nsplane-acl`: `AclEngine::evaluate` takes `(&LabelSet, &Flow)` and returns a `Decision`
  (was `&AccessRequest` to `AclDecision`).
- `nsplane-acl`: `AclEngine::store_grant` takes `impl Into<RuleId>` and `AclEngine::grants`
  returns `Vec<(RuleId, Grant)>`.
- `nsplane-acl`: `PeerIdentity` yields labels: `labels(peer) -> Option<LabelSet>` and
  `labels_for(peer, remote) -> Option<LabelSet>` (were `assertion` / `assertion_for`),
  `by_source` and `generation` as before; `None` is an unknown peer (`UNKNOWN_PEER`).
  Closures are `Fn(PeerId) -> Option<LabelSet>`. The filter caches each peer's label set
  and the union of its labels' namespaces as before.
- `nsplane-acl`: `PeerIdentityMap` is renamed `PeerLabelMap`; `insert(peer, LabelSet)` (was a
  `SourceAssertion`), `insert_by_source` takes a prefix table (see Added; was "every remote
  address is its own principal").
- `nsplane-acl`: namespace membership, grants and pinholes are keyed by label:
  `NamespaceMember::label: Label` (was `principal: String`), `GrantEnd::Label(Label)` (was
  `GrantEnd::Peer(String)`), `PinholeSpec::label: Label` (was `peer: String`),
  `AclEngine::memberships(&Label)` (was `&str`). A source is a member of the union of the
  namespaces of all its labels; a destination address resolves to its owner label (longest
  prefix, then the smallest label).
- `nsplane-acl`: `NamespacePolicy::pinhole_kinds` replaces `allow_app_pinholes`, and
  `PinholeError::NotPinholeNamespace` replaces `NotAppNamespace`. `AclEngine::store_grant`
  rejects a grant naming a stored `Pinholes` namespace, and a namespace grant end matches
  only `Rules` namespaces.
- `nsplane-acl`: `NamespacePolicy::rules: Vec<Rule>` replaces `policy: AclPolicy`. The rules
  are validated as by `RuleSet::new` (`Error::InvalidRule`); a `Pinholes` namespace must have
  none.
- `nsplane-acl`: `OutboundRule` and `Grant` are typed: `OutboundRule { id: RuleId, protocols:
  Vec<ProtocolMatch> }` (`OutboundRule::new`; was `proto: Option<String>`, `ports: String`)
  and `Grant::protocols: Vec<ProtocolMatch>` (was `proto: Option<String>`, `ports:
  Option<String>`). Both are validated as `Rule::protocols`; an empty list is invalid, so
  the old "TCP and UDP, any port" is `[Tcp(PortSet::Any), Udp(PortSet::Any)]`. Errors are
  `Error::InvalidNamespace` (naming the outbound rule's id) and `Error::InvalidGrant`.
- examples: `acl_gateway`'s `--policy` file is a JSON list of `nsplane_acl::Rule`, validated
  with `RuleSet::new` and installed with `AclEngine::install`
  (`examples/policies/acl_gateway.json` rewritten; it has no built-in tests any more).
- `nsplane-acl`: the `crates_acl/*` scenarios of the `namespaces` bench are `stateless/*`,
  with the options set explicitly.
- rustdoc in nsplane, nsplane-packet, nsplane-core, nsplane-tun, nsplane-netstack and
  nsplane-wss no longer cites a product; provenance is in the task documents.
- Breaking: `nsplane-nat`'s translator address model is named after RFC 7757 explicit
  address mappings (EAM); behaviour, validation order, errors, reason strings and memory
  layout are unchanged. `PeerMapping`: `node6` -> `peer6`, `node4` -> `eam6`, `alias4` ->
  `eam4`, `alias6` -> `local6`. `SelfMapping`: `self4` -> `eam4`, `node4` -> `eam6`.
  `TranslationTableBuilder::peer_with_native_alias4` -> `peer_with_peer6_eam4`.
  `TranslationTable`: `native_alias4` -> `peer6_eam4`, `by_native_alias4` ->
  `by_peer6_eam4`, `by_alias4` -> `by_eam4`, `by_alias6` -> `by_local6`, `by_node4` ->
  `by_eam6`, `by_node6` -> `by_peer6`. `TableError::Alias4IsSelf4` -> `Eam4IsSelf` (message
  "IPv4 EAM address {0} equals the self address"). The "native IPv4 alias" is now the IPv4
  EAM to `peer6`; the `translate` bench groups are `eam4_out` / `eam4_in`; the tests
  `translate/tests/native_alias.rs` and `nsplane-e2e/tests/translate_native_alias.rs` are
  `peer6_eam4.rs` and `translate_peer6_eam4.rs`. The `translate_node` example's
  `--map` keys are `peer6=`, `eam6=`, `eam4=`, `local6=` (were `node6=`, `node4=`,
  `alias4=`, `alias6=`).

### Deprecated
- `nsplane-wss`: the WebSocket stream carrier, since 0.11.0: `WssStreamClient`,
  `WssTcpStream`, `WssUdpFlow`, `WssStreamLimits`, `WssStreamStats`, `MAX_DATA_PAYLOAD`,
  `WssStreamServer`, `WssServerLimits`, `WssServerStats`, `WssResolver`, `WssOpen`,
  `Denied`, `WssStreamEvent`, `WssStreamEventKind`, `WssCloseReason`, and every public item
  of the `frame` module (the `WsFrame` codec). It has no remaining consumer and will be
  removed once its users have switched; the replacement is a WireGuard peer over
  `WssDialer` (and the upcoming WSS datagram server transport). Nothing else changes:
  `WssDialer`, `WssConfig`, `WssTls`, `BearerProvider`, `WssDialError`, `WssDialEvent`,
  `WssStats`, `MAX_DATAGRAM` and `MAX_MESSAGE` stay.

### Removed
- `nsplane-acl`: `AccessRequest` (`from_ip`, `with_wg_peer_key`); use a `Flow` and the
  source's `LabelSet` with `AclEngine::evaluate`.
- `nsplane-acl`: `AclDecision`; use `Decision` (the accepting `RuleId` in `Matched`, the
  `reasons` constant of a denial).
- `nsplane-acl`: `CompiledPolicy` with `compile`, `is_allowed` and `validate_tests`; use
  `RuleSet` (`RuleSet::new`) and `RuleSet::matching`.
- `nsplane-acl`: `CompiledPolicy::permit_all`; use
  `AclEngine::with_not_installed(NotInstalled::Accept)`, or install a rule with
  `ProtocolMatch::Any`.
- `nsplane-acl`: `AclEngine::store`, `clear`, `policy` and `is_allowed`; use `install`,
  `uninstall` and `rules`, and `rules()` with `RuleSet::matching` for `is_allowed`.
- `nsplane-acl`: the public `matcher` module (it exported nothing public).
- `nsplane-acl`: `SourceAssertion` (`WgPeerKey`, `Terminate`, `External`, with
  `source_class`, `source_anchor` and `ip`) and `TerminateBinding`; a `PeerIdentity` returns
  the source's `LabelSet` instead, built by the caller.
- `nsplane-acl`: `wg_peer_anchor`; the caller formats its own label text (e.g.
  `key:<lowercase hex>`).
- `nsplane-acl`: `NamespaceId::is_app` and the meaning of the `"app:"` id prefix; use
  `NamespaceKind::Pinholes` (namespace ids are opaque).
- `nsplane-acl`: the policy document: the `policy` module with `AclPolicy` (`hosts`, `acls`,
  `tests`), `AclRule`, `AclAction` and `AclTest`. Build a `Vec<Rule>` (one typed rule per
  source kind and destination) and validate it with `RuleSet::new`; host aliases are
  expanded by the caller, and self-tests are `RuleSet::matching` or `AclEngine::evaluate`
  on `Flow`s the caller builds. The document format, its compilation to typed rules and
  labels, and its parity fixture are a product-side spec:
  `docs/specs/acl-policy-document.md` (the crate's `tests/crates_acl_parity.rs` and its
  fixture are gone; the fixture is `docs/specs/data/acl-crates-acl-parity.json`).
- `nsplane-acl`: `AclEngine::load`, `RuleSet::from_document` and `AclTestFailure`; use
  `RuleSet::new` and `AclEngine::install` (a rejected `RuleSet::new` changes nothing), and
  `AclEngine::fail` when the caller's own compilation fails.
- `nsplane-acl`: the `merge` module: `merge_layered`, `PolicyLayers`, `RemotePolicy`,
  `MergedPolicy`, `MergeStats`, `RuleProvenance`, `acl_rule_key` and `acl_test_key`. Store
  one namespace per rule source (`AclEngine::store_namespace`), or merge the sources into one
  rule list before `RuleSet::new`; provenance goes into each rule's `RuleId`.
- `nsplane-acl`: the `deny_scope` module: `apply_deny_scope`, `DenyScope`,
  `DenyScopeOutcome`, `DroppedRule` and `DropReason`; drop the rules before `RuleSet::new`.
- `nsplane-acl`: `AclFilterConfig::crates_acl(local)` and `FragmentMode::ALLOW_ONLY`; set the
  fields explicitly: `stateful_replies: false`, `allow_other_protocols: false`, `fragments:
  FragmentMode::AllowOnly { ttl: 15 s, capacity: 4096 }`, `accept_to_local: local`,
  `accept_icmp_echo_reply: true`, `ipv6: Ipv6Mode::Accept`.
- `nsplane-acl`: `Error::{InvalidCidr, InvalidDst, UnknownAlias, TestsFailed,
  InvalidPolicy}`; only the document produced them. Typed input fails with
  `Error::InvalidRule`, `Error::InvalidNamespace` or `Error::InvalidGrant`, and prefixes are
  parsed by the caller (`IpNet: FromStr`, `ParseIpNetError`).
- `nsplane-acl`: the node L3 model, replaced by the generic flow gate (`gate` module). The ns
  model and how a product compiles it onto the gate (labels, grant ids, holds, divert,
  queries) are `docs/specs/node-l3.md`; its parity data is
  `docs/specs/data/node-l3-differential.json` (the crate's fixture and differential test are
  gone). Item by item:
  - `NodeL3Gate` -> `gate::FlowGate`; `new`, `new_for_targets`, `with_limits`, `with_clock`
    -> `FlowGate::new(GateConfig)` / `FlowGate::with_clock(GateConfig, clock)` (limits in
    `GateLimits`; target machine ids stay with the caller).
  - `NodeL3Gate::{apply, apply_from_source, withdraw_source}`, `NodeL3Config`,
    `NodeL3ConfigError`, `NodeL3Applied`, `NODE_L3_SCHEMA_VERSION` -> `FlowGate::replace(
    GatePolicy)`, `GatePolicyError` (generic validation only) and the returned generation;
    sources, tombstones, generations, phases and the schema version are the caller's.
  - `NodeL3Mode::{Disabled, Observe, Enforce}` -> `GateMode::{Off, Observe, Enforce}`.
  - `NodeL3Node`, `NodeL3PeerBinding` -> `GateScope::local` and `GateBinding { peer, addresses,
    labels }`; `NodeL3Grant`, `NodeL3Resource`, `NodeL3ServiceEndpoint`,
    `NodeL3ServiceProtocol` -> `GateGrant { id, direction, labels, destinations, protocols,
    suspended }` with `ProtocolMatch` / `Protocol`.
  - `NodeL3PeerPolicyRequirement`, `NodeL3Transport`, `NodeL3TransportPeer`,
    `NodeL3TransportError`, `NodeL3Gate::{replace_transport_projection,
    replace_transport_projection_after_build, stage_transport_projection,
    withdraw_transport_projection}` -> `GateHolds` / `HoldRule` and `UnboundRule`s the caller
    derives from its own device projection.
  - `NodeL3Gate::replace_provider_listeners` -> `GateGrant::suspended` and `UnboundRule`
    protocols, recompiled and `replace`d.
  - `NodeL3Gate::{ready_for_ack, peer_readiness_snapshot}`, `NodeL3PeerReadiness`,
    `NodeL3PeerReadinessReason`, `NodeL3Gate::{enforced_subnet_authorizations,
    enforced_subnet_return_peer_key, enforced_subnet_return_owners,
    enforced_subnet_ingress_authorized, enforced_subnet_ingress_prefixes,
    authorization_generation, set_on_authorization_change}`, `NodeL3SubnetAuthorization`:
    pure functions of the caller's configuration, no gate replacement.
  - `NodeL3Gate::{evaluate_subnet_transport_inbound, evaluate_subnet_transport_outbound}`,
    `NodeL3Filter::with_subnet_transport_port` -> ordinary `GateGrant`s.
  - `NodeL3Gate::{evaluate_inbound, evaluate_outbound}(peer_key, packet)` ->
    `FlowGate::{evaluate_inbound, evaluate_outbound}(PeerId, packet)`.
  - `NodeL3Gate::service_flow_authorized` -> `FlowGate::find_flow` (`LiveFlow { scope, rule,
    enforced }`).
  - `NodeL3Decision::{Legacy, Observe { would_allow, reason }, Enforce { allow, reason }}` ->
    `GateDecision::{Pass, Observe { allow, reason, rule }, Enforce { allow, reason, rule }}`
    (`enforced_verdict` kept);
    `NodeL3Reason` -> `GateReason` (`same_owner`, `node_grant`, `service_grant` and
    `subnet_grant` are `Granted` with the grant's `RuleId`; `source_binding` -> `Unbound`,
    `service_projection` -> `Suspended`, `policy_pending` -> `Held`, `ambiguous_network` ->
    `Ambiguous`, `malformed_packet` -> `Malformed`); drop reasons `node l3: *` -> `flow gate:
    *`.
  - `NodeL3Gate::counters`, `NodeL3Counters` -> `FlowGate::counters`, `GateCounters`
    (`source_binding_denied` -> `unbound_denied`).
  - `NodeL3Filter` -> `GateFilter` (`new(gate)` without a key map); `NodeL3FilterStats` ->
    `GateFilterStats` without `unknown_peer`: the filter no longer drops packets of a peer
    without a key (inbound, the wrapped `AclFilter` drops unknown peers as
    `reasons::UNKNOWN_PEER` and a governed address answers `Unbound`).
  - `PeerPublicKeys`, `PeerKeyMap` -> bindings by `PeerId` in the `GatePolicy`.
  - `GatewayConsumerSink` (`try_divert`) -> `GateDivert` (`divert`); `GatewayConsumerPacket`
    -> `DivertedPacket`; `GatewayConsumerAuthority` (`gateway_id`, `source_id`,
    `same_snapshot`) and `NodeL3Gate::{gateway_consumer_packet,
    gateway_consumer_authority_current}` -> `UnboundRule { action: Divert }`,
    `DivertedPacket::{generation, peer, scope, rule}` and `FlowGate::generation` (a diverted
    packet is current while its generation equals the gate's).
  - Bench `node_l3` -> `gate` (`new_flow/node_grant` -> `new_flow/any_grant`,
    `new_flow/service_grant` -> `new_flow/port_grant`, `baseline/legacy_*` ->
    `baseline/pass_*`); e2e `node_l3` -> `flow_gate`.

### Fixed
- `nsplane-tun` (Windows): `Tun::create_with` no longer refuses an orphaned Wintun adapter
  (left non-present by a killed process, its alias still resolving): it is replaced, while a
  live adapter of the same name is still refused with `WintunError::AdapterExists`; new
  `WintunError::OrphanNotReplaced` when Wintun cannot reclaim the alias. Without
  `exclusive(true)` an orphan is replaced instead of opened.
- `nsplane-tun` (Windows): `TunOptions::mtu` now takes effect: the MTU is set after the
  session starts, on IPv4 and IPv6 (waiting up to 5 s for the IPv4 interface row and 500 ms
  more for the IPv6 one, which a new adapter creates asynchronously; IPv6 is skipped when
  its row does not appear), read back on both, and a differing read-back fails with the new
  `WintunError::MtuMismatch`; `Tun::mtu` reports the read-back value. Without `mtu` nothing
  waits and the IPv4 MTU is read as before.
- `nsplane-nat`: `Nat64LanSource` forwards `PacketSource::recycle` to its inner source;
  it took nothing before, so the engine's recycled buffers never reached the inner (TUN)
  source and it allocated every buffer.

## [0.10.1] - 2026-10-06

Patch release: one engine fix for `crypto_workers >= 2`.

### Fixed
- `nsplane`: with `crypto_workers >= 2`, the local packets with the workers count against the
  room for local packets, so a slow transport holds back the source instead of dropping up to
  `queue_capacity` datagrams under `transmit full` (seen as lost packets in
  `a_rekey_under_load_keeps_every_packet_in_order` under load).

## [0.10.0] - 2026-10-05

The optimization round (plan `20261004-1730-optimization`). Engine and devices: source
buffers with seal tail room and recycling, batched TUN reads, UDP GSO from datagram buffers and
`sendmmsg`/`recvmmsg` without offload, batched owner-transmit handoff, receive jobs counted
against the deliver room, and one peer's crypto spread over all workers when
`crypto_workers >= 2` (default 10.3 / 11.4 Gbit/s for 1 / 4 TCP streams, 11.7 / 12.7 with two
workers, above wireguard-go). netstack: smoltcp fork `v0.14.0-nsplane.4` (NewReno partial ACK,
sender SWS avoidance, Limited Transmit, 64-bit checksum, stable window edge), four streams at
least as fast as one, opt-in `tcp_send_budget`. Hygiene: no runtime panics in the ACL, a coarse
clock for the node L3 gate, the WSS overflow race, UAPI rebinds honoring `--no-offload`, the
translator on the shared reassembler. One breaking change: `AclFilterStats::internal`.

### Added
- `nsplane`: `PacketSource::recycle(&mut self, bufs: &mut Vec<PacketBuf>)`, a default no-op:
  the engine hands transmitted buffers back to the source (one message per sent batch, over
  a bounded lossy queue that never waits), so it can read into them instead of allocating.
  `TunSource` keeps them in its pool up to its bound, and `MapSource` forwards them to its
  inner source. A source that keeps the default gets none after the first offer.
- `nsplane-packet`: `TAILROOM` (31 bytes: padding to 16 plus the AEAD tag), re-exported by
  `nsplane`: a buffer with this much room behind the packet is sealed in place without
  reallocating. `TunSource`, `SlotSource` and the Wintun reader size their reads with it.
- `nsplane-packet`: `PacketBuf::extend_from_slice` appends without zero-filling first.
- `nsplane-noise`: `Tunn::reserve_in_place` / `SealTicket`, `Tunn::open_ticket` /
  `OpenTicket`, `Tunn::commit_open` and `Tunn::is_live` split sealing and opening into an
  in-order step on the tunnel and a keyed step that runs anywhere.
- `nsplane-uapi`: `Uapi::offload(bool)` binds the transports of `listen_port=`, `fwmark=` and
  `Uapi::bind_transport` with or without segmentation offload (on by default). `nsplane-cli
  --no-offload` sets it, so a `listen-port` or `fwmark` set over the UAPI no longer turns
  offload back on.
- `nsplane-acl`: `reasons::INTERNAL` and `AclFilterStats::internal`. Breaking for code that
  builds `AclFilterStats` with a struct literal.
- `nsplane-netstack`: `NetStackConfig::tcp_send_budget` (opt-in, default `None`) bounds the
  send-buffer bytes of all TCP connections of a stack together, split evenly between the
  connections with data to send (each at least one MSS, at most its `tcp_tx_buffer`). It
  keeps many parallel bulk connections from putting more windows on the path than its
  queues hold; it also caps them together at `budget / RTT`, so it is not the default.
  In process at the default MTU, a budget of one default send buffer moved four streams at
  648-671 MB/s against 135-188 MB/s without one on smoltcp `v0.14.0-nsplane.3`.

### Changed
- `nsplane`: with `crypto_workers` of 2 or more, one peer's packets are encrypted and
  decrypted on every worker instead of on worker `peer id % n`: the owner reserves the
  counters and checks the replay window in order, the jobs carry the session keys, and the
  owner completes them in the order it handed them out (received counters are committed
  there, so a duplicate opened on two workers is still rejected). Each peer's order is kept;
  0 or 1 workers are unchanged. Harness, one peer, 2 workers: P1 / P4 8.39 / 8.58 -> 11.67 /
  12.65 Gbit/s against main the same day.
- `nsplane`: with crypto workers, received datagrams with the workers count against the
  deliver queue's room, so a sink slower than the network holds datagrams back in the
  transport instead of dropping them under `DROP_SINK_FULL`.
- `nsplane`: the owner hands one drain's datagrams for a transport to its transmit task as
  one message (the transmit queue stays bounded in datagrams; `QueueStats::transmit` counts
  the batch being sent), and `QueueStats::recycle` counts only buffers that go back to the
  owner, which happens only with a source that keeps the default `recycle`.
- `nsplane`: `UdpTransport` sends a segmented run as one `sendmsg` with one iovec per
  datagram (no train copy), takes turns in a ring of four GRO storages, and reads up to 16
  datagrams per `recvmmsg` while no GRO trains arrive; with offload off it batches with
  `sendmmsg` / `recvmmsg` (every datagram still its own message). Harness no-offload pair
  P1 / P4 3.10 / 3.35 -> 3.45 / 3.51 Gbit/s at 18 % less sender CPU per GB.
- `nsplane-tun`: `TunSource::recv_batch` keeps reading without waiting after a packet until
  `EAGAIN`, a full batch or a split GSO read; a lone packet still returns at once.
- `nsplane-packet`: `PacketBuf::set_len` no longer zero-fills bytes the buffer already
  initialized: a buffer reused through `PacketPool` exposes what it held before (write
  before reading); `PacketPool::get` keeps those bytes too.
- Performance (OE): harness nsplane-cli -> nsplane-cli without workers P1 / P4 9.60 / 10.39
  -> 10.33 / 11.38 Gbit/s at 24 % less sender CPU per GB, loaded ping p50 / p99 2.89 / 5.89
  -> 2.47 / 5.22 ms; nsplane-cli -> kernel WireGuard 7.44 -> 7.85 Gbit/s (main 20d728c
  against this branch, 2026-10-05, load 2.2-6.4). See the architecture's *Engine and device
  fast path (OE)*.
- `nsplane-acl`: the node L3 gate's default clock is the coarse monotonic clock on Linux and
  Android (one scheduler tick of resolution, invisible to its second-scale timeouts):
  established flows 62.8 -> 49.7 ns through `NodeL3Gate`, 81.7 -> 69.5 ns through
  `NodeL3Filter`, new flows 13-15 % faster. `NodeL3Gate::with_clock` is unchanged.
- `nsplane-nat`: the translator's zero-checksum UDP reassembly runs on
  `nsplane_packet::reassembly::Reassembler`, with the same bounds (256 datagrams, 1 MiB,
  60 s), markers and other drop reasons. Duplicates differ from 0.9.0 in three cases: an
  exact duplicate of a held fragment now counts in `TranslatorStats::fragments_held` and in
  the 1 MiB byte budget; a fragment with the same range as a held one but a different payload
  or MF flag is ignored as a duplicate instead of dropping the datagram with
  `reasons::OVERLAP` (the first copy's payload wins, so the reassembled datagram never mixes
  bytes of the two copies, but a later copy without MF still marks the end of the datagram);
  and at the byte limit a duplicate is dropped with `reasons::BUDGET_EXCEEDED` instead of
  being ignored.
- `nsplane-netstack`: smoltcp is the `dotns/smoltcp` fork tag `v0.14.0-nsplane.4` (was
  `.3`): the TCP/IP checksum sums 64-bit words (bit-identical, 38 % fewer instructions per
  1400-byte call), the advertised right edge of a scaled receive window never moves left,
  fast recovery retransmits on partial ACKs (NewReno, RFC 6582), the sender avoids the
  silly window syndrome (Minshall's Nagle variant) and small windows use Limited Transmit
  (RFC 3042). With the default configuration, four parallel streams now reach at least
  the one-stream aggregate (in process 1.00-1.11x of one stream, 0.43x on `.3`; harness
  netstack pair P1 / P4 6.21 / 2.48 -> 6.85 / 7.29 Gbit/s), and `netstack_lossy`'s 1 % loss
  and bottleneck cases finish in about a second instead of 1-6 s and 15-24 s.
- `nsplane-netstack`: the `NetStackConfig::datagram_capacity` docs explain that one driver
  turn routes up to 256 ingress packets before the application reads, so a bulk UDP
  receiver wants a queue of at least 256. Defaults are unchanged.
- `netstack_bench` (examples): the server sizes its UDP socket queue to the stack's
  ingress capacity (1024), which removed the netstack pair's UDP loss at 1 Gbit/s (2.33 %
  -> 0 %) and nearly all of it at 3 Gbit/s (5.98 % -> 0.034 %).

### Fixed
- `nsplane-acl`: a peer cache entry missing right after it was stored drops the packet with
  `reasons::INTERNAL` (counted, fail-closed) instead of panicking.
- `nsplane-acl`: the filter tables' LRU map frees an empty slot as a no-op instead of
  panicking.
- `nsplane-wss`: a stream closed at its buffer budget is reported as
  `WssCloseReason::Overflow` even when its relay task ends first (it was sometimes
  `PeerClosed` under load).
- `nsplane-wss` tests: the budget tests wait for write progress instead of a fixed deadline,
  and the test relay's read idle is seconds instead of 600 ms, so they hold at load 70.

## [0.9.0] - 2026-10-04

The remaining ns data-plane requests: per-path MTU with Packet Too Big feedback and opt-in
Linux path MTU discovery, padding capped at the inner MTU, a UDP packet builder, awaitable
side-channel sends, redirect endpoint retries and native IPv4 aliases (`nsplane-nat`),
netstack abort, fragment discard and connected UDP sockets, plain `ws://`, dial events,
keepalive and timeouts in `nsplane-wss`, and the ACL outbound source scope. All API
changes are additive.

### Added
- `nsplane-netstack`: `TcpConnection::abort(self)` resets a connection: an RST instead of
  the FIN a drop sends, unread and unsent bytes discarded, and the socket released within
  the driver turn that observes the abort, without waiting for the peer, TIME-WAIT or the
  idle timeout. After that turn `owns` no longer reports the tuple, the local port is free
  (a `connect_tcp_from` of the same port issued right after the abort succeeds) and
  `terminated` has resolved. A connection the peer already reset or closed is only
  released. Dropping a connection still closes it with a FIN (ns's MN-1).
- `nsplane-netstack`: `NetStackHandle::discard_fragments(src, dst, protocol, id: u32)`, for
  a flow whose admission is revoked: from the call on the driver drops every fragment of
  that datagram, those already queued in the `NetStackSink` included, counted in
  `NetStackStats::reassembly_overflow`; the fragments it holds never complete and expire at
  the reassembly timeout. The discard lasts `ReassemblyConfig::timeout`, at most
  `max_datagrams` are remembered (oldest forgotten first), `protocol` only narrows IPv4
  keys, and the call does nothing without `NetStackConfig::reassembly` (ns's MN-2).
- `nsplane-netstack`: with reassembly, `NetStackHandle::owns` remembers a first fragment's
  `Flow` verdict per `(src, dst, protocol, id)` and reports the datagram's later fragments
  as `Flow` instead of `Listener`, for `ReassemblyConfig::timeout`, bounded by
  `max_datagrams` and ended by `discard_fragments`; a later fragment seen before its first
  stays `Listener`. With reassembly and no discard, the driver pays one atomic load per
  ingress packet (ns's MN-4).
- `nsplane-netstack`: connected UDP sockets. `NetStackHandle::connect_udp(remote)` and
  `connect_udp_from(local, remote)` open a `UdpSocket` that receives only the datagrams
  from `remote` (port 0 picks an ephemeral port), ahead of a socket bound to the same
  address, which keeps every other remote's; `UdpSocket::send(payload)` sends to the
  remote (`NotConnected` on a bound socket) and `UdpSocket::peer_addr` returns it (`None`
  for a bound socket). `owns` reports `Flow` for the tuple only and `Listener` for other
  remotes. A duplicate tuple fails with `AddrInUse` (ns's MN-3).
- `nsplane-packet`: `icmp::is_echo_request(packet) -> bool`, a read-only classifier for an
  IPv4 ICMP or IPv6 `ICMPv6` Echo request (code 0, full ICMP header, first fragment only; no
  IPv6 extension headers; checksums not verified; bytes beyond the IP length accepted)
  (ns's MQ-10).
- `nsplane-tun`: `HostTunSource::set_mtu(&mut self, mtu: u16)` changes a `host_tun` MTU after
  creation: packets read afterwards, those queued before the call included, are checked
  against it, the `PacketSource::mtu` watch is updated only on a change and
  `oversize_drops` is not reset (ns's MQ-11).
- `nsplane-tun`: `TunSlot::clear(&self)` removes the installed fd with the fencing of
  `replace` and keeps the slot open; the fd closes once no I/O uses it and reads and writes
  wait for the next `replace`. It does nothing after `close` (ns's MQ-16).
- `nsplane`: `Splitter::stats()` returns a `SplitterStats` snapshot (`#[non_exhaustive]`)
  with `misrouted` (index out of range) and `failed` (the chosen sink returned an error, or
  every sink was gone); `Splitter::misrouted()` stays (ns's MQ-12).
- `nsplane-core`: `Core::unanswered_handshakes(peer) -> Option<u64>` and
  `Core::total_unanswered_handshakes() -> u64` count handshake initiations that got no
  response (superseded by another initiation, or the attempt gave up); monotonic, the total
  keeps removed peers, a responder never counts. `nsplane`:
  `EngineHandle::unanswered_handshakes(peer)` and `total_unanswered_handshakes()` (ns's
  MQ-13).
- `nsplane-nat`: `MasqueradeConfig::recheck_route_on_forward` (default `false`): forward asks
  the decision closure for every packet of a recorded flow and, when the route changed,
  removes the flow and drops the packet with `ROUTE_CHANGED`, counted in
  `MasqueradeStats::route_changed` (ns's MQ-14).
- `nsplane`: per-path MTU ceilings (ns's MQ-1). `EngineBuilder::transport_max_datagram(id,
  max)` / `EngineHandle::set_transport_max_datagram` cap a transport's WireGuard datagrams
  (e.g. a relay's frame limit); `EngineHandle::report_path_mtu(path, mtu)` and
  `Transport::path_mtu_reports` (a `PathMtuReport` stream, default `None`) lower a path's
  outer MTU (accepted only for a path some peer uses, only when it lowers something, and
  with a quote only for a data message to that peer's current session; `mtu` 0 takes the
  next RFC 1191 plateau); a learned MTU expires after `EngineBuilder::path_mtu_expiry` (10
  minutes). Each peer's inner MTU follows the path its data leaves on: the source MTU,
  lowered to the transport's datagram limit or the learned MTU less the IP and UDP headers,
  whichever is lower, minus 32 (1420 for a 1500 IPv6 path), never below 1280; published by
  `EngineHandle::peer_mtu` / `peer_mtus` (a `PeerMtus { min, peers }` watch) and
  `path_mtu_stats` (`PathMtuStats`), also in `EngineStatus::peer_mtus` / `path_mtu`. The
  fragmentation stage holds packets to the destination's peer's MTU (Packet Too Big,
  Fragmentation Needed, IPv4 fragments). `EngineHandle::mtu` and `Event::MtuChanged` keep
  reporting the source MTU. No state, task or per-packet cost until a ceiling is set or a
  report arrives.
- `nsplane-core`: `Core::set_peer_pad_limit(peer, limit)` caps a peer's data padding at
  `limit` bytes of plaintext, as kernel WireGuard pads to the interface MTU, plus
  `Core::data_path(peer)` and `Core::is_remote_index(peer, index)`; `nsplane-noise`:
  `Tunn::set_pad_limit` and `Tunn::remote_index`. Once an engine has a transport ceiling or a
  path MTU report it caps every peer's padding at its inner MTU, so a packet at the inner
  MTU never makes an outer datagram above the path MTU (before, padding to 16 bytes could
  overshoot it by up to 15); without that state padding is unchanged (ns's MQ-1).
- `nsplane`: `UdpTransport::set_path_mtu_discovery(on)` (off by default; Linux and Android,
  `Unsupported` elsewhere) reads the socket's ICMP Fragmentation Needed and Packet Too Big
  errors off its error queue (`IP_RECVERR` / `IPV6_RECVERR`) and hands them to the engine as
  `PathMtuReport`s through `Transport::path_mtu_reports`; reports beyond a queue of 64 are
  dropped and counted (`UdpTransport::path_mtu_reports_dropped`). While on, an ICMP error
  may fail one send (the engine drops and counts it, `SideSender` returns the error), and a
  send that finds the send buffer full after an ICMP error retries after pauses of 1 ms
  doubling up to 8 ms (tokio keeps the write readiness after `EPOLLERR`), so it may go out up
  to 8 ms after room appeared; sends that find room are not delayed, and with discovery off
  nothing changes (ns's MQ-1).
- `nsplane-packet`: `build::write_udp(buf, src, dst, payload)` and `build::udp_packet(src,
  dst, payload) -> PacketBuf` (re-exported at the crate root) build an IPv4 or IPv6 UDP
  datagram with its checksums (IPv4: DF, TTL 64, no options; IPv6: hop limit 64, no
  extension headers; a zero UDP checksum is sent as `0xFFFF`), ready for
  `inject_outbound` / `inject_outbound_on`; mixed families and oversize payloads are a
  `UdpBuildError` (`#[non_exhaustive]`) (ns's MQ-2).
- `nsplane`: `SideSender::send_to_async(datagram, to)` sends as `send_to` does but waits for
  the socket to be writable when its send buffer is full instead of failing with
  `WouldBlock`; cancel safe, takes no lock and does not delay the engine's sends (ns's MQ-5).
- `nsplane-nat`: `Redirect::with_endpoint_tries(NonZeroUsize)` (default 32) sets how many
  times the decision closure is asked for a free endpoint, and
  `Redirect::endpoint_in_use(original, endpoint)` lets the closure scan a small pool; it
  looks flows up with the new `Conntrack::peek`, which neither refreshes a flow nor counts a
  hit or miss and skips expired flows (ns's MQ-6).
- `nsplane-nat`: native IPv4 alias of a peer's `node6` (quick-v2 `alias6(b)`):
  `TranslationTableBuilder::peer_with_native_alias4(id, mapping, alias)`,
  `TranslationTable::native_alias4` / `by_native_alias4`. `Translator` turns IPv4 to the
  alias into IPv6 to `node6` (source `self4` -> `node4`, or a LAN address -> its `lan6`) and
  IPv6 from `node6` into IPv4 from the alias, ICMP errors and fragments included;
  `ipv4_translated_predicate` covers the alias. It coexists with `alias4` and `alias6`
  (ns's MQ-9).

### Changed
- `nsplane-nat`: `Masquerade::forward` verifies the transport checksum (with
  `verify_checksums`) only for packets it masquerades: for a new flow after the decision
  closure returned `Some`, so a corrupt first packet records no flow, and for a recorded flow
  before the route recheck. Packets that pass unchanged are no longer dropped as
  `BAD_CHECKSUM` (ns's MQ-15).
- `nsplane-core`, `nsplane`: documented as part of the contract that packets injected with
  `inject_inbound`, `inject_outbound` or `inject_outbound_on` skip the filter chain, so a
  stateful filter such as `AclFilter` keeps no reply state for them and a translating filter
  does not translate them; behavior unchanged (ns's MQ-8).

### Fixed
- `nsplane-netstack`: a TCP connection reaped by the 5-minute idle timeout now sends an RST
  to the peer before the stack releases it; previously the socket was dropped silently and
  the peer kept a half-open connection.
- `nsplane-wss`: plain `ws://` URLs behind `WssConfig::allow_plaintext` (default `false`):
  TCP and the WebSocket upgrade without TLS, port 80 by default, with the same headers,
  bearer, backoff, rejection handling and state as `wss://`; `WssDialer`,
  `WssStreamClient` and `WssStreamServer` all accept them. A `ws://` URL without the
  setting is refused with `InvalidInput`, naming it.
- `nsplane-wss`: `WssDialError` (`status`, `headers`, `body` truncated to
  `WssDialError::MAX_BODY` = 512 bytes) is the inner error of the `io::Error` of every
  dial whose upgrade was refused with an HTTP response, any status; the error kind and
  message stay as before (`PermissionDenied` with "wss upgrade rejected with HTTP 401"
  for 401/403, `Other` with "wss connect failed: HTTP error: ..." otherwise). Stream
  client opens waiting behind a refused dial get it too.
- `nsplane-wss`: `WssDialer::events()` and `WssStreamClient::events()` return a
  `broadcast::Receiver<WssDialEvent>` with one event per occurrence: `Connected` (a link
  the transport reported up, or a session up), `Lost` (that link or session ended:
  closed, failed or read idle), `DialFailed` (TCP, TLS, bearer token, or an HTTP refusal
  other than 401/403), `TimedOut` (`connect_timeout`) and `Rejected(status)` (401/403).
  The channel holds `WssDialEvent::CAPACITY` (64) events; a lagging receiver sees
  `RecvError::Lagged`. Without a receiver an event costs one failed send. Counters and the
  `state()` watch are unchanged.
- `nsplane-wss`: `WssConfig::reconnect_delay: Option<Duration>` (setter
  `reconnect_delay(Duration)`): the wait before the dial after a link or session that
  came up was lost, apart from the failure backoff; a dial failing after it waits
  `backoff_min`, then doubles up to `backoff_max` (ns: 1 s, then 2, 4, ... 60 s). `None`
  (the default) keeps the wait at `backoff_min` as the first backoff step, as before.
- `nsplane-wss`: `WssConfig::ping_interval` and `read_idle` (setter `keepalive`) are
  covered per carrier by `nsplane-e2e` `wss_keepalive`: `WssDialer` links and
  `WssStreamClient` sessions ping at the configured interval and end after the configured
  read idle.
- `nsplane-wss`: `WssStreamLimits::open_timeout: Option<Duration>` (setter
  `open_timeout(Duration)`): with it, `WssStreamClient::connect`, `open_tcp` and
  `open_udp` fail after the timeout with the last dial error (kind, message and
  `WssDialError`), or `TimedOut` ("wss open timed out") when no dial failed since the last
  session, instead of waiting out the backoff or the 401 token wait (up to 300 s); the
  dial goes on and serves later opens. `None` (the default) keeps opens waiting as before.
- `nsplane-wss`: a `WssStreamClient` open dropped while its session dial waited no longer
  resets that dial's backoff or 401 token wait (the next dial went at once): session dials
  now run in a task of their own that the waiting opens share.
- `nsplane-acl`: `AclFilterScope` and `AclFilter::with_scope`: an optional outbound source
  constraint (`outbound_sources`). An outbound packet whose source address is outside the
  allowed prefixes is dropped with `reasons::OUTBOUND_SOURCE` (counted in
  `AclFilterStats::outbound_source`) before the destination rules; off by default.
- `nsplane-acl`: destination-scoped rules for inbound packets that are neither TCP nor UDP
  (`AclFilterScope::other_protocols`, `with_other_protocol`, `OtherProtocolRule`,
  `OtherProtocol::{IcmpEcho, Icmp, Ip}`), e.g. ICMP/ICMPv6 Echo to the node's own addresses
  without `allow_other_protocols`. With stateful replies, an echo accepted from an
  outbound-restricted peer allows its reply, and the node's own pings get theirs back. Empty
  by default (today's handling).

## [0.8.0] - 2026-10-04

The first release under the nsplane name (formerly a boringtun fork): a sans-I/O WireGuard
core (`nsplane-core`) and a tokio engine (`nsplane`) with multiple transports and path
policies, TUN devices with segmentation offload (`nsplane-tun`), a user-space TCP/IP stack
(`nsplane-netstack`, on the `dotns/smoltcp` fork), the ACL engine and node L3 gate
(`nsplane-acl`), IPv4/IPv6 translation, port maps, NAT64 to a LAN and masquerade
(`nsplane-nat`), WebSocket-over-TLS carriers (`nsplane-wss`), the `wg` UAPI (`nsplane-uapi`)
and a development CLI (`nsplane-cli`). The entries below list every change since the fork;
items marked Breaking concern the public API.

### Added
- `nstun-packet`: packet buffers with header room (`PacketBuf`, `PacketPool`,
  `PacketBatch`), IP/TCP/UDP/ICMP header views and the shared value types (`PeerId`,
  `TransportId`, `Path`, `Ecn`). No I/O, no `unsafe`.
- `nstun-core`: sans-I/O WireGuard engine core over `boringtun::noise`. `Core` takes inputs
  (local packets, datagrams, configuration changes), exposes `poll_timeout`/`handle_timeout`
  and yields outputs (datagrams to transmit, packets to deliver, events). Peers, cryptokey
  routing, a pluggable `PathPolicy` (`StandardRoaming`) and `PacketFilter` chain.
- `nstun`: tokio driver. `EngineBuilder` builds an `Engine` on a `PacketSource`, a
  `PacketSink` and a `Transport` (`UdpTransport`: dual-stack, fwmark, ECN); one owner task
  drives the core, I/O tasks feed it through bounded queues. `EngineHandle` changes peers,
  the private key and the transport at runtime, reads stats and drop counters, and
  `subscribe`s to `Event`s on a broadcast channel. Engine-side drops are counted as
  `DROP_SINK_FULL`, `DROP_SINK_CLOSED`, `DROP_NO_TRANSPORT`, `DROP_TRANSMIT_FULL` and
  `DROP_TRANSPORT_CLOSED`. In-memory `ChannelSource`/`ChannelSink`/`ChannelTransport` for
  tests and embedders.
- `nsplane-noise`: `Tunn::update_timers_at(now, dst)`, `Tunn::time_since_last_handshake_at(now)`
  and `RateLimiter::reset_count_at(now)` run the timers on the caller's clock; the
  no-argument variants use `std::time::Instant::now()`.
- `nsplane-noise`: `Tunn::handshake_count()` counts completed handshakes (monotonic), and
  `Tunn::handle_verified_packet` is public for callers that verify mac1/mac2 with their own
  `RateLimiter`; it does no rate limiting itself.
- `nsplane-core`: `reasons` module with a constant for every `Event::Dropped` reason, the
  core's (e.g. `reasons::HANDSHAKE_REJECTED`) and the driver's; re-exported as
  `nsplane::reasons`, and the `nsplane::DROP_*` constants are aliases of it.
- `nsplane-core`: `Event::Suspended`, `Event::Resumed` and `Event::MtuChanged { mtu }`,
  emitted by the driver only.
- `nstun-tun`: TUN devices as packet sources and sinks: Linux and Android
  (`/dev/net/tun`), macOS and iOS (utun), Windows (Wintun). `Tun::create`, `Tun::from_fd`
  (Unix) and `Tun::split`.
- `nstun-uapi`: the `wg` UAPI (`get=1`/`set=1`) over an `EngineHandle`, including
  `listen_port` and `fwmark` rebinding the UDP transport; `UapiListener` binds
  `/var/run/wireguard/<iface>.sock` on Unix.
- `nsplane`: one engine runs several transports of different types at once (e.g. direct UDP
  next to a relay), keyed by the new `Transport::id`. `EngineHandle::add_transport`,
  `remove_transport` and `replace_transport` change them at runtime and fail with the typed
  `TransportError` (`Stopped`, `Duplicate`, `Unknown`). `DynTransport` (with `BoxFuture`) is
  the object-safe form of `Transport`; `Box<dyn DynTransport>` is a `Transport`. Each
  transport has its own transmit queue and waiting datagrams, so a slow transport does not
  delay another's datagrams; a datagram whose path names no installed transport is dropped
  under `DROP_NO_TRANSPORT`.
- `nsplane`: `EngineHandle::suspend` and `resume` pause the engine without tearing it down
  (e.g. while the host sleeps): no source, sink or transport I/O and no timers run, peers
  and sessions are kept, and handle calls still work. They publish `Event::Suspended` and
  `Event::Resumed`; resuming runs the core's timers once with the current time.
- `nsplane`: the engine watches `PacketSource::mtu` and publishes `Event::MtuChanged` once
  per change; `EngineHandle::mtu` returns the last observed value. Changes made while
  suspended are published once after resuming if the value differs.
- `nsplane-uapi`: `udp_transport(port)` binds the UAPI's transport for the engine builder,
  and `Uapi::with_listen_port` serves an engine built with it.
- `nsplane-tun` (Unix): `adopt_fd` and `Tun::from_raw_fd` adopt an fd passed in by number
  without `unsafe` at the call site (ownership moves to the returned value; a negative or
  closed fd is rejected), and `Tun` implements `AsFd`. The `TunSource` MTU follows the
  interface MTU: on Linux/Android and macOS/iOS `Tun::split` starts a task that polls
  `SIOCGIFMTU` every `MTU_POLL_INTERVAL` (1 s); on Windows the MTU is read once and not
  watched.
- `nsplane-uapi` (Unix): `Uapi::serve_stream` serves the UAPI on one already-connected
  `UnixStream`.
- `nsplane-uapi` (Windows): `UapiListener` listens on a named pipe,
  `\\.\pipe\ProtectedPrefix\Administrators\WireGuard\<iface>` (`pipe_path`, as
  wireguard-windows uses) or any pipe name (`bind_path`), so `Uapi::serve` works on Windows
  too. The pipe keeps the default security descriptor (see `UapiListener::bind`).
- CLI: `--tun-fd`/`WG_TUN_FD` adopts an already-open TUN fd and `--uapi-fd`/`WG_UAPI_FD`
  serves the UAPI on an already-connected Unix stream socket next to the standard socket;
  the daemon takes ownership of both fds.
- CLI: `--crypto-workers`/`WG_CRYPTO_WORKERS` sets the engine's crypto workers and `--no-offload`/`WG_NO_OFFLOAD` opens the TUN device and binds the UDP socket without segmentation offload.
- Benchmarks: `just bench-wg` (`scripts/bench/wg-compare.sh`) compares nsplane-cli, kernel
  WireGuard and wireguard-go in pinned containers (TCP, UDP loss, latency, CPU per GB), plus
  nsplane's user-space mode through the `netstack_bench` example; results in
  `docs/architecture.md` (*Against WireGuard implementations*).
- `nsplane-netstack`: a user-space TCP/IP stack on smoltcp 0.14 for IPv4 and IPv6.
  `NetStack::new(NetStackConfig)` starts it and `NetStack::split` yields a
  `NetStackSource` (`PacketSource`, the stack's egress) and a `NetStackSink` (`PacketSink`),
  which an `EngineBuilder` takes in place of a TUN device. `NetStackHandle` accepts TCP
  connections and UDP flows to any port of the stack's addresses (`incoming_tcp`,
  `incoming_udp`) and opens them (`connect_tcp`, `bind_udp`); `TcpConnection` is
  `AsyncRead + AsyncWrite` with half close, and a `UdpFlow` replies itself or through a
  `UdpReply` handle. The advertised
  MSS follows the configured MTU (`mtu - 40` over IPv4, `mtu - 60` over IPv6), so no
  emitted packet exceeds it. One driver task runs one smoltcp egress turn per ingested
  packet; every queue is bounded and every discarded packet, datagram or connection is
  counted in `NetStackHandle::stats` (`NetStackStats`).
- `nsplane`: `Splitter`, a `PacketSink` that routes each delivered packet to one of several
  sinks of any types by a closure (`Fn(PeerId, &PacketBuf) -> usize`; out-of-range indices
  are counted in `Splitter::misrouted`), and `MergeSource`, a `PacketSource` that merges
  several sources round-robin, for a hybrid local side such as a TUN device next to a
  netstack.
- `nsplane-acl`: accept-only ACL policy engine (ported policy model, layered merge with
  per-rule provenance, deny scope). `AclEngine` swaps the compiled policy atomically on
  `load` (a rejected policy keeps the previous one) and is fail-closed: with no policy
  loaded every request is denied. `AclFilter` is a `PacketFilter` that evaluates inbound
  packets against the engine with each peer's principal from a `PeerIdentity` (e.g.
  `PeerIdentityMap`), gates IPv4 fragments on their first fragment, accepts replies to
  flows the local side opened and reports drops under the `reasons` constants, with
  counters in `AclFilterStats`. `FlowTracker` is a pass-through `PacketFilter` counting
  packets and bytes per flow in a bounded table.
- `nsplane-acl`: rule namespaces per peer source (`namespace` module: `NamespaceId`,
  `NamespaceMember`, `NamespacePolicy`, `OutboundRule`). `AclEngine::store_namespace`,
  `remove_namespace`, `namespaces` and `memberships` change one namespace at a time; the
  default policy applies only to principals in no namespace. Traffic between peers of
  different namespaces is dropped as `reasons::CROSS_NAMESPACE` unless a directed `Grant`
  (`store_grant`, `remove_grant`, `grants`) accepts it. The engine state (default policy,
  namespaces, grants, pinholes) is one snapshot swapped atomically; `clear_all` removes it
  all.
- `nsplane-acl`: opt-in outbound rules (`NamespacePolicy::outbound`, union across a peer's
  namespaces); outbound packets to a restricted peer pass only by rule, outbound pinhole or
  reply allowance, else `reasons::OUTBOUND`. Reply allowances that depend on a removed
  grant or closed pinhole are revoked on their next lookup. New `AclFilterStats` counters
  `cross_namespace`, `outbound_denied`, `outbound_replies`, `reply_revoked`.
- `nsplane-acl`: source-gated app pinholes (`pinhole` module). `AclEngine::open_pinhole`
  opens one peer, direction, protocol and port in an app namespace when a source namespace
  allows the app kind (`allow_app_pinholes`), else `PinholeError::NotPermitted`; the
  `PinholeGuard` closes it on drop. Pinholes expire on the engine clock
  (`AclEngine::with_clock`, `expire_pinholes`) and are counted per close reason in
  `PinholeStats`. A `namespaces` bench (`cargo bench -p nsplane-acl --bench namespaces`).
- `nsplane-e2e`: `acl_namespaces` tests namespaces, grants, outbound rules and pinholes
  under running engines.
- `nsplane-examples`: `app_session`, a file transfer through pinholes between existing
  peers and between session-only peers (not-permitted, revoke, cross-namespace and, with
  `--tun`, TUN outbound steps); `just e2e-examples` scenarios `app_session` and
  `app_session_tun`.
- `nsplane-examples` (`examples/`, not published): runnable examples on the public APIs,
  each with `--help` — `udp_pair`, `tun_node`, `netstack_node`, `hybrid`, `acl_gateway`,
  `fd_bridge`, `events_stats` — sharing node, echo/check and status-file flags. See
  `examples/README.md`.
- `nsplane-examples`: a single-port relay (`relay_server`) that is also a WireGuard node:
  one UDP socket carries WireGuard to its own engine, WireGuard between other peers relayed
  by mac1 and receiver index, and signed control messages (`register_source`, reflexive
  address); targets come from flags and a reloaded JSON config. Every node example gains
  `--transport relay`: capability discovery, registration, the reflexive address and a
  direct-first path ladder with relay fallback; `relay_transport` shows it in one process.
  The wire format is in `docs/decisions/2026-10-02-single-port-relay.md` (Proposed).
- `nsplane-examples`: WebSocket over TLS as a relay carrier. `relay_server --wss-listen`
  accepts WSS clients with a self-signed certificate written for pinning (`--wss-cert-out`);
  `--transport wss` reaches the relay over WSS with that certificate as the only trust
  anchor, reconnecting with backoff; `relay_transport --carrier wss`.
- `just e2e-examples` (`scripts/e2e/examples.sh`): the example binaries in containers as a
  12-cell matrix (TUN, netstack, bridge by fd and by channel x UDP, relay over UDP, relay
  over WSS; kernel WireGuard peers in the UDP column) and scenarios (hybrid, ACL gateway,
  native WireGuard through the relay, the path ladder, NAT hole punching, plain WireGuard
  compatibility). The e2e image adds `socat`, `iptables` and `tcpdump`.
- `nsplane-packet`: `PacketBuf::headroom` and fallible `advance`, `reserve_front`, `from_shared`
  returning `BoundsError` instead of panicking.
- `nsplane-packet`: `PacketPool::get_len` hands out a packet of a given length without
  re-zeroing bytes a pooled buffer already initialized; pooled buffers keep their bytes.
- `nsplane-nat`: IPv4/IPv6 translation and service-publishing NAT as `PacketFilter`s. The
  address model is a validated, immutable `TranslationTable` (`TranslationTableBuilder`):
  every peer owns a /127 IPv6 group (`node6`, `node4`) presented locally as `alias4` and
  optionally `alias6`, this node as `self4 <-> node4`, and IPv4 LAN prefixes paired with IPv6
  /96 prefixes. `Translator` translates statelessly as RFC 7915 describes (`alias4 <-> node4`,
  `self4 <-> node4`, `alias6 <-> node6`, `lan4 <-> lan6`; ICMP/ICMPv6 including the packet
  quoted in errors, fragments, incremental checksums), swaps its table atomically
  (`Translator::store`) and counts in `TranslatorStats`; a fragmented IPv4 UDP datagram
  without a checksum is reassembled first, in any fragment order. A translated packet grows by 20 bytes (28 with a fragment header) in place
  when its buffer has the room; otherwise it is copied into a larger buffer
  (`TranslatorStats::grown_copies`) instead of being dropped, and `reasons::NO_ROOM` only
  bounds the result at the largest IPv6 packet. Each peer's allowed IPs must contain its `alias4/32`, its LAN IPv4
  prefixes, `alias6`, `node4`, `node6` and its `lan6` prefixes, since the core routes and
  checks sources before the filters run. `PortMap` publishes local services by DNAT/SNAT
  (`PortMapRule`, optionally per peer, with ICMP errors rewritten) on a bounded `Conntrack`
  (LRU eviction, per-protocol idle timeouts with TCP state, injectable clock). The
  `checksum` module has RFC 1624 incremental update helpers.
- `nsplane`: an optional fragmentation stage on the local path,
  `EngineBuilder::fragmenter(FragmentConfig)`, keeps local packets within the source MTU
  before they enter the core: oversized IPv6 is answered with an ICMPv6 Packet Too Big,
  oversized IPv4 with an ICMP Fragmentation Needed (DF set) or split into fragments (DF
  clear). The IPv4 ceiling is the MTU for native destinations and MTU - 20 (fragments
  sized for MTU - 28) for destinations `FragmentConfig::translated` marks as translated
  (e.g. `Translator::ipv4_translated_predicate`), whose zero UDP checksums are filled in
  before splitting. Errors are delivered as coming from the peer the destination routes to
  and are rate-limited (burst 10, then 5 per second).
- `nsplane-core`: `Core::route(dst)` returns the peer a packet to `dst` is routed to (the
  longest allowed-IP match), e.g. for the `peer` of `Core::inject_inbound`.
- `nsplane-examples`: `translate_node` (a TUN node with a `Translator`: `--self`, `--map`,
  `--lan`) and `port_map` (a TUN node with a `PortMap`: `--publish`, conntrack timeouts and
  `--max-flows`); `just e2e-examples` scenarios `translate_node` (an IPv4-only client
  container behind the translating node reaches an IPv6-only kernel WireGuard peer) and
  `port_map`.
- `nsplane-e2e`: `translate`, `port_map` (including the full
  `[AclFilter, PortMap, Translator]` stack) and `fragment` tests between engines.
- `nsplane`: batched I/O. `PacketSource::recv_batch(&mut PacketBatch)`,
  `PacketSink::send_batch(&mut VecDeque<(PeerId, PacketBuf)>)`,
  `Transport::recv_batch(&mut PacketBuf, &mut VecDeque<(Path, PacketBuf)>)` and
  `Transport::send_batch(&[(Path, PacketBuf)], &mut usize, &mut usize)` are additive default methods
  (one packet or datagram at a time) that `DynTransport` mirrors. The engine's I/O tasks
  move up to `MAX_BATCH` (64) packets or datagrams per call and keep backpressure, the
  handback of unsent datagrams on stop and buffer recycling.
- `nsplane-tun` (Linux, Android): virtio-net segmentation offload. `Tun::create` opens the
  device with `IFF_VNET_HDR` and enables checksum offload and TSO4/6 (`TUNSETOFFLOAD`), plus
  USO4/6 when the kernel accepts it, and falls back to a plain `IFF_NO_PI` device when the
  kernel supports neither; `Tun::offload` reports the outcome (`Offload { vnet_hdr, tso, uso
  }`). `Tun::create_with(name, TunOptions::new().offload(false))` opts out. The source reads
  up to 64 KiB plus the 10-byte header at once and segments TCP/UDP super-packets into
  pooled `PacketBuf`s no larger than the MTU, each with capacity for the MTU plus 28 bytes
  so an IPv4 -> IPv6 translator grows them in place; the sink coalesces runs of TCP packets (and
  of equally sized UDP datagrams with USO) of one flow into one super-packet, written with
  one `writev` of the header and the packet pieces (no join copy). An adopted fd uses vnet
  framing only if it was opened with `IFF_VNET_HDR` (segmented on read, written as
  `GSO_NONE`). macOS, iOS and Windows are unchanged. An `offload` bench (`cargo bench -p
  nsplane-tun --bench offload`): a 64 KiB TCPv4 super-packet splits into 48 segments in
  4.58 us, 48 segments coalesce into one in 6.17 us.
- `nsplane`: UDP segmentation offload through `quinn-udp` 0.6.3. `UdpTransport::bind` turns
  it on: GSO sends in `send_batch` on every platform that has it, GRO receives in
  `recv_batch` on Linux and Android, where every datagram of a GRO train is a
  `PacketBuf::from_shared` slice of the read buffer (no copy, headroom 0; the core opens it
  in place at any headroom). `UdpTransport::bind_with_offload(id, addr, false)` binds the
  Phase 3+4 socket (no `quinn-udp` setup, the OS's default fragmentation, the previous
  `cmsg` ECN path); `set_offload` and `offload` switch and report it at runtime
  (`set_offload(false)` on an offload-bound socket keeps DF, `set_offload(true)` on a
  socket bound without it fails with `Unsupported`). With offload on, outer datagrams
  above the path MTU fail with `EMSGSIZE`; the engine counts them under
  `TRANSPORT_SEND_ERROR` (`nsplane_core::reasons::TRANSPORT_SEND_ERROR`, alias
  `nsplane::DROP_TRANSPORT_SEND_ERROR`; `drop_counters`, `Event::Dropped`). Where
  `quinn-udp` cannot set the socket up (Wine), sends fall back to plain `send_to`. A
  `udp_offload` bench (`cargo bench -p nsplane --bench udp_offload`, 64 x 1420 B over
  loopback): ~8 us with offload, ~85 us without.
- `nsplane`: `UdpTransport::bind` requests 4 MiB socket buffers (`SO_RCVBUF`,
  `SO_SNDBUF`); `set_recv_buffer_size`, `set_send_buffer_size`, `recv_buffer_size` and
  `send_buffer_size` change and report them (Linux reports twice the granted size). The
  kernel clamps the request to `net.core.rmem_max` / `net.core.wmem_max`, so large bursts
  need those sysctls raised (e.g. to 4194304); `SO_RCVBUFFORCE` is not used.
- `nsplane-uapi`: `Uapi::with_external_transport(handle, port)` serves an engine whose
  transport under the UAPI's id is not a UDP transport the UAPI owns (a relay or WSS
  carrier); `bind_transport` fails there with `Unsupported`.
- `nsplane-examples`: `--no-offload` on every node example (including `hybrid` and
  `relay_server`; `node::create_tun`, `node::bind_udp`) opens a plain TUN device and binds
  UDP without GSO/GRO; the startup logs name the modes (`offload=<mode>`,
  `udp_offload=<mode>`).
- `nsplane-e2e`: `offload_batch`, `offload_udp` and `offload` tests, and
  `nsplane-tun`'s `linux_offload` tests (root), cover batching, UDP GSO/GRO and TUN
  offload. `just e2e-examples` adds the scenarios `offload_iperf` (iperf3 TCP and UDP
  between a `tun_node` and kernel WireGuard with offload on and off, medians over
  `NSPLANE_E2E_IPERF_REPS` runs at UDP rate `NSPLANE_E2E_IPERF_RATE`),
  `offload_fallback`, `offload_fallback_hybrid` and `offload_fallback_relay`; the e2e image
  adds `iperf3`. `offload_iperf` medians (3 runs, Mbit/s, offload on | off, shared host):
  at `-b 0` TCP a->k 5373 | 2911, k->a 5657 | 4228, UDP a->k 5673 (57.4 % loss) | 2725
  (83.1 %), k->a 5162 (0 %) | 4944 (1.5 %); at `-b 2G` TCP a->k 4460 | 3054, k->a 4806 |
  4297, UDP ~1999 (0 %) both ways on and off. The UDP a->k loss at `-b 0` is on the
  kernel/iperf3 side.
- `nsplane-acl`: the ACL as a per-flow hook. `AclEngine::generation` increases on every
  published change; `AclFilter` caches each peer's resolved principal and the verdict of each
  TCP/UDP flow's first packet from a namespace member in its reply table, under the policy and identity
  generations, so established flows skip the evaluation; peers whose namespaces (or the
  default policy) accept everything bypass it. `PeerIdentity::generation` (default 0: not
  cached) versions identities, and `PeerIdentityMap` bumps it on every change. Verdicts are
  the same as a full evaluation (differential test). New counters
  `AclFilterStats::pending_evictions` and `verdict_evictions`; `nsplane-e2e` `acl_hook`
  tests. The reply, pending and fragment tables evict their least recently seen (fragments:
  oldest) entry in O(1) instead of scanning the full table.
- `nsplane`: `EngineHandle::queue_stats` reports the capacity and high-water mark of every
  bounded queue of the engine (`QueueStats`, `QueueDepth`: commands, local packets,
  received datagrams, deliveries, recycled buffers, the transmit queues and backlogs, events);
  `take_queue_stats` also restarts the marks for windowed measurements. The owner task keeps
  the marks without locks or atomics. Measured defaults: the queue capacity stays at 1024
  and the command queue at 64 (see docs/architecture.md, "Queue depths").
- `nsplane`: optional crypto worker pool, `EngineBuilder::crypto_workers(n)` (off by
  default; 0 or 1 keeps the cryptography on the owner task). With 2 or more workers the
  encryption of local packets and the decryption of received transport data run on `n`
  worker tasks, sharded by peer, so each peer's packets keep their order in both directions
  while different peers are encrypted in parallel; routing, filters, handshakes, timers,
  counters and events stay on the owner task, and handle calls that read or change peers or
  counters wait for the packets with the workers (see docs/architecture.md, "Crypto worker
  pool").
- `nsplane-core`: `Core::handle_input_deferred` returns the encryption or decryption of a
  data packet as a `CryptoJob` (`Send`, locks only its peer's tunnel) to run on another
  thread with `CryptoJob::run`; `Core::complete_job` finishes it in the core.
- `nsplane-nat`: `Translator::set_mtu(u16)` and `Translator::mtu()` (default 1280, the IPv6
  minimum; applications set the tunnel MTU, as `translate_node` does) bound the size of a
  reassembled datagram, and `reasons::REASSEMBLED_TOO_BIG` reports one that is dropped as
  larger. `translate_node`'s status file adds the five new `TranslatorStats` counters under
  `extra.translate`.
- `nsplane-examples`: `translate_node` honours `--no-offload` (it opens its TUN device with
  `node::create_tun`); its e2e scenario adds a 1420-byte IPv4 ping with offload off that
  checks `grown_copies` stays 0.
- Optional features and defaults: a section in `README.md` and `docs/architecture.md` lists
  every optional feature with its switch, default and cost when off, the crates a minimal
  client needs, a minimal IPv4-only client, and that offload never waits for more packets.
- `nsplane-core`: `Core::handle_datagrams` and `Core::handle_locals` take a batch of
  received datagrams or local packets and process them exactly like feeding each to
  `Core::handle_input` in order (same outputs, events, drops and counters), sharing one
  schedule update, the output queue room and the session, route and peer lookups of
  consecutive packets; `Core::handle_datagrams_deferred` and `Core::handle_locals_deferred`
  do the same for `Core::handle_input_deferred`. A batch of 32 costs 3910 / 18980
  instructions per 64 B / 1420 B round trip, 11.8 % / 2.7 % below the device-equivalent
  baseline (see docs/architecture.md, "Performance").
- `nsplane-core`: `CoreConfig::crypto_jobs` (default `false`) decides whether
  `Core::handle_input_deferred` hands out `CryptoJob`s; the engine sets it with 2 or more
  crypto workers.
- `nsplane`: `QueueStats::crypto` (jobs with the crypto workers, capacity the bound of jobs
  in flight) and `QueueStats::crypto_done` (batches waiting for the owner task); both are
  zero without workers.
- `nsplane`: `FragmentStats` and `EngineHandle::fragment_stats` report the fragmentation
  stage's counters (packets fragmented, fragments emitted, Packet Too Big and Fragmentation
  Needed errors sent, oversized packets dropped for the rate limit, for no route or without
  an error); all zero without a stage. The drops are also counted in `drop_counters` under
  the new reasons `DROP_FRAGMENT_OVERSIZE`, `DROP_FRAGMENT_NO_ROUTE` and
  `DROP_FRAGMENT_RATE_LIMITED` (`reasons::FRAGMENT_*` in `nsplane-core`).
- `nsplane`: a side channel on `UdpTransport` for datagrams of another protocol sharing the
  port. `UdpTransport::with_side_channel(classify, capacity)` returns the transport, a
  `SideSender` and a receiver of `SideDatagram`s (`from`, `datagram`): every received
  datagram `classify` picks (GRO segments one by one) is taken out of `recv` and
  `recv_batch` and never reaches the engine; a full or closed receiver drops it.
  `SideSender::send_to` sends on the transport's socket, synchronously and best effort
  (`WouldBlock` when the socket buffer is full, no ECN mark), and `SideSender::stats`
  returns `SideStats { received, dropped }` (on the sender, not in `TransportStats`).
  Without a side channel nothing is classified and nothing changes; a capacity of 0 is raised to 1
  and a second call replaces the channel.
- `nsplane`: `LinkTransport`, an opt-in `Transport` to one peer over a message link the
  embedder dials (one datagram per message), with the `LinkDialer`, `LinkSender` and
  `LinkReceiver` traits, `LinkState` (`Connected`, `Disconnected`, reported to
  `LinkDialer::on_state`) and `LinkConfig` (`queue` 256, `read_idle_timeout` `None`). Sends
  wait in the queue, also while no link is up; on a full queue `send` fails with
  `WouldBlock` and the engine counts `DROP_TRANSPORT_SEND_ERROR`. A lost link (closed,
  failed or idle) is dialed again at once, after a failed dial too; the dialer owns the
  backoff. Received datagrams come from the peer's address, and sends to another address
  are dropped. `nsplane` has no WebSocket or TLS dependency.
- `nsplane`: `LinkState::Rejected(u16)`, the HTTP status with which the far end refused a
  link (e.g. 401 or 403). Dialers report it to their own observers; `LinkTransport` itself
  never does.
- `nsplane-wss`, a new optional crate of WebSocket-over-TLS carriers (tokio-tungstenite,
  rustls with aws-lc-rs; `nsplane` gains no dependency). All share `WssConfig` (URL,
  `connect_addr`, `server_name`, extra headers, a `BearerProvider` for
  `Authorization: Bearer`, backoff 2 s doubling to 60 s, pings every 10 s, read idle 35 s,
  connect timeout 10 s) and `WssTls` (`Roots(RootCertStore)` or `Config(Arc<ClientConfig>)`;
  no system or web PKI roots are bundled). A 401 or 403 on the upgrade is reported as
  `LinkState::Rejected`; after a 401 the next dial waits for a new bearer token.
  - `WssDialer`, a `LinkDialer` for `LinkTransport` (`into_transport`, `state`, `stats` as
    `WssStats`): one binary message per datagram, as ns `OpaquePump` and the examples' relay.
  - `frame`: the `WsFrame` codec of ns `tunnel-ws` and NSGW (`[stream_id u32][command u8]
    [payload]`; OPEN_V4/OPEN_V6, DATA, CLOSE, CLOSE_ACK), byte-identical to ns.
  - `WssStreamClient` (`open_tcp` -> `WssTcpStream`, `AsyncRead` + `AsyncWrite`;
    `open_udp` -> `WssUdpFlow`; `connect`, `state`, `stats` as `WssStreamStats`), the
    client leg of ns `proxy`: every TCP stream and UDP flow shares one session until it
    holds `WssStreamLimits::max_streams_per_session` (1024, NSGW's default per-session cap)
    live ones, then another session is dialed. `shutdown` sends CLOSE behind the written
    data and keeps reading until the peer's CLOSE or CLOSE_ACK.
  - `WssStreamServer` (`new`, `with_events`, `run`, `state`, `stats` as `WssServerStats`),
    the terminate leg ported from ns `tunnel-ws` `WsTunnel`: it dials the relay, asks the
    embedder's `WssResolver` for each OPEN's backend (`WssOpen` -> `SocketAddr` or
    `Denied`), relays TCP and UDP to it and reports `WssStreamEvent`s (`Open`, `Close`
    with a `WssCloseReason`). Bounded by `WssServerLimits` (4 MiB per stream, 32 MiB per
    session, 64-frame stream queue, control 64 / data 256 queues, 1024 streams).
  - Tests: unit tests in the crate, `crates/nsplane-wss/tests/stream.rs` (client and server
    through a TLS test relay, frames checked against the ns layouts) and `nsplane-e2e`
    `wss_datagram` (two engines over `WssDialer`).
- `nsplane-e2e`: `udp_side_channel` (side datagrams beside a WireGuard transfer, offload on
  and off, an unread receiver) and `link` (transfer, redial, the bounded queue, the read
  idle timeout over an in-memory link).
- `nsplane-nat`: `Nat64Lan`, a stateful NAT64 to an IPv4 LAN (NAPT) for subnet routing,
  ported from ns `SubnetRoute` / `SubnetConntrack`. A `LanRoute` maps an IPv6 /96
  (`mapped`) to an IPv4 prefix (`real`) with a `snat_source`; IPv6 TCP, UDP and ICMPv6 echo
  to `mapped` plus a safe LAN address become IPv4 from `snat_source` with a port (or echo
  identifier) reserved per flow through the caller's `SnatPorts` (`DefaultSnatPorts` in
  memory; `Nat64LanConfig::port_tries`, 32), and the LAN's replies (and Fragmentation
  Needed, as Packet Too Big) are translated back; optional TCP MSS clamp
  (`Nat64LanConfig::max_tcp_mss`), routes replaced through an `ArcSwap`, flows in a bounded
  `Conntrack` with idle timeouts, `Nat64Lan::remove_flow` and `Nat64LanStats` (unsafe
  targets, ambiguous routes and port exhaustion counted separately). As ns, translated
  IPv4 packets leave DF clear; `Nat64LanConfig::set_df` opts into RFC 7915 DF above 1260
  bytes (Fragmentation Needed then comes back as Packet Too Big, at the risk of a PMTU black
  hole when the LAN filters ICMP). As ns, a destination that more than one route resolves is
  dropped (`reasons::AMBIGUOUS_ROUTE`) rather than translated by the first route. The routes
  gate every forward packet; a flow keeps its SNAT address across a route replacement, and
  the flows of a removed route are revoked with `Nat64Lan::remove_flow`, as ns. `LanRoute` prefixes are
  `(Ipv6Addr, u8)` / `(Ipv4Addr, u8)` pairs validated by `LanRoute::new`, like
  `LanPrefix`, as no IP network crate is a dependency. The translation runs on the local
  side: `Nat64LanSink` and `Nat64LanSource` wrap the engine's sink and source; nothing
  runs unless they are installed. `nsplane-nat` now depends on `nsplane` (for the
  wrappers); `nsplane` and `nsplane-tun` still do not depend on `nsplane-nat`.
- `nsplane-nat`: `Conntrack::remove` removes a flow by either direction's tuple
  (`ConntrackStats::removed`), and `Conntrack::with_removal_hook` reports every flow that
  leaves the table (expired, evicted, retained out or removed).
- `nsplane-e2e`: `nat64_lan` tests: an IPv6 client engine reaches an IPv4 netstack LAN host
  behind a gateway engine with wrapped local side (TCP and UDP echo, ICMPv6 echo), with
  unsafe targets, port exhaustion and `remove_flow` checked. `nsplane-examples`:
  `subnet_gateway` (a TUN node with `--route <mapped>/96=<real>,snat=<IPv4>`) and its
  `scripts/e2e/examples.sh` scenario against kernel WireGuard.
- `nsplane-nat`: `Redirect`, a local-side redirect (DNAT with the reverse SNAT) of IPv4
  TCP/UDP flows to an endpoint a decision closure picks per new flow (`RedirectDecision`),
  ported from ns `tun_service/rewrite.rs`. `forward` / `reverse` rewrite a `PacketBuf` in
  place with incremental checksums and return a `RedirectVerdict`; flows live in a
  `Conntrack` (bounded, idle expiry) and go through `remove_flow` and `retain`;
  `original_destination` reports the service address of a flow the endpoint accepted;
  `RedirectStats` counts the outcomes. Drop reasons in `nsplane_nat::redirect::reasons`.
- `nsplane-netstack`: `TcpConnection::unacked` (bytes written and not yet acknowledged by
  the peer, including bytes the socket still holds back for the peer's or the congestion
  window, i.e. smoltcp's send queue; it is not SND.NXT - SND.UNA) and `TcpConnection::last_ack` (when the stack last saw the peer
  acknowledge new data, `None` before it did) report a connection's send progress; the
  driver writes them once per turn into atomics, and they stay readable after the
  connection closed.
- `nsplane-netstack`: `NetStackConfig::udp_allow_fragmentation` (default `false`): an IPv4
  UDP datagram above the MTU from `UdpReply::send` / `UdpSocket::send_to` leaves as one
  packet with DF clear for the engine's fragmenter (`EngineBuilder::fragmenter`) to split,
  instead of failing with `InvalidInput`; IPv6 above the MTU and IPv4 above 65 535 bytes
  still fail. Without it the bytes on the wire are unchanged (DF set).
- `nsplane-netstack`: `NetStackHandle::owns(packet) -> Ownership` tells, without waiting,
  whether an ingress packet belongs to the stack: `Flow` for a TCP connection (open, in
  SYN-SENT from the moment the connect is queued, mid handshake or half closed), a bound
  UDP socket or a UDP flow, and for ICMP errors quoting one of them; `Listener` for a bare
  SYN or a UDP datagram to a stack address that opens something new; `None` otherwise,
  including fragments. A `Splitter` closure can share one decrypted stream between the stack
  and other consumers with it. The table it reads changes only when a connection, flow or
  socket opens or closes.
- `nsplane-packet`: `reassembly::Reassembler`, a sans-I/O reassembler of IPv4 fragments and
  IPv6 Fragment-header packets on the caller's clock: `push` returns `Outcome::{Pass, Held,
  Complete, Dropped}`, fragments may arrive in any order, overlaps drop the datagram, and
  state is bounded by `ReassemblyConfig { max_datagrams (64), timeout (30 s), max_bytes
  (65 535) }`, with `expire` and `ReassemblyStats`. Nothing is allocated before the first
  fragment.
- `nsplane-netstack`: `NetStackConfig::reassembly: Option<ReassemblyConfig>` (re-exported as
  `nsplane_netstack::ReassemblyConfig`; default `None`, fragments dropped as before and no
  reassembler allocated): the driver reassembles IPv4 fragments and IPv6 Fragment-header
  packets to the stack's addresses and routes each completed datagram as if it had arrived
  whole (UDP socket or flow, or TCP); expiry runs on the driver's existing tick. Counted in
  the new `NetStackStats::{reassembled, reassembly_timeout, reassembly_overflow}` (0 when
  disabled; invalid or overlapping fragments count as `malformed`). With it, `owns` reports
  TCP and UDP fragments to a stack address as the stack's: `Flow` for a first fragment on a
  registered tuple, `Listener` for any other.
- `nsplane-netstack`: `NetStackConfig::tcp_rx_buffer` and `tcp_tx_buffer: Option<usize>`
  size every TCP socket's receive and send buffer, listener pool sockets included (default
  `None`: `(mtu - 40) * 512` as before). Values are clamped to one IPv4 MSS (`mtu - 40`) at
  least and `65535 << 14` at most; the advertised window and the window-scale option follow
  the receive buffer (smoltcp derives the shift from its capacity). A window larger than
  the queues on the path loses its tail and recovers by retransmission timeout, so the
  default stays (ns's MB-x5; MB-x6 needs no code, `NetStackStats::syn_refused` counts SYNs
  refused for a full listener pool).
- `nsplane-nat`: `Masquerade`, a local-side IPv6 source NAPT of routed LAN ingress, ported
  from ns `subnet/ingress.rs` (`SubnetLanIngressTranslator`). A decision closure gives each
  new TCP, UDP or `ICMPv6` Echo flow a source (`MasqueradeDecision { source: Ipv6Addr,
  route: u64 }`; the contract's `source: IpAddr` became `Ipv6Addr` by L1 decision, so an
  IPv4 source cannot be expressed), and the source port or Echo identifier becomes a token
  from `MasqueradeConfig::ports`. `forward` / `reverse` rewrite a `PacketBuf` in place and
  return a `MasqueradeVerdict`; `reverse` asks the closure again and drops the reply and
  its flow when the route changed. Flows live in a table of their own (bounded, a full
  table refuses new flows, per-protocol idle expiry). Drop reasons in
  `nsplane_nat::masquerade::reasons`: `tcp_not_syn`, `capacity`, `route_changed`,
  `tokens_exhausted` and `bad_checksum` (the last one beyond the contract; ns drops these
  too); `MasqueradeStats` counts the outcomes.
- `nsplane-packet`: `icmp::echo_reply_in_place(&mut [u8]) -> bool` turns an IPv4 ICMP or
  IPv6 `ICMPv6` Echo request into its Echo reply in the same buffer (addresses swapped,
  checksums recomputed, TTL / hop limit kept), ported from ns `subnet_icmp_echo_reply`;
  anything else, IPv4 fragments and buffers longer than the IP length included, returns
  `false` untouched.
- `nsplane`: `MapSink` and `MapSource`, in-place transform wrappers for the local side: a
  closure (`Fn(&mut PacketBuf, PeerId) -> MapVerdict` on the sink side,
  `FnMut(&mut PacketBuf) -> MapVerdict` on the source side) rewrites each packet or drops
  it (`MapVerdict::{Keep, Drop}`, counted in `dropped()`); the MTU passes through and batch
  methods map each packet. A Redirect is a `MapSink` plus a `MapSource`.
- `nsplane`: `pump(source, sink, from) -> io::Result<PumpStats>` moves every packet from a
  `PacketSource` into a `PacketSink` in order (`recv_batch` then `send_batch`), awaiting the
  sink's backpressure; it ends with `Ok` when either side returns `BrokenPipe` and is
  cancellation-safe at batch boundaries. `PumpStats { packets, batches }`.
- `nsplane`: `pipe(capacity, mtu) -> (PipeSink, PipeSource)`, a bounded in-memory loopback,
  so one engine's (or `Splitter`'s) output feeds another engine's input without a
  forwarding task. `PipeSink` is `Clone`; either end gone makes the other return
  `BrokenPipe` (the source after draining); `PipeSource::mtu_sender` changes the MTU it
  reports. A `local_graph` bench (`cargo bench -p nsplane --bench local_graph`).
- `nsplane-e2e`: `local_graph` tests: two engines joined only by pipes through a `Splitter`,
  a Redirect-like `MapSink`/`MapSource` and a `MergeSource` (IPv4 and IPv6, in order, with a
  Drop rule), a TUN-like channel pumped into and out of an engine, backpressure without
  loss, `BrokenPipe` from either end of a pipe, and a cancelled pump.
- `nsplane-tun` (Linux, Android, macOS, iOS): `TunSlot`, a TUN fd the host swaps while the
  engine runs (Android `VpnService`; ns's MT-1). `TunSlot::new(mtu)` returns the cloneable
  control handle with a `SlotSource` and a `SlotSink`. `replace(fd)` takes ownership of an
  `OwnedFd`, sets it non-blocking and fences the previous one: once it returns no syscall
  runs on the old fd, and a read completed on it but not yet returned is discarded and
  retried on the new one. `disable` parks I/O and `enable` resumes it; `close` (or
  dropping the last handle) makes the source, the sink and later `replace` calls fail with
  `BrokenPipe`. Reads get an MTU + 1 buffer: longer reads are dropped and counted
  (`SlotSource::oversize_drops`), a 0-byte read is `UnexpectedEof`; a short write is
  `WriteZero`. No header and no offloads; the MTU is fixed. Not built on Windows.
- `nsplane-tun`: `host_tun(mtu, capacity, write)`, a local side bridged through host
  callbacks such as iOS `NEPacketTunnelFlow` (ns's MT-2; the contract's `HostTun::new`
  ships as this free function, so no `clippy::new_ret_no_self` suppression is needed). It
  returns a `HostTunInput`, whose `push` copies a packet into the queue from any thread
  without blocking and fails with `PushError::Full` or `PushError::Closed`, a
  `HostTunSource` that drops and counts packets longer than the MTU
  (`HostTunSource::oversize_drops`, one warning per source), and a `HostTunSink` that calls
  `write` and returns `BrokenPipe` when it returns `false`. `HOST_TUN_DEFAULT_CAPACITY` is
  4096 packets. Built on every target.
- `nsplane-acl`: the node L3 gate (MD-2), a port of ns tunnel-wg `node_l3`. `NodeL3Gate`
  applies target-bound `NodeL3Config` snapshots (Node, Service and Subnet Grants, peer
  bindings, modes `disabled` / `observe` / `enforce`) and the WireGuard projection
  (`NodeL3Transport`), and judges decrypted inbound and plaintext outbound IPv4 packets:
  source binding by `(peer key, inner address)`, the same-owner rule, stateful flows with
  per-protocol idle timeouts, 2,048 flows per peer and 16,384 in all (a full table drops
  with `state_capacity`, never evicts), orphan fragments, ICMP errors matched to their flow,
  Provider listeners for Service Grants and the reserved Subnet transport admission.
  `NodeL3Reason` names every verdict (`as_str`, `drop_reason`); `NodeL3Counters` counts
  enforced and observed denials. Not installed by default; nothing is on the data path
  without it.
- `nsplane-acl`: `NodeL3Filter`, the gate and an optional `AclFilter` as one ordered
  `PacketFilter`: an enforced allow ends the decision before the ACL, an enforced denial
  drops with the gate's reason, Legacy and Observe go on to the ACL; outbound is the gate
  only unless `with_acl_outbound(true)`. Peers resolve to WireGuard keys through
  `PeerPublicKeys` (`PeerKeyMap`); `NodeL3FilterStats` counts the steps.
- `nsplane-acl`: gateway-consumer divert (MD-3): `NodeL3Filter::with_divert` hands a
  `SourceBinding` / `OrphanFragment` denial the gate captures as a gateway return
  (`GatewayConsumerPacket`) to a `GatewayConsumerSink` and reports it as
  `Verdict::Handled`; a refused candidate is dropped. Tests: `nsplane-e2e` `node_l3`; bench
  `cargo bench -p nsplane-acl --bench node_l3`.
- `nsplane-acl`: per-packet source principals. `PeerIdentity::assertion_for(peer, src)`
  (default: `assertion(peer)`) resolves a peer's principal for the packet's remote address, and
  `PeerIdentity::by_source` marks peers whose principal depends on it;
  `PeerIdentityMap::insert_by_source` makes a peer terminate by source address (each packet's
  principal is a terminate binding of its address, as `AccessRequest::from_ip` builds it), next
  to `insert` with a `SourceAssertion::WgPeerKey` for relay clients. `AclFilter` caches such a
  principal per peer and address (bounded by `reply_capacity`, least recently used
  evicted) under the identity generation.
- `nsplane-acl`: `AclFilterConfig::fragments: FragmentMode` (`#[non_exhaustive]`). `Outcome`
  (default) is today's gate; `AllowOnly { ttl, capacity }` is the ns `FragmentAclGate` (only
  accepted first fragments recorded, keyed (source, destination, protocol, identification), a
  miss drops with `reasons::FRAGMENT`); `FragmentMode::ALLOW_ONLY` has ns's 15 s and 4096.
- `nsplane-acl`: bypass flags `AclFilterConfig::accept_to_local: Option<Ipv4Addr>` (ns
  `is_local_node_packet`) and `accept_icmp_echo_reply: bool` (ns `is_icmp_echo_reply`), off by
  default; packets they accept count in the new `AclFilterStats::bypassed`.
- `nsplane-acl`: `AclFilterConfig::crates_acl(local)`, the ns `crates/acl` preset: for inbound
  IPv4 it equals ns `is_local_node_packet || is_icmp_echo_reply || acl_check_packet` (no reply
  allowances, TCP and UDP only, `FragmentMode::ALLOW_ONLY`, both bypass flags), and it passes
  IPv6 unevaluated as ns does (`ipv6: Ipv6Mode::Accept`). A differential test
  (`tests/crates_acl_parity.rs`) replays ns verdicts from a fixture; it differs only on
  malformed IPv4, which nsplane-acl drops. `nsplane-e2e` `acl_parity` tests.
- `nsplane-acl`: `AclFilterConfig::ipv6: Ipv6Mode` (`#[non_exhaustive]`). `Evaluate` (default)
  judges IPv6 like IPv4; `Accept` passes every IPv6 packet, inbound and outbound, before
  anything else without recording state, counted in the new `AclFilterStats::ipv6_accepted`
  (ns runs no ACL on IPv6; its destination check is `PeerConfig::inbound_destinations`).
- `nsplane-core`: per-peer inbound destinations. `PeerConfig::inbound_destinations:
  Option<Vec<AllowedIp>>` (`None`, the default: unchecked) restricts where a peer's decrypted
  packets may be addressed; others are dropped as the new `reasons::DESTINATION_NOT_ALLOWED`.
  `ConfigChange::SetInboundDestinations` and `EngineHandle::set_inbound_destinations` change or
  remove them at runtime (an update through `add_or_update_peer` with `None` keeps them). They
  add no routes. `nsplane-core` and `nsplane-e2e` `inbound_destinations` tests.
- `nsplane`: `Transport::try_send_batch` / `DynTransport::try_send_batch` and
  `PacketSink::try_send_batch`, the non-blocking forms of `send_batch`: they hand off what
  can go at once, in order, and return `WouldBlock` with the rest left to the caller. The
  defaults hand off nothing (`WouldBlock`), which keeps today's path through the transmit
  and sink tasks. `UdpTransport` and the Unix `TunSink` (Linux, Android, macOS, iOS)
  override them.

### Changed
- Breaking: struct literals of `PeerConfig` (`nsplane::Peer`), `AclFilterConfig` and
  `AclFilterStats` need the new fields (`inbound_destinations`; `fragments`, `accept_to_local`,
  `accept_icmp_echo_reply`, `ipv6`; `bypassed`, `ipv6_accepted`) (`..Default::default()`, `PeerConfig::new`), and
  exhaustive matches on `ConfigChange` the new `SetInboundDestinations`. Behavior with the
  defaults is unchanged.
- Breaking: `Transport::send_batch` and `DynTransport::send_batch` take a third argument,
  `failed: &mut usize`. A call adds one for every datagram it was done with that failed
  (and was dropped), never more than it advanced `sent`; `Ok` means nothing failed in the
  call, an error means at least the last datagram it was done with failed. The default
  method counts each failed `send`. Transports that override `send_batch` must count their
  failures.
- Breaking: `nsplane-nat`'s `TranslatorStats` gains `fragments_held`, `fragment_timeouts`,
  `fragment_budget_drops`, `fragment_marker_evictions` and `reassembled_too_big`, so struct
  literals of it no longer compile. `reasons::EXPIRED` is no longer emitted: a fragment
  that arrives after its datagram expired starts a new held entry, and the expiry is
  counted in `fragment_timeouts`.
- Breaking: `Engine` and `EngineHandle` (and `EngineBuilder`'s third parameter) lose their
  transport type parameter. `EngineBuilder::transport` adds a transport and may be called
  several times; `EngineBuilder::build` returns `Result<Engine, BuildError>` and fails with
  `BuildError::NoTransport` without a transport and `BuildError::DuplicateTransport` when
  two share an id. `EngineHandle::set_transport` is replaced by
  `EngineHandle::replace_transport`, which needs a transport with the same id installed.
  `UdpTransport::id` and `ChannelTransport::id` are now `Transport::id`.
- Breaking: `nsplane-uapi` installs its transport with `add_transport` the first time and
  `replace_transport` afterwards; `Uapi::handle` returns a non-generic `EngineHandle`.
- Breaking: the project is renamed **nsplane** (`github.com/dotns/nsplane`) and every crate
  lives under `crates/`: `boringtun` → `nsplane-noise`, `boringtun-cli` → `nsplane-cli`
  (binary `nsplane-cli`), `nstun` → `nsplane`, `nstun-core` → `nsplane-core`,
  `nstun-packet` → `nsplane-packet`, `nstun-tun` → `nsplane-tun`, `nstun-uapi` →
  `nsplane-uapi`, `nstun-e2e` → `nsplane-e2e`. The e2e scripts read `NSPLANE_E2E_*` and
  `NSPLANE_E2E_LIB_*`. Removed with it: the C FFI and JNI bindings (`ffi-bindings` and
  `jni-bindings` features, `wireguard_ffi.h`, the `staticlib`/`cdylib` crate types), the
  upstream crypto primitive benches, and the upstream banner and logo images. Copyright,
  origin and trademark notices live in `LICENSE.md`.
- Breaking (CLI): `boringtun-cli` runs on the async engine (`nstun`, `nstun-tun`,
  `nstun-uapi`) on a tokio multi-thread runtime with `--threads` workers; SIGTERM stops it
  as well as SIGINT. The UDP socket is bound to an ephemeral port at startup until
  `wg set ... listen-port` rebinds it. Removed flags: `--disable-connected-udp` and
  `--disable-multi-queue` (they configured the synchronous device only); `--tun-fd` and
  `--uapi-fd` are kept on top of `nsplane-tun`'s safe fd adoption. The privilege drop
  reads `SUDO_UID`/`SUDO_GID` instead of `getlogin`.
- Breaking: replace `ring` with `aws-lc-rs` for ChaCha20-Poly1305, and with `subtle` for
  constant-time comparisons. `ring` is no longer a dependency.
- Edition 2024, MSRV 1.95, workspace-wide lint policy (warnings denied, clippy pedantic and
  nursery, no `unwrap`/`expect`/`panic` in runtime code).
- Breaking: `Tunn::encapsulate` and the session code return
  `WireGuardError::DestinationBufferTooSmall` instead of panicking on short buffers.
- Breaking: `AllowedIps::insert` takes the prefix length as `u8`.
- `nsplane-core` drives every tunnel's timers (handshake retries, keepalives, rekey, session
  expiry, the rate limiter reset) and `last_handshake` with the `now` it is given instead
  of nsplane-noise's own clock.
- `nsplane-core` verifies and rate-limits each handshake message once with the shared gate,
  so `handshake_rate_limit` is the real per-source rate (it used to allow twice that).
- `nsplane-core` emits `Event::HandshakeCompleted` once per completed handshake, including
  several within one timer tick. The responder reports it when the initiator's first data
  message confirms the session.
- Breaking: `PeerStats::rx`/`tx` and `Event::PeerStats::rx`/`tx` (and with them the UAPI
  `rx_bytes`/`tx_bytes` and `wg show` transfer) count bytes on the wire, like kernel
  WireGuard: whole handshake, keepalive and data datagrams accepted from or sent to the
  peer, without cookie replies. They used to count IP payload only. The payload is in
  `data_rx` and the new `data_tx` (plaintext sealed for the peer).
- Breaking (CLI): `boringtun-cli` is a Linux/macOS development tool. It runs in the
  foreground, logs to stderr, and no longer daemonizes (`-f`/`--foreground` and `--log` are
  gone, so is the unmaintained `daemonize` dependency). Argument parsing uses clap derive;
  core dumps are disabled at startup and panics are logged.
- `nsplane`: backpressure is per transport: each transport has its own transmit queue and
  bounded backlog, and the engine stops reading local packets only while every installed
  transport's backlog is full, so a stalled transport (e.g. a relay) no longer holds back
  peers on other transports; its own local packets are dropped under `DROP_TRANSMIT_FULL`
  instead. `remove_transport` counts the datagrams still queued for the transport under the
  new `DROP_TRANSPORT_REMOVED` (`nsplane_core::reasons::TRANSPORT_REMOVED`) instead of
  dropping them silently; `replace_transport` carries them over to the new transport in
  order.
- `nsplane`: every datagram a transport fails to send (any I/O error, e.g. `EMSGSIZE`) is
  counted under the new `DROP_TRANSPORT_SEND_ERROR`
  (`nsplane_core::reasons::TRANSPORT_SEND_ERROR`) and published as `Event::Dropped` instead
  of only being logged. The transmit tasks report failures through a shared counter and a
  wake signal to the owner task; successful sends take no extra work. A failed
  `send_batch` call counts exactly the datagrams it reports failed (for `UdpTransport`, the
  failed GSO run).
- Breaking: `nsplane-core`'s `Input::Datagram` takes the datagram by value
  (`data: PacketBuf`) and `Input` loses its lifetime parameter. The core consumes the
  datagram: a packet it carries is decrypted in place and delivered in the same buffer
  (no buffer swap, no copy), any other datagram's buffer goes to the core's pool. Callers no
  longer recycle the datagram after `handle_input`. Local packets are sealed in place with
  the data header in their headroom (copied into a pooled buffer only when the headroom is
  smaller than the data header), and the timers, queue flushes and handshake replies no
  longer zero-fill their buffers on every use.
- Behaviour change: `nsplane-core`'s `PacketFilter` chain is an onion. Filters are installed
  from the wire side to the local side; decrypted packets run through them in install order
  and local (outbound) packets in reverse install order. The recommended stack is
  `[AclFilter, PortMap, Translator]`, so the ACL and the port map see overlay IPv6 in both
  directions. Chains whose filters depend on running in install order outbound must be
  reviewed.
- `nsplane-netstack`: every TCP socket runs CUBIC congestion control (smoltcp feature
  `socket-tcp-cubic`). A bulk transfer through a hop that drops part of a window (a full
  socket buffer on a loaded host) no longer stalls on doubling retransmission timeouts:
  16 MiB through a 25 MB/s link with a 64-packet buffer finish in 14-17 s instead of not at
  all within 60 s, and at 1 % random loss in 3 s instead of 35-41 s (release, in-process).
- `nsplane-netstack`: TCP connections no longer stall for good under loss when both ends
  send. smoltcp is now the `dotns/smoltcp` fork (git dependency, tag `v0.14.0-nsplane.3`,
  v0.14.0 plus five TCP fixes; ADR `docs/decisions/2026-10-03-smoltcp-fork.md`): empty
  segments sent after a retransmission timeout carry the highest sequence number sent, so
  the peer no longer drops them as old, without undoing the rewind for retransmission;
  data lost before the peer's window closed stays under the retransmission timer instead
  of being left to the zero-window probe; a fast retransmission the device has no room
  for is sent later instead of being dropped with its timer; and duplicate ACKs no longer
  take the retransmission timer away from a lost FIN. The driver workarounds are removed:
  it no longer rewrites the sequence number of outgoing pure ACKs, reopens a stalled
  receive window past its bound or sets keep-alives on stalled connections. `deny.toml`
  allows the fork's git source only.
- `nsplane-netstack`: the driver takes its queued ingress packets in one batch per turn,
  and egress TCP segments and UDP datagrams keep 32 bytes of tail room, so the engine
  seals them in place instead of reallocating each full-size packet. One 1 GiB TCP stream
  between two netstacks over two engines takes 7-8 % less CPU time, 2.2-2.3 % fewer
  instructions and 22-24 % fewer context switches (release, in-process; throughput within
  the shared host's noise); behavior is unchanged. See docs/architecture.md, "Netstack
  throughput".
- `nsplane`: the owner task feeds the received datagrams and local packets already queued
  (up to `MAX_BATCH`, never waiting for more) to the core as one batch. It reads local
  packets only while a transport has transmit room and takes no more at once than that
  room, so a saturated transport holds back the source instead of building a backlog. Under
  a saturating flow the engine moves about 19 % more packets, and a receiving sink slower
  than the tunnel now drops at `DROP_SINK_FULL` (see docs/architecture.md, "Performance").
- `nsplane-core`: without crypto jobs every peer owns its tunnel and the data path takes no
  lock; only a core built with `CoreConfig::crypto_jobs` keeps each tunnel behind a mutex
  shared with its jobs. Breaking: `CoreConfig` struct literals need the new field (or
  `..CoreConfig::default()`), and `Core::handle_input_deferred` on a core without
  `crypto_jobs` processes every input at once and returns `None`.
- `nsplane-examples`: the relay WSS client (`--transport wss`) runs on `LinkTransport`
  with a tungstenite dialer (tungstenite and rustls stay in the examples package). While
  the connection is down, datagrams to the relay now wait in the link's 256-entry queue
  instead of being dropped: `.extra.wss.dropped.disconnected` stays 0 and
  `dropped.queue_full` counts sends that failed on a full queue. The status field names are
  unchanged.
- `nsplane-examples`: the relay WSS client dials with `nsplane_wss::WssDialer` instead of
  its own tungstenite dialer (the pinning `ClientConfig` passed as `WssTls::Config`);
  `WssTransport::connect` now returns `io::Result`.
- `nsplane`: without crypto workers the engine hands what one source or transport read
  returned to the owner task as one message (the input queues stay bounded in packets; a
  lone item goes over without an allocation). The owner delivers a drain's packets to the
  sink itself (`try_send_batch`) when the sink has nothing queued or in flight, and sends a
  drain's datagrams itself when the transport has nothing queued or in flight and no local
  packet or received datagram is waiting; under load the transmit task sends while the
  owner seals. A transport or sink whose `try_send_batch` takes nothing is skipped for 1,
  2, 4, ... up to 1024 drains, so the default implementations cost about one try per 1024
  drains. The rest falls back to the transmit and sink tasks (see docs/architecture.md,
  "Engine fast path (MF-1)"). As a result the `QueueStats` mark of `deliver` is lower (those
  of `transmit` and `recycle` under light load), and `TransportStats` may also be counted by
  the owner task.

### Removed
- Breaking: the `boringtun::device` module and the `device` feature (TUN, epoll/kqueue and
  Windows event loops, UDP sockets, UAPI). Use `nstun`, `nstun-tun` and `nstun-uapi`.
  `boringtun` no longer depends on `socket2`, `thiserror`, `wintun-bindings`, `windows-sys`,
  `ip_network` or `ip_network_table`, nor on the `nix` `user` feature.
- `just integration` and the upstream integration tests that ran against the device.
- Breaking: the `mock-instant` features of `nsplane-noise` and `nsplane-core`; tests drive
  the timers through the `_at` methods and the core's `now` instead.

### Fixed
- `nsplane`: `PipeSink` implements `PacketSink::try_send_batch` (queues while the pipe has
  room, never waits), so an engine delivers into a pipe from its owner task; `MapSink`
  keeps the default by design. `ChannelTransport::recv` no longer zero-fills the whole
  receive buffer (64 KiB in the engine) for every datagram, which slowed every in-process
  engine benchmark.
- Tests: `nsplane-cli`'s `boolean_environment_variables_accept_1` no longer hangs under
  `CAP_NET_ADMIN` (it adopts a closed descriptor so startup fails whatever the
  privileges); the WSS tests `a_foreign_certificate_is_rejected` and
  `session_budget_bounds_all_streams` wait for the server's counter and allow a loaded
  host more time.
- `nsplane`: `DROP_TRANSPORT_SEND_ERROR` is exact for batched sends. `UdpTransport` counts
  only the datagrams of a failed GSO run, not the runs it handed off before it in the same
  call; the engine counts what `Transport::send_batch` reports failed (at least one).
- `nsplane-tun`: plain TUN reads (offload off on Linux and Android, and macOS/iOS) and
  Wintun reads on Windows leave 28 bytes of room behind each packet, as offload reads do
  (a read still takes at most the MTU), so a full-MTU IPv4 packet is translated to IPv6 in
  place (`TranslatorStats::grown_copies` stays 0) with offload off.
- `nsplane-nat`: IPv4 UDP fragments that arrive before their first fragment are held
  (bounded at 256 datagrams and 1 MiB, 60 s) instead of being translated alone, so
  zero-checksum datagrams reassemble in any order. A datagram with a checksum whose later
  fragments came first is reassembled and sent unfragmented; in-order fragments of a
  checksummed datagram still pass one by one, without holding or added latency. A
  reassembled datagram larger than the translator's MTU is dropped and counted
  (`reassembled_too_big`), never sent oversize.
- `nsplane-uapi`: `listen_port=` and `fwmark=` never replace a transport the UAPI does not
  own: over `Uapi::with_external_transport` the reported value is a no-op and any other
  fails with `EADDRINUSE`. `tun_node` uses it for relay and WSS transports, which
  `wg set <if> listen-port` used to replace with plain UDP.
- e2e: `scripts/e2e/linux.sh` and `lib.sh` default to PID-derived prefixes
  (`nsplane-e2e-$$`, `nsplane-e2e-lib-$$`; the env overrides stay) and remove their
  per-prefix images at cleanup, so concurrent runs no longer remove each other's
  containers.

### Security
- Cookies (mac2) cover the source port as well as the IP, as the whitepaper requires.
- Handshake rate limiting counts per source IP, so one flooding source no longer pushes every
  peer into cookie mode; a device-wide budget (10x the per-source limit) remains as backstop.
- Enforce `Reject-After-Messages`: a sending key never wraps its nonce, and received counters
  at the limit are rejected. Keys that reach `Rekey-After-Messages` are renegotiated.
- Malformed base64 keys are rejected instead of being read as an all-zero key.
- Decapsulated packets are only accepted when the longest allowed-IP match of their source
  is the sending peer; a peer could previously use addresses inside another peer's subnet.
- Cookie replies no longer move the peer's endpoint (roaming).

### Added
- Windows support for the `device` feature: Wintun interface (`wintun.dll` next
  to the executable), one blocking thread per task (Wintun, UDP sockets, timers, UAPI), and
  the UAPI on the named pipe `\\.\pipe\ProtectedPrefix\Administrators\WireGuard\<name>`
  restricted to SYSTEM and Administrators, as `wg.exe` expects. Ctrl-C stops the device.
- The UAPI (`device::uapi`) and the per-packet logic are shared by the Unix and Windows
  devices.
- Zero-copy data path: `Tunn::encapsulate_in_place` seals a packet where it was read (behind
  `DATA_HEADER_SZ` bytes of header room) and `Tunn::decapsulate_in_place` decrypts transport
  data inside the receive buffer. The device reads TUN packets straight into the
  encapsulation buffer and decrypts UDP datagrams in place. `encapsulate`/`decapsulate` remain
  as copying wrappers.
- Messages are parsed and built through `zerocopy` views (`noise::wire`) instead of
  hand-written offsets.
- `data_path` benchmark (copying versus in-place round trip).
- `scripts/e2e/linux.sh` (`just e2e`): interop test against kernel WireGuard in two containers.
- `Tunn::set_preshared_key` and `Tunn::set_persistent_keepalive`. The UAPI updates existing
  peers in place (endpoint, keepalive, preshared key, allowed IPs including
  `replace_allowed_ips`) instead of panicking.

### Changed
- Breaking: `Tunn::decapsulate` and `RateLimiter::verify_packet` take the source as
  `Option<SocketAddr>`.
- Breaking: `Peer` no longer keeps its own allowed-IP table; the device routing table is the
  only source of truth. `Peer::new` lost its `allowed_ips` argument.
- Data packets are padded to a multiple of 16 bytes (when the buffer has room).
- The anti-replay window grows from 1024 to 8192 packets, like Linux and wireguard-go.
- Timers: the passive keepalive is due 10 s after the first unanswered data packet, a
  handshake 15 s after the first unanswered data packet sent; the persistent keepalive is sent
  as soon as it is enabled and is suppressed while traffic flows; handshake retries add
  0-333 ms of jitter.

### Fixed
- The deleted `device/tun_linux.rs` passed an `ifreq` of the wrong size to the TUN ioctls;
  `nstun-tun` uses the kernel's 40-byte `ifreq`.
- UAPI `set`: settings of one peer section no longer leak into the next section.
- UAPI `get` reports `last_handshake_time_*` as wall-clock Unix time, as `wg` expects, instead
  of the age of the handshake ("56 years ago").
- CLI: `WG_SUDO=1` is accepted again (any boolish value).
- Re-binding the listen port now unregisters the previous UDP sockets; the old sockets were
  leaked because their events were cleared under the wrong fd.
- The UAPI socket is bound at `/var/run/wireguard/<name>.sock` without a doubled slash.
- JNI: `x25519_key_to_hex`/`x25519_key_to_base64` no longer leak the string.
- FFI/JNI: NULL tunnel pointers and short buffers return an error instead of crashing.
- TUN devices close their fd on every error path (Linux and macOS).
- `Debug` output redacts preshared keys, chaining keys, and cookies.

## [0.7.1] - 2026-05-01

### Security
- use a 64-bit nonce counter on 32-bit platforms to avoid the possibility of nonce re-use with large REKEY_AFTER_TIME
- CLI only: remove vulnerable dependency: `atty`

### Fixed
- use portable-atomic to support targets without native 64-bit atomics

## [0.7.0] - 2026-01-09

### Changes

- Breaking: make `noise::Tunn::new` infallible
- Upgrade vulnerable dependencies: ring, x25519-dalek
- Fix a compilation error on freebsd
- Fix incorrect socket type in `device::Peer::connect_endpoint`
