# nsplane-netstack

A user-space TCP/IP stack on smoltcp that an engine uses in place of a TUN device: TCP
connections and UDP flows and sockets for the application, transparent termination of
traffic to any destination in configured prefixes with admission events, optional
per-flow admission on every stack with control of each connection or flow from its first
input, per-flow revocation, optional reassembly, and an ownership query for local sides that share one decrypted stream. Builds on
`nsplane`, `nsplane-core` and `nsplane-packet`.

## Public API

| Part | Entry points | Supporting types |
|---|---|---|
| main | `NetStack` (`new`, `split`), `NetStackHandle` (`incoming_tcp`, `incoming_udp`, `incoming_pending`, `flow_events`, `connect_tcp`, `connect_tcp_from`, `bind_udp`, `connect_udp`, `connect_udp_from`, `discard_fragments`, `revoke_label`, `stats`, `retired_drops`, `owns`) | `Ownership`, `NetStackConfig` (`udp_allow_fragmentation`, `reassembly`, `max_revoked_labels`, `max_connections`, `listener_pool_per_source`, `tcp_peer_timeout`, `tcp_idle_timeout`, `tcp_connect_timeout`), `ReassemblyConfig` (re-export), `NetStackSource` (`tcp_egress_drained`), `NetStackSink`, `TcpConnection` (`AsyncRead` + `AsyncWrite`, `unacked`, `last_ack`, `abort`, `control`, `ingress_label`), `UdpFlow` (`ingress_label`), `UdpReply`, `UdpSocket` (`send`, `peer_addr` for a connected one; each with `control`), `FlowControl` (`revoke`, `is_revoked`, `delivery`, `bind_context`, `context`), `RetirementReceipt` (`outcome`, `wait`), `RetirementOutcome` (`Retired`, `Failed`, `Unknown`), `DeliveryReceipt` (`outcome`, `wait`), `DeliveryOutcome` (`Delivered`, `NotDelivered`), `Undelivered` (`Rejected`, `TimedOut`, `ConnectionLimit`, `NoListener`, `HandshakeFailed`, `AcceptQueueFull`, `AcceptQueueGone`, `FlowLimit`, `Revoked`, `Stopped`), `FlowContext` (`domain`, `instance`), `NetStackStats`, `DEFAULT_MTU`, `MIN_MTU` |
| admission | `NetStackConfig::admission`, `NetStackHandle::incoming_pending` | `Admission` (`Immediate`, `Decide { timeout, max_pending }`), `PendingFlow` (`protocol`, `peer_addr`, `local_addr`, `ingress_label`, `control`, `accept`, `reject`), `PendingProtocol` (`Tcp`, `Udp`) |
| transparent mode | `NetStackConfig::transparent`, `NetStackHandle::flow_events` | `TransparentConfig` (`prefixes`, `max_connections`, `events`), `FlowEventsConfig` (`capacity`, `rate`, `burst`), `FlowEvent` (`at`, `protocol`, `src`, `dst`, `allow`, `reason`), `FlowEventReason` (`Admitted`, `Hook`, `Timeout`, `TableFull`, `ConnectionLimit`, `Prefix`) |

## Behavior

### Stack and driver

`NetStack::new` starts a user-space TCP/IP stack on smoltcp for the addresses in its
`NetStackConfig`, and `NetStack::split` yields a `NetStackSource` (egress) and a
`NetStackSink` (ingress) that an `EngineBuilder` takes in place of a TUN device. The
application side is `NetStackHandle`: `incoming_tcp` and `incoming_udp` accept connections
and flows to any port of the stack's addresses, `connect_tcp`, `bind_udp` and
`connect_udp` open them.

One driver task owns smoltcp. Each iteration takes a bounded batch of ingress packets,
sizes the TCP listener pool to the batch's SYNs, then ingests the packets one by one with a
single smoltcp egress turn after each (`poll_ingress_single` / `poll_egress`), moves
connection bytes between smoltcp and the applications, and flushes egress. UDP bypasses
smoltcp on its own dispatch path. Ingress is taken with `poll_recv_many` (at most 256 packets
per turn, in order), and egress TCP segments and UDP datagrams keep 32 bytes of tail room
(`device::TAILROOM`), so the engine seals them in place without reallocating.

The bridge pass of a turn visits only the connections signalled since their last pass. The
application signals its connection with a write, a read that empties the stream buffer or
takes it out of the full state, a shutdown, a drop and an abort. smoltcp signals through the
socket's receive and send wakers (the `async` feature of the fork), which fire on a state
change, on received bytes, on acknowledged bytes and when the RST of an abort left; the
driver registers both at every pass, as a registration fires once. A pass over every
connection runs once 50 ms passed since the last one (`FULL_PASS_INTERVAL`): it serves the
idle timeout, which has no signal, and bounds the delay a missed signal could cause. With
`NetStackConfig::tcp_send_budget` every turn bridges every connection, as a connection's
share moves with the others. In tests, `Driver::assert_bridged` checks after each pass that
no connection without a signal has anything to bridge. smoltcp itself stays linear in the
sockets: it offers each ingress packet to the sockets in slot order and walks all of them in
each egress turn and for its next timer.

Between turns the driver waits for an ingress packet, a handle call, a signal of a
connection, a UDP send, room in the egress or accept queue, or a timer. The timer is smoltcp's
next one, at most 50 ms ahead (`MAX_POLL_DELAY`), while something in the stack waits for time
to pass without a wake-up of its own: a TCP socket (a connection, a `connect_tcp`, a handshake
or a listener socket to reclaim), the reassembler, a UDP mark to prune or an egress backlog. A
stack with none of these sets no timer and takes no turn until it is woken.

### Queues, ports and counters

- Every queue is bounded (ingress, egress, accept and datagram capacities in
  `NetStackConfig`); the sink waits while ingress is full. One driver turn routes up to
  256 ingress packets before any application reads, so a burst to one UDP flow or socket
  beyond `datagram_capacity` loses the excess even when the application keeps up on
  average (`udp_queue_full`). The default is 256, one driver step (the measured loss per
  capacity is in [Performance](../performance.md#netstack)); the queue grows on demand in 32-entry blocks, so an idle flow costs one block (about
  1 KiB, 2 KiB per bound socket) at any capacity, and a full one pins up to 256 ingress
  buffers (about 512 KiB). `netstack_bench`'s server keeps 1024.
- A full accept queue closes new TCP connections (`tcp_not_accepted`) by default. With
  `NetStackConfig::accept_backpressure`, bare SYNs are left unanswered while it is full
  (`syn_deferred`; the peer retransmits) and connections that completed their handshake
  meanwhile wait in the stack, bounded by the listener pool, until the application accepts
  them.
- `connect_tcp` takes an ephemeral port; `connect_tcp_from` a caller-chosen one (`AddrInUse`
  when a connection or listener of the stack has it). Ephemeral TCP and UDP ports start at a
  random point of 49152-65535 per stack and then go up in order.
- Everything the stack discards is counted per reason in `NetStackHandle::stats`
  (`NetStackStats`): malformed, foreign or unsupported packets, refused SYNs, connections
  and flows not accepted, full UDP queues, the flow limit, and egress produced while the
  egress backlog is full.
### TCP segments, path MTU and buffers

- smoltcp sees the configured MTU as its device MTU, so it advertises an MSS of `mtu - 40`
  (IPv4) or `mtu - 60` (IPv6) and no emitted packet exceeds the MTU, which the source
  reports and never changes. Socket buffers hold 512 IPv4-sized segments, so the window
  scales with the MSS.
- Path MTU discovery for the stack's own TCP (RFC 1191 / RFC 8201): an ICMP
  Destination Unreachable / Fragmentation Needed (type 3 code 4, next-hop MTU in bytes 6-7)
  or an `ICMPv6` Packet Too Big (type 2, MTU in bytes 4-7) to a stack address lowers the
  MSS of the connection whose segment it quotes to `mtu - 40` (IPv4) or `mtu - 60` (IPv6),
  so a stack at 1420 over a path whose inner MTU is smaller (a 1376 relay path) does not
  stall on segments the path drops. The quote must be a TCP segment (IP header and at
  least 8 bytes: ports and sequence number) of the message's family from the stack's
  address, on the `(local, remote)` tuple of a live connection (SYN-RECEIVED or later),
  with its sequence number within `SND.UNA..SND.NXT`; the MTU must be at least 576 (IPv4,
  the stack's `MIN_MTU`) or 1280 (IPv6), below the configured MTU and below the
  connection's current path MTU (it never goes up). An IPv4 message with MTU 0 (pre-RFC
  1191 routers) is ignored, with no plateau guess. Anything else of those two types is
  dropped and counted in `NetStackStats::icmp_ignored`; other ICMP messages count as
  `unsupported`. Checksums are not verified, as for the rest of the ingress.
  Applying a message calls the fork's `tcp::Socket::reduce_mss`, which resends the data in
  flight at once from `SND.UNA` in segments of the new size, without a congestion window
  or timer back-off (the drop was not congestion). A loss among the resent data that the
  peer shows by SACK starts selective recovery after one smoothed RTT; without SACK the
  loss probes repair it. The connection is found by a scan of
  the socket set per message, so nothing is stored and the TCP path pays nothing: ICMP is
  classified after TCP and UDP. The lowered MSS lasts for the connection (no
  increase probing, RFC 1191's 10-minute timer is not implemented). UDP is out of scope:
  datagrams are sent with DF and an oversize one fails with `InvalidInput` at the
  configured MTU.
- `NetStackConfig::tcp_rx_buffer` / `tcp_tx_buffer` (default `None`: the 512 segments
  above) size every TCP socket's buffers, listener pool sockets included, clamped to one
  IPv4 MSS (`mtu - 40`) at least and `65535 << 14` (the largest window TCP can advertise,
  under smoltcp's 1 GiB limit) at most. The receive buffer is the window: smoltcp's
  `Socket::new` derives the window-scale shift from its capacity (its bit length minus 16,
  at least 0), so the SYN and SYN-ACK carry a scale and initial window
  matching it with no further code. A window of more segments than the queues on the path
  hold loses its tail when the peer sends it at once (see the field docs and
  [Performance](../performance.md#socket-buffers)). SYNs refused for a full listener pool
  (sized by `NetStackConfig::listener_pool`) are counted in `NetStackStats::syn_refused`.
- Set `NetStackConfig::tcp_auto_tune` to `Some(TcpAutoTune::new(shared_budget)?)`
  to start each TCP ring at 64 KiB and grow as far as 2.5 MB per direction.
  `TcpAutoTune::with_sizes` selects other initial and maximum sizes.
  The SYN and SYN-ACK offer the scale for the maximum. The receive ring grows
  toward twice the application's consumption in one measured RTT when it reads
  at least three quarters of the current capacity. With TCP timestamps negotiated,
  the receive tuner keeps the minimum RTT from distinct timestamp echoes in its
  observation window. Otherwise it times newly granted credit and keeps the
  minimum, allowing a higher estimate only after repeated flights pause while
  spending the old window. A backlogged send ring grows toward twice the congestion
  window. Optional `tcp_send_budget` still limits queued send bytes.
  Tuned senders pace at twice the congestion window divided by smoothed RTT in
  regular slow start, and at 1.2 times that rate in conservative startup and
  congestion avoidance. Startup uses consecutive RTT rounds with multiple
  samples to detect sustained queueing.
- Share a single `TcpMemoryBudget::new(limit, admission_reserve)?` across stacks
  for a node-wide or service-wide budget in bytes. Include at least two initial
  rings in the admission reserve for each new socket that should fit even when
  growth uses its entire share. `with_stack_limit` also caps an individual stack
  and keeps one initial pair outside its local growth limit. The budget includes
  live and handshake rings. When exhausted, new inbound SYNs are refused and
  outbound connects return `OutOfMemory`. Idle empty send rings release growth
  back to the shared budget. After a period of low receive usage, the stack
  caps future credit. It releases the excess receive capacity once the peer
  spends the old grant and the ring and reassembly buffer are empty. A peer
  that stays silent can retain previously granted capacity. Ring capacity
  excludes packet queues, application stream buffers and allocator overhead.
- Tune carrier headroom with the window. Tuned ingress and egress packet channels
  each hold at least `max.div_ceil(mtu - 72)` packets, allowing for IPv6
  and timestamps. The output backlog is at least the egress channel depth
  and adds 257 reply slots. At 2.5 MB and MTU 1420 with default floors, those
  three queues hold up to 5,822 packets per tuned stack. Their storage grows
  on demand and is outside the shared TCP ring budget. Bound the number of
  participating stacks and account for higher configured floors when sizing
  node memory. Locally originated traffic stops before using those slots.
  Ingress always drains, even under egress backpressure. For a stack attached to
  the engine, configure `EngineBuilder::queue_capacity` to fit the largest
  aggregate in-flight burst through its deliver and sink queues. A 2.5 MB window
  at MTU 1420 needs about 1,855 data packet slots for one flow. Account for active
  flows sharing the engine and use the effective MSS for smaller path MTUs.
- Inspect current and peak ring charges with `TcpMemoryBudget::used` and `peak`.
  Use the stack stats `tcp_buffer_bytes`, `tcp_buffer_bytes_peak`,
  `tcp_rx_capacity_peak` and `tcp_tx_capacity_peak` for per-stack observations.
- `NetStackConfig::max_connections` (default `None`) bounds the TCP connections of any
  stack: accepted, mid handshake or opened with `connect_tcp`, until released. At the limit
  the bare SYN of a new connection is answered with a RST and counted in
  `rejected_connection_limit`; a retransmitted SYN of a handshake in progress passes, and
  `connect_tcp` is not refused. Under `Admission::Decide` the limit is checked when the SYN
  arrives and again at the accept. With `TransparentConfig::max_connections` set too, the
  lower one applies. Without either, the connections are bounded only by what the peers
  open: the listener pool bounds handshakes, the accept queue connections not taken yet.
- Memory per TCP connection: a receive and a send socket buffer (`tcp_rx_buffer`,
  `tcp_tx_buffer`: `(mtu - 40) * 512` bytes each, 706 560 at MTU 1420) and two stream
  buffers that grow on demand up to `stream_buffer` (64 KiB), about 1.5 MiB at the defaults.
  The socket buffers are allocated zeroed (`vec![0; n]`) when the SYN arrives or
  `connect_tcp` is called; glibc and musl map blocks of this size on demand, so a
  connection is resident only as far as bytes went through it. Measured in process with
  two stacks back to back (glibc, release build): 1000 idle connections add about 11 KiB of
  resident memory per connection end with the default buffers (20 KiB with 64 KiB buffers,
  which the allocator serves from its heap), and one direction that carried 1 MiB adds its
  two buffers in full. smoltcp's ring buffer starts over at offset 0 whenever it runs
  empty, so request/response traffic touches only the front of a buffer; a bulk transfer
  wraps through all of it. Size `max_connections` for the full size:
  `max_connections * (tcp_rx_buffer + tcp_tx_buffer + 2 * stream_buffer)`.
- An inbound handshake whose peer sends nothing for 60 s after its SYN
  (`HANDSHAKE_TIMEOUT`) is reset: the socket leaves SYN-RECEIVED with a RST, returns to the
  listener pool and is counted in `handshake_failed`. smoltcp retransmits a SYN-ACK without
  an end, so a peer that went away after its SYN would hold one of the pool's sockets for
  good. The timeout is lifted when the connection is established.
- `NetStackConfig::listener_pool_per_source` (default `None`) bounds the sockets of the
  listener pool one source holds in SYN-RECEIVED. The source of a SYN is known when it is
  admitted: its ingress label where the consumer tags packets, its source address
  otherwise. The driver counts the source's handshakes in progress and its SYNs of the
  current turn; a bare SYN of a source at its share gets a RST and is counted in
  `syn_refused_source`, and a retransmitted SYN of a handshake in progress is not counted
  again. Without a share one source that never completes its handshakes holds the whole
  pool until the handshake timeout frees it, and the SYNs of every other source are refused
  (`syn_refused`) meanwhile. The share is opt-in: with one legitimate source it only lowers
  the burst of simultaneous handshakes the stack accepts. Under `Admission::Decide` it is
  not applied: the application decides each connection with `PendingFlow::peer_addr` and
  `ingress_label` in hand.
- Listener sockets cost nothing while no handshake runs: each turn sizes the pool to the
  SYNs of its batch, a socket and its buffers are created for a SYN in the turn that takes
  it, and a socket left in `Listen` is removed by the next turn. A stack with listening
  applications and no connection holds no smoltcp socket.
- `NetStackConfig::tcp_send_budget` (default `None`) bounds the bytes all TCP connections
  of the stack hold in their send buffers together, split evenly between the connections
  with data to send (each at least one IPv4 MSS, at most its `tcp_tx_buffer`). Without it
  `n` bulk connections put `n` windows on the path at once: four default windows are 2048
  segments against the receiving engine's 1024-packet deliver queue, and the excess is
  dropped as `DROP_SINK_FULL`. It is opt-in because it also caps all connections together
  at `budget / RTT`, which limits parallel connections on a long path; see
  [Queue depths](nsplane.md#queue-depths) for when to set it. Unset, the bridge pass skips counting
  the senders and every connection's limit is `usize::MAX`.
- `NetStackConfig::tcp_min_rto` and `tcp_initial_rto` (default 1 s each, smoltcp's
  defaults, RFC 6298 2.4 and 2.1) are applied to every TCP socket, listener pool sockets
  included, through smoltcp's `set_min_rto` / `set_initial_rto`. Both are taken in whole
  milliseconds and clamped to 1 ms..=60 s, as smoltcp does; the largest RTO after
  exponential back-off stays smoltcp's 60 s. smoltcp samples RTTs in whole milliseconds, so
  on a path whose round trip is far below the minimum, the minimum alone sets the RTO and
  every loss that neither fast retransmit nor the tail loss probe recovers costs at least
  that long (see [Performance](../performance.md#netstack) for a run with 20 ms). A
  minimum below the peer's delayed-ACK time turns its delayed ACKs into spurious
  retransmissions; the stack's own sockets do not delay ACKs. A lowered minimum applies
  from a connection's first RTT measurement; the initial RTO times the SYN, the SYN-ACK
  and data sent before a round trip was measured.
- A bare SYN for a tuple a socket holds never reaches a free listener, which would open a
  second socket for the tuple. Mid handshake it is dropped: the socket's SYN-ACK retransmission
  completes the handshake, and a client that restarted answers that SYN-ACK with a RST, which
  ends it. A synchronized socket answers with a challenge ACK (RFC 5961 section 4.2), at most
  one per second: a client that restarted answers it with a RST the socket accepts, so the
  stale connection ends, and its next SYN opens a new one; the SYN alone ends nothing. The
  stack gets the ACK by injecting four copies of the SYN with ACK set, as smoltcp ignores a
  bare SYN there. A socket in SYN-SENT takes the SYN of a simultaneous open, and a free
  listener in a lower slot can take it instead.
### Oversize UDP

- UDP datagrams are built with DF set over IPv4 and an application payload whose packet
  exceeds the MTU fails with `InvalidInput`. With `NetStackConfig::udp_allow_fragmentation`
  an IPv4 one instead leaves as a single oversize packet with DF clear (up to the 65 535-byte
  total length), for the engine's fragmenter (`EngineBuilder::fragmenter`) to split; the
  UDP egress bypasses smoltcp, so nothing in the stack caps it, and the source keeps
  reporting the configured MTU. IPv6 fails.
### TCP progress and abort

- `TcpConnection::unacked` and `TcpConnection::last_ack` report send progress: after
  smoltcp ran, each bridge pass reads the socket's send queue (bytes taken from the
  application and not acknowledged; smoltcp exposes no SND.NXT, so bytes held back for the
  peer's window count too) and stores it in an atomic shared with the connection when it
  changed; a queue smaller than at the end of the previous pass means SND.UNA advanced
  (only an acknowledgement shrinks it, except a reset, which leaves the socket closed and
  is not counted), so the pass's time is stored as `last_ack`. No lock, no per-packet or
  per-byte work; the values stay readable after the socket is released.
- Dropping a `TcpConnection` closes it gracefully (FIN; the socket stays until the close
  completes). `TcpConnection::abort` resets it instead: the driver turn that observes the
  abort resets the socket and discards its unread and unsent bytes, the poll after the
  bridge pass sends the RST, and the connection is released (tuple out of the `owns` table,
  socket removed, `terminated` resolved) in the same turn when the device had room for the
  RST, else in the next. A connection the peer already reset or closed is released without
  an RST. A `connect_tcp_from` of a port an aborted connection still holds is deferred by
  the driver and retried once that release frees the port, so it succeeds when issued right
  after the abort. The idle timeout takes the same path, so it also sends the peer an RST
  before the release. Unused, the abort costs one
  state compare under the connection's existing lock and two empty-`Vec` takes per driver
  turn. After a reset by the peer, reads return the bytes received before it and then fail
  with `ConnectionReset` (smoltcp fork `Socket::reset_received`); after the peer timeout
  they return the bytes received and then fail with `TimedOut`, and after the idle timeout
  they fail with `TimedOut`, the unread bytes discarded. None ends with `Ok(0)`, which
  only the peer's FIN gives. Writes fail with `BrokenPipe`.
### Quiet connections and timeouts

- A quiet connection stays open while its peer answers. The stack resets it, with an RST to
  the peer, in three cases:

  | Limit | Counts from | Default |
  |---|---|---|
  | `NetStackConfig::tcp_peer_timeout` | the last segment the peer sent within the connection, an ACK without data included; or the first byte sent after a quiet time | 5 minutes |
  | `NetStackConfig::tcp_idle_timeout` | the last application byte moved between the socket and the connection's stream buffers, in either direction; ACKs, keep-alives of either side and window probes do not count | `None`: no limit |
  | a dropped `TcpConnection` (fixed) | the drop, or the last byte moved after it; `tcp_idle_timeout` applies instead when it is shorter | 5 minutes |

- The peer timeout is smoltcp's socket timeout together with its keep-alive at a fifth of
  it: a connection without a segment in either direction for that long sends a probe (one
  byte below the window), which a live peer answers with an ACK. Unacknowledged data and a
  closed window have their own retransmissions and probes, whose answers count too. Window
  probes back off to one a minute, which is why the timeout is at least 2 minutes.
- With the defaults a quiet connection costs one probe and one ACK a minute. This traffic
  keeps a WireGuard session below it in use. `tcp_peer_timeout = None` sends no probes, and
  a connection whose peer is gone then stays until the application ends it.
- A gateway whose peers hold many quiet connections bounds them with `tcp_idle_timeout`, or
  with `max_connections`. TCP keep-alives of the programs behind the connection do not
  extend `tcp_idle_timeout`; only application bytes do.
- `NetStackConfig::tcp_connect_timeout` (default 20 s) is how long `connect_tcp` waits for
  the handshake before it fails with `TimedOut`. The SYN schedule follows
  `tcp_initial_rto`, doubling: 0, 1, 3, 7 and 15 s with the defaults.
### Connected UDP sockets

- `connect_udp` / `connect_udp_from` open a `UdpSocket` connected to one remote: the local
  end is the stack's address of the remote's family (an unspecified `local` stands for it,
  port 0 picks an ephemeral port), `send` goes to the remote (`NotConnected` on a bound
  socket) and `peer_addr` returns it (`None` on a bound socket). A datagram goes to the
  connected socket of its exact tuple first, then to a socket bound to its exact address,
  then to one bound to the unspecified address, then to a flow; other remotes still reach a
  bound socket or `incoming_udp`. Errors: `InvalidInput` (unspecified remote, other-family
  local), `AddrNotAvailable` (no stack address of the family, or another address),
  `AddrInUse` (a live connected socket or flow on the tuple, or no free port),
  `BrokenPipe` (stack stopped). The connected table is checked only while not empty: one
  `HashMap::is_empty` per UDP datagram when unused.
### Ownership

- `NetStackHandle::owns(packet)` answers `Ownership::{Flow, Listener, None}` synchronously
  for a local side that shares one decrypted stream between the stack and other consumers
  (a `Splitter` closure). It reads one table of tuples behind a mutex, keyed
  `(local, remote)`: TCP connections are registered when a connect is queued (by the handle
  for `connect_tcp_from` with a port, by the driver before the SYN is emitted for an
  ephemeral port), when a listener socket enters SYN-RECEIVED (after the poll that ingested
  the SYN, before the SYN-ACK is flushed) and when a socket is adopted as a connection;
  bound and connected UDP sockets and UDP flows when they are created. Each registration is dropped with
  what holds it (the released connection, the abandoned or failed connect, a handshake
  socket back in `Listen` or closed, the dropped `UdpSocket` or `UdpFlow`, whose
  registration goes before its queue closes so a rebind or a new flow never races it), so
  the table changes per connection, never per packet, and costs nothing per packet when
  `owns` is not called. `Flow` is an exact tuple match (any remote for a bound UDP socket,
  only its remote for a connected one) or an ICMP/ICMPv6 error quoting a packet sent on a registered tuple; `Listener` a bare SYN
  or UDP datagram to a stack address otherwise; `None` everything else, fragments (dropped
  by the stack) and every packet once the driver stopped. The answer reflects the state at
  the call. With reassembly on, TCP and UDP fragments to a stack address are the stack's:
  `Flow` for a first fragment on a registered tuple, `Listener` for any other first
  fragment. A later fragment carries no ports, so `owns` remembers each first fragment it
  classified as `Flow` by `(src, dst, protocol, id)` (the reassembler's key: `protocol`
  only for IPv4) and reports the later fragments of that datagram as `Flow`; the entry
  lives `ReassemblyConfig::timeout`, the memory holds at most `max_datagrams` entries
  (oldest dropped) and `discard_fragments` clears the datagram's entry. A later fragment
  that arrives before its first, or after the memory forgot it, is `Listener`. Only
  fragment classification takes this memory's lock; without reassembly none exists.
### Reassembly

- `NetStackConfig::reassembly` gives the driver one `nsplane_packet::reassembly::Reassembler`
  (none is created without it). Before `classify`, every ingress packet to a stack address
  is pushed into it: a non-fragment passes unchanged, a fragment is held, and a completed
  datagram continues through the normal ingress as one packet (UDP dispatch, or smoltcp for
  TCP). Expiry runs at the start of each driver turn, which the driver's timer (at most
  `MAX_POLL_DELAY`, 50 ms, kept on every stack with a reassembler) wakes, and is a single
  emptiness check while no datagram is held. The reassembler's counts are added to `NetStackStats` after each push
  or expiry: `reassembled`, `reassembly_timeout`, `reassembly_overflow`, and overlapping or
  invalid fragments as `malformed`. Without it, fragments count as `unsupported`.
- `NetStackHandle::discard_fragments(src, dst, protocol, id)` is for a local side that
  revokes a flow's admission while one of its datagrams may be half reassembled. The call
  records the datagram (IPv4 16-bit id widened to `u32`, IPv6 32-bit id; `protocol` only
  narrows an IPv4 key) synchronously under one short lock, so from then on the driver drops
  every fragment of it, those already queued in the `NetStackSink` included, and counts
  them in `reassembly_overflow`; the fragments the reassembler holds never complete and
  expire at the reassembly timeout (`reassembly_timeout`). The record lives
  `ReassemblyConfig::timeout`, so a later datagram with the same id starts afresh, and at
  most `max_datagrams` records are kept (the oldest forgotten early). Without reassembly
  the call does nothing; with it and nothing discarded, the driver checks one atomic per
  ingress packet and takes no lock.
### Congestion control

- Every TCP socket (connect and listener pool) runs CUBIC congestion control (smoltcp
  feature `socket-tcp-cubic`, no extra crate). Without it smoltcp sends the whole peer
  window at once and, after a retransmission timeout, all of it again; a hop that drops
  part of the burst (a full socket buffer on a loaded host) drops the retransmission too,
  and the timeouts (at least `tcp_min_rto`, doubling) add up. CUBIC rather than Reno: both restart
  from one segment after a timeout, CUBIC recovers faster under random loss and is the
  default of Linux, Windows and macOS; its `f64` arithmetic is no concern on the targets
  nsplane runs on.

### smoltcp fork

smoltcp is a public fork (tag `v0.14.0-nsplane.17`, ADR
[2026-10-03-smoltcp-fork](../decisions/2026-10-03-smoltcp-fork.md)): upstream smoltcp `main`
at `c68ace4` plus the changes below. Upstream smoltcp itself keeps outstanding data under the
retransmission timer when the peer's window closes (RFC 6298 5.1) and arms the zero-window
probe timer when a timeout finds the window closed; it keeps a fast retransmission pending
until its segment is emitted, also while the egress backlog is full; and it has the
per-socket RTO bounds behind `tcp_min_rto` and `tcp_initial_rto`.

Recovery when both ends send under loss:

- Every empty segment carries the highest sequence number sent (RFC 9293 `SEQ=SND.NXT`)
  and does not move the send position, so a peer that already received past a
  retransmission point still accepts the acknowledgements.
- A FIN in flight is left to the retransmission timer; duplicate ACKs do not replace it by a
  fast retransmission.
- With the receive window closed, the ACK and window of an empty segment past it (the peer
  sent into a window rounded up to the scale) are still taken, so a connection whose two
  windows are both closed reopens (RFC 9293 3.10.7.4).
- A socket closed by the peer's reset says so (`Socket::reset_received`), so a read ends
  with `ConnectionReset` rather than as after a FIN.

Throughput:

- The TCP/IP checksum sums 64-bit words into two `u128` accumulators (no `unsafe`),
  bit-identical to 0.14's (an equivalence test over lengths 0-2000 at 16 offsets).
- Under window scaling, the socket rounds up from current free space when rounding down
  would move the advertised edge left. Rounding can still retract less than one scale
  unit. A full ring advertises zero, and the accepted window stays within the buffer.
- Fast recovery retransmits the next hole on a partial ACK (NewReno, RFC 6582, careful
  variant; Reno and CUBIC `on_partial_ack`).
- The sender avoids the silly window syndrome (Minshall's variant of Nagle): a sub-MSS
  segment cut by the peer's window is held while an earlier sub-MSS segment is
  unacknowledged.
- Limited Transmit (RFC 3042): the first two duplicate ACKs each release one new segment, so
  small windows still reach the third duplicate ACK and fast retransmit.

Path MTU: `tcp::Socket::reduce_mss` (above).

Tail loss probe, in the manner of RFC 8985 section 7. Next to the retransmission timer runs a probe timeout of two smoothed RTTs, or one plus four times the RTT variance if that is more, plus 10 ms
(plus 200 ms for a delayed ACK when one segment is in flight), restarted by every ACK of
new data and, outside loss recovery, by every segment sent (in recovery each duplicate ACK
lets a new segment out, which would push the probe past a lost retransmission). When it expires, the first unacknowledged
segment is resent. The probe is repeated after twice the wait each time: up to three probes
for one unacknowledged segment where a loss is known (in loss recovery, after a duplicate
ACK or a SACK block above the ACK: the peer holds everything behind the hole, so the probe
is the only segment it can answer), and two where none is (the peer may have answered a
whole flight with one ACK that was lost); the second of those only resends. Towards a peer without SACK fast recovery starts with the probe,
unless a recovery is already running; towards a peer with SACK the probe only resends (see
below).
The retransmission timer keeps running for a lost probe. The probe is armed only when it
expires before the retransmission timeout, so with a `tcp_min_rto` below the probe timeout
the retransmission timer recovers the loss alone. Unlike RFC 8985 the probe
resends the first unacknowledged segment rather than the last and also runs in fast
recovery and after a timeout, where it resends a lost retransmission: the role RACK has in
RFC 8985. A lost probe waits for a retransmission timeout of at least `tcp_min_rto`.

Selective acknowledgment (RFC 2018, RFC 6675). Every socket offers SACK in its SYN, and a
listening socket accepts it when the peer's SYN offers it; SACK is in use only when both
SYNs carry the option, and nothing changes towards a peer without it. With SACK in use:

- The receiver reports up to three out-of-order ranges, on ACKs and on data segments: the
  range holding the segment that triggered the ACK first, then the ranges reported most
  recently. The effective MSS leaves room for the blocks.
- The sender keeps a scoreboard of at most 32 reported ranges. It enters recovery on the
  third duplicate ACK or once the oldest hole counts as lost (three SACKed ranges or more
  than two MSS of SACKed bytes above it), cuts the window once and then bounds what it
  sends by the pipe estimate (bytes in flight that are neither SACKed nor lost) instead of
  the flight size: lost holes first, then new data, then the remaining holes, and once per
  recovery a rescue retransmission. Several holes are repaired per round trip. Recovery
  ends when the ACK reaches the highest sequence number sent at its start.
- Proportional rate reduction (RFC 9937) spreads the reduced window over the ACKs of the
  recovery instead of sending `cwnd - pipe` at once: proportionally to the data delivered
  while pipe exceeds the threshold, and below it up to the threshold, one more segment per
  ACK that only advances SND.UNA.
- New data in recovery passes the same Nagle and silly window checks as outside it, and a
  FIN after the last octet is sent as new data in recovery.
- The recovery keeps an undo record of its retransmissions, an unresolved loss probe
  included. Once duplicate reports (RFC 2883) cover every one of them, the window cut is
  taken back and the recovery ends. Each undo lengthens a reordering wait: a later loss
  signal from the scoreboard waits a quarter of the smoothed RTT per undo, at most one
  RTT, for an ACK that advances SND.UNA, and recovery starts only if the signal still
  holds when the wait expires.
- A retransmission timeout or an MSS reduction clears the scoreboard; reported ranges are
  advisory, and data is released only by the cumulative ACK.
- Pacing defers to the scoreboard: sends in recovery are not paced and do not move the
  pacing deadline, and the deadline from before the recovery applies again after it.

Late and overtaken segments. A segment that is late (a link that holds packets, a delay that
grew after the first RTT samples) or overtaken (jitter) looks like a lost one to the probe
and to three duplicate ACKs. The stack tells them apart:

- The receiver answers a segment that lies wholly below RCV.NXT with an ACK whose first
  SACK block names it (a duplicate report, RFC 2883), and keeps up to 256 out-of-order
  ranges (`assembler-max-segment-count-256`, 4 KiB per socket) so that reordering does not
  make it drop data.
- A probe outside of loss recovery, towards a peer with SACK, leaves the window alone until
  its loss shows: a SACK block above the next ACK, an ACK of data sent after the probe
  with no report of the probe before it, or no report by the time one was due (twice the
  delay from the arming of the probe timeout to the ACK after the probe, plus 10 ms). Then
  the window is cut, and with segments from before the probe outstanding fast recovery
  starts. A report of the probe as a duplicate settles that nothing was lost; so does an
  ACK past the probed segment when the peer never reported a hole.
- The ACKs after a probe are RTT samples: the first one from the probe (never too long),
  or from the arming of the probe timeout once the probe is known to be needless, and an
  ACK past the probed segment from the arming, since it answers a segment sent once and by
  then. Retransmissions suppress every other sample (Karn's rule), and without these an
  estimate below the path's delay never grew: every flight was probed again.
- The sender counts the retransmissions since a fast retransmit. Once the peer has
  reported as many duplicates, none was needed: the congestion window and threshold from
  before the cut are restored (RFC 9438 4.9) and fast recovery ends. A further fast
  retransmit while the last retransmission is younger than the retransmission timeout
  joins the count, and the cuts are restored together or not at all. A retransmission
  timeout is never taken back.
- After a fast retransmit that was taken back, the third duplicate ACK waits a quarter of
  the smoothed RTT (one more quarter per further one, up to the whole) for an ACK of new
  data before it starts the next.
- Slow start counts the octets an ACK covers (RFC 3465), up to the threshold, so ACKs that
  arrive in clumps or cover many segments do not slow it.
- A FIN that arrives ahead of missing data is kept and applied when the data is complete.

The engine's `DROP_SINK_FULL` is ordinary loss to TCP: a decrypted segment the engine drops
at the full sink is never acknowledged, the retransmission timer stays armed and smoltcp
resends it.

### Transparent mode

With `NetStackConfig::transparent: Some(TransparentConfig)` the stack is the endpoint for TCP
and UDP addressed to any destination inside `TransparentConfig::prefixes`, not only to its
own `addresses`.

- **Destinations.** `prefixes` lists addresses with prefix lengths of either family; an
  empty list means every address of both families. A prefix length longer than the family
  allows is clamped to 32 or 128 and host bits are ignored. A packet to a destination that
  is neither one of the stack's addresses nor inside a prefix is dropped and counted in
  `no_address`, as without transparent mode, and also in `rejected_prefix`. Which
  destinations reach the stack at all is decided in front of it: the peers' allowed IPs,
  `PeerConfig::inbound_destinations`, the ACL or a `Splitter`. The stack only terminates
  what the engine delivers.
- **Addresses of a connection.** On an accepted `TcpConnection` or `UdpFlow`,
  `local_addr()` is the original destination (the address the peer dialed) and
  `peer_addr()` the source. The stack sources SYN-ACKs, data, RSTs and UDP replies from the
  original destination, so the peer sees answers from the address it dialed.
- **Shared bounds.** Every bound of the stack applies to all addresses together: the
  listener pool (per destination port and in total), `max_udp_flows`, the accept queue and
  every other queue. Fragments to in-prefix destinations are reassembled within the same
  `reassembly` bounds, ICMP Fragmentation Needed / Packet Too Big is matched by the quoted
  tuple alone, and `owns` treats in-prefix destinations as the stack's (`Listener` for a bare
  SYN or datagram). `connect_tcp`, `connect_udp` and `bind_udp` still require one of the
  stack's own `addresses`.

#### Connection limit and counters

`TransparentConfig::max_connections` bounds the TCP connections the stack holds at once
(accepted, mid handshake, or opened with `connect_tcp`, until released), like
`NetStackConfig::max_connections`, which applies to every stack; with both set the lower
one applies. At the limit, the
bare SYN of a new connection is answered with a RST from its original destination and
counted in `rejected_connection_limit`; a retransmitted SYN of a handshake in progress is not
a new connection. Under `Admission::Decide` the limit is checked when the SYN arrives and
again when the connection is accepted. Default `None`: no limit beyond the listener pool and
the accept queue.

Under `Admission::Immediate` a transparent stack counts every new connection and flow in
`accepted`; `rejected_prefix` counts per packet (also in `no_address`). The other admission
counters are under [Admission](#admission).

#### Flow events

`TransparentConfig::events: Some(FlowEventsConfig)` opts in to admission events: one
`FlowEvent` per increment of `accepted` or of a `rejected_` counter, on
`NetStackHandle::flow_events`. An event carries `at` (read from the tokio clock), the IP
`protocol`, `src` (the peer), `dst` (the original destination; ports are 0 for a packet
without readable ports), `allow` and a `FlowEventReason` (`Admitted`, `Hook`, `Timeout`,
`TableFull`, `ConnectionLimit`, `Prefix`). Prefix rejections emit per packet.

- **Bounded.** `capacity` events are buffered for the receiver (default 1024; 0 is taken
  as 1).
- **Rate limited.** A token bucket of `burst` tokens (default 1000) refilled at `rate`
  events per second (default 1000) limits emission; the bucket starts full, `rate` 0 never
  refills it and `burst` 0 emits nothing.
- **Lossy.** The driver never waits on the channel: an event beyond the bucket, finding the
  buffer full or the receiver gone is dropped and counted in `events_dropped`; delivered
  events are counted in `events_emitted`.
- `flow_events` hands its events to the first call only; later calls, and every call
  without events configured, return a stream that ends at once. The stream ends when the
  stack stops; once it is dropped every event is counted as dropped.

Off (`events: None`, the default) there is no channel and the cost is one `Option` check on
the admission and rejection paths; established traffic pays nothing.

#### Cost

Without transparent mode (the default) a bare SYN, a new UDP flow and a packet to a foreign
address each take one `Option` check; established connections and flows pay nothing. In
transparent mode, the prefix check is a scan of the configured prefixes for packets not
addressed to the stack's own addresses. A pending entry costs the held packet and a few
words; expiry rides on the driver's timer, with no task per entry. `nsplane-e2e`
`netstack_transparent` covers Immediate admission for both families, Decide accept and
reject (RST and ICMP / `ICMPv6` port unreachable observed at the client) and the
`no_address` drops without transparent mode.

### Admission

`NetStackConfig::admission` decides how a new TCP connection (a bare SYN) or UDP flow (its
first datagram) is admitted, on every stack: to the stack's own addresses, and on a
transparent stack to every in-prefix destination too.

- `Admission::Immediate` (default): accepted on arrival.
- `Admission::Decide { timeout, max_pending }`: the SYN or first datagram is held in a
  pending table and offered on `NetStackHandle::incoming_pending` as a `PendingFlow` with
  its `protocol()`, `peer_addr()` (the source), `local_addr()` (the destination the peer
  dialed) and `control()` (see [Control from the first input](#control-from-the-first-input)).
  `accept()` admits it: the stack answers the held SYN with SYN-ACK (the connection arrives
  on `incoming_tcp` once established) or opens the flow with the held datagram on
  `incoming_udp`, and counts it in `accepted`. `reject()`, or dropping the item, rejects it
  (`rejected_hook`). Decisions take effect on the next driver turn and never wait; a
  decision after the timeout, after a revoke or after the stack stopped does nothing.
  - No decision within `timeout`: rejected, counted in `rejected_timeout`.
  - `max_pending` entries held, or `max_pending` items not taken from `incoming_pending`:
    a new connection or flow is rejected at once, counted in `rejected_table_full`.
  - While a connection is held, its retransmitted SYNs are absorbed. While a flow is held,
    its further datagrams are dropped and counted in `udp_queue_full`: a held flow queues
    its first datagram only. An accepted flow opens in the flow table with its held
    datagram.
  - `incoming_pending` hands its items to the first call only (on any clone of the handle);
    later calls, and every call without `Decide`, return a stream that ends at once. The
    stream ends when the stack stops.

A rejected TCP connection is answered with a RST and a rejected UDP flow with an ICMP port
unreachable (type 3 code 3) or `ICMPv6` port unreachable (type 1 code 4) quoting the
datagram, both sourced from the destination the peer dialed (on a stack without
`transparent`, one of its own addresses), so the peer sees a refused connection or an
unreachable port at the address it dialed. Without `transparent` there is no connection
limit beyond the listener pool and the accept queue.

`NetStackStats` carries the outcome: `pending` (a gauge: connections and flows held now),
`accepted`, `rejected_hook`, `rejected_timeout`, `rejected_table_full` and, on a transparent
stack, `rejected_connection_limit`. Each held connection or flow leaves `pending` accepted,
counted in exactly one `rejected_` field, or revoked (counted nowhere). An accepted SYN may
still be refused by the listener pool (`syn_refused`) or fail its handshake
(`handshake_failed`), and an accepted datagram may meet the flow limit or a full accept
queue.

### Per-flow control and retirement

Every `TcpConnection`, `UdpFlow` (shared with its `UdpReply` clones) and `UdpSocket` gets
one `FlowState` when the driver creates it, and `control()` hands out a `FlowControl` on
it: valid after the data handles moved, were aborted, dropped or released.

- `FlowControl::revoke` flips the flow's revoked bit, clears its TCP stream buffers, wakes
  its blocked reads, writes and sends, and queues the flow for the driver; it never waits
  and sends nothing (no FIN, no RST: the peer times out or gets the stateless RST on its
  next segment). From then on every data handle fails with `ConnectionAborted`
  (`UdpFlow::recv` returns `None`). Repeated calls share the first call's outcome.
- The driver takes the revocations at the start of its next turn and in that turn removes
  the flow's socket (without an RST, also from the aborting list) or its queue entry,
  replaces the flow's packets in the egress backlog by empty placeholders, fences those
  possibly in the egress queue, and bars the flow's tuple in the reassembler if it holds
  fragments. Nothing in it waits for the peer, TIME-WAIT, an RST or egress room.
- Egress positions identify output without a per-packet tag for TCP: the driver counts
  packets it moves into the egress queue, `NetStackSource` counts packets it takes, and a
  TCP flow owns the tuple's packets in `[start, end)`. UDP datagrams are marked with their
  flow. The source drops placeholders (they keep later positions intact), packets of a
  fenced TCP window and fenced UDP positions; none of them reaches the engine, none counts
  in `NetStackStats`. Everything dropped for a revoked flow counts in
  `NetStackHandle::retired_drops`.
- `RetirementReceipt` reports `Retired` (state removed, queued output dropped), `Failed`
  (state removed, but a bound below was full, so output in the egress queue or a held
  fragment may still leave) or `Unknown` (the driver stopped first, or had stopped: a stopped
  stack never claims a retirement). `wait` is cancellation-safe and repeatable.
- Proof boundary: the stack only. A packet `NetStackSource::recv` already returned belongs
  to the engine and is not covered.
- `FlowControl::bind_context(domain)` labels the flow once with an opaque `FlowContext`:
  the caller's domain and an instance from a process-wide counter that never repeats (and
  refuses with `QuotaExceeded` when used up). The stack never reads it; a same-tuple
  re-open is a new flow with a new state, new queues and a new instance.

Bounds of the retirement state; a full table fails the revoke (`Failed`) after the flow's
own state is removed, it never grows past its bound:

| State | Bound | When full |
| --- | --- | --- |
| UDP marks (flow of each queued datagram) | the backlog (256) plus `egress_capacity`, pruned every turn | cannot fill: a mark exists only with its datagram's queue slot |
| UDP fence positions | `egress_capacity` per fence (positions in the egress queue only) | n/a |
| Fences (TCP windows and UDP position lists) | 1024 per stack, dropped once the source passed them | `Failed` |
| Reassembly barriers | `ReassemblyConfig::max_datagrams`, each for one reassembly timeout | `Failed` |

Without a revoke the per-packet cost is one relaxed load per driver turn, a position
counter on each side of the egress queue, one atomic load per packet in the source while
no fence exists, and an `Arc` clone per UDP datagram sent (measured by the `send_stream`
and `netstack_udp_send` benches, see [Performance](../performance.md#netstack)).
The unit tests `src/stack/tests/flow_control.rs`, `flow_context.rs` and `flow_bounds.rs`
and `nsplane-e2e`'s `tests/netstack_flow_retirement.rs` cover the outcomes, the bounds and
same-tuple re-opens.

### Control from the first input

Under `Admission::Decide` a connection's or flow's lifetime gets its `FlowState` when the
driver holds its first input, not when the handle is created. `PendingFlow::control`
returns its `FlowControl`, and the `TcpConnection` or `UdpFlow` handed out later carries the
same control: a `FlowContext` bound on the pending control stays on the handle, and a
revoke through either is one revoke. The driver binds the lifetime's target once: held (the
tuple), then the listener socket that takes the accepted SYN, or the flow entry.

- **Delivery receipt.** `FlowControl::delivery` returns a `DeliveryReceipt` (`outcome`, a
  cancellation-safe `wait`). Each lifetime has exactly one `DeliveryOutcome`, fixed by one
  compare-and-swap: `Delivered` when the `incoming_tcp` / `incoming_udp` stream takes the
  handle, or `NotDelivered(Undelivered)` at the first event that ends the lifetime before.
  A stream that finds a handle whose lifetime ended skips it, so it never returns it.
  Handles admitted with `Immediate` and those the application opens (`connect_tcp`,
  `bind_udp`, `connect_udp`) report `Delivered` from the start.

| `Undelivered` | When | Counter |
| --- | --- | --- |
| `Rejected` | `reject()`, or the item dropped | `rejected_hook` |
| `TimedOut` | no decision within `timeout` | `rejected_timeout` |
| `ConnectionLimit` | `max_connections` reached at the accept | `rejected_connection_limit` |
| `NoListener` | the accepted SYN found no listener socket (`listener_pool`) | `syn_refused` |
| `HandshakeFailed` | the socket in SYN-RECEIVED was reset, or the connection closed before the stack took it | `handshake_failed` |
| `AcceptQueueFull` | `incoming_tcp` / `incoming_udp` full (without `accept_backpressure` for TCP) | `tcp_not_accepted` / `udp_not_accepted` |
| `AcceptQueueGone` | the stream was dropped: before the hand-out, or with the handle in its queue | `tcp_not_accepted` / `udp_not_accepted` before the hand-out |
| `FlowLimit` | `max_udp_flows` reached at the accept | `udp_flow_limit` |
| `Revoked` | `FlowControl::revoke` before the hand-out | none |
| `Stopped` | the stack stopped first | none |

- **Revoke before the hand-out.** The driver turn that observes the revoke retires the
  lifetime at its stage and sends nothing: the pending entry (no RST or port unreachable; a
  decision on the item afterwards does nothing); an accepted SYN not in smoltcp yet; the
  listener socket in SYN-RECEIVED, released without an RST, with its SYN-ACK dropped from
  the backlog or fenced in the egress queue from the egress position the socket took the
  SYN at; the established connection waiting for `incoming_tcp`; the flow entry with its
  queued datagrams; and a reassembly barrier as for any revoke. `RetirementOutcome` keeps
  its meaning: `Retired` when the stack holds nothing of the lifetime, `Failed` when a
  bounded table is full, `Unknown` when the stack stopped. A lifetime that already ended
  undelivered holds nothing and retires at once; an answer already sent (the RST or port
  unreachable of a rejection) is not withdrawn. A later SYN or datagram on the tuple is a
  new lifetime.
- **Refusals** are those of every control: `bind_context` on a revoked lifetime, a second
  bind, exhausted instances. `NetStackSource::tcp_egress_drained` rejects a lifetime that
  has no connection yet (`InvalidInput`).
- **Bounds.** The stack tracks the lifetimes whose delivery is open to end them when it
  stops: a list pruned of decided ones whenever it doubles, so at most twice the open ones
  (the pending table, the listener pool, the waiting connections and the accept queues
  bound those).
- **Cost.** `Immediate` keeps its path: no state before the hand-out, one load per handle
  taken from a stream. Under `Decide` the `FlowState` is allocated at the hold instead of
  at adoption, plus one compare-and-swap per hand-out and one stage check per item the
  streams take.

The unit tests `src/stack/tests/first_input.rs` cover a revoke at every stage, every
`Undelivered` reason, a revoke racing the hand-out on a multi-thread runtime, ordinary stacks
deciding, and same-tuple lifetimes; `nsplane-e2e`'s `tests/netstack_first_input.rs` revokes
TCP and UDP lifetimes at each stage between two engines while an accepted one echoes.

### Ingress labels

The tag of a packet sent into `NetStackSink` (`PacketBuf::tag`) is its ingress label. The
consumer sets it on its side of the sink after its own classification (or in an inbound
`PacketFilter`), and it moves with the packet through the consumer's queue and the sink
into the driver. Labels apply to every stack, with or without `Admission` and transparent
mode.

- **A lifetime takes the label of its first input**: a TCP connection the label of its
  bare SYN, a UDP flow from `incoming_udp` the label of its first datagram, a lifetime
  held under `Admission::Decide` the label of the held SYN or datagram.
  `TcpConnection::ingress_label`, `UdpFlow::ingress_label` and `PendingFlow::ingress_label`
  return it. `None` is a label of its own, never a wildcard. Connections the application
  opens with `connect_tcp` and sockets from `bind_udp` have no label and their input is
  not checked. Connected UDP compares its label, including `None`, with every datagram.
  The labeled active APIs below bind a label before the first send (no `recv_labeled`).
- **Mismatches are dropped** and counted in `label_mismatch`: a TCP segment, a
  retransmitted SYN or a handshake ACK of an accepted connection with another label; a
  datagram of a flow with another label; a further SYN or datagram of a held lifetime with
  another label (a retransmitted SYN with the same label is absorbed, a datagram
  with the same label counts in `udp_queue_full`); a datagram reassembled from fragments
  whose labels differ (`Reassembler::push_tagged` reports `Mixed`; a tag and none differ).
  A reassembled datagram whose fragments share a label carries it.
- **ICMP errors**: an unlabeled Fragmentation Needed or Packet Too Big applies to a labeled
  connection (routers send them, and a consumer cannot attribute them without the quote);
  one with a label that quotes a connection of another label is ignored and counted in
  `label_mismatch`.
- **Where the label lives.** A bare SYN's label is recorded per tuple before it goes into
  smoltcp; the poll's tracking of listener sockets binds it to the socket that took the SYN
  (a SYN no socket took is forgotten with that poll), and adoption gives it to the
  connection's `FlowState`. The tuple's entry stays until the socket is released, and
  segments are checked against it before they go into smoltcp. A UDP flow's label is on its
  `FlowState` and compared on the flow lookup each datagram makes anyway. Output looks up
  only labeled TCP lifetimes: the device's table has no entry for an unlabeled one.
- **Cost.** An unlabeled stack (no labeled connection, no tombstone, no queued input of a
  revoked label) keeps its per-packet path: one tag check per packet and one compare per
  flow datagram; each inbound connection costs one table entry from its SYN to its
  release. While a labeled connection exists, each TCP segment pays a read of its
  addresses and ports and a probe of a 64-slot cache of recent tuples; a miss (the first
  segment of a connection after the table changed, or a slot shared with another
  connection) looks the tuple up in the table, which stays keyed with the standard
  hasher. Measured in
  [Performance](../performance.md#netstack-ingress-labels).

`NetStackHandle::revoke_label(label)` returns a `RetirementReceipt` and never waits. The
driver turn that takes the call:

- records the label's tombstone (see below);
- holds back the label's input still in the ingress queue: every packet sent into the sink
  before the call (and those after it up to that turn) is dropped as the driver takes it,
  counted in `retired_drops`; one entry per label in a table of ingress positions;
- discards the reassembler's incomplete datagrams holding a fragment with the label
  (`Reassembler::discard_tagged`); later fragments of such a datagram start a new one that
  cannot complete;
- retires every lifetime with the label at its stage, as `FlowControl::revoke` does, and
  revokes its control: the held entry (`Pending`), a listener socket in SYN-RECEIVED (its
  SYN-ACK dropped or fenced), the connection waiting for `incoming_tcp`, the connection or
  flow in an accept queue (never handed out, also under `Immediate`), and handles in the
  application's hands (reads fail with `ConnectionAborted`, `UdpFlow::recv` returns
  `None`). Each such lifetime's own receipts report its retirement. A lifetime revoked on
  its own before is left to its own revoke.

| Outcome | Meaning |
| --- | --- |
| `Retired` | nothing of the label is delivered from then on, and no output of its lifetimes leaves the stack |
| `Failed` | a bounded table was full (ingress positions, egress fences). Every lifetime found was still retired and its handles revoked; what failed is a fence, so input or output queued before the call may still pass. The call is idempotent: a later call scans again, records the fences that did not fit and reports `Retired` once they do. Keep the lifetime's owner withdrawn until a call reports `Retired`. |
| `Unknown` | the stack stopped before, or had stopped |

- **Tombstones.** Input with a revoked label that reaches the driver after the call is
  dropped and counted in `label_revoked`, and it never opens a new lifetime while the
  stack holds the label's tombstone. `NetStackConfig::max_revoked_labels` (default 65 536)
  bounds the tombstones; beyond it the oldest is forgotten. The consumer contract stands:
  labels of revoked lifetimes are never reused, and the consumer cancels its own queued
  input of a label before revoking it; the tombstone is a safety net.
- **The same tuple after `Retired`** opens a fresh lifetime with its new label: a datagram
  on a retired flow's tuple opens a new flow, a SYN on a retired connection's tuple a new
  connection through the listener pool (the old connection's segments get the stack's
  stateless RST, as after any revoke).

The unit tests `src/stack/tests/labels.rs` and `revoke_label.rs` cover every rule on an
ordinary stack and on a transparent one with `Immediate` and `Decide`, the node's two
reproduced cases (a partial datagram completed after a listener replacement; queued
complete input, a new resource and an identical reinstall), each stage of `revoke_label`,
`Failed` with a full table and a later `Retired`, tombstones and their bound;
`nsplane-e2e`'s `tests/netstack_ingress_labels.rs` replaces a labeled incarnation between
two engines while a new connection echoes.

### Active connection and output labels

`connect_tcp_labeled` and `connect_tcp_from_labeled` fix the label before the first SYN.
`connect_udp_labeled` and `connect_udp_from_labeled` do the same for a connected UDP
socket before its first send. The label must match subsequent input; a retained
revocation tombstone refuses a new connect with `ConnectionAborted`.
`UdpSocket::ingress_label` and `UdpReply::ingress_label` expose the immutable label.

These lifetimes use the same registry and retirement receipts as inbound lifetimes.
`revoke_label` also cancels a labeled TCP connect still waiting for its handshake.
TCP segments, UDP sends and admission rejection replies carry the lifetime label when
created, before entering output queues. Reusing a tuple cannot relabel queued output.
A bounded label fence also covers queued stateless replies; a full fence table reports
`Failed`, and a later call retries without reviving data handles. Packets already returned
by `NetStackSource` remain outside the retirement proof.

The additional behavior tests are `src/stack/tests/ingress_labels.rs` and
`nsplane-e2e/tests/netstack_labels.rs`. The latter exercises real encrypted engines over
an in-process channel; it is not a deployment or service acceptance test. Performance
measurements above describe the released ingress-only implementation, not this extension.

### Graceful TCP egress drain

`TcpConnection::terminated` reports socket release. The final TCP ACK can still be
queued in the driver or `NetStackSource` at that point. Before revoking a gracefully
closed flow, keep receiving and forwarding packets until
`NetStackSource::tcp_egress_drained(&control)` returns true. Finish each external send
before checking the barrier; it does not cover a packet already returned by `recv`.
The query rejects another stack's control, non-TCP flows, revoked flows and lifetimes held
under `Admission::Decide` that have no connection yet. It does
not establish peer application completion or remote cleanup.

### Tests

- `tests/netstack_lossy.rs` (`nsplane-e2e`): 8 MiB complete intact at 1 % loss within 15 s
  next to a loss-free reference; `bulk_tcp_with_heavy_loss`, 8 MiB at 3 % loss within 5 s;
  `parallel_echo_*`, eight 1 MiB echoes through 256-packet engine queues, without loss and
  at 2 % loss. Its ignored `throughput` prints the lossy-link table of
  [Performance](../performance.md#netstack).
- `tests/netstack_multistream.rs`: its ignored `streams_throughput` asserts that four
  parallel streams move at least 0.8x the one-stream aggregate.
- `tests/netstack_buffers.rs` and `tests/netstack_stream.rs`: socket-buffer and
  single-stream throughput runs (ignored by default).
- `benches/send_stream.rs` (`nsplane-netstack`): the sender alone, two stacks back to back in
  process, TCP (`netstack_send`, `netstack_send_1cpu`) and connected UDP
  (`netstack_udp_send`, `netstack_udp_send_1cpu`), and UDP to flows from `incoming_udp`
  (`netstack_udp_flow_send`, `netstack_udp_flow_send_1cpu`); every case also with the
  receiver's input labeled (`_labeled`).

## Configuration and defaults

`NetStackConfig`, `TransparentConfig`, `FlowEventsConfig` and `NetStackStats` are
`#[non_exhaustive]`: build a configuration from `NetStackConfig::new` or
`Default::default()` and assign the fields to change, and compare statistics against a
default value with the expected fields assigned. `PendingProtocol` is `#[non_exhaustive]`
too: a `match` on it outside the crate needs a wildcard arm.

| Feature | How to enable | Default | Cost when not enabled |
|---|---|---|---|
| User-space TCP/IP stack | `NetStack::new(NetStackConfig)`, `NetStack::split` as the builder's source and sink | not used | none: the crate is not a dependency of `nsplane` or `nsplane-tun` |
| Stack reassembly | `NetStackConfig::reassembly = Some(ReassemblyConfig::default())` (64 datagrams, 30 s, 65 535 bytes) | off: fragments are dropped (`unsupported`) | one `Option` check per ingress packet; no reassembler is allocated |
| TCP socket buffers | `NetStackConfig::tcp_rx_buffer` / `tcp_tx_buffer = Some(bytes)`, clamped to `mtu - 40 ..= 65535 << 14` | `None`: `(mtu - 40) * 512` bytes each | none: the sizes are resolved once when the stack is created |
| TCP send pacing | `NetStackConfig::tcp_send_pacing = true` | `false` with fixed buffers | Spaces new data using the measured RTT and congestion window. Auto-tuning always enables pacing. |
| TCP window auto-tuning | `NetStackConfig::tcp_auto_tune = Some(TcpAutoTune::new(shared_budget)?)` | `None` | Rings allocate at start and grow on demand within the shared budget and optional stack cap. Use `tcp_buffer_bytes` to observe ring memory. |
| TCP RTO bounds | `NetStackConfig::tcp_min_rto` / `tcp_initial_rto = Duration`, whole milliseconds clamped to `1 ms ..= 60 s` | 1 s each (smoltcp's) | none: two setter calls per socket created |
| TCP peer timeout | `NetStackConfig::tcp_peer_timeout = Some(duration)`, clamped to 2 minutes..=1 year, or `None` | 5 minutes, a probe after each quiet minute | a probe and its ACK per fifth of the timeout on a quiet connection |
| TCP idle timeout | `NetStackConfig::tcp_idle_timeout = Some(duration)`, clamped to 1 ms..=1 year | `None`: a quiet connection of a live peer stays | one compare per bridge pass |
| TCP connect timeout | `NetStackConfig::tcp_connect_timeout = duration`, clamped to 1 ms..=1 year | 20 s | none |
| Oversize IPv4 UDP sends | `NetStackConfig::udp_allow_fragmentation = true`, with `EngineBuilder::fragmenter` on the stack's engine | off: a packet above the MTU fails with `InvalidInput` | one length comparison per send |
| TCP abort | `TcpConnection::abort` instead of dropping the connection | drop closes with a FIN | one state compare under the connection's lock and two empty-`Vec` takes per driver turn |
| Fragment discard | `NetStackHandle::discard_fragments(src, dst, protocol, id)` when a flow's admission is revoked; needs `NetStackConfig::reassembly` | not called | none without reassembly; with it one atomic load per ingress packet while nothing is discarded, no lock |
| Later-fragment ownership | on with `NetStackConfig::reassembly`; `owns` reports a datagram's later fragments as its first fragment's `Flow` | off without reassembly (fragments are `None`) | none without reassembly; with it only fragment classification in `owns` takes the memory's lock |
| Transparent termination | `NetStackConfig::transparent = Some(transparent)` with `transparent.prefixes` assigned on `TransparentConfig::default()` | `None`: the stack terminates its own addresses only | one `Option` check per bare SYN, new UDP flow and packet to a foreign address |
| Per-flow admission | `NetStackConfig::admission = Admission::Decide { timeout, max_pending }` (every stack), decisions and controls on `NetStackHandle::incoming_pending` | `Admission::Immediate` | none: one `Option` check per bare SYN |
| Listener pool share | `NetStackConfig::listener_pool_per_source = Some(n)`, for example half of `listener_pool` | `None`: one source may hold the whole pool | one `Option` check per bare SYN |
| TCP connection limit | `NetStackConfig::max_connections = Some(n)` on any stack, `TransparentConfig::max_connections = Some(n)` in transparent mode; the lower one applies | `None`: listener pool and accept queue only | one `Option` check per bare SYN |
| Flow events | `TransparentConfig::events = Some(FlowEventsConfig::default())` (1024 buffered, 1000/s, burst 1000), events on `NetStackHandle::flow_events` | `None`: no channel | one `Option` check on the admission and rejection paths |
| Ingress labels | tag packets before `NetStackSink::send` (`PacketBuf::set_tag`); revoke with `NetStackHandle::revoke_label`; `NetStackConfig::max_revoked_labels` bounds the tombstones | unlabeled: every lifetime has the label `None` | one tag check per ingress packet, one compare per flow datagram, one table entry per inbound connection |
| Connected UDP sockets | `NetStackHandle::connect_udp(remote)` / `connect_udp_from(local, remote)` | not used: `bind_udp` sockets take any remote | one `HashMap::is_empty` per UDP datagram |

## Errors and drop reasons

Everything the stack discards is counted per reason in `NetStackStats` (malformed, foreign
and unsupported packets, refused and deferred SYNs (`syn_refused`, `syn_refused_source`, `syn_deferred`), connections and flows not accepted, full
UDP queues, the flow limit, egress over the backlog, ignored ICMP, reassembly timeouts and
overflows, failed inbound handshakes (`handshake_failed`), the admission outcome: `accepted`
and `rejected_hook`, `rejected_timeout`, `rejected_table_full`, with a connection limit
`rejected_connection_limit`, and in transparent mode `rejected_prefix`; input with another label than its lifetime's in `label_mismatch`, input of a revoked label in `label_revoked`); a lifetime held under `Admission::Decide`
also ends with one `DeliveryOutcome` on its `DeliveryReceipt`;
packets dropped for a revoked flow are counted in `NetStackHandle::retired_drops`. A
connection rejected under `Admission::Decide` reaches the peer as a RST (`connect_tcp` on a peer
stack fails with `ConnectionRefused`), a rejected UDP flow as an ICMP or `ICMPv6` port
unreachable from the original destination. Flow events lost to the token bucket, a full
buffer or a dropped receiver are counted in `events_dropped`. Handle calls fail with `std::io::Error` kinds:
`InvalidInput`, `AddrNotAvailable`, `AddrInUse`, `NotConnected`, `ConnectionAborted` (a
revoked flow) and `BrokenPipe` (the stack stopped).

## Limits and bounds

- Ingress, egress, accept and datagram queues: `NetStackConfig` capacities; `datagram_capacity`
  defaults to 256.
- One driver turn routes up to 256 ingress packets.
- TCP socket buffers: 512 IPv4-sized segments by default, clamped to `mtu - 40 ..= 65535 << 14`.
- Quiet TCP connections: reset once the peer sent nothing for `tcp_peer_timeout` (5 minutes
  by default), and without application bytes for `tcp_idle_timeout` when set. A dropped
  connection without progress is reset after 5 minutes, and a closed one keeps unread bytes
  in its socket for at most 5 minutes after the last byte moved.
- Reassembly and the fragment memories: `ReassemblyConfig` (64 datagrams, 30 s, 65 535 bytes
  by default).
- Pending table of `Admission::Decide`: `max_pending` entries (0 is taken as 1), each held
  for at most `timeout` (at most one day); a held flow queues one datagram. Lifetimes with
  an open delivery: at most twice those the pending table, listener pool, waiting
  connections and accept queues hold.
- Inbound handshakes: `listener_pool` sockets (32 by default) per destination port and in
  total, of which one source holds at most `listener_pool_per_source` when set; a handshake
  without a segment from its peer for 60 s is reset.
- TCP connections: `NetStackConfig::max_connections` and, in transparent mode,
  `TransparentConfig::max_connections`; without them the listener pool and the accept queue
  only. Each connection holds up to `tcp_rx_buffer + tcp_tx_buffer + 2 * stream_buffer`
  bytes (about 1.5 MiB at the defaults).
- Flow events: `FlowEventsConfig::capacity` buffered events (0 is taken as 1) and a token
  bucket of `burst` tokens refilled at `rate` per second.
- Retirement state: the table under [Per-flow control and retirement](#per-flow-control-and-retirement).
- Ingress labels: one TCP table entry per inbound connection from its SYN to its release;
  1024 labels with input in the ingress queue at a revoke (a revoke that needs one more
  reports `Failed`); `max_revoked_labels` tombstones (65 536 by default, about 16 bytes
  each); egress fences of a `Failed` label revoke kept for its next call until the source
  passed them.

## See also

- [Usage guide: a userspace node](../guide.md#8-a-userspace-node-nsplane-netstack) and
  [transparent termination](../guide.md#transparent-termination)
- [nsplane](nsplane.md): the engine and its local-side graph.
- [Performance: netstack](../performance.md#netstack)
