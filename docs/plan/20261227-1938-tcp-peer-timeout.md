# 20261227-1938-tcp-peer-timeout Keep idle TCP connections whose peer answers

- **status**: completed
- **createdAt**: 2026-12-27 19:38
- **approvedAt**: 2026-12-27 19:38 (granted in the request, which leaves the direction to the implementer)
- **relatedTask**: 20261227-1938-tcp-peer-timeout

## Context

- `Conn::bridge` aborts a connection 5 minutes after the last application byte. ACKs and
  window probes do not count, so a closed window or a quiet session is reset under a live
  peer.
- smoltcp has a keep-alive interval and a timeout counted from the peer's last acceptable
  segment. The timeout fires on a quiet socket without keep-alive too, so the two only work
  together. It moves the socket to Closed after an RST without telling why.
- smoltcp probes a closed window up to 60 s apart, so a timeout near that value would reset
  a live peer.

## Proposal

- `NetStackConfig::tcp_peer_timeout` (default 5 min, `None` off, at least 2 min): reset when
  the peer sends nothing for that long, with a keep-alive probe after each fifth of it.
- `NetStackConfig::tcp_idle_timeout` (default `None`): the former rule, on application bytes.
- `NetStackConfig::tcp_connect_timeout` (default 20 s).
- A connection the application dropped keeps a fixed 5 minute limit without progress,
  counted from the drop, because a live peer that never closes would hold it for good.
- A timeout reads as `TimedOut`, never as the end of the stream.

## Risks

- Behavior change: connections of live peers are no longer bounded in time by default.
  Consumers that rely on it set `tcp_idle_timeout` or `max_connections`.
- Probes are traffic on an idle tunnel, one exchange per minute and connection by default.

## Scope

`crates/nsplane-netstack`, its reference, both guides, the changelogs. Out of scope: the SYN
retransmission schedule, the smoltcp fork, ns.

## Alternatives

- Only a configurable payload limit: leaves the default broken and cannot see a dead peer.
- Separate probe interval and timeout: allows combinations that reset live peers.
