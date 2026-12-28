# 20261227-1929-masquerade-icmpv6-errors Masquerade restores the ICMPv6 errors of a rewritten flow

- **status**: completed
- **priority**: P3
- **owner**: roy
- **createdAt**: 2026-12-27 19:29

## Description

`Masquerade::reverse` restored TCP, UDP and Echo replies only. An ICMPv6 error about a
rewritten packet kept the rewritten source as its destination and in its quote, so it never
reached the host that opened the flow: a refused UDP datagram timed out and path MTU
discovery did not work. Reported by a consumer that corrects source addresses with it.

Acceptance: errors of types 1 to 4 about a rewritten UDP, TCP or Echo flow reach the original
source with the quoted packet as that host sent it; errors of unknown flows pass unchanged; a
truncated quote does not panic; the module doc states what is restored.

## ActiveForm

Restoring the ICMPv6 errors of masqueraded flows

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- The flow is found by the quoted packet (`masquerade/icmp_error.rs`), and the error must be
  addressed to the source of that packet.
- The error's own checksum is verified and the route checked as for a reply. The quoted
  checksum is updated incrementally, since the quote may be truncated.
- An error does not refresh its flow and a quoted RST does not close it: an error says nothing
  about the liveness of the flow.
- Not covered: errors a LAN host sends about a restored reply (`forward`) pass unchanged.
