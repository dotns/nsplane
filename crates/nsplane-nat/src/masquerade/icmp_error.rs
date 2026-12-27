//! The `ICMPv6` errors about the packets of a rewritten flow.

use std::net::Ipv6Addr;

use nsplane_packet::checksum::transport_checksum_v6;
use nsplane_packet::protocol;

use super::{DST_ADDR, ECHO_REQUEST, IPV6_HEADER, Key, SRC_ADDR, addr, be16};
use crate::checksum::{update_ipv6, update_u16, update_udp};

/// Destination Unreachable, Packet Too Big, Time Exceeded and Parameter
/// Problem.
const ERROR_TYPES: std::ops::RangeInclusive<u8> = 1..=4;
/// Offset of the checksum of the error.
const CHECKSUM: usize = IPV6_HEADER + 2;
/// Offset of the quoted packet, after the 8-byte `ICMPv6` header.
const QUOTE: usize = IPV6_HEADER + 8;
/// Offset of the quoted packet's transport header.
const QUOTED_L4: usize = QUOTE + IPV6_HEADER;

/// An `ICMPv6` error that quotes a packet which may be one of a rewritten
/// flow. All offsets are from the start of the error's IPv6 header.
pub(super) struct IcmpError {
    /// The key of the replies of the flow the quoted packet belongs to.
    pub(super) key: Key,
    /// Offset of the quoted source port or Echo identifier.
    token_at: usize,
    /// Offset of the quoted transport checksum, unless the quote ends before
    /// its end.
    checksum_at: Option<usize>,
}

impl IcmpError {
    /// `None` unless `bytes` is an IPv6 packet of the length its header says
    /// that holds one of [`ERROR_TYPES`] without extension headers, is
    /// addressed to the source of the packet it quotes, and quotes a TCP, UDP
    /// or Echo request packet without extension headers at least up to its
    /// ports or identifier.
    pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < QUOTED_L4
            || bytes[0] >> 4 != 6
            || usize::from(be16(bytes, 4)) != bytes.len() - IPV6_HEADER
            || bytes[6] != protocol::ICMPV6
            || !ERROR_TYPES.contains(&bytes[IPV6_HEADER])
            || bytes[QUOTE] >> 4 != 6
        {
            return None;
        }
        let source = addr(bytes, QUOTE + SRC_ADDR);
        if addr(bytes, DST_ADDR) != source {
            return None;
        }
        // The quote may be truncated, or followed by other data.
        let end = bytes
            .len()
            .min(QUOTED_L4 + usize::from(be16(bytes, QUOTE + 4)));
        let l4 = &bytes[QUOTED_L4..end];
        let protocol = bytes[QUOTE + 6];
        let (token, checksum) = match protocol {
            protocol::TCP => (0, 16),
            protocol::UDP => (0, 6),
            protocol::ICMPV6 if l4.starts_with(&[ECHO_REQUEST, 0]) => (4, 2),
            _ => return None,
        };
        // The ports, or the Echo header up to its identifier.
        let named = if protocol == protocol::ICMPV6 { 6 } else { 4 };
        if l4.len() < named {
            return None;
        }
        Some(Self {
            key: Key {
                protocol,
                src: addr(bytes, QUOTE + DST_ADDR),
                src_port: if protocol == protocol::ICMPV6 {
                    0
                } else {
                    be16(l4, 2)
                },
                dst: source,
                dst_port: be16(l4, token),
            },
            token_at: QUOTED_L4 + token,
            checksum_at: (l4.len() >= checksum + 2).then_some(QUOTED_L4 + checksum),
        })
    }

    /// Whether the checksum of the error `bytes` verifies.
    pub(super) fn checksum_valid(bytes: &[u8]) -> bool {
        checksum(bytes) == 0
    }

    /// Writes `address` as the destination of the error and the source of the
    /// quoted packet, and `port` as the quoted source port or identifier, then
    /// fixes the quoted checksum and recomputes that of the error.
    pub(super) fn rewrite(&self, bytes: &mut [u8], address: Ipv6Addr, port: u16) {
        // A quote need not hold the whole packet, so its checksum can only be
        // updated for what changed, which undoes the change of the forward
        // direction.
        if let Some(at) = self.checksum_at {
            let update = |field| {
                let field = update_ipv6(field, self.key.dst, address);
                update_u16(field, self.key.dst_port, port)
            };
            let field = be16(bytes, at);
            let field = if self.key.protocol == protocol::UDP {
                update_udp(field, update)
            } else {
                update(field)
            };
            bytes[at..at + 2].copy_from_slice(&field.to_be_bytes());
        }
        for at in [DST_ADDR, QUOTE + SRC_ADDR] {
            bytes[at..at + 16].copy_from_slice(&address.octets());
        }
        bytes[self.token_at..self.token_at + 2].copy_from_slice(&port.to_be_bytes());
        bytes[CHECKSUM..CHECKSUM + 2].fill(0);
        let checksum = checksum(bytes);
        bytes[CHECKSUM..CHECKSUM + 2].copy_from_slice(&checksum.to_be_bytes());
    }
}

/// The `ICMPv6` checksum over the packet `bytes`, zero when its field is
/// valid.
fn checksum(bytes: &[u8]) -> u16 {
    transport_checksum_v6(
        addr(bytes, SRC_ADDR),
        addr(bytes, DST_ADDR),
        protocol::ICMPV6,
        &bytes[IPV6_HEADER..],
    )
}
