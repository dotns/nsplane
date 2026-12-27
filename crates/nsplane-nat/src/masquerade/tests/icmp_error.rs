//! `ICMPv6` errors that quote a packet of a rewritten flow.

use super::*;

/// A router on the path, the sender of the errors.
const ROUTER: Ipv6Addr = Ipv6Addr::new(0xfd00, 9, 0, 0, 0, 0, 0, 1);
/// Offset of the quoted packet in an error packet.
const QUOTE: usize = 48;
/// Destination Unreachable (port), Packet Too Big (MTU 1280), Time Exceeded
/// and Parameter Problem (pointer 40), as type, code and the second word.
const ERRORS: [(u8, u8, u32); 4] = [(1, 4, 0), (2, 0, 1280), (3, 0, 0), (4, 1, 40)];

/// The error `(type, code, second word)` sent to `to`, quoting `quote`.
fn error_to(to: Ipv6Addr, (kind, code, word): (u8, u8, u32), quote: &[u8]) -> PacketBuf {
    let mut segment = vec![kind, code, 0, 0];
    segment.extend_from_slice(&word.to_be_bytes());
    segment.extend_from_slice(quote);
    ipv6(protocol::ICMPV6, ROUTER, to, segment)
}

fn error(kind: (u8, u8, u32), quote: &[u8]) -> PacketBuf {
    error_to(SOURCE, kind, quote)
}

/// The first packets of a UDP, a TCP and an Echo flow of [`HOST`].
fn originals() -> [PacketBuf; 3] {
    [
        request(REMOTE, HOST_PORT),
        tcp((HOST, HOST_PORT), (REMOTE, 443), SYN),
        echo(HOST, REMOTE, ECHO_REQUEST, 321),
    ]
}

#[test]
fn every_error_type_reaches_the_host_with_the_packet_it_sent() {
    for original in originals() {
        for kind in ERRORS {
            let f = fixture();
            let forwarded = f.forward(original.clone());
            let packet = error(kind, forwarded.as_packet());
            let restored = f.reverse(packet.clone());
            assert_eq!(src(&restored), ROUTER, "the sender is kept");
            assert_eq!(
                restored.as_packet()[40..42],
                packet.as_packet()[40..42],
                "type and code"
            );
            assert_eq!(
                restored.as_packet()[44..QUOTE],
                packet.as_packet()[44..QUOTE],
                "MTU or pointer"
            );
            assert_eq!(&restored.as_packet()[QUOTE..], original.as_packet());
            assert_eq!(f.masquerade.stats().reversed, 1);
        }
    }
}

#[test]
fn a_computed_zero_checksum_is_restored() {
    // Zero in the packet the host sent, then in the rewritten one.
    for (source, port) in [(HOST, HOST_PORT), (SOURCE, FIRST_TOKEN)] {
        for original in zero_cases() {
            let original = zero_for(original, source, REMOTE, port, false);
            let f = fixture();
            let forwarded = f.forward(original.clone());
            let zeroed = if source == HOST {
                &original
            } else {
                &forwarded
            };
            let proto = original.as_packet()[6];
            let field = if proto == protocol::UDP { 0xffff } else { 0 };
            assert_eq!(be16_at(zeroed, 40 + checksum_at(proto)), field);
            let restored = f.reverse(error(ERRORS[0], forwarded.as_packet()));
            assert_eq!(&restored.as_packet()[QUOTE..], original.as_packet());
        }
    }
}

#[test]
fn a_truncated_quote_is_restored_once_it_names_the_flow() {
    for original in originals() {
        // The ports, or the Echo header up to its identifier.
        let named = if original.as_packet()[6] == protocol::ICMPV6 {
            46
        } else {
            44
        };
        let checksum = 40 + checksum_at(original.as_packet()[6]);
        for len in 0..=original.as_packet().len() {
            let f = fixture();
            let forwarded = f.forward(original.clone());
            let packet = error(ERRORS[1], &forwarded.as_packet()[..len]);
            if len < named {
                assert_pass(packet, |p| f.masquerade.reverse(p));
                continue;
            }
            let restored = f.reverse(packet);
            let mut expected = original.as_packet()[..len].to_vec();
            if len == checksum + 1 {
                // Half a checksum field is left as it was quoted.
                expected[checksum] = forwarded.as_packet()[checksum];
            }
            assert_eq!(&restored.as_packet()[QUOTE..], expected, "{len} bytes");
        }
    }
}

#[test]
fn bytes_after_the_quoted_packet_are_kept() {
    let f = fixture();
    let original = request(REMOTE, HOST_PORT);
    let mut quote = f.forward(original.clone()).as_packet().to_vec();
    quote.extend_from_slice(&[0xa5; 13]);
    let restored = f.reverse(error(ERRORS[0], &quote));
    let end = QUOTE + original.as_packet().len();
    assert_eq!(&restored.as_packet()[QUOTE..end], original.as_packet());
    assert_eq!(restored.as_packet()[end..], [0xa5; 13]);
}

#[test]
fn errors_of_unknown_flows_pass() {
    let f = fixture();
    let forwarded = f.forward(request(REMOTE, HOST_PORT));
    let calls = f.calls();
    let reverse = |p: &mut PacketBuf| f.masquerade.reverse(p);
    let unknown = [
        udp((SOURCE, FIRST_TOKEN + 1), (REMOTE, 53)),
        udp((SOURCE, FIRST_TOKEN), (REMOTE, 54)),
        udp((SOURCE, FIRST_TOKEN), (OTHER_REMOTE, 53)),
        tcp((SOURCE, FIRST_TOKEN), (REMOTE, 53), SYN),
        // The packet as the host sent it was never on the wire.
        request(REMOTE, HOST_PORT),
        // A reply of the flow, quoted by an error of the host's side.
        reply(&forwarded),
    ];
    for quote in unknown {
        for kind in ERRORS {
            assert_pass(error(kind, quote.as_packet()), reverse);
        }
    }
    // An error that is not addressed to the source of the packet it quotes.
    assert_pass(
        error_to(OTHER_REMOTE, ERRORS[0], forwarded.as_packet()),
        reverse,
    );
    // Not an `ICMPv6` error with a defined type.
    for kind in [0, 5, 100, 127, 133] {
        assert_pass(error((kind, 0, 0), forwarded.as_packet()), reverse);
    }
    // A quote behind an extension header, and one that is not IPv6.
    assert_pass(
        error(ERRORS[0], with_next_header(&forwarded, 44).as_packet()),
        reverse,
    );
    let mut ipv4 = forwarded.as_packet().to_vec();
    ipv4[0] = 0x45;
    assert_pass(error(ERRORS[0], &ipv4), reverse);
    // An error whose length differs from its IPv6 payload length.
    let mut longer = error(ERRORS[0], forwarded.as_packet()).as_packet().to_vec();
    longer.push(0);
    assert_pass(PacketBuf::from_packet(&longer), reverse);
    assert_eq!(f.calls(), calls, "no route check without a flow");
    // The host's own errors are not rewritten.
    assert_pass(error(ERRORS[0], forwarded.as_packet()), |p| {
        f.masquerade.forward(p)
    });
}

#[test]
fn a_quoted_echo_reply_passes() {
    let f = fixture();
    let forwarded = f.forward(echo(HOST, REMOTE, ECHO_REQUEST, 321));
    let quote = echo(SOURCE, REMOTE, ECHO_REPLY, token(&forwarded));
    assert_pass(error(ERRORS[0], quote.as_packet()), |p| {
        f.masquerade.reverse(p)
    });
}

#[test]
fn a_changed_route_drops_the_error_and_removes_the_flow() {
    for answer in [None, Some(decision(ROUTE + 1))] {
        let f = fixture();
        let forwarded = f.forward(request(REMOTE, HOST_PORT));
        f.answer(answer);
        let packet = error(ERRORS[0], forwarded.as_packet());
        assert_drop(packet.clone(), reasons::ROUTE_CHANGED, |p| {
            f.masquerade.reverse(p)
        });
        assert_eq!(f.masquerade.len(), 0);
        assert_pass(packet, |p| f.masquerade.reverse(p));
    }
}

#[test]
fn a_bad_checksum_drops_the_error_before_the_route_check() {
    let f = fixture();
    let forwarded = f.forward(request(REMOTE, HOST_PORT));
    let calls = f.calls();
    let packet = corrupt(&error(ERRORS[0], forwarded.as_packet()));
    assert_drop(packet.clone(), reasons::BAD_CHECKSUM, |p| {
        f.masquerade.reverse(p)
    });
    assert_eq!((f.calls(), f.masquerade.len()), (calls, 1));

    let f = Fixture::new(MasqueradeConfig {
        verify_checksums: false,
        ..MasqueradeConfig::default()
    });
    f.forward(request(REMOTE, HOST_PORT));
    f.reverse(packet);
}

#[test]
fn an_error_neither_refreshes_nor_closes_its_flow() {
    let f = fixture();
    let forwarded = f.forward(request(REMOTE, HOST_PORT));
    let packet = error(ERRORS[0], forwarded.as_packet());
    f.advance(Duration::from_secs(119));
    f.reverse(packet.clone());
    f.advance(Duration::from_secs(1));
    assert_pass(packet, |p| f.masquerade.reverse(p));
    assert_eq!(f.masquerade.len(), 0);

    // A quoted RST is not a RST of the flow.
    let f = fixture();
    f.forward(tcp((HOST, HOST_PORT), (REMOTE, 443), SYN));
    let rst = tcp((SOURCE, FIRST_TOKEN), (REMOTE, 443), TCP_RST);
    f.reverse(error(ERRORS[0], rst.as_packet()));
    f.advance(Duration::from_secs(31));
    assert_eq!(f.masquerade.len(), 1);
}
