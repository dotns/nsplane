#![forbid(unsafe_code)]

//! IPv4/IPv6 translation and service-publishing NAT packet filters for nsplane.
//!
//! Applications that only speak IPv4 reach IPv6-only peers through explicit
//! address mappings (EAM, RFC 7757). Per peer, with its own IPv6 address
//! `peer6`, the model holds an EAM `eam4 <-> eam6`, an optional second EAM
//! `peer6_eam4 <-> peer6` and an optional local IPv6 rewrite
//! `local6 <-> peer6`. This node's own EAM is `eam4 <-> eam6`, and IPv4 LAN
//! prefixes map to IPv6 prefixes by placing an IPv4 address with the same
//! host part in the low 32 bits (`lan4 <-> lan6`): the address itself for a
//! /96 `lan6`, or one of another network that a /(96 + `lan4` length)
//! `lan6` embeds.
//!
//! - **Translation table** ([`TranslationTable`]): the immutable, validated
//!   address model above, with O(1) / O(log n) lookups. Built with
//!   [`TranslationTableBuilder`]; replaced as a whole when the model changes.
//! - **Translator** ([`translate`]): a stateless IPv4 <-> IPv6 translation
//!   filter (RFC 7915 style, including ICMP/ICMPv6 and ICMP error inner
//!   packets) driven by a [`TranslationTable`], as an
//!   `nsplane_core::PacketFilter`.
//! - **Conntrack and port map** ([`conntrack`], [`port_map`]): a bounded
//!   connection table and the DNAT/SNAT filter that publishes local services,
//!   as an `nsplane_core::PacketFilter`.
//! - **NAT64 to a LAN** ([`nat64_lan`]): a stateful NAPT ([`Nat64Lan`])
//!   from IPv6 addresses of a mapped /96 to the IPv4 LAN hosts they embed,
//!   with SNAT ports reserved per flow through [`SnatPorts`]. It is not a
//!   `PacketFilter`: LAN replies are addressed to the SNAT source, which no
//!   peer's allowed IPs contain, so the translation sits on the local side
//!   (`forward` / `reverse` on a `PacketBuf`). On the gateway, wrap the
//!   engine's local side: `EngineBuilder::new(Nat64LanSource::new(tun_source,
//!   nat.clone()), Nat64LanSink::new(tun_sink, nat))` ([`Nat64LanSource`],
//!   [`Nat64LanSink`]). Each IPv6 client's allowed IPs of the gateway peer
//!   must contain the mapped /96, so the client routes it to the gateway;
//!   the gateway's allowed IPs of each client contain the client's IPv6
//!   source as usual.
//! - **Local-side redirect** ([`redirect`]): a per-flow DNAT ([`Redirect`])
//!   of local IPv4 TCP/UDP packets to an endpoint a caller-supplied closure
//!   picks (e.g. a user-space stack), with the reverse SNAT of the replies
//!   to the original destination. Like [`Nat64Lan`], it sits on the local
//!   side (`forward` / `reverse` on a `PacketBuf`).
//! - **Local-side masquerade** ([`masquerade`]): a stateful IPv6 source
//!   NAPT ([`Masquerade`]) of routed LAN ingress to a source and route a
//!   caller-supplied closure picks per flow, with source ports or Echo
//!   identifiers allocated from a range and the reverse restore of the
//!   replies and `ICMPv6` errors. It also sits on the local side.
//! - **Filter order**: the core's filter chain is installed from the wire side
//!   to the local side (inbound in install order, outbound in reverse); the
//!   recommended stack is `[AclFilter, PortMap, Translator]`, so the ACL and
//!   the port map see overlay IPv6 in both directions.
//! - **Allowed IPs**: the core routes local packets and checks the sources of
//!   decrypted packets before the filters run, so each peer's allowed IPs
//!   must contain its `eam4/32`, its `peer6_eam4/32`, the LAN IPv4 prefixes
//!   behind it, its `local6`, `eam6`, `peer6` and the `lan6` prefixes behind
//!   it.
//! - **Buffer room**: a translated IPv4 packet grows by 20 bytes (28 with a
//!   fragment header) inside its buffer. To keep translated packets within
//!   the MTU, install the engine's fragmentation stage
//!   (`nsplane::EngineBuilder::fragmenter`) with
//!   [`Translator::ipv4_translated_predicate`].
//! - **Checksums** ([`checksum`]): RFC 1624 incremental checksum updates for
//!   rewritten words, addresses and pseudo-headers, plus the UDP zero
//!   checksum rule.

pub mod checksum;
pub mod conntrack;
pub mod masquerade;
pub mod nat64_lan;
pub mod port_map;
pub mod redirect;
pub mod table;
pub mod translate;

pub use conntrack::{
    Conntrack, ConntrackConfig, ConntrackError, ConntrackStats, Flow, FlowDirection, FlowMatch,
    TcpState,
};
pub use masquerade::{
    Masquerade, MasqueradeConfig, MasqueradeDecision, MasqueradeStats, MasqueradeVerdict,
};
pub use nat64_lan::{
    DefaultSnatPorts, LanRoute, LanRoutes, Nat64Lan, Nat64LanConfig, Nat64LanError, Nat64LanSink,
    Nat64LanSource, Nat64LanStats, Nat64Verdict, SnatPorts,
};
pub use port_map::{PortMap, PortMapError, PortMapProtocol, PortMapRule};
pub use redirect::{Redirect, RedirectDecision, RedirectStats, RedirectVerdict};
pub use table::{
    LanPrefix, PeerMapping, SelfMapping, TableError, TranslationTable, TranslationTableBuilder,
};
pub use translate::{Translator, TranslatorStats};
