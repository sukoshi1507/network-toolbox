//! Header-only decoding of IPv4 and IPv6 traffic. Input is untrusted: every
//! read is bounds checked, and nothing past the transport header is read, so
//! payload data never reaches the program's data structures.

use crate::parse::{Reader, ethernet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Transport {
    Tcp,
    Udp,
    /// ICMPv4 and ICMPv6.
    Icmp,
    Other,
}

impl Transport {
    pub const ALL: [Transport; 4] = [
        Transport::Tcp,
        Transport::Udp,
        Transport::Icmp,
        Transport::Other,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Transport::Tcp => "TCP",
            Transport::Udp => "UDP",
            Transport::Icmp => "ICMP",
            Transport::Other => "Other",
        }
    }

    pub fn index(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub transport: Transport,
    /// Zero for ICMP, other protocols and non-first fragments.
    pub src_port: u16,
    pub dst_port: u16,
    /// Frame length on the wire, estimated from the IP header, because the
    /// capture keeps only the first bytes of each frame.
    pub bytes: u32,
}

const ETHERNET_HEADER: u32 = 14;
const MAX_EXTENSION_HEADERS: usize = 8;

fn classify(protocol: u8) -> Transport {
    match protocol {
        6 => Transport::Tcp,
        17 => Transport::Udp,
        1 | 58 => Transport::Icmp,
        _ => Transport::Other,
    }
}

fn ports(transport: Transport, l4: &[u8]) -> (u16, u16) {
    if !matches!(transport, Transport::Tcp | Transport::Udp) {
        return (0, 0);
    }
    let mut r = Reader(l4);
    match (r.u16(), r.u16()) {
        (Some(s), Some(d)) => (s, d),
        _ => (0, 0),
    }
}

fn ipv4(payload: &[u8]) -> Option<Packet> {
    let mut r = Reader(payload);
    let version_ihl = r.u8()?;
    if version_ihl >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(version_ihl & 0x0F) * 4;
    r.u8()?; // DSCP and ECN
    let total = r.u16()?;
    r.take(2)?; // identification
    let fragment = r.u16()? & 0x1FFF;
    r.u8()?; // TTL
    let protocol = r.u8()?;
    r.take(2)?; // checksum
    let src = Ipv4Addr::from(r.u32()?);
    let dst = Ipv4Addr::from(r.u32()?);
    if header_len < 20 || u32::from(total) < header_len as u32 {
        return None;
    }
    let transport = classify(protocol);
    let (src_port, dst_port) = if fragment == 0 {
        ports(transport, payload.get(header_len..)?)
    } else {
        (0, 0)
    };
    Some(Packet {
        src: src.into(),
        dst: dst.into(),
        transport,
        src_port,
        dst_port,
        bytes: ETHERNET_HEADER + u32::from(total),
    })
}

fn ipv6(payload: &[u8]) -> Option<Packet> {
    let mut r = Reader(payload);
    if r.u8()? >> 4 != 6 {
        return None;
    }
    r.take(3)?; // traffic class and flow label
    let payload_len = r.u16()?;
    let mut next = r.u8()?;
    r.u8()?; // hop limit
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(r.take(16)?).ok()?);
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(r.take(16)?).ok()?);
    // Skip hop-by-hop, routing and destination options.
    let mut rest = r.0;
    for _ in 0..MAX_EXTENSION_HEADERS {
        if !matches!(next, 0 | 43 | 60) {
            break;
        }
        let following = *rest.first()?;
        let length = (usize::from(*rest.get(1)?) + 1) * 8;
        rest = rest.get(length..)?;
        next = following;
    }
    // A fragment header means the ports may be missing; keep the protocol only.
    let transport = classify(next);
    let (src_port, dst_port) = if next == 44 {
        (0, 0)
    } else {
        ports(transport, rest)
    };
    Some(Packet {
        src: src.into(),
        dst: dst.into(),
        transport: if next == 44 {
            Transport::Other
        } else {
            transport
        },
        src_port,
        dst_port,
        bytes: ETHERNET_HEADER + 40 + u32::from(payload_len),
    })
}

/// Decodes an Ethernet frame that carries IPv4 or IPv6.
pub fn parse(frame: &[u8]) -> Option<Packet> {
    let (_, ethertype, payload) = ethernet(frame)?;
    match ethertype {
        0x0800 => ipv4(payload),
        0x86DD => ipv6(payload),
        _ => None,
    }
}

/// Addresses that stay inside the local network: private, link-local, loopback,
/// multicast and broadcast.
pub fn is_local_network(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_link_local()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || first & 0xFE00 == 0xFC00 // unique local
                || first & 0xFFC0 == 0xFE80 // link-local
        }
    }
}
