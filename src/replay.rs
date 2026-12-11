//! `.pcap` and `.pcapng` reading, and the embedded samples used by mock mode.

pub const CISCO_CDP: &[u8] = include_bytes!("../assets/samples/cisco_cdp.pcap");
pub const ARUBA_LLDP: &[u8] = include_bytes!("../assets/samples/aruba_lldp.pcap");
pub const JUNIPER_LLDP_TAGGED: &[u8] = include_bytes!("../assets/samples/juniper_lldp_tagged.pcap");

const SECTION_HEADER: [u8; 4] = [0x0A, 0x0D, 0x0D, 0x0A];
const ETHERNET: u16 = 1;

/// One captured Ethernet frame and when it was captured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timed {
    /// Nanoseconds since 1970-01-01 (0 when the file gives no time).
    pub nanos: u64,
    pub data: Vec<u8>,
}

/// Returns the Ethernet frames in a pcap or pcapng file.
pub fn frames(data: &[u8]) -> Result<Vec<Vec<u8>>, &'static str> {
    Ok(timed_frames(data)?.into_iter().map(|t| t.data).collect())
}

/// Returns the Ethernet frames with their capture times.
pub fn timed_frames(data: &[u8]) -> Result<Vec<Timed>, &'static str> {
    if data.starts_with(&SECTION_HEADER) {
        return pcapng(data);
    }
    let header = data.get(..24).ok_or("file is too short to be a pcap")?;
    let little = match header[..4] {
        [0xD4, 0xC3, 0xB2, 0xA1] | [0x4D, 0x3C, 0xB2, 0xA1] => true,
        [0xA1, 0xB2, 0xC3, 0xD4] | [0xA1, 0xB2, 0x3C, 0x4D] => false,
        _ => return Err("not a pcap or pcapng file"),
    };
    // The nanosecond variant of the format has its own magic number.
    let nano = matches!(
        header[..4],
        [0x4D, 0x3C, 0xB2, 0xA1] | [0xA1, 0xB2, 0x3C, 0x4D]
    );
    let u32_at = |bytes: &[u8], at: usize| {
        let b = [bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]];
        if little {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    if u32_at(header, 20) != 1 {
        return Err("only Ethernet captures are supported");
    }
    let mut rest = &data[24..];
    let mut out = Vec::new();
    while rest.len() >= 16 {
        let len = u32_at(rest, 8) as usize;
        let frame = rest[16..].get(..len).ok_or("truncated packet record")?;
        let (secs, fraction) = (u64::from(u32_at(rest, 0)), u64::from(u32_at(rest, 4)));
        let nanos = secs * 1_000_000_000 + if nano { fraction } else { fraction * 1000 };
        out.push(Timed {
            nanos,
            data: frame.to_vec(),
        });
        rest = &rest[16 + len..];
    }
    Ok(out)
}

/// What the pcapng reader keeps for each interface of a section.
struct Interface {
    link: u16,
    snap: u32,
    /// Timestamp units per second (the default is microseconds).
    ticks_per_second: u64,
}

fn pcapng(data: &[u8]) -> Result<Vec<Timed>, &'static str> {
    const BAD: &str = "damaged pcapng file";
    let mut rest = data;
    let mut little = true;
    let mut interfaces: Vec<Interface> = Vec::new();
    let mut out = Vec::new();
    while rest.len() >= 12 {
        // Each section declares its own byte order.
        if rest.starts_with(&SECTION_HEADER) {
            little = match rest[8..12] {
                [0x4D, 0x3C, 0x2B, 0x1A] => true,
                [0x1A, 0x2B, 0x3C, 0x4D] => false,
                _ => return Err(BAD),
            };
            interfaces.clear();
        }
        let word = |bytes: &[u8], at: usize| -> Option<u32> {
            let b: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
            Some(if little {
                u32::from_le_bytes(b)
            } else {
                u32::from_be_bytes(b)
            })
        };
        let half = |bytes: &[u8], at: usize| -> Option<u16> {
            let b: [u8; 2] = bytes.get(at..at.checked_add(2)?)?.try_into().ok()?;
            Some(if little {
                u16::from_le_bytes(b)
            } else {
                u16::from_be_bytes(b)
            })
        };
        let kind = word(rest, 0).ok_or(BAD)?;
        let total = word(rest, 4).ok_or(BAD)? as usize;
        if total < 12 || !total.is_multiple_of(4) || total > rest.len() {
            return Err(BAD);
        }
        let body = &rest[8..total - 4];
        match kind {
            // Interface description.
            1 => {
                let link = half(body, 0).ok_or(BAD)?;
                let snap = word(body, 4).ok_or(BAD)?;
                // Options start after link type, reserved and snap length.
                let mut ticks_per_second = 1_000_000;
                let mut at = 8;
                while let (Some(code), Some(len)) = (half(body, at), half(body, at + 2)) {
                    if code == 0 {
                        break;
                    }
                    if code == 9
                        && len >= 1
                        && let Some(&v) = body.get(at + 4)
                    {
                        // if_tsresol: a power of ten, or of two when the top bit is set.
                        let exponent = u32::from(v & 0x7F).min(18);
                        ticks_per_second = if v & 0x80 == 0 {
                            10u64.pow(exponent)
                        } else {
                            1u64 << exponent.min(62)
                        };
                    }
                    at += 4 + usize::from(len).div_ceil(4) * 4;
                }
                interfaces.push(Interface {
                    link,
                    snap,
                    ticks_per_second,
                });
            }
            // Enhanced packet.
            6 => {
                let interface = interfaces
                    .get(word(body, 0).ok_or(BAD)? as usize)
                    .ok_or(BAD)?;
                let len = word(body, 12).ok_or(BAD)? as usize;
                if interface.link == ETHERNET {
                    let ticks = (u64::from(word(body, 4).ok_or(BAD)?) << 32)
                        | u64::from(word(body, 8).ok_or(BAD)?);
                    let nanos = (u128::from(ticks) * 1_000_000_000
                        / u128::from(interface.ticks_per_second.max(1)))
                        as u64;
                    let frame = body.get(20..).and_then(|b| b.get(..len)).ok_or(BAD)?;
                    out.push(Timed {
                        nanos,
                        data: frame.to_vec(),
                    });
                }
            }
            // Simple packet: always the first interface, no captured length, no time.
            3 => {
                let first = interfaces.first().ok_or(BAD)?;
                if first.link == ETHERNET {
                    let mut len = word(body, 0).ok_or(BAD)? as usize;
                    if first.snap != 0 {
                        len = len.min(first.snap as usize);
                    }
                    let frame = body.get(4..).and_then(|b| b.get(..len)).ok_or(BAD)?;
                    out.push(Timed {
                        nanos: 0,
                        data: frame.to_vec(),
                    });
                }
            }
            _ => {}
        }
        rest = &rest[total..];
    }
    Ok(out)
}

pub const GATEWAY_DHCP_ACK: &[u8] = include_bytes!("../assets/samples/gateway_dhcp_ack.pcap");
pub const GATEWAY_ARP: &[u8] = include_bytes!("../assets/samples/gateway_arp.pcap");

/// DHCP and ARP samples for the segmentation view, all on one adapter.
pub fn segmentation_frames() -> Vec<Vec<u8>> {
    [GATEWAY_DHCP_ACK, GATEWAY_ARP]
        .iter()
        .flat_map(|data| frames(data).unwrap_or_default())
        .collect()
}

pub fn sample_frames() -> Vec<Vec<u8>> {
    [CISCO_CDP, ARUBA_LLDP, JUNIPER_LLDP_TAGGED]
        .iter()
        .flat_map(|data| frames(data).unwrap_or_default())
        .collect()
}
