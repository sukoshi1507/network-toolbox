//! Decoding of IPFIX (version 10) and NetFlow v9 export messages. Both send
//! templates first and then data records laid out by a template, so records
//! that arrive before their template cannot be read and are counted.
//!
//! Every length is checked before use: the input comes from the network.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Templates kept; an exporter that sends more is ignored past this.
const MAX_TEMPLATES: usize = 1024;
const MAX_FIELDS: usize = 128;

// Information elements shared by IPFIX and NetFlow v9.
const IN_BYTES: u16 = 1;
const IN_PACKETS: u16 = 2;
const PROTOCOL: u16 = 4;
const SRC_PORT: u16 = 7;
const SRC_V4: u16 = 8;
const DST_PORT: u16 = 11;
const DST_V4: u16 = 12;
const SRC_V6: u16 = 27;
const DST_V6: u16 = 28;
// IPFIX only: totals instead of deltas.
const OCTET_TOTAL: u16 = 85;
const PACKET_TOTAL: u16 = 86;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// IP protocol number (6 TCP, 17 UDP, 1 ICMP).
    pub protocol: u8,
    pub src_port: u16,
    pub dst_port: u16,
    pub bytes: u64,
    pub packets: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    NetFlow9,
    Ipfix,
}

impl Version {
    pub fn label(self) -> &'static str {
        match self {
            Version::NetFlow9 => "NetFlow v9",
            Version::Ipfix => "IPFIX",
        }
    }
}

#[derive(Debug, Default)]
pub struct Decoded {
    pub version: Option<Version>,
    pub flows: Vec<Flow>,
    /// Data records skipped because their template has not been seen.
    pub missing_template: usize,
}

#[derive(Debug, Clone, Copy)]
struct Field {
    element: u16,
    /// `u16::MAX` marks a variable-length field (IPFIX).
    length: u16,
}

type TemplateKey = (IpAddr, u32, u16);

#[derive(Default)]
pub struct Decoder {
    templates: HashMap<TemplateKey, Vec<Field>>,
}

fn be16(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(d.get(at..at + 2)?.try_into().ok()?))
}

fn be32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

/// An unsigned integer of 1 to 8 bytes (exporters may shorten counters).
fn uint(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return None;
    }
    Some(bytes.iter().fold(0u64, |v, &b| (v << 8) | u64::from(b)))
}

impl Decoder {
    pub fn template_count(&self) -> usize {
        self.templates.len()
    }

    /// Decodes one export datagram from `exporter`.
    pub fn decode(&mut self, exporter: IpAddr, data: &[u8]) -> Result<Decoded, &'static str> {
        match be16(data, 0).ok_or("message too short")? {
            9 => self.decode_set_stream(exporter, data, Version::NetFlow9),
            10 => self.decode_set_stream(exporter, data, Version::Ipfix),
            _ => Err("not an IPFIX or NetFlow v9 message"),
        }
    }

    fn decode_set_stream(
        &mut self,
        exporter: IpAddr,
        data: &[u8],
        version: Version,
    ) -> Result<Decoded, &'static str> {
        // v9: 20-byte header, domain ("source id") at 16. IPFIX: 16-byte
        // header, domain at 12, and a total length that bounds the message.
        let (header, domain, end) = match version {
            Version::NetFlow9 => (20, be32(data, 16).ok_or("message too short")?, data.len()),
            Version::Ipfix => {
                let length = usize::from(be16(data, 2).ok_or("message too short")?);
                if length < 16 || length > data.len() {
                    return Err("bad message length");
                }
                (16, be32(data, 12).ok_or("message too short")?, length)
            }
        };
        let (template_set, options_set) = match version {
            Version::NetFlow9 => (0, 1),
            Version::Ipfix => (2, 3),
        };
        let mut out = Decoded {
            version: Some(version),
            ..Decoded::default()
        };
        let mut at = header;
        while at + 4 <= end {
            let id = be16(data, at).ok_or("truncated set")?;
            let length = usize::from(be16(data, at + 2).ok_or("truncated set")?);
            if length < 4 || at + length > end {
                return Err("bad set length");
            }
            let body = &data[at + 4..at + length];
            if id == template_set {
                self.read_templates(exporter, domain, body, version);
            } else if id == options_set {
                // Options templates describe the exporter itself, not flows.
            } else if id >= 256 {
                self.read_data(exporter, domain, id, body, &mut out);
            }
            at += length;
        }
        Ok(out)
    }

    fn read_templates(&mut self, exporter: IpAddr, domain: u32, body: &[u8], version: Version) {
        let mut at = 0;
        while at + 4 <= body.len() {
            let (Some(id), Some(count)) = (be16(body, at), be16(body, at + 2)) else {
                return;
            };
            at += 4;
            let count = usize::from(count);
            if count == 0 || count > MAX_FIELDS {
                return;
            }
            let mut fields = Vec::with_capacity(count);
            for _ in 0..count {
                let (Some(raw), Some(length)) = (be16(body, at), be16(body, at + 2)) else {
                    return;
                };
                at += 4;
                let mut element = raw;
                if version == Version::Ipfix && raw & 0x8000 != 0 {
                    // Enterprise element: skip the enterprise number and keep
                    // the field out of the elements we understand.
                    element = 0;
                    at += 4;
                }
                fields.push(Field { element, length });
            }
            let key = (exporter, domain, id);
            if id >= 256
                && (self.templates.len() < MAX_TEMPLATES || self.templates.contains_key(&key))
            {
                self.templates.insert(key, fields);
            }
        }
    }

    fn read_data(&self, exporter: IpAddr, domain: u32, id: u16, body: &[u8], out: &mut Decoded) {
        let Some(fields) = self.templates.get(&(exporter, domain, id)) else {
            out.missing_template += 1;
            return;
        };
        let mut at = 0;
        // Padding after the last record is shorter than any record.
        while at < body.len() {
            let start = at;
            let mut flow = Partial::default();
            let mut complete = true;
            for field in fields {
                let length = if field.length == u16::MAX {
                    // Variable length: one byte, or 255 then two bytes.
                    let Some(&first) = body.get(at) else {
                        complete = false;
                        break;
                    };
                    at += 1;
                    if first == 255 {
                        let Some(long) = be16(body, at) else {
                            complete = false;
                            break;
                        };
                        at += 2;
                        usize::from(long)
                    } else {
                        usize::from(first)
                    }
                } else {
                    usize::from(field.length)
                };
                let Some(value) = body.get(at..at + length) else {
                    complete = false;
                    break;
                };
                at += length;
                flow.set(field.element, value);
            }
            if !complete {
                break;
            }
            if let Some(f) = flow.finish() {
                out.flows.push(f);
            }
            if at == start {
                break; // a template of zero-length fields would loop forever
            }
        }
    }
}

#[derive(Default)]
struct Partial {
    src: Option<IpAddr>,
    dst: Option<IpAddr>,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    bytes: u64,
    packets: u64,
}

impl Partial {
    fn set(&mut self, element: u16, v: &[u8]) {
        let addr4 = |v: &[u8]| {
            <[u8; 4]>::try_from(v)
                .ok()
                .map(|b| IpAddr::V4(Ipv4Addr::from(b)))
        };
        let addr6 = |v: &[u8]| {
            <[u8; 16]>::try_from(v)
                .ok()
                .map(|b| IpAddr::V6(Ipv6Addr::from(b)))
        };
        match element {
            SRC_V4 => self.src = addr4(v),
            DST_V4 => self.dst = addr4(v),
            SRC_V6 => self.src = addr6(v),
            DST_V6 => self.dst = addr6(v),
            PROTOCOL => self.protocol = uint(v).unwrap_or(0) as u8,
            SRC_PORT => self.src_port = uint(v).unwrap_or(0) as u16,
            DST_PORT => self.dst_port = uint(v).unwrap_or(0) as u16,
            IN_BYTES | OCTET_TOTAL => self.bytes = uint(v).unwrap_or(0),
            IN_PACKETS | PACKET_TOTAL => self.packets = uint(v).unwrap_or(0),
            _ => {}
        }
    }

    fn finish(self) -> Option<Flow> {
        Some(Flow {
            src: self.src?,
            dst: self.dst?,
            protocol: self.protocol,
            src_port: self.src_port,
            dst_port: self.dst_port,
            bytes: self.bytes,
            packets: self.packets,
        })
    }
}
