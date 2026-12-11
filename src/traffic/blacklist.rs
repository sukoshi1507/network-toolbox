//! A list of addresses to watch for, loaded from a text file the user picks:
//! one address or CIDR range per line, `#` starts a comment. Nothing is sent
//! anywhere; the list is only compared with the hosts a session sees.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// Entries kept; a file with more is cut and says so.
pub const MAX_ENTRIES: usize = 500_000;

#[derive(Debug, Clone, Default)]
pub struct Blacklist {
    /// Per prefix length (IPv4 as IPv4-mapped, so 96 + the IPv4 prefix), the
    /// masked addresses. Looking an address up costs one probe per length in use.
    by_prefix: HashMap<u8, HashSet<u128>>,
    entries: usize,
}

/// What reading a file gave.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Loaded {
    pub entries: usize,
    /// Lines that were neither empty, a comment, an address nor a range.
    pub skipped: usize,
    /// True when the file held more than `MAX_ENTRIES`.
    pub truncated: bool,
}

fn bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

fn mask(prefix: u8) -> u128 {
    match prefix {
        0 => 0,
        p if p >= 128 => u128::MAX,
        p => u128::MAX << (128 - u32::from(p)),
    }
}

impl Blacklist {
    pub fn parse(text: &str) -> (Blacklist, Loaded) {
        let mut list = Blacklist::default();
        let mut loaded = Loaded::default();
        for line in text.lines() {
            // "192.0.2.0/24  # a comment", or a hosts-style "0.0.0.0 name" is not understood.
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if list.entries >= MAX_ENTRIES {
                loaded.truncated = true;
                break;
            }
            let (address, length) = match line.split_once('/') {
                Some((a, l)) => (a.trim(), Some(l.trim())),
                None => (line, None),
            };
            let Ok(ip) = address.parse::<IpAddr>() else {
                loaded.skipped += 1;
                continue;
            };
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let length = match length {
                None => max,
                Some(l) => match l.parse::<u8>() {
                    Ok(n) if n <= max => n,
                    _ => {
                        loaded.skipped += 1;
                        continue;
                    }
                },
            };
            let prefix = if ip.is_ipv4() { 96 + length } else { length };
            let masked = bits(ip) & mask(prefix);
            if list.by_prefix.entry(prefix).or_default().insert(masked) {
                list.entries += 1;
            }
        }
        loaded.entries = list.entries;
        (list, loaded)
    }

    pub fn len(&self) -> usize {
        self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries == 0
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let address = bits(ip);
        self.by_prefix
            .iter()
            .any(|(prefix, set)| set.contains(&(address & mask(*prefix))))
    }
}
