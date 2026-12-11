//! Running totals for one traffic session. Only counters and header fields are
//! kept; payload bytes are never stored.

use super::packet::{Packet, Transport, is_local_network};
use super::pcapfile::Frame;
use super::process::Owners;
use super::services;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Seconds of throughput history.
pub const SERIES_SECONDS: usize = 120;
/// The longest history a capture file may show, one hour.
pub const MAX_SERIES_SECONDS: usize = 3600;
/// Seconds with traffic remembered across every connection. Past it,
/// connections keep their counters but stop growing a series.
const MAX_SERIES_ENTRIES: usize = 400_000;
/// Bounds memory when something scans or floods: later connections are counted
/// in `dropped_connections` but not listed.
pub const MAX_CONNECTIONS: usize = 4096;
/// Frames kept for the PCAP export, oldest dropped first.
pub const MAX_FRAMES: usize = 20_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnKey {
    pub remote: IpAddr,
    pub remote_port: u16,
    pub local_port: u16,
    pub transport: Transport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conn {
    pub service: Option<&'static str>,
    pub local_network: bool,
    pub packets_in: u64,
    pub packets_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub first_seen: Instant,
    pub last_seen: Instant,
    /// The program that owns the local port, when the system said so.
    pub program: Option<String>,
}

impl Conn {
    pub fn bytes(&self) -> u64 {
        self.bytes_in + self.bytes_out
    }
    pub fn packets(&self) -> u64 {
        self.packets_in + self.packets_out
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Bucket {
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Count {
    pub packets: u64,
    pub bytes: u64,
}

pub struct Traffic {
    locals: Vec<IpAddr>,
    started: Instant,
    /// Seconds of throughput history kept.
    series_limit: usize,
    pub total: Count,
    pub bytes_in: u64,
    pub bytes_out: u64,
    by_transport: [Count; 4],
    buckets: VecDeque<Bucket>,
    current: Bucket,
    /// Seconds since `started` of the bucket being filled.
    current_second: u64,
    connections: HashMap<ConnKey, Conn>,
    pub dropped_connections: u64,
    frames: VecDeque<Frame>,
    /// Latest owners of local ports.
    owners: Owners,
    /// Per connection, the seconds that carried traffic: `(second, in, out)`.
    conn_series: HashMap<ConnKey, VecDeque<(u64, u64, u64)>>,
    conn_series_entries: usize,
}

/// What one remote address exchanged, over every connection to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostShare {
    pub ip: IpAddr,
    pub local: bool,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// What one service (by port) exchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceShare {
    pub name: &'static str,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// What one program exchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramShare {
    pub name: String,
    pub connections: usize,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// Entries kept in each ranking.
pub const RANKING: usize = 12;

/// What the interface draws, copied out so the capture thread is not held up.
pub struct Summary {
    pub total: Count,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub by_transport: [Count; 4],
    /// Oldest first; the last entry is the second in progress.
    pub series: Vec<Bucket>,
    /// Seconds the series can hold; a short series sits against the right edge.
    pub series_slots: usize,
    pub top_services: Vec<(&'static str, u64)>,
    /// Largest first, at most `RANKING`.
    pub hosts: Vec<HostShare>,
    pub service_shares: Vec<ServiceShare>,
    /// Empty when the system gave no owners (a capture file, demo mode).
    pub programs: Vec<ProgramShare>,
    /// Largest first, at most the requested number.
    pub connections: Vec<(ConnKey, Conn)>,
    pub connection_count: usize,
    pub dropped_connections: u64,
    pub frames_kept: usize,
    pub elapsed: Duration,
}

impl Traffic {
    pub fn new(locals: Vec<IpAddr>, now: Instant) -> Self {
        Traffic::with_series_limit(locals, now, SERIES_SECONDS)
    }

    /// Keeps `seconds` of throughput history (a capture file is shown whole).
    pub fn with_series_limit(locals: Vec<IpAddr>, now: Instant, seconds: usize) -> Self {
        Traffic {
            locals,
            started: now,
            series_limit: seconds.clamp(SERIES_SECONDS, MAX_SERIES_SECONDS),
            total: Count::default(),
            bytes_in: 0,
            bytes_out: 0,
            by_transport: [Count::default(); 4],
            buckets: VecDeque::new(),
            current: Bucket::default(),
            current_second: 0,
            connections: HashMap::new(),
            dropped_connections: 0,
            frames: VecDeque::new(),
            owners: Owners::new(),
            conn_series: HashMap::new(),
            conn_series_entries: 0,
        }
    }

    /// Takes a new table of port owners. Connections seen so far without a
    /// program get one; those that have one keep it (the port may be reused).
    pub fn set_owners(&mut self, owners: Owners) {
        for (key, conn) in &mut self.connections {
            if conn.program.is_none() {
                conn.program = owners.get(&(key.transport, key.local_port)).cloned();
            }
        }
        self.owners = owners;
    }

    /// Moves the throughput series to `now`, filling idle seconds with zeros.
    fn advance(&mut self, now: Instant) {
        let second = now.saturating_duration_since(self.started).as_secs();
        if second.saturating_sub(self.current_second) > self.series_limit as u64 {
            self.buckets.clear();
            self.current = Bucket::default();
            self.current_second = second;
            return;
        }
        while self.current_second < second {
            self.buckets.push_back(std::mem::take(&mut self.current));
            if self.buckets.len() > self.series_limit {
                self.buckets.pop_front();
            }
            self.current_second += 1;
        }
    }

    pub fn add(&mut self, p: &Packet, now: Instant) {
        self.advance(now);
        let bytes = u64::from(p.bytes);
        self.total.packets += 1;
        self.total.bytes += bytes;
        let slot = &mut self.by_transport[p.transport.index()];
        slot.packets += 1;
        slot.bytes += bytes;

        let outgoing = self.locals.contains(&p.src);
        let incoming = self.locals.contains(&p.dst);
        let (remote, remote_port, local_port) = match (outgoing, incoming) {
            (true, false) => (p.dst, p.dst_port, p.src_port),
            (false, true) => (p.src, p.src_port, p.dst_port),
            // Not to or from this PC (or to itself): counted in the totals only.
            _ => return,
        };
        if outgoing {
            self.bytes_out += bytes;
            self.current.bytes_out += bytes;
        } else {
            self.bytes_in += bytes;
            self.current.bytes_in += bytes;
        }
        let key = ConnKey {
            remote,
            remote_port,
            local_port,
            transport: p.transport,
        };
        if !self.connections.contains_key(&key) && self.connections.len() >= MAX_CONNECTIONS {
            self.dropped_connections += 1;
            return;
        }
        let owners = &self.owners;
        let conn = self.connections.entry(key).or_insert_with(|| Conn {
            service: services::lookup(p.transport, remote_port, local_port),
            local_network: is_local_network(remote),
            packets_in: 0,
            packets_out: 0,
            bytes_in: 0,
            bytes_out: 0,
            first_seen: now,
            last_seen: now,
            program: owners.get(&(p.transport, local_port)).cloned(),
        });
        conn.last_seen = now;
        if outgoing {
            conn.packets_out += 1;
            conn.bytes_out += bytes;
        } else {
            conn.packets_in += 1;
            conn.bytes_in += bytes;
        }
        self.record_second(key, outgoing, bytes);
    }

    /// Adds `bytes` to the connection's entry for the current second.
    fn record_second(&mut self, key: ConnKey, outgoing: bool, bytes: u64) {
        let second = self.current_second;
        let limit = self.series_limit as u64;
        let at_budget = self.conn_series_entries >= MAX_SERIES_ENTRIES;
        let series = self.conn_series.entry(key).or_default();
        match series.back_mut() {
            Some(last) if last.0 == second => {
                if outgoing {
                    last.2 += bytes;
                } else {
                    last.1 += bytes;
                }
            }
            _ if at_budget => {}
            _ => {
                series.push_back(if outgoing {
                    (second, 0, bytes)
                } else {
                    (second, bytes, 0)
                });
                self.conn_series_entries += 1;
            }
        }
        // Forget what the throughput chart no longer shows.
        while series.front().is_some_and(|f| f.0 + limit < second) {
            series.pop_front();
            self.conn_series_entries = self.conn_series_entries.saturating_sub(1);
        }
    }

    /// One bucket per second, aligned with `Summary::series`, for a single
    /// connection. Empty when the connection is unknown.
    pub fn connection_series(&mut self, key: &ConnKey, now: Instant) -> Vec<Bucket> {
        self.advance(now);
        let Some(entries) = self.conn_series.get(key) else {
            return Vec::new();
        };
        // The global series ends at `current_second` and holds `buckets.len()` earlier seconds.
        let first = self
            .current_second
            .saturating_sub(self.buckets.len() as u64);
        let mut out = vec![Bucket::default(); (self.current_second - first) as usize + 1];
        for &(second, bytes_in, bytes_out) in entries {
            if second >= first
                && let Some(b) = out.get_mut((second - first) as usize)
            {
                b.bytes_in = bytes_in;
                b.bytes_out = bytes_out;
            }
        }
        out
    }

    /// Keeps the headers of a frame for the PCAP export.
    pub fn keep_frame(&mut self, frame: Frame) {
        if self.frames.len() >= MAX_FRAMES {
            self.frames.pop_front();
        }
        self.frames.push_back(frame);
    }

    pub fn frames(&self) -> Vec<Frame> {
        self.frames.iter().cloned().collect()
    }

    pub fn summary(&mut self, now: Instant, limit: usize) -> Summary {
        self.advance(now);
        let mut series: Vec<Bucket> = self.buckets.iter().copied().collect();
        series.push(self.current);

        let mut services: BTreeMap<&'static str, u64> = BTreeMap::new();
        for c in self.connections.values() {
            *services.entry(c.service.unwrap_or("Other")).or_default() += c.bytes();
        }
        let mut top_services: Vec<_> = services.into_iter().collect();
        top_services.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        top_services.truncate(8);

        let mut host_map: HashMap<IpAddr, HostShare> = HashMap::new();
        let mut service_map: BTreeMap<&'static str, ServiceShare> = BTreeMap::new();
        for (k, c) in &self.connections {
            let h = host_map.entry(k.remote).or_insert(HostShare {
                ip: k.remote,
                local: c.local_network,
                bytes_in: 0,
                bytes_out: 0,
            });
            h.bytes_in += c.bytes_in;
            h.bytes_out += c.bytes_out;
            let name = c.service.unwrap_or("Other");
            let s = service_map.entry(name).or_insert(ServiceShare {
                name,
                bytes_in: 0,
                bytes_out: 0,
            });
            s.bytes_in += c.bytes_in;
            s.bytes_out += c.bytes_out;
        }
        let mut program_map: HashMap<&str, ProgramShare> = HashMap::new();
        for c in self.connections.values() {
            if let Some(name) = &c.program {
                let s = program_map.entry(name).or_insert_with(|| ProgramShare {
                    name: name.clone(),
                    connections: 0,
                    bytes_in: 0,
                    bytes_out: 0,
                });
                s.connections += 1;
                s.bytes_in += c.bytes_in;
                s.bytes_out += c.bytes_out;
            }
        }
        let mut programs: Vec<ProgramShare> = program_map.into_values().collect();
        programs.sort_by(|a, b| {
            (b.bytes_in + b.bytes_out)
                .cmp(&(a.bytes_in + a.bytes_out))
                .then(a.name.cmp(&b.name))
        });
        programs.truncate(RANKING);
        let mut hosts: Vec<HostShare> = host_map.into_values().collect();
        hosts.sort_by(|a, b| {
            (b.bytes_in + b.bytes_out)
                .cmp(&(a.bytes_in + a.bytes_out))
                .then(a.ip.cmp(&b.ip))
        });
        hosts.truncate(RANKING);
        let mut service_shares: Vec<ServiceShare> = service_map.into_values().collect();
        service_shares.sort_by(|a, b| {
            (b.bytes_in + b.bytes_out)
                .cmp(&(a.bytes_in + a.bytes_out))
                .then(a.name.cmp(b.name))
        });
        service_shares.truncate(RANKING);

        let mut connections: Vec<(ConnKey, Conn)> = self
            .connections
            .iter()
            .map(|(k, c)| (*k, c.clone()))
            .collect();
        connections.sort_by(|a, b| b.1.bytes().cmp(&a.1.bytes()).then(a.0.cmp(&b.0)));
        connections.truncate(limit);

        Summary {
            total: self.total,
            bytes_in: self.bytes_in,
            bytes_out: self.bytes_out,
            by_transport: self.by_transport,
            series,
            series_slots: self.series_limit,
            top_services,
            hosts,
            service_shares,
            programs,
            connections,
            connection_count: self.connections.len(),
            dropped_connections: self.dropped_connections,
            frames_kept: self.frames.len(),
            elapsed: now.saturating_duration_since(self.started),
        }
    }
}

/// "1.2 MB" style size.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}
