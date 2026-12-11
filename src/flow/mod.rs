//! A collector for flow records that routers and firewalls export (IPFIX and
//! NetFlow v9). It listens on a UDP port the user chooses, only after the user
//! starts it, and keeps bounded counters; it sends nothing.

pub mod decode;

use crate::capture::Waker;
use decode::{Decoder, Flow, Version};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// IANA port for IPFIX; NetFlow v9 exporters are often set to 2055 or 9996.
pub const DEFAULT_PORT: u16 = 4739;
pub const MAX_FLOWS: usize = 4096;
const MAX_EXPORTERS: usize = 64;

/// What the table is keyed by: the client's port is random, so it is left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlowKey {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub protocol: u8,
    pub dst_port: u16,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Totals {
    pub bytes: u64,
    pub packets: u64,
    pub records: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exporter {
    pub version: Version,
    pub datagrams: u64,
    pub flows: u64,
    pub bytes: u64,
    pub last_seen: Instant,
}

#[derive(Default)]
pub struct State {
    pub flows: HashMap<FlowKey, Totals>,
    pub exporters: HashMap<IpAddr, Exporter>,
    pub datagrams: u64,
    /// Datagrams that were not valid export messages.
    pub rejected: u64,
    /// Datagrams from an address other than the allowed exporter.
    pub ignored: u64,
    /// Data records seen before their template.
    pub missing_template: u64,
    /// Flows not stored because the table was full.
    pub dropped: u64,
    pub total: Totals,
}

impl State {
    fn add(&mut self, flow: &Flow) {
        let key = FlowKey {
            src: flow.src,
            dst: flow.dst,
            protocol: flow.protocol,
            dst_port: flow.dst_port,
        };
        self.total.bytes = self.total.bytes.saturating_add(flow.bytes);
        self.total.packets = self.total.packets.saturating_add(flow.packets);
        self.total.records += 1;
        if !self.flows.contains_key(&key) && self.flows.len() >= MAX_FLOWS {
            self.dropped += 1;
            return;
        }
        let t = self.flows.entry(key).or_default();
        t.bytes = t.bytes.saturating_add(flow.bytes);
        t.packets = t.packets.saturating_add(flow.packets);
        t.records += 1;
    }

    /// Takes one datagram; used by the socket thread and by tests.
    pub fn ingest(&mut self, decoder: &mut Decoder, exporter: IpAddr, data: &[u8]) {
        self.datagrams += 1;
        match decoder.decode(exporter, data) {
            Ok(decoded) => {
                self.missing_template += decoded.missing_template as u64;
                let known = self.exporters.contains_key(&exporter);
                if known || self.exporters.len() < MAX_EXPORTERS {
                    let version = decoded.version.unwrap_or(Version::Ipfix);
                    let e = self.exporters.entry(exporter).or_insert(Exporter {
                        version,
                        datagrams: 0,
                        flows: 0,
                        bytes: 0,
                        last_seen: Instant::now(),
                    });
                    e.version = version;
                    e.datagrams += 1;
                    e.flows += decoded.flows.len() as u64;
                    e.bytes += decoded.flows.iter().map(|f| f.bytes).sum::<u64>();
                    e.last_seen = Instant::now();
                }
                for flow in &decoded.flows {
                    self.add(flow);
                }
            }
            Err(_) => self.rejected += 1,
        }
    }

    /// The largest flows first.
    pub fn top(&self, limit: usize) -> Vec<(FlowKey, Totals)> {
        let mut all: Vec<_> = self.flows.iter().map(|(k, t)| (*k, *t)).collect();
        all.sort_by(|a, b| b.1.bytes.cmp(&a.1.bytes).then(a.0.cmp(&b.0)));
        all.truncate(limit);
        all
    }
}

pub struct Collector {
    pub port: u16,
    /// Only this exporter is accepted, when set.
    pub only_from: Option<IpAddr>,
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
}

impl Collector {
    /// Starts listening on `port` on all addresses (an exporter is another
    /// machine). Fails, for example, when the port is already in use.
    pub fn start(port: u16, only_from: Option<IpAddr>, waker: Waker) -> Result<Collector, String> {
        let socket =
            UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], port))).map_err(|e| e.to_string())?;
        socket
            .set_read_timeout(Some(Duration::from_millis(250)))
            .map_err(|e| e.to_string())?;
        let port = socket.local_addr().map_err(|e| e.to_string())?.port();
        let state = Arc::new(Mutex::new(State::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let (shared, flag) = (state.clone(), stop.clone());
        std::thread::Builder::new()
            .name("flow-collector".to_owned())
            .spawn(move || {
                let mut decoder = Decoder::default();
                let mut buffer = vec![0u8; 65_535];
                let mut last_wake = Instant::now();
                while !flag.load(Ordering::Relaxed) {
                    let Ok((n, from)) = socket.recv_from(&mut buffer) else {
                        continue; // timeout: check the stop flag again
                    };
                    let Ok(mut s) = shared.lock() else { return };
                    if only_from.is_some_and(|ip| ip != from.ip()) {
                        s.ignored += 1;
                    } else {
                        s.ingest(&mut decoder, from.ip(), &buffer[..n]);
                    }
                    drop(s);
                    if last_wake.elapsed() > Duration::from_millis(500) {
                        last_wake = Instant::now();
                        waker();
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Collector {
            port,
            only_from,
            state,
            stop,
        })
    }

    pub fn with_state<R>(&self, f: impl FnOnce(&State) -> R) -> Option<R> {
        self.state.lock().ok().map(|s| f(&s))
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}
