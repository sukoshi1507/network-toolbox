//! One traffic session on one adapter. The capture thread decodes headers and
//! updates counters in place, so no per-packet queue can fill up.

use super::packet::{self, Packet, Transport};
use super::pcapfile::Frame;
use super::stats::{MAX_SERIES_SECONDS, Summary, Traffic};
use crate::capture::{Driver, Event, TRAFFIC, Waker};
use crate::replay::Timed;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How often the table of port owners is read.
const OWNER_REFRESH: Duration = Duration::from_millis(1500);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionState {
    Opening,
    Listening,
    Failed(String),
}

/// What is known about a session made from a capture file.
#[derive(Clone)]
pub struct Offline {
    pub file_name: String,
    pub frames: Arc<Vec<Timed>>,
    /// Addresses that could be this PC, busiest first, with their packet counts.
    pub candidates: Vec<(IpAddr, u64)>,
    /// The address taken as this PC: it decides what is incoming.
    pub local: IpAddr,
    pub ip_packets: usize,
    pub duration: Duration,
}

pub struct Session {
    pub adapter_id: String,
    pub adapter_name: String,
    /// True for the simulated session of demo mode.
    pub demo: bool,
    /// The user's capture filter, when one narrows the session.
    pub filter: Option<String>,
    /// Set for an analysis of a capture file.
    pub offline: Option<Offline>,
    /// The time a finished capture is summarised at (otherwise: now).
    clock: Option<Instant>,
    traffic: Arc<Mutex<Traffic>>,
    state: Arc<Mutex<SessionState>>,
    stop: Arc<AtomicBool>,
}

impl Session {
    fn new(adapter_id: &str, adapter_name: &str, locals: Vec<IpAddr>, demo: bool) -> Session {
        Session {
            adapter_id: adapter_id.to_owned(),
            adapter_name: adapter_name.to_owned(),
            demo,
            filter: None,
            offline: None,
            clock: None,
            traffic: Arc::new(Mutex::new(Traffic::new(locals, Instant::now()))),
            state: Arc::new(Mutex::new(SessionState::Opening)),
            stop: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Opens the adapter with the traffic profile (headers only, not
    /// promiscuous) on a worker thread.
    pub fn start(
        driver: &Driver,
        adapter_id: &str,
        adapter_name: &str,
        locals: Vec<IpAddr>,
        filter: &str,
        waker: Waker,
    ) -> Session {
        let mut session = Session::new(adapter_id, adapter_name, locals, false);
        let filter = filter.trim().to_owned();
        let expression = crate::capture::traffic_filter(&filter);
        session.filter = (!filter.is_empty()).then_some(filter);
        let (traffic, state, stop) = (
            session.traffic.clone(),
            session.state.clone(),
            session.stop.clone(),
        );
        let (driver, id) = (driver.clone(), adapter_id.to_owned());
        let spawned = std::thread::Builder::new()
            .name("traffic".to_owned())
            .spawn(move || {
                let set = |s: SessionState| {
                    if let Ok(mut current) = state.lock() {
                        *current = s;
                    }
                };
                let emit = |event: Event| match event {
                    Event::Opened => set(SessionState::Listening),
                    Event::Frame(data) => {
                        if let Some(p) = packet::parse(&data)
                            && let Ok(mut t) = traffic.lock()
                        {
                            t.add(&p, Instant::now());
                            t.keep_frame(frame_of(&p, data));
                        }
                    }
                    Event::Failed(e) => set(SessionState::Failed(e)),
                };
                // The program table is sampled beside the capture, never in it.
                let (owner_traffic, owner_stop) = (traffic.clone(), stop.clone());
                let _ = std::thread::Builder::new()
                    .name("traffic-owners".to_owned())
                    .spawn(move || {
                        while !owner_stop.load(Ordering::Relaxed) {
                            let owners = super::process::snapshot();
                            if let Ok(mut t) = owner_traffic.lock() {
                                t.set_owners(owners);
                            }
                            std::thread::sleep(OWNER_REFRESH);
                        }
                    });
                if let Err(e) = driver.run_filtered(&id, &TRAFFIC, &expression, &stop, &emit) {
                    set(SessionState::Failed(e));
                }
                waker();
            });
        if let Err(e) = spawned
            && let Ok(mut s) = session.state.lock()
        {
            *s = SessionState::Failed(format!("could not start capture thread: {e}"));
        }
        session
    }

    /// A simulated session for demo mode: plausible traffic, no capture.
    pub fn demo(adapter_name: &str, waker: Waker) -> Session {
        let local = IpAddr::from(Ipv4Addr::new(192, 0, 2, 101));
        let session = Session::new("demo", adapter_name, vec![local], true);
        if let Ok(mut s) = session.state.lock() {
            *s = SessionState::Listening;
        }
        let (traffic, stop) = (session.traffic.clone(), session.stop.clone());
        let _ = std::thread::Builder::new()
            .name("traffic-demo".to_owned())
            .spawn(move || {
                if let Ok(mut t) = traffic.lock() {
                    t.set_owners(demo_owners());
                }
                let mut seed = 0x2545_F491_4F6C_DD1Du64;
                while !stop.load(Ordering::Relaxed) {
                    for p in demo_packets(local, &mut seed) {
                        if let Ok(mut t) = traffic.lock() {
                            t.add(&p, Instant::now());
                        }
                    }
                    waker();
                    std::thread::sleep(Duration::from_millis(200));
                }
            });
        session
    }

    /// Analyses a capture file as if it had just been captured: every IP
    /// packet is counted at its original time. `local` is the address of the
    /// PC that took the capture; the busiest private address when not given.
    pub fn offline(
        file_name: &str,
        frames: Arc<Vec<Timed>>,
        local: Option<IpAddr>,
    ) -> Result<Session, String> {
        let packets: Vec<(u64, Packet, &Timed)> = frames
            .iter()
            .filter_map(|t| packet::parse(&t.data).map(|p| (t.nanos, p, t)))
            .collect();
        if packets.is_empty() {
            return Err("There is no IP traffic in this capture.".to_owned());
        }
        let candidates = local_candidates(packets.iter().map(|(_, p, _)| p));
        let local = local
            .or_else(|| candidates.first().map(|c| c.0))
            .unwrap_or(packets[0].1.src);
        let first = packets
            .iter()
            .map(|p| p.0)
            .filter(|&n| n > 0)
            .min()
            .unwrap_or(0);
        let last = packets.iter().map(|p| p.0).max().unwrap_or(0);
        let duration = Duration::from_nanos(last.saturating_sub(first));
        let started = Instant::now();
        let mut traffic = Traffic::with_series_limit(
            vec![local],
            started,
            (duration.as_secs() as usize + 2).min(MAX_SERIES_SECONDS),
        );
        for (nanos, p, t) in &packets {
            let at = started + Duration::from_nanos(nanos.saturating_sub(first));
            traffic.add(p, at);
            let mut data = t.data.clone();
            data.truncate(crate::capture::TRAFFIC.snaplen as usize);
            traffic.keep_frame(Frame {
                secs: (nanos / 1_000_000_000) as i64,
                micros: (nanos % 1_000_000_000 / 1000) as u32,
                original_len: p.bytes,
                data,
            });
        }
        let mut session = Session::new("file", file_name, vec![local], false);
        session.traffic = Arc::new(Mutex::new(traffic));
        session.clock = Some(started + duration);
        session.offline = Some(Offline {
            file_name: file_name.to_owned(),
            frames: frames.clone(),
            candidates,
            local,
            ip_packets: packets.len(),
            duration,
        });
        if let Ok(mut s) = session.state.lock() {
            *s = SessionState::Listening;
        }
        Ok(session)
    }

    pub fn state(&self) -> SessionState {
        self.state
            .lock()
            .map_or(SessionState::Opening, |s| s.clone())
    }

    /// Counters and the largest connections, at most `limit` of them.
    pub fn summary(&self, limit: usize) -> Option<Summary> {
        let now = self.clock.unwrap_or_else(Instant::now);
        Some(self.traffic.lock().ok()?.summary(now, limit))
    }

    /// Throughput of one connection, second by second.
    pub fn connection_series(&self, key: &super::stats::ConnKey) -> Vec<super::stats::Bucket> {
        let now = self.clock.unwrap_or_else(Instant::now);
        self.traffic
            .lock()
            .map(|mut t| t.connection_series(key, now))
            .unwrap_or_default()
    }

    /// Kept frame headers, for the PCAP export.
    pub fn frames(&self) -> Vec<Frame> {
        self.traffic.lock().map(|t| t.frames()).unwrap_or_default()
    }

    /// Asks the capture to stop; it ends within its read timeout.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stop();
    }
}

fn frame_of(p: &Packet, data: Vec<u8>) -> Frame {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    Frame {
        secs: now.as_secs() as i64,
        micros: now.subsec_micros(),
        original_len: p.bytes,
        data,
    }
}

fn demo_packets(local: IpAddr, seed: &mut u64) -> Vec<Packet> {
    const REMOTES: [([u8; 4], Transport, u16, u32); 8] = [
        ([93, 184, 216, 34], Transport::Tcp, 443, 1400),
        ([142, 250, 74, 206], Transport::Udp, 443, 1250),
        ([151, 101, 1, 69], Transport::Tcp, 443, 1100),
        ([192, 0, 2, 53], Transport::Udp, 53, 90),
        ([192, 0, 2, 20], Transport::Tcp, 445, 1000),
        ([224, 0, 0, 251], Transport::Udp, 5353, 120),
        ([198, 51, 100, 7], Transport::Tcp, 22, 200),
        ([203, 0, 113, 9], Transport::Tcp, 8080, 600),
    ];
    let mut next = || {
        *seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (*seed >> 33) as u32
    };
    let mut out = Vec::new();
    for _ in 0..(3 + next() % 6) {
        let (ip, transport, port, size) = REMOTES[(next() as usize) % REMOTES.len()];
        let remote = IpAddr::from(ip);
        let local_port = 40_000 + (next() % 8) as u16;
        let bytes = 54 + next() % size;
        // Mostly downloads, as in ordinary browsing.
        let incoming = next() % 4 != 0;
        let (src, dst, src_port, dst_port) = if incoming {
            (remote, local, port, local_port)
        } else {
            (local, remote, local_port, port)
        };
        out.push(Packet {
            src,
            dst,
            transport,
            src_port,
            dst_port,
            bytes,
        });
    }
    out
}

/// The private addresses that send or receive the most, busiest first: one of
/// them is the PC that took the capture.
fn local_candidates<'a>(packets: impl Iterator<Item = &'a Packet>) -> Vec<(IpAddr, u64)> {
    let mut counts: std::collections::HashMap<IpAddr, u64> = std::collections::HashMap::new();
    for p in packets {
        for ip in [p.src, p.dst] {
            let usable = packet::is_local_network(ip)
                && !ip.is_multicast()
                && !ip.is_loopback()
                && !ip.is_unspecified()
                && ip != IpAddr::from(Ipv4Addr::BROADCAST)
                && !matches!(ip, IpAddr::V4(v4) if v4.octets()[3] == 255);
            if usable {
                *counts.entry(ip).or_default() += 1;
            }
        }
    }
    let mut out: Vec<(IpAddr, u64)> = counts.into_iter().collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    out.truncate(8);
    out
}

/// Programs of the simulated session: its eight local ports.
fn demo_owners() -> super::process::Owners {
    const NAMES: [&str; 4] = ["chrome.exe", "Teams.exe", "OneDrive.exe", "svchost.exe"];
    let mut owners = super::process::Owners::new();
    for i in 0..8u16 {
        let name = NAMES[usize::from(i) % NAMES.len()].to_owned();
        owners.insert((Transport::Tcp, 40_000 + i), name.clone());
        owners.insert((Transport::Udp, 40_000 + i), name);
    }
    owners
}
