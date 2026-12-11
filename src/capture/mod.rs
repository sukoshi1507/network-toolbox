//! Receive-only capture. Nothing in this module can transmit a frame.

mod pcap;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};

pub const NPCAP_URL: &str = "https://npcap.com";
/// Where the capture library of this system comes from.
pub const DRIVER_URL: &str = if cfg!(windows) {
    NPCAP_URL
} else {
    "https://www.tcpdump.org"
};

/// Limits capture to CDP, LLDP, ARP and DHCP, so ordinary traffic is never
/// copied into the application. `vlan` shifts the offsets of everything after
/// it, so the tagged clause must stay last.
pub const FILTER: &str = "ether dst 01:00:0c:cc:cc:cc or ether dst 01:80:c2:00:00:0e \
or ether dst 01:80:c2:00:00:03 or ether dst 01:80:c2:00:00:00 or ether proto 0x88cc \
or arp or (udp and (port 67 or port 68)) \
or (vlan and (ether proto 0x88cc or arp or (udp and (port 67 or port 68))))";

/// How a capture is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    pub filter: &'static str,
    /// Bytes kept of each frame.
    pub snaplen: i32,
    /// Also receive frames addressed to other stations.
    pub promiscuous: bool,
}

/// Neighbor discovery, ARP and DHCP; promiscuous to hear the multicast groups.
pub const DISCOVERY: Profile = Profile {
    filter: FILTER,
    snaplen: 65535,
    promiscuous: true,
};

/// Discovery on a Wi-Fi adapter. Promiscuous mode is not requested: many Wi-Fi
/// drivers refuse it or deliver nothing more, and a client only hears its own
/// traffic and the broadcasts anyway.
pub const DISCOVERY_WIRELESS: Profile = Profile {
    promiscuous: false,
    ..DISCOVERY
};

/// A traffic session: IP packets to and from this PC, headers only. Not
/// promiscuous, so other stations' unicast traffic is not received. `vlan`
/// shifts offsets, so the tagged clause stays last.
pub const TRAFFIC: Profile = Profile {
    filter: "ip or ip6 or (vlan and (ip or ip6))",
    snaplen: 128,
    promiscuous: false,
};

/// The traffic filter narrowed by the user's own expression, such as
/// `tcp port 443` or `host 192.0.2.7`. Tagged frames are covered too: the
/// `vlan` clause shifts offsets, so it stays last.
pub fn traffic_filter(user: &str) -> String {
    let user = user.trim();
    if user.is_empty() {
        return TRAFFIC.filter.to_owned();
    }
    format!("((ip or ip6) and ({user})) or (vlan and (ip or ip6) and ({user}))")
}

pub type Waker = Arc<dyn Fn() + Send + Sync>;

/// Messages waiting for the UI. Further frames are dropped, so a flood cannot
/// exhaust memory.
const QUEUE: usize = 1024;

#[derive(Debug)]
pub enum Event {
    Opened,
    Frame(Vec<u8>),
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Opening,
    Listening,
    Failed(String),
}

/// A detected capture driver.
#[derive(Clone)]
pub struct Driver {
    api: Arc<pcap::Api>,
    pub version: String,
}

impl Driver {
    pub fn detect() -> Result<Self, String> {
        let api = Arc::new(pcap::Api::load()?);
        let version = api.version();
        Ok(Driver { api, version })
    }

    pub fn run_profile(
        &self,
        adapter_id: &str,
        profile: &Profile,
        stop: &AtomicBool,
        emit: &dyn Fn(Event),
    ) -> Result<(), String> {
        pcap::capture(&self.api, adapter_id, profile, profile.filter, stop, emit)
    }

    /// Like `run_profile` with a filter of the caller's own.
    pub fn run_filtered(
        &self,
        adapter_id: &str,
        profile: &Profile,
        filter: &str,
        stop: &AtomicBool,
        emit: &dyn Fn(Event),
    ) -> Result<(), String> {
        pcap::capture(&self.api, adapter_id, profile, filter, stop, emit)
    }

    /// Tells whether a capture filter expression is valid, and why not.
    pub fn check_filter(&self, expression: &str) -> Result<(), String> {
        self.api.check_filter(expression)
    }
}

struct Worker {
    stop: Arc<AtomicBool>,
    generation: u64,
    state: State,
}

struct Message {
    adapter_id: String,
    generation: u64,
    event: Event,
}

/// One capture thread per monitored adapter.
pub struct Engine {
    workers: BTreeMap<String, Worker>,
    sender: SyncSender<Message>,
    dropped: Arc<AtomicU64>,
    receiver: Receiver<Message>,
    generation: u64,
    waker: Waker,
}

impl Engine {
    pub fn new(waker: Waker) -> Self {
        let (sender, receiver) = sync_channel(QUEUE);
        Engine {
            workers: BTreeMap::new(),
            sender,
            dropped: Arc::default(),
            receiver,
            generation: 0,
            waker,
        }
    }

    pub fn state(&self, adapter_id: &str) -> Option<&State> {
        self.workers.get(adapter_id).map(|w| &w.state)
    }

    pub fn active_ids(&self) -> Vec<String> {
        self.workers.keys().cloned().collect()
    }

    pub fn start(&mut self, driver: &Driver, adapter_id: &str, profile: Profile) {
        self.stop(adapter_id);
        self.generation += 1;
        let generation = self.generation;
        let stop = Arc::new(AtomicBool::new(false));
        let (flag, sender, waker, driver) = (
            stop.clone(),
            self.sender.clone(),
            self.waker.clone(),
            driver.clone(),
        );
        let id = adapter_id.to_owned();
        let dropped = self.dropped.clone();
        let spawned = std::thread::Builder::new()
            .name("capture".to_owned())
            .spawn(move || {
                let emit = |event| {
                    let droppable = matches!(event, Event::Frame(_));
                    let message = Message {
                        adapter_id: id.clone(),
                        generation,
                        event,
                    };
                    // State changes wait for room; frames never block capture.
                    if !droppable {
                        let _ = sender.send(message);
                    } else if let Err(TrySendError::Full(_)) = sender.try_send(message) {
                        dropped.fetch_add(1, Ordering::Relaxed);
                    }
                    waker();
                };
                if let Err(e) = driver.run_profile(&id, &profile, &flag, &emit) {
                    emit(Event::Failed(e));
                }
            });
        let state = match spawned {
            Ok(_) => State::Opening,
            Err(e) => State::Failed(format!("could not start capture thread: {e}")),
        };
        self.workers.insert(
            adapter_id.to_owned(),
            Worker {
                stop,
                generation,
                state,
            },
        );
    }

    /// The thread notices the flag within one read timeout; it is not joined so
    /// the UI never blocks.
    pub fn stop(&mut self, adapter_id: &str) {
        if let Some(w) = self.workers.remove(adapter_id) {
            w.stop.store(true, Ordering::Relaxed);
        }
    }

    pub fn stop_all(&mut self) {
        for id in self.active_ids() {
            self.stop(&id);
        }
    }

    /// Frames discarded because the queue was full.
    pub fn dropped_frames(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Applies state changes and returns received frames as `(adapter_id, bytes)`.
    pub fn poll(&mut self) -> Vec<(String, Vec<u8>)> {
        let mut frames = Vec::new();
        // At most one queue per call, so a flood cannot stall the UI.
        for m in self.receiver.try_iter().take(QUEUE) {
            // Drop messages from a worker that has since been stopped.
            let Some(w) = self
                .workers
                .get_mut(&m.adapter_id)
                .filter(|w| w.generation == m.generation)
            else {
                continue;
            };
            match m.event {
                Event::Opened => w.state = State::Listening,
                Event::Failed(e) => w.state = State::Failed(e),
                Event::Frame(data) => frames.push((m.adapter_id, data)),
            }
        }
        frames
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop_all();
    }
}
