//! Application state and the non-visual logic that drives it.

use super::Options;
pub use crate::active::dhcp::ProbeResult;
use crate::active::{Runner, Test, dhcp};
use crate::capture::{DISCOVERY, DISCOVERY_WIRELESS, Driver, Engine, State, Waker};
use crate::history::{self, History};
use crate::i18n::{self, Lang, tr, trf};
use crate::inventory::Labels;
use crate::model::{Neighbor, Protocol, Record, hex};
use crate::netwatch::{self, Arp, Observation, Segment};
use crate::platform::{self, Adapter, Address, Counters};
use crate::report;
use crate::settings::{Dirs, Settings};
use crate::traffic::lookup::{Enrichment, Geo, Resolver};
use crate::traffic::pcapfile::{self, Frame};
use crate::traffic::session::Session;
use crate::{card, parse, replay};
use chrono::{DateTime, Utc};
use image::RgbaImage;
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

const MOCK_INTERVAL: Duration = Duration::from_secs(5);
const RETRY_AFTER: Duration = Duration::from_secs(5);
/// Bounds the live table if something floods forged advertisements.
const MAX_NEIGHBORS: usize = 256;
const MOCK_BROKEN: &str = "mock-broken";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    NotMonitored,
    Waiting,
    Unavailable(String),
    Active,
}

impl Status {
    pub fn label(&self) -> &'static str {
        match self {
            Status::NotMonitored => tr("Not monitored"),
            Status::Waiting => tr("Waiting for advertisements"),
            Status::Unavailable(_) => tr("Capture unavailable"),
            Status::Active => tr("Active"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    adapter_id: String,
    protocol: u8,
    chassis_id: String,
    port_id: String,
}

impl Key {
    fn of(adapter_id: &str, n: &Neighbor) -> Self {
        Key {
            adapter_id: adapter_id.to_owned(),
            protocol: u8::from(n.protocol == Protocol::Lldp),
            chassis_id: n.chassis_id.clone(),
            port_id: n.port_id.clone(),
        }
    }
}

pub struct Live {
    pub record: Record,
    pub first_seen: DateTime<Utc>,
    expires: Instant,
}

/// Window shown by the activity tracks.
pub const ACTIVITY_WINDOW: Duration = Duration::from_secs(120);
const MAX_PULSES: usize = 512;
const MAX_HOSTS: usize = 128;

/// Discovery traffic totals for one protocol since capture started.
#[derive(Default)]
pub struct Activity {
    pub packets: u64,
    pub bytes: u64,
    /// Arrival times inside the activity window, oldest first.
    pub pulses: VecDeque<Instant>,
}

impl Activity {
    fn add(&mut self, bytes: usize) {
        let now = Instant::now();
        self.packets += 1;
        self.bytes += bytes as u64;
        self.pulses.push_back(now);
        while self.pulses.len() > MAX_PULSES
            || self
                .pulses
                .front()
                .is_some_and(|t| now.duration_since(*t) > ACTIVITY_WINDOW)
        {
            self.pulses.pop_front();
        }
    }
}

struct Snapshot {
    adapters: Result<Vec<Adapter>, String>,
    reduced_motion: bool,
}

struct Mock {
    frames: Vec<Vec<u8>>,
    next: usize,
    due: Instant,
}

/// A DHCP Discover waiting for its Offer.
struct PendingProbe {
    adapter_id: String,
    xid: u32,
    sent: Instant,
}

/// How long to wait for an Offer before reporting silence.
const PROBE_WAIT: Duration = Duration::from_secs(5);

pub struct Message {
    pub text: String,
    pub error: bool,
    at: Instant,
}

pub struct Core {
    dirs: Dirs,
    live_dirs: Dirs,
    /// The graphics adapter the window is drawn with, for *About*.
    pub graphics: String,
    custom_frames: Vec<Vec<u8>>,
    pub settings: Settings,
    pub history: History,
    pub labels: Labels,
    labels_dirty: bool,
    mock: Option<Mock>,
    pub driver: Result<Driver, String>,
    engine: Engine,
    all_adapters: Vec<Adapter>,
    snapshots: Option<Receiver<Snapshot>>,
    pub neighbors: BTreeMap<Key, Live>,
    pub cdp: Activity,
    pub lldp: Activity,
    pub started: Instant,
    pub segments: BTreeMap<String, Segment>,
    listening_since: BTreeMap<String, DateTime<Utc>>,
    /// Chosen language; `None` follows Windows.
    pub language: Option<Lang>,
    system_language: Lang,
    /// CDP/LLDP frames received per adapter in this session.
    pub discovery_frames: BTreeMap<String, u64>,
    pub malformed_frames: u64,
    failed_at: BTreeMap<String, Instant>,
    pub os_reduced_motion: bool,
    pub message: Option<Message>,
    /// Bumped whenever history changes, so filtered views can refresh.
    pub history_revision: u64,
    /// Active tests; locked until the user confirms.
    pub tools: Runner,
    probe: Option<PendingProbe>,
    pub probe_result: Option<ProbeResult>,
    /// Name of the adapter the probe used, for the written report.
    pub probe_adapter: String,
    /// The traffic session, when the user has started one.
    pub traffic: Option<Session>,
    /// The flow collector, when the user has started it.
    pub flows: Option<crate::flow::Collector>,
    /// The Meraki dashboard connection, when the user has made one.
    pub meraki: Option<crate::meraki::Client>,
    pub enrichment: Enrichment,
    /// Addresses to highlight, from the file chosen in Settings.
    pub blacklist: crate::traffic::blacklist::Blacklist,
    pub alerts: crate::traffic::alerts::Alerts,
    pub blacklist_loaded: crate::traffic::blacklist::Loaded,
    waker: Waker,
    /// The file dialog that is open, and what to do with the chosen path.
    dialog: Option<PendingDialog>,
}

type Chosen = Box<dyn FnOnce(&mut Core, PathBuf)>;

struct PendingDialog {
    path: Receiver<Option<PathBuf>>,
    then: Chosen,
}

fn mock_adapters() -> Vec<Adapter> {
    let make = |id: &str, name: &str, n: u8, speed: u64| Adapter {
        id: id.to_owned(),
        name: name.to_owned(),
        description: "Simulated Ethernet controller".to_owned(),
        mac: format!("02:00:00:00:00:{n:02X}"),
        up: true,
        hardware: true,
        link_speed_bps: Some(speed),
        ipv4: vec![Address {
            ip: format!("192.0.2.{}", 100 + u16::from(n)),
            prefix: if n == 1 { 32 } else { 24 },
        }],
        ipv6: vec![Address {
            ip: format!("fe80::{n}"),
            prefix: 64,
        }],
        dhcp: true,
        dhcp_server: Some("192.0.2.1".to_owned()),
        lease_obtained: Some(Utc::now().timestamp() - 600),
        lease_expires: Some(Utc::now().timestamp() + 3000),
        dns_servers: vec!["192.0.2.53".to_owned()],
        dns_suffix: "lab.example".to_owned(),
        gateways: vec!["192.0.2.1".to_owned()],
        full_duplex: Some(true),
        wireless: false,
        wifi: None,
        counters: Some(Counters {
            rx_frames: 1000 * u64::from(n),
            tx_frames: 400 * u64::from(n),
            ..Counters::default()
        }),
    };
    vec![
        // Looks like a host behind a /32 segmentation gateway.
        make("mock-1", "Ethernet (demo)", 1, 1_000_000_000),
        make("mock-2", "USB LAN (demo)", 2, 2_500_000_000),
        make("mock-3", "Dock Ethernet (demo)", 3, 100_000_000),
        make(MOCK_BROKEN, "Faulty NIC (demo)", 4, 1_000_000_000),
        Adapter {
            wireless: true,
            full_duplex: None,
            wifi: Some(crate::platform::WifiLink {
                ssid: "Lab-WiFi".to_owned(),
                bssid: "02:00:00:00:10:01".to_owned(),
                signal_percent: 78,
                signal_dbm: None,
                rx_mbps: 866,
                tx_mbps: 780,
                channel: Some(44),
                standard: "Wi-Fi 5 (802.11ac)",
            }),
            ..make("mock-wifi", "Wi-Fi (demo)", 5, 866_000_000)
        },
    ]
}

fn spawn_os_poller(waker: Waker) -> Receiver<Snapshot> {
    let (sender, receiver) = channel();
    // Ends on the first send after the receiver is dropped.
    std::thread::spawn(move || {
        let mut duplex = BTreeMap::new();
        for round in 0u64.. {
            // The WMI query is comparatively slow; refresh it less often.
            if round % 10 == 0 {
                duplex = platform::duplex();
            }
            let adapters = platform::adapters().map(|mut list| {
                for a in &mut list {
                    a.full_duplex = duplex.get(&a.id.to_uppercase()).copied();
                }
                list
            });
            let snapshot = Snapshot {
                adapters,
                reduced_motion: platform::prefers_reduced_motion(),
            };
            if sender.send(snapshot).is_err() {
                break;
            }
            waker();
            std::thread::sleep(Duration::from_secs(1));
        }
    });
    receiver
}

impl Core {
    pub fn new(options: Options, waker: Waker) -> Self {
        let language = Settings::load(&options.dirs.data.join("settings.json")).language;
        let mut core = Core {
            dirs: options.dirs.clone(),
            live_dirs: options.dirs,
            graphics: String::new(),
            custom_frames: options.frames,
            settings: Settings::default(),
            history: History::empty(PathBuf::new()),
            labels: Labels::new(),
            labels_dirty: false,
            mock: None,
            driver: Driver::detect(),
            engine: Engine::new(waker.clone()),
            all_adapters: Vec::new(),
            snapshots: None,
            neighbors: BTreeMap::new(),
            cdp: Activity::default(),
            lldp: Activity::default(),
            started: Instant::now(),
            segments: BTreeMap::new(),
            listening_since: BTreeMap::new(),
            language,
            system_language: options.system_language,
            discovery_frames: BTreeMap::new(),
            malformed_frames: 0,
            failed_at: BTreeMap::new(),
            os_reduced_motion: platform::prefers_reduced_motion(),
            message: None,
            history_revision: 0,
            tools: Runner::default(),
            probe: None,
            probe_result: None,
            probe_adapter: String::new(),
            traffic: None,
            flows: None,
            meraki: None,
            enrichment: Enrichment::default(),
            blacklist: Default::default(),
            blacklist_loaded: Default::default(),
            alerts: Default::default(),
            waker,
            dialog: None,
        };
        core.set_mock(options.mock);
        core.load_blacklist();
        core
    }

    pub fn lang(&self) -> Lang {
        self.language.unwrap_or(self.system_language)
    }

    /// Kept in the real settings file, so demo mode does not change it.
    pub fn set_language(&mut self, language: Option<Lang>) {
        self.language = language;
        i18n::set(self.lang());
        let path = self.live_dirs.data.join("settings.json");
        let mut settings = Settings::load(&path);
        settings.language = language;
        if !self.is_mock() {
            self.settings.language = language;
        }
        if let Err(e) = settings.save(&path) {
            self.report_error(trf("Could not save settings: {}", &[&e]));
        }
    }

    /// Markdown report for one adapter.
    pub fn segmentation_report(&self, adapter: &Adapter) -> String {
        report::markdown(&report::Input {
            generated: Utc::now(),
            adapter,
            listening_since: self.listening_since.get(&adapter.id).copied(),
            capture_status: self.status(&adapter.id).label().to_owned(),
            segment: self.segments.get(&adapter.id),
            neighbors: self
                .neighbors
                .values()
                .map(|l| &l.record)
                .filter(|r| r.adapter_id == adapter.id)
                .collect(),
            simulated: self.is_mock(),
        })
    }

    pub fn is_listening(&self, adapter_id: &str) -> bool {
        self.listening_since.contains_key(adapter_id)
    }

    fn track_listening(&mut self) {
        let ids: Vec<String> = self.all_adapters.iter().map(|a| a.id.clone()).collect();
        self.listening_since.retain(|id, _| ids.contains(id));
        for id in ids {
            let listening = matches!(self.status(&id), Status::Active | Status::Waiting)
                && (self.mock.is_some() || self.engine.state(&id) == Some(&State::Listening));
            if listening {
                self.listening_since.entry(id).or_insert_with(Utc::now);
            } else {
                self.listening_since.remove(&id);
            }
        }
    }

    fn journal_dir(&self) -> PathBuf {
        self.dirs.data.clone()
    }

    /// Starts an active test, reporting why when it cannot start.
    pub fn start_test(&mut self, test: Test) {
        let (dir, waker) = (self.journal_dir(), self.waker.clone());
        if let Err(e) = self.tools.start(test, dir, waker) {
            self.report_error(i18n::tr_known(&e));
        }
    }

    /// Markdown of the last test and DHCP probe, for a support ticket.
    pub fn tools_report(&self) -> Option<String> {
        crate::active::report::markdown(
            Utc::now(),
            self.tools.last.as_ref(),
            self.probe_result
                .as_ref()
                .map(|r| (self.probe_adapter.as_str(), r)),
            self.is_mock(),
        )
    }

    /// Starts a traffic session on `adapter_id`; a running one is replaced.
    pub fn start_traffic(&mut self, adapter_id: &str, filter: &str) {
        self.traffic = None;
        if !filter.trim().is_empty()
            && let Ok(driver) = &self.driver
            && let Err(e) = driver.check_filter(&crate::capture::traffic_filter(filter))
        {
            return self.report_error(trf("The capture filter is not valid: {}", &[&e]));
        }
        let Some(adapter) = self
            .all_adapters
            .iter()
            .find(|a| a.id == adapter_id)
            .cloned()
        else {
            return self.report_error(tr("Adapter is not present."));
        };
        let session = if self.is_mock() {
            Session::demo(&adapter.name, self.waker.clone())
        } else {
            match &self.driver {
                Ok(driver) => {
                    let locals = adapter
                        .ipv4
                        .iter()
                        .chain(&adapter.ipv6)
                        .filter_map(|a| a.ip.parse().ok())
                        .collect();
                    Session::start(
                        driver,
                        &adapter.id,
                        &adapter.name,
                        locals,
                        filter,
                        self.waker.clone(),
                    )
                }
                Err(e) => return self.report_error(i18n::tr_known(e)),
            }
        };
        self.traffic = Some(session);
        self.alerts.begin_session();
        self.reload_enrichment();
    }

    pub fn stop_traffic(&mut self) {
        self.traffic = None;
    }

    /// Asks for a capture file and analyses it in the Traffic tab.
    pub fn choose_capture_file(&mut self) {
        self.ask_path(
            || {
                rfd::FileDialog::new()
                    .add_filter("Packet capture", &["pcap", "pcapng", "cap"])
                    .pick_file()
            },
            |core, path| core.open_capture_file(&path),
        );
    }

    /// Analyses a pcap or pcapng file. Files over `MAX_CAPTURE_FILE` are refused
    /// rather than loaded whole into memory.
    pub fn open_capture_file(&mut self, path: &std::path::Path) {
        const MAX_CAPTURE_FILE: u64 = 256 * 1024 * 1024;
        let name = path.file_name().map_or_else(
            || "capture".to_owned(),
            |n| n.to_string_lossy().into_owned(),
        );
        match std::fs::metadata(path) {
            Ok(m) if m.len() > MAX_CAPTURE_FILE => {
                return self.report_error(i18n::tr("The capture file is larger than 256 MB."));
            }
            Err(e) => return self.report_error(e.to_string()),
            Ok(_) => {}
        }
        let result = std::fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|data| replay::timed_frames(&data).map_err(|e| i18n::tr_known(e).to_owned()))
            .and_then(|frames| Session::offline(&name, std::sync::Arc::new(frames), None));
        match result {
            Ok(session) => self.traffic = Some(session),
            Err(e) => self.report_error(i18n::tr_known(&e)),
        }
    }

    /// Re-analyses the open capture file taking `local` as the PC.
    pub fn set_capture_local(&mut self, local: std::net::IpAddr) {
        let Some(offline) = self.traffic.as_ref().and_then(|s| s.offline.clone()) else {
            return;
        };
        if let Ok(session) = Session::offline(&offline.file_name, offline.frames, Some(local)) {
            self.traffic = Some(session);
        }
    }

    /// Starts listening for exported flows; a running collector is replaced.
    pub fn start_flows(&mut self, port: u16, only_from: Option<std::net::IpAddr>) {
        self.flows = None;
        match crate::flow::Collector::start(port, only_from, self.waker.clone()) {
            Ok(collector) => self.flows = Some(collector),
            Err(e) => self.report_error(crate::i18n::trf(
                "Could not listen on UDP port {}: {}",
                &[&port.to_string(), &e],
            )),
        }
    }

    pub fn stop_flows(&mut self) {
        self.flows = None;
    }

    /// Connects to the dashboard (simulated in demo mode) and asks for the
    /// organisations. The key is only held by the connection.
    pub fn connect_meraki(&mut self, key: &str) {
        let api: std::sync::Arc<dyn crate::meraki::Api> = if self.is_mock() {
            std::sync::Arc::new(crate::meraki::DemoApi)
        } else {
            std::sync::Arc::new(crate::meraki::Http::new(key))
        };
        let client = crate::meraki::Client::new(
            api,
            self.is_mock(),
            self.data_dir().to_owned(),
            self.waker.clone(),
        );
        client.organizations();
        self.meraki = Some(client);
    }

    pub fn disconnect_meraki(&mut self) {
        self.meraki = None;
    }

    /// Opens the geolocation files and, if allowed, the name resolver, using the
    /// DNS server of the adapter that is being analysed.
    pub fn reload_enrichment(&mut self) {
        let geo = match Geo::open(
            self.settings.geo_city_db.as_deref(),
            self.settings.geo_asn_db.as_deref(),
        ) {
            Ok(geo) => geo,
            Err(e) => {
                self.report_error(trf("Could not read the geolocation database: {}", &[&e]));
                Geo::default()
            }
        };
        let resolver = (self.settings.reverse_dns && !self.is_mock())
            .then(|| {
                let id = self.traffic.as_ref()?.adapter_id.clone();
                let adapter = self.all_adapters.iter().find(|a| a.id == id)?;
                let ip: std::net::IpAddr = adapter.dns_servers.first()?.parse().ok()?;
                Some(Resolver::start(std::net::SocketAddr::from((ip, 53))))
            })
            .flatten();
        self.enrichment = Enrichment::new(geo, resolver);
    }

    /// Reads the blacklist file named in the settings; an unreadable or
    /// oversized file leaves the list empty and says why.
    pub fn load_blacklist(&mut self) {
        use crate::traffic::blacklist::Blacklist;
        const MAX_FILE: u64 = 32 * 1024 * 1024;
        self.blacklist = Blacklist::default();
        self.blacklist_loaded = Default::default();
        let Some(path) = self.settings.blacklist_file.clone() else {
            return;
        };
        let text = match std::fs::metadata(&path) {
            Ok(m) if m.len() > MAX_FILE => {
                return self.report_error(tr("The blacklist file is larger than 32 MB."));
            }
            Err(e) => return self.report_error(trf("Could not read the blacklist: {}", &[&e])),
            Ok(_) => match std::fs::read(&path) {
                Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                Err(e) => {
                    return self.report_error(trf("Could not read the blacklist: {}", &[&e]));
                }
            },
        };
        let (list, loaded) = Blacklist::parse(&text);
        self.blacklist = list;
        self.blacklist_loaded = loaded;
    }

    /// Stars or unstars a host, service or program. The list is bounded.
    pub fn toggle_favorite(&mut self, key: &str) {
        const MAX_FAVORITES: usize = 500;
        if !self.settings.favorites.remove(key) && self.settings.favorites.len() < MAX_FAVORITES {
            self.settings.favorites.insert(key.to_owned());
        }
        self.save_settings();
    }

    pub fn choose_blacklist(&mut self) {
        self.ask_path(
            || {
                rfd::FileDialog::new()
                    .add_filter("Text", &["txt", "list", "csv", "ipset", "netset"])
                    .pick_file()
            },
            |core, path| core.set_blacklist(Some(path)),
        );
    }

    pub fn set_blacklist(&mut self, path: Option<PathBuf>) {
        self.settings.blacklist_file = path;
        self.save_settings();
        self.load_blacklist();
    }

    /// Chooses a database file for country/city (`city`) or network owner.
    pub fn choose_geo_database(&mut self, city: bool) {
        self.ask_path(
            || {
                rfd::FileDialog::new()
                    .add_filter("MaxMind DB", &["mmdb"])
                    .pick_file()
            },
            move |core, path| core.set_geo_database(city, Some(path)),
        );
    }

    pub fn set_geo_database(&mut self, city: bool, path: Option<PathBuf>) {
        if city {
            self.settings.geo_city_db = path;
        } else {
            self.settings.geo_asn_db = path;
        }
        self.save_settings();
        self.reload_enrichment();
    }

    pub fn set_reverse_dns(&mut self, on: bool) {
        self.settings.reverse_dns = on;
        self.save_settings();
        self.reload_enrichment();
    }

    fn save_pcap(&mut self, stem: &str, frames: &[Frame]) {
        if frames.is_empty() {
            return self.report_error(tr("There is nothing to export."));
        }
        // The frames of the moment of the click, whatever arrives meanwhile.
        let frames = frames.to_vec();
        let name = format!("{stem}-{}.pcap", Utc::now().format("%Y%m%d-%H%M%S"));
        self.ask_path(
            move || {
                rfd::FileDialog::new()
                    .set_file_name(name)
                    .add_filter("PCAP", &["pcap"])
                    .save_file()
            },
            move |core, path| match std::fs::File::create(&path)
                .and_then(|f| pcapfile::write(f, &frames))
            {
                Ok(()) => core.report(trf(
                    "Exported {} frames to {}",
                    &[&frames.len(), &path.display()],
                )),
                Err(e) => core.report_error(trf("Export failed: {}", &[&e])),
            },
        );
    }

    /// The headers kept by the traffic session, for Wireshark.
    pub fn export_traffic_pcap(&mut self) {
        let frames = self
            .traffic
            .as_ref()
            .map(Session::frames)
            .unwrap_or_default();
        self.save_pcap("network-toolbox-traffic", &frames);
    }

    /// The original CDP, LLDP, ARP and DHCP frames of the history, or of the
    /// chosen rows.
    pub fn export_history_pcap(&mut self, rows: Option<&[usize]>) {
        let all = self.history.records();
        let records: Vec<&Record> = match rows {
            None => all.iter().collect(),
            Some(rows) => {
                let mut rows = rows.to_vec();
                rows.sort_unstable();
                rows.iter().filter_map(|&i| all.get(i)).collect()
            }
        };
        let frames = crate::history::pcap_frames(records);
        self.save_pcap("network-toolbox-history", &frames);
    }

    pub fn dhcp_probe_pending(&self) -> bool {
        self.probe.is_some()
    }

    /// Sends one DHCP Discover from `adapter_id` and waits for the Offer that
    /// the capture on that adapter will see. No lease is requested.
    pub fn start_dhcp_probe(&mut self, adapter_id: &str) {
        let fail = |core: &mut Core, text: &str| {
            core.probe_result = Some(ProbeResult::Failed(text.to_owned()));
        };
        if !self.tools.unlocked {
            return self.report_error(tr(
                "Confirm that you are allowed to run active tests first.",
            ));
        }
        if self.is_mock() {
            return fail(self, "The DHCP probe needs live capture.");
        }
        if self.probe.is_some() {
            return;
        }
        if !self.is_listening(adapter_id) {
            return fail(
                self,
                "Start capture on this adapter first: the Offer is heard through it.",
            );
        }
        let Some(adapter) = self
            .all_adapters
            .iter()
            .find(|a| a.id == adapter_id)
            .cloned()
        else {
            return fail(self, "Adapter is not present.");
        };
        let mac: Vec<u8> = adapter
            .mac
            .split(':')
            .filter_map(|b| u8::from_str_radix(b, 16).ok())
            .collect();
        let Ok(mac) = <[u8; 6]>::try_from(mac) else {
            return fail(self, "The adapter has no usable MAC address.");
        };
        let local = adapter.ipv4.iter().find_map(|a| a.ip.parse().ok());
        if let Err(e) = crate::active::journal::record(
            &self.journal_dir(),
            "dhcp-probe",
            &format!("{} ({})", adapter.name, adapter.mac),
        ) {
            return self.report_error(trf("Could not write the test journal: {}", &[&e]));
        }
        let xid = dhcp::transaction_id();
        // Timing starts as the packet leaves; the Offer is matched by `xid`.
        let sent = Instant::now();
        match dhcp::send(local, &dhcp::discover(mac, xid)) {
            Ok(()) => {
                self.probe_result = None;
                self.probe_adapter = adapter.name.clone();
                self.probe = Some(PendingProbe {
                    adapter_id: adapter_id.to_owned(),
                    xid,
                    sent,
                });
            }
            Err(e) => self.probe_result = Some(ProbeResult::Failed(e)),
        }
    }

    pub fn dropped_frames(&self) -> u64 {
        self.engine.dropped_frames()
    }

    pub fn is_mock(&self) -> bool {
        self.mock.is_some()
    }

    /// Switches between live capture and sample replay. Each has its own
    /// history and settings, so demo data never mixes with real captures.
    pub fn set_mock(&mut self, mock: bool) {
        self.save_labels();
        self.engine.stop_all();
        self.neighbors.clear();
        self.discovery_frames.clear();
        self.cdp = Activity::default();
        self.lldp = Activity::default();
        self.started = Instant::now();
        self.segments.clear();
        self.listening_since.clear();
        i18n::set(self.lang());
        self.failed_at.clear();
        self.malformed_frames = 0;
        self.message = None;
        self.probe = None;
        self.probe_result = None;
        self.tools.cancel();
        self.traffic = None;

        self.dirs = self.live_dirs.clone();
        if mock {
            self.dirs.data = self.dirs.data.join("mock");
        }
        let settings_path = self.settings_path();
        let first_run = !settings_path.exists();
        self.settings = Settings::load(&settings_path);

        let path = self.dirs.data.join("history.jsonl");
        match History::open(path.clone()) {
            Ok(h) => self.history = h,
            Err(e) => {
                self.report_error(trf("Could not read history: {}", &[&e]));
                self.history = History::empty(path);
            }
        }
        self.history_revision += 1;
        self.labels = std::fs::read(self.labels_path())
            .ok()
            .and_then(|data| serde_json::from_slice(&data).ok())
            .unwrap_or_default();

        if mock {
            self.snapshots = None;
            self.all_adapters = mock_adapters();
            if first_run {
                self.settings.monitored = self.all_adapters.iter().map(|a| a.id.clone()).collect();
            }
            let frames = if self.custom_frames.is_empty() {
                replay::sample_frames()
            } else {
                self.custom_frames.clone()
            };
            let count = frames.len();
            self.mock = Some(Mock {
                frames,
                next: 0,
                due: Instant::now() + MOCK_INTERVAL,
            });
            // Populate immediately with one pass over the samples.
            for i in 0..count.min(MAX_NEIGHBORS) {
                self.replay_frame(i);
            }
            if self.custom_frames.is_empty() && self.settings.monitored.contains("mock-1") {
                for frame in replay::segmentation_frames() {
                    self.ingest("mock-1", &frame);
                }
            }
        } else {
            self.mock = None;
            self.all_adapters = platform::adapters().unwrap_or_default();
            self.snapshots = Some(spawn_os_poller(self.waker.clone()));
        }
    }

    fn settings_path(&self) -> PathBuf {
        self.dirs.data.join("settings.json")
    }

    fn labels_path(&self) -> PathBuf {
        self.dirs.data.join("labels.json")
    }

    pub fn set_label(&mut self, key: &str, label: String) {
        if label.is_empty() {
            self.labels.remove(key);
        } else {
            self.labels.insert(key.to_owned(), label);
        }
        self.labels_dirty = true;
    }

    pub fn save_labels(&mut self) {
        if !self.labels_dirty {
            return;
        }
        let path = self.labels_path();
        let result = std::fs::create_dir_all(&self.dirs.data).and_then(|()| {
            let temp = path.with_extension("tmp");
            std::fs::write(&temp, serde_json::to_vec_pretty(&self.labels)?)?;
            std::fs::rename(temp, &path)
        });
        match result {
            Ok(()) => self.labels_dirty = false,
            Err(e) => self.report_error(trf("Could not save socket names: {}", &[&e])),
        }
    }

    /// Asks for a destination and writes a text export there.
    pub fn save_text(&mut self, stem: &str, kind: &str, extension: &str, text: &str) {
        let name = format!("{stem}-{}.{extension}", Utc::now().format("%Y%m%d-%H%M%S"));
        let (kind, extension, text) = (kind.to_owned(), extension.to_owned(), text.to_owned());
        self.ask_path(
            move || {
                rfd::FileDialog::new()
                    .set_file_name(name)
                    .add_filter(kind, &[extension])
                    .save_file()
            },
            move |core, path| match std::fs::write(&path, text) {
                Ok(()) => core.report(trf("Exported to {}", &[&path.display()])),
                Err(e) => core.report_error(trf("Export failed: {}", &[&e])),
            },
        );
    }

    pub fn data_dir(&self) -> &std::path::Path {
        &self.dirs.data
    }

    pub fn cards_dir(&self) -> &std::path::Path {
        &self.dirs.cards
    }

    pub fn report(&mut self, text: impl Into<String>) {
        self.message = Some(Message {
            text: text.into(),
            error: false,
            at: Instant::now(),
        });
    }

    pub fn report_error(&mut self, text: impl Into<String>) {
        self.message = Some(Message {
            text: text.into(),
            error: true,
            at: Instant::now(),
        });
    }

    pub fn save_settings(&mut self) {
        if let Err(e) = self.settings.save(&self.settings_path()) {
            self.report_error(trf("Could not save settings: {}", &[&e]));
        }
    }

    pub fn adapters(&self) -> Vec<Adapter> {
        self.all_adapters
            .iter()
            .filter(|a| a.hardware || self.settings.show_virtual)
            .cloned()
            .collect()
    }

    pub fn set_monitored(&mut self, adapter_id: &str, on: bool) {
        if on {
            self.settings.monitored.insert(adapter_id.to_owned());
        } else {
            self.settings.monitored.remove(adapter_id);
            self.neighbors.retain(|k, _| k.adapter_id != adapter_id);
            self.failed_at.remove(adapter_id);
        }
        self.save_settings();
    }

    pub fn status(&self, adapter_id: &str) -> Status {
        if !self.settings.monitored.contains(adapter_id) {
            return Status::NotMonitored;
        }
        let has_neighbor = self.neighbors.keys().any(|k| k.adapter_id == adapter_id);
        let receiving = if has_neighbor {
            Status::Active
        } else {
            Status::Waiting
        };
        if self.mock.is_some() {
            return if adapter_id == MOCK_BROKEN {
                Status::Unavailable("Simulated driver error: access denied.".to_owned())
            } else {
                receiving
            };
        }
        match (&self.driver, self.engine.state(adapter_id)) {
            (Err(e), _) => Status::Unavailable(e.clone()),
            (_, Some(State::Failed(e))) => Status::Unavailable(e.clone()),
            (_, Some(State::Listening)) => receiving,
            (_, Some(State::Opening)) => Status::Waiting,
            (_, None) => Status::Unavailable("Adapter is not present.".to_owned()),
        }
    }

    pub fn retry_driver(&mut self) -> bool {
        self.engine.stop_all();
        self.failed_at.clear();
        self.driver = Driver::detect();
        match &self.driver {
            Ok(d) => {
                let text = trf("Capture driver detected: {}", &[&d.version]);
                self.report(text);
                true
            }
            Err(e) => {
                let text = e.clone();
                self.report_error(text);
                false
            }
        }
    }

    /// Parses one received frame, stores it and updates the live table.
    pub fn ingest(&mut self, adapter_id: &str, frame: &[u8]) {
        let neighbor = match parse::parse_frame(frame) {
            Ok(n) => n,
            Err(parse::ParseError::Malformed) => {
                self.malformed_frames += 1;
                return;
            }
            Err(parse::ParseError::NotDiscovery) => {
                self.observe(adapter_id, frame);
                return;
            }
        };
        match neighbor.protocol {
            Protocol::Cdp => self.cdp.add(frame.len()),
            Protocol::Lldp => self.lldp.add(frame.len()),
        }
        *self
            .discovery_frames
            .entry(adapter_id.to_owned())
            .or_default() += 1;
        let adapter = self.all_adapters.iter().find(|a| a.id == adapter_id);
        let record = Record {
            timestamp: Utc::now(),
            adapter_id: adapter_id.to_owned(),
            adapter_name: adapter.map(|a| a.name.clone()).unwrap_or_default(),
            adapter_mac: adapter.map(|a| a.mac.clone()).unwrap_or_default(),
            simulated: self.mock.is_some(),
            neighbor,
            raw_frame: hex(frame),
        };
        if let Err(e) = self.history.append(record.clone()) {
            self.report_error(trf("Could not write history: {}", &[&e]));
        }
        self.history_revision += 1;

        let key = Key::of(adapter_id, &record.neighbor);
        if record.neighbor.ttl == 0 {
            self.neighbors.remove(&key);
        } else if self.neighbors.len() < MAX_NEIGHBORS || self.neighbors.contains_key(&key) {
            let expires = Instant::now() + Duration::from_secs(record.neighbor.ttl.into());
            let first_seen = self
                .neighbors
                .get(&key)
                .map_or(record.timestamp, |l| l.first_seen);
            self.neighbors.insert(
                key,
                Live {
                    record,
                    first_seen,
                    expires,
                },
            );
        }
    }

    fn observe(&mut self, adapter_id: &str, frame: &[u8]) {
        let Some(observation) = netwatch::parse(frame) else {
            return;
        };
        let own_mac = self
            .all_adapters
            .iter()
            .find(|a| a.id == adapter_id)
            .map(|a| a.mac.clone())
            .unwrap_or_default();
        let segment = self.segments.entry(adapter_id.to_owned()).or_default();
        let now = Utc::now();
        match observation {
            Observation::Dhcp(d) => {
                if let Some(p) = &self.probe
                    && p.adapter_id == adapter_id
                    && d.from_server
                    && d.message == "Offer"
                    && d.xid == p.xid
                {
                    let ms = p.sent.elapsed().as_secs_f64() * 1000.0;
                    self.probe_result = Some(ProbeResult::Offer {
                        ms,
                        offer: Box::new(d),
                    });
                    self.probe = None;
                    return;
                }
                // Broadcast replies to other clients are not about this PC.
                if d.from_server && d.client_mac == own_mac && matches!(d.message, "Offer" | "ACK")
                {
                    segment.dhcp = Some((now, d));
                }
            }
            Observation::Arp(Arp {
                sender_mac,
                sender_ip,
                ..
            }) => {
                if sender_mac != own_mac
                    && !sender_ip.is_unspecified()
                    && (segment.hosts.len() < MAX_HOSTS || segment.hosts.contains_key(&sender_ip))
                {
                    segment.hosts.insert(sender_ip, (sender_mac, now));
                }
            }
        }
    }

    fn replay_frame(&mut self, index: usize) {
        let Some(frame) = self
            .mock
            .as_ref()
            .and_then(|m| m.frames.get(index))
            .cloned()
        else {
            return;
        };
        let id = ["mock-1", "mock-2"][index % 2];
        if self.settings.monitored.contains(id) {
            self.ingest(id, &frame);
        }
    }

    fn tick_mock(&mut self) {
        let Some(mock) = self.mock.as_mut() else {
            return;
        };
        if Instant::now() < mock.due || mock.frames.is_empty() {
            return;
        }
        mock.due = Instant::now() + MOCK_INTERVAL;
        let index = mock.next % mock.frames.len();
        mock.next += 1;
        for a in &mut self.all_adapters {
            if let Some(c) = a.counters.as_mut() {
                c.rx_frames += 37;
                c.tx_frames += 11;
            }
        }
        self.replay_frame(index);
    }

    /// Starts, stops and retries capture threads to match the selection.
    fn sync_captures(&mut self) {
        let Ok(driver) = self.driver.clone() else {
            return;
        };
        let wanted: Vec<String> = self
            .all_adapters
            .iter()
            .filter(|a| self.settings.monitored.contains(&a.id))
            .map(|a| a.id.clone())
            .collect();
        for id in self.engine.active_ids() {
            if !wanted.contains(&id) {
                self.engine.stop(&id);
            }
        }
        let now = Instant::now();
        for id in wanted {
            let start = match self.engine.state(&id) {
                None => true,
                Some(State::Failed(_)) => {
                    now.duration_since(*self.failed_at.entry(id.clone()).or_insert(now))
                        >= RETRY_AFTER
                }
                Some(_) => false,
            };
            if start {
                self.failed_at.remove(&id);
                let wireless = self.all_adapters.iter().any(|a| a.id == id && a.wireless);
                let profile = if wireless {
                    DISCOVERY_WIRELESS
                } else {
                    DISCOVERY
                };
                self.engine.start(&driver, &id, profile);
            }
        }
    }

    /// Runs a file dialog, then `then` with the chosen path. On Windows the
    /// native dialog keeps the window answering by itself, so it runs here.
    /// Elsewhere it runs on its own thread: a blocked interface thread makes the
    /// desktop report the application as not responding. One dialog at a time.
    pub fn ask_path(
        &mut self,
        pick: impl FnOnce() -> Option<PathBuf> + Send + 'static,
        then: impl FnOnce(&mut Core, PathBuf) + 'static,
    ) {
        if cfg!(windows) {
            if let Some(path) = pick() {
                then(self, path);
            }
            return;
        }
        if self.dialog.is_some() {
            return;
        }
        let (send, path) = std::sync::mpsc::channel();
        let waker = self.waker.clone();
        std::thread::spawn(move || {
            // The receiver is gone only when the application is closing.
            let _ = send.send(pick());
            waker();
        });
        self.dialog = Some(PendingDialog {
            path,
            then: Box::new(then),
        });
    }

    fn poll_dialog(&mut self) {
        let Some(pending) = &self.dialog else {
            return;
        };
        let answer = match pending.path.try_recv() {
            Ok(answer) => answer,
            Err(std::sync::mpsc::TryRecvError::Empty) => return,
            // The dialog thread ended without an answer.
            Err(std::sync::mpsc::TryRecvError::Disconnected) => None,
        };
        let pending = self.dialog.take();
        if let (Some(pending), Some(path)) = (pending, answer) {
            (pending.then)(self, path);
        }
    }

    pub fn tick(&mut self) {
        self.poll_dialog();
        let latest = self.snapshots.as_ref().and_then(|r| r.try_iter().last());
        if let Some(snapshot) = latest {
            self.os_reduced_motion = snapshot.reduced_motion;
            match snapshot.adapters {
                Ok(adapters) => self.all_adapters = adapters,
                Err(e) => self.report_error(e),
            }
        }
        for (id, frame) in self.engine.poll() {
            self.ingest(&id, &frame);
        }
        if self.mock.is_some() {
            self.tick_mock();
        } else {
            self.sync_captures();
        }
        self.track_listening();
        self.tools.poll();
        let now = Instant::now();
        if self
            .probe
            .as_ref()
            .is_some_and(|p| p.sent.elapsed() > PROBE_WAIT)
        {
            self.probe = None;
            self.probe_result = Some(ProbeResult::NoOffer);
        }
        self.neighbors.retain(|_, live| live.expires > now);
        // Confirmations fade away; errors stay until dismissed.
        if self
            .message
            .as_ref()
            .is_some_and(|m| !m.error && now.duration_since(m.at) > Duration::from_secs(8))
        {
            self.message = None;
        }
    }

    /// Saves and copies a card. History is not touched. Returns the image when
    /// it could be rendered and saved.
    pub fn share(&mut self, record: &Record) -> Option<RgbaImage> {
        let local = self
            .all_adapters
            .iter()
            .find(|a| a.id == record.adapter_id)
            .map(card::Local::from);
        let result = card::render(record, local.as_ref()).and_then(|image| {
            let path = card::save(&image, record, &self.dirs.cards)?;
            Ok((image, path))
        });
        match result {
            Err(e) => {
                self.report_error(trf("Could not save share card: {}", &[&e]));
                None
            }
            Ok((image, path)) => {
                match card::copy_to_clipboard(&image) {
                    Ok(()) => self.report(trf("Card copied and saved to {}", &[&path.display()])),
                    Err(e) => self.report_error(trf(
                        "Card saved to {}, but copying failed: {}",
                        &[&path.display(), &e],
                    )),
                }
                Some(image)
            }
        }
    }

    /// Asks for a destination, then writes the saved records, oldest first:
    /// all of them, or only those at `rows`.
    pub fn export(&mut self, rows: Option<&[usize]>, json: bool) {
        let (label, extension) = if json {
            ("JSON", "json")
        } else {
            ("CSV", "csv")
        };
        // The records are taken at the click: the history may change while the
        // dialog is open, and row numbers with it.
        let all = self.history.records();
        let records: Vec<Record> = match rows {
            None => all.to_vec(),
            Some(rows) => {
                // History is stored oldest first, so index order is time order.
                let mut rows = rows.to_vec();
                rows.sort_unstable();
                rows.iter().filter_map(|&i| all.get(i).cloned()).collect()
            }
        };
        let name = format!(
            "network-toolbox-history-{}.{extension}",
            Utc::now().format("%Y%m%d-%H%M%S")
        );
        self.ask_path(
            move || {
                rfd::FileDialog::new()
                    .set_file_name(name)
                    .add_filter(label, &[extension])
                    .save_file()
            },
            move |core, path| {
                let result = std::fs::File::create(&path).and_then(|file| {
                    if json {
                        history::write_json(file, records.iter())
                    } else {
                        history::write_csv(file, records.iter())
                    }
                });
                match result {
                    Ok(()) => core.report(trf(
                        "Exported {} events to {}",
                        &[&records.len(), &path.display()],
                    )),
                    Err(e) => core.report_error(trf("Export failed: {}", &[&e])),
                }
            },
        );
    }

    pub fn clear_history(&mut self) {
        match self.history.clear() {
            Ok(()) => self.report(tr("History cleared.")),
            Err(e) => self.report_error(trf("Could not clear history: {}", &[&e])),
        }
        self.history_revision += 1;
    }
}
