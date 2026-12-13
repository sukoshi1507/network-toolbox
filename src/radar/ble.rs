//! Bluetooth LE levels, read from a `bluetoothctl` kept running. BlueZ
//! discovery is active: it sends scan requests, so a [`Scanner`] must only be
//! started when the user asked for it.

use super::FinderTarget;
use super::source::{Measurement, Network, Source};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// A device not heard for this long leaves the list.
const FRESH: Duration = Duration::from_secs(30);
/// Time `bluetoothctl` needs to reach BlueZ before it takes commands.
const STARTUP: Duration = Duration::from_millis(500);
/// `duplicate-data` makes BlueZ report every level, not only large changes.
const COMMANDS: [&str; 5] = [
    "menu scan",
    "transport le",
    "duplicate-data on",
    "back",
    "scan on",
];

/// What one line of `bluetoothctl` says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Level(String, i32),
    Name(String, String),
    Gone(String),
    /// No controller, or it is off or blocked.
    Refused,
}

/// Without the colours and the control characters of the interactive prompt.
fn plain(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut letters = line.chars();
    while let Some(c) = letters.next() {
        if c == '\u{1b}' {
            // An escape sequence ends with a letter.
            for next in letters.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
        } else if !c.is_control() {
            out.push(c);
        }
    }
    out
}

/// `AA:BB:CC:DD:EE:FF`, or with dashes as BlueZ names a nameless device.
fn is_address(text: &str, separator: char) -> bool {
    text.len() == 17
        && text.split(separator).count() == 6
        && text
            .split(separator)
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// `-60`, or `0xffffffc4 (-60)`.
fn level(text: &str) -> Option<i32> {
    let text = text.trim();
    let text = match text.split_once('(') {
        Some((_, inside)) => inside.strip_suffix(')')?,
        None => text,
    };
    text.parse().ok()
}

pub fn parse_line(line: &str) -> Option<Event> {
    let line = plain(line);
    if line.contains("Failed to start discovery") || line.contains("No default controller") {
        return Some(Event::Refused);
    }
    let (kind, rest) = ["[NEW] Device ", "[CHG] Device ", "[DEL] Device "]
        .iter()
        .find_map(|tag| line.find(tag).map(|at| (*tag, &line[at + tag.len()..])))?;
    let (address, rest) = rest.split_once(' ').unwrap_or((rest, ""));
    if !is_address(address, ':') {
        return None;
    }
    let address = address.to_lowercase();
    let named = |name: &str| {
        let name = name.trim();
        (!name.is_empty() && !is_address(name, '-'))
            .then(|| Event::Name(address.clone(), name.to_owned()))
    };
    match kind {
        "[DEL] Device " => Some(Event::Gone(address)),
        "[NEW] Device " => named(rest),
        _ => {
            if let Some(value) = rest.strip_prefix("RSSI:") {
                level(value).map(|dbm| Event::Level(address, dbm))
            } else {
                rest.strip_prefix("Name: ")
                    .or_else(|| rest.strip_prefix("Alias: "))
                    .and_then(named)
            }
        }
    }
}

#[derive(Debug)]
struct Device {
    address: String,
    name: String,
    /// The last level, and when it was heard.
    level: Option<(i32, Instant)>,
    count: u64,
}

/// The devices heard, in the order they were first known.
#[derive(Debug, Default)]
pub struct Table {
    devices: Vec<Device>,
    refused: bool,
}

impl Table {
    fn device(&mut self, address: String) -> &mut Device {
        let at = self.devices.iter().position(|d| d.address == address);
        let at = at.unwrap_or_else(|| {
            self.devices.push(Device {
                address,
                name: String::new(),
                level: None,
                count: 0,
            });
            self.devices.len() - 1
        });
        &mut self.devices[at]
    }

    pub fn apply(&mut self, event: Event, now: Instant) {
        match event {
            Event::Level(address, dbm) => {
                let device = self.device(address);
                device.level = Some((dbm, now));
                device.count += 1;
            }
            Event::Name(address, name) => self.device(address).name = name,
            Event::Gone(address) => self.devices.retain(|d| d.address != address),
            Event::Refused => self.refused = true,
        }
    }

    /// The devices heard lately. The order does not follow the levels, so the
    /// list does not move under the pointer.
    pub fn networks(&self, now: Instant) -> Vec<Network> {
        self.devices
            .iter()
            .filter_map(|d| {
                let (dbm, at) = d.level?;
                (now.duration_since(at) < FRESH).then(|| Network {
                    target: FinderTarget {
                        ssid: d.name.clone(),
                        bssid: d.address.clone(),
                        ..FinderTarget::default()
                    },
                    dbm: Some(dbm),
                })
            })
            .collect()
    }

    /// The last level of a device; the stamp tells whether it was read before.
    pub fn sample(&self, address: &str, now: Instant) -> Option<Measurement> {
        let device = self.devices.iter().find(|d| d.address == address)?;
        let (dbm, at) = device.level?;
        (now.duration_since(at) < FRESH).then_some(Measurement {
            dbm,
            stamp: Some(device.count),
        })
    }
}

/// What a scanner hears, shared with the reader of its levels.
#[derive(Debug, Clone, Default)]
pub struct Heard(Arc<Mutex<Table>>);

impl Heard {
    fn lock(&self) -> MutexGuard<'_, Table> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn apply(&self, event: Event) {
        self.lock().apply(event, Instant::now());
    }

    pub fn networks(&self) -> Vec<Network> {
        self.lock().networks(Instant::now())
    }

    /// Whether the system would not scan.
    pub fn refused(&self) -> bool {
        self.lock().refused
    }
}

/// A scan in progress. Dropping it ends `bluetoothctl`, and BlueZ then stops
/// the discovery it asked for.
pub struct Scanner {
    child: Child,
    /// Keeps the input of `bluetoothctl` open while present.
    _open: Sender<()>,
}

impl Scanner {
    /// Forgets what was heard before, then scans. This transmits.
    pub fn start(heard: &Heard) -> std::io::Result<Self> {
        *heard.lock() = Table::default();
        let mut child = Command::new("bluetoothctl")
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let (open, closed) = channel::<()>();
        if let Some(mut input) = child.stdin.take() {
            std::thread::spawn(move || {
                std::thread::sleep(STARTUP);
                for command in COMMANDS {
                    if writeln!(input, "{command}").is_err() {
                        return;
                    }
                }
                // Returns when the scanner is dropped.
                let _ = closed.recv();
            });
        }
        if let Some(output) = child.stdout.take() {
            let heard = heard.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(output);
                let mut line = Vec::new();
                // Names are not always valid UTF-8.
                while reader.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
                    if let Some(event) = parse_line(&String::from_utf8_lossy(&line)) {
                        heard.apply(event);
                    }
                    line.clear();
                }
            });
        }
        Ok(Scanner { child, _open: open })
    }
}

impl Drop for Scanner {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The levels of one Bluetooth device, among what a scanner hears.
pub struct Ble(pub Heard);

impl Source for Ble {
    fn sample(&mut self, target: &FinderTarget) -> Option<Measurement> {
        self.0.lock().sample(&target.bssid, Instant::now())
    }

    fn receiver(&self) -> String {
        "Bluetooth".to_owned()
    }
}

/// Whether this Linux machine has a Bluetooth controller.
pub fn available() -> bool {
    std::fs::read_dir("/sys/class/bluetooth").is_ok_and(|mut entries| entries.next().is_some())
}
