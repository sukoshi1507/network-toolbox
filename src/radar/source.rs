//! Where the levels come from: `iw` and `nmcli` on Linux, or a simulation. The
//! commands go through [`Runner`], so the tests need no radio.

use super::FinderTarget;
use std::collections::BTreeMap;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// 0 to 100 % onto -90 to -30 dBm. This is the radar's own scale, not the one
/// of `WifiLink::signal_percent`.
pub fn dbm_from_quality(percent: u8) -> i32 {
    -90 + (i32::from(percent.min(100)) * 60 + 50) / 100
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub ok: bool,
    pub stdout: String,
    /// Why it failed.
    pub error: String,
}

pub trait Runner: Send {
    /// Runs a program with its arguments, without a shell.
    fn run(&self, argv: &[&str]) -> Output;
}

/// Runs the real commands, and gives up on one that hangs.
#[derive(Debug, Default, Clone, Copy)]
pub struct System;

const TIMEOUT: Duration = Duration::from_secs(3);

impl Runner for System {
    fn run(&self, argv: &[&str]) -> Output {
        let failed = |error: String| Output {
            ok: false,
            stdout: String::new(),
            error,
        };
        let Some((program, arguments)) = argv.split_first() else {
            return failed("no command".to_owned());
        };
        let spawned = Command::new(program)
            .args(arguments)
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let mut child = match spawned {
            Ok(child) => child,
            Err(e) => return failed(format!("{program}: {e}")),
        };
        // Read aside: a long answer would otherwise fill the pipe and block.
        let reader = child.stdout.take().map(|mut pipe| {
            std::thread::spawn(move || {
                let mut data = Vec::new();
                let _ = pipe.read_to_end(&mut data);
                data
            })
        });
        let start = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if start.elapsed() < TIMEOUT => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return failed(format!("{program} did not answer"));
                }
            }
        };
        let data = reader.and_then(|r| r.join().ok()).unwrap_or_default();
        Output {
            ok: status.success(),
            stdout: String::from_utf8_lossy(&data).into_owned(),
            error: if status.success() {
                String::new()
            } else {
                format!("{program} failed")
            },
        }
    }
}

/// One access point of `iw dev <iface> scan dump`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub ssid: String,
    pub dbm: i32,
    /// When it was heard, in milliseconds since boot, where `iw` says it. The
    /// same value twice is the same measurement.
    pub stamp: Option<u64>,
}

/// `-51.00 dBm` as -51.
fn level(text: &str) -> Option<i32> {
    let value: f64 = text.split_whitespace().next()?.parse().ok()?;
    Some(value.round() as i32)
}

/// Access points by lower-case BSSID.
pub fn parse_scan_dump(text: &str) -> BTreeMap<String, Seen> {
    let mut out = BTreeMap::new();
    let mut current: Option<(String, Option<i32>, String, Option<u64>)> = None;
    let mut keep = |entry: Option<(String, Option<i32>, String, Option<u64>)>| {
        if let Some((bssid, Some(dbm), ssid, stamp)) = entry {
            out.insert(bssid, Seen { ssid, dbm, stamp });
        }
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("BSS ") {
            let bssid = rest.split(['(', ' ']).next().unwrap_or("").to_lowercase();
            keep(current.replace((bssid, None, String::new(), None)));
            continue;
        }
        let (Some(entry), Some(field)) = (current.as_mut(), line.strip_prefix('\t')) else {
            continue;
        };
        if let Some(value) = field.strip_prefix("signal: ") {
            entry.1 = level(value);
        } else if let Some(value) = field.strip_prefix("SSID:") {
            entry.2 = value.strip_prefix(' ').unwrap_or(value).to_owned();
        } else if let Some(value) = field
            .strip_prefix("last seen: ")
            .and_then(|v| v.strip_suffix("s [boottime]"))
            && let Ok(seconds) = value.parse::<f64>()
        {
            entry.3 = Some((seconds * 1000.0) as u64);
        }
    }
    keep(current);
    out
}

/// BSSID and level of the current association, from `iw dev <iface> link`.
pub fn parse_link(text: &str) -> Option<(String, i32)> {
    let bssid = text
        .lines()
        .next()?
        .strip_prefix("Connected to ")?
        .split_whitespace()
        .next()?
        .to_lowercase();
    let dbm = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("signal: "))
        .and_then(level)?;
    Some((bssid, dbm))
}

/// `(bssid, percent)` rows of `nmcli -t -f BSSID,SIGNAL device wifi list`,
/// where the colons of the address are escaped.
pub fn parse_cache(text: &str) -> Vec<(String, u8)> {
    text.lines()
        .filter_map(|line| {
            let plain = line.replace("\\:", "-");
            let (bssid, rest) = plain.split_once(':')?;
            let percent = rest.split(':').next()?.parse().ok()?;
            Some((bssid.replace('-', ":").to_lowercase(), percent))
        })
        .collect()
}

/// Asks for a new scan: `iw` first, which needs privileges, then
/// NetworkManager. This transmits probe requests.
pub fn refresh_scan(runner: &dyn Runner, iface: &str) -> (bool, String) {
    if !iface.is_empty() && runner.run(&["iw", "dev", iface, "scan", "trigger"]).ok {
        return (true, "scan triggered".to_owned());
    }
    let mut argv = vec!["nmcli", "device", "wifi", "rescan"];
    if !iface.is_empty() {
        argv.extend(["ifname", iface]);
    }
    let answer = runner.run(&argv);
    if answer.ok {
        (true, "scan requested".to_owned())
    } else {
        (false, answer.error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Measurement {
    pub dbm: i32,
    /// Identifies a measurement that may be read again; `None` for a live one.
    pub stamp: Option<u64>,
}

pub trait Source: Send {
    /// The level of the target now, or `None` when it is not heard.
    fn sample(&mut self, target: &FinderTarget) -> Option<Measurement>;
    /// The interface in use.
    fn receiver(&self) -> String;
    /// Whether new scans may be asked for.
    fn set_active_scan(&mut self, _on: bool) {}
}

/// Time between two scans asked for by an active source.
const RESCAN: Duration = Duration::from_secs(4);
/// A cached level that does not change still counts this often.
const CACHE_REPEAT: Duration = Duration::from_secs(5);

/// A managed Wi-Fi interface. Passive unless `active_scan` is set: the levels
/// of other access points then only change when the system scans by itself.
pub struct Linux<R: Runner> {
    runner: R,
    iface: String,
    active_scan: bool,
    scanned: Option<Instant>,
    cached: Option<(String, u8, Instant, u64)>,
}

impl<R: Runner> Linux<R> {
    pub fn new(runner: R, iface: impl Into<String>) -> Self {
        Linux {
            runner,
            iface: iface.into(),
            active_scan: false,
            scanned: None,
            cached: None,
        }
    }

    /// The level from NetworkManager's cache, which carries no time.
    fn cached_level(&mut self, bssid: &str) -> Option<Measurement> {
        let answer = self.runner.run(&[
            "nmcli",
            "-t",
            "-f",
            "BSSID,SIGNAL",
            "device",
            "wifi",
            "list",
            "ifname",
            &self.iface,
            "--rescan",
            "no",
        ]);
        let percent = parse_cache(&answer.stdout)
            .into_iter()
            .find(|(b, _)| b == bssid)?
            .1;
        let now = Instant::now();
        let stamp = match &self.cached {
            Some((b, p, since, stamp))
                if b == bssid && *p == percent && now - *since < CACHE_REPEAT =>
            {
                *stamp
            }
            old => {
                let stamp = old.as_ref().map_or(0, |c| c.3 + 1);
                self.cached = Some((bssid.to_owned(), percent, now, stamp));
                stamp
            }
        };
        Some(Measurement {
            dbm: dbm_from_quality(percent),
            stamp: Some(stamp),
        })
    }
}

impl<R: Runner> Source for Linux<R> {
    fn sample(&mut self, target: &FinderTarget) -> Option<Measurement> {
        let bssid = target.bssid.to_lowercase();
        let link = self.runner.run(&["iw", "dev", &self.iface, "link"]);
        if let Some((connected, dbm)) = parse_link(&link.stdout)
            && connected == bssid
        {
            return Some(Measurement { dbm, stamp: None });
        }
        if self.active_scan && self.scanned.is_none_or(|t| t.elapsed() >= RESCAN) {
            // A refusal is not fatal: the cache is still read.
            let _ = refresh_scan(&self.runner, &self.iface);
            self.scanned = Some(Instant::now());
        }
        let dump = self.runner.run(&["iw", "dev", &self.iface, "scan", "dump"]);
        if let Some(seen) = parse_scan_dump(&dump.stdout).get(&bssid) {
            return Some(Measurement {
                dbm: seen.dbm,
                stamp: seen.stamp,
            });
        }
        self.cached_level(&bssid)
    }

    fn receiver(&self) -> String {
        self.iface.clone()
    }

    fn set_active_scan(&mut self, on: bool) {
        self.active_scan = on;
    }
}

/// An access point that can be hunted, with its last known level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    pub target: FinderTarget,
    pub dbm: Option<i32>,
}

/// The fields of a line of `nmcli -t`, where `:` and `\` are escaped.
fn fields(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut letters = line.chars();
    while let Some(c) = letters.next() {
        match c {
            ':' => out.push(String::new()),
            '\\' => out
                .last_mut()
                .into_iter()
                .for_each(|f| f.extend(letters.next())),
            c => out.last_mut().into_iter().for_each(|f| f.push(c)),
        }
    }
    out
}

/// The access points the system already knows, strongest first. Nothing is
/// transmitted.
pub fn list_networks(runner: &dyn Runner, iface: &str) -> Vec<Network> {
    let dump = runner.run(&["iw", "dev", iface, "scan", "dump"]);
    let mut seen = parse_scan_dump(&dump.stdout);
    let cache = runner.run(&[
        "nmcli",
        "-t",
        "-f",
        "BSSID,SIGNAL,CHAN,SECURITY,SSID",
        "device",
        "wifi",
        "list",
        "ifname",
        iface,
        "--rescan",
        "no",
    ]);
    let mut out: Vec<Network> = cache
        .stdout
        .lines()
        .filter_map(|line| {
            let [bssid, percent, channel, security, ssid] =
                <[String; 5]>::try_from(fields(line)).ok()?;
            let bssid = bssid.to_lowercase();
            let quality = percent.parse().ok().map(dbm_from_quality);
            let dbm = seen.remove(&bssid).map(|s| s.dbm).or(quality);
            Some(Network {
                target: FinderTarget {
                    ssid,
                    bssid,
                    channel,
                    security,
                },
                dbm,
            })
        })
        .collect();
    // Without NetworkManager, or for what only the kernel has heard.
    out.extend(seen.into_iter().map(|(bssid, s)| Network {
        target: FinderTarget {
            ssid: s.ssid,
            bssid,
            ..FinderTarget::default()
        },
        dbm: Some(s.dbm),
    }));
    out.sort_by_key(|n| std::cmp::Reverse(n.dbm));
    out
}

/// A target that comes and goes, for demos and tests.
#[derive(Debug, Default)]
pub struct Simulation {
    step: u32,
}

impl Source for Simulation {
    fn sample(&mut self, _: &FinderTarget) -> Option<Measurement> {
        let t = f64::from(self.step);
        self.step = self.step.wrapping_add(1);
        let walk = 18.0 * (t / 60.0).sin();
        let noise = 2.0 * (t * 2.3).sin() * (t * 0.7).cos();
        Some(Measurement {
            dbm: (-62.0 + walk + noise).round() as i32,
            stamp: None,
        })
    }

    fn receiver(&self) -> String {
        "sim".to_owned()
    }
}
