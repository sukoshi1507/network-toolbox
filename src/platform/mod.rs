//! Operating-system information: adapters, counters, accessibility and
//! installation details.

#[cfg(unix)]
pub mod linux;
#[cfg(target_os = "linux")]
pub mod nl80211;
#[cfg(windows)]
mod windows;

use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub rx_errors: u64,
    pub rx_discards: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub ip: String,
    pub prefix: u8,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Adapter {
    /// Interface GUID including braces; Npcap calls it `\Device\NPF_{GUID}`.
    pub id: String,
    pub name: String,
    pub description: String,
    pub mac: String,
    pub up: bool,
    pub hardware: bool,
    pub link_speed_bps: Option<u64>,
    pub ipv4: Vec<Address>,
    pub ipv6: Vec<Address>,
    pub dhcp: bool,
    pub dhcp_server: Option<String>,
    /// Unix seconds. A start without an end is an infinite lease.
    pub lease_obtained: Option<i64>,
    pub lease_expires: Option<i64>,
    pub dns_servers: Vec<String>,
    pub dns_suffix: String,
    pub gateways: Vec<String>,
    pub full_duplex: Option<bool>,
    /// An 802.11 (Wi-Fi) adapter. CDP and LLDP rarely reach wireless clients,
    /// and duplex does not apply.
    pub wireless: bool,
    /// The current Wi-Fi association, when the adapter is connected.
    pub wifi: Option<WifiLink>,
    pub counters: Option<Counters>,
}

/// What the system reports about a connected Wi-Fi adapter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WifiLink {
    /// Empty when Windows hides it (location access is off).
    pub ssid: String,
    pub bssid: String,
    /// 0 to 100, as Windows computes it (the same scale from dBm on Linux).
    pub signal_percent: u8,
    /// The raw level, where the system gives it (Linux).
    pub signal_dbm: Option<i32>,
    pub rx_mbps: u32,
    pub tx_mbps: u32,
    pub channel: Option<u32>,
    pub standard: &'static str,
}

impl Adapter {
    pub fn duplex_text(&self) -> &'static str {
        match self.full_duplex {
            Some(true) => "Full",
            Some(false) => "Half",
            None if self.wireless => "Not applicable (Wi-Fi)",
            None => "Not reported",
        }
    }
}

/// Dotted subnet mask for an IPv4 prefix length.
pub fn subnet_mask(prefix: u8) -> String {
    let bits = u32::MAX
        .checked_shl(32 - u32::from(prefix.min(32)))
        .unwrap_or(0);
    std::net::Ipv4Addr::from(bits).to_string()
}

/// Ethernet and Wi-Fi adapters known to the OS.
#[cfg(windows)]
pub fn adapters() -> Result<Vec<Adapter>, String> {
    windows::adapters()
}

/// Adapters of a Linux host.
#[cfg(unix)]
pub fn adapters() -> Result<Vec<Adapter>, String> {
    linux::adapters()
}

#[cfg(not(any(windows, unix)))]
pub fn adapters() -> Result<Vec<Adapter>, String> {
    Ok(Vec::new())
}

/// Full-duplex flag by adapter ID. Uses WMI, so call it off the UI thread.
#[cfg(windows)]
pub fn duplex() -> BTreeMap<String, bool> {
    windows::duplex()
}

#[cfg(unix)]
pub fn duplex() -> BTreeMap<String, bool> {
    linux::duplex()
}

#[cfg(not(any(windows, unix)))]
pub fn duplex() -> BTreeMap<String, bool> {
    BTreeMap::new()
}

/// True when Windows "Animation effects" are turned off.
#[cfg(windows)]
pub fn prefers_reduced_motion() -> bool {
    windows::prefers_reduced_motion()
}

#[cfg(not(windows))]
pub fn prefers_reduced_motion() -> bool {
    false
}

/// True when the Windows display language is French.
#[cfg(windows)]
pub fn prefers_french() -> bool {
    windows::prefers_french()
}

#[cfg(unix)]
pub fn prefers_french() -> bool {
    linux::prefers_french()
}

#[cfg(not(any(windows, unix)))]
pub fn prefers_french() -> bool {
    false
}

/// True when running from an MSIX package (such as a Store install).
#[cfg(windows)]
pub fn is_packaged() -> bool {
    windows::is_packaged()
}

#[cfg(not(windows))]
pub fn is_packaged() -> bool {
    false
}

/// Opens the classic "Network Connections" control panel.
#[cfg(windows)]
pub fn open_network_connections() -> Result<(), String> {
    windows::open_network_connections()
}

#[cfg(not(windows))]
pub fn open_network_connections() -> Result<(), String> {
    Err("Network Connections is only available on Windows.".to_owned())
}

pub fn format_speed(bps: Option<u64>) -> String {
    match bps {
        None => "Unknown".to_owned(),
        Some(b) if b >= 1_000_000_000 => format!("{} Gbps", trim(b as f64 / 1e9)),
        Some(b) => format!("{} Mbps", trim(b as f64 / 1e6)),
    }
}

fn trim(value: f64) -> String {
    let s = format!("{value:.1}");
    s.strip_suffix(".0").unwrap_or(&s).to_owned()
}

/// Lets `--doctor` print in the terminal it was started from (Windows window programs have none of their own).
pub fn attach_console() {
    #[cfg(windows)]
    windows::attach_console();
}
