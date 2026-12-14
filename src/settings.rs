//! User settings and application directories.
//!
//! The history beside them is capped: past 10 MB ([`crate::history`]) its oldest events are dropped at the next start.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::{fs, io};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Adapter IDs the user chose to monitor.
    pub monitored: BTreeSet<String>,
    pub show_virtual: bool,
    /// Disable animation even when Windows allows it.
    pub reduce_motion: bool,
    /// `None` follows the Windows display language.
    pub language: Option<crate::i18n::Lang>,
    /// MaxMind DB files for country, city and network owner of remote hosts.
    pub geo_city_db: Option<PathBuf>,
    pub geo_asn_db: Option<PathBuf>,
    /// Text file of addresses and ranges to highlight when a session meets them.
    pub blacklist_file: Option<PathBuf>,
    /// What a traffic session tells the user about.
    pub alerts: crate::traffic::alerts::Rules,
    /// Colour theme of the window.
    pub theme: crate::ui::theme::Theme,
    /// Hosts, services and programs the user starred (`h:ip`, `s:name`, `p:name`).
    pub favorites: BTreeSet<String>,
    /// Ask the adapter's DNS server for the names of remote hosts. Off by
    /// default: it tells that server which addresses this PC talks to.
    pub reverse_dns: bool,
    /// The music of the animated help is switched off.
    pub help_muted: bool,
    /// Clicks of the radar, faster as the signal grows.
    pub geiger_sound: bool,
    /// Keep the hunted network's name off the screen, for recordings.
    pub radar_hide_target: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            monitored: Default::default(),
            show_virtual: false,
            reduce_motion: false,
            language: None,
            geo_city_db: None,
            geo_asn_db: None,
            blacklist_file: None,
            alerts: Default::default(),
            theme: Default::default(),
            favorites: Default::default(),
            reverse_dns: false,
            help_muted: false,
            geiger_sound: true,
            radar_hide_target: true,
        }
    }
}

impl Settings {
    pub fn load(path: &Path) -> Self {
        fs::read(path)
            .ok()
            .and_then(|data| serde_json::from_slice(&data).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let temp = path.with_extension("tmp");
        fs::write(&temp, serde_json::to_vec_pretty(self)?)?;
        fs::rename(temp, path)
    }
}

#[derive(Debug, Clone)]
pub struct Dirs {
    /// History and settings.
    pub data: PathBuf,
    /// Share card PNGs.
    pub cards: PathBuf,
}

fn env_dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

impl Dirs {
    /// `%APPDATA%\NetworkToolbox` and `%USERPROFILE%\Pictures\NetworkToolbox` on Windows.
    pub fn default_for_user() -> Self {
        let home = env_dir("USERPROFILE")
            .or_else(|| env_dir("HOME"))
            .unwrap_or_else(|| PathBuf::from("."));
        let data = env_dir("APPDATA")
            .map(|d| d.join(crate::brand::FOLDER))
            .unwrap_or_else(|| home.join(".local/share/network-toolbox"));
        Dirs {
            data,
            cards: home.join("Pictures").join(crate::brand::FOLDER),
        }
    }
}
