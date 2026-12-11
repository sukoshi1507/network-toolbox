//! Read-only access to the Meraki Dashboard API: organisations, networks,
//! devices and switch port status. Every call is a GET; nothing is changed on
//! the dashboard. The API key lives in memory only.

mod demo;
mod http;
mod parse;

pub use demo::DemoApi;
pub use http::Http;
pub use parse::{
    Device, Network, Organization, Port, parse_devices, parse_networks, parse_organizations,
    parse_ports,
};

use crate::capture::Waker;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub const BASE: &str = "https://api.meraki.com/api/v1";

/// One GET against the Dashboard API; `path` starts with `/`.
pub trait Api: Send + Sync {
    fn get(&self, path: &str) -> Result<String, String>;
}

#[derive(Default)]
pub struct State {
    pub organizations: Vec<Organization>,
    pub networks: Vec<Network>,
    pub devices: Vec<Device>,
    pub ports: Vec<Port>,
    /// The serial the ports belong to.
    pub ports_of: String,
    /// Requests in flight.
    pub busy: usize,
    pub error: Option<String>,
}

/// Runs requests on worker threads and keeps their results for the interface.
pub struct Client {
    api: Arc<dyn Api>,
    state: Arc<Mutex<State>>,
    waker: Waker,
    /// Where each request is journalled (the same journal as the active tests).
    journal_dir: PathBuf,
    pub demo: bool,
}

impl Client {
    pub fn new(api: Arc<dyn Api>, demo: bool, journal_dir: PathBuf, waker: Waker) -> Client {
        Client {
            api,
            state: Arc::default(),
            waker,
            journal_dir,
            demo,
        }
    }

    pub fn with_state<R>(&self, f: impl FnOnce(&State) -> R) -> Option<R> {
        self.state.lock().ok().map(|s| f(&s))
    }

    pub fn organizations(&self) {
        self.run("/organizations".to_owned(), |s, body| {
            s.organizations = parse_organizations(body)?;
            s.networks.clear();
            s.devices.clear();
            s.ports.clear();
            Ok(())
        });
    }

    pub fn networks(&self, organization: &str) {
        let path = format!("/organizations/{}/networks?perPage=1000", enc(organization));
        self.run(path, |s, body| {
            s.networks = parse_networks(body)?;
            s.devices.clear();
            s.ports.clear();
            Ok(())
        });
    }

    pub fn devices(&self, network: &str) {
        let path = format!("/networks/{}/devices", enc(network));
        self.run(path, |s, body| {
            s.devices = parse_devices(body)?;
            s.ports.clear();
            Ok(())
        });
    }

    pub fn ports(&self, serial: &str) {
        let path = format!("/devices/{}/switch/ports/statuses", enc(serial));
        let serial = serial.to_owned();
        self.run(path, move |s, body| {
            s.ports = parse_ports(body)?;
            s.ports_of = serial;
            Ok(())
        });
    }

    fn run(
        &self,
        path: String,
        apply: impl FnOnce(&mut State, &str) -> Result<(), String> + Send + 'static,
    ) {
        if let Ok(mut s) = self.state.lock() {
            s.busy += 1;
            s.error = None;
        }
        let (api, state, waker, dir) = (
            self.api.clone(),
            self.state.clone(),
            self.waker.clone(),
            self.journal_dir.clone(),
        );
        let demo = self.demo;
        std::thread::spawn(move || {
            // The journal records what was asked, never the key.
            if !demo {
                let _ = crate::active::journal::record(&dir, "meraki-api", &path);
            }
            let result = api.get(&path).and_then(|body| {
                let mut s = state.lock().map_err(|_| "internal error".to_owned())?;
                apply(&mut s, &body)
            });
            if let Ok(mut s) = state.lock() {
                s.busy = s.busy.saturating_sub(1);
                if let Err(e) = result {
                    s.error = Some(e);
                }
            }
            waker();
        });
    }
}

/// Percent-encodes a path segment. Identifiers are alphanumeric in practice;
/// anything else must not change the path.
fn enc(segment: &str) -> String {
    segment
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}
