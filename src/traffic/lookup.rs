//! What is known about a remote address: country, city and network owner from
//! databases the user supplies (nothing is sent anywhere), and, only when the
//! user turns it on, the name registered for it in DNS.
//!
//! The databases are MaxMind DB files (GeoLite2, DB-IP lite and others). None is
//! bundled: their licences differ and they age quickly.

use super::packet::is_local_network;
use crate::active::dns;
use maxminddb::{Reader, geoip2};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Cached answers kept; the oldest half is dropped beyond this.
const CACHE: usize = 4096;
/// DNS name requests allowed per session, and queued at once.
const MAX_NAME_REQUESTS: usize = 500;
const MAX_QUEUE: usize = 128;
const NAME_TIMEOUT: Duration = Duration::from_millis(1500);
/// At most about ten requests a second.
const NAME_PACE: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Info {
    pub country_code: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub asn: Option<u32>,
    pub organization: Option<String>,
    pub domain: Option<String>,
    /// A name has been asked for and the answer has not come back yet.
    pub name_pending: bool,
}

impl Info {
    pub fn is_empty(&self) -> bool {
        *self == Info::default()
    }

    /// "FR, Paris" or "FR".
    pub fn place(&self) -> String {
        let code = self
            .country_code
            .as_deref()
            .or(self.country.as_deref())
            .unwrap_or("");
        match (&self.city, code.is_empty()) {
            (Some(city), false) => format!("{code}, {city}"),
            (Some(city), true) => city.clone(),
            (None, _) => code.to_owned(),
        }
    }

    /// "AS15169 Google LLC".
    pub fn network(&self) -> String {
        match (self.asn, &self.organization) {
            (Some(n), Some(o)) => format!("AS{n} {o}"),
            (Some(n), None) => format!("AS{n}"),
            (None, Some(o)) => o.clone(),
            (None, None) => String::new(),
        }
    }
}

/// Offline lookups in up to two database files.
#[derive(Default)]
pub struct Geo {
    city: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
}

impl Geo {
    /// Opens the files that are set. The error names the first one that failed.
    pub fn open(city: Option<&Path>, asn: Option<&Path>) -> Result<Geo, String> {
        let open = |path: &Path| {
            Reader::open_readfile(path).map_err(|e| format!("{}: {e}", path.display()))
        };
        Ok(Geo {
            city: city.map(open).transpose()?,
            asn: asn.map(open).transpose()?,
        })
    }

    pub fn is_loaded(&self) -> bool {
        self.city.is_some() || self.asn.is_some()
    }

    pub fn lookup(&self, ip: IpAddr) -> Info {
        let mut info = Info::default();
        if let Some(reader) = &self.city
            && let Ok(result) = reader.lookup(ip)
            && let Ok(Some(city)) = result.decode::<geoip2::City>()
        {
            info.country_code = city.country.iso_code.map(str::to_owned);
            info.country = city.country.names.english.map(str::to_owned);
            info.city = city.city.names.english.map(str::to_owned);
        }
        if let Some(reader) = &self.asn
            && let Ok(result) = reader.lookup(ip)
            && let Ok(Some(asn)) = result.decode::<geoip2::Asn>()
        {
            info.asn = asn.autonomous_system_number;
            info.organization = asn.autonomous_system_organization.map(str::to_owned);
        }
        info
    }
}

#[derive(Default)]
struct Names {
    known: HashMap<IpAddr, Option<String>>,
    queue: VecDeque<IpAddr>,
    /// Every address ever queued, so one still being asked is not queued again.
    asked: std::collections::HashSet<IpAddr>,
    requested: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameState {
    Known(String),
    /// The server answered that there is no name, or none is asked for.
    Unnamed,
    /// Queued or being asked.
    Pending,
}

/// Looks names up on a worker thread, slowly and a bounded number of times, so
/// a busy session cannot flood the DNS server.
pub struct Resolver {
    names: Arc<Mutex<Names>>,
    stop: Arc<AtomicBool>,
}

impl Resolver {
    pub fn start(server: SocketAddr) -> Resolver {
        let names = Arc::new(Mutex::new(Names::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let (shared, flag) = (names.clone(), stop.clone());
        let _ = std::thread::Builder::new()
            .name("reverse-dns".to_owned())
            .spawn(move || {
                while !flag.load(Ordering::Relaxed) {
                    let next = shared.lock().ok().and_then(|mut n| n.queue.pop_front());
                    let Some(ip) = next else {
                        std::thread::sleep(Duration::from_millis(200));
                        continue;
                    };
                    let name = dns::reverse(server, ip, NAME_TIMEOUT).ok().flatten();
                    if let Ok(mut n) = shared.lock() {
                        n.known.insert(ip, name);
                    }
                    std::thread::sleep(NAME_PACE);
                }
            });
        Resolver { names, stop }
    }

    /// The name if already known; otherwise queues the request.
    pub fn name(&self, ip: IpAddr) -> Option<String> {
        match self.lookup(ip) {
            NameState::Known(name) => Some(name),
            NameState::Unnamed | NameState::Pending => None,
        }
    }

    /// Like `name`, but says whether an answer is still to come. Addresses that
    /// never have a public name (multicast, loopback) are not asked about.
    pub fn lookup(&self, ip: IpAddr) -> NameState {
        let Ok(mut n) = self.names.lock() else {
            return NameState::Unnamed;
        };
        if let Some(known) = n.known.get(&ip) {
            return known.clone().map_or(NameState::Unnamed, NameState::Known);
        }
        let skipped = match ip {
            IpAddr::V4(v) => v.is_multicast() || v.is_broadcast() || v.is_loopback(),
            IpAddr::V6(v) => v.is_multicast() || v.is_loopback(),
        };
        if !skipped
            && !n.asked.contains(&ip)
            && n.queue.len() < MAX_QUEUE
            && n.requested < MAX_NAME_REQUESTS
        {
            n.asked.insert(ip);
            n.queue.push_back(ip);
            n.requested += 1;
        }
        if skipped {
            NameState::Unnamed
        } else {
            NameState::Pending
        }
    }

    pub fn requests(&self) -> usize {
        self.names.lock().map_or(0, |n| n.requested)
    }
}

impl Drop for Resolver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Geo databases, the optional resolver and a cache, used by the interface.
#[derive(Default)]
pub struct Enrichment {
    pub geo: Geo,
    pub resolver: Option<Resolver>,
    cache: HashMap<IpAddr, Info>,
}

impl Enrichment {
    pub fn new(geo: Geo, resolver: Option<Resolver>) -> Self {
        Enrichment {
            geo,
            resolver,
            cache: HashMap::new(),
        }
    }

    pub fn is_active(&self) -> bool {
        self.geo.is_loaded() || self.resolver.is_some()
    }

    /// Cheap to call every frame: databases are read once per address, and a
    /// name is picked up when its lookup finishes.
    pub fn info(&mut self, ip: IpAddr) -> Info {
        if self.cache.len() >= CACHE {
            self.cache.clear();
        }
        let geo = &self.geo;
        let mut info = self
            .cache
            .entry(ip)
            .or_insert_with(|| {
                if is_local_network(ip) {
                    Info::default()
                } else {
                    geo.lookup(ip)
                }
            })
            .clone();
        if let Some(resolver) = &self.resolver {
            match resolver.lookup(ip) {
                NameState::Known(name) => info.domain = Some(name),
                NameState::Pending => info.name_pending = true,
                NameState::Unnamed => {}
            }
        }
        info
    }
}
