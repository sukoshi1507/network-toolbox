//! Active tests: ping, DNS, port and ARP scan, and the DHCP probe. Unlike the
//! rest of the program these transmit, so they run only after the user has
//! confirmed they are allowed to, one at a time, and every run is journalled.

pub mod arp;
pub mod dhcp;
pub mod dns;
pub mod icmp;
pub mod journal;
#[cfg(feature = "desktop")]
pub mod report;
pub mod scope;
pub mod stats;
pub mod tcp;

#[cfg(feature = "desktop")]
use crate::capture::Waker;
use crate::i18n::tr;
use std::net::{Ipv4Addr, SocketAddr};
#[cfg(feature = "desktop")]
use std::path::PathBuf;
#[cfg(feature = "desktop")]
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
#[cfg(feature = "desktop")]
use std::sync::atomic::Ordering;
#[cfg(feature = "desktop")]
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::Duration;
#[cfg(feature = "desktop")]
use std::time::Instant;

const PING_INTERVAL: Duration = Duration::from_millis(500);
const DNS_TIMEOUT: Duration = Duration::from_millis(3000);

#[derive(Debug, Clone, PartialEq)]
pub enum Test {
    Ping {
        target: String,
        count: u32,
    },
    TcpPing {
        target: String,
        port: u16,
        count: u32,
    },
    Dns {
        server: String,
        name: String,
    },
    Port {
        target: String,
        port: u16,
    },
    ArpScan {
        ip: Ipv4Addr,
        prefix: u8,
    },
}

impl Test {
    pub fn tool(&self) -> &'static str {
        match self {
            Test::Ping { .. } => "icmp-ping",
            Test::TcpPing { .. } => "tcp-ping",
            Test::Dns { .. } => "dns",
            Test::Port { .. } => "tcp-port",
            Test::ArpScan { .. } => "arp-scan",
        }
    }

    /// Interface name of the tool.
    pub fn label(&self) -> &'static str {
        match self {
            Test::Ping { .. } => tr("Ping (ICMP)"),
            Test::TcpPing { .. } => tr("Ping (TCP)"),
            Test::Dns { .. } => tr("DNS"),
            Test::Port { .. } => tr("Test port"),
            Test::ArpScan { .. } => tr("Scan hosts (ARP)"),
        }
    }

    pub fn target(&self) -> String {
        match self {
            Test::Ping { target, .. } => target.clone(),
            Test::TcpPing { target, port, .. } | Test::Port { target, port } => {
                format!("{target}:{port}")
            }
            Test::Dns { server, name } => format!("{name} @ {server}"),
            Test::ArpScan { ip, prefix } => format!("{ip}/{prefix}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Ping(stats::PingStats),
    Dns(dns::DnsResult),
    Port(tcp::PortResult),
    Arp {
        scanned: usize,
        found: Vec<(Ipv4Addr, String)>,
    },
    /// An English sentence; the interface translates the known ones.
    Failed(String),
}

fn server_address(server: &str) -> Result<SocketAddr, String> {
    let ip = tcp::resolve_v4(server)?;
    Ok(SocketAddr::from((ip, 53)))
}

/// Runs a test to the end or until `cancel` is set. Blocking: call it from a
/// worker thread.
pub fn run(test: &Test, cancel: &AtomicBool) -> Outcome {
    let result = (|| -> Result<Outcome, String> {
        match test {
            Test::Ping { target, count } => {
                let ip = tcp::resolve_v4(target)?;
                let count = (*count).clamp(1, scope::MAX_PING_COUNT);
                icmp::ping(ip, count, PING_INTERVAL, cancel).map(Outcome::Ping)
            }
            Test::TcpPing {
                target,
                port,
                count,
            } => {
                let ip = tcp::resolve_v4(target)?;
                let count = (*count).clamp(1, scope::MAX_PING_COUNT);
                Ok(Outcome::Ping(tcp::ping(
                    ip,
                    *port,
                    count,
                    PING_INTERVAL,
                    cancel,
                )))
            }
            Test::Dns { server, name } => {
                dns::query(server_address(server)?, name, DNS_TIMEOUT).map(Outcome::Dns)
            }
            Test::Port { target, port } => {
                let ip = tcp::resolve_v4(target)?;
                Ok(Outcome::Port(tcp::probe(ip, *port, tcp::TIMEOUT)))
            }
            Test::ArpScan { ip, prefix } => {
                if !arp::supported() {
                    return Err("The ARP scan is only available on Windows.".to_owned());
                }
                let targets = scope::scan_targets(*ip, *prefix)?;
                let found = arp::scan(*ip, &targets, cancel);
                Ok(Outcome::Arp {
                    scanned: targets.len(),
                    found,
                })
            }
        }
    })();
    result.unwrap_or_else(Outcome::Failed)
}

#[cfg(feature = "desktop")]
struct Running {
    test: Test,
    started: Instant,
    cancel: Arc<AtomicBool>,
    receiver: Receiver<Outcome>,
}

#[cfg(feature = "desktop")]
pub struct Finished {
    pub test: Test,
    pub outcome: Outcome,
    pub elapsed: Duration,
}

#[cfg(feature = "desktop")]
/// Runs one test at a time on a worker thread.
#[derive(Default)]
pub struct Runner {
    /// True once the user has confirmed they may run active tests. Not saved:
    /// it is asked again at every launch.
    pub unlocked: bool,
    running: Option<Running>,
    pub last: Option<Finished>,
}

#[cfg(feature = "desktop")]
impl Runner {
    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    pub fn running_test(&self) -> Option<&Test> {
        self.running.as_ref().map(|r| &r.test)
    }

    /// Journals and starts `test`. Refused while another runs or when locked.
    /// A journal that cannot be written stops the test, so nothing runs
    /// unrecorded.
    pub fn start(&mut self, test: Test, journal_dir: PathBuf, waker: Waker) -> Result<(), String> {
        if !self.unlocked {
            return Err("Confirm that you are allowed to run active tests first.".to_owned());
        }
        if self.running.is_some() {
            return Err("A test is already running.".to_owned());
        }
        journal::record(&journal_dir, test.tool(), &test.target())
            .map_err(|e| format!("Could not write the test journal: {e}"))?;
        let cancel = Arc::new(AtomicBool::new(false));
        let (sender, receiver) = channel();
        let (flag, job) = (cancel.clone(), test.clone());
        std::thread::Builder::new()
            .name("active-test".to_owned())
            .spawn(move || {
                let outcome = run(&job, &flag);
                let _ = sender.send(outcome);
                waker();
            })
            .map_err(|e| format!("Could not start the test: {e}"))?;
        self.running = Some(Running {
            test,
            started: Instant::now(),
            cancel,
            receiver,
        });
        Ok(())
    }

    /// Asks the running test to stop; partial results are still kept.
    pub fn cancel(&mut self) {
        if let Some(r) = &self.running {
            r.cancel.store(true, Ordering::Relaxed);
        }
    }

    /// Collects a finished test. Returns true when `last` changed.
    pub fn poll(&mut self) -> bool {
        let Some(r) = &self.running else {
            return false;
        };
        match r.receiver.try_recv() {
            Ok(outcome) => {
                let r = self.running.take().expect("checked above");
                self.last = Some(Finished {
                    test: r.test,
                    outcome,
                    elapsed: r.started.elapsed(),
                });
                true
            }
            Err(TryRecvError::Empty) => false,
            Err(TryRecvError::Disconnected) => {
                let r = self.running.take().expect("checked above");
                self.last = Some(Finished {
                    test: r.test,
                    outcome: Outcome::Failed("The test stopped unexpectedly.".to_owned()),
                    elapsed: r.started.elapsed(),
                });
                true
            }
        }
    }
}

#[cfg(feature = "desktop")]
impl Drop for Runner {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Interface name for a tool as written in the journal.
pub fn tool_label(tool: &str) -> String {
    match tool {
        "icmp-ping" => tr("Ping (ICMP)"),
        "tcp-ping" => tr("Ping (TCP)"),
        "dns" => tr("DNS"),
        "tcp-port" => tr("Test port"),
        "arp-scan" => tr("Scan hosts (ARP)"),
        "dhcp-probe" => tr("Probe DHCP"),
        "meraki-api" => tr("Meraki dashboard (read)"),
        other => return other.to_owned(),
    }
    .to_owned()
}
