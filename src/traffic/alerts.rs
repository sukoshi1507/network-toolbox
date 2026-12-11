//! Alerts raised while a traffic session runs: the rate passing a threshold,
//! a listed host being contacted, a program appearing. They are kept in a
//! short log shown in the Traffic tab; nothing is sent anywhere.

use super::blacklist::Blacklist;
use super::stats::Summary;
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;

/// Alerts kept in the log.
pub const LOG: usize = 200;

/// What the user asked to be told about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Rules {
    /// Alert when incoming plus outgoing exceeds this many kilobytes per second.
    pub rate_kb: Option<u32>,
    /// Alert when a host of the blacklist is contacted.
    pub blacklisted: bool,
    /// Alert when a program not seen before in the session uses the network.
    pub new_program: bool,
}

impl Default for Rules {
    fn default() -> Self {
        Rules {
            rate_kb: None,
            blacklisted: true,
            new_program: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Rate,
    Blacklisted,
    Program,
}

#[derive(Debug, Clone)]
pub struct Alert {
    pub at: DateTime<Local>,
    pub kind: Kind,
    /// Machine-readable detail: the rate, the address or the program name.
    pub detail: String,
}

#[derive(Default)]
pub struct Alerts {
    log: VecDeque<Alert>,
    listed: HashSet<IpAddr>,
    programs: HashSet<String>,
    /// The first look at a session only learns what is already there.
    primed: bool,
    over_rate: bool,
    /// Alerts raised since the start; the log forgets, this does not.
    pushed: usize,
}

impl Alerts {
    pub fn log(&self) -> impl Iterator<Item = &Alert> {
        self.log.iter().rev()
    }

    pub fn len(&self) -> usize {
        self.log.len()
    }

    pub fn is_empty(&self) -> bool {
        self.log.is_empty()
    }

    pub fn clear(&mut self) {
        self.log.clear();
    }

    /// A new session starts from nothing; the log is kept.
    pub fn begin_session(&mut self) {
        self.listed.clear();
        self.programs.clear();
        self.primed = false;
        self.over_rate = false;
    }

    fn push(&mut self, kind: Kind, detail: String) {
        self.pushed += 1;
        if self.log.len() >= LOG {
            self.log.pop_front();
        }
        self.log.push_back(Alert {
            at: Local::now(),
            kind,
            detail,
        });
    }

    /// Looks at a fresh summary and logs what is new. Returns how many
    /// alerts were added.
    pub fn evaluate(&mut self, rules: &Rules, blacklist: &Blacklist, s: &Summary) -> usize {
        let before = self.pushed;

        if let Some(kb) = rules.rate_kb {
            // The last full second is steadier than the one in progress.
            let bucket = match s.series.len() {
                0 => None,
                1 => s.series.first(),
                n => s.series.get(n - 2),
            };
            let rate = bucket.map_or(0, |b| b.bytes_in + b.bytes_out);
            let limit = u64::from(kb) * 1024;
            if rate > limit && !self.over_rate {
                self.over_rate = true;
                self.push(Kind::Rate, super::stats::format_bytes(rate));
            } else if rate * 10 < limit * 8 {
                // Back under 80% of the threshold: the next crossing counts.
                self.over_rate = false;
            }
        } else {
            self.over_rate = false;
        }

        if rules.blacklisted && !blacklist.is_empty() {
            for (key, _) in &s.connections {
                if blacklist.contains(key.remote) && self.listed.insert(key.remote) {
                    self.push(Kind::Blacklisted, key.remote.to_string());
                }
            }
        }

        let priming = !self.primed;
        for p in &s.programs {
            if self.programs.insert(p.name.clone()) && rules.new_program && !priming {
                self.push(Kind::Program, p.name.clone());
            }
        }
        if !s.programs.is_empty() || s.total.packets > 0 {
            self.primed = true;
        }
        self.pushed - before
    }
}
