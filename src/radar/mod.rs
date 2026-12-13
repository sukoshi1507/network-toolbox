//! Signal finder: follows the strength of one Wi-Fi access point or Bluetooth
//! device, to walk towards it. One omnidirectional antenna gives no direction, so none is shown.
//!
//! No user interface here: this also builds without the `desktop` feature.

pub mod ble;
pub mod geiger;
pub mod range;
pub mod signal;
pub mod sound;
pub mod source;

use range::{CalibrationError, RangeModel};
use serde::Serialize;
use signal::{Filter, Trend};
use source::Source;
use std::sync::mpsc::{RecvTimeoutError, Sender, TryRecvError, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Time between two readings of the source.
const PERIOD: Duration = Duration::from_millis(200);
/// Without a new measurement for this long, the trend is dropped.
const SILENCE: f64 = 10.0;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FinderTarget {
    pub ssid: String,
    pub bssid: String,
    pub channel: String,
    pub security: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FinderSnapshot {
    pub running: bool,
    pub rssi: Option<i32>,
    pub filtered: Option<f64>,
    pub peak: Option<f64>,
    pub jitter_db: Option<f64>,
    pub distance_m: Option<f64>,
    pub uncertainty_m: Option<f64>,
    pub path_loss: f64,
    pub tx_power: f64,
    pub cal_points: usize,
    pub trend: Trend,
    pub slope: f64,
    pub delta: f64,
    /// Too few measurements to tell a trend.
    pub sparse: bool,
    /// Seconds since the last new measurement.
    pub age_s: Option<f64>,
    pub samples: Vec<f64>,
    pub geiger_cpm: f64,
    /// Frames a second of a monitor adapter; not available yet.
    pub monitor_rate_hz: Option<f64>,
    pub receiver_name: String,
}

/// The measurements and the calibration, without any thread.
#[derive(Debug, Default)]
pub struct Tracker {
    pub filter: Filter,
    pub range: RangeModel,
    stamp: Option<u64>,
    last: Option<f64>,
}

impl Tracker {
    /// Takes a new measurement; `time` is in seconds and only goes forward.
    pub fn update(&mut self, dbm: i32, time: f64) {
        self.filter.update(dbm, time);
        self.last = Some(time);
    }

    /// Like `update`, ignoring a measurement that was already read.
    fn take(&mut self, measurement: source::Measurement, time: f64) {
        if measurement.stamp.is_some() && measurement.stamp == self.stamp {
            return;
        }
        self.stamp = measurement.stamp;
        self.update(measurement.dbm, time);
    }

    /// Calibrates with the filtered level, at a known distance.
    pub fn calibrate(&mut self, distance_m: f64) -> Result<(), CalibrationError> {
        let rssi = self.filter.filtered.ok_or(CalibrationError::NoSignal)?;
        self.range.calibrate(distance_m, rssi)
    }

    pub fn reset_calibration(&mut self) {
        self.range.reset();
    }

    /// Forgets the signal, not the calibration.
    fn forget(&mut self) {
        self.filter = Filter::default();
        self.stamp = None;
        self.last = None;
    }

    /// What is known at `now`, on the clock given to `update`.
    pub fn snapshot(&self, now: f64) -> FinderSnapshot {
        let filter = &self.filter;
        let age_s = self.last.map(|t| (now - t).max(0.0));
        let silent = age_s.is_some_and(|a| a > SILENCE);
        let jitter_db = filter.jitter();
        FinderSnapshot {
            running: false,
            rssi: filter.rssi,
            filtered: filter.filtered,
            peak: filter.peak,
            jitter_db,
            distance_m: filter.filtered.map(|v| self.range.distance(v)),
            uncertainty_m: filter
                .filtered
                .map(|v| self.range.uncertainty(v, jitter_db.unwrap_or(0.0))),
            path_loss: self.range.path_loss,
            tx_power: self.range.tx_power,
            cal_points: self.range.points.len(),
            trend: if silent {
                Trend::Steady
            } else {
                filter.trend()
            },
            slope: filter.slope,
            delta: filter.delta,
            sparse: filter.sparse || silent,
            age_s,
            samples: filter.history(),
            geiger_cpm: geiger::clicks_per_minute(filter.filtered),
            monitor_rate_hz: None,
            receiver_name: String::new(),
        }
    }
}

#[derive(Default)]
struct Shared {
    tracker: Tracker,
    target: Option<FinderTarget>,
    receiver: String,
    active_scan: bool,
}

fn lock<T: ?Sized>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Reads a source on its own thread.
pub struct SignalFinder {
    shared: Arc<Mutex<Shared>>,
    source: Arc<Mutex<Box<dyn Source>>>,
    /// Present while running; dropping it ends the thread.
    stop: Option<Sender<()>>,
    epoch: Instant,
}

impl SignalFinder {
    pub fn new(source: Box<dyn Source>) -> Self {
        let shared = Shared {
            receiver: source.receiver(),
            ..Shared::default()
        };
        SignalFinder {
            shared: Arc::new(Mutex::new(shared)),
            source: Arc::new(Mutex::new(source)),
            stop: None,
            epoch: Instant::now(),
        }
    }

    pub fn simulated() -> Self {
        SignalFinder::new(Box::<source::Simulation>::default())
    }

    /// Lets the source ask for new scans, which transmits.
    pub fn set_active_scan(&self, on: bool) {
        lock(&self.shared).active_scan = on;
    }

    pub fn set_target(&self, target: FinderTarget) {
        let mut shared = lock(&self.shared);
        if shared.target.as_ref().map(|t| &t.bssid) != Some(&target.bssid) {
            shared.tracker.forget();
        }
        shared.target = Some(target);
    }

    pub fn target(&self) -> Option<FinderTarget> {
        lock(&self.shared).target.clone()
    }

    pub fn running(&self) -> bool {
        self.stop.is_some()
    }

    /// Does nothing when already running.
    pub fn start(&mut self) {
        if self.stop.is_some() {
            return;
        }
        let (stop, stopped) = channel();
        let shared = self.shared.clone();
        let source = self.source.clone();
        let epoch = self.epoch;
        std::thread::spawn(move || {
            // Waits here for a stopped thread that is still reading.
            let mut source = lock(&source);
            while stopped.try_recv() == Err(TryRecvError::Empty) {
                let (target, active) = {
                    let shared = lock(&shared);
                    (shared.target.clone(), shared.active_scan)
                };
                source.set_active_scan(active);
                // The source may take seconds: it is read without the lock.
                if let Some(target) = target
                    && let Some(measurement) = source.sample(&target)
                {
                    let mut shared = lock(&shared);
                    // The hunt may have stopped or changed target meanwhile.
                    if stopped.try_recv() != Err(TryRecvError::Empty) {
                        break;
                    }
                    if shared.target.as_ref() == Some(&target) {
                        shared
                            .tracker
                            .take(measurement, epoch.elapsed().as_secs_f64());
                    }
                }
                if stopped.recv_timeout(PERIOD) != Err(RecvTimeoutError::Timeout) {
                    break;
                }
            }
        });
        self.stop = Some(stop);
    }

    /// Returns at once; a reading in progress ends by itself.
    pub fn stop(&mut self) {
        self.stop = None;
    }

    pub fn calibrate(&self, distance_m: f64) -> Result<(), CalibrationError> {
        lock(&self.shared).tracker.calibrate(distance_m)
    }

    pub fn reset_calibration(&self) {
        lock(&self.shared).tracker.reset_calibration();
    }

    pub fn snapshot(&self) -> FinderSnapshot {
        let shared = lock(&self.shared);
        let mut out = shared.tracker.snapshot(self.epoch.elapsed().as_secs_f64());
        out.running = self.running();
        out.receiver_name = shared.receiver.clone();
        out
    }
}
