//! Filtering and trend of a stream of signal levels. No clock and no I/O: every
//! sample comes with its own time, in seconds, so the tests are exact.

use serde::Serialize;
use std::collections::VecDeque;

/// Samples of the running median that removes single spikes.
const MEDIAN: usize = 5;
/// Weight of a new median in the exponential average.
const EMA: f64 = 0.5;
/// How fast the held peak comes down, in dB a second.
const PEAK_DECAY: f64 = 1.0;
/// Seconds of history the slope is fitted on.
const WINDOW: f64 = 4.0;
/// Least slope, in dB a second, to call a change.
const MIN_SLOPE: f64 = 0.5;
/// Least change over the window, in dB, whatever the noise.
const MIN_DELTA: f64 = 2.0;
/// How long a new trend must last before it is shown, in seconds.
pub const DWELL: f64 = 1.25;
/// A trend needs this many samples spread over this many seconds.
const MIN_SAMPLES: usize = 4;
const MIN_SPAN: f64 = 1.0;
/// Raw levels the jitter is measured on.
const JITTER: usize = 12;
/// Filtered levels kept for the sparkline.
const HISTORY: usize = 80;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Trend {
    Hotter,
    Colder,
    #[default]
    Steady,
}

/// Shows a trend only once it has lasted, so the label does not flap.
#[derive(Debug, Clone, Copy, Default)]
pub struct Dwell {
    shown: Trend,
    pending: Option<(Trend, f64)>,
}

impl Dwell {
    pub fn update(&mut self, candidate: Trend, time: f64) -> Trend {
        if candidate == self.shown {
            self.pending = None;
            return self.shown;
        }
        match self.pending {
            Some((trend, since)) if trend == candidate => {
                if time - since >= DWELL {
                    self.shown = candidate;
                    self.pending = None;
                }
            }
            _ => self.pending = Some((candidate, time)),
        }
        self.shown
    }

    pub fn shown(&self) -> Trend {
        self.shown
    }
}

/// Middle value; 0 for an empty list.
fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(f64::total_cmp);
    let n = values.len();
    match n {
        0 => 0.0,
        _ if n % 2 == 1 => values[n / 2],
        _ => (values[n / 2 - 1] + values[n / 2]) / 2.0,
    }
}

/// Median absolute deviation: the spread, deaf to outliers.
pub fn mad(values: &[f64]) -> f64 {
    let middle = median(values.to_vec());
    median(values.iter().map(|v| (v - middle).abs()).collect())
}

/// Least squares line through `(time, value)`: (slope, value at the mean time,
/// mean time). Flat when the times do not differ.
fn line(points: &[(f64, f64)]) -> (f64, f64, f64) {
    let n = points.len().max(1) as f64;
    let mean_t = points.iter().map(|p| p.0).sum::<f64>() / n;
    let mean_v = points.iter().map(|p| p.1).sum::<f64>() / n;
    let top: f64 = points.iter().map(|p| (p.0 - mean_t) * (p.1 - mean_v)).sum();
    let bottom: f64 = points.iter().map(|p| (p.0 - mean_t).powi(2)).sum();
    let slope = if bottom > 0.0 { top / bottom } else { 0.0 };
    (slope, mean_v, mean_t)
}

#[derive(Debug, Clone, Copy)]
struct Sample {
    time: f64,
    raw: f64,
    filtered: f64,
}

#[derive(Debug, Clone, Default)]
pub struct Filter {
    window: VecDeque<Sample>,
    recent: VecDeque<f64>,
    history: VecDeque<f64>,
    dwell: Dwell,
    pub rssi: Option<i32>,
    pub filtered: Option<f64>,
    pub peak: Option<f64>,
    /// dB a second over the window.
    pub slope: f64,
    /// Change of the filtered level across the window, in dB.
    pub delta: f64,
    /// The measurements come too rarely to tell a trend.
    pub sparse: bool,
}

impl Filter {
    /// Takes one new measurement. `time` must not go backwards.
    pub fn update(&mut self, raw_dbm: i32, time: f64) {
        let raw = f64::from(raw_dbm);
        let elapsed = self.window.back().map_or(0.0, |s| (time - s.time).max(0.0));
        self.recent.push_back(raw);
        if self.recent.len() > JITTER {
            self.recent.pop_front();
        }
        let last: Vec<f64> = self.recent.iter().rev().take(MEDIAN).copied().collect();
        let middle = median(last);
        let filtered = self
            .filtered
            .map_or(middle, |old| old + EMA * (middle - old));
        self.rssi = Some(raw_dbm);
        self.filtered = Some(filtered);
        self.peak = Some(
            self.peak
                .map_or(filtered, |p| (p - PEAK_DECAY * elapsed).max(filtered)),
        );
        self.history.push_back(filtered);
        if self.history.len() > HISTORY {
            self.history.pop_front();
        }
        self.window.push_back(Sample {
            time,
            raw,
            filtered,
        });
        while self.window.front().is_some_and(|s| time - s.time > WINDOW) {
            self.window.pop_front();
        }
        self.judge(time);
    }

    fn judge(&mut self, time: f64) {
        let smooth: Vec<(f64, f64)> = self.window.iter().map(|s| (s.time, s.filtered)).collect();
        let span = smooth.last().map_or(0.0, |l| l.0) - smooth.first().map_or(0.0, |f| f.0);
        self.slope = line(&smooth).0;
        self.delta = smooth.last().map_or(0.0, |l| l.1) - smooth.first().map_or(0.0, |f| f.1);
        self.sparse = smooth.len() < MIN_SAMPLES || span < MIN_SPAN;

        // The noise is what is left around the line, so a steady climb does
        // not count as noise.
        let raw: Vec<(f64, f64)> = self.window.iter().map(|s| (s.time, s.raw)).collect();
        let (slope, mean_v, mean_t) = line(&raw);
        let left: Vec<f64> = raw
            .iter()
            .map(|(t, v)| v - (mean_v + slope * (t - mean_t)))
            .collect();
        let threshold = MIN_DELTA.max(1.5 * mad(&left));

        let candidate = if self.sparse || self.delta.abs() < threshold {
            Trend::Steady
        } else if self.slope >= MIN_SLOPE && self.delta > 0.0 {
            Trend::Hotter
        } else if self.slope <= -MIN_SLOPE && self.delta < 0.0 {
            Trend::Colder
        } else {
            Trend::Steady
        };
        self.dwell.update(candidate, time);
    }

    pub fn trend(&self) -> Trend {
        self.dwell.shown()
    }

    /// Spread of the recent raw levels, once there are enough to say.
    pub fn jitter(&self) -> Option<f64> {
        (self.recent.len() >= 3).then(|| mad(&self.recent.iter().copied().collect::<Vec<_>>()))
    }

    pub fn history(&self) -> Vec<f64> {
        self.history.iter().copied().collect()
    }
}
