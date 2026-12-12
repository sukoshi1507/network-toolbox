//! Click cadence of the Geiger mode: the stronger the signal, the faster.

use std::time::Duration;

/// Between two clicks when the signal is very weak or unknown.
pub const SLOW_INTERVAL: Duration = Duration::from_millis(1000);
/// Between two clicks next to the access point, about eleven a second.
pub const FAST_INTERVAL: Duration = Duration::from_millis(90);

const WEAK_DBM: f64 = -95.0;
const STRONG_DBM: f64 = -35.0;

/// Time between two clicks. The ratio, not the difference, grows evenly with
/// the level, so that a step is heard the same way at both ends.
pub fn interval_for(rssi: Option<f64>) -> Duration {
    match rssi {
        Some(v) if v >= STRONG_DBM => FAST_INTERVAL,
        Some(v) if v > WEAK_DBM => {
            let x = (v - WEAK_DBM) / (STRONG_DBM - WEAK_DBM);
            let ratio = FAST_INTERVAL.as_secs_f64() / SLOW_INTERVAL.as_secs_f64();
            SLOW_INTERVAL.mul_f64(ratio.powf(x))
        }
        // Weak, unknown or not a number.
        _ => SLOW_INTERVAL,
    }
}

pub fn clicks_per_minute(rssi: Option<f64>) -> f64 {
    60.0 / interval_for(rssi).as_secs_f64()
}
