//! Log-distance path loss: `rssi(d) = tx_power - 10 n log10(d)`. A rough
//! estimate: walls, bodies and antennas easily double or halve it.

use serde::Serialize;

/// Level expected at one metre before any calibration, in dBm.
pub const DEFAULT_TX_POWER: f64 = -59.0;
/// Path loss exponent of free space.
pub const DEFAULT_PATH_LOSS: f64 = 2.0;
/// Exponents a calibration may give; outside, the measurements disagree.
const PATH_LOSS_RANGE: std::ops::RangeInclusive<f64> = 1.0..=6.0;

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct CalibrationPoint {
    pub distance_m: f64,
    pub rssi: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalibrationError {
    /// The distance is not a positive number.
    BadDistance,
    /// No signal has been measured yet.
    NoSignal,
    /// The points do not fit a signal that weakens with distance.
    Inconsistent,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RangeModel {
    pub tx_power: f64,
    pub path_loss: f64,
    pub points: Vec<CalibrationPoint>,
}

impl Default for RangeModel {
    fn default() -> Self {
        RangeModel {
            tx_power: DEFAULT_TX_POWER,
            path_loss: DEFAULT_PATH_LOSS,
            points: Vec::new(),
        }
    }
}

impl RangeModel {
    pub fn distance(&self, rssi: f64) -> f64 {
        10f64.powf((self.tx_power - rssi) / (10.0 * self.path_loss))
    }

    /// How far off, in metres, a signal that varies by `jitter_db` can put the
    /// distance. Never presented as better than half a metre.
    pub fn uncertainty(&self, rssi: f64, jitter_db: f64) -> f64 {
        // Under 1 dB the receiver's own steps hide the real variation.
        let spread = 10f64.powf(jitter_db.max(1.0) / (10.0 * self.path_loss)) - 1.0;
        (self.distance(rssi) * spread).max(0.5)
    }

    /// Adds the level measured at a known distance. One distance sets the
    /// reference power; two or more also fit the path loss exponent. A point at
    /// a distance already known replaces it. Nothing changes on error.
    pub fn calibrate(&mut self, distance_m: f64, rssi: f64) -> Result<(), CalibrationError> {
        if !distance_m.is_finite() || distance_m <= 0.0 {
            return Err(CalibrationError::BadDistance);
        }
        let mut points = self.points.clone();
        points.retain(|p| (p.distance_m - distance_m).abs() > 0.05);
        points.push(CalibrationPoint { distance_m, rssi });

        let count = points.len() as f64;
        let x: Vec<f64> = points.iter().map(|p| p.distance_m.log10()).collect();
        let mean_x = x.iter().sum::<f64>() / count;
        let mean_y = points.iter().map(|p| p.rssi).sum::<f64>() / count;
        let path_loss = if points.len() < 2 {
            self.path_loss
        } else {
            let top: f64 = x
                .iter()
                .zip(&points)
                .map(|(x, p)| (x - mean_x) * (p.rssi - mean_y))
                .sum();
            let bottom: f64 = x.iter().map(|x| (x - mean_x).powi(2)).sum();
            let n = -top / bottom / 10.0;
            if !PATH_LOSS_RANGE.contains(&n) {
                return Err(CalibrationError::Inconsistent);
            }
            n
        };
        self.path_loss = path_loss;
        self.tx_power = mean_y + 10.0 * path_loss * mean_x;
        self.points = points;
        Ok(())
    }

    pub fn reset(&mut self) {
        *self = RangeModel::default();
    }
}

/// Distance in metres with the default model.
pub fn distance_for(rssi: f64) -> f64 {
    RangeModel::default().distance(rssi)
}

/// Uncertainty at one metre with the default model, for a given jitter.
pub fn uncertainty_for(jitter_db: f64) -> f64 {
    RangeModel::default().uncertainty(DEFAULT_TX_POWER, jitter_db)
}
