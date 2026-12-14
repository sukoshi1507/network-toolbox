//! A log file in the data folder. A release build has no console on Windows: without it, a start that fails (the
//! graphics driver, usually) would leave no trace at all.

use log::{LevelFilter, Log, Metadata, Record};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const FILE_NAME: &str = "network-toolbox.log";
/// Past this size the file is started again at the next launch.
const LIMIT: u64 = 1024 * 1024;

struct Sink(Mutex<File>);

impl Log for Sink {
    fn enabled(&self, metadata: &Metadata) -> bool {
        // What says which graphics adapter was looked for, and why none answered; the rest only when something is wrong.
        let talkative = ["network_toolbox", "wgpu", "egui", "eframe"];
        metadata.level() <= log::Level::Warn
            || talkative.iter().any(|t| metadata.target().starts_with(t))
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        if let Ok(mut file) = self.0.lock() {
            let _ = writeln!(
                file,
                "{} {} {}: {}",
                chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
                record.level(),
                record.target(),
                record.args()
            );
        }
    }

    fn flush(&self) {}
}

fn open(dir: &Path) -> std::io::Result<(PathBuf, File)> {
    fs::create_dir_all(dir)?;
    let path = dir.join(FILE_NAME);
    let large = fs::metadata(&path).is_ok_and(|m| m.len() > LIMIT);
    let mut options = OpenOptions::new();
    options.create(true);
    if large {
        options.write(true).truncate(true);
    } else {
        options.append(true);
    }
    let file = options.open(&path)?;
    Ok((path, file))
}

/// Sends the `log` messages of every crate to the file in `dir`; its path, or `None` when it cannot be written (the
/// program then runs without a log).
pub fn install(dir: &Path) -> Option<PathBuf> {
    let (path, file) = open(dir).ok()?;
    log::set_boxed_logger(Box::new(Sink(Mutex::new(file)))).ok()?;
    log::set_max_level(LevelFilter::Info);
    Some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_is_created_appended_to_and_started_again_when_large() {
        let dir = std::env::temp_dir().join(format!("nt-logger-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (path, mut file) = open(&dir).unwrap();
        file.write_all(b"first\n").unwrap();
        open(&dir).unwrap().1.write_all(b"second\n").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "first\nsecond\n");
        fs::write(&path, vec![b'x'; LIMIT as usize + 1]).unwrap();
        open(&dir).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
        fs::remove_dir_all(dir).unwrap();
    }
}
