//! The clicks of the Geiger mode, synthesised and fed to one player process
//! that stays open. Without a player or a sound card, the hunt is silent.

use std::io::Write;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

const RATE: u32 = 22_050;
/// Samples written at once: 20 ms.
const CHUNK: usize = 441;
/// How far the sound may run ahead of the clock.
const LEAD: Duration = Duration::from_millis(60);
/// Samples of one click.
const CLICK: usize = 90;

/// A train of clicks whose spacing may change at any time.
#[derive(Debug, Default)]
pub struct Train {
    /// Samples since the last click began.
    since: usize,
}

impl Train {
    pub fn fill(&mut self, buffer: &mut [i16], interval: Duration) {
        let every = (interval.as_secs_f64() * f64::from(RATE)) as usize;
        for sample in buffer {
            if self.since >= every.max(CLICK) {
                self.since = 0;
            }
            *sample = if self.since < CLICK {
                // A short, fading square wave.
                let level = (CLICK - self.since) as i32 * 12_000 / CLICK as i32;
                (if (self.since / 8).is_multiple_of(2) {
                    level
                } else {
                    -level
                }) as i16
            } else {
                0
            };
            self.since += 1;
        }
    }
}

fn player() -> Option<Child> {
    let rate = RATE.to_string();
    let players: [(&str, &[&str]); 2] = [
        (
            "pw-cat",
            &[
                "--playback",
                "--raw",
                "--latency",
                "50ms",
                "--rate",
                &rate,
                "--channels",
                "1",
                "--format",
                "s16",
                "-",
            ],
        ),
        (
            "aplay",
            &[
                "-q",
                "-t",
                "raw",
                "-f",
                "S16_LE",
                "-r",
                &rate,
                "-c",
                "1",
                "--buffer-time=100000",
            ],
        ),
    ];
    players.iter().find_map(|(program, arguments)| {
        Command::new(program)
            .args(*arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()
    })
}

fn feed(mut pipe: ChildStdin, interval: &AtomicU64, stop: &AtomicBool) {
    let start = Instant::now();
    let mut train = Train::default();
    let mut buffer = [0i16; CHUNK];
    let mut written = 0u64;
    while !stop.load(Ordering::Relaxed) {
        train.fill(
            &mut buffer,
            Duration::from_micros(interval.load(Ordering::Relaxed)),
        );
        let bytes: Vec<u8> = buffer.iter().flat_map(|s| s.to_le_bytes()).collect();
        if pipe.write_all(&bytes).is_err() {
            break;
        }
        // Paced by the clock: a full pipe would delay a change by seconds.
        written += CHUNK as u64;
        let played = Duration::from_secs_f64(written as f64 / f64::from(RATE));
        if let Some(wait) = played.checked_sub(start.elapsed() + LEAD) {
            std::thread::sleep(wait);
        }
    }
}

/// Clicks until dropped.
pub struct Clicker {
    child: Child,
    interval: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}

impl Clicker {
    /// `None` when no player can be started.
    pub fn start(interval: Duration) -> Option<Clicker> {
        let mut child = player()?;
        let pipe = child.stdin.take()?;
        let interval = Arc::new(AtomicU64::new(interval.as_micros() as u64));
        let stop = Arc::new(AtomicBool::new(false));
        let (i, s) = (interval.clone(), stop.clone());
        std::thread::spawn(move || feed(pipe, &i, &s));
        Some(Clicker {
            child,
            interval,
            stop,
        })
    }

    pub fn set_interval(&self, interval: Duration) {
        self.interval
            .store(interval.as_micros() as u64, Ordering::Relaxed);
    }
}

impl Drop for Clicker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
