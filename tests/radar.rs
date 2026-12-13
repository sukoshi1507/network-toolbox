//! Port of the model tests of the original Python finder. The screen and settings
//! tests come with the user interface.

use network_toolbox::radar::{
    FinderTarget, SignalFinder, Tracker,
    ble::{Ble, Event, Heard, Scanner, Table, parse_line},
    geiger::{self, FAST_INTERVAL, SLOW_INTERVAL},
    range::{CalibrationError, distance_for, uncertainty_for},
    signal::{DWELL, Dwell, Trend},
    sound::Train,
    source::{
        Linux, Output, Runner, Source, dbm_from_quality, list_networks, parse_cache, parse_link,
        parse_scan_dump, refresh_scan,
    },
};
use network_toolbox::settings::Settings;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Answers commands from a function and remembers them.
#[derive(Clone)]
struct Fake {
    calls: Arc<Mutex<Vec<String>>>,
    answer: fn(&str) -> (bool, &'static str),
}

impl Fake {
    fn new(answer: fn(&str) -> (bool, &'static str)) -> Self {
        Fake {
            calls: Arc::default(),
            answer,
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl Runner for Fake {
    fn run(&self, argv: &[&str]) -> Output {
        let command = argv.join(" ");
        self.calls.lock().unwrap().push(command.clone());
        let (ok, text) = (self.answer)(&command);
        Output {
            ok,
            stdout: if ok { text.to_owned() } else { String::new() },
            error: if ok { String::new() } else { text.to_owned() },
        }
    }
}

fn target(bssid: &str) -> FinderTarget {
    FinderTarget {
        ssid: "Lab".to_owned(),
        bssid: bssid.to_owned(),
        channel: "6".to_owned(),
        security: "WPA2".to_owned(),
    }
}

/// Feeds one measurement every quarter of a second from `start`.
fn feed(tracker: &mut Tracker, start: f64, levels: impl IntoIterator<Item = i32>) {
    for (i, dbm) in levels.into_iter().enumerate() {
        tracker.update(dbm, start + i as f64 * 0.25);
    }
}

fn climbing() -> Tracker {
    let mut tracker = Tracker::default();
    feed(&mut tracker, 0.0, (0..14).map(|i| -70 + i * 2));
    tracker
}

#[test]
fn geiger_clicks_speed_up_with_signal() {
    assert!(geiger::interval_for(Some(-35.0)) < geiger::interval_for(Some(-95.0)));
    assert!(geiger::interval_for(Some(-65.0)) < geiger::interval_for(Some(-70.0)));
    assert_eq!(geiger::interval_for(None), SLOW_INTERVAL);
    assert!(geiger::clicks_per_minute(Some(-35.0)) > geiger::clicks_per_minute(Some(-95.0)));
    assert_eq!(geiger::interval_for(Some(-120.0)), SLOW_INTERVAL);
    assert_eq!(geiger::interval_for(Some(0.0)), FAST_INTERVAL);
    assert_eq!(geiger::interval_for(Some(f64::NAN)), SLOW_INTERVAL);
}

#[test]
fn distance_model() {
    assert!((distance_for(-59.0) - 1.0).abs() < 0.005);
    assert!(distance_for(-79.0) > 8.0);
    assert!(uncertainty_for(2.0) >= 0.5);
    assert!(uncertainty_for(0.0) >= 0.5);
}

#[test]
fn simulated_signal_finder() {
    let mut finder = SignalFinder::simulated();
    finder.set_target(target("aa:bb:cc:dd:ee:ff"));
    finder.start();
    std::thread::sleep(Duration::from_millis(800));
    let snap = finder.snapshot();
    assert!(snap.running);
    assert!(snap.rssi.is_some() && snap.peak.is_some());
    assert!(!snap.samples.is_empty());
    assert_eq!(snap.receiver_name, "sim");
    let asked = Instant::now();
    finder.stop();
    assert!(asked.elapsed() < Duration::from_millis(150));
    assert!(!finder.snapshot().running);
    // It can be started again.
    finder.start();
    assert!(finder.running());
}

#[test]
fn calibration_sets_range_reference() {
    let mut tracker = Tracker::default();
    assert_eq!(tracker.calibrate(2.0), Err(CalibrationError::NoSignal));
    tracker.filter.filtered = Some(-70.0);
    assert_eq!(tracker.calibrate(0.0), Err(CalibrationError::BadDistance));
    tracker.calibrate(2.0).unwrap();
    assert!(tracker.range.tx_power > -80.0);
    assert_eq!(tracker.range.path_loss, 2.0);
    assert_eq!(tracker.snapshot(0.0).cal_points, 1);
    assert!((tracker.range.distance(-70.0) - 2.0).abs() < 1e-9);
}

#[test]
fn two_point_calibration_fits_path_loss() {
    let mut tracker = Tracker::default();
    tracker.filter.filtered = Some(-40.0);
    tracker.calibrate(1.0).unwrap();
    tracker.filter.filtered = Some(-60.0);
    tracker.calibrate(4.0).unwrap();
    assert!(tracker.range.path_loss > 3.0 && tracker.range.path_loss < 3.6);
    assert_eq!(tracker.snapshot(0.0).cal_points, 2);

    // Stronger when farther is refused and changes nothing.
    let before = tracker.range.clone();
    tracker.filter.filtered = Some(-20.0);
    assert_eq!(tracker.calibrate(8.0), Err(CalibrationError::Inconsistent));
    assert_eq!(tracker.range, before);

    tracker.reset_calibration();
    assert_eq!(tracker.range.path_loss, 2.0);
    assert!(tracker.range.points.is_empty());
}

#[test]
fn single_packet_spike_is_filtered() {
    let mut tracker = Tracker::default();
    feed(&mut tracker, 0.0, [-60; 6]);
    tracker.update(-20, 2.0);
    assert!(tracker.filter.filtered.unwrap() < -55.0);
    assert!(tracker.filter.peak.unwrap() < -50.0);
}

#[test]
fn peak_comes_down_slowly() {
    let mut tracker = Tracker::default();
    feed(&mut tracker, 0.0, [-40; 6]);
    feed(&mut tracker, 1.5, [-70; 40]);
    let peak = tracker.filter.peak.unwrap();
    assert!(peak < -45.0 && peak > -60.0, "{peak}");
}

#[test]
fn trend_uses_filtered_slope() {
    let snap = climbing().snapshot(3.25);
    assert_eq!(snap.trend, Trend::Hotter);
    assert!(snap.slope > 0.5 && snap.delta > 2.0);
}

#[test]
fn trend_does_not_flap_on_noise() {
    let pattern = [-60, -59, -61, -60, -58, -62, -60, -59];
    let mut tracker = Tracker::default();
    for i in 0..32 {
        tracker.update(pattern[i % pattern.len()], i as f64 * 0.25);
        assert_eq!(tracker.filter.trend(), Trend::Steady, "sample {i}");
    }
}

#[test]
fn trend_holds_through_a_short_dip() {
    let mut tracker = climbing();
    assert_eq!(tracker.filter.trend(), Trend::Hotter);
    feed(&mut tracker, 3.5, (0..4).map(|i| -42 - i));
    assert_eq!(tracker.filter.trend(), Trend::Hotter);
}

#[test]
fn trend_turns_colder_after_a_real_reversal() {
    let mut tracker = climbing();
    feed(&mut tracker, 3.5, (0..24).map(|i| -44 - i * 2));
    assert_eq!(tracker.filter.trend(), Trend::Colder);
}

#[test]
fn a_new_trend_waits_for_the_dwell() {
    let mut dwell = Dwell::default();
    assert_eq!(dwell.update(Trend::Hotter, 0.0), Trend::Steady);
    assert_eq!(dwell.update(Trend::Hotter, DWELL - 0.01), Trend::Steady);
    assert_eq!(dwell.update(Trend::Hotter, DWELL), Trend::Hotter);
    assert_eq!(dwell.update(Trend::Colder, 2.0), Trend::Hotter);
    // An interruption starts the wait again.
    assert_eq!(dwell.update(Trend::Hotter, 2.5), Trend::Hotter);
    assert_eq!(dwell.update(Trend::Colder, 3.0), Trend::Hotter);
    assert_eq!(dwell.update(Trend::Colder, 3.5), Trend::Hotter);
    assert_eq!(dwell.update(Trend::Colder, 4.25), Trend::Colder);
}

#[test]
fn rare_measurements_give_no_trend() {
    let mut tracker = Tracker::default();
    for i in 0..10 {
        tracker.update(-80 + i * 4, f64::from(i) * 5.0);
    }
    let snap = tracker.snapshot(45.0);
    assert!(snap.sparse);
    assert_eq!(snap.trend, Trend::Steady);
    // And a trend is not kept once the target is no longer heard.
    assert_eq!(climbing().snapshot(60.0).trend, Trend::Steady);
}

#[test]
fn quality_to_dbm() {
    assert_eq!(dbm_from_quality(0), -90);
    assert_eq!(dbm_from_quality(50), -60);
    assert_eq!(dbm_from_quality(100), -30);
    assert_eq!(dbm_from_quality(255), -30);
}

#[test]
fn scan_cache_rows_are_converted_to_dbm() {
    let fake = Fake::new(|command| match command {
        c if c.starts_with("nmcli -t") => (true, "AA\\:BB\\:CC\\:DD\\:EE\\:FF:50\n"),
        _ => (true, ""),
    });
    let mut source = Linux::new(fake.clone(), "wlan0");
    let first = source.sample(&target("aa:bb:cc:dd:ee:ff")).unwrap();
    assert_eq!(first.dbm, -60);
    // The same cached row read again is the same measurement.
    assert_eq!(source.sample(&target("aa:bb:cc:dd:ee:ff")), Some(first));
    // Passive by default.
    assert!(
        !fake
            .calls()
            .iter()
            .any(|c| c.contains("trigger") || c.contains("rescan yes"))
    );
    assert!(!fake.calls().iter().any(|c| c.contains("wifi rescan")));
}

#[test]
fn an_active_source_asks_for_a_scan() {
    let fake = Fake::new(|_| (true, ""));
    let mut source = Linux::new(fake.clone(), "wlan0");
    source.set_active_scan(true);
    assert_eq!(source.sample(&target("aa:bb:cc:dd:ee:ff")), None);
    assert!(
        fake.calls()
            .contains(&"iw dev wlan0 scan trigger".to_owned())
    );
}

const DUMP: &str = "BSS 02:00:00:00:00:34(on wlan0) -- associated\n\
\tlast seen: 693974.563s [boottime]\n\
\tsignal: -49.00 dBm\n\
\tlast seen: 86 ms ago\n\
\tSSID: Home\n\
BSS 02:00:00:00:00:35(on wlan0)\n\
\tsignal: -51.00 dBm\n\
\tSSID: Guest\n\
BSS aa:bb:cc:dd:ee:ff(on wlan0)\n\
\tsignal: -73.00 dBm\n\
\tSSID: \n";

#[test]
fn scan_dump_parses_real_dbm() {
    let rows = parse_scan_dump(DUMP);
    let pair = |bssid: &str| (rows[bssid].ssid.clone(), rows[bssid].dbm);
    assert_eq!(pair("02:00:00:00:00:34"), ("Home".to_owned(), -49));
    assert_eq!(pair("02:00:00:00:00:35"), ("Guest".to_owned(), -51));
    assert_eq!(pair("aa:bb:cc:dd:ee:ff"), (String::new(), -73));
    assert_eq!(rows["02:00:00:00:00:34"].stamp, Some(693_974_563));
}

#[test]
fn link_and_cache_parsing() {
    let link = "Connected to 02:00:00:00:00:34 (on wlan0)\n\tSSID: Home\n\tsignal: -52 dBm\n";
    assert_eq!(
        parse_link(link),
        Some(("02:00:00:00:00:34".to_owned(), -52))
    );
    assert_eq!(parse_link("Not connected.\n"), None);
    assert_eq!(parse_cache("garbage\n\n"), Vec::new());
}

#[test]
fn scan_refresh_prefers_direct_trigger() {
    let fake = Fake::new(|_| (true, ""));
    assert_eq!(
        refresh_scan(&fake, "wlan0"),
        (true, "scan triggered".to_owned())
    );
    assert_eq!(fake.calls(), ["iw dev wlan0 scan trigger"]);
}

#[test]
fn scan_refresh_falls_back_to_nmcli() {
    let fake = Fake::new(|c| (c.starts_with("nmcli"), "busy"));
    assert_eq!(
        refresh_scan(&fake, "wlan0"),
        (true, "scan requested".to_owned())
    );
}

#[test]
fn scan_refresh_without_iface_returns_failure() {
    let fake = Fake::new(|_| (false, "no nmcli"));
    let (ok, message) = refresh_scan(&fake, "");
    assert!(!ok);
    assert_eq!(message, "no nmcli");
    assert_eq!(fake.calls(), ["nmcli device wifi rescan"]);
}

#[test]
fn networks_are_listed_without_transmitting() {
    let fake = Fake::new(|command| match command {
        c if c.starts_with("nmcli") => (
            true,
            "AA\\:BB\\:CC\\:DD\\:EE\\:01:40:6:WPA2:Caf\u{e9}\\: up\nAA\\:BB\\:CC\\:DD\\:EE\\:02:90:36::\n",
        ),
        _ => (
            true,
            "BSS aa:bb:cc:dd:ee:01(on wlan0)\n\tsignal: -71.00 dBm\n\tSSID: x\n",
        ),
    });
    let list = list_networks(&fake, "wlan0");
    assert_eq!(list.len(), 2);
    assert_eq!((list[0].dbm, list[0].target.ssid.as_str()), (Some(-36), ""));
    // The kernel's real level wins over the cached quality.
    assert_eq!(list[1].dbm, Some(-71));
    assert_eq!(list[1].target.ssid, "Caf\u{e9}: up");
    assert!(
        !fake
            .calls()
            .iter()
            .any(|c| c.contains("trigger") || c.contains("wifi rescan"))
    );
}

#[test]
fn clicks_follow_the_interval() {
    let count = |interval| {
        let mut samples = vec![0; 22_050];
        Train::default().fill(&mut samples, interval);
        // A click starts after silence.
        1 + samples
            .windows(2)
            .filter(|w| w[0] == 0 && w[1] != 0)
            .count()
    };
    assert_eq!(count(SLOW_INTERVAL), 1);
    assert!((11..=12).contains(&count(FAST_INTERVAL)));
}

#[test]
fn radar_settings_default_to_sound_and_privacy() {
    // Also for a settings file written before the radar existed.
    let old: Settings = serde_json::from_str("{\"reduce_motion\":true}").unwrap();
    assert!(old.geiger_sound && old.radar_hide_target);
}

const TAG: &str = "02:00:00:00:00:21";

#[test]
fn the_lines_of_bluetoothctl_are_read() {
    let level = |dbm| Some(Event::Level(TAG.to_owned(), dbm));
    // Both ways of writing a level, with the colours of the prompt around.
    assert_eq!(
        parse_line(
            "\u{1b}[0;94m[bluetooth]\u{1b}[0m# \r[\u{1}\u{1b}[0;93m\u{2}CHG\u{1b}[0m] Device 02:00:00:00:00:21 RSSI: -60\n"
        ),
        level(-60)
    );
    assert_eq!(
        parse_line("[CHG] Device 02:00:00:00:00:21 RSSI: 0xffffffc4 (-60)"),
        level(-60)
    );
    let name = |n: &str| Some(Event::Name(TAG.to_owned(), n.to_owned()));
    assert_eq!(
        parse_line("[NEW] Device 02:00:00:00:00:21 Demo tag"),
        name("Demo tag")
    );
    assert_eq!(
        parse_line("[CHG] Device 02:00:00:00:00:21 Name: Demo: tag"),
        name("Demo: tag")
    );
    // A nameless device is shown by BlueZ as its address with dashes.
    assert_eq!(
        parse_line("[NEW] Device 02:00:00:00:00:21 02-00-00-00-00-21"),
        None
    );
    assert_eq!(
        parse_line("[DEL] Device 02:00:00:00:00:21 Demo tag"),
        Some(Event::Gone(TAG.to_owned()))
    );
    assert_eq!(
        parse_line("Failed to start discovery: org.bluez.Error.NotReady"),
        Some(Event::Refused)
    );
    for other in [
        "",
        "Discovery started",
        "[CHG] Device 02:00:00:00:00:21 RSSI is nil",
        "[CHG] Device 02:00:00:00:00:21 TxPower: 4",
        "[CHG] Device nonsense RSSI: -60",
        "[CHG] Controller 02:00:00:00:00:01 Discovering: yes",
    ] {
        assert_eq!(parse_line(other), None, "{other}");
    }
}

#[test]
fn a_bluetooth_level_counts_once_and_ages_out() {
    let start = Instant::now();
    let mut table = Table::default();
    table.apply(Event::Name(TAG.to_owned(), "Demo tag".to_owned()), start);
    assert!(
        table.networks(start).is_empty(),
        "a name alone is not heard"
    );
    table.apply(Event::Level(TAG.to_owned(), -70), start);
    let first = table.sample(TAG, start).expect("level");
    assert_eq!(table.sample(TAG, start), Some(first.clone()), "same stamp");
    table.apply(Event::Level(TAG.to_owned(), -70), start);
    let second = table.sample(TAG, start).expect("level");
    assert_eq!(second.dbm, -70);
    assert_ne!(second.stamp, first.stamp, "a new reading of the same level");
    let listed = table.networks(start);
    assert_eq!(listed[0].target.ssid, "Demo tag");
    assert_eq!(listed[0].target.bssid, TAG);

    let later = start + Duration::from_secs(31);
    assert!(table.networks(later).is_empty());
    assert_eq!(table.sample(TAG, later), None);
    table.apply(Event::Gone(TAG.to_owned()), later);
    assert_eq!(table.sample(TAG, start), None);
}

#[test]
fn the_bluetooth_source_reads_what_the_scanner_heard() {
    let heard = Heard::default();
    let target = FinderTarget {
        bssid: TAG.to_owned(),
        ..FinderTarget::default()
    };
    let mut source = Ble(heard.clone());
    assert_eq!(source.receiver(), "Bluetooth");
    assert_eq!(source.sample(&target), None);
    heard.apply(Event::Level(TAG.to_owned(), -55));
    assert_eq!(source.sample(&target).map(|m| m.dbm), Some(-55));
    assert!(!heard.refused());
    heard.apply(Event::Refused);
    assert!(heard.refused());
}

/// Uses the real radio and transmits: run on purpose, with `--ignored`.
#[test]
#[ignore]
fn live_bluetooth_scan() {
    let heard = Heard::default();
    let scanner = Scanner::start(&heard).expect("bluetoothctl");
    std::thread::sleep(Duration::from_secs(10));
    println!(
        "heard {} devices, refused: {}",
        heard.networks().len(),
        heard.refused()
    );
    drop(scanner);
    assert!(!heard.networks().is_empty());
}
