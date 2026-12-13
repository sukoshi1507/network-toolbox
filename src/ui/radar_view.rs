//! The radar: pick a Wi-Fi access point or a Bluetooth device, then walk
//! towards it.

use super::state::Core;
use super::{theme, widgets};
use crate::i18n::{tr, trf};
use crate::platform::Adapter;
use crate::radar::ble::{self, Heard, Scanner};
use crate::radar::range::CalibrationError;
use crate::radar::signal::Trend;
use crate::radar::sound::Clicker;
use crate::radar::source::{self, Network, System};
use crate::radar::{FinderSnapshot, FinderTarget, SignalFinder, geiger};
use egui::{Key, Modifiers, RichText, Ui, pos2, vec2};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

/// Ends of the gauge, in dBm.
const GAUGE: (f64, f64) = (-95.0, -25.0);

/// The interface name standing for the simulation of demo mode.
const SIMULATED: &str = "sim";

fn demo_networks() -> Vec<Network> {
    [
        ("Lab-AP", "02:00:00:00:10:01", "6", -52),
        ("Guest-AP", "02:00:00:00:10:02", "36", -68),
    ]
    .map(|(ssid, bssid, channel, dbm)| Network {
        target: FinderTarget {
            ssid: ssid.to_owned(),
            bssid: bssid.to_owned(),
            channel: channel.to_owned(),
            security: "WPA2".to_owned(),
        },
        dbm: Some(dbm),
    })
    .into()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Radio {
    Wifi,
    Bluetooth,
}

fn demo_devices() -> Vec<Network> {
    [
        ("Demo tag", "02:00:00:00:20:01", -58),
        ("", "02:00:00:00:20:02", -81),
    ]
    .map(|(name, address, dbm)| Network {
        target: FinderTarget {
            ssid: name.to_owned(),
            bssid: address.to_owned(),
            ..FinderTarget::default()
        },
        dbm: Some(dbm),
    })
    .into()
}

pub struct View {
    radio: Radio,
    heard: Heard,
    /// Present while Bluetooth is scanning, which transmits.
    scanner: Option<Scanner>,
    /// `bluetoothctl` could not be started.
    no_tool: bool,
    finder: Option<SignalFinder>,
    /// The receiver the finder and the list belong to.
    iface: String,
    networks: Vec<Network>,
    listing: Option<Receiver<Vec<Network>>>,
    /// The list of networks, with their names, is on screen.
    choosing: bool,
    /// Ask for new scans; this transmits, so it is never remembered.
    pub scanning: bool,
    distance: f64,
    calibration_error: Option<CalibrationError>,
    clicker: Option<Clicker>,
    /// Never start a player (tests).
    silent: bool,
}

impl View {
    pub fn new(silent: bool) -> Self {
        View {
            radio: Radio::Wifi,
            heard: Heard::default(),
            scanner: None,
            no_tool: false,
            finder: None,
            iface: String::new(),
            networks: Vec::new(),
            listing: None,
            choosing: true,
            scanning: false,
            distance: 1.0,
            calibration_error: None,
            clicker: None,
            silent,
        }
    }

    pub fn hunting(&self) -> bool {
        self.finder.as_ref().is_some_and(SignalFinder::running)
    }

    /// Whether a Bluetooth scan is in progress.
    pub fn scanning_bluetooth(&self) -> bool {
        self.scanner.is_some()
    }

    /// Bluetooth scans only on request, and only while the radar is looked at
    /// or a hunt goes on.
    fn keep_scanner(&mut self, ctx: &egui::Context, core: &Core, visible: bool) {
        let wanted = self.radio == Radio::Bluetooth
            && self.scanning
            && (visible || self.hunting())
            && !core.is_mock()
            && !self.silent;
        if !wanted {
            self.scanner = None;
            self.no_tool = false;
            return;
        }
        if self.scanner.is_none() && !self.no_tool {
            self.scanner = Scanner::start(&self.heard).ok();
            self.no_tool = self.scanner.is_none();
        }
        ctx.request_repaint_after(Duration::from_millis(500));
    }

    /// The hunt goes on while another tab is shown: called for every picture.
    pub fn run(&mut self, ctx: &egui::Context, core: &Core, help_open: bool, visible: bool) {
        // The receiver belongs to demo mode or to this PC.
        if !self.iface.is_empty() && (self.iface == SIMULATED) != core.is_mock() {
            *self = View::new(self.silent);
        }
        self.keep_scanner(ctx, core, visible);
        let wanted = self.hunting() && core.settings.geiger_sound && !help_open && !self.silent;
        let Some(finder) = self.finder.as_ref().filter(|_| self.hunting()) else {
            self.clicker = None;
            return;
        };
        finder.set_active_scan(self.scanning);
        let interval = geiger::interval_for(finder.snapshot().filtered);
        if !wanted {
            self.clicker = None;
        } else if let Some(clicker) = &self.clicker {
            clicker.set_interval(interval);
        } else {
            self.clicker = Clicker::start(interval);
        }
        ctx.request_repaint_after(Duration::from_millis(200));
    }

    /// Lists the networks again, off the interface thread.
    fn refresh(&mut self, ctx: &egui::Context) {
        if self.iface == SIMULATED {
            self.networks = match self.radio {
                Radio::Wifi => demo_networks(),
                Radio::Bluetooth => demo_devices(),
            };
            return;
        }
        // Bluetooth devices are listed as they are heard.
        if self.radio == Radio::Bluetooth {
            return;
        }
        if self.listing.is_some() {
            return;
        }
        let (sender, receiver) = channel();
        let (iface, scan, ctx) = (self.iface.clone(), self.scanning, ctx.clone());
        std::thread::spawn(move || {
            if scan {
                let (ok, _) = source::refresh_scan(&System, &iface);
                if ok {
                    // Time for the answers of the access points.
                    std::thread::sleep(Duration::from_secs(2));
                }
            }
            let _ = sender.send(source::list_networks(&System, &iface));
            ctx.request_repaint();
        });
        self.listing = Some(receiver);
    }

    fn select_receiver(&mut self, iface: String, ctx: &egui::Context) {
        if iface == self.iface {
            return;
        }
        // Another antenna: the signal and the calibration start over.
        let finder = if iface == SIMULATED {
            SignalFinder::simulated()
        } else if self.radio == Radio::Bluetooth {
            SignalFinder::new(Box::new(ble::Ble(self.heard.clone())))
        } else {
            SignalFinder::new(Box::new(source::Linux::new(System, iface.clone())))
        };
        self.finder = Some(finder);
        self.iface = iface;
        self.networks.clear();
        self.listing = None;
        self.choosing = true;
        self.refresh(ctx);
    }

    /// Each radio starts over, and asks again before it transmits.
    fn select_radio(&mut self, radio: Radio) {
        if radio == self.radio {
            return;
        }
        *self = View {
            radio,
            ..View::new(self.silent)
        };
    }

    fn start_or_stop(&mut self) {
        if let Some(finder) = &mut self.finder {
            if finder.running() {
                finder.stop();
            } else if finder.target().is_some() {
                finder.start();
            }
        }
    }
}

fn save_toggle(core: &mut Core, change: impl FnOnce(&mut crate::settings::Settings)) {
    change(&mut core.settings);
    core.save_settings();
}

/// The first wireless interface, a connected one before the others.
fn default_receiver(adapters: &[Adapter]) -> Option<String> {
    adapters
        .iter()
        .find(|a| a.wifi.is_some())
        .or_else(|| adapters.iter().find(|a| a.wireless))
        .map(|a| a.id.clone())
}

pub fn show(ui: &mut Ui, core: &mut Core, view: &mut View) {
    egui::CentralPanel::default().show(ui, |ui| {
        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| page(ui, core, view));
    });
}

fn page(ui: &mut Ui, core: &mut Core, view: &mut View) {
    ui.heading(tr("Radar"));
    ui.add(
        egui::Label::new(
            RichText::new(tr(
                "Follows the strength of one Wi-Fi access point or Bluetooth device. It shows no direction: walk and watch the level.",
            ))
            .color(theme::muted()),
        )
        .wrap(),
    );

    let linux = cfg!(target_os = "linux");
    if !linux && !core.is_mock() {
        ui.colored_label(theme::amber(), tr("The radar only works on Linux for now."));
        return;
    }
    if core.is_mock() || ble::available() {
        ui.horizontal_wrapped(|ui| {
            let mut radio = view.radio;
            for (value, label) in [(Radio::Wifi, "Wi-Fi"), (Radio::Bluetooth, "Bluetooth")] {
                widgets::follow_focus(ui.selectable_value(&mut radio, value, label));
            }
            view.select_radio(radio);
        });
    }

    let adapters = core.adapters();
    let receivers: Vec<String> = if core.is_mock() {
        vec![SIMULATED.to_owned()]
    } else if view.radio == Radio::Bluetooth {
        vec!["Bluetooth".to_owned()]
    } else {
        adapters
            .iter()
            .filter(|a| a.wireless)
            .map(|a| a.id.clone())
            .collect()
    };
    if !receivers.contains(&view.iface) {
        let first = if core.is_mock() || view.radio == Radio::Bluetooth {
            receivers.first().cloned()
        } else {
            default_receiver(&adapters)
        };
        let Some(first) = first else {
            ui.colored_label(theme::amber(), tr("No Wi-Fi adapter found."));
            return;
        };
        view.select_receiver(first, ui.ctx());
    }
    if view.radio == Radio::Bluetooth && !core.is_mock() {
        view.networks = view.heard.networks();
    }
    if let Some(list) = view.listing.as_ref().and_then(|r| r.try_recv().ok()) {
        view.networks = list;
        view.listing = None;
    }

    // Shortcuts, unless a number is being typed.
    if !ui.ctx().text_edit_focused() {
        let pressed = |key| ui.input_mut(|i| i.consume_key(Modifiers::NONE, key));
        if pressed(Key::G) {
            save_toggle(core, |s| s.geiger_sound = !s.geiger_sound);
        }
        if pressed(Key::R) {
            view.choosing = true;
            view.refresh(ui.ctx());
        }
    }

    ui.horizontal_wrapped(|ui| {
        let mut chosen = view.iface.clone();
        if view.radio == Radio::Wifi {
            let combo = egui::ComboBox::from_label(tr("Receiver"))
                .selected_text(&chosen)
                .show_ui(ui, |ui| {
                    for name in &receivers {
                        ui.selectable_value(&mut chosen, name.clone(), name);
                    }
                });
            widgets::follow_focus(combo.response);
            view.select_receiver(chosen, ui.ctx());
        }

        let mut sound = core.settings.geiger_sound;
        let clicks = ui.checkbox(&mut sound, tr("Geiger clicks (g)"));
        if widgets::follow_focus(clicks).changed() {
            save_toggle(core, |s| s.geiger_sound = sound);
        }
        let mut hide = core.settings.radar_hide_target;
        let hidden = ui.checkbox(&mut hide, tr("Hide target name"));
        if widgets::follow_focus(hidden).changed() {
            save_toggle(core, |s| s.radar_hide_target = hide);
        }
        let scans = match view.radio {
            Radio::Wifi => tr("Ask for new scans (transmits)"),
            Radio::Bluetooth => tr("Scan Bluetooth (transmits)"),
        };
        widgets::follow_focus(ui.checkbox(&mut view.scanning, scans));
    });

    let target = view.finder.as_ref().and_then(SignalFinder::target);
    let hidden = core.settings.radar_hide_target;
    ui.horizontal_wrapped(|ui| {
        let name = match &target {
            None => tr("none chosen").to_owned(),
            Some(_) if hidden => tr("target locked").to_owned(),
            Some(t) => shown_name(t, view.radio),
        };
        ui.label(trf("Target: {}", &[&name]));
        if target.is_some() {
            let label = if view.hunting() {
                tr("Stop hunt")
            } else {
                tr("Start hunt")
            };
            if widgets::follow_focus(ui.button(label)).clicked() {
                view.start_or_stop();
            }
            if !view.choosing && widgets::follow_focus(ui.button(tr("Change target"))).clicked() {
                view.choosing = true;
                view.refresh(ui.ctx());
            }
        }
    });

    if view.choosing || target.is_none() {
        picker(ui, core, view);
    }
    if target.is_none() {
        return;
    }
    let Some(snapshot) = view.finder.as_ref().map(SignalFinder::snapshot) else {
        return;
    };
    ui.separator();
    if view.radio == Radio::Bluetooth && !view.scanning && !core.is_mock() {
        ui.colored_label(theme::amber(), bluetooth_needs_scan());
    }
    live(ui, &snapshot, target.as_ref(), hidden, view.radio);
    calibration(ui, view, &snapshot);
}

fn shown_name(target: &FinderTarget, radio: Radio) -> String {
    if !target.ssid.is_empty() {
        target.ssid.clone()
    } else if radio == Radio::Bluetooth {
        tr("(unnamed device)").to_owned()
    } else {
        tr("(hidden network)").to_owned()
    }
}

fn bluetooth_needs_scan() -> &'static str {
    tr("Bluetooth only hears while scanning, which transmits. Tick the box above.")
}

/// Why the Bluetooth list is empty.
fn bluetooth_silence(view: &View) -> &'static str {
    if !view.scanning {
        bluetooth_needs_scan()
    } else if view.no_tool {
        tr("bluetoothctl is missing: install the BlueZ tools.")
    } else if view.heard.refused() {
        tr("Bluetooth is off or blocked. Turn it on in your system, then tick the box again.")
    } else {
        tr("Listening for Bluetooth devices.")
    }
}

fn picker(ui: &mut Ui, core: &mut Core, view: &mut View) {
    ui.separator();
    ui.horizontal_wrapped(|ui| {
        ui.strong(tr("Choose a target"));
        // The Bluetooth list is live.
        if view.radio == Radio::Wifi
            && widgets::follow_focus(ui.button(tr("Refresh list (r)"))).clicked()
        {
            view.refresh(ui.ctx());
        }
        if view.listing.is_some() {
            ui.spinner();
        }
    });
    if view.networks.is_empty() && view.listing.is_none() {
        let why = if view.radio == Radio::Bluetooth {
            bluetooth_silence(view)
        } else {
            tr("No network known. Tick the box above, then refresh.")
        };
        ui.colored_label(theme::muted(), why);
    }
    let mut picked = None;
    for network in &view.networks {
        let t = &network.target;
        let level = network.dbm.map_or_else(String::new, |v| format!("{v} dBm"));
        let name = shown_name(t, view.radio);
        let text = match view.radio {
            Radio::Wifi => format!(
                "{name} · {} {} · {} · {} · {level}",
                tr("channel"),
                t.channel,
                t.security,
                t.bssid,
            ),
            Radio::Bluetooth => format!("{name} · {} · {level}", t.bssid),
        };
        if widgets::follow_focus(ui.button(text)).clicked() {
            picked = Some(t.clone());
        }
    }
    if let Some(target) = picked
        && let Some(finder) = &mut view.finder
    {
        finder.set_target(target);
        view.choosing = false;
        view.calibration_error = None;
        if core.settings.radar_hide_target {
            core.report(tr("Target locked"));
        }
    }
}

fn number(value: Option<f64>, unit: &str) -> String {
    value.map_or_else(String::new, |v| format!("{v:.1} {unit}"))
}

fn live(
    ui: &mut Ui,
    s: &FinderSnapshot,
    target: Option<&FinderTarget>,
    hidden: bool,
    radio: Radio,
) {
    if hidden {
        ui.label(
            RichText::new(tr("TARGET LOCKED"))
                .heading()
                .color(theme::gold()),
        );
        let what = if radio == Radio::Bluetooth {
            tr("address hidden")
        } else {
            tr("bssid hidden")
        };
        ui.label(RichText::new(what).color(theme::muted()));
    } else if let Some(t) = target {
        ui.label(
            RichText::new(shown_name(t, radio))
                .heading()
                .color(theme::gold()),
        );
        ui.label(RichText::new(&t.bssid).color(theme::muted()));
    }
    let (trend, color) = match s.trend {
        Trend::Hotter => (tr("HOTTER"), theme::red()),
        Trend::Colder => (tr("COLDER"), theme::outgoing()),
        Trend::Steady => (tr("STEADY"), theme::muted()),
    };
    gauge(ui, s);
    ui.label(RichText::new(trend).heading().color(color));
    if s.rssi.is_none() {
        ui.colored_label(theme::amber(), tr("Waiting for a signal."));
    } else if s.sparse && s.running {
        ui.colored_label(theme::amber(), tr("Measurements are too rare for a trend."));
    }

    let raw = s.rssi.map_or_else(String::new, |v| format!("{v} dBm"));
    widgets::field(ui, tr("Raw level"), &raw);
    widgets::field(ui, tr("Filtered"), &number(s.filtered, "dBm"));
    widgets::field(ui, tr("Peak"), &number(s.peak, "dBm"));
    let jitter = s
        .jitter_db
        .map_or_else(String::new, |v| format!("±{v:.1} dB"));
    widgets::field(ui, tr("Jitter"), &jitter);
    let distance = match (s.distance_m, s.uncertainty_m) {
        (Some(d), Some(u)) => format!("{d:.1} m ±{u:.1} m (n = {:.1})", s.path_loss),
        _ => String::new(),
    };
    widgets::field(ui, tr("Distance (rough)"), &distance);
    widgets::field(ui, tr("Clicks per minute"), &format!("{:.0}", s.geiger_cpm));
    sparkline(ui, &s.samples);
}

/// Where a level falls on the gauge, from 0 to 1.
fn fraction(dbm: f64) -> f32 {
    ((dbm - GAUGE.0) / (GAUGE.1 - GAUGE.0)).clamp(0.0, 1.0) as f32
}

/// Three quarters of a circle, open at the bottom.
fn gauge(ui: &mut Ui, s: &FinderSnapshot) {
    let size = vec2(220.0, 190.0);
    let (area, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    let painter = ui.painter();
    let centre = pos2(area.center().x, area.top() + 110.0);
    let radius = 96.0;
    let at = |f: f32, r: f32| {
        let angle = (135.0 + 270.0 * f).to_radians();
        centre + vec2(angle.cos(), angle.sin()) * r
    };
    let arc = |from: f32, to: f32, width: f32, color| {
        let points = (0..=60).map(|i| at(from + (to - from) * i as f32 / 60.0, radius));
        painter.add(egui::Shape::line(
            points.collect(),
            egui::Stroke::new(width, color),
        ));
    };
    arc(0.0, 1.0, 10.0, theme::panel());
    if let Some(v) = s.filtered {
        arc(0.0, fraction(v), 10.0, theme::gold());
    }
    if let Some(v) = s.peak {
        let f = fraction(v);
        painter.line_segment(
            [at(f, radius - 10.0), at(f, radius + 10.0)],
            egui::Stroke::new(3.0, theme::crimson()),
        );
    }
    painter.text(
        centre,
        egui::Align2::CENTER_CENTER,
        s.filtered
            .map_or_else(|| "—".to_owned(), |v| format!("{v:.0} dBm")),
        egui::FontId::new(20.0, theme::title_family()),
        theme::text(),
    );
}

fn sparkline(ui: &mut Ui, samples: &[f64]) {
    let width = ui.available_width().min(360.0);
    let (area, _) = ui.allocate_exact_size(vec2(width, 48.0), egui::Sense::hover());
    ui.painter().rect_filled(area, 0.0, theme::panel());
    if samples.len() < 2 {
        return;
    }
    let step = area.width() / (samples.len() - 1) as f32;
    let points = samples.iter().enumerate().map(|(i, v)| {
        pos2(
            area.left() + i as f32 * step,
            area.bottom() - fraction(*v) * area.height(),
        )
    });
    ui.painter().add(egui::Shape::line(
        points.collect(),
        egui::Stroke::new(2.0, theme::green()),
    ));
}

fn calibration(ui: &mut Ui, view: &mut View, s: &FinderSnapshot) {
    ui.separator();
    ui.strong(tr("Calibration"));
    ui.add(
        egui::Label::new(tr(
            "Stand at a known distance and record it. A second, farther point adjusts for the walls.",
        ))
        .wrap(),
    );
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::DragValue::new(&mut view.distance)
                .range(0.5..=100.0)
                .speed(0.5)
                .suffix(" m"),
        );
        let Some(finder) = &view.finder else {
            return;
        };
        if widgets::follow_focus(ui.button(tr("Calibrate here"))).clicked() {
            view.calibration_error = finder.calibrate(view.distance).err();
        }
        if widgets::follow_focus(ui.button(tr("Reset calibration"))).clicked() {
            finder.reset_calibration();
            view.calibration_error = None;
        }
        ui.label(trf("{} calibration points", &[&s.cal_points]));
    });
    if let Some(error) = view.calibration_error {
        let text = match error {
            CalibrationError::BadDistance => tr("Enter a distance above zero."),
            CalibrationError::NoSignal => tr("Start the hunt and wait for a signal first."),
            CalibrationError::Inconsistent => {
                tr("This point disagrees with the others: the signal did not weaken with distance.")
            }
        };
        ui.colored_label(theme::red(), text);
    }
}
