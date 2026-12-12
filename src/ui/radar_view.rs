//! The Wi-Fi radar: pick an access point, then walk towards it.

use super::state::Core;
use super::{theme, widgets};
use crate::i18n::{tr, trf};
use crate::platform::Adapter;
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

pub struct View {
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

    /// The hunt goes on while another tab is shown: called for every picture.
    pub fn run(&mut self, ctx: &egui::Context, core: &Core, help_open: bool) {
        // The receiver belongs to demo mode or to this PC.
        if !self.iface.is_empty() && (self.iface == SIMULATED) != core.is_mock() {
            *self = View::new(self.silent);
        }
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
            self.networks = demo_networks();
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
    ui.heading(tr("Wi-Fi radar"));
    ui.add(
        egui::Label::new(
            RichText::new(tr(
                "Follows the strength of one access point. It shows no direction: walk and watch the level.",
            ))
            .color(theme::muted()),
        )
        .wrap(),
    );

    let adapters = core.adapters();
    let receivers: Vec<String> = if core.is_mock() {
        vec![SIMULATED.to_owned()]
    } else if cfg!(target_os = "linux") {
        adapters
            .iter()
            .filter(|a| a.wireless)
            .map(|a| a.id.clone())
            .collect()
    } else {
        ui.colored_label(theme::amber(), tr("The radar only works on Linux for now."));
        return;
    };
    if !receivers.contains(&view.iface) {
        let first = if core.is_mock() {
            Some(SIMULATED.to_owned())
        } else {
            default_receiver(&adapters)
        };
        let Some(first) = first else {
            ui.colored_label(theme::amber(), tr("No Wi-Fi adapter found."));
            return;
        };
        view.select_receiver(first, ui.ctx());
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
        let combo = egui::ComboBox::from_label(tr("Receiver"))
            .selected_text(&chosen)
            .show_ui(ui, |ui| {
                for name in &receivers {
                    ui.selectable_value(&mut chosen, name.clone(), name);
                }
            });
        widgets::follow_focus(combo.response);
        view.select_receiver(chosen, ui.ctx());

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
        widgets::follow_focus(ui.checkbox(&mut view.scanning, tr("Ask for new scans (transmits)")));
    });

    let target = view.finder.as_ref().and_then(SignalFinder::target);
    let hidden = core.settings.radar_hide_target;
    ui.horizontal_wrapped(|ui| {
        let name = match &target {
            None => tr("none chosen").to_owned(),
            Some(_) if hidden => tr("target locked").to_owned(),
            Some(t) => shown_name(t),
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
    live(ui, &snapshot, target.as_ref(), hidden);
    calibration(ui, view, &snapshot);
}

fn shown_name(target: &FinderTarget) -> String {
    if target.ssid.is_empty() {
        tr("(hidden network)").to_owned()
    } else {
        target.ssid.clone()
    }
}

fn picker(ui: &mut Ui, core: &mut Core, view: &mut View) {
    ui.separator();
    ui.horizontal_wrapped(|ui| {
        ui.strong(tr("Choose a target"));
        if widgets::follow_focus(ui.button(tr("Refresh list (r)"))).clicked() {
            view.refresh(ui.ctx());
        }
        if view.listing.is_some() {
            ui.spinner();
        }
    });
    if view.networks.is_empty() && view.listing.is_none() {
        ui.colored_label(
            theme::muted(),
            tr("No network known. Tick the box above, then refresh."),
        );
    }
    let mut picked = None;
    for network in &view.networks {
        let t = &network.target;
        let level = network.dbm.map_or_else(String::new, |v| format!("{v} dBm"));
        let text = format!(
            "{} · {} {} · {} · {} · {level}",
            shown_name(t),
            tr("channel"),
            t.channel,
            t.security,
            t.bssid,
        );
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

fn live(ui: &mut Ui, s: &FinderSnapshot, target: Option<&FinderTarget>, hidden: bool) {
    if hidden {
        ui.label(
            RichText::new(tr("TARGET LOCKED"))
                .heading()
                .color(theme::gold()),
        );
        ui.label(RichText::new(tr("bssid hidden")).color(theme::muted()));
    } else if let Some(t) = target {
        ui.label(RichText::new(shown_name(t)).heading().color(theme::gold()));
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
