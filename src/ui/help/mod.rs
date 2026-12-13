//! The animated help, in the manner of an old demo: one page per tab, each with
//! its own effect, a typed text and a scroller, to a looping chiptune. It fills
//! the window, draws only while it is open and stands still when animations are
//! switched off.

mod fx;
mod sound;

use super::state::Core;
use super::{Tab, theme, widgets};
use crate::brand;
use crate::i18n::tr;
use egui::{
    Align2, Color32, ColorImage, FontId, Key, Modifiers, Pos2, Rect, Role, Sense, TextureHandle,
    TextureOptions, Ui, WidgetInfo, pos2, vec2,
};
use fx::{Effect, Effects, HEIGHT};
use zerostack_cardputer3d::{Pixels, chiptune, hsv};

const PAGES: usize = 12;
/// A page turns by itself after this long (16 bars of the music).
const PAGE_SECONDS: f64 = 25.6;
const TRANSITION_SECONDS: f64 = 0.8;
/// Letters typed per second.
const TYPING: f64 = 70.0;

struct Page {
    effect: Effect,
    /// The tab this page explains.
    tab: Option<Tab>,
    title: &'static str,
    lines: Vec<&'static str>,
}

fn page(index: usize) -> Page {
    let (effect, tab, title, lines) = match index {
        0 => (
            Effect::Welcome,
            None,
            brand::APP_NAME,
            vec![
                tr("A guided tour of every tab, with music."),
                tr("Left and right arrows turn the pages."),
                tr("P keeps the page, M switches the music, Esc closes."),
                tr("F1 brings you back here at any time."),
            ],
        ),
        1 => (
            Effect::Switch,
            Some(Tab::Discovery),
            tr("Discovery"),
            vec![
                tr("Plug in a cable and choose the adapter."),
                tr("The switch announces itself with CDP or LLDP: name, port, VLAN, PoE, speed."),
                tr("Announcements come every 30 to 60 seconds, so be patient."),
                tr("Wi-Fi rarely receives them."),
                tr("The share button makes a picture card of what was found."),
            ],
        ),
        2 => (
            Effect::Tunnel,
            Some(Tab::Segmentation),
            tr("Segmentation"),
            vec![
                tr("What does this port let in? Look without sending anything."),
                tr("Address, gateway, DHCP answer and the hosts heard through ARP."),
                tr("Other hosts than the gateway mean layer 2 is not fully isolated."),
                tr("Copy or save the report for your ticket."),
            ],
        ),
        3 => (
            Effect::Fire,
            Some(Tab::Tools),
            tr("Tools"),
            vec![
                tr("These tests talk on the network, unlike discovery, history and the map."),
                tr("It stays locked until you confirm that you are allowed to."),
                tr("Ping, port test, DNS, ARP scan and DHCP probe, one at a time."),
                tr("Every test is written to a journal. ICMP and ARP scan need Windows."),
            ],
        ),
        4 => (
            Effect::Sound,
            Some(Tab::Traffic),
            tr("Traffic"),
            vec![
                tr("Start a session to see who talks to this PC, by host, service and program."),
                tr("Capture filters, alerts, a blacklist and PCAP export are there."),
                tr("Ctrl+M shrinks the window to the current rates."),
                tr("It also reads capture files and collects IPFIX or NetFlow v9."),
            ],
        ),
        5 => (
            Effect::Terrain,
            Some(Tab::Map),
            tr("Map"),
            vec![
                tr("Every switch and port this PC has seen, drawn from the history."),
                tr("Name the socket or desk while you are standing next to it."),
                tr("Export to CSV, or to draw.io for a diagram."),
            ],
        ),
        6 => (
            Effect::Hypercube,
            Some(Tab::History),
            tr("History"),
            vec![
                tr("Each observation is kept on this PC only."),
                tr("Ctrl+F searches a switch, a port, a VLAN or an address."),
                tr("Export CSV, JSON or PCAP, everything or what is shown."),
                tr("These are past observations, not the state of the network now."),
            ],
        ),
        7 => (
            Effect::Globe,
            Some(Tab::Meraki),
            tr("Meraki"),
            vec![
                tr("Reads your Meraki dashboard and changes nothing."),
                tr("Organisations, networks, devices and switch ports."),
                tr("This one goes to the internet, and each request is journaled."),
                tr("The API key stays in memory and is never saved."),
            ],
        ),
        8 => (
            Effect::Beacon,
            Some(Tab::Radar),
            tr("Radar"),
            vec![
                tr(
                    "Pick an access point or a Bluetooth device, start the hunt and walk: clicks speed up as you get closer.",
                ),
                tr("No direction and only a rough distance: walls and bodies change the level."),
                tr(
                    "Wi-Fi: without new scans, another network updates rarely. Bluetooth only hears while scanning.",
                ),
                tr(
                    "Asking for scans transmits. A monitor mode, not there yet, will cut your Wi-Fi.",
                ),
            ],
        ),
        9 => (
            Effect::Fractal,
            Some(Tab::Settings),
            tr("Settings"),
            vec![
                tr("English or French, four colour themes, less motion."),
                tr("Give your own .mmdb files to see countries and network owners."),
                tr("Host name lookup is off until you ask: your DNS server would see it."),
                tr("Demo mode replays sample frames, with no network needed."),
            ],
        ),
        10 => (
            Effect::Rings,
            None,
            tr("Play fair"),
            vec![
                tr("Use only on networks you are authorised to inspect and test."),
                tr("History, cards and exports contain network identifiers."),
                tr("Read them before you share them."),
                tr("On Windows, capture needs Npcap."),
            ],
        ),
        _ => (
            Effect::Credits,
            None,
            tr("The end"),
            vec![
                tr("Free software under the MIT licence."),
                tr("Code, pictures and music are computed while you watch."),
                tr("Greetings to everyone who labels their patch panels."),
                tr("Now go and find that port!"),
            ],
        ),
    };
    Page {
        effect,
        tab,
        title,
        lines,
    }
}

fn page_of(tab: Tab) -> usize {
    match tab {
        // Where the program starts, so the tour starts at the beginning.
        Tab::Discovery => 0,
        tab => (0..PAGES).find(|i| page(*i).tab == Some(tab)).unwrap_or(0),
    }
}

#[derive(Default)]
pub struct View {
    silent: bool,
    open: bool,
    page: usize,
    paused: bool,
    /// Times of the window, set when the first picture is drawn.
    started: Option<f64>,
    page_started: Option<f64>,
    /// How long this page has been counting towards turning by itself.
    dwell: f64,
    /// Window time of the previous picture.
    last_time: Option<f64>,
    /// The user asked for movement although animations are switched off.
    animate_anyway: bool,
    effects: Effects,
    canvas: Option<Pixels>,
    leaving: Option<Pixels>,
    texture: Option<TextureHandle>,
    music: Option<sound::Music>,
}

impl View {
    pub fn new(silent: bool) -> Self {
        View {
            silent,
            ..Default::default()
        }
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    /// The page being shown, from 0.
    pub fn page(&self) -> usize {
        self.page
    }

    pub fn open(&mut self, tab: Tab) {
        self.open = true;
        self.page = page_of(tab);
        self.paused = false;
        self.started = None;
        self.page_started = None;
        self.dwell = 0.0;
        self.last_time = None;
        self.leaving = None;
    }

    fn close(&mut self) {
        // Frees the pictures and stops the music.
        *self = View::new(self.silent);
    }

    fn turn(&mut self, step: usize) {
        self.leaving = self.canvas.clone();
        self.page = (self.page + step) % PAGES;
        self.page_started = None;
        self.dwell = 0.0;
    }

    /// Stops the music while the window is minimized. The picture is not drawn
    /// then, so this is called from the application logic.
    pub fn hush_if(&mut self, minimized: bool) {
        if minimized {
            self.music = None;
        }
    }

    fn play(&mut self, wanted: bool) {
        if !wanted || self.silent {
            self.music = None;
        } else if self.music.is_none() {
            self.music = sound::Music::start();
        }
    }
}

enum Action {
    Previous,
    Next,
    Pause,
    Music,
    Animate,
    Visit(Tab),
    Close,
}

fn controls(ui: &mut Ui, view: &View, muted: bool, reduced: bool) -> Option<Action> {
    let mut action = None;
    let target = page(view.page).tab;
    egui::Panel::bottom("help-controls").show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            let button =
                |ui: &mut Ui, label: &str| widgets::follow_focus(ui.button(label)).clicked();
            if button(ui, tr("Previous")) {
                action = Some(Action::Previous);
            }
            if button(ui, tr("Next")) {
                action = Some(Action::Next);
            }
            if !reduced
                && button(
                    ui,
                    if view.paused {
                        tr("Resume")
                    } else {
                        tr("Pause")
                    },
                )
            {
                action = Some(Action::Pause);
            }
            if reduced && button(ui, tr("Animate anyway")) {
                action = Some(Action::Animate);
            }
            if button(
                ui,
                if muted {
                    tr("Music: off")
                } else {
                    tr("Music: on")
                },
            ) {
                action = Some(Action::Music);
            }
            if let Some(tab) = target
                && button(ui, tr("Open this tab"))
            {
                action = Some(Action::Visit(tab));
            }
            if button(ui, tr("Close help")) {
                action = Some(Action::Close);
            }
            ui.label(
                egui::RichText::new(format!("{} / {PAGES}", view.page + 1)).color(theme::muted()),
            );
        });
    });
    action
}

fn keys(ui: &Ui) -> Option<Action> {
    ui.ctx().input_mut(|i| {
        let mut pressed = |key| i.consume_key(Modifiers::NONE, key);
        if pressed(Key::Escape) || pressed(Key::F1) {
            Some(Action::Close)
        } else if pressed(Key::ArrowRight) || pressed(Key::PageDown) {
            Some(Action::Next)
        } else if pressed(Key::ArrowLeft) || pressed(Key::PageUp) {
            Some(Action::Previous)
        } else if pressed(Key::P) {
            Some(Action::Pause)
        } else if pressed(Key::M) {
            Some(Action::Music)
        } else {
            None
        }
    })
}

/// Shows the help over the whole window. Returns the tab the user asked for.
pub fn show(ui: &mut Ui, core: &mut Core, view: &mut View, reduced: bool) -> Option<Tab> {
    let reduced = reduced && !view.animate_anyway;
    let mut visit = None;
    let from_keys = keys(ui);
    let muted = core.settings.help_muted;
    match from_keys.or_else(|| controls(ui, view, muted, reduced)) {
        Some(Action::Previous) => view.turn(PAGES - 1),
        Some(Action::Next) => view.turn(1),
        Some(Action::Pause) => view.paused = !view.paused,
        Some(Action::Music) => {
            core.settings.help_muted = !muted;
            core.save_settings();
        }
        Some(Action::Animate) => {
            view.animate_anyway = true;
            view.started = None;
            view.page_started = None;
        }
        Some(Action::Visit(tab)) => {
            visit = Some(tab);
            view.close();
        }
        Some(Action::Close) => view.close(),
        None => {}
    }
    if !view.open {
        ui.ctx().request_repaint();
        return visit;
    }

    let minimized = ui.input(|i| i.viewport().minimized == Some(true));
    view.play(!core.settings.help_muted && !minimized);

    let now = ui.input(|i| i.time);
    let started = *view.started.get_or_insert(now);
    let mut page_started = *view.page_started.get_or_insert(now);
    // Real time since the previous picture; a long gap, such as a minimized
    // window, does not count.
    let step = (now - view.last_time.replace(now).unwrap_or(now)).clamp(0.0, 0.5);
    // Pausing holds the page; the picture keeps moving.
    if !reduced && !view.paused {
        view.dwell += step;
        if view.dwell > PAGE_SECONDS {
            view.turn(1);
            view.page_started = Some(now);
            page_started = now;
        }
    }

    egui::CentralPanel::default()
        .frame(egui::Frame::NONE.fill(Color32::BLACK))
        .show(ui, |ui| {
            let area = ui.available_rect_before_wrap();
            let since_page = if reduced { 60.0 } else { now - page_started };
            // A still picture, chosen where every effect has something to show.
            let t = if reduced { 7.0 } else { (now - started) as f32 };
            let beat = t * chiptune::BPM / 60.0;
            let kick = if reduced {
                0.0
            } else {
                (-beat.fract() * 6.0).exp()
            };
            picture(ui, view, area, t, kick, since_page, reduced);
            words(ui, view.page, area, t, since_page, reduced);
        });

    if !reduced {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(15));
    }
    visit
}

/// Computes the backdrop and stretches it over `area`.
fn picture(
    ui: &Ui,
    view: &mut View,
    area: Rect,
    t: f32,
    kick: f32,
    since_page: f64,
    reduced: bool,
) {
    let shape = area.width() / area.height().max(1.0);
    let width = ((HEIGHT as f32 * shape) as i32).clamp(320, 960);
    let mut canvas = view
        .canvas
        .take()
        .filter(|c| c.w == width)
        .unwrap_or_else(|| Pixels::new(width, HEIGHT, 0));
    view.effects.draw(
        &mut canvas,
        page(view.page).effect,
        t,
        kick,
        sound::samples(),
        chiptune::RATE,
    );
    fx::finish(&mut canvas, kick);
    if let Some(old) = &view.leaving {
        let p = (since_page / TRANSITION_SECONDS) as f32;
        if reduced || p >= 1.0 {
            view.leaving = None;
        } else {
            fx::transition(&mut canvas, old, p, view.page);
        }
    }
    let pixels = canvas.px.iter().map(|p| colour(*p)).collect();
    let image = ColorImage::new([canvas.w as usize, canvas.h as usize], pixels);
    let texture = match &mut view.texture {
        Some(texture) => {
            texture.set(image, TextureOptions::NEAREST);
            texture.id()
        }
        None => {
            let texture = ui
                .ctx()
                .load_texture("help-picture", image, TextureOptions::NEAREST);
            let id = texture.id();
            view.texture = Some(texture);
            id
        }
    };
    ui.painter().image(
        texture,
        area,
        Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)),
        Color32::WHITE,
    );
    view.canvas = Some(canvas);
}

fn colour(rgb: u32) -> Color32 {
    Color32::from_rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8)
}

/// One letter with a hard shadow.
fn letter(ui: &Ui, at: Pos2, text: char, font: &FontId, color: Color32) {
    let painter = ui.painter();
    let drop = (font.size / 8.0).round().max(2.0);
    let mut buffer = [0; 4];
    let text: &str = text.encode_utf8(&mut buffer);
    painter.text(
        at + vec2(drop, drop),
        Align2::LEFT_CENTER,
        text,
        font.clone(),
        Color32::BLACK,
    );
    painter.text(at, Align2::LEFT_CENTER, text, font.clone(), color);
}

/// The title, the typed text and the scroller.
fn words(ui: &mut Ui, index: usize, area: Rect, t: f32, since_page: f64, reduced: bool) {
    let page = page(index);
    let wave = if reduced { 0.0 } else { 1.0 };

    // Title: big letters riding a wave, in rainbow colours.
    let title = page.title.to_uppercase();
    let letters = title.chars().count() as f32;
    let size = (area.width() * 0.9 / letters).clamp(14.0, (area.height() / 12.0).clamp(14.0, 44.0));
    let font = FontId::new(size, theme::title_family());
    let top = area.top() + size * 1.3;
    let mut x = area.center().x - letters * size / 2.0;
    for (i, ch) in title.chars().enumerate() {
        let y = top + (t * 4.0 + i as f32 * 0.5).sin() * size * 0.2 * wave;
        let color = colour(hsv(i as f32 * 0.04 + t * 0.12, 0.45, 1.0));
        letter(ui, pos2(x, y), ch, &font, color);
        x += size;
    }

    // Text: typed out on a darkened panel.
    let body = FontId::proportional((area.height() / 22.0).clamp(17.0, 28.0));
    let width = (area.width() - 32.0).min(body.size * 34.0);
    let inner = width - 28.0;
    let mut remaining = (since_page * TYPING) as usize;
    let galleys: Vec<_> = page
        .lines
        .iter()
        .map(|line| {
            // The full line sizes the panel, so it does not grow while typing.
            let full = format!("> {line}");
            let height = ui
                .painter()
                .layout(full.clone(), body.clone(), Color32::WHITE, inner)
                .size()
                .y;
            let count = remaining.min(full.chars().count());
            remaining -= count;
            let typed: String = full.chars().take(count).collect();
            let galley =
                ui.painter()
                    .layout(typed, body.clone(), Color32::from_rgb(244, 240, 224), inner);
            (galley, height)
        })
        .collect();
    let height: f32 = galleys.iter().map(|(_, h)| h + 6.0).sum::<f32>() + 22.0;
    let scroller_size = (area.height() / 30.0).clamp(12.0, 20.0);
    // Low on the screen: the middle belongs to the effect.
    let y = (area.bottom() - scroller_size * 3.4 - height).max(top + size);
    let panel = Rect::from_min_size(pos2(area.center().x - width / 2.0, y), vec2(width, height));
    ui.painter()
        .rect_filled(panel, 0.0, Color32::from_black_alpha(185));
    ui.painter().rect_stroke(
        panel,
        0.0,
        egui::Stroke::new(2.0, colour(hsv(t * 0.1, 0.6, 1.0))),
        egui::StrokeKind::Outside,
    );
    let mut y = panel.top() + 14.0;
    for (galley, height) in galleys {
        ui.painter()
            .galley(pos2(panel.left() + 14.0, y), galley, Color32::WHITE);
        y += height + 6.0;
    }
    // Screen readers get the whole page at once.
    let spoken = format!("{}. {}", page.title, page.lines.join(" "));
    let response = ui.interact(panel, ui.scope_id().with("help-text"), Sense::hover());
    response.widget_info(|| WidgetInfo::labeled(Role::Label, true, &spoken));

    // Scroller along the bottom, one letter at a time on a sine.
    let message = tr(
        "NETWORK TOOLBOX ... listen first, transmit only when allowed ... CDP + LLDP + DHCP + ARP ... no cloud needed ... label your cables ... ",
    );
    let font = FontId::new(scroller_size, theme::title_family());
    let count = message.chars().count().max(1);
    let length = count as f32 * scroller_size;
    let offset = if reduced {
        0.0
    } else {
        (t * scroller_size * 7.0) % length
    };
    let base = area.bottom() - scroller_size * 1.7;
    let visible = (area.width() / scroller_size) as usize + 2;
    let first = (offset / scroller_size) as usize;
    let shift = offset % scroller_size;
    for (i, ch) in message
        .chars()
        .cycle()
        .skip(first)
        .take(visible)
        .enumerate()
    {
        let x = area.left() + i as f32 * scroller_size - shift;
        let y = base + (t * 3.0 + x * 0.02).sin() * scroller_size * 0.7 * wave;
        let color = colour(hsv(x / area.width() * 0.6 + t * 0.2, 0.55, 1.0));
        letter(ui, pos2(x, y), ch, &font, color);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_tab_has_its_page_and_turning_wraps_around() {
        for tab in [
            Tab::Segmentation,
            Tab::Tools,
            Tab::Traffic,
            Tab::Map,
            Tab::History,
            Tab::Settings,
            Tab::Meraki,
            Tab::Radar,
        ] {
            assert_eq!(page(page_of(tab)).tab, Some(tab));
        }
        assert_eq!(page_of(Tab::Discovery), 0);
        let mut view = View::new(true);
        view.open(Tab::Discovery);
        view.turn(PAGES - 1);
        assert_eq!(view.page(), PAGES - 1);
        view.turn(1);
        assert_eq!(view.page(), 0);
        view.close();
        assert!(!view.is_open());
    }
}
