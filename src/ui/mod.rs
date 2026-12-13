//! The egui application: window chrome, keyboard shortcuts and dialogs.

mod activity;
mod dashboard;
mod discovery;
mod flags;
mod flows_view;
pub mod help;
mod history_view;
mod local;
mod map_view;
mod meraki_view;
mod radar_view;
mod segmentation;
mod settings_view;
mod share;
pub mod state;
pub mod theme;
mod tools_view;
mod traffic_view;
mod widgets;

use crate::brand;
use crate::capture::{DRIVER_URL, NPCAP_URL, Waker};
use crate::i18n::{self, Lang, tr, tr_known, trf};
use crate::platform;
use crate::retro;
use crate::settings::Dirs;
use egui::{Key, Modifiers, RichText};
use state::Core;
use std::sync::Arc;
use std::time::Duration;

pub struct Options {
    pub dirs: Dirs,
    pub mock: bool,
    /// Frames to replay in mock mode; the embedded samples when empty.
    pub frames: Vec<Vec<u8>>,
    /// Used when the user has not chosen a language.
    pub system_language: Lang,
    /// Never start the music of the help (tests).
    pub silent: bool,
}

impl Options {
    pub fn new(dirs: Dirs) -> Self {
        Options {
            dirs,
            mock: false,
            frames: Vec::new(),
            silent: false,
            system_language: if platform::prefers_french() {
                Lang::Fr
            } else {
                Lang::En
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Discovery,
    Segmentation,
    Tools,
    Traffic,
    Map,
    History,
    Settings,
    Meraki,
    Radar,
}

pub struct App {
    pub core: Core,
    pub tab: Tab,
    pub driver_dialog: bool,
    focus_dialog: bool,
    discovery: discovery::View,
    meraki: meraki_view::View,
    segmentation: segmentation::View,
    tools: tools_view::View,
    traffic: traffic_view::View,
    /// The window is in its compact form (the viewport commands were sent).
    compact_applied: bool,
    normal_size: Option<egui::Vec2>,
    map: map_view::View,
    share: share::Preview,
    history: history_view::View,
    confirm_clear: bool,
    radar: radar_view::View,
    pub help: help::View,
}

impl App {
    pub fn new(ctx: &egui::Context, options: Options) -> Self {
        theme::apply(ctx);
        // Country flags are SVG files.
        egui_extras::install_image_loaders(ctx);
        let repaint = ctx.clone();
        let waker: Waker = Arc::new(move || repaint.request_repaint());
        let help = help::View::new(options.silent);
        let radar = radar_view::View::new(options.silent);
        let core = Core::new(options, waker);
        theme::set(core.settings.theme);
        theme::restyle(ctx);
        let driver_dialog = !core.is_mock() && core.driver.is_err();
        App {
            core,
            tab: Tab::Discovery,
            driver_dialog,
            focus_dialog: driver_dialog,
            compact_applied: false,
            normal_size: None,
            discovery: Default::default(),
            meraki: Default::default(),
            segmentation: Default::default(),
            tools: Default::default(),
            traffic: Default::default(),
            map: Default::default(),
            share: Default::default(),
            history: Default::default(),
            confirm_clear: false,
            radar,
            help,
        }
    }

    /// Resizes the window when the compact form is entered or left: small and
    /// on top, then back to the size it had.
    fn apply_compact(&mut self, ctx: &egui::Context) {
        use egui::{ViewportCommand, WindowLevel};
        if self.traffic.compact == self.compact_applied {
            return;
        }
        self.compact_applied = self.traffic.compact;
        if self.traffic.compact {
            self.normal_size = ctx.input(|i| i.viewport().inner_rect).map(|r| r.size());
            ctx.send_viewport_cmd(ViewportCommand::InnerSize(egui::vec2(360.0, 330.0)));
            ctx.send_viewport_cmd(ViewportCommand::WindowLevel(WindowLevel::AlwaysOnTop));
        } else {
            ctx.send_viewport_cmd(ViewportCommand::WindowLevel(WindowLevel::Normal));
            if let Some(size) = self.normal_size.take() {
                ctx.send_viewport_cmd(ViewportCommand::InnerSize(size));
            }
        }
    }

    fn shortcuts(&mut self, ctx: &egui::Context) {
        if self.driver_dialog || self.confirm_clear {
            return;
        }
        let pressed = |modifiers, key| ctx.input_mut(|i| i.consume_key(modifiers, key));
        if pressed(Modifiers::COMMAND, Key::M) {
            self.traffic.compact = !self.traffic.compact;
        }
        if pressed(Modifiers::COMMAND, Key::Num1) {
            self.tab = Tab::Discovery;
        }
        if pressed(Modifiers::COMMAND, Key::Num2) {
            self.tab = Tab::Segmentation;
        }
        if pressed(Modifiers::COMMAND, Key::Num3) {
            self.tab = Tab::Tools;
        }
        if pressed(Modifiers::COMMAND, Key::Num4) {
            self.tab = Tab::Traffic;
        }
        if pressed(Modifiers::COMMAND, Key::Num5) {
            self.tab = Tab::Map;
        }
        if pressed(Modifiers::COMMAND, Key::Num6) {
            self.tab = Tab::History;
        }
        if pressed(Modifiers::COMMAND, Key::Num7) {
            self.tab = Tab::Settings;
        }
        if pressed(Modifiers::COMMAND, Key::Num8) {
            self.tab = Tab::Meraki;
        }
        if pressed(Modifiers::COMMAND, Key::Num9) {
            self.tab = Tab::Radar;
        }
        if pressed(Modifiers::COMMAND, Key::F) {
            self.tab = Tab::History;
            self.history.focus_search = true;
        }
        if pressed(Modifiers::NONE, Key::F1) {
            self.help.open(self.tab);
        }
        if pressed(Modifiers::NONE, Key::F5) && !self.core.is_mock() {
            self.core.retry_driver();
        }
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            let (logo, _) = ui.allocate_exact_size(egui::vec2(24.0, 24.0), egui::Sense::hover());
            widgets::sprite(ui.painter(), logo, &retro::PLUG, 3.0, theme::crimson());
            ui.label(
                RichText::new(brand::APP_NAME.to_uppercase())
                    .heading()
                    .color(theme::gold()),
            );
            ui.add_space(16.0);
            for (tab, label) in [
                (Tab::Discovery, tr("Discovery")),
                (Tab::Segmentation, tr("Segmentation")),
                (Tab::Tools, tr("Tools")),
                (Tab::Traffic, tr("Traffic")),
                (Tab::Map, tr("Map")),
                (Tab::History, tr("History")),
                (Tab::Settings, tr("Settings")),
                (Tab::Meraki, tr("Meraki")),
                (Tab::Radar, tr("Radar")),
            ] {
                widgets::follow_focus(ui.selectable_value(&mut self.tab, tab, label));
            }
            let help = ui.button(RichText::new(tr("Help (F1)")).color(theme::gold()));
            if widgets::follow_focus(help).clicked() {
                self.help.open(self.tab);
            }
            ui.add_space(16.0);
            // Tests transmit even in demo mode, so this takes priority.
            if self.core.tools.unlocked {
                ui.label(RichText::new(tr("Active tests enabled")).color(theme::amber()));
            } else if self.radar.hunting() && self.radar.scanning {
                ui.label(RichText::new(tr("Signal hunt asks for scans")).color(theme::amber()));
            } else if self.radar.scanning_bluetooth() {
                ui.label(RichText::new(tr("Bluetooth scan running")).color(theme::amber()));
            } else if self.core.traffic.is_some() {
                ui.label(RichText::new(tr("Traffic analysis running")).color(theme::amber()));
            } else if self.core.is_mock() {
                ui.label(RichText::new(tr("DEMO MODE: simulated data")).color(theme::amber()));
            } else if self.radar.hunting() {
                ui.label(RichText::new(tr("Signal hunt running")).color(theme::amber()));
            } else {
                ui.label(RichText::new(tr("Passive: receive only")).color(theme::muted()));
            }
        });
    }

    fn driver_dialog(&mut self, ctx: &egui::Context) {
        if !self.driver_dialog {
            return;
        }
        let modal = egui::Modal::new(egui::Id::unique("npcap-missing")).show(ctx, |ui| {
            ui.set_max_width(440.0);
            ui.heading(if cfg!(windows) {
                tr("Npcap is required for capture")
            } else {
                tr("libpcap is required for capture")
            });
            if let Err(reason) = &self.core.driver {
                ui.label(RichText::new(tr_known(reason)).color(theme::amber()));
            }
            if cfg!(windows) {
                ui.label(tr(
                    "Install Npcap, then choose Retry Detection. History and Settings work without it.",
                ));
                ui.hyperlink_to(tr("Download Npcap from npcap.com"), NPCAP_URL);
            } else {
                ui.label(tr(
                    "Install libpcap with your package manager, then choose Retry Detection. History and Settings work without it.",
                ));
                ui.hyperlink_to("tcpdump.org", DRIVER_URL);
            }
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                let retry = ui.button(tr("Retry Detection"));
                if std::mem::take(&mut self.focus_dialog) {
                    retry.request_focus();
                }
                if retry.clicked() && self.core.retry_driver() {
                    self.driver_dialog = false;
                }
                if ui.button(tr("Continue Without Capture")).clicked() {
                    self.driver_dialog = false;
                }
            });
        });
        // Escape dismisses it, the same as continuing without capture.
        if modal.should_close() {
            self.driver_dialog = false;
        }
    }

    fn clear_dialog(&mut self, ctx: &egui::Context) {
        if !self.confirm_clear {
            return;
        }
        let modal = egui::Modal::new(egui::Id::unique("clear-history")).show(ctx, |ui| {
            ui.set_max_width(380.0);
            ui.heading(tr("Clear all history?"));
            ui.label(trf(
                "This permanently deletes {} stored events.",
                &[&self.core.history.records().len()],
            ));
            ui.horizontal(|ui| {
                if ui.button(tr("Cancel")).clicked() {
                    self.confirm_clear = false;
                }
                if ui.button(tr("Delete history")).clicked() {
                    self.core.clear_history();
                    self.confirm_clear = false;
                }
            });
        });
        if modal.should_close() {
            self.confirm_clear = false;
        }
    }
}

impl eframe::App for App {
    fn on_exit(&mut self) {
        // A socket name may still be in an active text field.
        self.core.save_labels();
    }

    fn logic(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        i18n::set(self.core.lang());
        self.core.tick();
        self.help
            .hush_if(ctx.input(|i| i.viewport().minimized == Some(true)));
        theme::set_reduced_motion(
            ctx,
            self.core.os_reduced_motion || self.core.settings.reduce_motion,
        );
        let looked_at = self.tab == Tab::Radar;
        self.radar
            .run(ctx, &self.core, self.help.is_open(), looked_at);
        // Drives counters, neighbor expiry and mock replay.
        ctx.request_repaint_after(Duration::from_secs(1));
    }

    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        i18n::set(self.core.lang());
        let ctx = ui.ctx().clone();
        if self.help.is_open() {
            let reduced = self.core.os_reduced_motion || self.core.settings.reduce_motion;
            if let Some(tab) = help::show(ui, &mut self.core, &mut self.help, reduced) {
                self.tab = tab;
            }
            theme::focus_ring(&ctx);
            return;
        }
        self.shortcuts(&ctx);
        self.apply_compact(&ctx);
        if self.traffic.compact {
            traffic_view::compact(ui, &mut self.core, &mut self.traffic);
            theme::focus_ring(&ctx);
            return;
        }

        egui::Panel::top("header").show(ui, |ui| self.header(ui));
        if let Some(message) = &self.core.message {
            let color = if message.error {
                theme::red()
            } else {
                theme::green()
            };
            let text = message.text.clone();
            let dismiss = egui::Panel::bottom("message")
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        let dismiss = ui.button(tr("Dismiss")).clicked();
                        ui.label(RichText::new(text).color(color));
                        dismiss
                    })
                    .inner
                })
                .inner;
            if dismiss {
                self.core.message = None;
            }
        }

        let mut shared = None;
        match self.tab {
            Tab::Discovery => {
                let outcome = discovery::show(ui, &mut self.core, &mut self.discovery);
                if outcome.open_driver_dialog {
                    self.driver_dialog = true;
                    self.focus_dialog = true;
                }
                shared = outcome.shared;
            }
            Tab::Segmentation => segmentation::show(ui, &mut self.core, &mut self.segmentation),
            Tab::Tools => tools_view::show(ui, &mut self.core, &mut self.tools),
            Tab::Traffic => {
                if traffic_view::show(ui, &mut self.core, &mut self.traffic) {
                    self.tab = Tab::Settings;
                }
            }
            Tab::Map => map_view::show(ui, &mut self.core, &mut self.map),
            Tab::History => {
                shared = history_view::show(ui, &mut self.core, &mut self.history);
            }
            Tab::Meraki => meraki_view::show(ui, &mut self.core, &mut self.meraki),
            Tab::Radar => radar_view::show(ui, &mut self.core, &mut self.radar),
            Tab::Settings => {
                if settings_view::show(ui, &mut self.core) {
                    self.confirm_clear = true;
                }
            }
        }

        if let Some((record, origin)) = shared
            && let Some(image) = self.core.share(&record)
        {
            self.share.start(&ctx, &image, origin);
        }
        let reduced = self.core.os_reduced_motion || self.core.settings.reduce_motion;
        self.share.show(&ctx, reduced);
        self.driver_dialog(&ctx);
        self.clear_dialog(&ctx);
        theme::focus_ring(&ctx);
    }
}
