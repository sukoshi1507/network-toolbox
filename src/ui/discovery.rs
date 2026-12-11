//! Capture selection, the CDP and LLDP panels, activity and local details.

use super::state::{Core, Key, Live, Status};
use super::{activity, local, theme, widgets};
use crate::capture::NPCAP_URL;
use crate::i18n::{tr, tr_known, trf};
use crate::model::{Protocol, Record};
use chrono::Local;
use egui::{CollapsingHeader, CornerRadius, Rect, RichText, ScrollArea, Stroke, Ui};

/// Below this width the adapter list moves into the main column.
const SIDEBAR_MIN_WIDTH: f32 = 760.0;
/// Local details sit beside the results only when the window is both this wide
/// and tall; otherwise they flow below.
const SIDE_DETAILS_MIN_WIDTH: f32 = 720.0;
const SIDE_DETAILS_MIN_HEIGHT: f32 = 560.0;
/// Width needed to show the two protocol panels side by side.
const TWO_PANEL_MIN_WIDTH: f32 = 600.0;
/// Label column of the four headline values.
const SUMMARY_LABEL: f32 = 124.0;

#[derive(Default)]
pub struct View {
    cdp: Option<Key>,
    lldp: Option<Key>,
    profile: Option<String>,
}

#[derive(Default)]
pub struct Outcome {
    pub open_driver_dialog: bool,
    /// A record to share and the panel it came from.
    pub shared: Option<(Record, Rect)>,
}

fn status_color(status: &Status) -> egui::Color32 {
    match status {
        Status::Active => theme::green(),
        Status::Waiting => theme::amber(),
        Status::Unavailable(_) => theme::red(),
        Status::NotMonitored => theme::muted(),
    }
}

fn adapters(ui: &mut Ui, core: &mut Core) {
    ui.heading(tr("Capture on"));
    let adapters = core.adapters();
    if adapters.is_empty() {
        ui.colored_label(theme::muted(), tr("No network adapters found."));
    }
    for a in &adapters {
        let mut monitored = core.settings.monitored.contains(&a.id);
        if widgets::follow_focus(ui.checkbox(&mut monitored, &a.name)).changed() {
            core.set_monitored(&a.id, monitored);
        }
        let status = core.status(&a.id);
        ui.indent(&a.id, |ui| {
            ui.colored_label(status_color(&status), status.label());
            if a.wireless {
                ui.add(
                    egui::Label::new(
                        RichText::new(tr(
                            "Wi-Fi: CDP and LLDP rarely reach wireless clients, so expect none. DHCP and ARP are still observed.",
                        ))
                        .small()
                        .color(theme::muted()),
                    )
                    .wrap(),
                );
            }
            if let Status::Unavailable(reason) = &status {
                ui.add(
                    egui::Label::new(RichText::new(tr_known(reason)).small().color(theme::muted()))
                        .wrap(),
                );
            }
        });
    }
    if core.dropped_frames() > 0 {
        ui.colored_label(
            theme::amber(),
            trf(
                "{} frames dropped (too many at once)",
                &[&core.dropped_frames()],
            ),
        );
    }
    if core.malformed_frames > 0 {
        ui.colored_label(
            theme::amber(),
            trf("{} damaged frames ignored", &[&core.malformed_frames]),
        );
    }
}

fn panel(
    ui: &mut Ui,
    core: &Core,
    protocol: Protocol,
    selected: &mut Option<Key>,
    outcome: &mut Outcome,
) {
    let found: Vec<(&Key, &Live)> = core
        .neighbors
        .iter()
        .filter(|(_, l)| l.record.neighbor.protocol == protocol)
        .collect();
    if !found.iter().any(|(k, _)| Some(*k) == selected.as_ref()) {
        *selected = found.first().map(|(k, _)| (*k).clone());
    }
    let current = found
        .iter()
        .find(|(k, _)| Some(*k) == selected.as_ref())
        .map(|(_, l)| *l);

    egui::Frame::new()
        .fill(theme::panel())
        .corner_radius(CornerRadius::ZERO)
        .stroke(Stroke::new(3.0, theme::crimson()))
        .inner_margin(12.0)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let panel_top = ui.cursor().min;
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(protocol.label())
                        .heading()
                        .color(theme::gold()),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add_enabled_ui(current.is_some(), |ui| {
                        let name = trf("Share {} result", &[&protocol.label()]);
                        if widgets::share_button(ui, &name).clicked()
                            && let Some(live) = current
                        {
                            let origin = Rect::from_min_size(panel_top, ui.available_size());
                            outcome.shared = Some((live.record.clone(), origin));
                        }
                    });
                });
            });
            let Some(live) = current else {
                ui.colored_label(
                    theme::muted(),
                    trf("No {} advertisement received.", &[&protocol.label()]),
                );
                return;
            };
            if found.len() > 1 {
                ui.horizontal_wrapped(|ui| {
                    for (key, l) in &found {
                        let label = format!(
                            "{} ({})",
                            l.record.neighbor.display_name(),
                            l.record.adapter_name
                        );
                        let is_selected = selected.as_ref() == Some(*key);
                        if widgets::follow_focus(ui.selectable_label(is_selected, label)).clicked()
                        {
                            *selected = Some((*key).clone());
                        }
                    }
                });
            }
            let mismatches = core
                .adapters()
                .iter()
                .find(|a| a.id == live.record.adapter_id)
                .map(|a| live.record.neighbor.link_mismatches(a))
                .unwrap_or_default();
            results(ui, protocol, live, &mismatches);
        });
}

fn results(ui: &mut Ui, protocol: Protocol, live: &Live, mismatches: &[String]) {
    let r = &live.record;
    let n = &r.neighbor;
    let text = |v: &Option<String>| v.clone().unwrap_or_default();
    widgets::field_with(ui, SUMMARY_LABEL, tr("Switch name"), n.display_name());
    widgets::field_with(
        ui,
        SUMMARY_LABEL,
        tr("Management IP"),
        &n.management_ip_text(),
    );
    widgets::field_with(ui, SUMMARY_LABEL, tr("Port"), &n.port_id);
    let vlan_label = match protocol {
        Protocol::Cdp => tr("Native VLAN"),
        Protocol::Lldp => "VLAN / PVID",
    };
    widgets::field_with(
        ui,
        SUMMARY_LABEL,
        vlan_label,
        &n.native_vlan.map(|v| v.to_string()).unwrap_or_default(),
    );
    widgets::field_with(
        ui,
        SUMMARY_LABEL,
        tr("Voice VLAN"),
        &n.voice_vlan.map(|v| v.to_string()).unwrap_or_default(),
    );
    widgets::field_with(
        ui,
        SUMMARY_LABEL,
        tr("PoE"),
        &n.poe.as_ref().map(|p| p.summary()).unwrap_or_default(),
    );
    widgets::field_with(ui, SUMMARY_LABEL, tr("Port link"), &n.link_text());
    for line in mismatches {
        ui.colored_label(theme::amber(), format!("! {line}"));
    }
    if !mismatches.is_empty() {
        ui.colored_label(
            theme::muted(),
            tr("A speed or duplex that differs between both ends often means a faulty cable or a forced setting on one side."),
        );
    }
    CollapsingHeader::new(tr("Discovery details"))
        .id_salt(protocol.label())
        .show(ui, |ui| {
            widgets::field(ui, tr("Chassis ID"), &n.chassis_id);
            widgets::field(ui, tr("Port description"), &text(&n.port_description));
            widgets::field(ui, tr("Platform"), &text(&n.platform));
            widgets::field(ui, tr("Software version"), &text(&n.software_version));
            widgets::field(ui, tr("System description"), &text(&n.system_description));
            widgets::field(ui, tr("VTP domain"), &text(&n.vtp_domain));
            widgets::field(ui, tr("Capabilities"), &n.capabilities.join(", "));
            widgets::field(ui, tr("Source MAC"), &n.source_mac);
            widgets::field(ui, tr("Lifetime (TTL)"), &format!("{} s", n.ttl));
            widgets::field(
                ui,
                tr("First seen"),
                &live
                    .first_seen
                    .with_timezone(&Local)
                    .format("%Y-%m-%d %H:%M:%S")
                    .to_string(),
            );
            widgets::field(ui, tr("Last seen"), &r.local_time());
            widgets::field(ui, tr("Received on"), &r.adapter_name);
        });
}

fn panels(ui: &mut Ui, core: &Core, view: &mut View, outcome: &mut Outcome) {
    if core.neighbors.is_empty() {
        let hint = if core.settings.monitored.is_empty() {
            tr("Select an adapter to start listening.")
        } else {
            tr(
                "Listening. Switches usually advertise every 30 to 60 seconds, so quiet periods are normal.",
            )
        };
        ui.colored_label(theme::muted(), hint);
    }
    if ui.available_width() >= TWO_PANEL_MIN_WIDTH {
        ui.columns(2, |columns| {
            panel(&mut columns[0], core, Protocol::Cdp, &mut view.cdp, outcome);
            panel(
                &mut columns[1],
                core,
                Protocol::Lldp,
                &mut view.lldp,
                outcome,
            );
        });
    } else {
        panel(ui, core, Protocol::Cdp, &mut view.cdp, outcome);
        panel(ui, core, Protocol::Lldp, &mut view.lldp, outcome);
    }
}

pub fn show(ui: &mut Ui, core: &mut Core, view: &mut View) -> Outcome {
    let mut outcome = Outcome::default();
    if !core.is_mock() && core.driver.is_err() {
        egui::Panel::top("driver-banner").show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(
                    theme::amber(),
                    if cfg!(windows) {
                        tr("Capture unavailable: Npcap not detected.")
                    } else {
                        tr("Capture unavailable: libpcap not detected.")
                    },
                );
                ui.hyperlink_to("npcap.com", NPCAP_URL);
                if ui.button(tr("Retry Detection")).clicked() {
                    core.retry_driver();
                }
                outcome.open_driver_dialog = ui.button(tr("Details")).clicked();
            });
        });
    }
    // Outside every scroll area so it stays visible on short windows.
    egui::Panel::bottom("activity").show(ui, |ui| activity::show(ui, core));

    let sidebar = ui.available_width() >= SIDEBAR_MIN_WIDTH;
    if sidebar {
        egui::Panel::left("adapters")
            .default_size(230.0)
            .size_range(200.0..=340.0)
            .show(ui, |ui| {
                ScrollArea::vertical()
                    .auto_shrink(false)
                    .show(ui, |ui| adapters(ui, core));
            });
    }

    let side_details = sidebar
        && ui.available_width() >= SIDE_DETAILS_MIN_WIDTH
        && ui.available_height() >= SIDE_DETAILS_MIN_HEIGHT;
    if side_details {
        egui::Panel::right("local")
            .default_size(320.0)
            .size_range(280.0..=440.0)
            .show(ui, |ui| {
                ScrollArea::vertical()
                    .auto_shrink(false)
                    .show(ui, |ui| local::show(ui, core, &mut view.profile));
            });
    }

    egui::CentralPanel::default().show(ui, |ui| {
        ScrollArea::vertical()
            .id_salt("discovery-main")
            .auto_shrink(false)
            .show(ui, |ui| {
                if !sidebar {
                    adapters(ui, core);
                    ui.separator();
                }
                panels(ui, core, view, &mut outcome);
                if !side_details {
                    ui.separator();
                    local::show(ui, core, &mut view.profile);
                }
            });
    });
    outcome
}
