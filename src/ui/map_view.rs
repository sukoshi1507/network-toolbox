//! The passive map tab.

use super::state::Core;
use super::{theme, widgets};
use crate::i18n::{tr, trf};
use crate::inventory::{self, Switch};
use chrono::Local;
use egui::{CollapsingHeader, RichText, ScrollArea, Ui};

#[derive(Default)]
pub struct View {
    switches: Vec<Switch>,
    /// History revision `switches` was built from.
    built_for: Option<u64>,
}

pub fn show(ui: &mut Ui, core: &mut Core, view: &mut View) {
    if view.built_for != Some(core.history_revision) {
        view.switches = inventory::build(core.history.records());
        view.built_for = Some(core.history_revision);
    }
    egui::CentralPanel::default().show(ui, |ui| {
        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.heading(tr("Passive map"));
            ui.colored_label(
                theme::muted(),
                tr("Switches and ports seen from this PC, built from History. Name a socket or desk to remember where each port is."),
            );
            if view.switches.is_empty() {
                ui.colored_label(theme::muted(), tr("Nothing recorded yet."));
                return;
            }
            ui.horizontal_wrapped(|ui| {
                if widgets::follow_focus(ui.button(tr("Export CSV"))).clicked() {
                    let text = inventory::to_csv(&view.switches, &core.labels);
                    core.save_text("network-map", "CSV", "csv", &text);
                }
                if widgets::follow_focus(ui.button(tr("Export draw.io"))).clicked() {
                    let text = inventory::to_drawio(&view.switches, &core.labels);
                    core.save_text("network-map", "draw.io", "drawio", &text);
                }
            });
            for (i, switch) in view.switches.iter().enumerate() {
                let title = trf(
                    "{}  ·  {}  ·  {} port(s)",
                    &[
                        &switch.name,
                        &switch.management_ips.join(", "),
                        &switch.ports.len(),
                    ],
                );
                CollapsingHeader::new(RichText::new(title).color(theme::gold()))
                    .id_salt(i)
                    .default_open(true)
                    .show(ui, |ui| ports(ui, core, switch));
            }
        });
    });
}

fn ports(ui: &mut Ui, core: &mut Core, switch: &Switch) {
    if let Some(platform) = &switch.platform {
        ui.add(egui::Label::new(RichText::new(platform).color(theme::muted())).wrap());
    }
    for port in &switch.ports {
        ui.horizontal_wrapped(|ui| {
            let vlan = port
                .vlan
                .map(|v| format!("  ·  VLAN {v}"))
                .unwrap_or_default();
            let seen = port.last_seen.with_timezone(&Local);
            let description = ui.label(trf(
                "Port {}{}  ·  last seen {}",
                &[&port.port_id, &vlan, &seen.format("%Y-%m-%d %H:%M")],
            ));
            let mut label = core
                .labels
                .get(&port.label_key)
                .cloned()
                .unwrap_or_default();
            let edit = ui
                .add(
                    egui::TextEdit::singleline(&mut label)
                        .hint_text(tr("socket / desk"))
                        .char_limit(60)
                        .desired_width(180.0),
                )
                .labelled_by(description.id);
            let edit = widgets::follow_focus(edit);
            if edit.changed() {
                core.set_label(&port.label_key, label);
            }
            if edit.lost_focus() {
                core.save_labels();
            }
        });
    }
}
