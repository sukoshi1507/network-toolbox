//! Meraki Dashboard, read only: organisations, networks, switches and their
//! port status. The API key stays in memory and is never written to disk.

use super::state::Core;
use super::{theme, widgets};
use crate::i18n::{tr, trf};
use crate::meraki::Port;
use egui::{RichText, ScrollArea, Ui};
use zeroize::Zeroize;

#[derive(Default)]
pub struct View {
    key: String,
    prefilled: bool,
    organization: Option<String>,
    network: Option<String>,
    device: Option<String>,
}

fn note(ui: &mut Ui, color: egui::Color32, text: impl Into<String>) {
    ui.add(egui::Label::new(RichText::new(text.into()).color(color)).wrap());
}

pub fn show(ui: &mut Ui, core: &mut Core, view: &mut View) {
    if !view.prefilled {
        view.prefilled = true;
        // The variable the Meraki tools and scripts already use.
        if let Ok(key) = std::env::var("MERAKI_DASHBOARD_API_KEY") {
            view.key = key;
        }
    }
    egui::CentralPanel::default().show(ui, |ui| {
        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.heading(tr("Meraki dashboard"));
            note(
                ui,
                theme::amber(),
                tr("Read only: this tab asks the Meraki dashboard for organisations, networks, devices and switch ports, and changes nothing. It contacts the internet; each request is written to the test journal. The API key stays in memory and is not saved."),
            );
            connection(ui, core, view);
            browse(ui, core, view);
        });
    });
}

fn connection(ui: &mut Ui, core: &mut Core, view: &mut View) {
    let connected = core.meraki.is_some();
    ui.horizontal_wrapped(|ui| {
        ui.label(tr("API key"));
        ui.add_enabled(
            !connected && !core.is_mock(),
            egui::TextEdit::singleline(&mut view.key)
                .password(true)
                .desired_width(280.0),
        );
        ui.add_enabled_ui(
            !connected && (core.is_mock() || !view.key.trim().is_empty()),
            |ui| {
                if widgets::follow_focus(ui.button(tr("Connect"))).clicked() {
                    view.organization = None;
                    view.network = None;
                    view.device = None;
                    core.connect_meraki(&view.key);
                }
            },
        );
        ui.add_enabled_ui(connected, |ui| {
            if widgets::follow_focus(ui.button(tr("Disconnect"))).clicked() {
                core.disconnect_meraki();
                // The key is forgotten with the connection.
                view.key.zeroize();
            }
        });
    });
    if core.is_mock() {
        note(
            ui,
            theme::muted(),
            tr("Demo mode: simulated dashboard data, nothing is sent."),
        );
    }
}

fn pick<T>(
    ui: &mut Ui,
    title: &str,
    items: &[T],
    selected: &mut Option<String>,
    describe: impl Fn(&T) -> (String, String),
) -> bool {
    let mut changed = false;
    ui.separator();
    ui.label(RichText::new(title).color(theme::gold()));
    if items.is_empty() {
        ui.colored_label(theme::muted(), tr("Nothing here."));
    }
    ui.horizontal_wrapped(|ui| {
        for item in items {
            let (id, label) = describe(item);
            let on = selected.as_deref() == Some(id.as_str());
            if widgets::follow_focus(ui.selectable_label(on, label)).clicked() && !on {
                *selected = Some(id);
                changed = true;
            }
        }
    });
    changed
}

fn browse(ui: &mut Ui, core: &mut Core, view: &mut View) {
    let Some(client) = &core.meraki else {
        return;
    };
    let Some((orgs, networks, devices, ports, ports_of, busy, error)) = client.with_state(|s| {
        (
            s.organizations.clone(),
            s.networks.clone(),
            s.devices.clone(),
            s.ports.clone(),
            s.ports_of.clone(),
            s.busy,
            s.error.clone(),
        )
    }) else {
        return;
    };
    if busy > 0 {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(tr("Asking the dashboard…"));
        });
    }
    if let Some(e) = error {
        note(
            ui,
            theme::red(),
            trf("The dashboard request failed: {}", &[&e]),
        );
    }
    let client = core.meraki.as_ref().expect("checked above");
    if pick(
        ui,
        tr("Organisations"),
        &orgs,
        &mut view.organization,
        |o| (o.id.clone(), o.name.clone()),
    ) && let Some(id) = &view.organization
    {
        view.network = None;
        view.device = None;
        client.networks(id);
    }
    if view.organization.is_some()
        && pick(ui, tr("Networks"), &networks, &mut view.network, |n| {
            (n.id.clone(), n.name.clone())
        })
        && let Some(id) = &view.network
    {
        view.device = None;
        client.devices(id);
    }
    if view.network.is_some()
        && pick(ui, tr("Devices"), &devices, &mut view.device, |d| {
            let name = if d.name.is_empty() {
                &d.serial
            } else {
                &d.name
            };
            (d.serial.clone(), format!("{name}  ({})", d.model))
        })
        && let Some(serial) = &view.device
    {
        // Only switches have port status.
        if devices.iter().any(|d| &d.serial == serial && d.is_switch()) {
            client.ports(serial);
        }
    }
    if let Some(serial) = &view.device
        && let Some(device) = devices.iter().find(|d| &d.serial == serial)
    {
        ui.separator();
        ui.label(trf(
            "{} · serial {} · {} · {}",
            &[&device.model, &device.serial, &device.lan_ip, &device.mac],
        ));
        if !device.is_switch() {
            ui.colored_label(
                theme::muted(),
                tr("Port status is only available for switches."),
            );
        } else if &ports_of == serial {
            port_table(ui, &ports);
        }
    }
}

fn port_table(ui: &mut Ui, ports: &[Port]) {
    egui::Grid::new("meraki-ports")
        .num_columns(8)
        .striped(true)
        .show(ui, |ui| {
            for head in [
                tr("Port"),
                tr("Status"),
                tr("Speed"),
                tr("Duplex"),
                tr("PoE"),
                tr("Clients"),
                tr("Neighbour (LLDP / CDP)"),
                tr("Problems"),
            ] {
                ui.label(RichText::new(head).color(theme::gold()));
            }
            ui.end_row();
            for p in ports {
                let label = if p.uplink {
                    format!("{} ({})", p.id, tr("uplink"))
                } else {
                    p.id.clone()
                };
                ui.label(label);
                let status = if p.enabled {
                    p.status.clone()
                } else {
                    tr("Disabled").to_owned()
                };
                ui.label(status);
                ui.label(&p.speed);
                ui.label(&p.duplex);
                ui.label(match p.poe_allocated {
                    Some(true) => tr("Powered"),
                    Some(false) => tr("Not powered"),
                    None => "—",
                });
                ui.label(p.clients.to_string());
                ui.label(if p.neighbor.is_empty() {
                    "—"
                } else {
                    &p.neighbor
                });
                let problems: Vec<&str> = p
                    .errors
                    .iter()
                    .chain(&p.warnings)
                    .map(String::as_str)
                    .collect();
                if problems.is_empty() {
                    ui.label("—");
                } else {
                    ui.colored_label(theme::amber(), problems.join("; "));
                }
                ui.end_row();
            }
        });
}
