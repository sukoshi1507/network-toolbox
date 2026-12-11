//! Passive view of how a network isolates this PC, for sites behind a
//! zero-trust gateway. It reports observations; it cannot
//! prove which product, if any, is enforcing them.

use super::state::Core;
use super::{theme, widgets};
use crate::i18n::{tr, trf};
use crate::platform::{Adapter, subnet_mask};
use crate::report::{Assessment, assess};
use chrono::Local;
use egui::{RichText, ScrollArea, Ui};

#[derive(Default)]
pub struct View {
    adapter: Option<String>,
}

fn note(ui: &mut Ui, color: egui::Color32, text: impl Into<String>) {
    ui.add(egui::Label::new(RichText::new(text.into()).color(color)).wrap());
}

pub fn show(ui: &mut Ui, core: &mut Core, view: &mut View) {
    egui::CentralPanel::default().show(ui, |ui| {
        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.heading(tr("Segmentation (Zero Trust Branch)"));
            note(
                ui,
                theme::muted(),
                tr("Receive only: built from Windows settings and the DHCP and ARP frames that reach a captured adapter."),
            );
            let adapters = core.adapters();
            if !adapters.iter().any(|a| Some(&a.id) == view.adapter.as_ref()) {
                view.adapter = adapters.first().map(|a| a.id.clone());
            }
            ui.horizontal_wrapped(|ui| {
                for a in &adapters {
                    let selected = view.adapter.as_ref() == Some(&a.id);
                    if widgets::follow_focus(ui.selectable_label(selected, &a.name)).clicked() {
                        view.adapter = Some(a.id.clone());
                    }
                }
            });
            let Some(a) = adapters.iter().find(|a| Some(&a.id) == view.adapter.as_ref()) else {
                ui.colored_label(theme::muted(), tr("No network adapters found."));
                return;
            };
            ui.horizontal_wrapped(|ui| {
                if widgets::follow_focus(ui.button(tr("Copy report"))).clicked() {
                    ui.ctx().copy_text(core.segmentation_report(a));
                    core.report(tr("Report copied to the clipboard."));
                }
                if widgets::follow_focus(ui.button(tr("Save report…"))).clicked() {
                    let text = core.segmentation_report(a);
                    core.save_text("segmentation-report", "Markdown", "md", &text);
                }
            });
            ui.separator();
            details(ui, core, a);
        });
    });
}

fn details(ui: &mut Ui, core: &Core, a: &Adapter) {
    let assessment = assess(a);
    let color = match assessment {
        Assessment::NoAddress => theme::muted(),
        Assessment::HostOnly => theme::green(),
        Assessment::SharedSubnet(_) => theme::amber(),
    };
    note(ui, color, assessment.text());
    for v4 in &a.ipv4 {
        widgets::field(
            ui,
            tr("Address / mask"),
            &format!("{} / {}", v4.ip, subnet_mask(v4.prefix)),
        );
    }
    widgets::field(ui, tr("Default gateway"), &a.gateways.join(", "));
    widgets::field(
        ui,
        tr("DHCP server"),
        a.dhcp_server.as_deref().unwrap_or(""),
    );
    widgets::field(ui, tr("Capture"), core.status(&a.id).label());
    let listening = core.is_listening(&a.id);
    if !listening {
        note(
            ui,
            theme::amber(),
            tr("Capture is not running on this adapter: DHCP and ARP are not being observed."),
        );
    }

    let segment = core.segments.get(&a.id);
    ui.separator();
    ui.heading(tr("Last DHCP answer to this PC"));
    match segment.and_then(|s| s.dhcp.as_ref()) {
        None => note(
            ui,
            theme::muted(),
            tr("None seen yet. DHCP appears when Windows renews the lease or reconnects."),
        ),
        Some((at, d)) => {
            let ip = |v: Option<std::net::Ipv4Addr>| v.map(|v| v.to_string()).unwrap_or_default();
            let list = |v: &[std::net::Ipv4Addr]| {
                v.iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            widgets::field(ui, tr("Message"), d.message);
            widgets::field(
                ui,
                tr("Seen"),
                &at.with_timezone(&Local).format("%H:%M:%S").to_string(),
            );
            widgets::field(ui, tr("Server"), &ip(d.server_id));
            widgets::field(ui, tr("Frame source MAC"), &d.source_mac);
            widgets::field(ui, tr("Relay"), &ip(d.relay));
            widgets::field(ui, tr("Offered address"), &ip(d.offered_ip));
            widgets::field(ui, tr("Subnet mask"), &ip(d.subnet_mask));
            widgets::field(ui, tr("Router"), &list(&d.routers));
            widgets::field(ui, "DNS", &list(&d.dns));
            widgets::field(ui, tr("Domain"), d.domain.as_deref().unwrap_or(""));
            widgets::field(
                ui,
                tr("Lease"),
                &d.lease_seconds
                    .map(|s| format!("{s} s"))
                    .unwrap_or_default(),
            );
        }
    }

    ui.separator();
    ui.heading(tr("ARP senders visible on this port"));
    let hosts = segment.map(|s| &s.hosts);
    let others = hosts.map_or(0, |h| {
        h.keys()
            .filter(|ip| !a.gateways.contains(&ip.to_string()))
            .count()
    });
    if others > 0 {
        note(
            ui,
            theme::amber(),
            trf(
                "{} host(s) besides the gateway: their broadcasts reach this port, so layer 2 is not fully isolated.",
                &[&others],
            ),
        );
    } else if listening {
        note(
            ui,
            theme::muted(),
            tr("No ARP from hosts other than the gateway so far (this is not proof of isolation)."),
        );
    }
    for (ip, (mac, seen)) in hosts.into_iter().flatten() {
        let role = if a.gateways.contains(&ip.to_string()) {
            format!("  ({})", tr("gateway"))
        } else {
            String::new()
        };
        ui.label(format!(
            "{ip}  ·  {mac}  ·  {}{role}",
            seen.with_timezone(&Local).format("%H:%M:%S")
        ));
    }
}
