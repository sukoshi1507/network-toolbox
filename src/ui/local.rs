//! "This adapter": what Windows reports about one adapter on this PC.

use super::state::Core;
use super::{theme, widgets};
use crate::i18n::{tr, tr_known};
use crate::platform::{self, Adapter, format_speed, subnet_mask};
use chrono::{DateTime, Local};
use egui::{RichText, Ui};

fn time(seconds: Option<i64>) -> String {
    seconds
        .and_then(|s| DateTime::from_timestamp(s, 0))
        .map(|t| {
            t.with_timezone(&Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_default()
}

/// `profile` is only the adapter being viewed; it does not affect capture or
/// Windows configuration.
pub fn show(ui: &mut Ui, core: &mut Core, profile: &mut Option<String>) {
    ui.heading(tr("This adapter"));
    let adapters = core.adapters();
    if !adapters.iter().any(|a| Some(&a.id) == profile.as_ref()) {
        // Prefer a connected adapter.
        *profile = adapters
            .iter()
            .find(|a| a.up)
            .or(adapters.first())
            .map(|a| a.id.clone());
    }
    let Some(current) = adapters.iter().find(|a| Some(&a.id) == profile.as_ref()) else {
        ui.colored_label(theme::muted(), tr("No network adapters found."));
        return;
    };
    if adapters.len() > 1 {
        let combo = egui::ComboBox::from_label(tr("Profile"))
            .selected_text(&current.name)
            .show_ui(ui, |ui| {
                for a in &adapters {
                    ui.selectable_value(profile, Some(a.id.clone()), &a.name);
                }
            });
        widgets::follow_focus(combo.response);
    }
    details(ui, core, current);
    if widgets::follow_focus(ui.button(tr("Open Windows Network Connections"))).clicked()
        && let Err(e) = platform::open_network_connections()
    {
        core.report_error(e);
    }
}

fn details(ui: &mut Ui, core: &Core, a: &Adapter) {
    ui.add(egui::Label::new(RichText::new(&a.description).color(theme::muted())).wrap());
    widgets::field(ui, tr("Link"), if a.up { tr("Up") } else { tr("Down") });
    widgets::field(
        ui,
        tr("Link rate"),
        &tr_known(&format_speed(a.link_speed_bps)),
    );
    widgets::field(ui, tr("Duplex"), &tr_known(a.duplex_text()));
    if let Some(w) = &a.wifi {
        wifi_rows(ui, w);
    } else if a.wireless && a.up {
        ui.add(
            egui::Label::new(
                RichText::new(tr("Wi-Fi details are not available from Windows."))
                    .color(theme::muted()),
            )
            .wrap(),
        );
    }
    widgets::field(ui, tr("MAC"), &a.mac);
    for v4 in &a.ipv4 {
        widgets::field(ui, "IPv4", &v4.ip);
        widgets::field(ui, tr("Subnet mask"), &subnet_mask(v4.prefix));
    }
    for v6 in &a.ipv6 {
        widgets::field(ui, tr("IPv6 / prefix"), &format!("{}/{}", v6.ip, v6.prefix));
    }
    widgets::field(ui, tr("Default gateway"), &a.gateways.join("\n"));
    widgets::field(
        ui,
        tr("Addressing"),
        if a.dhcp { "DHCP" } else { tr("Static") },
    );
    if a.dhcp {
        widgets::field(
            ui,
            tr("DHCP server"),
            a.dhcp_server.as_deref().unwrap_or(""),
        );
        widgets::field(ui, tr("Lease obtained"), &time(a.lease_obtained));
        let expires = match (a.lease_obtained, a.lease_expires) {
            (Some(_), None) => tr("No expiry (infinite lease)").to_owned(),
            (_, end) => time(end),
        };
        widgets::field(ui, tr("Lease expires"), &expires);
    }
    widgets::field(ui, tr("DNS servers"), &a.dns_servers.join("\n"));
    widgets::field(ui, tr("DNS suffix"), &a.dns_suffix);

    ui.label(RichText::new(tr("Frame counters")).color(theme::gold()));
    match a.counters {
        Some(c) => {
            widgets::field(ui, tr("Received"), &c.rx_frames.to_string());
            widgets::field(ui, tr("Sent by system"), &c.tx_frames.to_string());
            widgets::field(ui, tr("Receive errors"), &c.rx_errors.to_string());
            widgets::field(ui, tr("Discarded"), &c.rx_discards.to_string());
        }
        None => {
            ui.colored_label(theme::muted(), tr("Counters unavailable."));
        }
    }
    let discovery = core.discovery_frames.get(&a.id).copied().unwrap_or(0);
    widgets::field(ui, tr("CDP/LLDP seen"), &discovery.to_string());
}

fn wifi_rows(ui: &mut Ui, w: &crate::platform::WifiLink) {
    let ssid = if w.ssid.is_empty() {
        if cfg!(windows) {
            tr("Hidden by Windows (allow location access to read it)")
        } else {
            tr("Not reported")
        }
        .to_owned()
    } else {
        w.ssid.clone()
    };
    widgets::field(ui, tr("Wi-Fi network (SSID)"), &ssid);
    widgets::field(ui, tr("Access point (BSSID)"), &w.bssid);
    let signal = match w.signal_dbm {
        Some(dbm) => format!("{} % ({dbm} dBm)", w.signal_percent),
        None => format!("{} %", w.signal_percent),
    };
    widgets::field(ui, tr("Signal"), &signal);
    if let Some(channel) = w.channel.filter(|&c| c != 0) {
        widgets::field(ui, tr("Channel"), &channel.to_string());
    }
    if !w.standard.is_empty() {
        widgets::field(ui, tr("Wi-Fi standard"), w.standard);
    }
    widgets::field(
        ui,
        tr("Rate (receive / send)"),
        &format!("{} / {} Mbit/s", w.rx_mbps, w.tx_mbps),
    );
}
