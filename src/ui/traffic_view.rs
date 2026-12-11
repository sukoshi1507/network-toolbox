//! Traffic analysis: throughput, protocols, services and connections. A session
//! is started on purpose and keeps only counters and packet headers.

use super::state::Core;
use super::{theme, widgets};
use crate::i18n::{tr, trf};
use crate::traffic::packet::Transport;
use crate::traffic::session::SessionState;
use crate::traffic::stats::{ConnKey, Summary, format_bytes};
use egui::{Color32, RichText, ScrollArea, Sense, Ui, vec2};

/// Connections drawn; the full table is kept in memory regardless.
const ROWS: usize = 200;

#[derive(Default)]
pub struct View {
    adapter: Option<String>,
    /// Table filter (display only).
    filter: String,
    /// Expression handed to the capture before the session starts.
    capture_filter: String,
    /// The connection whose details are open.
    selected: Option<ConnKey>,
    /// The small always-on-top window is wanted.
    pub compact: bool,
    only_remote: bool,
    flows: super::flows_view::View,
    dashboard: super::dashboard::View,
}

fn note(ui: &mut Ui, color: Color32, text: impl Into<String>) {
    ui.add(egui::Label::new(RichText::new(text.into()).color(color)).wrap());
}

/// Returns true when the user asks to open the settings.
pub fn show(ui: &mut Ui, core: &mut Core, view: &mut View) -> bool {
    let mut open_settings = false;
    egui::CentralPanel::default().show(ui, |ui| {
        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.heading(tr("Traffic"));
            note(
                ui,
                theme::amber(),
                tr("A session listens to the IP traffic of one adapter. It keeps counters and the first bytes of each packet (headers), never the content, and stores nothing unless you export."),
            );
            controls(ui, core, view);
            super::flows_view::show(ui, core, &mut view.flows);
            let Some(session) = &core.traffic else {
                return;
            };
            match session.state() {
                SessionState::Opening => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(tr("Opening the adapter…"));
                    });
                    return;
                }
                SessionState::Failed(e) => {
                    note(ui, theme::red(), crate::i18n::tr_known(&e));
                    return;
                }
                SessionState::Listening => {}
            }
            let Some(summary) = session.summary(ROWS) else {
                return;
            };
            ui.separator();
            let capture = core
                .traffic
                .as_ref()
                .and_then(|t| t.offline.as_ref())
                .map(|o| o.duration);
            let live = core.traffic.as_ref().is_some_and(|t| t.offline.is_none());
            if live {
                core.alerts
                    .evaluate(&core.settings.alerts, &core.blacklist, &summary);
            }
            alerts_section(ui, core);
            blacklist_alert(ui, core, &summary);
            super::dashboard::show(ui, core, &mut view.dashboard, &summary, capture);
            ui.separator();
            overview(ui, &summary);
            ui.separator();
            breakdown(ui, &summary);
            ui.separator();
            open_settings = connections(ui, core, view, &summary);
        });
    });
    open_settings
}

fn controls(ui: &mut Ui, core: &mut Core, view: &mut View) {
    let adapters = core.adapters();
    if !adapters
        .iter()
        .any(|a| Some(&a.id) == view.adapter.as_ref())
    {
        view.adapter = adapters.first().map(|a| a.id.clone());
    }
    ui.horizontal_wrapped(|ui| {
        ui.label(tr("Adapter"));
        for a in &adapters {
            let selected = view.adapter.as_ref() == Some(&a.id);
            if widgets::follow_focus(ui.selectable_label(selected, &a.name)).clicked() {
                view.adapter = Some(a.id.clone());
            }
        }
    });
    let running = core.traffic.is_some();
    ui.horizontal_wrapped(|ui| {
        ui.label(tr("Capture filter"));
        ui.add_enabled(
            !running,
            egui::TextEdit::singleline(&mut view.capture_filter)
                .hint_text("tcp port 443")
                .desired_width(280.0),
        )
        .on_hover_text(tr(
            "Optional, in tcpdump syntax: tcp, udp, port 53, host 192.0.2.7, net 10.0.0.0/8, not port 22. Empty keeps all IP traffic.",
        ));
    });
    ui.horizontal_wrapped(|ui| {
        ui.add_enabled_ui(view.adapter.is_some() && !running, |ui| {
            if widgets::follow_focus(ui.button(tr("Start analysis"))).clicked()
                && let Some(id) = view.adapter.clone()
            {
                core.start_traffic(&id, &view.capture_filter);
            }
        });
        ui.add_enabled_ui(running, |ui| {
            if widgets::follow_focus(ui.button(tr("Stop"))).clicked() {
                core.stop_traffic();
            }
        });
        if widgets::follow_focus(ui.button(tr("Compact window")))
            .on_hover_text(tr(
                "A small window that stays on top and shows the current rates (Ctrl+M).",
            ))
            .clicked()
        {
            view.compact = true;
        }
        if widgets::follow_focus(ui.button(tr("Analyse a capture file…"))).clicked() {
            core.choose_capture_file();
        }
        let has_frames = core
            .traffic
            .as_ref()
            .is_some_and(|s| !s.frames().is_empty());
        ui.add_enabled_ui(has_frames, |ui| {
            if widgets::follow_focus(ui.button(tr("Export PCAP…"))).clicked() {
                core.export_traffic_pcap();
            }
        });
    });
    let mut chosen = None;
    if let Some(session) = &core.traffic
        && let Some(offline) = &session.offline
    {
        ui.label(
            RichText::new(trf(
                "Capture file {}: {} IP packets over {} s",
                &[
                    &offline.file_name,
                    &offline.ip_packets.to_string(),
                    &offline.duration.as_secs().to_string(),
                ],
            ))
            .color(theme::amber()),
        );
        if !offline.candidates.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(tr("Address of the PC that took the capture"));
                egui::ComboBox::from_id_salt("capture-local")
                    .selected_text(offline.local.to_string())
                    .show_ui(ui, |ui| {
                        for (ip, count) in &offline.candidates {
                            let label = format!("{ip}  ({count})");
                            if ui.selectable_label(*ip == offline.local, label).clicked() {
                                chosen = Some(*ip);
                            }
                        }
                    });
            });
        }
    } else if let Some(session) = &core.traffic {
        let demo = if session.demo {
            format!("  ({})", tr("simulated"))
        } else {
            String::new()
        };
        ui.label(
            RichText::new(trf("Analysing {}{}", &[&session.adapter_name, &demo]))
                .color(theme::amber()),
        );
        if let Some(filter) = &session.filter {
            ui.label(RichText::new(trf("Filter: {}", &[filter])).color(theme::amber()));
        }
    }
    if let Some(ip) = chosen {
        core.set_capture_local(ip);
    }
}

fn overview(ui: &mut Ui, s: &Summary) {
    widgets::field(ui, tr("Duration"), &format!("{} s", s.elapsed.as_secs()));
    widgets::field(
        ui,
        tr("Packets"),
        &format!("{}  ·  {}", s.total.packets, format_bytes(s.total.bytes)),
    );
    widgets::field(ui, tr("Received"), &format_bytes(s.bytes_in));
    widgets::field(ui, tr("Sent"), &format_bytes(s.bytes_out));
    widgets::field(ui, tr("Connections"), &s.connection_count.to_string());
    if s.dropped_connections > 0 {
        note(
            ui,
            theme::amber(),
            trf(
                "{} further connections were counted but not listed (table full).",
                &[&s.dropped_connections],
            ),
        );
    }
}

/// A labelled bar whose length is `value` out of `max`.
fn bar(ui: &mut Ui, label: &str, value: u64, max: u64, color: Color32) {
    ui.horizontal(|ui| {
        ui.add_sized(vec2(130.0, 16.0), egui::Label::new(label).truncate());
        let width = (ui.available_width() - 90.0).clamp(40.0, 260.0);
        let (rect, _) = ui.allocate_exact_size(vec2(width, 14.0), Sense::hover());
        ui.painter().rect_filled(rect, 0.0, theme::panel());
        let filled = rect.width() * value as f32 / max.max(1) as f32;
        let mut part = rect;
        part.set_width(filled.max(if value > 0 { 2.0 } else { 0.0 }));
        ui.painter().rect_filled(part, 0.0, color);
        ui.label(format_bytes(value));
    });
}

fn breakdown(ui: &mut Ui, s: &Summary) {
    ui.heading(tr("Protocols"));
    let max = s.by_transport.iter().map(|c| c.bytes).max().unwrap_or(0);
    for t in Transport::ALL {
        let name = match t {
            Transport::Other => tr("Other"),
            _ => t.label(),
        };
        bar(
            ui,
            name,
            s.by_transport[t.index()].bytes,
            max,
            theme::crimson(),
        );
    }
}

/// Why a column is empty, with a way to fix it. Returns true when the user asks
/// for the settings.
fn missing_features(ui: &mut Ui, core: &Core) -> bool {
    let mut open = false;
    let mut lines = Vec::new();
    if !core.enrichment.geo.is_loaded() {
        lines.push(tr(
            "No location database is chosen, so the Where column stays empty.",
        ));
    }
    if core.is_mock() {
        lines.push(tr("Host names are not available in demo mode."));
    } else if !core.settings.reverse_dns {
        lines.push(tr(
            "Host name lookup is off, so the Reverse DNS column stays empty.",
        ));
    } else if core.enrichment.resolver.is_none() {
        lines.push(tr("This adapter has no DNS server to ask for host names."));
    }
    if lines.is_empty() {
        return false;
    }
    egui::Frame::new()
        .fill(theme::panel())
        .inner_margin(8.0)
        .show(ui, |ui| {
            for line in lines {
                note(ui, theme::amber(), line);
            }
            if widgets::follow_focus(ui.button(tr("Open Settings"))).clicked() {
                open = true;
            }
        });
    open
}

fn connections(ui: &mut Ui, core: &mut Core, view: &mut View, s: &Summary) -> bool {
    ui.heading(tr("Connections"));
    ui.horizontal_wrapped(|ui| {
        ui.label(tr("Filter"));
        ui.add(egui::TextEdit::singleline(&mut view.filter).desired_width(180.0));
        ui.checkbox(&mut view.only_remote, tr("Only remote hosts"));
    });
    let open_settings = missing_features(ui, core);
    if core.settings.reverse_dns && core.enrichment.resolver.is_some() {
        note(
            ui,
            theme::muted(),
            tr("Names come from your DNS server: it learns which addresses this PC contacts."),
        );
    }
    connection_details(ui, core, view, s);
    let needle = view.filter.trim().to_lowercase();
    // The Program column only exists when the system names the owners.
    let programs = !s.programs.is_empty();
    egui::Grid::new("connections")
        .num_columns(if programs { 9 } else { 8 })
        .striped(true)
        .show(ui, |ui| {
            for (head, help) in [
                (tr("Remote host"), ""),
                (
                    tr("Reverse DNS"),
                    tr("The name registered for the address (PTR record), asked of your DNS server."),
                ),
                (tr("Service"), ""),
                (
                    if programs { tr("Program") } else { "" },
                    tr("The program that owns the local port, read from the system's connection table."),
                ),
                (tr("Protocol"), ""),
                (tr("Received"), ""),
                (tr("Sent"), ""),
                (tr("Packets"), ""),
                (
                    tr("Where"),
                    tr("Country, city and network owner, from the database files chosen in Settings."),
                ),
            ] {
                if head.is_empty() {
                    continue;
                }
                let label = ui.label(RichText::new(head).color(theme::gold()));
                if !help.is_empty() {
                    label.on_hover_text(help);
                }
            }
            ui.end_row();
            for (key, conn) in &s.connections {
                if view.only_remote && conn.local_network {
                    continue;
                }
                let info = core.enrichment.info(key.remote);
                let service = conn.service.unwrap_or("");
                let place = if conn.local_network {
                    tr("Local network").to_owned()
                } else {
                    let (p, n) = (info.place(), info.network());
                    [p, n]
                        .into_iter()
                        .filter(|v| !v.is_empty())
                        .collect::<Vec<_>>()
                        .join("  ·  ")
                };
                let name = info.domain.clone().unwrap_or_default();
                if !needle.is_empty() {
                    let haystack = format!(
                        "{} {name} {service} {} {place} {}",
                        key.remote,
                        key.transport.label(),
                        conn.program.as_deref().unwrap_or_default()
                    )
                    .to_lowercase();
                    if !haystack.contains(&needle) {
                        continue;
                    }
                }
                let listed = core.blacklist.contains(key.remote);
                let address = if listed {
                    RichText::new(key.remote.to_string()).color(theme::red())
                } else {
                    RichText::new(key.remote.to_string())
                };
                if ui
                    .selectable_label(view.selected == Some(*key), address)
                    .on_hover_text(tr("Show the details of this connection"))
                    .clicked()
                {
                    view.selected = if view.selected == Some(*key) {
                        None
                    } else {
                        Some(*key)
                    };
                }
                if !name.is_empty() {
                    ui.add(egui::Label::new(&name).truncate())
                        .on_hover_text(&name);
                } else if info.name_pending {
                    ui.colored_label(theme::muted(), "…");
                } else {
                    ui.colored_label(theme::muted(), "—");
                }
                ui.label(service);
                if programs {
                    match &conn.program {
                        Some(name) => ui.add(egui::Label::new(name).truncate()),
                        None => ui.colored_label(theme::muted(), "—"),
                    };
                }
                ui.label(format!("{} :{}", key.transport.label(), key.remote_port));
                ui.label(format_bytes(conn.bytes_in));
                ui.label(format_bytes(conn.bytes_out));
                ui.label(conn.packets().to_string());
                if place.is_empty() {
                    ui.colored_label(theme::muted(), "—");
                } else {
                    ui.horizontal(|ui| {
                        if !conn.local_network
                            && let Some(flag) = info
                                .country_code
                                .as_deref()
                                .and_then(|c| super::flags::image(c, 14.0))
                        {
                            ui.add(flag);
                        }
                        ui.label(place);
                    });
                }
                ui.end_row();
            }
        });
    open_settings
}

/// The open connection: who it talks to, how much, and its own throughput.
fn connection_details(ui: &mut Ui, core: &mut Core, view: &mut View, s: &Summary) {
    let Some(key) = view.selected else {
        return;
    };
    let Some(conn) = s
        .connections
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, c)| c)
    else {
        note(
            ui,
            theme::muted(),
            tr("This connection is no longer among the largest."),
        );
        return;
    };
    let info = core.enrichment.info(key.remote);
    let series = core
        .traffic
        .as_ref()
        .map(|t| t.connection_series(&key))
        .unwrap_or_default();
    egui::Frame::new()
        .fill(theme::panel())
        .stroke(egui::Stroke::new(2.0, theme::crimson()))
        .inner_margin(10.0)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(trf("Connection with {}", &[&key.remote.to_string()]))
                        .heading()
                        .color(theme::gold()),
                );
                if widgets::follow_focus(ui.button(tr("Close"))).clicked() {
                    view.selected = None;
                }
            });
            let place = if conn.local_network {
                tr("Local network").to_owned()
            } else {
                [info.place(), info.network()]
                    .into_iter()
                    .filter(|v| !v.is_empty())
                    .collect::<Vec<_>>()
                    .join("  ·  ")
            };
            let listed = core.blacklist.contains(key.remote);
            let name = info.domain.clone().unwrap_or_default();
            let seconds = conn
                .last_seen
                .saturating_duration_since(conn.first_seen)
                .as_secs();
            let rate = |bytes: u64| format!("{}/s", format_bytes(bytes / seconds.max(1)));
            ui.columns(2, |cols| {
                widgets::field(&mut cols[0], tr("Remote host"), &key.remote.to_string());
                if listed {
                    cols[0].colored_label(theme::red(), tr("This address is in your blacklist."));
                }
                widgets::field(&mut cols[0], tr("Reverse DNS"), &name);
                widgets::field(&mut cols[0], tr("Where"), &place);
                widgets::field(&mut cols[0], tr("Service"), conn.service.unwrap_or(""));
                widgets::field(
                    &mut cols[0],
                    tr("Program"),
                    conn.program.as_deref().unwrap_or(""),
                );
                widgets::field(
                    &mut cols[1],
                    tr("Ports"),
                    &format!(
                        "{} :{}  >  {} :{}",
                        key.transport.label(),
                        key.local_port,
                        key.transport.label(),
                        key.remote_port
                    ),
                );
                widgets::field(&mut cols[1], tr("Duration"), &format!("{seconds} s"));
                widgets::field(
                    &mut cols[1],
                    tr("Received"),
                    &format!(
                        "{} · {} {} · {}",
                        format_bytes(conn.bytes_in),
                        conn.packets_in,
                        tr("packets"),
                        rate(conn.bytes_in)
                    ),
                );
                widgets::field(
                    &mut cols[1],
                    tr("Sent"),
                    &format!(
                        "{} · {} {} · {}",
                        format_bytes(conn.bytes_out),
                        conn.packets_out,
                        tr("packets"),
                        rate(conn.bytes_out)
                    ),
                );
            });
            if series.len() > 1 {
                super::dashboard::connection_chart(ui, &view.dashboard, &series, s.series_slots);
            }
        });
    ui.add_space(6.0);
}

/// Names the blacklisted hosts met in this session, if any.
fn blacklist_alert(ui: &mut Ui, core: &Core, s: &Summary) {
    if core.blacklist.is_empty() {
        return;
    }
    let mut hits: Vec<String> = s
        .connections
        .iter()
        .map(|(k, _)| k.remote)
        .filter(|ip| core.blacklist.contains(*ip))
        .map(|ip| ip.to_string())
        .collect();
    hits.sort();
    hits.dedup();
    if hits.is_empty() {
        return;
    }
    let shown: Vec<&str> = hits.iter().take(5).map(String::as_str).collect();
    let more = hits.len().saturating_sub(shown.len());
    let mut text = trf("Blacklisted hosts contacted: {}", &[&shown.join(", ")]);
    if more > 0 {
        text += &format!(" (+{more})");
    }
    note(ui, theme::red(), text);
}

/// The alert rules and the log of what they caught.
fn alerts_section(ui: &mut Ui, core: &mut Core) {
    use crate::traffic::alerts::Kind;
    let title = if core.alerts.is_empty() {
        tr("Alerts").to_owned()
    } else {
        trf("Alerts ({})", &[&core.alerts.len()])
    };
    egui::CollapsingHeader::new(title)
        .id_salt("alerts")
        .default_open(false)
        .show(ui, |ui| {
            let mut changed = false;
            let rules = &mut core.settings.alerts;
            ui.horizontal_wrapped(|ui| {
                let mut on = rules.rate_kb.is_some();
                if ui.checkbox(&mut on, tr("Traffic above")).changed() {
                    rules.rate_kb = on.then_some(rules.rate_kb.unwrap_or(1024));
                    changed = true;
                }
                if let Some(kb) = &mut rules.rate_kb {
                    changed |= ui
                        .add(
                            egui::DragValue::new(kb)
                                .range(1..=10_000_000)
                                .suffix(" KB/s"),
                        )
                        .changed();
                }
            });
            changed |= ui
                .checkbox(
                    &mut rules.blacklisted,
                    tr("A blacklisted host is contacted"),
                )
                .changed();
            changed |= ui
                .checkbox(&mut rules.new_program, tr("A new program uses the network"))
                .changed();
            if changed {
                core.save_settings();
            }
            if core.alerts.is_empty() {
                ui.colored_label(theme::muted(), tr("Nothing to report."));
                return;
            }
            if widgets::follow_focus(ui.button(tr("Clear the log"))).clicked() {
                core.alerts.clear();
                return;
            }
            for alert in core.alerts.log().take(50) {
                let (color, text) = match alert.kind {
                    Kind::Rate => (
                        theme::amber(),
                        trf("Traffic reached {}/s", &[&alert.detail]),
                    ),
                    Kind::Blacklisted => (
                        theme::red(),
                        trf("Blacklisted host contacted: {}", &[&alert.detail]),
                    ),
                    Kind::Program => (
                        theme::gold(),
                        trf("New program on the network: {}", &[&alert.detail]),
                    ),
                };
                ui.colored_label(color, format!("{}  {}", alert.at.format("%H:%M:%S"), text));
            }
        });
}

/// The small window: current rates, alerts, and the way back.
pub fn compact(ui: &mut Ui, core: &mut Core, view: &mut View) {
    egui::CentralPanel::default().show(ui, |ui| {
        let summary = core.traffic.as_ref().and_then(|t| t.summary(1));
        let Some(summary) = summary else {
            ui.colored_label(theme::muted(), tr("No traffic session is running."));
            if widgets::follow_focus(ui.button(tr("Normal window"))).clicked() {
                view.compact = false;
            }
            return;
        };
        let live = core.traffic.as_ref().is_some_and(|t| t.offline.is_none());
        if live {
            core.alerts
                .evaluate(&core.settings.alerts, &core.blacklist, &summary);
        }
        super::dashboard::compact(ui, &mut view.dashboard, &summary);
        blacklist_alert(ui, core, &summary);
        if let Some(alert) = core.alerts.log().next() {
            ui.colored_label(
                theme::amber(),
                trf("Alerts ({})", &[&core.alerts.len()])
                    + &format!("  {}", alert.at.format("%H:%M:%S")),
            );
        }
        if widgets::follow_focus(ui.button(tr("Normal window"))).clicked() {
            view.compact = false;
        }
    });
}
