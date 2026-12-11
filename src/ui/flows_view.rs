//! The flow collector: IPFIX and NetFlow v9 records exported by a router or a
//! firewall. It listens only after the user starts it.

use super::state::Core;
use super::{theme, widgets};
use crate::flow::{DEFAULT_PORT, MAX_FLOWS};
use crate::i18n::{tr, trf};
use crate::traffic::packet::{Transport, is_local_network};
use crate::traffic::services;
use crate::traffic::stats::format_bytes;
use egui::{RichText, Ui};

const ROWS: usize = 100;

pub struct View {
    port: String,
    only_from: String,
}

impl Default for View {
    fn default() -> Self {
        View {
            port: DEFAULT_PORT.to_string(),
            only_from: String::new(),
        }
    }
}

fn transport(protocol: u8) -> Transport {
    match protocol {
        6 => Transport::Tcp,
        17 => Transport::Udp,
        1 | 58 => Transport::Icmp,
        _ => Transport::Other,
    }
}

pub fn show(ui: &mut Ui, core: &mut Core, view: &mut View) {
    egui::CollapsingHeader::new(RichText::new(tr("Flow collector (IPFIX / NetFlow v9)")).strong())
        .id_salt("flow-collector")
        .default_open(core.flows.is_some())
        .show(ui, |ui| body(ui, core, view));
}

fn body(ui: &mut Ui, core: &mut Core, view: &mut View) {
    ui.add(
        egui::Label::new(
            RichText::new(tr(
                "Receives the flow records that a router or firewall exports: who talked to whom, how many bytes, on which ports. Point the exporter at this PC and this port. The collector only listens; Windows may ask to allow it through the firewall.",
            ))
            .color(theme::muted()),
        )
        .wrap(),
    );
    let running = core.flows.is_some();
    ui.horizontal_wrapped(|ui| {
        ui.label(tr("UDP port"));
        ui.add_enabled(
            !running,
            egui::TextEdit::singleline(&mut view.port).desired_width(60.0),
        );
        ui.label(tr("Only from"));
        ui.add_enabled(
            !running,
            egui::TextEdit::singleline(&mut view.only_from)
                .hint_text(tr("any exporter"))
                .desired_width(130.0),
        );
        ui.add_enabled_ui(!running, |ui| {
            if widgets::follow_focus(ui.button(tr("Start collector"))).clicked() {
                match (
                    view.port.trim().parse::<u16>(),
                    parse_exporter(&view.only_from),
                ) {
                    (Ok(port), Ok(from)) if port != 0 => core.start_flows(port, from),
                    (_, Err(())) => core.report_error(tr("The exporter address is not valid.")),
                    _ => core.report_error(tr("The port must be a number from 1 to 65535.")),
                }
            }
        });
        ui.add_enabled_ui(running, |ui| {
            if widgets::follow_focus(ui.button(tr("Stop collector"))).clicked() {
                core.stop_flows();
            }
        });
    });
    let Some(collector) = &core.flows else {
        return;
    };
    ui.label(
        RichText::new(trf(
            "Listening on UDP port {}",
            &[&collector.port.to_string()],
        ))
        .color(theme::amber()),
    );
    let Some((total, exporters, counters, top)) = collector.with_state(|s| {
        let mut exporters: Vec<_> = s.exporters.iter().map(|(ip, e)| (*ip, e.clone())).collect();
        exporters.sort_by_key(|(ip, _)| *ip);
        (
            s.total,
            exporters,
            (
                s.datagrams,
                s.rejected,
                s.ignored,
                s.missing_template,
                s.dropped,
            ),
            s.top(ROWS),
        )
    }) else {
        return;
    };
    let (datagrams, rejected, ignored, missing, dropped) = counters;
    ui.label(trf(
        "{} datagrams, {} flows, {}",
        &[
            &datagrams.to_string(),
            &total.records.to_string(),
            &format_bytes(total.bytes),
        ],
    ));
    if datagrams == 0 {
        ui.colored_label(
            theme::muted(),
            tr("Nothing received yet. Check the exporter's destination, its port and the firewall."),
        );
    }
    if rejected > 0 {
        ui.colored_label(
            theme::amber(),
            trf(
                "{} datagrams were not IPFIX or NetFlow v9 and were ignored.",
                &[&rejected.to_string()],
            ),
        );
    }
    if ignored > 0 {
        ui.colored_label(
            theme::amber(),
            trf(
                "{} datagrams came from another address than the one allowed.",
                &[&ignored.to_string()],
            ),
        );
    }
    if missing > 0 {
        ui.colored_label(
            theme::muted(),
            trf(
                "{} data sets arrived before their template; they are read once it is sent.",
                &[&missing.to_string()],
            ),
        );
    }
    if dropped > 0 {
        ui.colored_label(
            theme::amber(),
            trf(
                "The table holds {} flows; {} newer ones were not stored.",
                &[&MAX_FLOWS.to_string(), &dropped.to_string()],
            ),
        );
    }
    for (ip, e) in &exporters {
        ui.label(trf(
            "Exporter {}: {}, {} datagrams, {} flows",
            &[
                &ip.to_string(),
                &e.version.label(),
                &e.datagrams.to_string(),
                &e.flows.to_string(),
            ],
        ));
    }
    if top.is_empty() {
        return;
    }
    egui::Grid::new("flows")
        .num_columns(8)
        .striped(true)
        .show(ui, |ui| {
            for head in [
                tr("Source"),
                tr("Destination"),
                tr("Reverse DNS"),
                tr("Service"),
                tr("Protocol"),
                tr("Bytes"),
                tr("Packets"),
                tr("Where"),
            ] {
                ui.label(RichText::new(head).color(theme::gold()));
            }
            ui.end_row();
            for (key, totals) in &top {
                let t = transport(key.protocol);
                let remote = if is_local_network(key.dst) {
                    key.src
                } else {
                    key.dst
                };
                let info = core.enrichment.info(remote);
                let place = if is_local_network(remote) {
                    String::new()
                } else {
                    [info.place(), info.network()]
                        .into_iter()
                        .filter(|v| !v.is_empty())
                        .collect::<Vec<_>>()
                        .join("  ·  ")
                };
                ui.label(key.src.to_string());
                ui.label(key.dst.to_string());
                ui.label(info.domain.clone().unwrap_or_else(|| "—".to_owned()));
                ui.label(services::lookup(t, key.dst_port, 0).unwrap_or(""));
                ui.label(format!("{} :{}", t.label(), key.dst_port));
                ui.label(format_bytes(totals.bytes));
                ui.label(totals.packets.to_string());
                ui.label(if place.is_empty() {
                    "—".to_owned()
                } else {
                    place
                });
                ui.end_row();
            }
        });
}

fn parse_exporter(text: &str) -> Result<Option<std::net::IpAddr>, ()> {
    let text = text.trim();
    if text.is_empty() {
        Ok(None)
    } else {
        text.parse().map(Some).map_err(|_| ())
    }
}
