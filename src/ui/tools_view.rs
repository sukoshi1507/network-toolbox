//! Active tests. This is the only part of the program that transmits, so it
//! stays locked until the user confirms they are allowed to use it.

use super::state::{Core, ProbeResult};
use super::{theme, widgets};
use crate::active::tcp::PortState;
use crate::active::{Outcome, Test, journal, scope, tool_label};
use crate::i18n::{tr, tr_known, trf};
use crate::netwatch::Dhcp;
use egui::{RichText, ScrollArea, Ui};

pub struct View {
    journal: Vec<journal::Entry>,
    journal_len: Option<u64>,
    adapter: Option<String>,
    target: String,
    port: String,
    count: u32,
    dns_server: String,
    dns_name: String,
}

impl Default for View {
    fn default() -> Self {
        View {
            journal: Vec::new(),
            journal_len: None,
            adapter: None,
            target: String::new(),
            port: "443".to_owned(),
            count: 4,
            dns_server: String::new(),
            dns_name: "example.com".to_owned(),
        }
    }
}

/// Newest entries shown from the journal.
const JOURNAL_ROWS: usize = 50;

fn note(ui: &mut Ui, color: egui::Color32, text: impl Into<String>) {
    ui.add(egui::Label::new(RichText::new(text.into()).color(color)).wrap());
}

fn ms(value: Option<f64>) -> String {
    value.map(|v| format!("{v:.1} ms")).unwrap_or_default()
}

pub fn show(ui: &mut Ui, core: &mut Core, view: &mut View) {
    egui::CentralPanel::default().show(ui, |ui| {
        ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            ui.heading(tr("Active tests"));
            note(
                ui,
                theme::amber(),
                tr("These tests send packets on the network, unlike the rest of the program. Security tools may notice them."),
            );
            ui.checkbox(
                &mut core.tools.unlocked,
                tr("I am allowed to run active tests on this network"),
            );
            note(
                ui,
                theme::muted(),
                trf(
                    "Every test is recorded in {}. One test runs at a time.",
                    &[&core.data_dir().join("active.log").display()],
                ),
            );
            ui.separator();

            let adapters = core.adapters();
            if !adapters.iter().any(|a| Some(&a.id) == view.adapter.as_ref()) {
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
            let adapter = adapters
                .iter()
                .find(|a| Some(&a.id) == view.adapter.as_ref())
                .cloned();

            let enabled = core.tools.unlocked && !core.tools.is_running();
            ui.add_enabled_ui(enabled, |ui| {
                ping_section(ui, core, view, adapter.as_ref());
                ui.separator();
                dns_section(ui, core, view, adapter.as_ref());
                ui.separator();
                network_section(ui, core, adapter.as_ref());
            });

            if let Some(target) = core.tools.running_test().map(Test::target) {
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    ui.spinner();
                    ui.label(trf("Running: {}", &[&target]));
                    if widgets::follow_focus(ui.button(tr("Stop"))).clicked() {
                        core.tools.cancel();
                    }
                });
            }
            if core.dhcp_probe_pending() {
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    ui.spinner();
                    ui.label(tr("Waiting for a DHCP offer…"));
                });
            }
            results(ui, core);
            ui.separator();
            journal_panel(ui, core, view);
        });
    });
}

fn ping_section(
    ui: &mut Ui,
    core: &mut Core,
    view: &mut View,
    adapter: Option<&crate::platform::Adapter>,
) {
    ui.heading(tr("Reachability"));
    ui.horizontal_wrapped(|ui| {
        ui.label(tr("Target"));
        ui.add(egui::TextEdit::singleline(&mut view.target).desired_width(200.0));
        if let Some(a) = adapter {
            if let Some(gateway) = a.gateways.first()
                && widgets::follow_focus(ui.small_button(tr("Gateway"))).clicked()
            {
                view.target = gateway.clone();
            }
            if let Some(dns) = a.dns_servers.first()
                && widgets::follow_focus(ui.small_button(tr("DNS server"))).clicked()
            {
                view.target = dns.clone();
            }
        }
        ui.label(tr("Port"));
        ui.add(egui::TextEdit::singleline(&mut view.port).desired_width(60.0));
        ui.label(tr("Count"));
        ui.add(egui::DragValue::new(&mut view.count).range(1..=scope::MAX_PING_COUNT));
    });
    let port = view.port.trim().parse::<u16>().ok().filter(|&p| p != 0);
    ui.horizontal_wrapped(|ui| {
        let target = view.target.trim().to_owned();
        if widgets::follow_focus(ui.button(tr("Ping (ICMP)"))).clicked() {
            core.start_test(Test::Ping {
                target: target.clone(),
                count: view.count,
            });
        }
        ui.add_enabled_ui(port.is_some(), |ui| {
            let port = port.unwrap_or(0);
            if widgets::follow_focus(ui.button(tr("Ping (TCP)"))).clicked() {
                core.start_test(Test::TcpPing {
                    target: target.clone(),
                    port,
                    count: view.count,
                });
            }
            if widgets::follow_focus(ui.button(tr("Test port"))).clicked() {
                core.start_test(Test::Port { target, port });
            }
        });
    });
    if port.is_none() {
        note(ui, theme::muted(), tr("Enter a port from 1 to 65535."));
    }
}

fn dns_section(
    ui: &mut Ui,
    core: &mut Core,
    view: &mut View,
    adapter: Option<&crate::platform::Adapter>,
) {
    ui.heading("DNS");
    if view.dns_server.is_empty()
        && let Some(dns) = adapter.and_then(|a| a.dns_servers.first())
    {
        view.dns_server = dns.clone();
    }
    ui.horizontal_wrapped(|ui| {
        ui.label(tr("Server"));
        ui.add(egui::TextEdit::singleline(&mut view.dns_server).desired_width(160.0));
        ui.label(tr("Name"));
        ui.add(egui::TextEdit::singleline(&mut view.dns_name).desired_width(200.0));
        if widgets::follow_focus(ui.button(tr("Resolve"))).clicked() {
            core.start_test(Test::Dns {
                server: view.dns_server.trim().to_owned(),
                name: view.dns_name.trim().to_owned(),
            });
        }
    });
}

fn network_section(ui: &mut Ui, core: &mut Core, adapter: Option<&crate::platform::Adapter>) {
    ui.heading(tr("Local network"));
    let Some(a) = adapter else {
        ui.colored_label(theme::muted(), tr("No network adapters found."));
        return;
    };
    ui.horizontal_wrapped(|ui| {
        let v4 = a
            .ipv4
            .first()
            .and_then(|v| Some((v.ip.parse::<std::net::Ipv4Addr>().ok()?, v.prefix)));
        ui.add_enabled_ui(v4.is_some(), |ui| {
            if widgets::follow_focus(ui.button(tr("Scan hosts (ARP)"))).clicked()
                && let Some((ip, prefix)) = v4
            {
                core.start_test(Test::ArpScan { ip, prefix });
            }
        });
        ui.add_enabled_ui(!core.dhcp_probe_pending(), |ui| {
            if widgets::follow_focus(ui.button(tr("Probe DHCP"))).clicked() {
                core.start_dhcp_probe(&a.id);
            }
        });
    });
    note(
        ui,
        theme::muted(),
        tr(
            "The DHCP probe asks for an offer without taking a lease: the adapter keeps its address. Capture must be running on the adapter.",
        ),
    );
}

/// The journal is read again only when its size changes.
fn journal_panel(ui: &mut Ui, core: &Core, view: &mut View) {
    egui::CollapsingHeader::new(tr("Test journal")).show(ui, |ui| {
        let size = std::fs::metadata(core.data_dir().join("active.log")).map(|m| m.len());
        let size = size.ok();
        if size != view.journal_len {
            view.journal = journal::read(core.data_dir(), JOURNAL_ROWS);
            view.journal_len = size;
        }
        if view.journal.is_empty() {
            ui.colored_label(theme::muted(), tr("No test has been run yet."));
        }
        for entry in &view.journal {
            // The stored time is UTC; show it as local time.
            let time = chrono::DateTime::parse_from_rfc3339(&entry.time).map_or_else(
                |_| entry.time.clone(),
                |t| {
                    t.with_timezone(&chrono::Local)
                        .format("%Y-%m-%d %H:%M:%S")
                        .to_string()
                },
            );
            let who = match (entry.user.as_str(), entry.host.as_str()) {
                ("", "") => String::new(),
                (u, "") => format!("{u}  ·  "),
                ("", h) => format!("{h}  ·  "),
                (u, h) => format!("{u}@{h}  ·  "),
            };
            ui.label(format!(
                "{time}  ·  {who}{}  ·  {}",
                tool_label(&entry.tool),
                entry.target
            ));
        }
    });
}

fn results(ui: &mut Ui, core: &mut Core) {
    if core.tools_report().is_some() {
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            if widgets::follow_focus(ui.button(tr("Copy results"))).clicked()
                && let Some(text) = core.tools_report()
            {
                ui.ctx().copy_text(text);
                core.report(tr("Results copied to the clipboard."));
            }
            if widgets::follow_focus(ui.button(tr("Save results…"))).clicked()
                && let Some(text) = core.tools_report()
            {
                core.save_text("active-tests", "Markdown", "md", &text);
            }
        });
    }
    if let Some(finished) = &core.tools.last {
        ui.separator();
        ui.heading(tr("Result"));
        ui.label(format!(
            "{}  ·  {:.1} s",
            finished.test.target(),
            finished.elapsed.as_secs_f64()
        ));
        outcome(ui, &finished.test, &finished.outcome);
    }
    if let Some(result) = &core.probe_result {
        ui.separator();
        ui.heading(tr("DHCP probe"));
        match result {
            ProbeResult::Offer { ms, offer } => {
                widgets::field(ui, tr("Offer received after"), &format!("{ms:.0} ms"));
                offer_details(ui, offer);
            }
            ProbeResult::NoOffer => note(
                ui,
                theme::amber(),
                tr("No DHCP offer was received in 5 seconds."),
            ),
            ProbeResult::Failed(e) => note(ui, theme::red(), tr_known(e)),
        }
    }
}

fn offer_details(ui: &mut Ui, d: &Dhcp) {
    let ip = |v: Option<std::net::Ipv4Addr>| v.map(|v| v.to_string()).unwrap_or_default();
    let list = |v: &[std::net::Ipv4Addr]| {
        v.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let secs = |v: Option<u32>| v.map(|s| format!("{s} s")).unwrap_or_default();
    widgets::field(ui, tr("Server"), &ip(d.server_id));
    widgets::field(ui, tr("Frame source MAC"), &d.source_mac);
    widgets::field(ui, tr("Relay"), &ip(d.relay));
    widgets::field(ui, tr("Offered address"), &ip(d.offered_ip));
    widgets::field(ui, tr("Subnet mask"), &ip(d.subnet_mask));
    widgets::field(ui, tr("Router"), &list(&d.routers));
    widgets::field(ui, "DNS", &list(&d.dns));
    widgets::field(ui, tr("Domain"), d.domain.as_deref().unwrap_or(""));
    widgets::field(ui, tr("Lease"), &secs(d.lease_seconds));
    widgets::field(ui, tr("Renewal (T1)"), &secs(d.renewal_seconds));
    widgets::field(ui, tr("Rebinding (T2)"), &secs(d.rebinding_seconds));
    for (name, value) in &d.options {
        widgets::field(ui, &tr_known(name), value);
    }
}

fn outcome(ui: &mut Ui, test: &Test, outcome: &Outcome) {
    match outcome {
        Outcome::Failed(e) => note(ui, theme::red(), tr_known(e)),
        Outcome::Ping(s) => {
            let color = if s.received == 0 {
                theme::red()
            } else if s.received < s.sent {
                theme::amber()
            } else {
                theme::green()
            };
            ui.colored_label(
                color,
                trf(
                    "{} sent, {} answered, {}% lost",
                    &[&s.sent, &s.received, &format!("{:.0}", s.loss_percent())],
                ),
            );
            widgets::field(ui, tr("Minimum"), &ms(s.min_ms));
            widgets::field(ui, tr("Average"), &ms(s.avg_ms));
            widgets::field(ui, tr("Maximum"), &ms(s.max_ms));
            widgets::field(ui, tr("Jitter"), &ms(s.jitter_ms));
            if s.refused > 0 {
                note(
                    ui,
                    theme::muted(),
                    trf(
                        "{} answers were a refusal: the host is up but the port is closed.",
                        &[&s.refused],
                    ),
                );
            }
            if matches!(test, Test::TcpPing { .. }) && s.received == 0 {
                note(
                    ui,
                    theme::muted(),
                    tr("No answer: a firewall may drop this port, or the host is down."),
                );
            }
        }
        Outcome::Port(r) => {
            let (color, text) = match r.state {
                PortState::Open => (theme::green(), tr("Open")),
                PortState::Closed => (theme::amber(), tr("Closed (the host refused)")),
                PortState::Filtered => (theme::red(), tr("No answer (filtered or host down)")),
            };
            ui.colored_label(color, text);
            widgets::field(ui, tr("Response time"), &ms(r.ms));
        }
        Outcome::Dns(r) => {
            let color = if r.rcode == 0 && !r.addresses.is_empty() {
                theme::green()
            } else {
                theme::amber()
            };
            ui.colored_label(color, tr(r.rcode_text()));
            widgets::field(ui, tr("Response time"), &ms(Some(r.ms)));
            let addresses: Vec<String> = r.addresses.iter().map(ToString::to_string).collect();
            widgets::field(ui, tr("Addresses"), &addresses.join(", "));
            if r.truncated {
                note(ui, theme::muted(), tr("The answer was truncated."));
            }
        }
        Outcome::Arp { scanned, found } => {
            ui.colored_label(
                theme::green(),
                trf("{} of {} addresses answered", &[&found.len(), scanned]),
            );
            for (ip, mac) in found {
                ui.label(format!("{ip}  ·  {mac}"));
            }
        }
    }
}
