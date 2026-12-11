//! Markdown of the last active test, for a support ticket. Values that came
//! from the network are written as inline code so they cannot add Markdown.

use super::dhcp::ProbeResult;
use super::{Finished, Outcome};
use crate::active::tcp::PortState;
use crate::brand;
use crate::i18n::{tr, tr_known, trf};
use crate::netwatch::Dhcp;
use crate::report::code;
use chrono::{DateTime, Local, Utc};
use std::fmt::Write as _;

fn ms(value: Option<f64>) -> String {
    value.map_or_else(String::new, |v| format!("{v:.1} ms"))
}

fn item(out: &mut String, label: &str, value: &str) {
    let _ = writeln!(out, "- {label} : {}", code(value));
}

fn outcome(out: &mut String, outcome: &Outcome) {
    match outcome {
        Outcome::Failed(e) => {
            let _ = writeln!(out, "- {}", tr_known(e));
        }
        Outcome::Ping(s) => {
            let _ = writeln!(
                out,
                "- {}",
                trf(
                    "{} sent, {} answered, {}% lost",
                    &[&s.sent, &s.received, &format!("{:.0}", s.loss_percent())],
                )
            );
            item(out, tr("Minimum"), &ms(s.min_ms));
            item(out, tr("Average"), &ms(s.avg_ms));
            item(out, tr("Maximum"), &ms(s.max_ms));
            item(out, tr("Jitter"), &ms(s.jitter_ms));
            if s.refused > 0 {
                let _ = writeln!(
                    out,
                    "- {}",
                    trf(
                        "{} answers were a refusal: the host is up but the port is closed.",
                        &[&s.refused],
                    )
                );
            }
        }
        Outcome::Port(r) => {
            let text = match r.state {
                PortState::Open => tr("Open"),
                PortState::Closed => tr("Closed (the host refused)"),
                PortState::Filtered => tr("No answer (filtered or host down)"),
            };
            let _ = writeln!(out, "- {text}");
            item(out, tr("Response time"), &ms(r.ms));
        }
        Outcome::Dns(r) => {
            let _ = writeln!(out, "- {}", tr(r.rcode_text()));
            item(out, tr("Response time"), &ms(Some(r.ms)));
            let addresses: Vec<String> = r.addresses.iter().map(ToString::to_string).collect();
            item(out, tr("Addresses"), &addresses.join(", "));
        }
        Outcome::Arp { scanned, found } => {
            let _ = writeln!(
                out,
                "- {}",
                trf("{} of {} addresses answered", &[&found.len(), scanned])
            );
            for (ip, mac) in found {
                let _ = writeln!(out, "  - {} · {}", code(&ip.to_string()), code(mac));
            }
        }
    }
}

fn offer(out: &mut String, d: &Dhcp) {
    let ip = |v: Option<std::net::Ipv4Addr>| v.map(|v| v.to_string()).unwrap_or_default();
    let list = |v: &[std::net::Ipv4Addr]| {
        v.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let secs = |v: Option<u32>| v.map(|s| format!("{s} s")).unwrap_or_default();
    item(out, tr("Server"), &ip(d.server_id));
    item(out, tr("Frame source MAC"), &d.source_mac);
    item(out, tr("Relay"), &ip(d.relay));
    item(out, tr("Offered address"), &ip(d.offered_ip));
    item(out, tr("Subnet mask"), &ip(d.subnet_mask));
    item(out, tr("Router"), &list(&d.routers));
    item(out, "DNS", &list(&d.dns));
    item(out, tr("Domain"), d.domain.as_deref().unwrap_or(""));
    item(out, tr("Lease"), &secs(d.lease_seconds));
    item(out, tr("Renewal (T1)"), &secs(d.renewal_seconds));
    item(out, tr("Rebinding (T2)"), &secs(d.rebinding_seconds));
    for (name, value) in &d.options {
        item(out, &tr_known(name), value);
    }
}

/// `None` when there is nothing to report.
pub fn markdown(
    generated: DateTime<Utc>,
    last: Option<&Finished>,
    probe: Option<(&str, &ProbeResult)>,
    simulated: bool,
) -> Option<String> {
    if last.is_none() && probe.is_none() {
        return None;
    }
    let mut out = String::new();
    let _ = writeln!(out, "# {} — {}\n", brand::APP_NAME, tr("Active tests"));
    let _ = writeln!(
        out,
        "{} : {}\n",
        tr("Generated"),
        generated
            .with_timezone(&Local)
            .format("%Y-%m-%d %H:%M:%S UTC%:z")
    );
    if simulated {
        let _ = writeln!(out, "**{}**\n", tr("SIMULATED SAMPLE DATA"));
    }
    if let Some(f) = last {
        let _ = writeln!(out, "## {}\n", f.test.label());
        item(&mut out, tr("Target"), &f.test.target());
        item(
            &mut out,
            tr("Duration"),
            &format!("{:.1} s", f.elapsed.as_secs_f64()),
        );
        outcome(&mut out, &f.outcome);
        out.push('\n');
    }
    if let Some((adapter, result)) = probe {
        let _ = writeln!(out, "## {}\n", tr("DHCP probe"));
        item(&mut out, tr("Adapter"), adapter);
        match result {
            ProbeResult::Offer { ms, offer: d } => {
                item(&mut out, tr("Offer received after"), &format!("{ms:.0} ms"));
                offer(&mut out, d);
            }
            ProbeResult::NoOffer => {
                let _ = writeln!(out, "- {}", tr("No DHCP offer was received in 5 seconds."));
            }
            ProbeResult::Failed(e) => {
                let _ = writeln!(out, "- {}", tr_known(e));
            }
        }
        out.push('\n');
    }
    Some(out)
}
