//! The passive map: switches and ports this PC has been plugged into, rebuilt
//! from history. Nothing here transmits.

use crate::history::csv_field;
use crate::model::Record;
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// User-chosen names for wall sockets or desks, by [`Port::label_key`].
pub type Labels = BTreeMap<String, String>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Port {
    pub port_id: String,
    pub label_key: String,
    /// Latest advertised native VLAN.
    pub vlan: Option<u16>,
    pub protocols: BTreeSet<&'static str>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Switch {
    pub name: String,
    pub management_ips: Vec<String>,
    pub platform: Option<String>,
    pub ports: Vec<Port>,
}

/// A switch is identified by its first management address, which CDP and LLDP
/// usually share, or by its name when it advertises none.
fn switch_key(record: &Record) -> String {
    let n = &record.neighbor;
    n.management_ips
        .first()
        .cloned()
        .unwrap_or_else(|| n.display_name().to_lowercase())
}

/// `records` must be oldest first, so later values replace earlier ones.
pub fn build(records: &[Record]) -> Vec<Switch> {
    let mut switches: BTreeMap<String, (Switch, BTreeMap<String, Port>)> = BTreeMap::new();
    for r in records {
        let n = &r.neighbor;
        let key = switch_key(r);
        let (switch, ports) = switches.entry(key.clone()).or_insert_with(|| {
            let switch = Switch {
                name: String::new(),
                management_ips: Vec::new(),
                platform: None,
                ports: Vec::new(),
            };
            (switch, BTreeMap::new())
        });
        switch.name = n.display_name().to_owned();
        if !n.management_ips.is_empty() {
            switch.management_ips = n.management_ips.clone();
        }
        if let Some(platform) = n.platform_summary() {
            switch.platform = Some(platform.to_owned());
        }
        let port = ports.entry(n.port_id.clone()).or_insert_with(|| Port {
            port_id: n.port_id.clone(),
            label_key: format!("{key}\u{1f}{}", n.port_id),
            vlan: None,
            protocols: BTreeSet::new(),
            first_seen: r.timestamp,
            last_seen: r.timestamp,
        });
        port.vlan = n.native_vlan.or(port.vlan);
        port.protocols.insert(n.protocol.label());
        port.last_seen = r.timestamp;
    }
    let mut out: Vec<Switch> = switches
        .into_values()
        .map(|(mut switch, ports)| {
            switch.ports = ports.into_values().collect();
            switch
        })
        .collect();
    out.sort_by_key(|s| s.name.to_lowercase());
    out
}

pub fn to_csv(switches: &[Switch], labels: &Labels) -> String {
    let mut out = String::from(
        "\u{FEFF}switch,management_ips,platform,port,vlan,socket_label,protocols,first_seen_utc,last_seen_utc\r\n",
    );
    for s in switches {
        for p in &s.ports {
            let row = [
                s.name.clone(),
                s.management_ips.join("; "),
                s.platform.clone().unwrap_or_default(),
                p.port_id.clone(),
                p.vlan.map(|v| v.to_string()).unwrap_or_default(),
                labels.get(&p.label_key).cloned().unwrap_or_default(),
                p.protocols.iter().copied().collect::<Vec<_>>().join("; "),
                p.first_seen.to_rfc3339(),
                p.last_seen.to_rfc3339(),
            ];
            out.push_str(&row.map(|v| csv_field(&v)).join(","));
            out.push_str("\r\n");
        }
    }
    out
}

fn xml(text: &str) -> String {
    text.chars()
        .filter(|c| *c == '\n' || !c.is_control())
        .map(|c| match c {
            '&' => "&amp;".to_owned(),
            '<' => "&lt;".to_owned(),
            '>' => "&gt;".to_owned(),
            '"' => "&quot;".to_owned(),
            '\n' => "&#10;".to_owned(),
            c => c.to_string(),
        })
        .collect()
}

/// A draw.io diagram: one column per switch with its ports below. Labels are
/// plain text (`html=0`) because they contain network-supplied strings.
pub fn to_drawio(switches: &[Switch], labels: &Labels) -> String {
    const SWITCH: &str = "rounded=0;whiteSpace=wrap;html=0;strokeWidth=3;fillColor=#9c2030;fontColor=#f4ecd8;strokeColor=#e8b923;";
    const PORT: &str = "rounded=0;whiteSpace=wrap;html=0;strokeWidth=2;";
    let mut cells = String::new();
    let cell = |cells: &mut String, id: &str, value: &str, style: &str, x: usize, y: usize| {
        let _ = write!(
            cells,
            "<mxCell id=\"{id}\" value=\"{}\" style=\"{style}\" vertex=\"1\" parent=\"1\">\
             <mxGeometry x=\"{x}\" y=\"{y}\" width=\"220\" height=\"60\" as=\"geometry\"/></mxCell>",
            xml(value)
        );
    };
    for (i, s) in switches.iter().enumerate() {
        let x = i * 300;
        let title = format!("{}\n{}", s.name, s.management_ips.join(", "));
        cell(&mut cells, &format!("s{i}"), &title, SWITCH, x, 0);
        for (j, p) in s.ports.iter().enumerate() {
            let mut text = p.port_id.clone();
            if let Some(vlan) = p.vlan {
                let _ = write!(text, "  VLAN {vlan}");
            }
            if let Some(label) = labels.get(&p.label_key) {
                let _ = write!(text, "\n{label}");
            }
            let id = format!("s{i}p{j}");
            cell(&mut cells, &id, &text, PORT, x + 40, 110 + j * 80);
            let _ = write!(
                cells,
                "<mxCell id=\"{id}e\" style=\"edgeStyle=orthogonalEdgeStyle;rounded=0;html=0;endArrow=none;\
                 exitX=0.08;exitY=1;entryX=0;entryY=0.5;\" edge=\"1\" parent=\"1\" source=\"s{i}\" target=\"{id}\">\
                 <mxGeometry relative=\"1\" as=\"geometry\"/></mxCell>"
            );
        }
    }
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<mxfile><diagram name=\"Network\"><mxGraphModel><root>\
         <mxCell id=\"0\"/><mxCell id=\"1\" parent=\"0\"/>{cells}</root></mxGraphModel></diagram></mxfile>\n"
    )
}
