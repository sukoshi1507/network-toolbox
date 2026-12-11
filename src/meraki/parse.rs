//! Reading the Dashboard API's JSON. Fields are optional on the wire, so
//! every one is read defensively.

use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Organization {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    pub id: String,
    pub name: String,
    /// For example `switch`, `wireless`, `appliance`.
    pub products: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub serial: String,
    pub name: String,
    pub model: String,
    pub mac: String,
    pub lan_ip: String,
}

impl Device {
    /// MS models are switches; only they have port status.
    pub fn is_switch(&self) -> bool {
        self.model.to_ascii_uppercase().starts_with("MS")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Port {
    pub id: String,
    pub enabled: bool,
    pub status: String,
    pub uplink: bool,
    pub speed: String,
    pub duplex: String,
    pub poe_allocated: Option<bool>,
    pub clients: u32,
    /// The neighbour the switch learned over LLDP or CDP: name and port.
    pub neighbor: String,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

fn array(body: &str) -> Result<Vec<Value>, String> {
    match serde_json::from_str::<Value>(body) {
        Ok(Value::Array(a)) => Ok(a),
        Ok(Value::Object(o)) => {
            // Errors come back as {"errors": ["..."]}.
            let message = o
                .get("errors")
                .and_then(Value::as_array)
                .map(|e| {
                    e.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .filter(|m| !m.is_empty());
            Err(message.unwrap_or_else(|| "unexpected answer from the dashboard".to_owned()))
        }
        _ => Err("the answer is not JSON".to_owned()),
    }
}

fn text(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

pub fn parse_organizations(body: &str) -> Result<Vec<Organization>, String> {
    let mut out: Vec<_> = array(body)?
        .iter()
        .filter_map(|o| {
            let id = text(o, "id");
            (!id.is_empty()).then(|| Organization {
                name: text(o, "name"),
                id,
            })
        })
        .collect();
    out.sort_by_key(|x| x.name.to_lowercase());
    Ok(out)
}

pub fn parse_networks(body: &str) -> Result<Vec<Network>, String> {
    let mut out: Vec<_> = array(body)?
        .iter()
        .filter_map(|n| {
            let id = text(n, "id");
            (!id.is_empty()).then(|| Network {
                name: text(n, "name"),
                products: n
                    .get("productTypes")
                    .and_then(Value::as_array)
                    .map(|p| {
                        p.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default(),
                id,
            })
        })
        .collect();
    out.sort_by_key(|x| x.name.to_lowercase());
    Ok(out)
}

pub fn parse_devices(body: &str) -> Result<Vec<Device>, String> {
    let mut out: Vec<_> = array(body)?
        .iter()
        .filter_map(|d| {
            let serial = text(d, "serial");
            (!serial.is_empty()).then(|| Device {
                name: text(d, "name"),
                model: text(d, "model"),
                mac: text(d, "mac"),
                lan_ip: text(d, "lanIp"),
                serial,
            })
        })
        .collect();
    out.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then(a.serial.cmp(&b.serial))
    });
    Ok(out)
}

/// A port number sorts as a number when it is one (`10` after `2`).
fn port_order(id: &str) -> (u32, String) {
    (id.parse().unwrap_or(u32::MAX), id.to_owned())
}

fn strings(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn neighbor(p: &Value) -> String {
    for protocol in ["lldp", "cdp"] {
        if let Some(n) = p.get(protocol).filter(|n| n.is_object()) {
            let name = text(n, "systemName");
            let name = if name.is_empty() {
                text(n, "deviceId")
            } else {
                name
            };
            let port = text(n, "portId");
            return match (name.is_empty(), port.is_empty()) {
                (false, false) => format!("{name} · {port}"),
                (false, true) => name,
                (true, false) => port,
                (true, true) => continue,
            };
        }
    }
    String::new()
}

pub fn parse_ports(body: &str) -> Result<Vec<Port>, String> {
    let mut out: Vec<_> = array(body)?
        .iter()
        .map(|p| Port {
            id: text(p, "portId"),
            enabled: p.get("enabled").and_then(Value::as_bool).unwrap_or(false),
            status: text(p, "status"),
            uplink: p.get("isUplink").and_then(Value::as_bool).unwrap_or(false),
            speed: text(p, "speed"),
            duplex: text(p, "duplex"),
            poe_allocated: p
                .get("poe")
                .and_then(|poe| poe.get("isAllocated"))
                .and_then(Value::as_bool),
            clients: p.get("clientCount").and_then(Value::as_u64).unwrap_or(0) as u32,
            neighbor: neighbor(p),
            errors: strings(p, "errors"),
            warnings: strings(p, "warnings"),
        })
        .filter(|p| !p.id.is_empty())
        .collect();
    out.sort_by_key(|p| port_order(&p.id));
    Ok(out)
}
