//! A tiny MaxMind DB writer shared by the tests: one tree node, so 0.0.0.0/1
//! has data and the rest of the address space has none.
#![allow(dead_code)]

pub fn size(control: u8, len: usize, out: &mut Vec<u8>) {
    if len < 29 {
        out.push(control | len as u8);
    } else {
        out.push(control | 29);
        out.push((len - 29) as u8);
    }
}

pub fn string(s: &str, out: &mut Vec<u8>) {
    size(0x40, s.len(), out);
    out.extend_from_slice(s.as_bytes());
}

pub fn map(pairs: usize, out: &mut Vec<u8>) {
    size(0xE0, pairs, out);
}

pub fn uint(control: u8, value: u64, out: &mut Vec<u8>) {
    let bytes: Vec<u8> = value
        .to_be_bytes()
        .into_iter()
        .skip_while(|b| *b == 0)
        .collect();
    out.push(control | bytes.len() as u8);
    out.extend(bytes);
}

pub fn database(kind: &str, data: &[u8]) -> Vec<u8> {
    let mut db = vec![0, 0, 17, 0, 0, 1]; // left: data at offset 0, right: empty
    db.extend_from_slice(&[0; 16]);
    db.extend_from_slice(data);
    db.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
    map(9, &mut db);
    string("binary_format_major_version", &mut db);
    uint(0xA0, 2, &mut db);
    string("binary_format_minor_version", &mut db);
    uint(0xA0, 0, &mut db);
    string("build_epoch", &mut db);
    db.extend_from_slice(&[0x04, 0x02, 0, 0, 0, 1]); // extended uint64, 4 bytes
    string("database_type", &mut db);
    string(kind, &mut db);
    string("description", &mut db);
    map(0, &mut db);
    string("ip_version", &mut db);
    uint(0xA0, 4, &mut db);
    string("languages", &mut db);
    db.extend_from_slice(&[0x01, 0x04]); // extended array, 1 element
    string("en", &mut db);
    string("node_count", &mut db);
    uint(0xC0, 1, &mut db);
    string("record_size", &mut db);
    uint(0xA0, 24, &mut db);
    db
}

pub fn city_database() -> Vec<u8> {
    let mut d = Vec::new();
    map(2, &mut d);
    string("country", &mut d);
    map(2, &mut d);
    string("iso_code", &mut d);
    string("FR", &mut d);
    string("names", &mut d);
    map(1, &mut d);
    string("en", &mut d);
    string("France", &mut d);
    string("city", &mut d);
    map(1, &mut d);
    string("names", &mut d);
    map(1, &mut d);
    string("en", &mut d);
    string("Paris", &mut d);
    database("GeoLite2-City", &d)
}

pub fn asn_database() -> Vec<u8> {
    let mut d = Vec::new();
    map(2, &mut d);
    string("autonomous_system_number", &mut d);
    uint(0xC0, 15169, &mut d);
    string("autonomous_system_organization", &mut d);
    string("GOOGLE", &mut d);
    database("GeoLite2-ASN", &d)
}
