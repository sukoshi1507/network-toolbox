mod common;

use common::{asn_database, city_database};
use network_toolbox::active::dns;
use network_toolbox::traffic::lookup::{Enrichment, Geo, Info, NameState, Resolver};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::time::Duration;

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn geo_reads_country_city_and_network_from_files() {
    let dir = scratch("geo");
    std::fs::write(dir.join("city.mmdb"), city_database()).unwrap();
    std::fs::write(dir.join("asn.mmdb"), asn_database()).unwrap();
    let geo = Geo::open(Some(&dir.join("city.mmdb")), Some(&dir.join("asn.mmdb"))).unwrap();
    assert!(geo.is_loaded());
    let info = geo.lookup("8.8.8.8".parse().unwrap());
    assert_eq!(info.country_code.as_deref(), Some("FR"));
    assert_eq!(info.country.as_deref(), Some("France"));
    assert_eq!(info.city.as_deref(), Some("Paris"));
    assert_eq!(info.asn, Some(15169));
    assert_eq!(info.place(), "FR, Paris");
    assert_eq!(info.network(), "AS15169 GOOGLE");
    // The upper half of the address space has no record.
    assert!(geo.lookup("200.1.1.1".parse().unwrap()).is_empty());
}

#[test]
fn geo_reports_unreadable_files() {
    let dir = scratch("geo-bad");
    assert!(Geo::open(Some(&dir.join("missing.mmdb")), None).is_err());
    std::fs::write(dir.join("junk.mmdb"), b"not a database").unwrap();
    let error = Geo::open(None, Some(&dir.join("junk.mmdb"))).err().unwrap();
    assert!(error.contains("junk.mmdb"));
    assert!(!Geo::open(None, None).unwrap().is_loaded());
}

#[test]
fn local_addresses_are_never_looked_up_in_the_databases() {
    let dir = scratch("geo-local");
    std::fs::write(dir.join("asn.mmdb"), asn_database()).unwrap();
    let geo = Geo::open(None, Some(&dir.join("asn.mmdb"))).unwrap();
    let mut enrichment = Enrichment::new(geo, None);
    assert!(enrichment.info("10.1.2.3".parse().unwrap()).is_empty());
    assert_eq!(enrichment.info("8.8.8.8".parse().unwrap()).asn, Some(15169));
}

#[test]
fn info_text() {
    let info = Info {
        country_code: Some("DE".into()),
        ..Info::default()
    };
    assert_eq!(info.place(), "DE");
    assert_eq!(info.network(), "");
    let city_only = Info {
        city: Some("Lyon".into()),
        ..Info::default()
    };
    assert_eq!(city_only.place(), "Lyon");
}

#[test]
fn reverse_names() {
    assert_eq!(
        dns::reverse_name("192.0.2.7".parse().unwrap()),
        "7.2.0.192.in-addr.arpa"
    );
    let v6 = dns::reverse_name("2001:db8::1".parse().unwrap());
    assert!(v6.starts_with("1.0.0.0.0.0.0.0."));
    assert!(v6.ends_with("8.b.d.0.1.0.0.2.ip6.arpa"));
    assert_eq!(v6.split('.').count(), 32 + 2);
}

fn encoded(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// Answers every query with a PTR record for `host`.
fn ptr_server(host: &'static str, answer: bool) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buffer = [0u8; 512];
        while let Ok((n, from)) = socket.recv_from(&mut buffer) {
            let mut reply = buffer[..n].to_vec();
            reply[2] = 0x81;
            reply[3] = 0x80;
            if answer {
                reply[7] = 1;
                let data = encoded(host);
                reply.extend_from_slice(&[0xC0, 0x0C, 0, 12, 0, 1, 0, 0, 0, 60]);
                reply.extend_from_slice(&(data.len() as u16).to_be_bytes());
                reply.extend_from_slice(&data);
            }
            let _ = socket.send_to(&reply, from);
        }
    });
    address
}

#[test]
fn reverse_lookup_returns_the_registered_name() {
    let server = ptr_server("host.example.net", true);
    let ip: IpAddr = "192.0.2.7".parse().unwrap();
    assert_eq!(
        dns::reverse(server, ip, Duration::from_secs(2))
            .unwrap()
            .as_deref(),
        Some("host.example.net")
    );
    let none = ptr_server("unused", false);
    assert_eq!(
        dns::reverse(none, ip, Duration::from_secs(2)).unwrap(),
        None
    );
}

#[test]
fn name_reader_survives_pointer_loops_and_truncation() {
    // A pointer that points at itself must end.
    assert_eq!(dns::read_name(&[0xC0, 0x00], 0), None);
    assert_eq!(dns::read_name(&[5, b'a'], 0), None);
    assert_eq!(dns::read_name(&[], 0), None);
}

#[test]
fn resolver_fills_names_slowly_and_in_the_background() {
    let server = ptr_server("cdn.example.net", true);
    let resolver = Resolver::start(server);
    let ip: IpAddr = "93.184.216.34".parse().unwrap();
    assert_eq!(
        resolver.name(ip),
        None,
        "the first call only queues the request"
    );
    let mut name = None;
    for _ in 0..100 {
        std::thread::sleep(Duration::from_millis(30));
        name = resolver.name(ip);
        if name.is_some() {
            break;
        }
    }
    assert_eq!(name.as_deref(), Some("cdn.example.net"));
    assert_eq!(resolver.requests(), 1);
    // Multicast addresses are never asked about.
    assert_eq!(resolver.name("224.0.0.251".parse().unwrap()), None);
    assert_eq!(resolver.requests(), 1);
}

#[test]
fn resolver_tells_pending_from_unnamed() {
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap(); // never answers
    let resolver = Resolver::start(silent.local_addr().unwrap());
    let ip: IpAddr = "198.51.100.9".parse().unwrap();
    assert_eq!(resolver.lookup(ip), NameState::Pending);
    assert_eq!(
        resolver.lookup(ip),
        NameState::Pending,
        "still waiting, not asked twice"
    );
    // The worker has taken it by now; an address in flight is not queued again.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(resolver.lookup(ip), NameState::Pending);
    assert_eq!(resolver.requests(), 1);
    // Multicast is never asked about and never has a name.
    assert_eq!(
        resolver.lookup("224.0.0.251".parse().unwrap()),
        NameState::Unnamed
    );

    let none = Resolver::start(ptr_server("unused", false));
    assert_eq!(none.lookup(ip), NameState::Pending);
    let mut state = NameState::Pending;
    for _ in 0..100 {
        std::thread::sleep(Duration::from_millis(30));
        state = none.lookup(ip);
        if state != NameState::Pending {
            break;
        }
    }
    assert_eq!(
        state,
        NameState::Unnamed,
        "the server said there is no name"
    );
}
