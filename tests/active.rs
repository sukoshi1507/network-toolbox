use network_toolbox::active::stats::PingStats;
use network_toolbox::active::{self, Outcome, Test, dhcp, dns, scope, tcp};
use network_toolbox::netwatch::{self, Observation};
use std::io::Write as _;
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

#[test]
fn stats_report_latency_jitter_and_loss() {
    let s = PingStats::from_samples(5, 0, &[10.0, 20.0, 10.0, 20.0]);
    assert_eq!((s.sent, s.received), (5, 4));
    assert_eq!(s.min_ms, Some(10.0));
    assert_eq!(s.max_ms, Some(20.0));
    assert_eq!(s.avg_ms, Some(15.0));
    assert_eq!(s.jitter_ms, Some(10.0));
    assert_eq!(s.loss_percent(), 20.0);

    let none = PingStats::from_samples(3, 0, &[]);
    assert_eq!(none.loss_percent(), 100.0);
    assert_eq!(none.avg_ms, None);
    assert_eq!(PingStats::from_samples(1, 0, &[5.0]).jitter_ms, None);
}

#[test]
fn scan_targets_stay_inside_the_subnet() {
    let ip = Ipv4Addr::new(192, 0, 2, 100);
    let hosts = scope::scan_targets(ip, 24).unwrap();
    assert_eq!(hosts.len(), 253);
    assert!(!hosts.contains(&ip));
    assert!(!hosts.contains(&Ipv4Addr::new(192, 0, 2, 0)));
    assert!(!hosts.contains(&Ipv4Addr::new(192, 0, 2, 255)));
    assert_eq!(scope::scan_targets(ip, 22).unwrap().len(), 1021);
    assert!(scope::scan_targets(ip, 21).is_err());
    assert!(scope::scan_targets(ip, 32).is_err());
    assert!(scope::scan_targets(ip, 31).is_err());
}

#[test]
fn dns_query_round_trip_against_a_local_server() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut buffer = [0u8; 512];
        let (n, from) = server.recv_from(&mut buffer).unwrap();
        let query = &buffer[..n];
        // Header, the question copied back, then one A record by pointer.
        let mut answer = query.to_vec();
        answer[2] = 0x81;
        answer[3] = 0x80;
        answer[7] = 1;
        answer.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
        server.send_to(&answer, from).unwrap();
    });
    let result = dns::query(address, "host.example.com", Duration::from_secs(2)).unwrap();
    handle.join().unwrap();
    assert_eq!(result.rcode, 0);
    assert_eq!(result.addresses, [Ipv4Addr::new(192, 0, 2, 7)]);
    assert!(result.ms >= 0.0);
}

#[test]
fn dns_rejects_bad_names_and_foreign_answers() {
    assert!(dns::build_query(1, "").is_err());
    assert!(dns::build_query(1, "a..b").is_err());
    assert!(dns::build_query(1, &"a".repeat(64)).is_err());
    let query = dns::build_query(0x1234, "example.com").unwrap();
    // A query is not a response, and a wrong ID is ignored.
    assert!(dns::parse_response(&query, 0x1234).is_none());
    let mut response = query.clone();
    response[2] = 0x81;
    assert!(dns::parse_response(&response, 0x9999).is_none());
    assert!(dns::parse_response(&response, 0x1234).is_some());
}

#[test]
fn dns_parser_survives_damaged_packets() {
    let mut packet = dns::build_query(7, "example.com").unwrap();
    packet[2] = 0x81;
    packet[7] = 3;
    for len in 0..packet.len() {
        let _ = dns::parse_response(&packet[..len], 7);
    }
    for i in 0..packet.len() {
        for value in [0, 0x3F, 0xC0, 0xFF] {
            let mut bad = packet.clone();
            bad[i] = value;
            let _ = dns::parse_response(&bad, 7);
        }
    }
}

#[test]
fn tcp_port_states() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let open = tcp::probe(Ipv4Addr::LOCALHOST, port, Duration::from_secs(1));
    assert_eq!(open.state, tcp::PortState::Open);
    drop(listener);
    // Windows takes about two seconds to report the refusal.
    let closed = tcp::probe(Ipv4Addr::LOCALHOST, port, Duration::from_secs(6));
    assert_eq!(closed.state, tcp::PortState::Closed);
    assert!(closed.ms.is_some());
}

#[test]
fn tcp_ping_counts_replies() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stats = tcp::ping(
        Ipv4Addr::LOCALHOST,
        port,
        3,
        Duration::from_millis(5),
        &AtomicBool::new(false),
    );
    assert_eq!((stats.sent, stats.received, stats.refused), (3, 3, 0));
    assert_eq!(stats.loss_percent(), 0.0);

    let cancelled = tcp::ping(
        Ipv4Addr::LOCALHOST,
        port,
        3,
        Duration::from_millis(5),
        &AtomicBool::new(true),
    );
    assert_eq!(cancelled.sent, 0);
}

#[test]
fn resolve_accepts_literals_and_rejects_empty() {
    assert_eq!(
        tcp::resolve_v4(" 192.0.2.1 ").unwrap(),
        Ipv4Addr::new(192, 0, 2, 1)
    );
    assert!(tcp::resolve_v4("").is_err());
}

/// Wraps a BOOTP packet in Ethernet, IPv4 and UDP so the passive parser sees it.
fn as_frame(bootp: &[u8], server_to_client: bool) -> Vec<u8> {
    let (from, to) = if server_to_client {
        (67u16, 68u16)
    } else {
        (68, 67)
    };
    let udp_len = (8 + bootp.len()) as u16;
    let mut f = vec![0xFF; 6];
    f.extend_from_slice(&[2, 0, 0, 0, 0, 1]);
    f.extend_from_slice(&[0x08, 0x00]);
    f.extend_from_slice(&[0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0]);
    f.extend_from_slice(&[192, 0, 2, 1, 255, 255, 255, 255]);
    f.extend_from_slice(&from.to_be_bytes());
    f.extend_from_slice(&to.to_be_bytes());
    f.extend_from_slice(&udp_len.to_be_bytes());
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(bootp);
    f
}

#[test]
fn dhcp_discover_is_well_formed_and_never_a_request() {
    let mac = [2, 0, 0, 0, 0, 1];
    let packet = dhcp::discover(mac, 0xDEAD_BEEF);
    let Some(Observation::Dhcp(d)) = netwatch::parse(&as_frame(&packet, false)) else {
        panic!("the Discover is not recognised");
    };
    assert_eq!(d.message, "Discover");
    assert_eq!(d.xid, 0xDEAD_BEEF);
    assert_eq!(d.client_mac, "02:00:00:00:00:01");
    assert!(!d.from_server);
}

#[test]
fn dhcp_offer_options_are_decoded() {
    let mut offer = dhcp::discover([2, 0, 0, 0, 0, 1], 42);
    offer[0] = 2; // BOOTREPLY
    offer[16..20].copy_from_slice(&[192, 0, 2, 50]); // yiaddr
    offer.truncate(240);
    offer.extend_from_slice(&[53, 1, 2, 54, 4, 192, 0, 2, 1]);
    offer.extend_from_slice(&[42, 4, 192, 0, 2, 123]); // NTP
    offer.extend_from_slice(&[26, 2, 0x05, 0xDC]); // MTU 1500
    offer.extend_from_slice(&[121, 8, 24, 10, 1, 2, 192, 0, 2, 1]); // 10.1.2.0/24 via 192.0.2.1
    offer.extend_from_slice(&[58, 4, 0, 0, 7, 8, 59, 4, 0, 0, 12, 0xC0]);
    offer.push(255);
    let Some(Observation::Dhcp(d)) = netwatch::parse(&as_frame(&offer, true)) else {
        panic!("the Offer is not recognised");
    };
    assert_eq!(d.message, "Offer");
    assert_eq!(d.xid, 42);
    assert_eq!(d.renewal_seconds, Some(1800));
    assert_eq!(d.rebinding_seconds, Some(3264));
    let option = |name: &str| {
        d.options
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(option("NTP servers"), Some("192.0.2.123"));
    assert_eq!(option("Interface MTU"), Some("1500"));
    assert_eq!(
        option("Classless routes"),
        Some("10.1.2.0/24 via 192.0.2.1")
    );
}

#[test]
fn runner_refuses_while_locked_and_journals_each_test() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("journal");
    let _ = std::fs::remove_dir_all(&dir);
    let waker: network_toolbox::capture::Waker = std::sync::Arc::new(|| {});
    // An open port answers at once; a closed one takes about two seconds on Windows.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let test = Test::Port {
        target: "127.0.0.1".into(),
        port,
    };
    let mut runner = active::Runner::default();
    assert!(
        runner
            .start(test.clone(), dir.clone(), waker.clone())
            .is_err()
    );
    assert!(!dir.join("active.log").exists());

    runner.unlocked = true;
    runner.start(test, dir.clone(), waker).unwrap();
    for _ in 0..500 {
        if runner.poll() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let finished = runner.last.as_ref().expect("the test finished");
    assert!(matches!(finished.outcome, Outcome::Port(_)));
    let log = std::fs::read_to_string(dir.join("active.log")).unwrap();
    assert!(log.contains("tcp-port") && log.contains(&format!("127.0.0.1:{port}")));
}

#[test]
fn journal_reads_newest_first_and_skips_damaged_lines() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("journal-read");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(active::journal::read(&dir, 10).is_empty());
    active::journal::record(&dir, "dns", "a.example @ 192.0.2.53").unwrap();
    std::fs::OpenOptions::new()
        .append(true)
        .open(dir.join("active.log"))
        .unwrap()
        .write_all(b"not json\n")
        .unwrap();
    active::journal::record(&dir, "tcp-port", "192.0.2.1:443").unwrap();
    let entries = active::journal::read(&dir, 10);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].tool, "tcp-port");
    assert_eq!(entries[1].target, "a.example @ 192.0.2.53");
    // Each entry says who ran it, from the environment.
    let (user, host) = active::journal::who();
    assert_eq!(
        (entries[0].user.clone(), entries[0].host.clone()),
        (user, host)
    );
    // Entries written before the user was recorded still read.
    std::fs::OpenOptions::new()
        .append(true)
        .open(dir.join("active.log"))
        .unwrap()
        .write_all(
            b"{\"time\":\"2026-01-01T00:00:00+00:00\",\"tool\":\"dns\",\"target\":\"old\"}\n",
        )
        .unwrap();
    let old = active::journal::read(&dir, 1);
    assert_eq!((old[0].target.as_str(), old[0].user.as_str()), ("old", ""));
    assert_eq!(active::journal::read(&dir, 1).len(), 1);
    assert_eq!(active::tool_label("tcp-port"), "Test port");
    assert_eq!(active::tool_label("unknown"), "unknown");
}

#[test]
fn test_report_quotes_network_text_and_says_what_it_measured() {
    use network_toolbox::active::{Finished, report};
    let finished = Finished {
        test: Test::Dns {
            server: "192.0.2.53".into(),
            name: "evil`**name**".into(),
        },
        outcome: Outcome::Dns(dns::DnsResult {
            ms: 12.34,
            rcode: 0,
            addresses: vec![Ipv4Addr::new(192, 0, 2, 7)],
            truncated: false,
        }),
        elapsed: Duration::from_millis(1500),
    };
    assert!(report::markdown(chrono::Utc::now(), None, None, false).is_none());
    let text = report::markdown(chrono::Utc::now(), Some(&finished), None, true).unwrap();
    assert!(text.contains("`192.0.2.7`"));
    assert!(text.contains("`12.3 ms`"));
    assert!(text.contains("SIMULATED SAMPLE DATA"));
    // A backtick in a network-supplied name cannot close the code span.
    assert!(text.contains("`evil'**name** @ 192.0.2.53`"));
}

#[test]
fn arp_table_text_gives_complete_entries_only() {
    use network_toolbox::active::arp::parse_arp_table;
    let table = "IP address       HW type     Flags       HW address            Mask     Device\n\
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:01     *        eth0\n\
192.168.1.20     0x1         0x0         00:00:00:00:00:00     *        eth0\n\
192.168.1.30     0x1         0x2         00:00:00:00:00:00     *        eth0\n\
192.168.1.40     0x1         0x6         aa:bb:cc:dd:ee:40     *        eth0\n";
    let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
    assert_eq!(
        parse_arp_table(table, ip("192.168.1.1")).as_deref(),
        Some("AA-BB-CC-DD-EE-01")
    );
    assert_eq!(
        parse_arp_table(table, ip("192.168.1.20")),
        None,
        "incomplete"
    );
    assert_eq!(
        parse_arp_table(table, ip("192.168.1.30")),
        None,
        "placeholder address"
    );
    assert!(parse_arp_table(table, ip("192.168.1.40")).is_some());
    assert_eq!(parse_arp_table(table, ip("192.168.1.99")), None);
    assert_eq!(parse_arp_table("", ip("192.168.1.1")), None);
}

#[cfg(unix)]
#[test]
fn icmp_echo_reaches_the_loopback_without_privileges() {
    use std::sync::atomic::AtomicBool;
    let stats = match active::icmp::ping(
        Ipv4Addr::LOCALHOST,
        3,
        Duration::from_millis(50),
        &AtomicBool::new(false),
    ) {
        Ok(stats) => stats,
        // A system that forbids ICMP sockets to this user says so in words.
        Err(e) => {
            assert!(e.contains("ping_group_range"), "{e}");
            return;
        }
    };
    assert_eq!(stats.sent, 3);
    assert_eq!(stats.received, 3);
    assert!(stats.avg_ms.unwrap() < 1000.0);
}
