use network_toolbox::model::{Protocol, Record, hex};
use network_toolbox::netwatch::{self, Observation};
use network_toolbox::parse::{ParseError, parse_frame};
use network_toolbox::platform::subnet_mask;
use network_toolbox::{card, history, inventory, replay};
use std::path::PathBuf;

fn frame(pcap: &[u8]) -> Vec<u8> {
    replay::frames(pcap).unwrap().remove(0)
}

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn record(pcap: &[u8]) -> Record {
    let data = frame(pcap);
    Record {
        timestamp: chrono::Utc::now(),
        adapter_id: "id".into(),
        adapter_name: "Ethernet".into(),
        adapter_mac: "02:00:00:00:00:01".into(),
        simulated: true,
        neighbor: parse_frame(&data).unwrap(),
        raw_frame: hex(&data),
    }
}

#[test]
fn cdp_fields() {
    let n = parse_frame(&frame(replay::CISCO_CDP)).unwrap();
    assert_eq!(n.protocol, Protocol::Cdp);
    assert_eq!(n.display_name(), "SW-CORE-01.lab.example");
    assert_eq!(n.port_id, "GigabitEthernet1/0/24");
    assert_eq!(n.native_vlan, Some(20));
    assert_eq!(n.management_ips, ["192.0.2.11"]);
    assert_eq!(n.platform.as_deref(), Some("cisco C9300-48P"));
    assert!(n.software_version.unwrap().contains("17.9.4"));
    assert_eq!(n.vtp_domain.as_deref(), Some("CAMPUS"));
    assert_eq!(n.capabilities, ["Switch", "IGMP"]);
    assert_eq!(n.source_mac, "00:1B:54:AA:BB:01");
    assert_eq!(n.ttl, 180);
}

#[test]
fn lldp_fields() {
    let n = parse_frame(&frame(replay::ARUBA_LLDP)).unwrap();
    assert_eq!(n.protocol, Protocol::Lldp);
    assert_eq!(n.display_name(), "aruba-access-3f");
    assert_eq!(n.chassis_id, "94:B4:0F:00:11:00");
    assert_eq!(n.port_id, "1/1/7");
    assert_eq!(n.port_description.as_deref(), Some("Desk drop 3F-017"));
    assert_eq!(n.native_vlan, Some(110));
    assert_eq!(n.management_ips, ["198.51.100.7"]);
    assert_eq!(n.capabilities, ["Bridge"]);
    assert_eq!(n.ttl, 120);

    let tagged = parse_frame(&frame(replay::JUNIPER_LLDP_TAGGED)).unwrap();
    assert_eq!(tagged.chassis_id, "edge-sw-02");
    assert_eq!(tagged.native_vlan, Some(30));
    assert_eq!(tagged.capabilities, ["Bridge", "Router"]);
}

#[test]
fn dhcp_and_arp() {
    let Some(Observation::Dhcp(d)) = netwatch::parse(&frame(replay::GATEWAY_DHCP_ACK)) else {
        panic!("not DHCP");
    };
    assert_eq!(d.message, "ACK");
    assert!(d.from_server);
    assert_eq!(d.client_mac, "02:00:00:00:00:01");
    assert_eq!(d.subnet_mask.unwrap().to_string(), "255.255.255.255");
    assert_eq!(d.server_id.unwrap().to_string(), "192.0.2.1");
    assert_eq!(d.offered_ip.unwrap().to_string(), "192.0.2.101");
    assert_eq!(d.lease_seconds, Some(3600));

    let Some(Observation::Arp(a)) = netwatch::parse(&frame(replay::GATEWAY_ARP)) else {
        panic!("not ARP");
    };
    assert_eq!(a.sender_ip.to_string(), "192.0.2.1");
    assert!(!a.reply);
}

/// Truncated and corrupted input must never panic.
#[test]
fn hostile_input_is_survived() {
    let mut samples = replay::sample_frames();
    samples.extend(replay::segmentation_frames());
    for sample in &samples {
        for len in 0..sample.len() {
            let _ = parse_frame(&sample[..len]);
            let _ = netwatch::parse(&sample[..len]);
        }
        for i in 0..sample.len() {
            for value in [0, 1, 3, 4, 0x7F, 0x80, 0xFE, 0xFF] {
                let mut bad = sample.clone();
                bad[i] = value;
                let _ = parse_frame(&bad);
                let _ = netwatch::parse(&bad);
            }
        }
    }
    // Deterministic pseudo-random noise behind real protocol headers.
    let mut seed = 0x2545_F491_4F6C_DD1Du64;
    for round in 0..20_000 {
        let sample = &samples[round % samples.len()];
        let mut bad = sample[..22.min(sample.len())].to_vec();
        for _ in 0..(round % 200) {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            bad.push(seed as u8);
        }
        let _ = parse_frame(&bad);
        let _ = netwatch::parse(&bad);
    }
    assert_eq!(parse_frame(&[0; 60]), Err(ParseError::NotDiscovery));
    assert!(replay::frames(b"junk").is_err());
}

#[test]
fn history_persists_searches_and_recovers() {
    let path = scratch("history").join("history.jsonl");
    let mut h = history::History::open(path.clone()).unwrap();
    h.append(record(replay::CISCO_CDP)).unwrap();
    // Simulate a write interrupted half way.
    let mut data = std::fs::read(&path).unwrap();
    data.extend_from_slice(b"{\"timestamp\":");
    std::fs::write(&path, data).unwrap();
    h.append(record(replay::ARUBA_LLDP)).unwrap();

    let mut h = history::History::open(path.clone()).unwrap();
    assert_eq!(h.records().len(), 2);
    assert_eq!(h.skipped, 1);
    assert_eq!(h.search(""), [1, 0]);
    assert_eq!(h.search("SW-CORE vlan 20"), [0]);
    assert_eq!(h.search("198.51.100.7"), [1]);
    assert!(h.search("nothing-like-this").is_empty());
    h.clear().unwrap();
    assert!(!path.exists());
}

#[test]
fn exports_are_complete_and_formula_safe() {
    let mut r = record(replay::CISCO_CDP);
    r.neighbor.system_name = Some("=HYPERLINK(\"http://x\")".into());
    let mut csv = Vec::new();
    history::write_csv(&mut csv, [&r]).unwrap();
    let csv = String::from_utf8(csv).unwrap();
    assert!(csv.contains("\"'=HYPERLINK(\"\"http://x\"\")\""));
    let header = csv.lines().next().unwrap().split(',').count();
    assert_eq!(header, 23);

    let mut json = Vec::new();
    history::write_json(&mut json, [&r]).unwrap();
    let back: Vec<Record> = serde_json::from_slice(&json).unwrap();
    assert_eq!(back, [r]);
}

#[test]
fn share_card_is_saved_without_overwriting_or_escaping_the_folder() {
    let dir = scratch("cards");
    let mut r = record(replay::CISCO_CDP);
    r.neighbor.system_name = Some(r"..\..\CON<>:evil/name".into());
    let local = card::Local {
        link: "02:00:00:00:00:01  •  1 Gbps".into(),
        ip: "192.0.2.101 / 255.255.255.255  •  gateway 192.0.2.1".into(),
    };
    let image = card::render(&r, Some(&local)).unwrap();
    assert_eq!((image.width(), image.height()), (card::WIDTH, card::HEIGHT));
    let first = card::save(&image, &r, &dir).unwrap();
    let second = card::save(&image, &r, &dir).unwrap();
    assert_ne!(first, second);
    assert_eq!(first.parent(), Some(dir.as_path()));
    assert!(image::open(&first).is_ok());
    // A readable sample for visual review.
    let sample = card::render(&record(replay::CISCO_CDP), Some(&local)).unwrap();
    sample
        .save(PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("card-sample.png"))
        .unwrap();
}

#[test]
fn masks() {
    assert_eq!(subnet_mask(32), "255.255.255.255");
    assert_eq!(subnet_mask(24), "255.255.255.0");
    assert_eq!(subnet_mask(0), "0.0.0.0");
}

#[test]
fn pcapng_matches_pcap_in_both_byte_orders() {
    let expected: Vec<_> = replay::sample_frames();
    for data in [
        &include_bytes!("../assets/samples/mixed_le.pcapng")[..],
        &include_bytes!("../assets/samples/mixed_be.pcapng")[..],
    ] {
        // The non-Ethernet packet in the file is skipped.
        assert_eq!(replay::frames(data).unwrap(), expected);
        for len in 0..data.len() {
            let _ = replay::frames(&data[..len]);
        }
        for i in 0..data.len() {
            let mut bad = data.to_vec();
            bad[i] ^= 0xFF;
            let _ = replay::frames(&bad);
        }
    }
}

#[test]
fn passive_map_groups_ports_and_exports_safely() {
    let mut old = record(replay::CISCO_CDP);
    old.timestamp -= chrono::Duration::days(1);
    let mut new = record(replay::CISCO_CDP);
    new.neighbor.native_vlan = Some(99);
    let mut other_port = new.clone();
    other_port.neighbor.port_id = "Gi1/0/2".into();
    other_port.neighbor.system_name = Some("<img src=x>&\"".into());
    let records = [
        old.clone(),
        new.clone(),
        other_port,
        record(replay::ARUBA_LLDP),
    ];

    let map = inventory::build(&records);
    assert_eq!(map.len(), 2);
    let cisco = map.iter().find(|s| s.ports.len() == 2).unwrap();
    let port = cisco
        .ports
        .iter()
        .find(|p| p.port_id == "GigabitEthernet1/0/24")
        .unwrap();
    assert_eq!(port.vlan, Some(99));
    assert_eq!(
        (port.first_seen, port.last_seen),
        (old.timestamp, new.timestamp)
    );

    let mut labels = inventory::Labels::new();
    labels.insert(port.label_key.clone(), "=3F-017".into());
    let csv = inventory::to_csv(&map, &labels);
    assert!(csv.contains("\"'=3F-017\""));
    let drawio = inventory::to_drawio(&map, &labels);
    assert!(drawio.contains("&lt;img src=x&gt;&amp;&quot;"));
    assert!(!drawio.contains("<img"));
    std::fs::write(
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("map.drawio"),
        drawio,
    )
    .unwrap();
}

fn lldp_tlv(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut out = ((kind << 9) | value.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(value);
    out
}

fn lldp_frame(extra: &[Vec<u8>]) -> Vec<u8> {
    let mut f = vec![0x01, 0x80, 0xC2, 0, 0, 0x0E, 2, 0, 0, 0, 0, 9, 0x88, 0xCC];
    f.extend(lldp_tlv(1, &[4, 2, 0, 0, 0, 0, 1]));
    f.extend(lldp_tlv(2, &[5, b'G', b'i', b'1']));
    f.extend(lldp_tlv(3, &[0, 120]));
    for tlv in extra {
        f.extend_from_slice(tlv);
    }
    f.extend(lldp_tlv(0, &[]));
    f
}

#[test]
fn lldp_voice_vlan_and_poe() {
    // LLDP-MED voice policy: tagged, VLAN 150. 802.3 PoE: PSE, enabled,
    // class 4, 30 W requested and allocated.
    let policy = (1u32 << 22) | (150 << 9);
    let mut med = vec![0x00, 0x12, 0xBB, 2, 1];
    med.extend_from_slice(&policy.to_be_bytes()[1..]);
    let power = [
        0x00,
        0x12,
        0x0F,
        2,
        0b0000_0111,
        1,
        4,
        0x42,
        0x01,
        0x2C,
        0x01,
        0x2C,
    ];
    let n = parse_frame(&lldp_frame(&[lldp_tlv(127, &med), lldp_tlv(127, &power)])).unwrap();
    assert_eq!(n.voice_vlan, Some(150));
    let poe = n.poe.unwrap();
    assert_eq!(poe.device_type.as_deref(), Some("PSE"));
    assert_eq!(poe.enabled, Some(true));
    assert_eq!(poe.class, Some(4));
    assert_eq!(poe.available_mw, Some(30_000));
    assert_eq!(poe.requested_mw, Some(30_000));
}

#[test]
fn lldp_med_unknown_policy_has_no_voice_vlan() {
    let policy = (1u32 << 23) | (1u32 << 22) | (150 << 9);
    let mut med = vec![0x00, 0x12, 0xBB, 2, 1];
    med.extend_from_slice(&policy.to_be_bytes()[1..]);
    let n = parse_frame(&lldp_frame(&[lldp_tlv(127, &med)])).unwrap();
    assert_eq!(n.voice_vlan, None);
    assert!(n.poe.is_none());
}

#[test]
fn history_frames_export_as_a_pcap_wireshark_can_read() {
    let r = record(replay::CISCO_CDP);
    let frames = history::pcap_frames([&r]);
    assert_eq!(frames.len(), 1);
    let mut out = Vec::new();
    network_toolbox::traffic::pcapfile::write(&mut out, &frames).unwrap();
    let back = replay::frames(&out).unwrap();
    assert_eq!(hex(&back[0]), r.raw_frame);

    // A record whose stored frame is not valid hexadecimal is skipped.
    let mut damaged = r.clone();
    damaged.raw_frame = "zz".into();
    assert!(history::pcap_frames([&damaged]).is_empty());
    damaged.raw_frame = "abc".into();
    assert!(history::pcap_frames([&damaged]).is_empty());
}

#[test]
fn lldp_mac_phy_tlv_gives_the_port_link_type() {
    let mac_phy = |mau: u16| {
        let mut v = vec![0x00, 0x12, 0x0F, 1, 0b0000_0011, 0x6C, 0x00];
        v.extend_from_slice(&mau.to_be_bytes());
        lldp_tlv(127, &v)
    };
    let parse = |mau| parse_frame(&lldp_frame(&[mac_phy(mau)])).unwrap();
    let n = parse(30);
    assert_eq!(n.link_type.as_deref(), Some("1000BASE-T"));
    assert_eq!(n.link_full_duplex, Some(true));
    assert_eq!(n.link_text(), "1000BASE-T · full duplex");
    let n = parse(15);
    assert_eq!(n.link_text(), "100BASE-TX · half duplex");
    // No duplex in the name of a 10 Gb/s type.
    assert_eq!(parse(43).link_text(), "10GBASE-T");
    // A value this tool does not know is shown, not hidden; zero means unknown.
    assert_eq!(parse(900).link_text(), "MAU 900");
    assert_eq!(parse(0).link_text(), "");
    // A truncated TLV is ignored.
    let short = lldp_tlv(127, &[0x00, 0x12, 0x0F, 1, 3, 0x6C]);
    assert!(
        parse_frame(&lldp_frame(&[short]))
            .unwrap()
            .link_type
            .is_none()
    );
}

#[test]
fn link_mismatch_compares_the_switch_port_with_the_adapter() {
    use network_toolbox::platform::Adapter;
    let mut n = network_toolbox::model::Neighbor {
        link_type: Some("1000BASE-T".to_owned()),
        link_full_duplex: Some(true),
        ..Default::default()
    };
    assert_eq!(n.link_speed_bps(), Some(1_000_000_000));
    for (kind, bps) in [
        ("10BASE-T", 10_000_000),
        ("100BASE-TX", 100_000_000),
        ("10GBASE-T", 10_000_000_000),
    ] {
        n.link_type = Some(kind.to_owned());
        assert_eq!(n.link_speed_bps(), Some(bps), "{kind}");
    }
    n.link_type = Some("AUI".to_owned());
    assert_eq!(n.link_speed_bps(), None);
    n.link_type = Some("MAU 900".to_owned());
    assert_eq!(n.link_speed_bps(), None);
    n.link_type = Some("1000BASE-T".to_owned());

    let wired = |bps, full| Adapter {
        up: true,
        link_speed_bps: Some(bps),
        full_duplex: full,
        ..Adapter::default()
    };
    // Both ends agree, or the PC does not say: nothing to report.
    assert!(
        n.link_mismatches(&wired(1_000_000_000, Some(true)))
            .is_empty()
    );
    assert!(n.link_mismatches(&wired(1_000_000_000, None)).is_empty());
    // The PC negotiated 100 Mb/s half duplex on a port that says 1 Gb/s full.
    let found = n.link_mismatches(&wired(100_000_000, Some(false)));
    assert_eq!(found.len(), 2);
    assert!(found[0].contains("1 Gbps") && found[0].contains("100 Mbps"));
    assert!(found[1].contains("full duplex") && found[1].contains("half duplex"));
    // A down or wireless adapter is not compared.
    let mut down = wired(100_000_000, Some(false));
    down.up = false;
    assert!(n.link_mismatches(&down).is_empty());
    let mut wifi = wired(100_000_000, Some(false));
    wifi.wireless = true;
    assert!(n.link_mismatches(&wifi).is_empty());
}

#[cfg(unix)]
#[test]
fn libpcap_is_found_and_reports_its_version() {
    match network_toolbox::capture::Driver::detect() {
        Ok(driver) => assert!(
            driver.version.to_lowercase().contains("libpcap"),
            "{}",
            driver.version
        ),
        // A machine without libpcap gets a readable message, not a crash.
        Err(e) => assert!(e.contains("libpcap"), "{e}"),
    }
}

#[test]
fn traffic_filter_narrows_the_ip_filter_and_keeps_tagged_frames() {
    use network_toolbox::capture::{TRAFFIC, traffic_filter};
    assert_eq!(traffic_filter(""), TRAFFIC.filter);
    assert_eq!(traffic_filter("   "), TRAFFIC.filter);
    let f = traffic_filter(" tcp port 443 ");
    assert!(f.starts_with("((ip or ip6) and (tcp port 443))"), "{f}");
    assert!(
        f.ends_with("(vlan and (ip or ip6) and (tcp port 443))"),
        "{f}"
    );
}

#[cfg(unix)]
#[test]
fn capture_filter_syntax_is_checked_without_privileges() {
    use network_toolbox::capture::{Driver, traffic_filter};
    let Ok(driver) = Driver::detect() else {
        eprintln!("libpcap is absent; skipped");
        return;
    };
    for good in [
        "",
        "tcp port 443",
        "host 192.0.2.7 and not port 22",
        "net 10.0.0.0/8",
        "udp",
    ] {
        assert!(driver.check_filter(&traffic_filter(good)).is_ok(), "{good}");
    }
    for bad in ["tcp port", "banana", "port 99999999", "host (", "tcp and"] {
        let err = driver.check_filter(&traffic_filter(bad)).unwrap_err();
        assert!(!err.is_empty(), "{bad}");
    }
}

#[cfg(unix)]
#[test]
fn linux_routes_and_resolver_files_are_read() {
    use network_toolbox::platform::linux::{parse_resolv, parse_routes};
    let routes = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n\
wlan0\t00000000\t0100000A\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
wlan0\t00000000\t0100000A\t0003\t0\t0\t700\t00000000\t0\t0\t0\n\
down0\t00000000\t0100000B\t0002\t0\t0\t10\t00000000\t0\t0\t0\n\
garbage line\n";
    let r = parse_routes(routes);
    assert_eq!(
        r["eth0"],
        ["192.168.1.1"],
        "little-endian gateway, on-link route ignored"
    );
    assert_eq!(r["wlan0"], ["10.0.0.1"], "duplicates collapse");
    assert!(
        !r.contains_key("down0"),
        "a route that is not up is ignored"
    );

    let (servers, suffix) = parse_resolv(
        "# generated\nsearch lab.example corp.example\nnameserver 192.0.2.53\nnameserver fe80::1%eth0\nnameserver 192.0.2.53\noptions edns0\n",
    );
    assert_eq!(servers, ["192.0.2.53", "fe80::1"]);
    assert_eq!(suffix, "lab.example");
    assert_eq!(parse_resolv(""), (vec![], String::new()));
}

#[cfg(unix)]
#[test]
fn linux_adapters_describe_this_machine() {
    let list = network_toolbox::platform::adapters().expect("/sys/class/net is readable");
    assert!(list.iter().all(|a| a.name != "lo"), "loopback is left out");
    for a in &list {
        assert_eq!(a.id, a.name);
        assert!(
            a.mac.is_empty() || a.mac.matches(':').count() == 5,
            "{}",
            a.mac
        );
        for addr in &a.ipv4 {
            assert!(addr.ip.parse::<std::net::Ipv4Addr>().is_ok() && addr.prefix <= 32);
        }
        for addr in &a.ipv6 {
            assert!(addr.ip.parse::<std::net::Ipv6Addr>().is_ok() && addr.prefix <= 128);
        }
        assert!(a.counters.is_some());
    }
    // Duplex is keyed the way the poller looks it up.
    for key in network_toolbox::platform::duplex().keys() {
        assert_eq!(key, &key.to_uppercase());
    }
}

#[cfg(target_os = "linux")]
mod nl80211 {
    use network_toolbox::platform::{WifiLink, nl80211::*};

    fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut out = ((4 + value.len()) as u16).to_ne_bytes().to_vec();
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(value);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    #[test]
    fn nl80211_answers_give_the_association() {
        // An HE station: -75 dBm, 78.0 Mbit/s in, 39.0 Mbit/s out.
        let rate = |tenths: u32| {
            [
                attr(5, &tenths.to_ne_bytes()),
                attr(13, &[4]), // HE MCS
            ]
            .concat()
        };
        let info = [
            attr(7, &[(-75i8) as u8]),
            attr(14 | 0x8000, &rate(780)),
            attr(8 | 0x8000, &rate(390)),
        ]
        .concat();
        let station = [
            attr(6, &[0xb4, 0x9d, 0xfd, 0, 0, 1]),
            attr(21 | 0x8000, &info),
        ]
        .concat();
        let mut link = WifiLink::default();
        assert!(read_station(&mut link, &station));
        let interface = [attr(52, b"Lab"), attr(38, &2462u32.to_ne_bytes())].concat();
        read_interface(&mut link, &interface);
        assert_eq!(link.bssid, "B4-9D-FD-00-00-01");
        assert_eq!(link.ssid, "Lab");
        assert_eq!(link.channel, Some(11));
        assert_eq!(link.signal_dbm, Some(-75));
        assert_eq!(link.signal_percent, 50);
        assert_eq!((link.rx_mbps, link.tx_mbps), (78, 39));
        assert_eq!(link.standard, "Wi-Fi 6 (802.11ax)");
        // No station information: not an association.
        assert!(!read_station(&mut link, &attr(52, b"x")));
    }

    #[test]
    fn nl80211_scales_and_malformed_lengths() {
        assert_eq!(channel(2484), Some(14));
        assert_eq!(channel(5220), Some(44));
        assert_eq!(channel(5955), Some(1));
        assert_eq!(channel(100), None);
        assert_eq!((signal_percent(-30), signal_percent(-120)), (100, 0));
        assert!(attributes(&[40, 0, 1, 0]).is_empty());
        assert!(attributes(&[2, 0, 1, 0]).is_empty());
    }

    #[test]
    fn nl80211_ignores_an_interface_that_is_not_wifi() {
        // The loopback has index 1 everywhere.
        assert!(link(1).is_none());
    }
}
