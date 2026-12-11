use network_toolbox::replay;
use network_toolbox::traffic::packet::{self, Transport, is_local_network};
use network_toolbox::traffic::pcapfile::{self, Frame};
use network_toolbox::traffic::services;
use network_toolbox::traffic::stats::{
    MAX_CONNECTIONS, MAX_FRAMES, SERIES_SECONDS, Traffic, format_bytes,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

pub fn ethernet(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

fn ipv4_frame(src: [u8; 4], dst: [u8; 4], protocol: u8, l4: &[u8]) -> Vec<u8> {
    let total = (20 + l4.len()) as u16;
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&total.to_be_bytes());
    ip.extend_from_slice(&[0, 0, 0, 0, 64, protocol, 0, 0]);
    ip.extend_from_slice(&src);
    ip.extend_from_slice(&dst);
    ip.extend_from_slice(l4);
    ethernet(0x0800, &ip)
}

fn tcp_ports(src: u16, dst: u16) -> Vec<u8> {
    let mut l4 = src.to_be_bytes().to_vec();
    l4.extend_from_slice(&dst.to_be_bytes());
    l4.extend_from_slice(&[0; 16]);
    l4
}

fn ipv6_udp_frame(src: Ipv6Addr, dst: Ipv6Addr, with_hop_by_hop: bool) -> Vec<u8> {
    let mut l4 = 5353u16.to_be_bytes().to_vec();
    l4.extend_from_slice(&5353u16.to_be_bytes());
    l4.extend_from_slice(&[0, 8, 0, 0]);
    let mut body = Vec::new();
    let next = if with_hop_by_hop {
        body.extend_from_slice(&[17, 0, 0, 0, 0, 0, 0, 0]); // next = UDP, length 0 => 8 bytes
        0
    } else {
        17
    };
    body.extend_from_slice(&l4);
    let mut ip = vec![0x60, 0, 0, 0];
    ip.extend_from_slice(&(body.len() as u16).to_be_bytes());
    ip.extend_from_slice(&[next, 64]);
    ip.extend_from_slice(&src.octets());
    ip.extend_from_slice(&dst.octets());
    ip.extend_from_slice(&body);
    ethernet(0x86DD, &ip)
}

const ME: [u8; 4] = [192, 168, 1, 10];

#[test]
fn ipv4_tcp_fields_and_length() {
    let frame = ipv4_frame(ME, [93, 184, 216, 34], 6, &tcp_ports(51000, 443));
    let p = packet::parse(&frame).unwrap();
    assert_eq!(p.transport, Transport::Tcp);
    assert_eq!(p.src, IpAddr::from(ME));
    assert_eq!((p.src_port, p.dst_port), (51000, 443));
    assert_eq!(p.bytes, 14 + 20 + 20);
}

#[test]
fn ipv6_with_extension_header() {
    let src: Ipv6Addr = "fe80::1".parse().unwrap();
    let dst: Ipv6Addr = "ff02::fb".parse().unwrap();
    for hop in [false, true] {
        let p = packet::parse(&ipv6_udp_frame(src, dst, hop)).unwrap();
        assert_eq!(p.transport, Transport::Udp, "hop-by-hop: {hop}");
        assert_eq!((p.src_port, p.dst_port), (5353, 5353));
        assert_eq!(p.dst, IpAddr::from(dst));
    }
}

#[test]
fn non_ip_frames_are_ignored() {
    assert!(packet::parse(&ethernet(0x0806, &[0; 28])).is_none());
    assert!(packet::parse(&ethernet(0x0800, &[0x60; 40])).is_none());
}

#[test]
fn hostile_input_is_survived() {
    let samples = [
        ipv4_frame(ME, [8, 8, 8, 8], 17, &tcp_ports(53, 53)),
        ipv4_frame(ME, [8, 8, 8, 8], 6, &tcp_ports(1, 2)),
        ipv6_udp_frame("fe80::1".parse().unwrap(), "ff02::1".parse().unwrap(), true),
    ];
    for sample in &samples {
        for len in 0..sample.len() {
            let _ = packet::parse(&sample[..len]);
        }
        for i in 0..sample.len() {
            for value in [0, 1, 0x40, 0x45, 0x60, 0x7F, 0xFF] {
                let mut bad = sample.clone();
                bad[i] = value;
                let _ = packet::parse(&bad);
            }
        }
    }
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    for _ in 0..20_000 {
        let mut frame = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2];
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        frame.extend_from_slice(if seed & 1 == 0 {
            &[0x08, 0x00]
        } else {
            &[0x86, 0xDD]
        });
        for _ in 0..(seed >> 58) {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            frame.push((seed >> 56) as u8);
        }
        let _ = packet::parse(&frame);
    }
}

#[test]
fn services_prefer_the_remote_port() {
    assert_eq!(services::lookup(Transport::Tcp, 443, 51000), Some("HTTPS"));
    assert_eq!(services::lookup(Transport::Udp, 443, 51000), Some("QUIC"));
    assert_eq!(services::lookup(Transport::Tcp, 51000, 22), Some("SSH"));
    assert_eq!(services::lookup(Transport::Udp, 53, 5000), Some("DNS"));
    assert_eq!(services::lookup(Transport::Icmp, 0, 0), None);
    assert_eq!(services::lookup(Transport::Tcp, 50000, 50001), None);
}

#[test]
fn local_network_addresses() {
    let yes = [
        "10.1.2.3",
        "172.16.0.1",
        "192.168.0.1",
        "169.254.1.1",
        "224.0.0.251",
        "255.255.255.255",
        "fe80::1",
        "fd00::1",
        "ff02::1",
    ];
    let no = ["8.8.8.8", "93.184.216.34", "2001:db8::1"];
    for a in yes {
        assert!(is_local_network(a.parse().unwrap()), "{a}");
    }
    for a in no {
        assert!(!is_local_network(a.parse().unwrap()), "{a}");
    }
}

fn session(now: Instant) -> Traffic {
    Traffic::new(vec![IpAddr::from(ME)], now)
}

#[test]
fn directions_connections_and_totals() {
    let start = Instant::now();
    let mut t = session(start);
    let out = packet::parse(&ipv4_frame(
        ME,
        [93, 184, 216, 34],
        6,
        &tcp_ports(51000, 443),
    ))
    .unwrap();
    let back = packet::parse(&ipv4_frame(
        [93, 184, 216, 34],
        ME,
        6,
        &tcp_ports(443, 51000),
    ))
    .unwrap();
    let other = packet::parse(&ipv4_frame(
        [10, 0, 0, 5],
        [10, 0, 0, 6],
        17,
        &tcp_ports(1, 2),
    ))
    .unwrap();
    t.add(&out, start);
    t.add(&back, start);
    t.add(&back, start);
    t.add(&other, start);
    let s = t.summary(start, 10);
    assert_eq!(s.total.packets, 4);
    assert_eq!(
        s.connection_count, 1,
        "traffic between others is not a connection"
    );
    let (key, conn) = &s.connections[0];
    assert_eq!(key.remote, IpAddr::from([93, 184, 216, 34]));
    assert_eq!((key.remote_port, key.local_port), (443, 51000));
    assert_eq!(conn.service, Some("HTTPS"));
    assert!(!conn.local_network);
    assert_eq!((conn.packets_out, conn.packets_in), (1, 2));
    assert_eq!(s.bytes_out, 54);
    assert_eq!(s.bytes_in, 108);
    assert_eq!(s.by_transport[Transport::Tcp.index()].packets, 3);
    assert_eq!(s.top_services[0].0, "HTTPS");
}

#[test]
fn series_fills_idle_seconds_and_stays_bounded() {
    let start = Instant::now();
    let mut t = session(start);
    let p = packet::parse(&ipv4_frame(ME, [8, 8, 8, 8], 17, &tcp_ports(1000, 53))).unwrap();
    t.add(&p, start);
    t.add(&p, start + Duration::from_secs(3));
    let s = t.summary(start + Duration::from_secs(3), 5);
    // Seconds 0..=3: traffic, two idle seconds, traffic in progress.
    assert_eq!(s.series.len(), 4);
    assert_eq!(s.series[0].bytes_out, 54);
    assert_eq!(s.series[1].bytes_out + s.series[2].bytes_out, 0);
    assert_eq!(s.series[3].bytes_out, 54);

    // A long silence resets the window instead of looping for hours.
    let s = t.summary(start + Duration::from_secs(100_000), 5);
    assert!(s.series.len() <= SERIES_SECONDS + 1);
    assert_eq!(s.series.iter().map(|b| b.bytes_out).sum::<u64>(), 0);
}

#[test]
fn connection_table_and_frame_ring_are_bounded() {
    let start = Instant::now();
    let mut t = session(start);
    for i in 0..(MAX_CONNECTIONS + 500) as u32 {
        let remote = Ipv4Addr::from(0x0800_0000 + i);
        let frame = ipv4_frame(ME, remote.octets(), 6, &tcp_ports(40000, 80));
        t.add(&packet::parse(&frame).unwrap(), start);
    }
    let s = t.summary(start, 10);
    assert_eq!(s.connection_count, MAX_CONNECTIONS);
    assert_eq!(s.dropped_connections, 500);
    assert_eq!(s.connections.len(), 10);

    for i in 0..(MAX_FRAMES + 10) {
        t.keep_frame(Frame {
            secs: i as i64,
            micros: 0,
            original_len: 60,
            data: vec![0; 60],
        });
    }
    let frames = t.frames();
    assert_eq!(frames.len(), MAX_FRAMES);
    assert_eq!(frames[0].secs, 10, "the oldest frames are dropped first");
}

#[test]
fn pcap_file_round_trips_and_marks_truncation() {
    let frames = replay::sample_frames();
    let list: Vec<Frame> = frames
        .iter()
        .enumerate()
        .map(|(i, d)| Frame {
            secs: 1_700_000_000 + i as i64,
            micros: 5,
            original_len: d.len() as u32,
            data: d.clone(),
        })
        .collect();
    let mut out = Vec::new();
    pcapfile::write(&mut out, &list).unwrap();
    assert_eq!(&out[..4], &[0xD4, 0xC3, 0xB2, 0xA1]);
    assert_eq!(
        u32::from_le_bytes(out[20..24].try_into().unwrap()),
        1,
        "Ethernet link type"
    );
    assert_eq!(replay::frames(&out).unwrap(), frames);

    let cut = Frame {
        secs: 1,
        micros: 0,
        original_len: 1500,
        data: vec![7; 128],
    };
    let mut out = Vec::new();
    pcapfile::write(&mut out, [&cut]).unwrap();
    assert_eq!(u32::from_le_bytes(out[32..36].try_into().unwrap()), 128);
    assert_eq!(u32::from_le_bytes(out[36..40].try_into().unwrap()), 1500);
}

#[test]
fn sizes_are_readable() {
    assert_eq!(format_bytes(512), "512 B");
    assert_eq!(format_bytes(1536), "1.5 KB");
    assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MB");
}

#[test]
fn rankings_split_incoming_and_outgoing_per_host_and_service() {
    let start = Instant::now();
    let mut t = session(start);
    let to = |dst: [u8; 4], port: u16| {
        packet::parse(&ipv4_frame(ME, dst, 6, &tcp_ports(51000, port))).unwrap()
    };
    let from = |src: [u8; 4], port: u16| {
        packet::parse(&ipv4_frame(src, ME, 6, &tcp_ports(port, 51000))).unwrap()
    };
    // One host over two ports, and a second host over one of them.
    t.add(&to([93, 184, 216, 34], 443), start);
    t.add(&from([93, 184, 216, 34], 443), start);
    t.add(&from([93, 184, 216, 34], 443), start);
    t.add(&from([93, 184, 216, 34], 80), start);
    t.add(&to([8, 8, 8, 8], 443), start);
    let s = t.summary(start, 10);

    assert_eq!(s.hosts.len(), 2);
    let first = &s.hosts[0];
    assert_eq!(first.ip, IpAddr::from([93, 184, 216, 34]));
    assert!(!first.local);
    // The ranking adds up every connection to the host and keeps the directions.
    assert_eq!(first.bytes_out, 54);
    assert_eq!(first.bytes_in, 54 * 3);
    assert_eq!(s.hosts[1].ip, IpAddr::from([8, 8, 8, 8]));
    assert_eq!(s.hosts[1].bytes_in, 0);

    let https = s.service_shares.iter().find(|x| x.name == "HTTPS").unwrap();
    assert_eq!((https.bytes_out, https.bytes_in), (54 * 2, 54 * 2));
    assert_eq!(s.service_shares[0].name, "HTTPS", "largest first");
    // Every byte is in both rankings.
    let total = |v: u64| v;
    assert_eq!(
        total(s.hosts.iter().map(|h| h.bytes_in + h.bytes_out).sum()),
        s.bytes_in + s.bytes_out
    );
    assert_eq!(
        total(
            s.service_shares
                .iter()
                .map(|x| x.bytes_in + x.bytes_out)
                .sum()
        ),
        s.bytes_in + s.bytes_out
    );
}

// --- capture files -----------------------------------------------------------

fn pcap_with(frames: &[(i64, u32, Vec<u8>)]) -> Vec<u8> {
    let frames: Vec<network_toolbox::traffic::pcapfile::Frame> = frames
        .iter()
        .map(
            |(secs, micros, data)| network_toolbox::traffic::pcapfile::Frame {
                secs: *secs,
                micros: *micros,
                original_len: data.len() as u32,
                data: data.clone(),
            },
        )
        .collect();
    let mut out = Vec::new();
    network_toolbox::traffic::pcapfile::write(&mut out, &frames).unwrap();
    out
}

#[test]
fn capture_reader_gives_times_for_pcap_nanosecond_pcap_and_pcapng() {
    use network_toolbox::replay::timed_frames;
    let f = ipv4_frame(ME, [8, 8, 8, 8], 6, &tcp_ports(1, 2));

    let micro = pcap_with(&[(1000, 250_000, f.clone())]);
    assert_eq!(timed_frames(&micro).unwrap()[0].nanos, 1_000_250_000_000);

    // The same file with the nanosecond magic number.
    let mut nano = micro.clone();
    nano[..4].copy_from_slice(&0xA1B2_3C4Du32.to_le_bytes());
    nano[24 + 4..24 + 8].copy_from_slice(&250_000_000u32.to_le_bytes());
    assert_eq!(timed_frames(&nano).unwrap()[0].nanos, 1_000_250_000_000);

    // pcapng: one interface, with and without an if_tsresol option.
    let block = |kind: u32, body: &[u8]| {
        let mut padded = body.to_vec();
        while !padded.len().is_multiple_of(4) {
            padded.push(0);
        }
        let total = (padded.len() + 12) as u32;
        let mut b = Vec::new();
        b.extend_from_slice(&kind.to_le_bytes());
        b.extend_from_slice(&total.to_le_bytes());
        b.extend_from_slice(&padded);
        b.extend_from_slice(&total.to_le_bytes());
        b
    };
    let make = |resolution: Option<u8>, ticks: u64| {
        let mut shb = Vec::new();
        shb.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes());
        shb.extend_from_slice(&[1, 0, 0, 0]);
        shb.extend_from_slice(&(-1i64).to_le_bytes());
        let mut idb = Vec::new();
        idb.extend_from_slice(&[1, 0, 0, 0]);
        idb.extend_from_slice(&0u32.to_le_bytes());
        if let Some(r) = resolution {
            idb.extend_from_slice(&9u16.to_le_bytes());
            idb.extend_from_slice(&1u16.to_le_bytes());
            idb.extend_from_slice(&[r, 0, 0, 0]);
            idb.extend_from_slice(&[0, 0, 0, 0]);
        }
        let mut epb = Vec::new();
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&((ticks >> 32) as u32).to_le_bytes());
        epb.extend_from_slice(&(ticks as u32).to_le_bytes());
        epb.extend_from_slice(&(f.len() as u32).to_le_bytes());
        epb.extend_from_slice(&(f.len() as u32).to_le_bytes());
        epb.extend_from_slice(&f);
        [block(0x0A0D0D0A, &shb), block(1, &idb), block(6, &epb)].concat()
    };
    // Default resolution: microseconds.
    assert_eq!(
        timed_frames(&make(None, 2_000_000)).unwrap()[0].nanos,
        2_000_000_000
    );
    // 10^-9: nanoseconds.
    assert_eq!(
        timed_frames(&make(Some(9), 2_000_000_000)).unwrap()[0].nanos,
        2_000_000_000
    );
    // 10^-3: milliseconds; 2^-10 as well.
    assert_eq!(
        timed_frames(&make(Some(3), 1500)).unwrap()[0].nanos,
        1_500_000_000
    );
    assert_eq!(
        timed_frames(&make(Some(0x80 | 10), 1024)).unwrap()[0].nanos,
        1_000_000_000
    );
}

#[test]
fn capture_file_is_analysed_at_its_original_times() {
    use network_toolbox::replay::timed_frames;
    use network_toolbox::traffic::session::Session;
    let mine = [192, 168, 1, 10];
    let server = [93, 184, 216, 34];
    let out = ipv4_frame(mine, server, 6, &tcp_ports(51000, 443));
    let back = ipv4_frame(server, mine, 6, &tcp_ports(443, 51000));
    let file = pcap_with(&[
        (1_700_000_000, 0, out.clone()),
        (1_700_000_001, 0, back.clone()),
        (1_700_000_001, 500_000, back.clone()),
        (1_700_000_090, 0, out.clone()),
    ]);
    let frames = std::sync::Arc::new(timed_frames(&file).unwrap());
    let s = Session::offline("test.pcap", frames.clone(), None).unwrap();
    let offline = s.offline.as_ref().unwrap();
    assert_eq!(
        offline.local,
        IpAddr::from(mine),
        "the busiest private address"
    );
    assert_eq!(offline.ip_packets, 4);
    assert_eq!(offline.duration.as_secs(), 90);
    assert!(
        offline
            .candidates
            .iter()
            .all(|(ip, _)| *ip != IpAddr::from(server)),
        "a public address is never this PC"
    );

    let summary = s.summary(10).unwrap();
    assert_eq!(summary.total.packets, 4);
    assert_eq!(summary.bytes_out, 54 * 2);
    assert_eq!(summary.bytes_in, 54 * 2);
    assert_eq!(summary.elapsed.as_secs(), 90);
    // The whole capture is kept, not only the last two minutes.
    assert!(summary.series_slots >= 92);
    assert_eq!(summary.series.len(), 91);
    assert_eq!(summary.series[0].bytes_out, 54);
    assert_eq!(summary.series[1].bytes_in, 54 * 2);
    assert_eq!(summary.series[90].bytes_out, 54);
    assert_eq!(
        summary.series[45].bytes_in + summary.series[45].bytes_out,
        0
    );
    assert_eq!(summary.hosts[0].ip, IpAddr::from(server));
    assert_eq!(s.frames().len(), 4, "the PCAP export keeps the headers");

    // Taking the other end as this PC turns the directions around.
    let flipped = Session::offline("test.pcap", frames, Some(IpAddr::from(server))).unwrap();
    let f = flipped.summary(10).unwrap();
    assert_eq!((f.bytes_in, f.bytes_out), (54 * 2, 54 * 2));
    assert_eq!(f.series[0].bytes_in, 54);
    assert_eq!(f.hosts[0].ip, IpAddr::from(mine));
}

#[test]
fn capture_without_ip_traffic_is_refused() {
    use network_toolbox::replay::timed_frames;
    use network_toolbox::traffic::session::Session;
    let arp = vec![0xFFu8; 60];
    let file = pcap_with(&[(1, 0, arp)]);
    let frames = std::sync::Arc::new(timed_frames(&file).unwrap());
    let err = Session::offline("x.pcap", frames, None).err().unwrap();
    assert_eq!(err, "There is no IP traffic in this capture.");
}

// --- programs ----------------------------------------------------------------

#[test]
fn connections_get_the_program_that_owns_the_local_port() {
    use network_toolbox::traffic::process::{Owners, file_name};
    let start = Instant::now();
    let mut t = session(start);
    let to = |local: u16, dst: [u8; 4]| {
        packet::parse(&ipv4_frame(ME, dst, 6, &tcp_ports(local, 443))).unwrap()
    };
    // Seen before the owners are known: attributed once they are.
    t.add(&to(51000, [8, 8, 8, 8]), start);
    assert!(t.summary(start, 10).programs.is_empty());
    let mut owners = Owners::new();
    owners.insert((Transport::Tcp, 51000), "chrome.exe".to_owned());
    owners.insert((Transport::Tcp, 51001), "Teams.exe".to_owned());
    t.set_owners(owners);
    // Seen after: attributed at once.
    t.add(&to(51001, [1, 1, 1, 1]), start);
    t.add(&to(51001, [1, 1, 1, 1]), start);
    // A port nobody owns stays out of the program ranking.
    t.add(&to(51002, [9, 9, 9, 9]), start);
    let s = t.summary(start, 10);
    assert_eq!(s.programs.len(), 2);
    assert_eq!(s.programs[0].name, "Teams.exe", "largest first");
    assert_eq!(s.programs[0].bytes_out, 108);
    assert_eq!(s.programs[1].name, "chrome.exe");
    assert!(s.connections.iter().any(|(_, c)| c.program.is_none()));

    // A port reused by another program does not rewrite what was seen.
    let mut later = Owners::new();
    later.insert((Transport::Tcp, 51000), "Other.exe".to_owned());
    t.set_owners(later);
    let s = t.summary(start, 10);
    assert!(s.programs.iter().any(|p| p.name == "chrome.exe"));
    assert!(s.programs.iter().all(|p| p.name != "Other.exe"));

    assert_eq!(file_name(r"C:\Program Files\App\app.exe"), "app.exe");
    assert_eq!(file_name("/usr/bin/curl"), "curl");
    assert_eq!(file_name("plain"), "plain");
}

#[cfg(windows)]
#[test]
fn system_table_names_the_listening_ports_of_this_test() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let owners = network_toolbox::traffic::process::snapshot();
    let name = owners.get(&(Transport::Tcp, port)).expect("our own port");
    assert!(name.to_lowercase().contains("traffic"), "{name}");
}

// --- one connection's own series ---------------------------------------------

#[test]
fn connection_series_follows_the_global_one_second_by_second() {
    use network_toolbox::traffic::stats::ConnKey;
    let start = Instant::now();
    let mut t = session(start);
    let out = |local: u16, dst: [u8; 4]| {
        packet::parse(&ipv4_frame(ME, dst, 6, &tcp_ports(local, 443))).unwrap()
    };
    let back = |local: u16, src: [u8; 4]| {
        packet::parse(&ipv4_frame(src, ME, 6, &tcp_ports(443, local))).unwrap()
    };
    let (a, b) = ([8, 8, 8, 8], [1, 1, 1, 1]);
    t.add(&out(51000, a), start);
    t.add(&back(51000, a), start + Duration::from_secs(1));
    t.add(&back(51000, a), start + Duration::from_secs(1));
    t.add(&out(51001, b), start + Duration::from_secs(1));
    t.add(&out(51000, a), start + Duration::from_secs(4));
    let now = start + Duration::from_secs(4);
    let key = ConnKey {
        remote: IpAddr::from(a),
        remote_port: 443,
        local_port: 51000,
        transport: Transport::Tcp,
    };
    let global = t.summary(now, 10).series;
    let mine = t.connection_series(&key, now);
    assert_eq!(mine.len(), global.len(), "aligned with the main chart");
    assert_eq!(mine[0].bytes_out, 54);
    assert_eq!(mine[1].bytes_in, 108);
    assert_eq!(
        mine[1].bytes_out, 0,
        "the other connection's packet is not mine"
    );
    assert_eq!(global[1].bytes_out, 54, "but it is in the global series");
    assert_eq!(mine[2].bytes_in + mine[2].bytes_out, 0);
    assert_eq!(mine[4].bytes_out, 54);
    // An unknown connection has no series.
    let other = ConnKey {
        local_port: 1,
        ..key
    };
    assert!(t.connection_series(&other, now).is_empty());
    // Long after, old seconds fall out of the window together with the global ones.
    let later = start + Duration::from_secs(400);
    assert!(
        t.connection_series(&key, later)
            .iter()
            .all(|b| b.bytes_in + b.bytes_out == 0)
    );
}

// --- blacklist -----------------------------------------------------------------

#[test]
fn blacklist_reads_addresses_and_ranges_and_survives_garbage() {
    use network_toolbox::traffic::blacklist::{Blacklist, MAX_ENTRIES};
    let text = "\n# a comment\n192.0.2.7\n198.51.100.0/24   # a range\n  203.0.113.9  \n2001:db8::/32\n2001:db8:ffff::1\n\
not an address\n10.0.0.0/33\n10.0.0.0/x\n";
    let (list, loaded) = Blacklist::parse(text);
    assert_eq!(loaded.entries, 5);
    assert_eq!(loaded.skipped, 3, "text, /33 and /x");
    assert!(!loaded.truncated);
    let has = |s: &str| list.contains(s.parse().unwrap());
    assert!(has("192.0.2.7"));
    assert!(!has("192.0.2.8"));
    assert!(has("198.51.100.0") && has("198.51.100.255") && !has("198.51.101.0"));
    assert!(has("203.0.113.9"));
    assert!(has("2001:db8:1::5") && !has("2001:db9::1"));
    // A /0 range covers every IPv4 address, and only those.
    let (all, _) = Blacklist::parse("1.2.3.4/0");
    assert!(all.contains("9.9.9.9".parse().unwrap()));
    assert!(all.contains("255.255.255.255".parse().unwrap()));
    assert!(!all.contains("2001:4860::1".parse().unwrap()));
    // An IPv4 entry is not matched by an IPv6 address and the reverse.
    let (v4only, _) = Blacklist::parse("0.0.0.1");
    assert!(!v4only.contains("::1".parse().unwrap()));

    // Duplicates count once; an oversized file is cut and says so.
    let (dup, d) = Blacklist::parse("1.1.1.1\n1.1.1.1\n1.1.1.1/32\n");
    assert_eq!((dup.len(), d.entries), (1, 1));
    let big: String = (0..MAX_ENTRIES as u32 + 10)
        .map(|n| format!("{}\n", std::net::Ipv4Addr::from(n + 0x0100_0000)))
        .collect();
    let (list, loaded) = Blacklist::parse(&big);
    assert!(loaded.truncated);
    assert_eq!(list.len(), MAX_ENTRIES);
    assert!(Blacklist::default().is_empty());
}

// --- alerts ----------------------------------------------------------------------

#[test]
fn alerts_fire_once_per_crossing_host_and_new_program() {
    use network_toolbox::traffic::alerts::{Alerts, Kind, Rules};
    use network_toolbox::traffic::blacklist::Blacklist;
    use network_toolbox::traffic::process::Owners;
    let start = Instant::now();
    let mut t = session(start);
    let mut owners = Owners::new();
    owners.insert((Transport::Tcp, 51000), "first.exe".to_owned());
    owners.insert((Transport::Tcp, 51001), "second.exe".to_owned());
    t.set_owners(owners);
    let to = |local: u16,
              dst: [u8; 4],
              n: usize,
              t: &mut network_toolbox::traffic::stats::Traffic,
              at: Instant| {
        for _ in 0..n {
            t.add(
                &packet::parse(&ipv4_frame(ME, dst, 6, &tcp_ports(local, 443))).unwrap(),
                at,
            );
        }
    };
    let (list, _) = Blacklist::parse("6.6.6.6");
    let rules = Rules {
        rate_kb: Some(1),
        blacklisted: true,
        new_program: true,
    };
    let mut alerts = Alerts::default();

    // The first look learns the programs already present without alerting.
    to(51000, [8, 8, 8, 8], 1, &mut t, start);
    let s = t.summary(start, 10);
    assert_eq!(alerts.evaluate(&rules, &list, &s), 0);

    // 30 packets of 54 bytes in one second pass 1 KB/s, once.
    to(
        51000,
        [8, 8, 8, 8],
        30,
        &mut t,
        start + Duration::from_secs(1),
    );
    let at = start + Duration::from_secs(2);
    let s = t.summary(at, 10);
    assert_eq!(alerts.evaluate(&rules, &list, &s), 1);
    assert_eq!(alerts.log().next().unwrap().kind, Kind::Rate);
    assert_eq!(
        alerts.evaluate(&rules, &list, &s),
        0,
        "same summary, no repeat"
    );

    // A listed host and a new program, each once.
    to(51001, [6, 6, 6, 6], 1, &mut t, at);
    let s = t.summary(at, 10);
    assert_eq!(alerts.evaluate(&rules, &list, &s), 2);
    assert_eq!(alerts.evaluate(&rules, &list, &s), 0);
    let kinds: Vec<Kind> = alerts.log().map(|a| a.kind).collect();
    assert!(kinds.contains(&Kind::Blacklisted) && kinds.contains(&Kind::Program));

    // The rate is re-armed once it falls under 80% of the threshold, then crosses again.
    let quiet = start + Duration::from_secs(5);
    let s = t.summary(quiet, 10);
    assert_eq!(alerts.evaluate(&rules, &list, &s), 0);
    to(51000, [8, 8, 8, 8], 30, &mut t, quiet);
    let s = t.summary(quiet + Duration::from_secs(1), 10);
    assert_eq!(alerts.evaluate(&rules, &list, &s), 1);

    // Rules off: nothing is raised. A new session forgets what it had seen.
    let off = Rules {
        rate_kb: None,
        blacklisted: false,
        new_program: false,
    };
    alerts.begin_session();
    assert_eq!(alerts.evaluate(&off, &list, &t.summary(quiet, 10)), 0);
    alerts.clear();
    assert!(alerts.is_empty());
}

#[test]
fn proc_net_tables_give_ports_and_inodes() {
    use network_toolbox::traffic::process::parse_proc_net;
    let text = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   193        0 12345 1 0000000000000000 100 0 0 10 0\n\
   1: 3500A8C0:C350 22D8B85D:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 67890 1 0000000000000000 20 4 30 10 -1\n\
   2: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 0 1 0000000000000000 100 0 0 10 0\n\
   broken\n";
    assert_eq!(parse_proc_net(text), [(53, 12345), (50000, 67890)]);
    assert!(parse_proc_net("").is_empty());
}

#[cfg(unix)]
#[test]
fn linux_names_the_program_that_owns_a_listening_port() {
    use network_toolbox::traffic::process::{linux::socket_inode, snapshot};
    assert_eq!(socket_inode("socket:[4242]"), Some(4242));
    assert_eq!(socket_inode("pipe:[4242]"), None);
    assert_eq!(socket_inode("socket:[x]"), None);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let owners = snapshot();
    let name = owners
        .get(&(Transport::Tcp, port))
        .expect("this process owns the port");
    // The test binary's name (comm is cut to 15 characters).
    assert!(name.starts_with("traffic"), "{name}");
}

#[test]
fn service_catalogue_names_common_ports_by_protocol() {
    let tcp = |p| services::lookup(Transport::Tcp, p, 51000);
    let udp = |p| services::lookup(Transport::Udp, p, 51000);
    assert_eq!(tcp(3389), Some("RDP"));
    assert_eq!(udp(3389), Some("RDP"));
    assert_eq!(tcp(5432), Some("PostgreSQL"));
    assert_eq!(udp(5432), None, "PostgreSQL is TCP only");
    assert_eq!(udp(51820), Some("WireGuard"));
    assert_eq!(tcp(51820), None);
    assert_eq!(tcp(6379), Some("Redis"));
    assert_eq!(udp(4789), Some("VXLAN"));
    assert_eq!(udp(4739), Some("IPFIX"), "the collector's own port");
    assert_eq!(tcp(853), Some("DNS over TLS"));
    assert_eq!(udp(853), Some("DNS over QUIC"));
    // Earlier entries are untouched.
    assert_eq!(tcp(443), Some("HTTPS"));
    assert_eq!(udp(443), Some("QUIC"));
}
