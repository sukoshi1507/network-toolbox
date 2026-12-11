use network_toolbox::flow::decode::{Decoder, Version};
use network_toolbox::flow::{Collector, FlowKey, MAX_FLOWS, State};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::time::Duration;

fn exporter() -> IpAddr {
    "192.0.2.254".parse().unwrap()
}

fn put16(v: &mut Vec<u8>, n: u16) {
    v.extend_from_slice(&n.to_be_bytes());
}

fn put32(v: &mut Vec<u8>, n: u32) {
    v.extend_from_slice(&n.to_be_bytes());
}

/// An IPFIX message made of the given sets (id, body).
fn ipfix(domain: u32, sets: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (id, data) in sets {
        put16(&mut body, *id);
        put16(&mut body, (data.len() + 4) as u16);
        body.extend_from_slice(data);
    }
    let mut m = Vec::new();
    put16(&mut m, 10);
    put16(&mut m, (body.len() + 16) as u16);
    put32(&mut m, 0);
    put32(&mut m, 1);
    put32(&mut m, domain);
    m.extend(body);
    m
}

fn netflow9(source: u32, sets: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (id, data) in sets {
        put16(&mut body, *id);
        put16(&mut body, (data.len() + 4) as u16);
        body.extend_from_slice(data);
    }
    let mut m = Vec::new();
    put16(&mut m, 9);
    put16(&mut m, sets.len() as u16);
    put32(&mut m, 0);
    put32(&mut m, 0);
    put32(&mut m, 1);
    put32(&mut m, source);
    m.extend(body);
    m
}

/// Template 256: src, dst, protocol, src port, dst port, bytes (8), packets (4).
fn template(id: u16) -> Vec<u8> {
    let fields: [(u16, u16); 7] = [(8, 4), (12, 4), (4, 1), (7, 2), (11, 2), (1, 8), (2, 4)];
    let mut t = Vec::new();
    put16(&mut t, id);
    put16(&mut t, fields.len() as u16);
    for (e, l) in fields {
        put16(&mut t, e);
        put16(&mut t, l);
    }
    t
}

fn record(
    src: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    sport: u16,
    dport: u16,
    bytes: u64,
    pk: u32,
) -> Vec<u8> {
    let mut r = Vec::new();
    r.extend_from_slice(&src);
    r.extend_from_slice(&dst);
    r.push(proto);
    put16(&mut r, sport);
    put16(&mut r, dport);
    r.extend_from_slice(&bytes.to_be_bytes());
    put32(&mut r, pk);
    r
}

#[test]
fn ipfix_template_then_data() {
    let mut d = Decoder::default();
    let mut data = record([10, 0, 0, 5], [93, 184, 216, 34], 6, 51000, 443, 1500, 3);
    data.extend(record([10, 0, 0, 6], [1, 1, 1, 1], 17, 40000, 53, 90, 1));
    let message = ipfix(7, &[(2, template(256)), (256, data)]);
    let out = d.decode(exporter(), &message).unwrap();
    assert_eq!(out.version, Some(Version::Ipfix));
    assert_eq!(out.flows.len(), 2);
    assert_eq!(out.flows[0].dst, "93.184.216.34".parse::<IpAddr>().unwrap());
    assert_eq!((out.flows[0].protocol, out.flows[0].dst_port), (6, 443));
    assert_eq!((out.flows[0].bytes, out.flows[0].packets), (1500, 3));
    assert_eq!(out.flows[1].protocol, 17);
    assert_eq!(d.template_count(), 1);
}

#[test]
fn data_before_its_template_is_counted_then_read() {
    let mut d = Decoder::default();
    let data = record([10, 0, 0, 5], [10, 0, 0, 9], 6, 1, 22, 10, 1);
    let early = d
        .decode(exporter(), &ipfix(1, &[(256, data.clone())]))
        .unwrap();
    assert!(early.flows.is_empty());
    assert_eq!(early.missing_template, 1);
    d.decode(exporter(), &ipfix(1, &[(2, template(256))]))
        .unwrap();
    let later = d.decode(exporter(), &ipfix(1, &[(256, data)])).unwrap();
    assert_eq!(later.flows.len(), 1);
    // Another observation domain has its own templates.
    let other = d
        .decode(
            exporter(),
            &ipfix(
                2,
                &[(256, record([1, 1, 1, 1], [2, 2, 2, 2], 6, 1, 2, 3, 1))],
            ),
        )
        .unwrap();
    assert_eq!(other.missing_template, 1);
}

#[test]
fn netflow_v9_templates_and_flows() {
    let mut d = Decoder::default();
    let data = record([172, 16, 0, 1], [172, 16, 0, 2], 1, 0, 0, 84, 1);
    let out = d
        .decode(exporter(), &netflow9(3, &[(0, template(300)), (300, data)]))
        .unwrap();
    assert_eq!(out.version, Some(Version::NetFlow9));
    assert_eq!(out.flows.len(), 1);
    assert_eq!(out.flows[0].protocol, 1);
}

#[test]
fn reduced_size_counters_variable_lengths_and_enterprise_fields() {
    // bytes in 4 bytes, packets in 2, then an enterprise field and a
    // variable-length field that must be skipped correctly.
    let mut t = Vec::new();
    put16(&mut t, 400);
    put16(&mut t, 6);
    for (e, l) in [(8u16, 4u16), (12, 4), (1, 4), (2, 2)] {
        put16(&mut t, e);
        put16(&mut t, l);
    }
    put16(&mut t, 0x8000 | 100); // enterprise element
    put16(&mut t, 2);
    put32(&mut t, 29305);
    put16(&mut t, 82); // interfaceName, variable length
    put16(&mut t, u16::MAX);
    let mut data = Vec::new();
    data.extend_from_slice(&[10, 1, 1, 1, 10, 2, 2, 2]);
    put32(&mut data, 70_000);
    put16(&mut data, 9);
    put16(&mut data, 0xBEEF);
    data.push(4);
    data.extend_from_slice(b"eth0");
    // A second record with the 255-prefixed long form of the length.
    data.extend_from_slice(&[10, 1, 1, 3, 10, 2, 2, 2]);
    put32(&mut data, 5);
    put16(&mut data, 1);
    put16(&mut data, 0xBEEF);
    data.push(255);
    put16(&mut data, 3);
    data.extend_from_slice(b"abc");
    let mut d = Decoder::default();
    let out = d
        .decode(exporter(), &ipfix(1, &[(2, t), (400, data)]))
        .unwrap();
    assert_eq!(out.flows.len(), 2);
    assert_eq!((out.flows[0].bytes, out.flows[0].packets), (70_000, 9));
    assert_eq!(out.flows[1].src, "10.1.1.3".parse::<IpAddr>().unwrap());
}

#[test]
fn malformed_messages_are_rejected_without_panicking() {
    let mut d = Decoder::default();
    assert!(d.decode(exporter(), &[]).is_err());
    assert!(d.decode(exporter(), &[0, 5, 0, 0]).is_err());
    let good = ipfix(
        1,
        &[
            (2, template(256)),
            (256, record([1, 1, 1, 1], [2, 2, 2, 2], 6, 1, 2, 3, 1)),
        ],
    );
    // Every truncation is handled, never a panic.
    for n in 0..good.len() {
        let _ = Decoder::default().decode(exporter(), &good[..n]);
    }
    // A set longer than the message.
    let mut bad = good.clone();
    bad[18] = 0xFF;
    assert!(d.decode(exporter(), &bad).is_err());
    // A template of zero-length fields must not loop forever.
    let mut t = Vec::new();
    put16(&mut t, 500);
    put16(&mut t, 1);
    put16(&mut t, 8);
    put16(&mut t, 0);
    let msg = ipfix(1, &[(2, t), (500, vec![0; 8])]);
    let _ = d.decode(exporter(), &msg);
}

#[test]
fn table_aggregates_by_destination_port_and_is_bounded() {
    let mut s = State::default();
    let mut d = Decoder::default();
    let msg = ipfix(
        1,
        &[
            (2, template(256)),
            (
                256,
                [
                    record([10, 0, 0, 5], [93, 1, 1, 1], 6, 50001, 443, 100, 1),
                    record([10, 0, 0, 5], [93, 1, 1, 1], 6, 50002, 443, 200, 2),
                ]
                .concat(),
            ),
        ],
    );
    s.ingest(&mut d, exporter(), &msg);
    assert_eq!(s.flows.len(), 1, "client ports are not part of the key");
    let (key, totals) = s.top(1)[0];
    assert_eq!(key.dst_port, 443);
    assert_eq!((totals.bytes, totals.packets, totals.records), (300, 3, 2));
    assert_eq!(s.exporters[&exporter()].version, Version::Ipfix);
    s.ingest(&mut d, exporter(), b"garbage");
    assert_eq!(s.rejected, 1);

    // Past the limit new flows are counted as dropped, existing ones still grow.
    let mut s = State::default();
    let mut data = Vec::new();
    for i in 0..(MAX_FLOWS + 10) {
        let b = (i as u32).to_be_bytes();
        data.extend(record(
            [10, b[1], b[2], b[3]],
            [8, 8, 8, 8],
            6,
            1,
            80,
            10,
            1,
        ));
    }
    // Several messages keep each datagram small.
    for chunk in data.chunks(1000 * 27) {
        let msg = ipfix(1, &[(2, template(256)), (256, chunk.to_vec())]);
        s.ingest(&mut d, exporter(), &msg);
    }
    assert_eq!(s.flows.len(), MAX_FLOWS);
    assert_eq!(s.dropped, 10);
    let key = FlowKey {
        src: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
        dst: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        protocol: 6,
        dst_port: 80,
    };
    s.ingest(
        &mut d,
        exporter(),
        &ipfix(
            1,
            &[(256, record([10, 0, 0, 0], [8, 8, 8, 8], 6, 1, 80, 5, 1))],
        ),
    );
    assert_eq!(s.flows[&key].records, 2);
}

#[test]
fn collector_receives_over_udp_and_can_restrict_the_exporter() {
    let waker: network_toolbox::capture::Waker = std::sync::Arc::new(|| {});
    let collector = Collector::start(0, None, waker.clone()).unwrap();
    let port = collector.port;
    assert_ne!(port, 0);
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let msg = ipfix(
        1,
        &[
            (2, template(256)),
            (
                256,
                record([10, 0, 0, 5], [93, 1, 1, 1], 6, 50001, 443, 1234, 2),
            ),
        ],
    );
    sender.send_to(&msg, ("127.0.0.1", port)).unwrap();
    let mut seen = 0;
    for _ in 0..100 {
        std::thread::sleep(Duration::from_millis(30));
        seen = collector.with_state(|s| s.total.bytes).unwrap();
        if seen > 0 {
            break;
        }
    }
    assert_eq!(seen, 1234);
    assert!(
        collector
            .with_state(|s| s.exporters.contains_key(&"127.0.0.1".parse().unwrap()))
            .unwrap()
    );

    // The port is taken while the collector lives, and free again after.
    assert!(Collector::start(port, None, waker.clone()).is_err());
    drop(collector);
    std::thread::sleep(Duration::from_millis(400));
    assert!(Collector::start(port, None, waker.clone()).is_ok());

    // Only the allowed exporter is accepted.
    let strict = Collector::start(0, Some("192.0.2.1".parse().unwrap()), waker).unwrap();
    sender.send_to(&msg, ("127.0.0.1", strict.port)).unwrap();
    for _ in 0..100 {
        std::thread::sleep(Duration::from_millis(30));
        if strict.with_state(|s| s.ignored).unwrap() > 0 {
            break;
        }
    }
    assert_eq!(
        strict.with_state(|s| (s.ignored, s.total.bytes)).unwrap(),
        (1, 0)
    );
}
