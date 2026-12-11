#!/usr/bin/env python3
"""Writes the synthetic CDP/LLDP captures in assets/samples/.

Deliberately independent from the Rust parser, so the tests compare two separate
readings of the protocols. Addresses come from documentation ranges.
"""
import pathlib
import struct

OUT = pathlib.Path(__file__).resolve().parent.parent / "assets" / "samples"


def mac(text):
    return bytes.fromhex(text.replace(":", ""))


def ipv4(text):
    return bytes(int(p) for p in text.split("."))


def pcap(*frames):
    data = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, frame in enumerate(frames):
        data += struct.pack("<IIII", 1_700_000_000 + i, 0, len(frame), len(frame)) + frame
    return data


def block(order, kind, body):
    body += bytes(-len(body) % 4)
    total = len(body) + 12
    return struct.pack(order + "II", kind, total) + body + struct.pack(order + "I", total)


def pcapng(order, *frames):
    data = block(order, 0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, 1, 0, -1))
    data += block(order, 1, struct.pack(order + "HHI", 1, 0, 65535))       # Ethernet
    data += block(order, 1, struct.pack(order + "HHI", 101, 0, 65535))     # raw IP
    data += block(order, 6, struct.pack(order + "IIIII", 1, 0, 0, 4, 4) + b"skip")
    for i, frame in enumerate(frames):
        if i % 2:
            data += block(order, 3, struct.pack(order + "I", len(frame)) + frame)
        else:
            head = struct.pack(order + "IIIII", 0, 0, i, len(frame), len(frame))
            data += block(order, 6, head + frame)
    return data


def cdp_tlv(kind, value):
    return struct.pack(">HH", kind, len(value) + 4) + value


def cdp_addresses(*addresses):
    body = struct.pack(">I", len(addresses))
    for a in addresses:
        body += bytes([1, 1, 0xCC]) + struct.pack(">H", 4) + ipv4(a)
    return body


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def cdp_frame(src, ttl, tlvs):
    body = bytes([2, ttl, 0, 0]) + b"".join(tlvs)
    body = body[:2] + struct.pack(">H", checksum(body)) + body[4:]
    llc = bytes.fromhex("aaaa0300000c2000") + body
    return mac("01:00:0c:cc:cc:cc") + mac(src) + struct.pack(">H", len(llc)) + llc


def lldp_tlv(kind, value):
    return struct.pack(">H", (kind << 9) | len(value)) + value


def org(oui, subtype, value):
    return lldp_tlv(127, bytes.fromhex(oui) + bytes([subtype]) + value)


def mgmt(address):
    addr = bytes([1]) + ipv4(address)
    return lldp_tlv(8, bytes([len(addr)]) + addr + bytes([2]) + struct.pack(">I", 1) + b"\0")


def lldp_frame(src, tlvs, vlan=None):
    tag = struct.pack(">HH", 0x8100, vlan) if vlan is not None else b""
    frame = mac("01:80:c2:00:00:0e") + mac(src) + tag + struct.pack(">H", 0x88CC)
    return frame + b"".join(tlvs) + lldp_tlv(0, b"")


CISCO = cdp_frame("00:1b:54:aa:bb:01", 180, [
    cdp_tlv(0x01, b"SW-CORE-01.lab.example"),
    cdp_tlv(0x02, cdp_addresses("192.0.2.10")),
    cdp_tlv(0x03, b"GigabitEthernet1/0/24"),
    cdp_tlv(0x04, struct.pack(">I", 0x28)),
    cdp_tlv(0x05, b"Cisco IOS Software, C9300 Software, Version 17.9.4"),
    cdp_tlv(0x06, b"cisco C9300-48P"),
    cdp_tlv(0x09, b"CAMPUS"),
    cdp_tlv(0x0A, struct.pack(">H", 20)),
    cdp_tlv(0x0B, b"\x01"),
    cdp_tlv(0x16, cdp_addresses("192.0.2.11")),
])

ARUBA = lldp_frame("94:b4:0f:00:11:22", [
    lldp_tlv(1, b"\x04" + mac("94:b4:0f:00:11:00")),
    lldp_tlv(2, b"\x05" + b"1/1/7"),
    lldp_tlv(3, struct.pack(">H", 120)),
    lldp_tlv(4, b"Desk drop 3F-017"),
    lldp_tlv(5, b"aruba-access-3f"),
    lldp_tlv(6, b"Aruba JL659A 6300M FL.10.13.1000"),
    lldp_tlv(7, struct.pack(">HH", 0x0014, 0x0004)),
    mgmt("198.51.100.7"),
    org("0080c2", 1, struct.pack(">H", 110)),
])

JUNIPER = lldp_frame("f4:cc:55:01:02:03", [
    lldp_tlv(1, b"\x07" + b"edge-sw-02"),
    lldp_tlv(2, b"\x07" + b"512"),
    lldp_tlv(3, struct.pack(">H", 120)),
    lldp_tlv(4, b"ge-0/0/12.0"),
    lldp_tlv(5, b"edge-sw-02"),
    lldp_tlv(6, b"Juniper Networks, Inc. ex2300-24p, kernel JUNOS 22.4R3"),
    lldp_tlv(7, struct.pack(">HH", 0x0014, 0x0014)),
    mgmt("203.0.113.2"),
    org("0080c2", 1, struct.pack(">H", 30)),
], vlan=30)

def dhcp_ack(server_mac, client_mac, server, client, mask):
    def option(code, value):
        return bytes([code, len(value)]) + value
    options = (option(53, b"\x05") + option(54, ipv4(server)) + option(1, ipv4(mask))
               + option(3, ipv4(server)) + option(6, ipv4("192.0.2.53"))
               + option(51, struct.pack(">I", 3600)) + b"\xff")
    bootp = (bytes([2, 1, 6, 0]) + struct.pack(">IHH", 0x1234, 0, 0) + bytes(4) + ipv4(client)
             + bytes(4) + bytes(4) + mac(client_mac) + bytes(10) + bytes(192)
             + bytes.fromhex("63825363") + options)
    udp = struct.pack(">HHHH", 67, 68, len(bootp) + 8, 0) + bootp
    head = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0) + ipv4(server) + ipv4(client)
    head = head[:10] + struct.pack(">H", checksum(head)) + head[12:]
    return mac(client_mac) + mac(server_mac) + struct.pack(">H", 0x0800) + head + udp


def arp_request(sender_mac, sender, target):
    return (mac("ff:ff:ff:ff:ff:ff") + mac(sender_mac) + struct.pack(">H", 0x0806)
            + struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1)
            + mac(sender_mac) + ipv4(sender) + bytes(6) + ipv4(target))


DHCP = dhcp_ack("00:50:56:00:00:fe", "02:00:00:00:00:01", "192.0.2.1", "192.0.2.101", "255.255.255.255")
ARP = arp_request("00:50:56:00:00:fe", "192.0.2.1", "192.0.2.101")

OUT.mkdir(parents=True, exist_ok=True)
for name, frame in [("cisco_cdp", CISCO), ("aruba_lldp", ARUBA), ("juniper_lldp_tagged", JUNIPER),
                    ("gateway_dhcp_ack", DHCP), ("gateway_arp", ARP)]:
    (OUT / f"{name}.pcap").write_bytes(pcap(frame))
(OUT / "mixed_le.pcapng").write_bytes(pcapng("<", CISCO, ARUBA, JUNIPER))
(OUT / "mixed_be.pcapng").write_bytes(pcapng(">", CISCO, ARUBA, JUNIPER))
