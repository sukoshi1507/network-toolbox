//! ARP scan of the local subnet: the Windows `SendARP` call, or on Linux a
//! datagram that makes the kernel ask, then the kernel's ARP table.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};

/// Concurrent requests. `SendARP` blocks for about two seconds on a silent
/// address, so this bounds both the duration and the burst of broadcasts.
const WORKERS: usize = 32;

#[cfg(windows)]
fn resolve(target: Ipv4Addr, source: Ipv4Addr) -> Option<String> {
    use crate::model::format_mac;
    use windows_sys::Win32::NetworkManagement::IpHelper::SendARP;
    let mut mac = [0u8; 8];
    let mut len = 6u32;
    // SAFETY: `mac` holds the 8 bytes the API may write and `len` says 6.
    let status = unsafe {
        SendARP(
            u32::from_le_bytes(target.octets()),
            u32::from_le_bytes(source.octets()),
            mac.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if status != 0 || len != 6 {
        return None;
    }
    Some(format_mac(&mac[..6]))
}

/// The MAC address of `target` in the text of `/proc/net/arp`, when its
/// entry is complete (flag 0x2) and not the all-zero placeholder.
pub fn parse_arp_table(text: &str, target: Ipv4Addr) -> Option<String> {
    text.lines().skip(1).find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        let [ip, _, flags, mac, ..] = f[..] else {
            return None;
        };
        let complete =
            u32::from_str_radix(flags.trim_start_matches("0x"), 16).is_ok_and(|v| v & 2 != 0);
        (ip == target.to_string() && complete && mac != "00:00:00:00:00:00")
            .then(|| mac.to_uppercase().replace(':', "-"))
    })
}

#[cfg(unix)]
fn resolve(target: Ipv4Addr, source: Ipv4Addr) -> Option<String> {
    use std::net::{SocketAddr, UdpSocket};
    use std::time::{Duration, Instant};
    // One byte to the discard port: the kernel has to ARP for the target
    // before it can send, and nothing needs to answer the datagram itself.
    let socket = UdpSocket::bind(SocketAddr::from((source, 0))).ok()?;
    socket.send_to(&[0], SocketAddr::from((target, 9))).ok()?;
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(1500) {
        if let Ok(table) = std::fs::read_to_string("/proc/net/arp")
            && let Some(mac) = parse_arp_table(&table, target)
        {
            return Some(mac);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

#[cfg(not(any(windows, unix)))]
fn resolve(_: Ipv4Addr, _: Ipv4Addr) -> Option<String> {
    None
}

pub fn supported() -> bool {
    cfg!(any(windows, unix))
}

/// Asks every address in `targets` and returns those that answered with their
/// MAC address, in address order.
pub fn scan(
    source: Ipv4Addr,
    targets: &[Ipv4Addr],
    cancel: &AtomicBool,
) -> Vec<(Ipv4Addr, String)> {
    let chunk = targets.len().div_ceil(WORKERS).max(1);
    let mut found: Vec<(Ipv4Addr, String)> = std::thread::scope(|scope| {
        let handles: Vec<_> = targets
            .chunks(chunk)
            .map(|part| {
                scope.spawn(move || {
                    let mut hits = Vec::new();
                    for &target in part {
                        if cancel.load(Ordering::Relaxed) {
                            break;
                        }
                        if let Some(mac) = resolve(target, source) {
                            hits.push((target, mac));
                        }
                    }
                    hits
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    });
    found.sort();
    found
}
