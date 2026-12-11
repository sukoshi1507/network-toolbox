//! Which program owns a local port. The operating system keeps a table of
//! TCP and UDP endpoints with the owning process; sampling it every couple of
//! seconds is enough to attach a program name to each connection.

use super::packet::Transport;
use std::collections::HashMap;

/// Owner of each local `(transport, port)`.
pub type Owners = HashMap<(Transport, u16), String>;

/// The owners right now. Empty where the system does not give them.
pub fn snapshot() -> Owners {
    #[cfg(windows)]
    {
        windows::snapshot()
    }
    #[cfg(unix)]
    {
        linux::snapshot()
    }
    #[cfg(not(any(windows, unix)))]
    {
        Owners::new()
    }
}

/// "chrome.exe" from `C:\Program Files\Google\Chrome\Application\chrome.exe`.
pub fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

#[cfg(windows)]
mod windows {
    use super::{Owners, Transport, file_name};
    use std::collections::HashMap;
    use windows_sys::Win32::Foundation::{CloseHandle, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    /// Reads one extended table: a count followed by that many fixed rows.
    fn table(fetch: impl Fn(*mut u8, &mut u32) -> u32) -> Vec<u8> {
        let mut size = 0u32;
        let mut buffer: Vec<u8> = Vec::new();
        // The table can grow between the two calls, so retry a few times.
        for _ in 0..4 {
            let status = fetch(buffer.as_mut_ptr(), &mut size);
            if status == NO_ERROR {
                buffer.truncate(size as usize);
                return buffer;
            }
            buffer = vec![0u8; size as usize + 4096];
        }
        Vec::new()
    }

    /// The rows of a table: `count` rows of `row` bytes after a 4-byte count.
    fn rows<T: Copy>(buffer: &[u8]) -> Vec<T> {
        let row = std::mem::size_of::<T>();
        let Some(count) = buffer
            .get(..4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        else {
            return Vec::new();
        };
        // The rows start at the first offset aligned for `T` after the count.
        let start = 4usize.next_multiple_of(std::mem::align_of::<T>());
        (0..count as usize)
            .map_while(|i| {
                let at = start.checked_add(i.checked_mul(row)?)?;
                let bytes = buffer.get(at..at.checked_add(row)?)?;
                // SAFETY: the slice holds `row` bytes and `T` is plain data.
                Some(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
            })
            .collect()
    }

    /// Port stored in network order in the low 16 bits of a DWORD.
    fn port(raw: u32) -> u16 {
        u16::from_be((raw & 0xFFFF) as u16)
    }

    fn process_name(pid: u32, cache: &mut HashMap<u32, String>) -> String {
        if let Some(name) = cache.get(&pid) {
            return name.clone();
        }
        let name = match pid {
            0 => "System Idle".to_owned(),
            4 => "System".to_owned(),
            _ => query_name(pid).unwrap_or_else(|| format!("pid {pid}")),
        };
        cache.insert(pid, name.clone());
        name
    }

    fn query_name(pid: u32) -> Option<String> {
        // SAFETY: plain calls; the handle is closed on every path.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return None;
            }
            let mut buffer = [0u16; 1024];
            let mut len = buffer.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut len);
            CloseHandle(handle);
            (ok != 0)
                .then(|| file_name(&String::from_utf16_lossy(&buffer[..len as usize])).to_owned())
        }
    }

    pub fn snapshot() -> Owners {
        let mut found: Vec<(Transport, u16, u32)> = Vec::new();
        for family in [AF_INET, AF_INET6] {
            let tcp = table(|p, size| unsafe {
                GetExtendedTcpTable(
                    p.cast(),
                    size,
                    0,
                    u32::from(family),
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            });
            let udp = table(|p, size| unsafe {
                GetExtendedUdpTable(p.cast(), size, 0, u32::from(family), UDP_TABLE_OWNER_PID, 0)
            });
            if family == AF_INET {
                found.extend(
                    rows::<MIB_TCPROW_OWNER_PID>(&tcp)
                        .iter()
                        .map(|r| (Transport::Tcp, port(r.dwLocalPort), r.dwOwningPid)),
                );
                found.extend(
                    rows::<MIB_UDPROW_OWNER_PID>(&udp)
                        .iter()
                        .map(|r| (Transport::Udp, port(r.dwLocalPort), r.dwOwningPid)),
                );
            } else {
                found.extend(
                    rows::<MIB_TCP6ROW_OWNER_PID>(&tcp)
                        .iter()
                        .map(|r| (Transport::Tcp, port(r.dwLocalPort), r.dwOwningPid)),
                );
                found.extend(
                    rows::<MIB_UDP6ROW_OWNER_PID>(&udp)
                        .iter()
                        .map(|r| (Transport::Udp, port(r.dwLocalPort), r.dwOwningPid)),
                );
            }
        }
        let mut names = HashMap::new();
        let mut owners = Owners::new();
        for (transport, port, pid) in found {
            // A port can appear for several endpoints; keep the first.
            owners
                .entry((transport, port))
                .or_insert_with(|| process_name(pid, &mut names));
        }
        owners
    }
}

/// Local ports and socket inodes from the text of `/proc/net/tcp` (or `udp`,
/// `tcp6`, `udp6`): the port is after the colon of the local address, the
/// inode is the tenth column.
pub fn parse_proc_net(text: &str) -> Vec<(u16, u64)> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let port = u16::from_str_radix(f.get(1)?.rsplit(':').next()?, 16).ok()?;
            let inode: u64 = f.get(9)?.parse().ok()?;
            (inode != 0).then_some((port, inode))
        })
        .collect()
}

#[cfg(unix)]
pub mod linux {
    use super::{Owners, Transport, parse_proc_net};
    use std::collections::HashMap;
    use std::fs;

    /// The socket inode in a `socket:[12345]` link target.
    pub fn socket_inode(target: &str) -> Option<u64> {
        target
            .strip_prefix("socket:[")?
            .strip_suffix(']')?
            .parse()
            .ok()
    }

    /// Program of every socket inode this user may look at. Other users'
    /// processes are not readable without extra rights and stay unnamed.
    fn inode_owners() -> HashMap<u64, String> {
        let mut out = HashMap::new();
        let Ok(processes) = fs::read_dir("/proc") else {
            return out;
        };
        for process in processes.flatten() {
            let name = process.file_name();
            let Some(pid) = name
                .to_str()
                .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
            else {
                continue;
            };
            let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) else {
                continue;
            };
            let mut program: Option<String> = None;
            for fd in fds.flatten() {
                let Ok(target) = fs::read_link(fd.path()) else {
                    continue;
                };
                let Some(inode) = socket_inode(&target.to_string_lossy()) else {
                    continue;
                };
                let program = program.get_or_insert_with(|| {
                    fs::read_to_string(format!("/proc/{pid}/comm"))
                        .map(|c| c.trim().to_owned())
                        .unwrap_or_else(|_| format!("pid {pid}"))
                });
                out.insert(inode, program.clone());
            }
        }
        out
    }

    pub fn snapshot() -> Owners {
        let inodes = inode_owners();
        let mut owners = Owners::new();
        for (file, transport) in [
            ("tcp", Transport::Tcp),
            ("tcp6", Transport::Tcp),
            ("udp", Transport::Udp),
            ("udp6", Transport::Udp),
        ] {
            let Ok(text) = fs::read_to_string(format!("/proc/net/{file}")) else {
                continue;
            };
            for (port, inode) in parse_proc_net(&text) {
                if let Some(name) = inodes.get(&inode) {
                    owners
                        .entry((transport, port))
                        .or_insert_with(|| name.clone());
                }
            }
        }
        owners
    }
}
