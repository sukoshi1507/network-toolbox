//! IP Helper and user32 FFI. All `unsafe` for system information lives here.

use super::{Adapter, Address, Counters, WifiLink};
use crate::model::format_mac;
use std::collections::BTreeMap;
use std::ffi::{CStr, c_void};
use std::net::{Ipv4Addr, Ipv6Addr};
use windows_sys::Win32::Foundation::{
    APPMODEL_ERROR_NO_PACKAGE, ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, NO_ERROR,
};
use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
    GetAdaptersAddresses, GetAdaptersInfo, GetIfEntry2, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211,
    IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_DHCP_ENABLED, IP_ADAPTER_INFO, MIB_IF_ROW2,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows_sys::Win32::Storage::Packaging::Appx::GetCurrentPackageFullName;
use windows_sys::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    SPI_GETCLIENTAREAANIMATION, SystemParametersInfoW,
};

/// A release build is a window program: started from a terminal, this lets it print there.
pub fn attach_console() {
    // SAFETY: takes no pointer; it fails harmlessly without a parent console or when one is attached already.
    unsafe { AttachConsole(ATTACH_PARENT_PROCESS) };
}

pub fn prefers_reduced_motion() -> bool {
    let mut enabled: i32 = 1;
    // SAFETY: SPI_GETCLIENTAREAANIMATION writes one BOOL (i32) to `pvParam`,
    // which points to a live, properly aligned local for the whole call.
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            (&raw mut enabled).cast::<c_void>(),
            0,
        )
    };
    ok != 0 && enabled == 0
}

/// # Safety
/// `ptr` must be null or point to a NUL-terminated UTF-16 string.
unsafe fn wide_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0;
    // SAFETY: the caller guarantees NUL termination, so every offset up to and
    // including the terminator is readable.
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

/// # Safety
/// `sockaddr` must be null or point to `len` readable bytes of a socket address.
unsafe fn address(sockaddr: *const SOCKADDR, len: i32) -> Option<(bool, String)> {
    if sockaddr.is_null() || (len as usize) < size_of::<SOCKADDR>() {
        return None;
    }
    // SAFETY: the length was checked before each cast and the reads are
    // unaligned-safe.
    unsafe {
        match (&raw const (*sockaddr).sa_family).read_unaligned() {
            AF_INET => {
                let v4 = sockaddr.cast::<SOCKADDR_IN>().read_unaligned();
                let octets = v4.sin_addr.S_un.S_addr.to_ne_bytes();
                Some((false, Ipv4Addr::from(octets).to_string()))
            }
            AF_INET6 if len as usize >= size_of::<SOCKADDR_IN6>() => {
                let v6 = sockaddr.cast::<SOCKADDR_IN6>().read_unaligned();
                Some((true, Ipv6Addr::from(v6.sin6_addr.u.Byte).to_string()))
            }
            _ => None,
        }
    }
}

pub fn prefers_french() -> bool {
    // SAFETY: takes no arguments and only returns a language identifier.
    let id = unsafe { GetUserDefaultUILanguage() };
    // The low 10 bits are the primary language; 0x0C is French.
    id & 0x3FF == 0x0C
}

pub fn is_packaged() -> bool {
    let mut length = 0;
    // SAFETY: a zero length with a null buffer only queries the required size.
    let status = unsafe { GetCurrentPackageFullName(&mut length, std::ptr::null_mut()) };
    status != APPMODEL_ERROR_NO_PACKAGE
}

pub fn open_network_connections() -> Result<(), String> {
    let mut buffer = [0u16; 260];
    // SAFETY: the pointer and length describe `buffer` exactly.
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 || len >= buffer.len() {
        return Err("cannot locate the Windows system directory".to_owned());
    }
    // A full path, so a planted control.exe is never started.
    let control =
        std::path::PathBuf::from(String::from_utf16_lossy(&buffer[..len])).join("control.exe");
    std::process::Command::new(control)
        .arg("ncpa.cpl")
        .spawn()
        .map(drop)
        .map_err(|e| format!("could not open Network Connections: {e}"))
}

#[derive(serde::Deserialize)]
#[serde(rename = "MSFT_NetAdapter", rename_all = "PascalCase")]
struct NetAdapter {
    #[serde(rename = "InterfaceGuid")]
    guid: Option<String>,
    full_duplex: Option<bool>,
}

pub fn duplex() -> BTreeMap<String, bool> {
    let query = || -> wmi::WMIResult<Vec<NetAdapter>> {
        wmi::WMIConnection::with_namespace_path(r"ROOT\StandardCimv2")?.query()
    };
    // Duplex is optional information: report nothing if WMI is unavailable.
    query()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|a| Some((a.guid?.to_uppercase(), a.full_duplex?)))
        .collect()
}

/// DHCP lease start and end (Unix seconds) by adapter ID. The end is `None`
/// for an infinite lease, which Windows reports as a time before the start.
fn leases() -> BTreeMap<String, (i64, Option<i64>)> {
    let mut size: u32 = 16 * 1024;
    let mut buffer: Vec<u64>;
    let mut attempts = 0;
    loop {
        buffer = vec![0; (size as usize).div_ceil(8)];
        // SAFETY: `buffer` holds at least `size` aligned bytes for the call.
        let status = unsafe { GetAdaptersInfo(buffer.as_mut_ptr().cast(), &mut size) };
        attempts += 1;
        match status {
            NO_ERROR => break,
            ERROR_BUFFER_OVERFLOW if attempts < 4 => continue,
            _ => return BTreeMap::new(),
        }
    }
    let mut out = BTreeMap::new();
    let mut next = buffer.as_ptr().cast::<IP_ADAPTER_INFO>();
    // SAFETY: on success the buffer holds a linked list pointing into itself.
    while let Some(a) = unsafe { next.as_ref() } {
        next = a.Next;
        let name: Vec<u8> = a
            .AdapterName
            .iter()
            .map(|&c| c as u8)
            .take_while(|&c| c != 0)
            .collect();
        if a.DhcpEnabled != 0 && a.LeaseObtained > 0 {
            out.insert(
                String::from_utf8_lossy(&name).to_uppercase(),
                (
                    a.LeaseObtained,
                    Some(a.LeaseExpires).filter(|&end| end > a.LeaseObtained),
                ),
            );
        }
    }
    out
}

pub fn adapters() -> Result<Vec<Adapter>, String> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_GATEWAYS;
    let mut size: u32 = 16 * 1024;
    // u64 storage gives the 8-byte alignment IP_ADAPTER_ADDRESSES_LH needs.
    let mut buffer: Vec<u64>;
    let mut attempts = 0;
    loop {
        buffer = vec![0; (size as usize).div_ceil(8)];
        // SAFETY: `buffer` holds at least `size` bytes, is suitably aligned and
        // outlives the call; `size` is a valid in/out pointer.
        let status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                flags,
                std::ptr::null(),
                buffer.as_mut_ptr().cast(),
                &mut size,
            )
        };
        attempts += 1;
        match status {
            NO_ERROR => break,
            ERROR_NO_DATA => return Ok(Vec::new()),
            ERROR_BUFFER_OVERFLOW if attempts < 4 => continue,
            code => return Err(format!("GetAdaptersAddresses failed with error {code}")),
        }
    }

    let leases = leases();
    let wifi = wifi_links();
    let mut out = Vec::new();
    let mut next = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    // SAFETY: on success Windows filled `buffer` with a linked list whose
    // pointers all target `buffer`, which stays alive and unmodified below.
    while let Some(a) = unsafe { next.as_ref() } {
        next = a.Next;
        // Wired and Wi-Fi adapters; tunnels, loopback and the like are skipped.
        if !matches!(a.IfType, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211) {
            continue;
        }
        let id = if a.AdapterName.is_null() {
            String::new()
        } else {
            // SAFETY: AdapterName is a NUL-terminated string inside `buffer`.
            unsafe { CStr::from_ptr(a.AdapterName.cast()) }
                .to_string_lossy()
                .into_owned()
        };
        let mac_len = (a.PhysicalAddressLength as usize).min(a.PhysicalAddress.len());
        let mut adapter = Adapter {
            id,
            // SAFETY: both strings are NUL-terminated and live in `buffer`.
            name: unsafe { wide_string(a.FriendlyName) },
            description: unsafe { wide_string(a.Description) },
            // SAFETY: as above.
            dns_suffix: unsafe { wide_string(a.DnsSuffix) },
            mac: format_mac(&a.PhysicalAddress[..mac_len]),
            up: a.OperStatus == IfOperStatusUp,
            wireless: a.IfType == IF_TYPE_IEEE80211,
            // Windows reports u64::MAX when the speed is unknown.
            link_speed_bps: Some(a.ReceiveLinkSpeed).filter(|&s| s != 0 && s != u64::MAX),
            ..Adapter::default()
        };
        if !adapter.up {
            adapter.link_speed_bps = None;
        }

        let mut unicast = a.FirstUnicastAddress;
        // SAFETY: the unicast list also points into `buffer`.
        while let Some(u) = unsafe { unicast.as_ref() } {
            unicast = u.Next;
            let prefix = u.OnLinkPrefixLength;
            // SAFETY: Address describes a socket address inside `buffer`.
            match unsafe { address(u.Address.lpSockaddr, u.Address.iSockaddrLength) } {
                Some((false, ip)) => adapter.ipv4.push(Address { ip, prefix }),
                Some((true, ip)) => adapter.ipv6.push(Address { ip, prefix }),
                None => {}
            }
        }

        let mut dns = a.FirstDnsServerAddress;
        // SAFETY: the DNS and gateway lists also point into `buffer`.
        while let Some(d) = unsafe { dns.as_ref() } {
            dns = d.Next;
            // SAFETY: as above.
            if let Some((_, ip)) =
                unsafe { address(d.Address.lpSockaddr, d.Address.iSockaddrLength) }
            {
                adapter.dns_servers.push(ip);
            }
        }
        let mut gateway = a.FirstGatewayAddress;
        // SAFETY: as above.
        while let Some(g) = unsafe { gateway.as_ref() } {
            gateway = g.Next;
            // SAFETY: as above.
            if let Some((_, ip)) =
                unsafe { address(g.Address.lpSockaddr, g.Address.iSockaddrLength) }
            {
                adapter.gateways.push(ip);
            }
        }
        // SAFETY: Flags is a plain integer view of the adapter flag bits.
        adapter.dhcp = unsafe { a.Anonymous2.Flags } & IP_ADAPTER_DHCP_ENABLED != 0;
        if adapter.dhcp {
            // SAFETY: an unset server has a null pointer, which `address` rejects.
            adapter.dhcp_server =
                unsafe { address(a.Dhcpv4Server.lpSockaddr, a.Dhcpv4Server.iSockaddrLength) }
                    .map(|(_, ip)| ip);
            if let Some(&(obtained, expires)) = leases.get(&adapter.id.to_uppercase()) {
                adapter.lease_obtained = Some(obtained);
                adapter.lease_expires = expires;
            }
        }

        // SAFETY: MIB_IF_ROW2 is plain data, so all-zero is a valid value.
        let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
        row.InterfaceLuid = a.Luid;
        // SAFETY: `row` is a valid, writable MIB_IF_ROW2 with its LUID set.
        if unsafe { GetIfEntry2(&mut row) } == NO_ERROR {
            // Bit 0 of the flags byte is HardwareInterface.
            adapter.hardware = row.InterfaceAndOperStatusFlags._bitfield & 1 != 0;
            adapter.counters = Some(Counters {
                rx_frames: row.InUcastPkts.saturating_add(row.InNUcastPkts),
                tx_frames: row.OutUcastPkts.saturating_add(row.OutNUcastPkts),
                rx_errors: row.InErrors,
                rx_discards: row.InDiscards,
            });
        }
        if adapter.wireless {
            adapter.wifi = wifi.get(&adapter.id.to_uppercase()).cloned();
        }
        out.push(adapter);
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

fn guid_text(g: &windows_sys::core::GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7]
    )
}

fn phy_name(phy: i32) -> &'static str {
    use windows_sys::Win32::NetworkManagement::WiFi::{
        dot11_phy_type_dsss, dot11_phy_type_eht, dot11_phy_type_erp, dot11_phy_type_he,
        dot11_phy_type_hrdsss, dot11_phy_type_ht, dot11_phy_type_ofdm, dot11_phy_type_vht,
    };
    match phy {
        p if p == dot11_phy_type_dsss || p == dot11_phy_type_hrdsss => "802.11b",
        p if p == dot11_phy_type_ofdm => "802.11a",
        p if p == dot11_phy_type_erp => "802.11g",
        p if p == dot11_phy_type_ht => "Wi-Fi 4 (802.11n)",
        p if p == dot11_phy_type_vht => "Wi-Fi 5 (802.11ac)",
        p if p == dot11_phy_type_he => "Wi-Fi 6 (802.11ax)",
        p if p == dot11_phy_type_eht => "Wi-Fi 7 (802.11be)",
        _ => "",
    }
}

/// The current association of every connected Wi-Fi adapter, by adapter ID.
/// Optional information: an empty map when the WLAN service is not running or
/// there is no Wi-Fi adapter. Windows may hide the network name until location
/// access is allowed.
fn wifi_links() -> BTreeMap<String, WifiLink> {
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::WiFi::{
        WLAN_API_VERSION_2_0, WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST,
        WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle, WlanQueryInterface,
        wlan_interface_state_connected, wlan_intf_opcode_channel_number,
        wlan_intf_opcode_current_connection,
    };
    let mut out = BTreeMap::new();
    let mut negotiated = 0u32;
    let mut handle: HANDLE = std::ptr::null_mut();
    // SAFETY: both out-pointers are valid for writes; the handle is closed below.
    if unsafe {
        WlanOpenHandle(
            WLAN_API_VERSION_2_0,
            std::ptr::null(),
            &mut negotiated,
            &mut handle,
        )
    } != 0
    {
        return out;
    }
    let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
    // SAFETY: `handle` is open and `list` is a valid out-pointer; the list is
    // freed with WlanFreeMemory below.
    if unsafe { WlanEnumInterfaces(handle, std::ptr::null(), &mut list) } == 0 && !list.is_null() {
        // SAFETY: on success `list` points at dwNumberOfItems consecutive entries.
        let items = unsafe {
            std::slice::from_raw_parts(
                (*list).InterfaceInfo.as_ptr(),
                (*list).dwNumberOfItems as usize,
            )
        };
        for item in items {
            if item.isState != wlan_interface_state_connected {
                continue;
            }
            let mut size = 0u32;
            let mut data: *mut c_void = std::ptr::null_mut();
            // SAFETY: valid handle, GUID and out-pointers; `data` is freed below.
            let status = unsafe {
                WlanQueryInterface(
                    handle,
                    &item.InterfaceGuid,
                    wlan_intf_opcode_current_connection,
                    std::ptr::null(),
                    &mut size,
                    &mut data,
                    std::ptr::null_mut(),
                )
            };
            if status != 0 || data.is_null() {
                continue;
            }
            let mut link = WifiLink::default();
            if size as usize >= std::mem::size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
                // SAFETY: Windows returned a WLAN_CONNECTION_ATTRIBUTES of at least that size.
                let a = unsafe { &*data.cast::<WLAN_CONNECTION_ATTRIBUTES>() }
                    .wlanAssociationAttributes;
                let len = (a.dot11Ssid.uSSIDLength as usize).min(a.dot11Ssid.ucSSID.len());
                link.ssid = String::from_utf8_lossy(&a.dot11Ssid.ucSSID[..len]).into_owned();
                link.bssid = format_mac(&a.dot11Bssid);
                link.signal_percent = a.wlanSignalQuality.min(100) as u8;
                // Windows reports kilobits per second.
                link.rx_mbps = a.ulRxRate / 1000;
                link.tx_mbps = a.ulTxRate / 1000;
                link.standard = phy_name(a.dot11PhyType);
            }
            // SAFETY: `data` came from WlanQueryInterface.
            unsafe { WlanFreeMemory(data) };

            let mut size = 0u32;
            let mut data: *mut c_void = std::ptr::null_mut();
            // SAFETY: as above.
            let status = unsafe {
                WlanQueryInterface(
                    handle,
                    &item.InterfaceGuid,
                    wlan_intf_opcode_channel_number,
                    std::ptr::null(),
                    &mut size,
                    &mut data,
                    std::ptr::null_mut(),
                )
            };
            if status == 0 && !data.is_null() {
                if size as usize >= std::mem::size_of::<u32>() {
                    // SAFETY: the channel number is a ULONG.
                    link.channel = Some(unsafe { data.cast::<u32>().read_unaligned() });
                }
                // SAFETY: `data` came from WlanQueryInterface.
                unsafe { WlanFreeMemory(data) };
            }
            out.insert(guid_text(&item.InterfaceGuid), link);
        }
        // SAFETY: `list` came from WlanEnumInterfaces.
        unsafe { WlanFreeMemory(list.cast()) };
    }
    // SAFETY: `handle` is open.
    unsafe { WlanCloseHandle(handle, std::ptr::null()) };
    out
}
