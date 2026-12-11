//! Runtime binding to `wpcap.dll` (Npcap) on Windows and `libpcap.so` on Linux.
//! All capture `unsafe` lives here.
//!
//! Only receive-side functions are resolved: `pcap_sendpacket`,
//! `pcap_sendqueue_transmit` and `pcap_inject` are deliberately absent.

use super::Event;
#[cfg(unix)]
use libloading::Library;
#[cfg(windows)]
use libloading::os::windows::{LOAD_WITH_ALTERED_SEARCH_PATH, Library};
use std::ffi::{CStr, CString, c_char, c_int, c_long, c_uint, c_void};
#[cfg(windows)]
use std::os::windows::ffi::OsStringExt;
#[cfg(windows)]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

const ERRBUF_SIZE: usize = 256;
const DLT_EN10MB: c_int = 1;
const NETMASK_UNKNOWN: c_uint = 0xFFFF_FFFF;

/// Opaque `pcap_t`.
type Handle = c_void;

/// `struct pcap_pkthdr`; `long` is 32 bits on Windows and 64 on 64-bit Linux.
#[repr(C)]
struct PacketHeader {
    tv_sec: c_long,
    tv_usec: c_long,
    caplen: u32,
    len: u32,
}

/// `struct bpf_program`.
#[repr(C)]
struct BpfProgram {
    len: c_uint,
    instructions: *mut c_void,
}

type OpenLive =
    unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> *mut Handle;
type OpenDead = unsafe extern "C" fn(c_int, c_int) -> *mut Handle;
type Datalink = unsafe extern "C" fn(*mut Handle) -> c_int;
type Compile =
    unsafe extern "C" fn(*mut Handle, *mut BpfProgram, *const c_char, c_int, c_uint) -> c_int;
type SetFilter = unsafe extern "C" fn(*mut Handle, *mut BpfProgram) -> c_int;
type FreeCode = unsafe extern "C" fn(*mut BpfProgram);
type NextEx = unsafe extern "C" fn(*mut Handle, *mut *const PacketHeader, *mut *const u8) -> c_int;
type GetErr = unsafe extern "C" fn(*mut Handle) -> *const c_char;
type Close = unsafe extern "C" fn(*mut Handle);
type LibVersion = unsafe extern "C" fn() -> *const c_char;

/// Function pointers stay valid because `_library` lives as long as `Api`.
pub struct Api {
    open_live: OpenLive,
    open_dead: OpenDead,
    datalink: Datalink,
    compile: Compile,
    set_filter: SetFilter,
    free_code: FreeCode,
    next_ex: NextEx,
    get_err: GetErr,
    close: Close,
    lib_version: LibVersion,
    _library: Library,
}

#[cfg(windows)]
fn system_directory() -> Option<PathBuf> {
    let mut buffer = [0u16; 260];
    // SAFETY: the pointer and length describe `buffer` exactly.
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    (len > 0 && len < buffer.len())
        .then(|| PathBuf::from(std::ffi::OsString::from_wide(&buffer[..len])))
}

/// # Safety
/// `T` must be the exact function pointer type of the exported symbol.
unsafe fn symbol<T: Copy>(library: &Library, name: &str) -> Result<T, String> {
    // SAFETY: guaranteed by the caller.
    unsafe { library.get::<T>(name.as_bytes()) }
        .map(|s| *s)
        .map_err(|e| format!("the capture library is missing {name}: {e}"))
}

/// # Safety
/// `ptr` must be null or a NUL-terminated string.
unsafe fn c_text(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return "unknown error".to_owned();
    }
    // SAFETY: guaranteed by the caller.
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

impl Api {
    /// Loads only from the system directory (never the application or current
    /// directory) to rule out DLL planting.
    #[cfg(windows)]
    fn open_library() -> Result<Library, String> {
        let system = system_directory().ok_or("cannot locate the Windows system directory")?;
        // Default Npcap location, then "WinPcap API-compatible mode".
        let candidates = [
            system.join("Npcap").join("wpcap.dll"),
            system.join("wpcap.dll"),
        ];
        let path = candidates
            .iter()
            .find(|p| p.is_file())
            .ok_or("Npcap is not installed (wpcap.dll was not found).")?;
        // SAFETY: loading runs the DLL initialiser of the system-installed Npcap
        // library. The altered search path resolves Packet.dll beside it.
        unsafe { Library::load_with_flags(path, LOAD_WITH_ALTERED_SEARCH_PATH) }
            .map_err(|e| format!("could not load {}: {e}", path.display()))
    }

    /// Loads libpcap by its soname, so the system loader looks in the system
    /// library directories only.
    #[cfg(unix)]
    fn open_library() -> Result<Library, String> {
        for name in ["libpcap.so.1", "libpcap.so.0.8", "libpcap.so"] {
            // SAFETY: loading runs the initialiser of the system's libpcap.
            if let Ok(library) = unsafe { Library::new(name) } {
                return Ok(library);
            }
        }
        Err("libpcap is not installed (libpcap.so was not found).".to_owned())
    }

    pub fn load() -> Result<Self, String> {
        let library = Self::open_library()?;
        // SAFETY: each type alias matches the prototype in the Npcap SDK's pcap.h.
        unsafe {
            Ok(Api {
                open_live: symbol(&library, "pcap_open_live")?,
                open_dead: symbol(&library, "pcap_open_dead")?,
                datalink: symbol(&library, "pcap_datalink")?,
                compile: symbol(&library, "pcap_compile")?,
                set_filter: symbol(&library, "pcap_setfilter")?,
                free_code: symbol(&library, "pcap_freecode")?,
                next_ex: symbol(&library, "pcap_next_ex")?,
                get_err: symbol(&library, "pcap_geterr")?,
                close: symbol(&library, "pcap_close")?,
                lib_version: symbol(&library, "pcap_lib_version")?,
                _library: library,
            })
        }
    }

    /// Compiles `expression` against an offline Ethernet handle: syntax
    /// errors are found without opening an adapter or needing any rights.
    pub fn check_filter(&self, expression: &str) -> Result<(), String> {
        let text = CString::new(expression).map_err(|_| "invalid capture filter".to_owned())?;
        // SAFETY: pcap_open_dead returns a handle that is closed below; the
        // program is freed exactly once when compilation succeeded.
        unsafe {
            let handle = (self.open_dead)(DLT_EN10MB, 65535);
            if handle.is_null() {
                return Err("could not prepare the filter check".to_owned());
            }
            let mut program = BpfProgram {
                len: 0,
                instructions: std::ptr::null_mut(),
            };
            let result =
                if (self.compile)(handle, &mut program, text.as_ptr(), 1, NETMASK_UNKNOWN) == 0 {
                    (self.free_code)(&mut program);
                    Ok(())
                } else {
                    Err(c_text((self.get_err)(handle)))
                };
            (self.close)(handle);
            result
        }
    }

    pub fn version(&self) -> String {
        // SAFETY: pcap_lib_version returns a static NUL-terminated string.
        unsafe { c_text((self.lib_version)()) }
    }
}

/// Owns an open `pcap_t` and closes it on drop.
struct Session<'a> {
    api: &'a Api,
    handle: *mut Handle,
}

impl Session<'_> {
    fn last_error(&self) -> String {
        // SAFETY: `handle` is open; pcap_geterr returns a string it owns.
        unsafe { c_text((self.api.get_err)(self.handle)) }
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        // SAFETY: `handle` came from pcap_open_live and is closed exactly once.
        unsafe { (self.api.close)(self.handle) }
    }
}

/// Blocks until `stop` is set or the adapter fails. The handle never leaves
/// this thread.
pub fn capture(
    api: &Api,
    adapter_id: &str,
    profile: &super::Profile,
    filter: &str,
    stop: &AtomicBool,
    emit: &dyn Fn(Event),
) -> Result<(), String> {
    // Npcap names its devices after the adapter GUID; libpcap uses the
    // interface name as is.
    #[cfg(windows)]
    let name = format!(r"\Device\NPF_{adapter_id}");
    #[cfg(unix)]
    let name = adapter_id.to_owned();
    let device = CString::new(name).map_err(|_| "invalid adapter identifier".to_owned())?;
    let mut errbuf = [0 as c_char; ERRBUF_SIZE];
    // SAFETY: `device` is NUL-terminated and `errbuf` has PCAP_ERRBUF_SIZE bytes.
    // Promiscuous mode, when the profile asks for it, receives the multicast
    // groups; it does not transmit. The 500 ms read timeout bounds how long
    // stopping takes.
    let handle = unsafe {
        (api.open_live)(
            device.as_ptr(),
            profile.snaplen,
            c_int::from(profile.promiscuous),
            500,
            errbuf.as_mut_ptr(),
        )
    };
    if handle.is_null() {
        // SAFETY: on failure libpcap wrote a NUL-terminated message.
        return Err(unsafe { c_text(errbuf.as_ptr()) });
    }
    let session = Session { api, handle };

    // SAFETY: the handle is open.
    if unsafe { (api.datalink)(session.handle) } != DLT_EN10MB {
        return Err("adapter does not deliver Ethernet frames".to_owned());
    }
    let filter = CString::new(filter).map_err(|_| "invalid capture filter".to_owned())?;
    let mut program = BpfProgram {
        len: 0,
        instructions: std::ptr::null_mut(),
    };
    // SAFETY: valid handle, output struct and NUL-terminated expression.
    if unsafe {
        (api.compile)(
            session.handle,
            &mut program,
            filter.as_ptr(),
            1,
            NETMASK_UNKNOWN,
        )
    } != 0
    {
        return Err(format!("filter: {}", session.last_error()));
    }
    // SAFETY: `program` was just compiled; it is freed once, after installation.
    let installed = unsafe {
        let result = (api.set_filter)(session.handle, &mut program);
        (api.free_code)(&mut program);
        result
    };
    if installed != 0 {
        return Err(format!("filter: {}", session.last_error()));
    }
    emit(Event::Opened);

    while !stop.load(Ordering::Relaxed) {
        let mut header: *const PacketHeader = std::ptr::null();
        let mut data: *const u8 = std::ptr::null();
        // SAFETY: valid handle and out-pointers.
        match unsafe { (api.next_ex)(session.handle, &mut header, &mut data) } {
            1 if !header.is_null() && !data.is_null() => {
                // SAFETY: after a return of 1, `header` and `data` are valid for
                // `caplen` bytes until the next call; we copy immediately.
                let frame =
                    unsafe { std::slice::from_raw_parts(data, (*header).caplen as usize).to_vec() };
                emit(Event::Frame(frame));
            }
            0 | 1 => {}
            _ => return Err(session.last_error()),
        }
    }
    Ok(())
}
