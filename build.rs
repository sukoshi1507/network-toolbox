//! Gives the build its date and, on Windows, the executable its icon and version.
//!
//! Nothing here concerns Npcap: `wpcap.dll` is loaded at run time (`src/capture/pcap.rs`), so no SDK is needed to
//! build and the program starts on machines without it.

use std::{env, path::PathBuf};

/// Compiles the icon and version information into the executable.
fn embed_resources() {
    println!("cargo::rerun-if-changed=assets/app.ico");
    let var = |name| env::var(name).unwrap_or_default();
    let version = var("CARGO_PKG_VERSION");
    let numbers = format!(
        "{},{},{},0",
        var("CARGO_PKG_VERSION_MAJOR"),
        var("CARGO_PKG_VERSION_MINOR"),
        var("CARGO_PKG_VERSION_PATCH")
    );
    let icon = PathBuf::from(var("CARGO_MANIFEST_DIR")).join("assets/app.ico");
    let icon = icon.display().to_string().replace('\\', "/");
    // 0x0409 / 1200: English (United States), Unicode.
    let script = format!(
        r#"1 ICON "{icon}"
1 VERSIONINFO
FILEVERSION {numbers}
PRODUCTVERSION {numbers}
FILEOS 0x40004
FILETYPE 0x1
{{
  BLOCK "StringFileInfo"
  {{
    BLOCK "040904B0"
    {{
      VALUE "ProductName", "Network Toolbox"
      VALUE "FileDescription", "Network Toolbox"
      VALUE "OriginalFilename", "network-toolbox.exe"
      VALUE "FileVersion", "{version}"
      VALUE "ProductVersion", "{version}"
    }}
  }}
  BLOCK "VarFileInfo"
  {{
    VALUE "Translation", 0x0409, 1200
  }}
}}
"#
    );
    let path = PathBuf::from(var("OUT_DIR")).join("app.rc");
    if let Err(e) = std::fs::write(&path, script) {
        panic!("cannot write {}: {e}", path.display());
    }
    if let Err(e) = embed_resource::compile(&path, embed_resource::NONE).manifest_optional() {
        panic!("cannot compile Windows resources: {e}");
    }
}

fn main() {
    // Build identifier shown in About: build date, honouring reproducible builds.
    let epoch = env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .or_else(|| {
            let now = std::time::SystemTime::now();
            Some(now.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs())
        })
        .unwrap_or(0);
    println!("cargo::rustc-env=BUILD_EPOCH={epoch}");
    println!("cargo::rerun-if-env-changed=SOURCE_DATE_EPOCH");
    println!("cargo::rerun-if-changed=src");
    println!("cargo::rerun-if-changed=build.rs");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    embed_resources();
}
