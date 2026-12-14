# Network Toolbox

Network toolbox for wired and Wi-Fi adapters, Windows 11 x64 and Linux, written in Rust, with an 8-bit
look, in English and French. It listens for CDP and LLDP, shows this PC's adapter configuration and
describes network segmentation. **Discovery, history and the map never transmit a
frame.** The separate *Tools* tab does (ping, DNS, port test, ARP scan, DHCP
probe): it stays locked until the user confirms they may use it, runs one test
at a time and journals each one in `active.log`. The *Traffic* tab can also
receive IPFIX / NetFlow v9 exports (it only listens), and the *Meraki* tab reads
the dashboard (read only; the API key stays in memory).

## Help

`F1`, or the *Help* button, opens a tour of every tab in the manner of an old
demo: one effect per page, a chiptune and a scroller, all computed by the
program (no picture or audio file). Left and right turn the pages, `P` keeps the
current one, `M` switches the music (remembered), `Esc` closes. With Windows
animation effects off, or *Always reduce motion*, the pages stand still until
*Animate anyway* is chosen. On
Linux the music needs `pw-cat` or `aplay`.

The 3D engine and the music come from
[zerostack-cardputer3d](https://github.com/sukoshi1507/zerostack-cardputer3d)
(MIT).

## Radar

The *Radar* tab (`Ctrl+9`, Linux only for now) follows the signal strength of
one Wi-Fi access point or Bluetooth LE device, with Geiger clicks (`g`), a
rough distance and calibration. It shows no direction. The target's name stays
hidden once chosen. Clicks need `pw-cat` or `aplay`.

- **Wi-Fi** reads `iw` and NetworkManager (`nmcli`) and, unless *Ask for new
  scans* is ticked, transmits nothing; a network you are not connected to then
  updates rarely.
- **Bluetooth** reads BlueZ (`bluetoothctl`). BlueZ cannot listen without
  sending scan requests, so nothing is heard until *Scan Bluetooth* is ticked.
  Phones, watches and trackers often change their address: a target can vanish.
  A device already connected, or not advertising, is not heard.

## Install

Packages are on the [releases page](https://github.com/sukoshi1507/network-toolbox/releases/latest),
with their `SHA256SUMS`. They are not signed.

| System | File | Install |
|---|---|---|
| Windows 11 | `network-toolbox.exe` | run it; capture needs [Npcap](https://npcap.com) |
| Arch Linux and derivatives | `.pkg.tar.zst` | `sudo pacman -U network-toolbox-*.pkg.tar.zst` |
| Debian 12+, Ubuntu 22.04+ | `.deb` | `sudo apt install ./network-toolbox_*.deb` |
| Fedora | `.fedora.x86_64.rpm` | `sudo dnf install ./network-toolbox-*.fedora.x86_64.rpm` |
| openSUSE Tumbleweed | `.opensuse.x86_64.rpm` | `sudo zypper install ./network-toolbox-*.opensuse.x86_64.rpm` |

On Linux, capturing needs privileges: start the tool as root, or run this once
after each installation or upgrade:

```sh
sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/network-toolbox
```

## Build the Windows executable (from Arch Linux)

```sh
rustup target add x86_64-pc-windows-msvc
rustup component add llvm-tools
cargo install --locked cargo-xwin

cargo xwin check --target x86_64-pc-windows-msvc
cargo xwin build --release --target x86_64-pc-windows-msvc
```

Output: `target/x86_64-pc-windows-msvc/release/network-toolbox.exe`.

On the PC that runs it, install [Npcap](https://npcap.com). Without it the app
still starts, and History and Settings work.

## If it does not start

A log is kept in `%APPDATA%\NetworkToolbox\network-toolbox.log` (Linux:
`~/.local/share/network-toolbox/`), and a failure to open the window is shown in
a dialog. `network-toolbox --doctor` prints which graphics adapter would be used,
or why none answers, without opening the window.

The window is drawn with Direct3D 12 on Windows, and with Vulkan or OpenGL on
Linux. The `WGPU_BACKEND` variable chooses otherwise (`vulkan`, `dx12`, `gl`).

## History

`history.jsonl`, in the data folder, is kept under 10 MB: a larger file loses
its oldest events at the next start, down to 8 MB. Export what you want to keep.

## Mock and replay

```sh
network-toolbox --mock                  # embedded sample traffic
network-toolbox --replay capture.pcapng # .pcap or .pcapng
```

Both also run on Linux with `cargo run -- --mock`. Demo data is stored apart
from real history. `tools/gen_samples.py` regenerates the samples.

## Tests

```sh
cargo test
env -u DISPLAY -u WAYLAND_DISPLAY cargo test   # also runs the Share test
```

UI tests render screenshots into `target/tmp/`.

## Layout

| Path | Role |
|---|---|
| `src/parse.rs` | CDP and LLDP decoding |
| `src/netwatch.rs` | DHCP and ARP decoding (segmentation view) |
| `src/traffic/` | Traffic session: header decoding, counters, services, PCAP writer, offline GeoIP and optional DNS names |
| `src/flow/` | IPFIX and NetFlow v9 collector (UDP listener, template decoder, bounded flow table) |
| `src/meraki/` | Read-only Meraki Dashboard API client (HTTPS through the system TLS, key kept in memory) |
| `src/active/` | Active tests: ICMP/TCP ping, DNS, port, ARP scan, DHCP probe, journal |
| `src/capture/` | Receive-only Npcap binding, loaded at runtime |
| `src/platform/` | Adapter information, Windows and Linux |
| `src/radar/` | Wi-Fi and Bluetooth signal finder: filtering, trend, distance, Geiger clicks |
| `src/history.rs` | JSON Lines storage, search, CSV/JSON export |
| `src/inventory.rs` | Passive switch/port map, CSV and draw.io export |
| `src/card.rs` | Share card PNG |
| `src/ui/` | Interface, one file per view |
| `src/ui/help/` | Animated help: pages, effects, music |
| `src/report.rs` | Segmentation report (Markdown) |
| `src/i18n.rs`, `src/french.rs` | English and French text |
| `src/brand.rs` | Product name |

Data: `%APPDATA%\NetworkToolbox\`. Cards: `%USERPROFILE%\Pictures\NetworkToolbox\`.
On Linux the data is in `~/.local/share/network-toolbox/`.

To build the Arch package from the sources: `cd packaging/arch && makepkg -si`.
The other packages are built by `packaging/build.sh` in a container (see
`.github/workflows/packages.yml`).

The CardputerZero companion is
[ZeroNetCDP](https://github.com/sukoshi1507/zeronetcdp).

## Notes

- Capture is filtered to CDP, LLDP, ARP and DHCP. Promiscuous mode is on.
- Nothing links against `wpcap.lib` and no Npcap SDK is needed to build:
  `wpcap.dll` is loaded from System32 at runtime.
- Fonts: Press Start 2P and VT323, SIL Open Font License (`assets/fonts/`).
- The DHCP probe sends a Discover only (no Request, so no lease is taken) and
  times the Offer through the passive capture. The TCP ping is a full connect,
  not a raw SYN. ICMP and the ARP scan use the Windows IP Helper API and are
  only built for Windows; their logic is checked by cross-compiling, not run.
- The *Traffic* tab starts a session on purpose: IP packets to and from this PC
  (not promiscuous), first 128 bytes only, kept as counters in memory. Frame
  headers can be exported as PCAP. Country, city and network owner come from
  MaxMind DB files the user picks (none bundled, nothing sent). Host names are
  an opt-in DNS PTR lookup sent to the adapter's DNS server, at most about ten
  a second and 500 a session.
- Use only on networks you are authorised to inspect and test.

Country flags come from [circle-flags](https://github.com/HatScripts/circle-flags) (MIT, © HatScripts); the licence is in `assets/flags/LICENSE-circle-flags.md`.

## Licence

MIT, see `LICENSE`. The executable is not code-signed: Windows SmartScreen or
an endpoint protection tool may warn about it. Fonts and flags keep their own
licences, listed above.
