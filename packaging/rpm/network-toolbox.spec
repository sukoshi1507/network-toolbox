# Packages a binary already built by packaging/build.sh.
# Needs --define "version x.y.z" and --define "tree /path/to/repository".
%global debug_package %{nil}

Name:           network-toolbox
Version:        %{version}
Release:        1
Summary:        Network toolbox: CDP/LLDP neighbours, traffic, flows, Meraki
License:        MIT
URL:            https://github.com/sukoshi1507/network-toolbox

# Loaded at run time, so rpm cannot find them by itself. Named by library, which
# works on Fedora and openSUSE alike.
Requires:       libpcap.so.1()(64bit)
Requires:       libvulkan.so.1()(64bit)
Requires:       libEGL.so.1()(64bit)
Requires:       libfontconfig.so.1()(64bit)
Requires:       libdbus-1.so.3()(64bit)
Requires:       libwayland-client.so.0()(64bit)
Requires:       libwayland-egl.so.1()(64bit)
Requires:       libxkbcommon.so.0()(64bit)
Requires:       libxkbcommon-x11.so.0()(64bit)
Requires:       libX11.so.6()(64bit)
Requires:       libX11-xcb.so.1()(64bit)
Requires:       libXcursor.so.1()(64bit)
Requires:       libXi.so.6()(64bit)
Recommends:     xdg-desktop-portal
Recommends:     iw
Suggests:       NetworkManager
Suggests:       bluez

%description
Shows the switch and port the computer is plugged into, analyses live or
recorded traffic, collects IPFIX and NetFlow, and reads the Meraki Dashboard.

%install
sh %{tree}/packaging/linux/install.sh %{buildroot} %{tree}/target/release/network-toolbox

%files
/usr/bin/network-toolbox
/usr/share/applications/network-toolbox.desktop
/usr/share/icons/hicolor/*/apps/network-toolbox.png
/usr/share/doc/network-toolbox
/usr/share/licenses/network-toolbox

%post
echo "Capturing packets needs privileges. Either start the tool as root, or give the"
echo "binary the capabilities once (they are lost at each upgrade):"
echo "  sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/network-toolbox"
